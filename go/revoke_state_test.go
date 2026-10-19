package credentials

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// hookedDelete runs before each Delete of the memory backend.
type hookedDelete struct {
	*memoryBackend
	before func()
}

func (b *hookedDelete) Delete(key string) error {
	if b.before != nil {
		b.before()
	}
	return b.memoryBackend.Delete(key)
}

// storedVersion is the state file's version.
func storedVersion(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f stateFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f.Version
}

func storedState(t *testing.T, path, name string) wire.State {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f stateFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	r := f.Accounts[owner.Account][name]
	if r == nil {
		t.Fatalf("state holds no %s", name)
	}
	return r.State
}

// blockState makes the next save fail: the state path becomes a folder that
// holds a file, which a rename cannot replace. It returns the restore.
func blockState(t *testing.T, path string) func() {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "held"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRevokeWhoseFinalSaveFailsReportsItAndStartCompletesIt: the bytes are
// deleted, the revoked save fails, and the caller hears unavailable. The
// state on disk reads revoking, the record reads revoked outward and hands
// out nothing, and the next Open saves it revoked.
func TestRevokeWhoseFinalSaveFailsReportsItAndStartCompletesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holder.json")
	c := &clock{time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	backend := &hookedDelete{memoryBackend: newMemory()}
	var reported []error
	h := open(t, Config{Backend: backend, StatePath: path, Now: c.Now, OnError: func(err error) { reported = append(reported, err) }})
	stored := h.Store(owner, "", registration("hf"))
	if stored.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store: %+v", stored)
	}
	var restore func()
	backend.before = func() { restore = blockState(t, path) }
	if r := h.Revoke(owner, stored.Revision, "hf"); r.Outcome != wire.RevokeOutcomeUnavailable {
		t.Fatalf("revoke with a failed state save answered %v", r.Outcome)
	}
	backend.before = nil
	if len(reported) == 0 {
		t.Fatal("the failed save was not reported")
	}
	if len(backend.items) != 0 {
		t.Fatalf("the store keeps %d items", len(backend.items))
	}
	restore()
	if got := storedState(t, path, "hf"); got != stateRevoking || storedVersion(t, path) != revokingStateVersion {
		t.Fatalf("state on disk reads %q, version %d", got, storedVersion(t, path))
	}
	if out := h.Apply(t.Context(), use("hf", "huggingface.co"), permit("permit")); out.Outcome != wire.ApplyOutcomeRevoked || len(out.Headers) != 0 {
		t.Fatalf("apply of a revoking record: %+v", out)
	}

	restarted := open(t, Config{Backend: backend, StatePath: path, Now: c.Now})
	if got := storedState(t, path, "hf"); got != wire.StateRevoked || storedVersion(t, path) != 1 {
		t.Fatalf("start left the record %q, version %d", got, storedVersion(t, path))
	}
	page := restarted.List(owner.Account, "", 10)
	if len(page.Records) != 1 || page.Records[0].State != wire.StateRevoked {
		t.Fatalf("list after start: %+v", page.Records)
	}
}

// TestRevokeWhoseFirstSaveFailsKeepsTheCredential: the revoking save fails
// before any byte is deleted. The caller hears unavailable and the
// credential stays active with its bytes.
func TestRevokeWhoseFirstSaveFailsKeepsTheCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holder.json")
	backend := newMemory()
	h := open(t, Config{Backend: backend, StatePath: path})
	stored := h.Store(owner, "", registration("hf"))
	if stored.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store: %+v", stored)
	}
	restore := blockState(t, path)
	if r := h.Revoke(owner, stored.Revision, "hf"); r.Outcome != wire.RevokeOutcomeUnavailable {
		t.Fatalf("revoke with a failed first save answered %v", r.Outcome)
	}
	restore()
	if len(backend.items) != 1 {
		t.Fatalf("the store keeps %d items", len(backend.items))
	}
	if got := storedState(t, path, "hf"); got != wire.StateActive {
		t.Fatalf("state on disk reads %q", got)
	}
	if r := h.Revoke(owner, stored.Revision, "hf"); r.Outcome != wire.RevokeOutcomeRevoked {
		t.Fatalf("second revoke: %v", r.Outcome)
	}
}

// TestRevokeWhoseDeleteFailsStaysRevokingUntilCompleted: the store refuses
// the delete. The caller hears unavailable, the record reads revoking on
// disk, and a later Revoke with the same revision completes it.
func TestRevokeWhoseDeleteFailsStaysRevokingUntilCompleted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holder.json")
	backend := newMemory()
	h := open(t, Config{Backend: backend, StatePath: path})
	stored := h.Store(owner, "", registration("hf"))
	if stored.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store: %+v", stored)
	}
	backend.down = true
	if r := h.Revoke(owner, stored.Revision, "hf"); r.Outcome != wire.RevokeOutcomeUnavailable {
		t.Fatalf("revoke with a failed delete answered %v", r.Outcome)
	}
	backend.down = false
	if got := storedState(t, path, "hf"); got != stateRevoking {
		t.Fatalf("state on disk reads %q", got)
	}
	if r := h.Revoke(owner, stored.Revision, "hf"); r.Outcome != wire.RevokeOutcomeRevoked {
		t.Fatalf("completing revoke: %v", r.Outcome)
	}
	if len(backend.items) != 0 || storedState(t, path, "hf") != wire.StateRevoked {
		t.Fatalf("after completion: %d items, state %q", len(backend.items), storedState(t, path, "hf"))
	}
}
