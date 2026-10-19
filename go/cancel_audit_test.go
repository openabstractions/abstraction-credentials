package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

func TestInternalCheckRechecksBindingAfterRightsRefusal(t *testing.T) {
	for _, internal := range []bool{true, false} {
		m := &countedBackend{memoryBackend: newMemory()}
		h := open(t, Config{Backend: m})
		stored := h.Store(owner, "", registration("alpha"))
		if stored.Outcome != wire.StoreOutcomeStored {
			t.Fatal(stored)
		}
		before := m.gets.Load()
		use := wire.Use{Subject: owner, Consumer: consumer, Name: "alpha", Target: "huggingface.co"}
		decide := func(context.Context, wire.Subject, string, string) (string, error) {
			if result := h.Revoke(owner, stored.Revision, use.Name); result.Outcome != wire.RevokeOutcomeRevoked {
				t.Fatal(result)
			}
			return "not_granted", nil
		}
		want := wire.ApplyOutcomeRevoked
		var result wire.CheckResult
		if internal {
			result = h.Check(t.Context(), use, decide)
		} else {
			want = wire.ApplyOutcomeNotPermitted
			result = h.CheckAuthorized(t.Context(), use, decide, func() AuthorizationOutcome { return Authorized })
		}
		if result.Outcome != want || m.gets.Load() != before {
			t.Fatalf("internal=%t, got %v, want %v, reads=%d", internal, result.Outcome, want, m.gets.Load()-before)
		}
	}
}

// CRED-A7: a cancel sent with headers whose use was refused appends one
// `cancel` entry naming the use and the credential's revision, reads no
// secret, and leaves no value in the audit.
func TestRecordCancelAppendsOneCancelEntry(t *testing.T) {
	m := &countedBackend{memoryBackend: newMemory()}
	h := open(t, Config{Backend: m})
	stored := h.Store(owner, "", registration("alpha"))
	if stored.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store %+v", stored)
	}
	before := len(h.Audit(owner.Account, "", 256).Entries)
	gets := m.gets.Load()
	use := wire.Use{Subject: owner, Consumer: consumer, Name: "alpha", Target: "huggingface.co"}
	h.RecordCancel(use)
	page := h.Audit(owner.Account, "", 256)
	if len(page.Entries) != before+1 {
		t.Fatalf("RecordCancel appended %d entries", len(page.Entries)-before)
	}
	entry := page.Entries[len(page.Entries)-1]
	if entry.Event != "cancel" || entry.Outcome != "cancel" || entry.Name != "alpha" || entry.Consumer != consumer ||
		entry.Target != "huggingface.co" || entry.Subject == nil || *entry.Subject != owner || entry.Revision == "" {
		t.Fatalf("cancel entry %+v", entry)
	}
	if m.gets.Load() != gets {
		t.Fatal("recording a cancel read the secret")
	}
	data, err := json.Marshal(page)
	if err != nil || strings.Contains(string(data), testSecret) {
		t.Fatal("the cancel entry disclosed a value")
	}
	h.RecordCancel(wire.Use{Subject: owner, Consumer: consumer, Name: "", Target: "huggingface.co"})
	if n := len(h.Audit(owner.Account, "", 256).Entries); n != before+1 {
		t.Fatalf("an invalid use was recorded: %d entries", n)
	}
}

func TestRecordCancelAtRevisionChecksCurrentUse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*wire.Use, *string)
	}{
		{"empty revision", func(_ *wire.Use, rev *string) { *rev = "" }},
		{"different revision", func(_ *wire.Use, rev *string) { *rev = "stale" }},
		{"different account", func(u *wire.Use, _ *string) { u.Subject.Account = "fixture-account" }},
		{"empty account", func(u *wire.Use, _ *string) { u.Subject.Account = "" }},
		{"empty program", func(u *wire.Use, _ *string) { u.Subject.Program = "" }},
		{"different credential", func(u *wire.Use, _ *string) { u.Name = "absent" }},
		{"invalid credential", func(u *wire.Use, _ *string) { u.Name = "" }},
		{"different consumer", func(u *wire.Use, _ *string) { u.Consumer = "abstraction.inference/image@1" }},
		{"invalid consumer", func(u *wire.Use, _ *string) { u.Consumer = "" }},
		{"different target", func(u *wire.Use, _ *string) { u.Target = "other.example" }},
		{"invalid target", func(u *wire.Use, _ *string) { u.Target = "https://huggingface.co" }},
		{"challenge", func(u *wire.Use, _ *string) { u.Challenge = "fixture" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCancelRevisionFixture(t)
			changed, revision := fixture.use, fixture.revision
			tc.change(&changed, &revision)
			fixture.check(t, t.Context(), changed, revision, false)
			fixture.check(t, t.Context(), fixture.use, fixture.revision, true)
		})
	}
}

func TestRecordCancelAtRevisionChecksStateAndExpiry(t *testing.T) {
	t.Run("expiry is not swept", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		f.clock.now = f.expiry
		f.check(t, t.Context(), f.use, f.revision, false)
		f.clock.now = f.expiry.Add(time.Second)
		f.check(t, t.Context(), f.use, f.revision, false)
		f.clock.now = f.expiry.Add(-time.Second)
		f.check(t, t.Context(), f.use, f.revision, true)
		f.clock.now = f.expiry
		f.h.Audit(owner.Account, "", 16)
		if got := storedState(t, f.path, f.use.Name); got != wire.StateExpired {
			t.Fatalf("expiry control was not saved: %v", got)
		}
		f.clock.now = f.expiry.Add(-time.Second)
		f.check(t, t.Context(), f.use, f.revision, false)
	})
	t.Run("externally removed bytes and observed loss", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		key := f.h.state.Accounts[owner.Account][f.use.Name].Key
		if err := f.backend.Delete(key); err != nil {
			t.Fatal(err)
		}
		f.check(t, t.Context(), f.use, f.revision, true)
		if result := f.h.Apply(t.Context(), f.use, permit("permitted")); result.Outcome != wire.ApplyOutcomeLost {
			t.Fatalf("loss control: %v", result.Outcome)
		}
		f.check(t, t.Context(), f.use, f.revision, false)
	})
	t.Run("missing stored reference", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		r := f.h.state.Accounts[owner.Account][f.use.Name]
		key := r.Key
		r.Key = ""
		f.check(t, t.Context(), f.use, f.revision, false)
		r.Key = key
		f.check(t, t.Context(), f.use, f.revision, true)
	})
	t.Run("local key is not eligible", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		reg := localKey("local-key.fixture", "oalk_fixture")
		stored := f.h.StoreLocalKey(owner, reg)
		if stored.Outcome != wire.StoreOutcomeStored {
			t.Fatalf("store local key control: %v", stored.Outcome)
		}
		local := wire.Use{Subject: owner, Name: reg.Name, Consumer: reg.Scope.Consumers[0], Target: reg.Scope.Targets[0]}
		f.check(t, t.Context(), local, stored.Revision, false)
		f.check(t, t.Context(), f.use, f.revision, true)
	})
	t.Run("revoking, revoked and registered again", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		f.check(t, t.Context(), f.use, f.revision, true)
		f.backend.down = true
		if result := f.h.Revoke(owner, f.revision, f.use.Name); result.Outcome != wire.RevokeOutcomeUnavailable {
			t.Fatalf("revoking control: %v", result.Outcome)
		}
		f.backend.down = false
		if got := storedState(t, f.path, f.use.Name); got != stateRevoking {
			t.Fatalf("revoking control was not saved: %v", got)
		}
		f.check(t, t.Context(), f.use, f.revision, false)
		revoked := f.h.Revoke(owner, f.revision, f.use.Name)
		if revoked.Outcome != wire.RevokeOutcomeRevoked {
			t.Fatalf("revoked control: %v", revoked.Outcome)
		}
		f.check(t, t.Context(), f.use, revoked.Revision, false)
		f.clock.now = f.clock.Now().Add(f.h.cfg.TombstoneRetention)
		stored := f.h.Store(owner, "", registration(f.use.Name))
		if stored.Outcome != wire.StoreOutcomeStored || stored.Revision == f.revision {
			t.Fatalf("registration control did not issue a new revision: %v", stored.Outcome)
		}
		f.check(t, t.Context(), f.use, f.revision, false)
		f.check(t, t.Context(), f.use, stored.Revision, true)
	})
	t.Run("rotation save failure restores the old revision", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		restore := blockState(t, f.path)
		rotated := f.h.Rotate(owner, f.revision, wire.Rotation{Name: f.use.Name, Secret: []byte("fixture rotation")})
		restore()
		if rotated.Outcome != wire.RotateOutcomeUnavailable {
			t.Fatalf("failed rotation control: %v", rotated.Outcome)
		}
		f.check(t, t.Context(), f.use, f.revision, true)
	})
}

func TestRecordCancelAtRevisionRechecksUnderHolderLock(t *testing.T) {
	t.Run("rotation wins", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		f.check(t, t.Context(), f.use, f.revision, true)
		locked, release := make(chan struct{}), make(chan struct{})
		rotated := make(chan wire.RotateResult, 1)
		go func() {
			rotated <- f.h.RotateAuthorized(owner, f.revision, wire.Rotation{Name: f.use.Name, Secret: []byte("fixture rotation")}, func() AuthorizationOutcome {
				close(locked)
				<-release
				return Authorized
			})
		}()
		select {
		case <-locked:
		case result := <-rotated:
			t.Fatalf("rotation did not reach its guard: %v", result.Outcome)
		}
		checked := make(chan bool, 1)
		go func() { checked <- f.h.RecordCancelAtRevision(t.Context(), f.use, f.revision) }()
		close(release)
		result := <-rotated
		if recorded := <-checked; recorded || result.Outcome != wire.RotateOutcomeRotated || result.Revision == f.revision {
			t.Fatalf("rotation outcome %v, stale cancel recorded=%t", result.Outcome, recorded)
		}
		f.check(t, t.Context(), f.use, result.Revision, true)
	})
	t.Run("context ends before the lock is released", func(t *testing.T) {
		f := newCancelRevisionFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		started, checked := make(chan struct{}), make(chan bool, 1)
		f.h.mu.Lock()
		go func() {
			close(started)
			checked <- f.h.RecordCancelAtRevision(ctx, f.use, f.revision)
		}()
		<-started
		cancel()
		f.h.mu.Unlock()
		if <-checked {
			t.Fatal("an ended context recorded a cancel")
		}
		f.check(t, ctx, f.use, f.revision, false)
		f.check(t, t.Context(), f.use, f.revision, true)
	})
}

type cancelRevisionFixture struct {
	h        *Holder
	backend  *countedBackend
	clock    *clock
	expiry   time.Time
	path     string
	use      wire.Use
	revision string
}

func newCancelRevisionFixture(t *testing.T) cancelRevisionFixture {
	t.Helper()
	c := &clock{time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	m := &countedBackend{memoryBackend: newMemory()}
	path := filepath.Join(t.TempDir(), "holder.json")
	h := open(t, Config{Backend: m, Now: c.Now, StatePath: path})
	expiry := c.Now().Add(time.Hour)
	reg := registration("alpha")
	reg.Expires = stamp(expiry)
	stored := h.Store(owner, "", reg)
	if stored.Outcome != wire.StoreOutcomeStored || stored.Revision == "" {
		t.Fatalf("store fixture credential: %v", stored.Outcome)
	}
	request := use(reg.Name, "huggingface.co")
	applied := h.Apply(t.Context(), request, permit("permitted"))
	if applied.Outcome != wire.ApplyOutcomeApplied || applied.Revision != stored.Revision {
		t.Fatalf("apply fixture credential: %v", applied.Outcome)
	}
	return cancelRevisionFixture{h: h, backend: m, clock: c, expiry: expiry, path: path, use: request, revision: applied.Revision}
}

func (f cancelRevisionFixture) check(t *testing.T, ctx context.Context, use wire.Use, revision string, want bool) {
	t.Helper()
	// Audit's public read sweeps due records. Observe the journal directly so
	// the assertions measure only the holder operation under test.
	snapshot := func() ([]byte, []byte, map[string][]wire.AuditEntry) {
		state, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		f.h.mu.Lock()
		defer f.h.mu.Unlock()
		metadata := f.h.state
		metadata.Audit = nil
		memory, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		audit := make(map[string][]wire.AuditEntry, len(f.h.state.Audit))
		for account, j := range f.h.state.Audit {
			audit[account] = slices.Clone(j.Entries)
		}
		return state, memory, audit
	}
	beforeFile, beforeState, beforeAudit := snapshot()
	gets := f.backend.gets.Load()
	if recorded := f.h.RecordCancelAtRevision(ctx, use, revision); recorded != want {
		t.Fatalf("recorded=%t, want %t", recorded, want)
	}
	afterFile, afterState, afterAudit := snapshot()
	fileChanged := !bytes.Equal(beforeFile, afterFile)
	if !bytes.Equal(beforeState, afterState) || f.backend.gets.Load() != gets || fileChanged != want {
		t.Fatal("cancel check changed credential metadata, read a secret or saved the wrong audit state")
	}
	if want {
		entries := afterAudit[use.Subject.Account]
		if len(entries) != len(beforeAudit[use.Subject.Account])+1 {
			t.Fatal("allowed check did not add exactly one entry")
		}
		entry := entries[len(entries)-1]
		if entry.Event != "cancel" || entry.Outcome != "cancel" || entry.Name != use.Name || entry.Revision != revision ||
			entry.Subject == nil || *entry.Subject != use.Subject || entry.Consumer != use.Consumer || entry.Target != use.Target {
			t.Fatal("cancel entry did not retain the exact approved use and revision")
		}
		encoded, err := json.Marshal(entry)
		if err != nil || bytes.Contains(encoded, []byte(testSecret)) {
			t.Fatal("cancel entry was not secret-free")
		}
		var durable stateFile
		if err := json.Unmarshal(afterFile, &durable); err != nil || durable.Audit[use.Subject.Account] == nil ||
			!reflect.DeepEqual(durable.Audit[use.Subject.Account].Entries, entries) {
			t.Fatalf("cancel returned before the journal was durable: %v", err)
		}
		afterAudit[use.Subject.Account] = entries[:len(entries)-1]
	}
	if !reflect.DeepEqual(beforeAudit, afterAudit) {
		t.Fatal("cancel check changed other audit entries")
	}
}
