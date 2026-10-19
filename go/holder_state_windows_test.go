package credentials

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
	"golang.org/x/sys/windows"
)

func holdStateWithoutDeleteShare(t *testing.T, path string) func() {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	release := func() {
		if handle != windows.InvalidHandle {
			if err := windows.CloseHandle(handle); err != nil {
				t.Fatal(err)
			}
			handle = windows.InvalidHandle
		}
	}
	t.Cleanup(release)
	return release
}

func TestHolderStateDenialReturnsAtOnceAndPreservesRegistration(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "holder.json")
	backend := newMemory()
	var reported error
	h := open(t, Config{StatePath: state, Backend: backend, OnError: func(err error) { reported = err }})
	if got := h.Store(owner, "", registration("kept")); got.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("seed registration: %v (%v)", got.Outcome, reported)
	}
	before, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	holdStateWithoutDeleteShare(t, state)
	started := time.Now()
	if got := h.Store(owner, "", registration("blocked")); got.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("locked state registration: %v", got.Outcome)
	}
	// The removed retry waited 500 ms before it gave up.
	if elapsed := time.Since(started); elapsed >= 500*time.Millisecond {
		t.Fatalf("a held state refused its replace only after %v", elapsed)
	}
	if !errors.Is(reported, windows.ERROR_ACCESS_DENIED) && !errors.Is(reported, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("expected a Windows access denial or sharing violation, got %v", reported)
	}
	if after, err := os.ReadFile(state); err != nil || !bytes.Equal(before, after) || len(backend.items) != 1 {
		t.Fatalf("failed registration changed the original state or store: %v", err)
	}
	if leaves, err := os.ReadDir(dir); err != nil || len(leaves) != 1 || leaves[0].Name() != "holder.json" {
		t.Fatalf("failed replacement left temporary state: %v, %v", leaves, err)
	}
}

func TestHolderStateReplacementKeepsHeldReader(t *testing.T) {
	dir := t.TempDir()
	root := openHolderStateRoot(dir)
	if root == nil {
		t.Fatal("the test needs a proved local state directory")
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "holder.json")
	cfg := Config{StatePath: path}
	h := open(t, cfg)
	records := map[string]*record{
		"first": {Name: "first", State: wire.StateActive, Key: "fixture-first"},
	}
	h.state.Accounts["fixture"] = records
	if err := h.save(); err != nil {
		t.Fatal(err)
	}

	held, err := openHolderState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	records["second"] = &record{Name: "second", State: wire.StateActive, Key: "fixture-second"}
	if err := h.save(); err != nil {
		t.Fatalf("replace state with the old reader still open: %v", err)
	}

	data, err := io.ReadAll(held)
	if err != nil {
		t.Fatal(err)
	}
	var previous stateFile
	if err := json.Unmarshal(data, &previous); err != nil {
		t.Fatal(err)
	}
	if got := previous.Accounts["fixture"]; previous.Version != 1 || len(got) != 1 || got["first"] == nil {
		t.Fatal("the held reader did not retain the previous state")
	}
	current := open(t, cfg)
	if got := current.state.Accounts["fixture"]; current.state.Version != 1 || len(got) != 2 || got["first"] == nil || got["second"] == nil {
		t.Fatal("the holder did not open the successor state")
	}
	if keys, err := storeKeys(dir); err != nil || !slices.Equal(keys, []string{"fixture-first", "fixture-second"}) {
		t.Fatalf("migration did not read the successor keys: %v", err)
	}
}
