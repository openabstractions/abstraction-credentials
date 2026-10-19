package service

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	credentials "github.com/openabstractions/abstraction-credentials/go"
	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// lockedMemory is a platform store the OS holds locked. Its Unlock records
// each prompt and answers as answer says.
type lockedMemory struct {
	*memory
	mu      sync.Mutex
	locked  bool
	prompts atomic.Int32
	answer  func(ctx context.Context) bool
}

func (l *lockedMemory) isLocked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.locked
}

// Locked reports the store's lock (credentials.LockReporter).
func (l *lockedMemory) Locked() bool { return l.isLocked() }

func (l *lockedMemory) setLocked(v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.locked = v
}
func (l *lockedMemory) Put(key string, secret []byte) error {
	if l.isLocked() {
		return credentials.ErrLocked
	}
	return l.memory.Put(key, secret)
}
func (l *lockedMemory) Get(key string) ([]byte, error) {
	if l.isLocked() {
		return nil, credentials.ErrLocked
	}
	return l.memory.Get(key)
}
func (l *lockedMemory) Delete(key string) error {
	if l.isLocked() {
		return credentials.ErrLocked
	}
	return l.memory.Delete(key)
}
func (l *lockedMemory) Unlock(ctx context.Context, program string) error {
	if !l.isLocked() {
		return nil
	}
	l.prompts.Add(1)
	if !l.answer(ctx) {
		return credentials.ErrLocked
	}
	l.setLocked(false)
	return nil
}

// TestLockedStoreUnlocksOnlyForThePersonsStore runs holder@1 and applier@1
// over the real IPC endpoint. Store and Rotate the caller is permitted to make
// show the unlock prompt and complete; a refused Store and every Apply on the
// locked store never prompt and read unavailable.
func TestLockedStoreUnlocksOnlyForThePersonsStore(t *testing.T) {
	m := &memory{items: map[string][]byte{}}
	store := &lockedMemory{memory: m, locked: true, answer: func(context.Context) bool { return true }}
	f := startWith(t, m, store)
	reg := wire.Registration{Name: "hf", Kind: "bearer", Scope: wire.Scope{Targets: []string{"huggingface.co"}, Consumers: []string{"abstraction.download/http-execution@1"}}, Secret: []byte(secret)}
	if r, err := f.holder.Store("", reg); err != nil || r.Outcome != wire.StoreOutcomeForbidden {
		t.Fatalf("store without holder.manage: %+v %v", r, err)
	}
	if n := store.prompts.Load(); n != 0 {
		t.Fatalf("refused store prompted %d times", n)
	}

	stored := f.register(t, "hf", secret)
	if n := store.prompts.Load(); n != 1 {
		t.Fatalf("permitted store prompted %d times", n)
	}

	store.setLocked(true)
	f.designated.Store(true)
	f.policy.set(f.self.Program, credentials.ActionApply, credentials.ResourceFor("hf"), "permitted")
	if r, err := f.applier.Apply(f.usage("hf")); err != nil || r.Outcome != wire.ApplyOutcomeUnavailable {
		t.Fatalf("locked apply: %+v %v", r, err)
	}
	if n := store.prompts.Load(); n != 1 {
		t.Fatalf("apply prompted: %d", n)
	}

	r, err := f.holder.Rotate(stored.Revision, wire.Rotation{Name: "hf", Secret: []byte(secret + "_2")})
	if err != nil || r.Outcome != wire.RotateOutcomeRotated || store.prompts.Load() != 2 {
		t.Fatalf("permitted rotate: %+v %v prompts=%d", r, err, store.prompts.Load())
	}
	if a, err := f.applier.Apply(f.usage("hf")); err != nil || a.Outcome != wire.ApplyOutcomeApplied || a.Headers["Authorization"] != "Bearer "+secret+"_2" {
		t.Fatalf("apply after unlock: %+v %v", a.Outcome, err)
	}
	f.errorsMu.Lock()
	defer f.errorsMu.Unlock()
	if strings.Contains(f.errors.String(), secret) {
		t.Fatal("a report carries secret bytes")
	}
}

// TestUnansweredUnlockAnswersWithinTheCall: while the person has not
// answered, a Store waits only until a margin before the call's deadline and
// replies unavailable over the same call.
func TestUnansweredUnlockAnswersWithinTheCall(t *testing.T) {
	m := &memory{items: map[string][]byte{}}
	store := &lockedMemory{memory: m, locked: true, answer: func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	}}
	f := startWith(t, m, store)
	f.policy.set(f.self.Program, credentials.ActionManage, credentials.ResourceAccount, "permitted")
	start := time.Now()
	r, err := f.holder.Store("", wire.Registration{Name: "hf", Kind: "bearer", Scope: wire.Scope{Targets: []string{"huggingface.co"}, Consumers: []string{"abstraction.download/http-execution@1"}}, Secret: []byte(secret)})
	if err != nil || r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("unanswered store: %+v %v after %v", r, err, time.Since(start))
	}
	if store.prompts.Load() != 1 || len(m.items) != 0 {
		t.Fatalf("prompts=%d items=%d", store.prompts.Load(), len(m.items))
	}
}
