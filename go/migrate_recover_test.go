package credentials

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// holdLock takes the state's migration lock as another start would.
func (s *migrationState) holdLock(t *testing.T) func() {
	t.Helper()
	release, ok := lockMigration(t.Context(), s.dir)
	if !ok {
		t.Fatal("the test could not take the migration lock")
	}
	t.Cleanup(release)
	return release
}

// startWhileLocked runs a start that finds the lock held and opens a holder
// on the store it returns.
func (s *migrationState) startWhileLocked(t *testing.T) (*Holder, Backend) {
	t.Helper()
	backend, release := openWindowsStore(s.dir, s.namespace, s.constructors(), nil, func(err error) { s.reports = append(s.reports, err) })
	t.Cleanup(release)
	if backend.Name() != StoreWindowsCredentialManager {
		t.Fatalf("a start under a held lock serves %s", backend.Name())
	}
	return open(t, Config{Backend: backend, Namespace: s.namespace, StatePath: filepath.Join(s.dir, "holder.json")}), backend
}

// applyWithin applies every registration, each call bounded by the test's
// own context.
func (s *migrationState) applyWithin(ctx context.Context, h *Holder) []wire.ApplyOutcome {
	var outcomes []wire.ApplyOutcome
	for _, name := range s.names {
		outcomes = append(outcomes, h.Apply(ctx, use(name, "huggingface.co"), permit("permitted")).Outcome)
	}
	return outcomes
}

func allUnavailable(outcomes []wire.ApplyOutcome) bool {
	for _, o := range outcomes {
		if o != wire.ApplyOutcomeUnavailable {
			return false
		}
	}
	return len(outcomes) > 0
}

// A start that found the lock held reads unavailable, never lost, while the
// lock is held. Once it is released, the next call serves every key without a
// restart. One line says the store was unavailable and one that it recovered;
// neither names a key.
func TestLockedStartRecoversOnTheNextCall(t *testing.T) {
	s := newMigrationState(t, 3)
	release := s.holdLock(t)
	h, _ := s.startWhileLocked(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if got := s.applyWithin(ctx, h); !allUnavailable(got) {
		t.Fatalf("under the held lock: %v", got)
	}
	release()
	if got := s.applyAll(h); !allApplied(got) {
		t.Fatalf("after the lock was released: %v", got)
	}
	if len(s.reports) != 2 {
		t.Fatalf("reports %v, want the start's and the recovery's", s.reports)
	}
	for _, err := range s.reports {
		for _, name := range s.names {
			if strings.Contains(err.Error(), name) {
				t.Fatalf("a report names a key: %v", err)
			}
		}
	}
}

// Two callers at once after the release both get the store; one attempt
// opens it.
func TestLockedStartRecoversForTwoCallers(t *testing.T) {
	s := newMigrationState(t, 3)
	release := s.holdLock(t)
	h, _ := s.startWhileLocked(t)
	release()
	var wg sync.WaitGroup
	results := make([][]wire.ApplyOutcome, 2)
	for i := range results {
		wg.Go(func() { results[i] = s.applyWithin(t.Context(), h) })
	}
	wg.Wait()
	for i, got := range results {
		if !allApplied(got) {
			t.Fatalf("caller %d: %v", i, got)
		}
	}
	if len(s.reports) != 2 {
		t.Fatalf("reports %v, want one recovery", s.reports)
	}
}

// Another start migrates while this one waits: the recovered store is the
// DPAPI file store, and a write after the recovery lands there only.
func TestLockedStartRecoversOntoTheMigratedStore(t *testing.T) {
	s := newMigrationState(t, 3)
	release := s.holdLock(t)
	h, backend := s.startWhileLocked(t)
	release()
	if store, outcomes := s.start(t, nil); store != StoreWindowsDPAPIFile || !allApplied(outcomes) {
		t.Fatalf("the other start: %s %v", store, outcomes)
	}
	if got := s.applyAll(h); !allApplied(got) {
		t.Fatalf("after the other start migrated: %v", got)
	}
	if backend.Name() != StoreWindowsDPAPIFile {
		t.Fatalf("the recovered store is %s", backend.Name())
	}
	if r := h.Store(owner, "", registration("late")); r.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("a write after the recovery: %s", r.Outcome)
	}
	if len(s.credman.items) != 0 || len(s.dpapi.items) != 4 {
		t.Fatalf("Credential Manager %d items, DPAPI file %d", len(s.credman.items), len(s.dpapi.items))
	}
}

// A lock never released: each call reads unavailable when its caller's time
// ends, and nothing is written.
func TestLockedStartAnswersWithinTheCallersTime(t *testing.T) {
	s := newMigrationState(t, 2)
	s.holdLock(t)
	_, backend := s.startWhileLocked(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	c := backend.(ContextBackend)
	if _, err := c.GetContext(ctx, "any"); !strings.Contains(err.Error(), ErrUnavailable.Error()) {
		t.Fatalf("a read under the held lock: %v", err)
	}
	if err := c.PutContext(ctx, "any", []byte("x")); err == nil {
		t.Fatal("a write under the held lock succeeded")
	}
	if len(s.credman.items) != 2 || len(s.dpapi.items) != 0 {
		t.Fatalf("Credential Manager %d items, DPAPI file %d", len(s.credman.items), len(s.dpapi.items))
	}
}

// A call without a caller under a held lock tries it once and answers at
// once, so the holder's lock is never held through the lock's wait.
func TestLockedStartPlainCallsWaitForNothing(t *testing.T) {
	s := newMigrationState(t, 2)
	s.holdLock(t)
	_, backend := s.startWhileLocked(t)
	began := time.Now()
	if _, err := backend.Get("any"); !strings.Contains(err.Error(), ErrUnavailable.Error()) {
		t.Fatalf("a read under the held lock: %v", err)
	}
	if waited := time.Since(began); waited >= migrationLockWait {
		t.Fatalf("a call without a caller waited %s for the lock", waited)
	}
}

// A panic while the store reopens gives the migration lock back.
func TestLockedStartPanicGivesTheLockBack(t *testing.T) {
	s := newMigrationState(t, 2)
	release := s.holdLock(t)
	var panicking atomic.Bool
	panicking.Store(true)
	backend, done := openWindowsStore(s.dir, s.namespace, s.constructors(), func(string) error {
		if panicking.Load() {
			panic("migration step")
		}
		return nil
	}, nil)
	t.Cleanup(done)
	release()
	func() {
		defer func() { recover() }()
		backend.Get("any")
	}()
	again, ok := lockMigration(t.Context(), s.dir)
	if !ok {
		t.Fatal("the lock stayed held after the panic")
	}
	again()
}

// recovering is a recoveringStore around reopen for a start that found start
// out of reach.
func recovering(start, unknown string, reopen func(context.Context) (Backend, func(), error)) (*recoveringStore, func()) {
	b, release := recoverable(Unreachable(start, MaxSecretBytes, errors.New("out of reach")), boundStore(start, unknown), reopen, nil)
	return b.(*recoveringStore), release
}

// namedStore is a memory store with a chosen name, size limit and lock state.
type namedStore struct {
	*memoryBackend
	name   string
	max    int
	locked bool
}

func (n namedStore) Name() string        { return n.name }
func (n namedStore) MaxSecretBytes() int { return n.max }
func (n namedStore) Locked() bool        { return n.locked }

// A reopen that opens another store than the one the start was bound to
// reads unavailable; a start that could not read its store word takes the
// store the state names.
func TestReopenServesOnlyTheStartsStore(t *testing.T) {
	other := namedStore{memoryBackend: newMemory(), name: StoreFile, max: MaxSecretBytes}
	r, release := recovering(StoreSecretService, unavailableLinuxStore, func(context.Context) (Backend, func(), error) { return other, func() {}, nil })
	defer release()
	if err := r.Put("key", []byte("v")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a write onto another store: %v", err)
	}
	if len(other.items) != 0 || r.Name() != StoreSecretService {
		t.Fatalf("the other store served: %s", r.Name())
	}
	u, done := recovering(unavailableLinuxStore, unavailableLinuxStore, func(context.Context) (Backend, func(), error) { return other, func() {}, nil })
	defer done()
	if err := u.Put("key", []byte("v")); err != nil || u.Name() != StoreFile {
		t.Fatalf("an unknown start onto the state's store: %v %s", err, u.Name())
	}
}

// After recovery the store answers the opened store's size limit and lock
// state; a released store reopens nothing.
func TestRecoveredStoreForwardsTheOpenedStore(t *testing.T) {
	var reopens atomic.Int32
	opened := namedStore{memoryBackend: newMemory(), name: StoreWindowsCredentialManager, max: 2560, locked: true}
	r, release := recovering(StoreWindowsCredentialManager, unavailableWindowsStore, func(context.Context) (Backend, func(), error) {
		reopens.Add(1)
		return opened, func() {}, nil
	})
	if r.Locked() || r.MaxSecretBytes() != MaxSecretBytes {
		t.Fatal("an unopened store reports the opened store's state")
	}
	if _, err := r.Get("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a read once open: %v", err)
	}
	if r.MaxSecretBytes() != 2560 || !r.Locked() {
		t.Fatalf("limit %d locked %v", r.MaxSecretBytes(), r.Locked())
	}
	release()
	before := reopens.Load()
	if _, err := r.Get("missing"); !errors.Is(err, ErrUnavailable) || reopens.Load() != before {
		t.Fatalf("a call after release: %v, %d reopens", err, reopens.Load()-before)
	}
}

// An Apply whose wait for the store ended reads under the holder's lock
// without waiting again: a List answers meanwhile.
func TestApplyWaitingForTheLockLetsAListAnswer(t *testing.T) {
	s := newMigrationState(t, 1)
	held := make(chan struct{})
	waiting := make(chan struct{}, 8)
	var calls atomic.Int32
	s.lock = func(ctx context.Context, dir string) (func(), bool) {
		// The start and the wait before the holder's lock find the lock
		// held at once; a later waiting call waits until the test ends.
		if calls.Add(1) <= 2 || waitsForNothing(ctx) {
			return nil, false
		}
		waiting <- struct{}{}
		select {
		case <-held:
		case <-ctx.Done():
		}
		return nil, false
	}
	defer close(held)
	h, _ := s.startWhileLocked(t)
	applied := make(chan []wire.ApplyOutcome, 1)
	go func() { applied <- s.applyWithin(t.Context(), h) }()
	listed := make(chan wire.PageOutcome, 1)
	go func() {
		select {
		case <-waiting:
		case <-applied:
		}
		listed <- h.List(owner.Account, "", 64).Outcome
	}()
	select {
	case got := <-listed:
		if got != wire.PageOutcomePage {
			t.Fatalf("a List while an Apply waits: %s", got)
		}
	case <-time.After(migrationLockWait / 2):
		t.Fatal("a List waited behind an Apply holding the holder's lock")
	}
}

// A start that holds the lock but finds its store out of reach serves the
// store once it opens, without a restart.
func TestLockedStartWithAStoreOutOfReachRecovers(t *testing.T) {
	s := newMigrationState(t, 2)
	var opens atomic.Int32
	c := s.constructors()
	c.credentialManager = func() (Backend, error) {
		if opens.Add(1) == 1 {
			return nil, errors.New("Credential Manager out of reach")
		}
		return s.credman, nil
	}
	backend, release := openWindowsStore(s.dir, s.namespace, c, nil, nil)
	t.Cleanup(release)
	h := open(t, Config{Backend: backend, Namespace: s.namespace, StatePath: filepath.Join(s.dir, "holder.json")})
	if got := s.applyAll(h); !allApplied(got) {
		t.Fatalf("after the store opened: %v", got)
	}
}
