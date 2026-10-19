package credentials

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// lockedStore is a memory store the OS holds locked until its unlock prompt
// is answered. answer is the person's answer to each prompt.
type lockedStore struct {
	*memoryBackend
	mu      sync.Mutex
	locked  bool
	prompts atomic.Int32
	answer  func(ctx context.Context) error
}

func (l *lockedStore) isLocked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.locked
}

func (l *lockedStore) Put(key string, secret []byte) error {
	if l.isLocked() {
		return ErrLocked
	}
	return l.memoryBackend.Put(key, secret)
}

func (l *lockedStore) Get(key string) ([]byte, error) {
	if l.isLocked() {
		return nil, ErrLocked
	}
	return l.memoryBackend.Get(key)
}

func (l *lockedStore) Delete(key string) error {
	if l.isLocked() {
		return ErrLocked
	}
	return l.memoryBackend.Delete(key)
}

func (l *lockedStore) Unlock(ctx context.Context, program string) error {
	if !l.isLocked() {
		return nil
	}
	l.prompts.Add(1)
	if err := l.answer(ctx); err != nil {
		return err
	}
	l.mu.Lock()
	l.locked = false
	l.mu.Unlock()
	return nil
}

func unlocks(context.Context) error { return nil }

func namedPermit(bool) AuthorizationOutcome { return Authorized }

// TestAdmittedStoreUnlocksOnce: an admitted Store or Rotate with WaitForUnlock
// shows the unlock prompt once and completes; the same calls without
// WaitForUnlock, Apply, Check, Revoke and in-process callers never prompt.
func TestAdmittedStoreUnlocksOnce(t *testing.T) {
	store := &lockedStore{memoryBackend: newMemory(), answer: unlocks}
	var reports []string
	h := open(t, Config{Backend: store, OnError: func(err error) { reports = append(reports, err.Error()) }})
	ctx := context.Background()

	store.locked = true
	if r := h.Store(owner, "", registration("quiet")); r.Outcome != wire.StoreOutcomeUnavailable || store.prompts.Load() != 0 {
		t.Fatalf("in-process store: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	if r := h.StoreNamedAuthorized(owner, "", registration("quiet"), namedPermit); r.Outcome != wire.StoreOutcomeUnavailable || store.prompts.Load() != 0 {
		t.Fatalf("store without WaitForUnlock: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	if r := h.StoreScoped(owner, "", registration("quiet"), scopedPermit()); r.Outcome != wire.StoreOutcomeUnavailable || store.prompts.Load() != 0 {
		t.Fatalf("scoped store without WaitForUnlock: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	joined := strings.Join(reports, "\n")
	if !strings.Contains(joined, "credentials: backend put locked") || strings.Contains(joined, "unlock asked") {
		t.Fatalf("locked write reported as %q", reports)
	}
	if r := h.StoreNamedAuthorized(owner, "", registration("hf"), namedPermit, WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeStored || store.prompts.Load() != 1 {
		t.Fatalf("person-started store: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	joined = strings.Join(reports, "\n")
	if !strings.Contains(joined, "credentials: store locked; unlock asked for "+owner.Program) || strings.Contains(joined, testSecret) {
		t.Fatalf("unlock reported as %q", reports)
	}
	stored, _ := store.memoryBackend.Get(h.state.Accounts[owner.Account]["hf"].Key)
	if string(stored) != testSecret {
		t.Fatal("stored bytes differ")
	}

	store.locked = true
	if got := h.Apply(ctx, use("hf", "huggingface.co"), permit("permitted")).Outcome; got != wire.ApplyOutcomeUnavailable {
		t.Fatalf("locked apply: %s", got)
	}
	if got := h.Check(ctx, use("hf", "huggingface.co"), permit("permitted")).Outcome; got != wire.ApplyOutcomeUnavailable && got != wire.ApplyOutcomeApplied {
		t.Fatalf("locked check: %s", got)
	}
	current := h.state.Accounts[owner.Account]["hf"].Revision
	if store.prompts.Load() != 1 {
		t.Fatalf("background calls prompted: %d", store.prompts.Load())
	}

	rotation := wire.Rotation{Name: "hf", Secret: []byte("hf_rotated_value")}
	if r := h.RotateNamedAuthorized(owner, current, rotation, namedPermit); r.Outcome != wire.RotateOutcomeUnavailable || store.prompts.Load() != 1 {
		t.Fatalf("rotate without WaitForUnlock: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	rotation.Secret = []byte("hf_rotated_value")
	r := h.RotateScoped(owner, current, rotation, scopedPermit(), WaitForUnlock(ctx, 0))
	if r.Outcome != wire.RotateOutcomeRotated || store.prompts.Load() != 2 {
		t.Fatalf("person-started rotate: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	if got := h.Apply(ctx, use("hf", "huggingface.co"), permit("permitted")); got.Outcome != wire.ApplyOutcomeApplied || got.Headers["Authorization"] != "Bearer hf_rotated_value" {
		t.Fatalf("apply after rotate: %s", got.Outcome)
	}

	// A revoke on a locked store answers unavailable and prompts nobody. The
	// revoke is recorded first (ruling 49.2): the name applies nothing, and
	// the revoke completes once the store unlocks.
	store.locked = true
	if rv := h.Revoke(owner, r.Revision, "hf"); rv.Outcome != wire.RevokeOutcomeUnavailable || store.prompts.Load() != 2 {
		t.Fatalf("locked revoke: %s prompts=%d", rv.Outcome, store.prompts.Load())
	}
	if got := h.Apply(ctx, use("hf", "huggingface.co"), permit("permitted")); got.Outcome != wire.ApplyOutcomeRevoked || got.Headers != nil {
		t.Fatalf("apply of a revoking credential: %s", got.Outcome)
	}
	store.locked = false
	if rv := h.Revoke(owner, r.Revision, "hf"); rv.Outcome != wire.RevokeOutcomeRevoked {
		t.Fatalf("revoke after unlock: %s", rv.Outcome)
	}
}

// TestRefusedStoreNeverPrompts: only an admitted, valid Store whose write
// found the store locked asks for the prompt. A denied caller, an invalid
// registration and a conflicting name answer without one.
func TestRefusedStoreNeverPrompts(t *testing.T) {
	store := &lockedStore{memoryBackend: newMemory(), answer: unlocks}
	h := open(t, Config{Backend: store})
	ctx := context.Background()
	h.Store(owner, "", registration("taken"))
	store.locked = true
	deny := func(bool) AuthorizationOutcome { return AuthorizationDenied }
	if r := h.StoreNamedAuthorized(owner, "", registration("hf"), deny, WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeForbidden {
		t.Fatalf("denied: %s", r.Outcome)
	}
	if r := h.StoreScoped(owner, "", registration("hf"), ScopedAuthorization{}, WaitForUnlock(ctx, 0)); r.Outcome == wire.StoreOutcomeStored {
		t.Fatalf("unadmitted scoped store: %s", r.Outcome)
	}
	bad := registration("bad name")
	if r := h.StoreNamedAuthorized(owner, "", bad, namedPermit, WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeInvalid {
		t.Fatalf("invalid: %s", r.Outcome)
	}
	if r := h.StoreNamedAuthorized(owner, "", registration("taken"), namedPermit, WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeConflict {
		t.Fatalf("conflict: %s", r.Outcome)
	}
	if r := h.RotateNamedAuthorized(owner, "stale", wire.Rotation{Name: "taken", Secret: []byte("x")}, deny, WaitForUnlock(ctx, 0)); r.Outcome != wire.RotateOutcomeForbidden {
		t.Fatalf("denied rotate: %s", r.Outcome)
	}
	if n := store.prompts.Load(); n != 0 {
		t.Fatalf("refused calls prompted %d times", n)
	}
}

// TestDismissedPromptKeepsStoreUnavailable: a dismissed prompt answers
// unavailable, keeps no record and clears the secret; the guard runs again
// on the retry after an unlock.
func TestDismissedPromptKeepsStoreUnavailable(t *testing.T) {
	store := &lockedStore{memoryBackend: newMemory(), answer: func(context.Context) error { return ErrLocked }}
	h := open(t, Config{Backend: store})
	store.locked = true
	reg := registration("hf")
	if r := h.StoreNamedAuthorized(owner, "", reg, namedPermit, WaitForUnlock(context.Background(), 0)); r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("dismissed: %s", r.Outcome)
	}
	if h.state.Accounts[owner.Account]["hf"] != nil || len(h.state.Garbage) != 0 || len(store.items) != 0 {
		t.Fatal("dismissed prompt left a record, garbage or item")
	}
	for _, b := range reg.Secret {
		if b != 0 {
			t.Fatal("secret not cleared")
		}
	}

	// The person unlocks, then a grant is revoked before the retry runs.
	store.answer = unlocks
	guards := 0
	revokedOnRetry := func(bool) AuthorizationOutcome {
		guards++
		if guards > 1 {
			return AuthorizationDenied
		}
		return Authorized
	}
	if r := h.StoreNamedAuthorized(owner, "", registration("hf"), revokedOnRetry, WaitForUnlock(context.Background(), 0)); r.Outcome != wire.StoreOutcomeForbidden || guards != 2 {
		t.Fatalf("retry skipped admission: %s guards=%d", r.Outcome, guards)
	}
}

// TestUnlockWaitKeepsReplyMargin: the holder waits for the prompt until a
// margin before the caller's deadline, so the reply still fits the call.
func TestUnlockWaitKeepsReplyMargin(t *testing.T) {
	var waited time.Duration
	store := &lockedStore{memoryBackend: newMemory(), answer: func(ctx context.Context) error {
		start := time.Now()
		<-ctx.Done()
		waited = time.Since(start)
		return ErrLocked
	}}
	h := open(t, Config{Backend: store})
	store.locked = true
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if r := h.StoreNamedAuthorized(owner, "", registration("hf"), namedPermit, WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("store: %s", r.Outcome)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond-unlockReplyMargin/2 || waited <= 0 {
		t.Fatalf("store took %v of a 1.5s budget", elapsed)
	}
}

// TestUnlockGateShowsOnePrompt: concurrent callers share one prompt; a caller
// whose ctx ends leaves the prompt showing; a dismissal starts a quiet period
// in which the program that asked opens no prompt.
func TestUnlockGateShowsOnePrompt(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	g := &unlockGate{now: func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }}
	release := make(chan error)
	var shown atomic.Int32
	prompt := func() error { shown.Add(1); return <-release }

	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := g.wait(short, "/a", prompt); !errors.Is(err, ErrLocked) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expired wait: %v", err)
	}
	results := make(chan error, 3)
	for _, program := range []string{"/a", "/b", "/c"} {
		go func() { results <- g.wait(context.Background(), program, prompt) }()
	}
	time.Sleep(50 * time.Millisecond)
	release <- nil
	for range 3 {
		if err := <-results; err != nil {
			t.Fatalf("joined wait: %v", err)
		}
	}
	if shown.Load() != 1 {
		t.Fatalf("prompts shown: %d", shown.Load())
	}

	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	answer := func(err error) error {
		go func() { results <- g.wait(context.Background(), "/a", prompt) }()
		release <- err
		return <-results
	}
	if err := answer(ErrLocked); !errors.Is(err, ErrLocked) {
		t.Fatalf("dismissed: %v", err)
	}
	if err := g.wait(context.Background(), "/a", prompt); !errors.Is(err, ErrLocked) || shown.Load() != 2 {
		t.Fatalf("quiet period prompted: %v shown=%d", err, shown.Load())
	}
	// A second dismissal in a row doubles the quiet period.
	advance(unlockQuietPeriod)
	if err := answer(ErrLocked); !errors.Is(err, ErrLocked) || shown.Load() != 3 {
		t.Fatalf("second dismissal: %v shown=%d", err, shown.Load())
	}
	advance(unlockQuietPeriod)
	if err := g.wait(context.Background(), "/a", prompt); !errors.Is(err, ErrLocked) || shown.Load() != 3 {
		t.Fatalf("doubled quiet period prompted: %v shown=%d", err, shown.Load())
	}
	advance(unlockQuietPeriod)
	if err := answer(nil); err != nil || shown.Load() != 4 {
		t.Fatalf("after quiet period: %v shown=%d", err, shown.Load())
	}
	// An unlock resets the backoff.
	if err := answer(ErrLocked); !errors.Is(err, ErrLocked) {
		t.Fatalf("dismissal after unlock: %v", err)
	}
	advance(unlockQuietPeriod)
	if err := answer(nil); err != nil || shown.Load() != 6 {
		t.Fatalf("backoff not reset: %v shown=%d", err, shown.Load())
	}
	var none *unlockGate
	if err := none.wait(context.Background(), "/a", prompt); !errors.Is(err, ErrLocked) || shown.Load() != 6 {
		t.Fatalf("store without a gate: %v", err)
	}
	for misses, want := range map[int]time.Duration{1: unlockQuietPeriod, 2: 2 * unlockQuietPeriod, 3: 4 * unlockQuietPeriod, 7: unlockQuietCeiling, 40: unlockQuietCeiling} {
		if got := quiet(misses); got != want {
			t.Fatalf("quiet(%d) = %v, want %v", misses, got, want)
		}
	}
}

// TestLateUnlockSkipsRetry: an unlock answered too close to the caller's
// deadline leaves the write for the repeated call, so no write commits after
// the caller stopped listening.
func TestLateUnlockSkipsRetry(t *testing.T) {
	store := &lockedStore{memoryBackend: newMemory(), answer: func(ctx context.Context) error {
		<-ctx.Done()
		time.Sleep(unlockReplyMargin * 3 / 4)
		return nil
	}}
	h := open(t, Config{Backend: store})
	store.locked = true
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	if r := h.StoreNamedAuthorized(owner, "", registration("hf"), namedPermit, WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("late unlock: %s", r.Outcome)
	}
	if store.isLocked() || len(store.items) != 0 || h.state.Accounts[owner.Account]["hf"] != nil {
		t.Fatal("late unlock wrote, or the store stayed locked")
	}
	if r := h.StoreNamedAuthorized(owner, "", registration("hf"), namedPermit, WaitForUnlock(context.Background(), 0)); r.Outcome != wire.StoreOutcomeStored || store.prompts.Load() != 1 {
		t.Fatalf("repeated store: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
}

// TestLoginKeychainUnlockHoldsItemCalls: while the login Keychain's unlock
// prompt shows, item calls read locked at once and none runs beside it.
func TestLoginKeychainUnlockHoldsItemCalls(t *testing.T) {
	status := atomic.Int32{}
	status.Store(osStatusInteractionNotAllowed)
	release := make(chan int32)
	k := &keychainUnlock{
		native: &sync.RWMutex{},
		gate:   &unlockGate{},
		status: func() int32 { return status.Load() },
		prompt: func() int32 {
			st := <-release
			if st == osStatusSuccess {
				status.Store(osStatusSuccess)
			}
			return st
		},
	}
	done := make(chan error, 1)
	go func() { done <- k.Unlock(context.Background(), "/a") }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if leave, err := k.enter(); err != nil {
			if !errors.Is(err, ErrLocked) {
				t.Fatalf("item call during prompt: %v", err)
			}
			break
		} else {
			leave()
		}
		if time.Now().After(deadline) {
			t.Fatal("prompt never held item calls")
		}
		time.Sleep(time.Millisecond)
	}
	release <- osStatusSuccess
	if err := <-done; err != nil {
		t.Fatalf("unlock: %v", err)
	}
	leave, err := k.enter()
	if err != nil {
		t.Fatalf("item call after unlock: %v", err)
	}
	leave()
	if err := k.Unlock(context.Background(), "/a"); err != nil {
		t.Fatalf("unlocked keychain: %v", err)
	}

	status.Store(-25291) // errSecNoSuchKeychain
	if err := k.Unlock(context.Background(), "/a"); errors.Is(err, ErrLocked) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing keychain prompted: %v", err)
	}
	if err := keychainLockedStatus("SecItemCopyMatching", osStatusInteractionNotAllowed); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked item status: %v", err)
	}
	if err := keychainLockedStatus("SecItemCopyMatching", -25293); errors.Is(err, ErrLocked) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("auth failure status: %v", err)
	}
}

// gatedStore is a memory store the OS holds locked, served through the
// production unlock gate. Each prompt blocks until the test sends the
// person's answer on answers: true unlocks, false dismisses.
type gatedStore struct {
	*memoryBackend
	mu      sync.Mutex
	locked  bool
	gate    *unlockGate
	prompts atomic.Int32
	answers chan bool
}

func newGatedStore() *gatedStore {
	return &gatedStore{memoryBackend: newMemory(), locked: true, gate: &unlockGate{}, answers: make(chan bool)}
}

func (g *gatedStore) isLocked() bool   { g.mu.Lock(); defer g.mu.Unlock(); return g.locked }
func (g *gatedStore) setLocked(v bool) { g.mu.Lock(); g.locked = v; g.mu.Unlock() }
func (g *gatedStore) Put(key string, secret []byte) error {
	if g.isLocked() {
		return ErrLocked
	}
	return g.memoryBackend.Put(key, secret)
}
func (g *gatedStore) Get(key string) ([]byte, error) {
	if g.isLocked() {
		return nil, ErrLocked
	}
	return g.memoryBackend.Get(key)
}
func (g *gatedStore) Unlock(ctx context.Context, program string) error {
	if !g.isLocked() {
		return nil
	}
	return g.gate.wait(ctx, program, func() error {
		g.prompts.Add(1)
		if !<-g.answers {
			return ErrLocked
		}
		g.setLocked(false)
		return nil
	})
}
func (g *gatedStore) unlockState(program string) lockedState { return g.gate.unlockState(program) }

// answerWhenShown sends the person's answer once a prompt shows.
func (g *gatedStore) answerWhenShown(t *testing.T, unlock bool) {
	t.Helper()
	select {
	case g.answers <- unlock:
	case <-time.After(10 * time.Second):
		t.Error("no prompt showed")
	}
}

// TestStoreWaitsForTheCallersUnlockWait: a Store given a 30 s wait on a
// locked store answers stored when the person unlocks after 3 s, beyond the
// call budget a zero wait keeps.
func TestStoreWaitsForTheCallersUnlockWait(t *testing.T) {
	store := newGatedStore()
	h := open(t, Config{Backend: store})
	go func() {
		time.Sleep(3 * time.Second)
		store.answers <- true
	}()
	start := time.Now()
	r := h.StoreNamedAuthorized(owner, "", registration("hf"), namedPermit, WaitForUnlock(context.Background(), 30*time.Second))
	if r.Outcome != wire.StoreOutcomeStored || store.prompts.Load() != 1 {
		t.Fatalf("store: %s prompts=%d", r.Outcome, store.prompts.Load())
	}
	if elapsed := time.Since(start); elapsed < 3*time.Second || elapsed > 10*time.Second {
		t.Fatalf("store answered after %v", elapsed)
	}

	// A short wait ends one second before its end, with the prompt showing.
	store.setLocked(true)
	start = time.Now()
	retry, state := h.unlock(owner, WaitForUnlock(context.Background(), 1500*time.Millisecond))
	if elapsed := time.Since(start); retry || !state.showing || state.retryAfter != 0 || elapsed > 1500*time.Millisecond-unlockReplyMargin/2 {
		t.Fatalf("short wait: retry=%v state=%+v after %v", retry, state, elapsed)
	}
	if got := h.lockedState(store, owner.Program); !got.showing {
		t.Fatalf("locked state while the prompt shows: %+v", got)
	}
	store.answerWhenShown(t, true)
	if w := WaitForUnlock(context.Background(), time.Hour); w.wait != unlockWaitCeiling {
		t.Fatalf("wait not cut to the ceiling: %v", w.wait)
	}
}

// TestUnlockBackoffIsPerProgram: one program's dismissed prompts back off
// that program alone; a second program still prompts, and an unlock ends
// every program's backoff.
func TestUnlockBackoffIsPerProgram(t *testing.T) {
	store := newGatedStore()
	h := open(t, Config{Backend: store})
	first, second, third := owner, owner, owner
	second.Program += "-second"
	third.Program += "-third"
	wait := func(caller wire.Subject, answer *bool) (bool, lockedState) {
		if answer != nil {
			go store.answerWhenShown(t, *answer)
		}
		return h.unlock(caller, WaitForUnlock(context.Background(), 10*time.Second))
	}
	dismiss, unlock := false, true

	if retry, state := wait(first, &dismiss); retry || state.showing || state.retryAfter <= unlockQuietPeriod-time.Second || state.retryAfter > unlockQuietPeriod {
		t.Fatalf("first dismissal: retry=%v state=%+v", retry, state)
	}
	if retry, state := wait(first, nil); retry || state.showing || state.retryAfter <= 0 || store.prompts.Load() != 1 {
		t.Fatalf("first program in its backoff: retry=%v state=%+v prompts=%d", retry, state, store.prompts.Load())
	}
	if got := h.lockedState(store, first.Program); got.showing || got.retryAfter <= 0 {
		t.Fatalf("first program's locked state: %+v", got)
	}
	if got := h.lockedState(store, second.Program); got.showing || got.retryAfter != 0 {
		t.Fatalf("second program's locked state: %+v", got)
	}
	if retry, state := wait(second, &dismiss); retry || state.retryAfter <= 0 || store.prompts.Load() != 2 {
		t.Fatalf("second program did not prompt: retry=%v state=%+v prompts=%d", retry, state, store.prompts.Load())
	}
	if retry, _ := wait(third, &unlock); !retry || store.prompts.Load() != 3 {
		t.Fatalf("third program's unlock: retry=%v prompts=%d", retry, store.prompts.Load())
	}
	store.setLocked(true)
	if retry, _ := wait(first, &unlock); !retry || store.prompts.Load() != 4 {
		t.Fatalf("unlock left the first program's backoff: retry=%v prompts=%d", retry, store.prompts.Load())
	}
}

// TestUnlockGateWaitsOnceForEachProgram: a program already waiting on the
// prompt gets the showing state at once for a second call, and other
// programs still join the one prompt.
func TestUnlockGateWaitsOnceForEachProgram(t *testing.T) {
	g := &unlockGate{}
	release := make(chan error)
	var shown atomic.Int32
	prompt := func() error { shown.Add(1); return <-release }
	results := make(chan error, 2)
	go func() { results <- g.wait(context.Background(), "/a", prompt) }()
	deadline := time.Now().Add(5 * time.Second)
	for g.unlockState("/a") == (lockedState{}) {
		if time.Now().After(deadline) {
			t.Fatal("prompt never showed")
		}
		time.Sleep(time.Millisecond)
	}
	for {
		g.mu.Lock()
		waiting := g.waiting["/a"]
		g.mu.Unlock()
		if waiting {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := g.wait(context.Background(), "/a", prompt); !errors.Is(err, ErrLocked) || !lockedStateOf(err).showing {
		t.Fatalf("second wait of one program: %v", err)
	}
	go func() { results <- g.wait(context.Background(), "/b", prompt) }()
	for joined := false; !joined; {
		g.mu.Lock()
		joined = g.pending != nil && g.pending.askers["/b"]
		g.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	release <- nil
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("joined wait: %v", err)
		}
	}
	if shown.Load() != 1 {
		t.Fatalf("prompts shown: %d", shown.Load())
	}
	// A prompt that fails for a reason other than a locked store starts no
	// backoff.
	if err := g.wait(context.Background(), "/a", func() error { return fmt.Errorf("%w: bus gone", ErrUnavailable) }); errors.Is(err, ErrLocked) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failed prompt read as locked: %v", err)
	}
	if state := g.unlockState("/a"); state != (lockedState{}) {
		t.Fatalf("failed prompt started a backoff: %+v", state)
	}
}

// TestUnlockBackoffForgetsTheEarliestProgram: with every remembered program
// inside its quiet period, a new program's miss forgets the program whose
// period ends first.
func TestUnlockBackoffForgetsTheEarliestProgram(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	g := &unlockGate{now: func() time.Time { return now }}
	g.mu.Lock()
	for i := range unlockBackoffEntries {
		g.miss(fmt.Sprintf("/p%d", i), now)
		g.miss(fmt.Sprintf("/p%d", i), now)
	}
	g.backoff["/p7"].until = now.Add(time.Second)
	g.miss("/new", now)
	_, forgotten := g.backoff["/p7"]
	held := g.backoff["/p8"]
	size := len(g.backoff)
	g.mu.Unlock()
	if forgotten || held == nil || held.misses != 2 || size != unlockBackoffEntries {
		t.Fatalf("forgotten=%v held=%+v size=%d", forgotten, held, size)
	}
}
