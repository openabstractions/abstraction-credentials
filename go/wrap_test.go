package credentials

import (
	"bytes"
	"crypto/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

const testWrapScope = "abstraction.storage/input:text"

func dataKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, WrapKeyBytes)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func activeWrapKeyCount(h *Holder, account string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.activeWrapKeys(account))
}

// wrapConcurrently wraps one data key per caller at once and checks that
// every wrapped key opens again.
func wrapConcurrently(t *testing.T, h *Holder, callers int) {
	t.Helper()
	keys := make([][]byte, callers)
	wrapped := make([][]byte, callers)
	for i := range keys {
		keys[i] = dataKey(t)
	}
	start := make(chan struct{})
	var done sync.WaitGroup
	for i := range callers {
		done.Add(1)
		go func() {
			defer done.Done()
			<-start
			r := h.WrapKey(owner, testWrapScope, keys[i], []byte("aad"))
			if r.Outcome == wire.WrapKeyOutcomeWrapped {
				wrapped[i] = r.Wrapped
			}
		}()
	}
	close(start)
	done.Wait()
	for i := range callers {
		if wrapped[i] == nil {
			t.Fatalf("caller %d: WrapKey did not wrap", i)
		}
		r := h.UnwrapKey(owner, testWrapScope, wrapped[i], []byte("aad"))
		if r.Outcome != wire.UnwrapKeyOutcomeUnwrapped || !bytes.Equal(r.Key, keys[i]) {
			t.Fatalf("caller %d: a key wrapped by a concurrent first WrapKey reads %v", i, r.Outcome)
		}
	}
}

// The first WrapKey calls of an account, made at once, create one wrapping
// key, and every key they wrap opens again.
func TestConcurrentFirstWrapKeysShareOneWrappingKey(t *testing.T) {
	h := open(t, Config{Backend: newMemory()})
	wrapConcurrently(t, h, 16)
	if n := activeWrapKeyCount(h, owner.Account); n != 1 {
		t.Fatalf("concurrent first WrapKey calls left %d active wrapping keys", n)
	}
}

// gatedBackend holds the first wrapping key's Put until gate closes and
// fails it when fail is set.
type gatedBackend struct {
	*memoryBackend
	gate    chan struct{}
	entered chan struct{}
	fail    atomic.Bool
	panics  atomic.Bool
	once    sync.Once
}

func (g *gatedBackend) Put(key string, secret []byte) error {
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.entered)
		<-g.gate
		if g.panics.Load() {
			panic("backend put")
		}
		if g.fail.Load() {
			return ErrUnavailable
		}
	}
	return g.memoryBackend.Put(key, secret)
}

// A first caller whose creation fails ends its own call only: the callers
// waiting for that creation create the key and every key they wrap opens.
func TestWaitersOfAFailedWrappingKeyCreationGoOn(t *testing.T) {
	backend := &gatedBackend{memoryBackend: newMemory(), gate: make(chan struct{}), entered: make(chan struct{})}
	backend.fail.Store(true)
	h := open(t, Config{Backend: backend})
	first := make(chan wire.WrapKeyResult, 1)
	go func() { first <- h.WrapKey(owner, testWrapScope, dataKey(t), nil) }()
	<-backend.entered
	results := make(chan bool, 4)
	for range 4 {
		go func() {
			key := dataKey(t)
			r := h.WrapKey(owner, testWrapScope, key, nil)
			opened := r.Outcome == wire.WrapKeyOutcomeWrapped
			if opened {
				u := h.UnwrapKey(owner, testWrapScope, r.Wrapped, nil)
				opened = u.Outcome == wire.UnwrapKeyOutcomeUnwrapped && bytes.Equal(u.Key, key)
			}
			results <- opened
		}()
	}
	close(backend.gate)
	if r := <-first; r.Outcome != wire.WrapKeyOutcomeUnavailable {
		t.Fatalf("the failed creation answered %v", r.Outcome)
	}
	for range 4 {
		if !<-results {
			t.Fatal("a caller waiting for a failed creation did not wrap a key that opens")
		}
	}
	if n := activeWrapKeyCount(h, owner.Account); n != 1 {
		t.Fatalf("%d active wrapping keys after the waiters went on", n)
	}
}

// An account that holds two active wrapping keys, as concurrent first
// WrapKey calls of earlier releases could leave, opens keys wrapped under
// either; WrapKey uses the first registered.
func TestEveryActiveWrappingKeyOpensItsWrappedKeys(t *testing.T) {
	c := &clock{time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	h := open(t, Config{Backend: newMemory(), Now: c.Now})
	underFirst := dataKey(t)
	r := h.WrapKey(owner, testWrapScope, underFirst, nil)
	if r.Outcome != wire.WrapKeyOutcomeWrapped {
		t.Fatal(r.Outcome)
	}
	wrappedFirst := r.Wrapped
	c.now = c.now.Add(time.Second)
	if outcome := h.createWrapKey(owner); outcome != "" {
		t.Fatal(outcome)
	}
	masters, outcome := h.wrapKeys(owner, false)
	if outcome != "" || len(masters) != 2 {
		t.Fatalf("two active keys read as %d (%s)", len(masters), outcome)
	}
	defer clearAll(masters)
	// A key wrapped under the second, as an earlier release that took the
	// newest key wrapped it.
	underSecond := dataKey(t)
	aead, err := wrapAEAD(masters[1])
	if err != nil {
		t.Fatal(err)
	}
	wrappedSecond := make([]byte, 1+aead.NonceSize(), wrappedBytes)
	wrappedSecond[0] = wrapVersion
	if _, err := rand.Read(wrappedSecond[1:]); err != nil {
		t.Fatal(err)
	}
	wrappedSecond = aead.Seal(wrappedSecond, wrappedSecond[1:], underSecond, wrapAssociated(testWrapScope, nil))
	for _, c := range []struct {
		wrapped, key []byte
	}{{wrappedFirst, underFirst}, {wrappedSecond, underSecond}} {
		u := h.UnwrapKey(owner, testWrapScope, c.wrapped, nil)
		if u.Outcome != wire.UnwrapKeyOutcomeUnwrapped || !bytes.Equal(u.Key, c.key) {
			t.Fatalf("a key wrapped under one of two active wrapping keys reads %v", u.Outcome)
		}
	}
	again := dataKey(t)
	r = h.WrapKey(owner, testWrapScope, again, nil)
	first, err := wrapAEAD(masters[0])
	if err != nil {
		t.Fatal(err)
	}
	nonce := r.Wrapped[1 : 1+first.NonceSize()]
	if opened, err := first.Open(nil, nonce, r.Wrapped[1+first.NonceSize():], wrapAssociated(testWrapScope, nil)); err != nil || !bytes.Equal(opened, again) {
		t.Fatal("WrapKey did not use the first registered wrapping key")
	}
}

// A creation that panics, recovered by its caller, still ends for every
// later caller: the next WrapKey creates the key and wraps a key that opens.
func TestAPanickedWrappingKeyCreationLeavesNoWait(t *testing.T) {
	backend := &gatedBackend{memoryBackend: newMemory(), gate: make(chan struct{}), entered: make(chan struct{})}
	backend.panics.Store(true)
	close(backend.gate)
	h := open(t, Config{Backend: backend})
	func() {
		defer func() { _ = recover() }()
		h.WrapKey(owner, testWrapScope, dataKey(t), nil)
	}()
	key := dataKey(t)
	r := h.WrapKey(owner, testWrapScope, key, nil)
	if r.Outcome != wire.WrapKeyOutcomeWrapped {
		t.Fatalf("WrapKey after a panicked creation: %v", r.Outcome)
	}
	if u := h.UnwrapKey(owner, testWrapScope, r.Wrapped, nil); u.Outcome != wire.UnwrapKeyOutcomeUnwrapped || !bytes.Equal(u.Key, key) {
		t.Fatalf("the key wrapped after a panicked creation reads %v", u.Outcome)
	}
}
