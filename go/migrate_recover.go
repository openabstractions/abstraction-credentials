package credentials

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// recoveringStore serves a platform store that could not be opened at start.
// Each call runs reopen again, within its caller's time and one call at a
// time, and serves the store reopen answers once it answers one. reopen opens
// only the store the state is bound to; nothing substitutes another store.
// Until then every call reads unavailable and writes nothing. Nothing tries
// without a call.
type recoveringStore struct {
	name string
	// reopen answers the store, and the release it holds while serving
	// it, or an error while the store is still out of reach.
	reopen func(ctx context.Context) (Backend, func(), error)
	// accepts reports whether a reopened store of that name may serve the
	// state: the store the start was bound to, and on Windows the DPAPI file
	// store another start migrated it to.
	accepts func(name string) bool
	report  func(error)
	cause   error
	// turn admits one attempt at a time.
	turn chan struct{}

	mu       sync.Mutex
	opened   Backend
	unlock   func()
	released bool
}

// recoverable answers backend, or a recoveringStore around reopen when the
// store backend stands for was out of reach.
func recoverable(backend Backend, accepts func(string) bool, reopen func(ctx context.Context) (Backend, func(), error), report func(error)) (Backend, func()) {
	u, ok := backend.(unreachable)
	if !ok {
		return backend, func() {}
	}
	if report == nil {
		report = func(error) {}
	}
	r := &recoveringStore{name: u.name, reopen: reopen, accepts: accepts, report: report, cause: u.cause, turn: make(chan struct{}, 1)}
	return r, r.release
}

// reachable answers backend unless it stands for a store out of reach.
func reachable(backend Backend) (Backend, error) {
	if u, ok := backend.(unreachable); ok {
		return nil, u.cause
	}
	return backend, nil
}

func (r *recoveringStore) Name() string {
	if b := r.current(); b != nil {
		return b.Name()
	}
	return r.name
}

func (r *recoveringStore) MaxSecretBytes() int {
	if b := r.current(); b != nil {
		return b.MaxSecretBytes()
	}
	return MaxSecretBytes
}

// boundStore is the stores a reopen may serve after a start that found start
// out of reach. A start that named a real store accepts only that store and
// the further ones listed. A start whose word is unknown, because it could not
// read which store the state is bound to, accepts the store the state's own
// record names once it can be read.
func boundStore(start, unknown string, further ...string) func(string) bool {
	if start == unknown {
		return func(string) bool { return true }
	}
	return func(name string) bool { return name == start || slices.Contains(further, name) }
}

func (r *recoveringStore) isReleased() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.released
}

func (r *recoveringStore) current() Backend {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.opened
}

func (r *recoveringStore) unavailable(cause error) error {
	return fmt.Errorf("%w: %v", ErrUnavailable, cause)
}

// open answers the store once reopen opened it, trying while ctx lasts.
func (r *recoveringStore) open(ctx context.Context) (Backend, error) {
	if b := r.current(); b != nil {
		return b, nil
	}
	if waitsForNothing(ctx) {
		select {
		case r.turn <- struct{}{}:
		default:
			return nil, r.unavailable(r.cause)
		}
	} else {
		select {
		case r.turn <- struct{}{}:
		case <-ctx.Done():
			return nil, r.unavailable(r.cause)
		}
	}
	defer func() { <-r.turn }()
	if b := r.current(); b != nil {
		return b, nil
	}
	if r.isReleased() {
		return nil, r.unavailable(errors.New("the store was released"))
	}
	backend, unlock, err := r.reopen(ctx)
	if err != nil {
		return nil, r.unavailable(err)
	}
	if !r.accepts(backend.Name()) {
		unlock()
		return nil, r.unavailable(fmt.Errorf("the state is bound to %s, and %s opened", r.name, backend.Name()))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		unlock()
		return nil, r.unavailable(errors.New("the store was released"))
	}
	r.opened, r.unlock = backend, unlock
	r.report(fmt.Errorf("credentials: the %s store is available again", backend.Name()))
	if d, ok := backend.(degradable); ok {
		if reason := d.degraded(); reason != "" {
			r.report(fmt.Errorf("credentials: backend %s", reason))
		}
	}
	return backend, nil
}

// release lets go of what the opened store holds; the store answers
// unavailable after it.
func (r *recoveringStore) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.released = true
	r.opened = nil
	if r.unlock != nil {
		r.unlock()
		r.unlock = nil
	}
}

// plain is the context of a call without a caller: it tries once and waits
// for nothing.
func plain() (context.Context, context.CancelFunc) {
	return withoutWaiting(context.Background())
}

type withoutWaitingKey struct{}

// withoutWaiting marks ctx for a reopen that tries once and waits for nothing.
func withoutWaiting(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	return context.WithValue(ctx, withoutWaitingKey{}, true), cancel
}

func waitsForNothing(ctx context.Context) bool {
	v, _ := ctx.Value(withoutWaitingKey{}).(bool)
	return v
}

// await opens the store while ctx lasts, so a caller with time waits here
// before it takes the holder's lock.
func (r *recoveringStore) await(ctx context.Context) {
	//unchecked: the call itself reads the same answer
	r.open(ctx)
}

// Unlock asks the opened store's own prompt; a store not yet opened reads
// unavailable.
func (r *recoveringStore) Unlock(ctx context.Context, program string) error {
	b, err := r.open(ctx)
	if err != nil {
		return err
	}
	if u, ok := b.(Unlocker); ok {
		return u.Unlock(ctx, program)
	}
	return nil
}

func (r *recoveringStore) unlockState(program string) lockedState {
	if s, ok := r.current().(unlockStatus); ok {
		return s.unlockState(program)
	}
	return lockedState{}
}

func (r *recoveringStore) Locked() bool {
	if l, ok := r.current().(LockReporter); ok {
		return l.Locked()
	}
	return false
}

func (r *recoveringStore) Put(key string, secret []byte) error {
	ctx, cancel := plain()
	defer cancel()
	return r.PutContext(ctx, key, secret)
}

func (r *recoveringStore) Get(key string) ([]byte, error) {
	ctx, cancel := plain()
	defer cancel()
	return r.GetContext(ctx, key)
}

func (r *recoveringStore) Delete(key string) error {
	ctx, cancel := plain()
	defer cancel()
	return r.DeleteContext(ctx, key)
}

func (r *recoveringStore) PutContext(ctx context.Context, key string, secret []byte) error {
	b, err := r.open(ctx)
	if err != nil {
		return err
	}
	if c, ok := b.(ContextBackend); ok {
		return c.PutContext(ctx, key, secret)
	}
	return b.Put(key, secret)
}

func (r *recoveringStore) GetContext(ctx context.Context, key string) ([]byte, error) {
	b, err := r.open(ctx)
	if err != nil {
		return nil, err
	}
	return backendGet(ctx, b, key)
}

func (r *recoveringStore) DeleteContext(ctx context.Context, key string) error {
	b, err := r.open(ctx)
	if err != nil {
		return err
	}
	if c, ok := b.(ContextBackend); ok {
		return c.DeleteContext(ctx, key)
	}
	return b.Delete(key)
}
