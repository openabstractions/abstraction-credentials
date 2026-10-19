package credentials

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// ErrLocked is a platform store the OS holds locked. It wraps ErrUnavailable,
// so every caller that reads unavailable keeps doing so. A Backend returns it
// from Put, Get and Delete on a locked store.
var ErrLocked = fmt.Errorf("%w: store locked", ErrUnavailable)

// Unlocker is a platform store the OS can unlock with its own prompt.
type Unlocker interface {
	// Unlock returns nil at once for an unlocked store. For a locked store it
	// asks the OS to show its unlock prompt for program's call, or joins the
	// prompt already showing, and waits for the person's answer until ctx ends.
	// program is the calling program's normalized path; the store keeps its
	// backoff per program (CONTRACT.md CRED-B4). The prompt stays on screen
	// after ctx ends, so a repeated call finds the store unlocked: Secret
	// Service dismisses it after two minutes, and the macOS dialog stays until
	// the person answers it, while Keychain item calls read ErrLocked. A
	// dismissed prompt, a prompt still showing when ctx ends, and a program in
	// its backoff return an error wrapping ErrLocked.
	Unlock(ctx context.Context, program string) error
}

// unlockPromptLifetime bounds how long one Secret Service unlock prompt stays
// on screen waiting for the person. unlockQuietPeriod is how long, after a
// prompt a program asked for ends without unlocking, that program opens no
// new prompt; it doubles with each further such prompt of the program, up to
// unlockQuietCeiling, and an unlock resets every program's period.
const (
	unlockPromptLifetime = 2 * time.Minute
	unlockQuietPeriod    = 30 * time.Second
	unlockQuietCeiling   = 30 * time.Minute
	// unlockReplyMargin is the part of the caller's wait kept for the write
	// and the reply after an unlock.
	unlockReplyMargin = time.Second
	// unlockWaitCeiling is the longest wait a caller may give, the Secret
	// Service prompt's lifetime.
	unlockWaitCeiling = unlockPromptLifetime
	// unlockBackoffEntries bounds the programs a gate remembers; entries
	// past their quiet period are dropped first.
	unlockBackoffEntries = 256
)

// UnlockWait lets an admitted Store or Rotate ask the OS to unlock a locked
// store and wait for the person's answer (CONTRACT.md CRED-B4). The zero
// UnlockWait never asks. Only the holder's receiving endpoint passes one for
// a Store or Rotate; Apply, Check, Read, Revoke, Metadata, the holder's own
// cleanup and every in-process caller never ask.
type UnlockWait struct {
	ctx  context.Context
	wait time.Duration
}

// UndatedUnlockWait is how long a Store or Rotate that names neither a
// deadline nor a wait waits for the person to unlock the store.
const UndatedUnlockWait = 5 * time.Second

// WaitForUnlock lets the call ask for the OS unlock prompt and wait for the
// answer until one second before the end of wait, or of ctx when wait is zero
// or ctx ends first. wait is 0..2 minutes; a longer wait is cut to 2 minutes.
func WaitForUnlock(ctx context.Context, wait time.Duration) UnlockWait {
	return UnlockWait{ctx: ctx, wait: min(max(wait, 0), unlockWaitCeiling)}
}

// unlockWaitOf picks the one optional UnlockWait of an exported mutation.
func unlockWaitOf(wait []UnlockWait) UnlockWait {
	if len(wait) == 1 {
		return wait[0]
	}
	return UnlockWait{}
}

// lockedState is the state a locked store answers a program with: whether
// the OS unlock prompt is showing, so the person can answer it, and the time
// left in the program's backoff. It carries no secret and no store path.
type lockedState struct {
	showing    bool
	retryAfter time.Duration
}

// lockedError is ErrLocked with the program's lockedState.
type lockedError struct {
	lockedState
	reason string
	// quiet is a call refused at once because its program is in its backoff.
	quiet bool
}

func (e *lockedError) Error() string { return "credentials: store locked: " + e.reason }
func (e *lockedError) Unwrap() error { return ErrLocked }

// lockedStateOf reads the lockedState an Unlock error carries. A store
// without one reads as no prompt showing and no backoff.
func lockedStateOf(err error) lockedState {
	var e *lockedError
	if errors.As(err, &e) {
		return e.lockedState
	}
	return lockedState{}
}

// unlockStatus is a store whose unlock gate reports a program's lockedState
// without asking for a prompt.
type unlockStatus interface {
	unlockState(program string) lockedState
}

// unlock asks the configured store to unlock for caller's admitted call w and
// reports whether the mutation should run once more, and otherwise the
// caller's lockedState. It runs outside the holder mutex. The report names
// the program that asked, so the person can tell which program raised an
// unexpected prompt.
func (h *Holder) unlock(caller wire.Subject, w UnlockWait) (bool, lockedState) {
	backend := h.store()
	if w.ctx == nil {
		return false, h.lockedState(backend, caller.Program)
	}
	u, ok := backend.(Unlocker)
	if !ok {
		return false, lockedState{}
	}
	ctx := w.ctx
	deadline, bounded := ctx.Deadline()
	if w.wait > 0 {
		if own := time.Now().Add(w.wait); !bounded || own.Before(deadline) {
			deadline, bounded = own, true
		}
	} else if !bounded {
		// A call with neither a deadline nor a wait waits the declared
		// undated unlock wait for the person.
		deadline, bounded = time.Now().Add(UndatedUnlockWait), true
	}
	if bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline.Add(-unlockReplyMargin))
		defer cancel()
	}
	err := u.Unlock(ctx, caller.Program)
	var quiet *lockedError
	if errors.As(err, &quiet) && quiet.quiet {
		h.report(fmt.Errorf("credentials: store locked; %s is in its unlock backoff", caller.Program))
	} else {
		h.report(fmt.Errorf("credentials: store locked; unlock asked for %s", caller.Program))
	}
	h.reportBackend("unlock", err)
	if err != nil {
		return false, lockedStateOf(err)
	}
	// A retry that cannot finish before the caller's deadline would commit a
	// write the caller never hears about. The prompt closed with the unlock.
	if bounded && time.Until(deadline) < unlockReplyMargin/2 {
		return false, lockedState{}
	}
	return true, lockedState{}
}

// lockedState is the lockedState of program on backend, for a call that
// found the store locked and asks for no prompt.
func (h *Holder) lockedState(backend Backend, program string) lockedState {
	if s, ok := backend.(unlockStatus); ok {
		return s.unlockState(program)
	}
	return lockedState{}
}

// unlockGate keeps at most one OS unlock prompt per store on screen. Callers
// that find a prompt showing wait on it, one call per program at a time. A
// prompt that ends without unlocking starts a backoff for each program that
// asked for it, in which that program opens no prompt; an unlock ends every
// program's backoff.
type unlockGate struct {
	mu      sync.Mutex
	pending *unlockAttempt
	backoff map[string]*unlockBackoff
	waiting map[string]bool
	now     func() time.Time
}

// unlockBackoff is one program's consecutive misses and the end of its
// quiet period.
type unlockBackoff struct {
	misses int
	until  time.Time
}

// quiet is the quiet period after misses consecutive prompts that ended
// without unlocking.
func quiet(misses int) time.Duration {
	d := unlockQuietPeriod
	for i := 1; i < misses && d < unlockQuietCeiling; i++ {
		d *= 2
	}
	return min(d, unlockQuietCeiling)
}

type unlockAttempt struct {
	done    chan struct{}
	err     error
	askers  map[string]bool
	settled time.Time
}

func (g *unlockGate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// remaining is program's backoff left at now. g.mu is held.
func (g *unlockGate) remaining(program string, now time.Time) time.Duration {
	if b := g.backoff[program]; b != nil && now.Before(b.until) {
		return b.until.Sub(now)
	}
	return 0
}

// unlockState reports program's lockedState without asking for a prompt.
func (g *unlockGate) unlockState(program string) lockedState {
	if g == nil {
		return lockedState{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return lockedState{showing: g.pending != nil, retryAfter: g.remaining(program, g.clock())}
}

// miss records a prompt program asked for that ended without unlocking.
// g.mu is held.
func (g *unlockGate) miss(program string, now time.Time) {
	if g.backoff == nil {
		g.backoff = map[string]*unlockBackoff{}
	}
	b := g.backoff[program]
	if b == nil {
		if len(g.backoff) >= unlockBackoffEntries {
			for p, old := range g.backoff {
				if !now.Before(old.until) {
					delete(g.backoff, p)
				}
			}
		}
		if len(g.backoff) >= unlockBackoffEntries {
			// Every remembered program is inside its quiet period; the one
			// whose period ends first is forgotten.
			first := ""
			for p, old := range g.backoff {
				if first == "" || old.until.Before(g.backoff[first].until) {
					first = p
				}
			}
			delete(g.backoff, first)
		}
		b = &unlockBackoff{}
		g.backoff[program] = b
	}
	b.misses++
	b.until = now.Add(quiet(b.misses))
}

// wait starts prompt for program, or joins the one running, and returns its
// answer, or an error wrapping ErrLocked once ctx ends first. prompt runs on
// its own goroutine, bounded by its own lifetime, and outlives ctx. A program
// inside its backoff opens no prompt, and a program already waiting on the
// prompt does not wait a second time.
func (g *unlockGate) wait(ctx context.Context, program string, prompt func() error) error {
	if g == nil {
		return &lockedError{reason: "no unlock prompt for this store"}
	}
	g.mu.Lock()
	now := g.clock()
	a := g.pending
	if a == nil {
		if left := g.remaining(program, now); left > 0 {
			g.mu.Unlock()
			return &lockedError{lockedState: lockedState{retryAfter: left}, reason: "unlock prompt recently dismissed", quiet: true}
		}
		a = &unlockAttempt{done: make(chan struct{}), askers: map[string]bool{}}
		g.pending = a
		go func() {
			err := prompt()
			g.mu.Lock()
			a.err = err
			g.pending = nil
			now := g.clock()
			a.settled = now
			// Only a prompt that ended without unlocking starts a backoff; a
			// bus or store failure leaves every program's backoff as it was.
			if errors.Is(err, ErrLocked) {
				for p := range a.askers {
					g.miss(p, now)
				}
			} else if err == nil {
				clear(g.backoff)
			}
			g.mu.Unlock()
			close(a.done)
		}()
	}
	a.askers[program] = true
	if g.waiting[program] {
		g.mu.Unlock()
		return &lockedError{lockedState: lockedState{showing: true}, reason: "unlock prompt showing"}
	}
	if g.waiting == nil {
		g.waiting = map[string]bool{}
	}
	g.waiting[program] = true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.waiting, program)
		g.mu.Unlock()
	}()
	select {
	case <-a.done:
		if a.err == nil || !errors.Is(a.err, ErrLocked) {
			return a.err
		}
		g.mu.Lock()
		left := g.remaining(program, g.clock())
		g.mu.Unlock()
		return &lockedError{lockedState: lockedState{retryAfter: left}, reason: a.err.Error()}
	case <-ctx.Done():
		return &lockedError{lockedState: lockedState{showing: true}, reason: "unlock prompt still showing"}
	}
}

// LockReporter is a platform store that reports whether the OS holds it
// locked now. A Backend implements it beside Unlocker.
type LockReporter interface {
	Locked() bool
}

// StoreAvailability is the configured store's availability for one calling
// program, for a call that answered unavailable (CRED-B4): whether the OS
// holds the store locked, whether its unlock prompt shows, and the program's
// remaining unlock backoff. It carries no secret, store path or error text.
type StoreAvailability struct {
	Locked       bool
	UnlockPrompt bool
	RetryAfter   time.Duration
}

// AvailabilityFor reads the configured store's availability for program from
// the store's lock state and its unlock gate. It asks for no prompt.
func (h *Holder) AvailabilityFor(program string) StoreAvailability {
	backend := h.store()
	state := h.lockedState(backend, program)
	locked := state.showing
	if r, ok := backend.(LockReporter); ok && !locked {
		locked = r.Locked()
	}
	return StoreAvailability{Locked: locked, UnlockPrompt: state.showing, RetryAfter: state.retryAfter}
}
