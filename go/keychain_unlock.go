package credentials

import (
	"context"
	"fmt"
	"sync"
)

// keychainUnlock serves the unlock prompt of the macOS login Keychain. Item
// calls run under native.RLock through enter. The prompt holds native.Lock
// while it shows, because a receiver that disabled Security UI allows it for
// the prompt alone: no item call runs while the process allows Security UI,
// and an item call made while the prompt shows reads ErrLocked at once. The
// Security UI setting is process-wide, so every login-Keychain backend of a
// process shares one native lock and one gate. The logic is platform-neutral
// so it is tested everywhere; the native calls are the two functions.
type keychainUnlock struct {
	native *sync.RWMutex
	gate   *unlockGate
	// status is the Keychain's readiness: success when unlocked,
	// errSecInteractionNotAllowed when locked.
	status func() int32
	// prompt shows the system's unlock prompt and returns the person's answer.
	// The system dialog has no programmatic dismissal; it returns when the
	// person answers.
	prompt func() int32
}

// enter admits one item call and returns its release.
func (k *keychainUnlock) enter() (func(), error) {
	if !k.native.TryRLock() {
		return nil, fmt.Errorf("%w: unlock prompt showing", ErrLocked)
	}
	return k.native.RUnlock, nil
}

// Unlock returns nil for an unlocked Keychain. A locked one shows the system's
// unlock prompt, or joins the one showing, and waits for the person until ctx
// ends (Unlocker). The dialog stays until the person answers it.
func (k *keychainUnlock) Unlock(ctx context.Context, program string) error {
	leave, err := k.enter()
	if err != nil {
		return k.gate.wait(ctx, program, k.show)
	}
	st := k.status()
	leave()
	if st == osStatusSuccess {
		return nil
	}
	if st != osStatusInteractionNotAllowed {
		return osStatusError("SecKeychainGetStatus", st)
	}
	return k.gate.wait(ctx, program, k.show)
}

// unlockState reports program's lockedState without asking for a prompt.
func (k *keychainUnlock) unlockState(program string) lockedState {
	return k.gate.unlockState(program)
}

// locked reports whether the Keychain is locked now. An unlock prompt that
// shows holds the native lock, and the Keychain is locked while it shows.
func (k *keychainUnlock) locked() bool {
	leave, err := k.enter()
	if err != nil {
		return true
	}
	defer leave()
	return k.status() == osStatusInteractionNotAllowed
}

func (k *keychainUnlock) show() error {
	k.native.Lock()
	defer k.native.Unlock()
	if st := k.prompt(); st != osStatusSuccess {
		return fmt.Errorf("%w: SecKeychainUnlock: OSStatus %d", ErrLocked, st)
	}
	return nil
}

// keychainLockedStatus is osStatusError, reading a locked Keychain's
// errSecInteractionNotAllowed as ErrLocked.
func keychainLockedStatus(op string, st int32) error {
	if st == osStatusInteractionNotAllowed {
		return fmt.Errorf("%w: %s: OSStatus %d", ErrLocked, op, st)
	}
	return osStatusError(op, st)
}
