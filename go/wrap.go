package credentials

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// Key wrapping (CONTRACT.md CRED-W1; ruling 13 of 2026-11-24). The model
// host seals each persisted prompt-cache envelope with its own 32-byte data
// key and has the holder wrap that key under the account's wrapping key. The
// wrapping key is a runtime-internal record of kind KindWrapKey: Store refuses
// the kind as unsupported_kind, Check, Apply and Read never return it, and
// List shows its metadata. Revoking the record clears every envelope at once:
// each wrapped key then reads mismatch, and the next WrapKey creates a new
// wrapping key under a new name.
const (
	// KindWrapKey is the kind the account's wrapping key is held as.
	KindWrapKey = "openabstractions/wrap-key@1"
	// WrapContract is the contract the holder's key wrapping is served on.
	WrapContract = "abstraction.credentials/wrap@1"
	// WrapKeyBytes is the size of a data key and of the wrapping key.
	WrapKeyBytes = 32
	// MaxWrapScopeBytes and MaxWrapAADBytes bound a call's scope and
	// associated data.
	MaxWrapScopeBytes = 256
	MaxWrapAADBytes   = 1024
	// wrapKeyPrefix starts every wrapping key's record name; a random
	// suffix follows, so a new key never waits for a revoked one's tombstone.
	wrapKeyPrefix = "openabstractions.wrap-key."
	// wrapVersion is the first byte of every wrapped key.
	wrapVersion = 1
)

// wrappedBytes is a wrapped key's size: version, GCM nonce, sealed key and tag.
const wrappedBytes = 1 + 12 + WrapKeyBytes + 16

// WrapKey wraps key, a 32-byte data key, for scope with aad bound to it,
// under caller's account wrapping key, creating that key on first use. The
// receiving boundary designated caller before this call. key is not kept.
func (h *Holder) WrapKey(caller wire.Subject, scope string, key, aad []byte) wire.WrapKeyResult {
	if !validSubject(caller) || !validWrapScope(scope) || len(key) != WrapKeyBytes || len(aad) > MaxWrapAADBytes {
		return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeInvalid}
	}
	master, outcome := h.wrapKey(caller, true)
	if outcome != "" {
		return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeUnavailable}
	}
	defer clear(master)
	aead, err := wrapAEAD(master)
	if err != nil {
		h.report(err)
		return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeUnavailable}
	}
	out := make([]byte, 1+aead.NonceSize(), wrappedBytes)
	out[0] = wrapVersion
	if _, err := rand.Read(out[1:]); err != nil {
		h.report(err)
		return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeUnavailable}
	}
	out = aead.Seal(out, out[1:], key, wrapAssociated(scope, aad))
	return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeWrapped, Wrapped: out}
}

// UnwrapKey returns the data key WrapKey wrapped for scope and aad under
// caller's current wrapping key, or mismatch: another scope or aad, a
// damaged wrapped key, or a wrapping key revoked, lost or replaced since.
func (h *Holder) UnwrapKey(caller wire.Subject, scope string, wrapped, aad []byte) wire.UnwrapKeyResult {
	if !validSubject(caller) || !validWrapScope(scope) || len(wrapped) < 1 || len(wrapped) > 128 || len(aad) > MaxWrapAADBytes {
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeInvalid}
	}
	if len(wrapped) != wrappedBytes || wrapped[0] != wrapVersion {
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeMismatch}
	}
	master, outcome := h.wrapKey(caller, false)
	switch outcome {
	case "":
	case "absent":
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeMismatch}
	default:
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeUnavailable}
	}
	defer clear(master)
	aead, err := wrapAEAD(master)
	if err != nil {
		h.report(err)
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeUnavailable}
	}
	nonce := wrapped[1 : 1+aead.NonceSize()]
	key, err := aead.Open(nil, nonce, wrapped[1+aead.NonceSize():], wrapAssociated(scope, aad))
	if err != nil {
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeMismatch}
	}
	return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeUnwrapped, Key: key}
}

func validWrapScope(scope string) bool {
	if scope == "" || len(scope) > MaxWrapScopeBytes {
		return false
	}
	for _, c := range []byte(scope) {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func wrapAEAD(master []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// wrapAssociated binds a wrapped key to its kind, scope and aad, each
// length-prefixed so no two pairs share an encoding.
func wrapAssociated(scope string, aad []byte) []byte {
	out := make([]byte, 0, len(KindWrapKey)+8+len(scope)+len(aad))
	out = append(out, KindWrapKey...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(scope)))
	out = append(out, scope...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(aad)))
	return append(out, aad...)
}

// wrapKey reads caller's account wrapping key. outcome is "" with the key,
// "absent" when the account holds no active wrapping key and create is
// false, and "unavailable" when the store cannot be read or written. With
// create, an account without an active key gets a new one.
func (h *Holder) wrapKey(caller wire.Subject, create bool) ([]byte, string) {
	for attempt := 0; attempt < 2; attempt++ {
		h.mu.Lock()
		if h.sweep(caller.Account) != nil {
			h.mu.Unlock()
			return nil, "unavailable"
		}
		r := h.activeWrapKey(caller.Account)
		backend := h.store()
		var key, revision, name string
		if r != nil {
			key, revision, name = r.Key, r.Revision, r.Name
		}
		h.mu.Unlock()
		if backend == nil {
			return nil, "unavailable"
		}
		if r == nil {
			if !create {
				return nil, "absent"
			}
			if outcome := h.createWrapKey(caller); outcome != "" {
				return nil, outcome
			}
			continue
		}
		held, err := backend.Get(key)
		if errors.Is(err, ErrNotFound) {
			// The bytes left the platform store: the record reads lost, and
			// the next WrapKey makes a new key.
			h.mu.Lock()
			if current := h.state.Accounts[caller.Account][name]; current != nil && current.Revision == revision && current.State == "active" {
				if err := h.saveLost(caller.Account, current); err != nil {
					h.mu.Unlock()
					return nil, "unavailable"
				}
			}
			h.mu.Unlock()
			if !create {
				return nil, "absent"
			}
			continue
		}
		if err != nil {
			h.reportBackend("wrap_get", err)
			return nil, "unavailable"
		}
		defer clear(held)
		master := make([]byte, WrapKeyBytes)
		if n, err := hex.Decode(master, held); err != nil || n != WrapKeyBytes || len(held) != 2*WrapKeyBytes {
			clear(master)
			h.report(errors.New("credentials: the account's wrapping key is not 32 bytes of hex"))
			return nil, "unavailable"
		}
		return master, ""
	}
	return nil, "unavailable"
}

// activeWrapKey is account's newest active wrapping key record, or nil.
// h.mu is held.
func (h *Holder) activeWrapKey(account string) *record {
	var newest *record
	for _, r := range h.state.Accounts[account] {
		if r.Kind != KindWrapKey || publicState(r) != wire.StateActive {
			continue
		}
		if newest == nil || r.Registered.After(newest.Registered) {
			newest = r
		}
	}
	return newest
}

// createWrapKey registers a new random wrapping key for caller's account.
// A conflict on the random name cannot happen in practice and reads as a
// retry by the caller.
func (h *Holder) createWrapKey(caller wire.Subject) string {
	master := make([]byte, WrapKeyBytes)
	defer clear(master)
	suffix := make([]byte, 8)
	if _, err := rand.Read(master); err != nil {
		h.report(err)
		return "unavailable"
	}
	if _, err := rand.Read(suffix); err != nil {
		h.report(err)
		return "unavailable"
	}
	secret := make([]byte, hex.EncodedLen(len(master)))
	hex.Encode(secret, master)
	result := h.register(caller, "", wire.Registration{Name: wrapKeyPrefix + hex.EncodeToString(suffix), Kind: KindWrapKey,
		Scope: wire.Scope{Targets: []string{"localhost"}, Consumers: []string{WrapContract}}, Secret: secret}, true, nil, false, UnlockWait{})
	switch result.Outcome {
	case wire.StoreOutcomeStored, wire.StoreOutcomeConflict:
		return ""
	}
	return "unavailable"
}

// wrapKeyRotation refuses a Rotate of a wrapping key: its bytes are made
// only by createWrapKey. Revoke stays open, and clears every envelope.
func wrapKeyRotation(r *record) bool { return r != nil && r.Kind == KindWrapKey }

