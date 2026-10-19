package credentials

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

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
	masters, outcome := h.wrapKeys(caller, true)
	if outcome != "" {
		return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeUnavailable}
	}
	defer clearAll(masters)
	master := masters[0]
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
// any active wrapping key of caller's account, or mismatch: another scope
// or aad, a damaged wrapped key, or a wrapping key revoked or lost since.
func (h *Holder) UnwrapKey(caller wire.Subject, scope string, wrapped, aad []byte) wire.UnwrapKeyResult {
	if !validSubject(caller) || !validWrapScope(scope) || len(wrapped) < 1 || len(wrapped) > 128 || len(aad) > MaxWrapAADBytes {
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeInvalid}
	}
	if len(wrapped) != wrappedBytes || wrapped[0] != wrapVersion {
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeMismatch}
	}
	masters, outcome := h.wrapKeys(caller, false)
	switch outcome {
	case "":
	case "absent":
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeMismatch}
	default:
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeUnavailable}
	}
	defer clearAll(masters)
	// A wrapped key names no wrapping key: each active key of the account
	// is tried, the one WrapKey uses first.
	for _, master := range masters {
		aead, err := wrapAEAD(master)
		if err != nil {
			h.report(err)
			return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeUnavailable}
		}
		nonce := wrapped[1 : 1+aead.NonceSize()]
		if key, err := aead.Open(nil, nonce, wrapped[1+aead.NonceSize():], wrapAssociated(scope, aad)); err == nil {
			return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeUnwrapped, Key: key}
		}
	}
	return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeMismatch}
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

// wrapKeys reads caller's account wrapping keys, the one WrapKey uses
// first. outcome is "" with at least one key, "absent" when the account
// holds no active wrapping key and create is false, and "unavailable" when
// the store cannot be read or written. With create, an account without an
// active key gets one: one creation per account runs in this holder, and
// every other caller waits for it and then reads the key that stands.
func (h *Holder) wrapKeys(caller wire.Subject, create bool) ([][]byte, string) {
	for attempt := 0; attempt < 3; attempt++ {
		h.mu.Lock()
		if h.sweep(caller.Account) != nil {
			h.mu.Unlock()
			return nil, "unavailable"
		}
		records := h.activeWrapKeys(caller.Account)
		backend := h.store()
		if backend == nil {
			h.mu.Unlock()
			return nil, "unavailable"
		}
		if len(records) == 0 {
			if !create {
				h.mu.Unlock()
				return nil, "absent"
			}
			if creating := h.wrapCreating[caller.Account]; creating != nil {
				h.mu.Unlock()
				<-creating
				continue
			}
			creating := make(chan struct{})
			if h.wrapCreating == nil {
				h.wrapCreating = map[string]chan struct{}{}
			}
			h.wrapCreating[caller.Account] = creating
			h.mu.Unlock()
			outcome := func() string {
				// The creation ends for the waiters however createWrapKey
				// returns, a recovered panic included.
				defer func() {
					h.mu.Lock()
					delete(h.wrapCreating, caller.Account)
					close(creating)
					h.mu.Unlock()
				}()
				return h.createWrapKey(caller)
			}()
			if outcome != "" {
				return nil, outcome
			}
			continue
		}
		if create {
			// WrapKey uses the first key only; an unreadable later key
			// never stops it.
			records = records[:1]
		}
		type held struct{ key, revision, name string }
		keys := make([]held, len(records))
		for i, r := range records {
			keys[i] = held{r.Key, r.Revision, r.Name}
		}
		h.mu.Unlock()
		var masters [][]byte
		lost := false
		for _, k := range keys {
			bytes, err := backend.Get(k.key)
			if errors.Is(err, ErrNotFound) {
				// The bytes left the platform store: the record reads lost.
				h.mu.Lock()
				if current := h.state.Accounts[caller.Account][k.name]; current != nil && current.Revision == k.revision && current.State == "active" {
					if err := h.saveLost(caller.Account, current); err != nil {
						h.mu.Unlock()
						clearAll(masters)
						return nil, "unavailable"
					}
				}
				h.mu.Unlock()
				lost = true
				continue
			}
			if err != nil {
				h.reportBackend("wrap_get", err)
				clearAll(masters)
				return nil, "unavailable"
			}
			master := make([]byte, WrapKeyBytes)
			n, err := hex.Decode(master, bytes)
			wellFormed := err == nil && n == WrapKeyBytes && len(bytes) == 2*WrapKeyBytes
			clear(bytes)
			if !wellFormed {
				clear(master)
				clearAll(masters)
				h.report(errors.New("credentials: the account's wrapping key is not 32 bytes of hex"))
				return nil, "unavailable"
			}
			masters = append(masters, master)
		}
		if lost {
			// WrapKey uses the key that stands after the lost ones are marked.
			clearAll(masters)
			if !create {
				if attempt < 2 {
					continue
				}
				return nil, "absent"
			}
			continue
		}
		return masters, ""
	}
	return nil, "unavailable"
}

func clearAll(keys [][]byte) {
	for _, k := range keys {
		clear(k)
	}
}

// activeWrapKeys are account's active wrapping key records, the first
// registered first. Every holder over the same state takes the same first
// key, whichever registered a second one. h.mu is held.
func (h *Holder) activeWrapKeys(account string) []*record {
	var active []*record
	for _, r := range h.state.Accounts[account] {
		if r.Kind == KindWrapKey && publicState(r) == wire.StateActive {
			active = append(active, r)
		}
	}
	slices.SortFunc(active, func(a, b *record) int {
		if c := a.Registered.Compare(b.Registered); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return active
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
