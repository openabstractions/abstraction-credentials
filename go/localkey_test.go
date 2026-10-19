package credentials

import (
	"context"
	"errors"
	"testing"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

func localKey(name, key string) wire.Registration {
	return wire.Registration{Name: name, Kind: KindLocalKey, Scope: wire.Scope{Targets: []string{"localhost"}, Consumers: []string{"abstraction.inference/chat@1"}}, Secret: []byte(key)}
}

// A local key is registered only in process, verified in constant time, never
// applied as a header, and refused once revoked or lost.
func TestLocalKeysAreVerifiedAndNeverApplied(t *testing.T) {
	store := newMemory()
	h := open(t, Config{Backend: store})
	const key = "oalk_0123456789abcdef_SECRET"
	if r := h.Store(owner, "", localKey("local-key.a", key)); r.Outcome != wire.StoreOutcomeUnsupportedKind {
		t.Fatalf("holder@1 Store of a local key: %s", r.Outcome)
	}
	if r := h.StoreLocalKey(owner, registration("local-key.b")); r.Outcome != wire.StoreOutcomeInvalid {
		t.Fatalf("StoreLocalKey of a bearer kind: %s", r.Outcome)
	}
	stored := h.StoreLocalKey(owner, localKey("local-key.a", key))
	if stored.Outcome != wire.StoreOutcomeStored || stored.Current.Kind != KindLocalKey {
		t.Fatalf("StoreLocalKey: %+v", stored)
	}
	for _, c := range []struct{ presented, want string }{{key, "verified"}, {key + "x", "mismatch"}, {"oalk_other", "mismatch"}} {
		if got := h.VerifyLocalKey(owner.Account, "local-key.a", []byte(c.presented)); got != c.want {
			t.Fatalf("verify %q: %s, want %s", c.presented, got, c.want)
		}
	}
	if got := h.VerifyLocalKey("S-1-5-21-other", "local-key.a", []byte(key)); got != "unknown" {
		t.Fatalf("another account: %s", got)
	}
	if got := h.VerifyLocalKey(owner.Account, "local-key.none", []byte(key)); got != "unknown" {
		t.Fatalf("an absent name: %s", got)
	}
	decided := false
	apply := h.Apply(context.Background(), wire.Use{Subject: owner, Consumer: "abstraction.inference/chat@1", Name: "local-key.a", Target: "localhost"},
		func(context.Context, wire.Subject, string, string) (string, error) {
			decided = true
			return "permitted", nil
		})
	if apply.Outcome != wire.ApplyOutcomeUnsupportedKind || apply.Headers != nil || decided {
		t.Fatalf("Apply of a local key: %+v decided=%v", apply, decided)
	}
	store.down = true
	if got := h.VerifyLocalKey(owner.Account, "local-key.a", []byte(key)); got != "unavailable" {
		t.Fatalf("store down: %s", got)
	}
	store.down = false
	if r := h.Revoke(owner, stored.Revision, "local-key.a"); r.Outcome != wire.RevokeOutcomeRevoked {
		t.Fatalf("revoke: %s", r.Outcome)
	}
	if got := h.VerifyLocalKey(owner.Account, "local-key.a", []byte(key)); got != "revoked" {
		t.Fatalf("after revoke: %s", got)
	}
	lost := h.StoreLocalKey(owner, localKey("local-key.c", key))
	store.mu.Lock()
	clear(store.items)
	store.mu.Unlock()
	if got := h.VerifyLocalKey(owner.Account, "local-key.c", []byte(key)); got != "lost" || lost.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store lost the item: %s", got)
	}
}

// OnLocalKeyChange: a function added before a local key's Revoke has run,
// reading the key revoked, when Revoke returns. Its error reads unavailable
// while the revoke stays committed. A bearer credential's revoke calls
// nothing, a rotated local key calls it as well, and a read that finds a
// recorded local key gone calls it on its own goroutine.
func TestALocalKeyChangeReachesItsFunctionsBeforeTheMethodReturns(t *testing.T) {
	store := newMemory()
	h := open(t, Config{Backend: store})
	const key = "oalk_0123456789abcdef_SECRET"
	read := make(chan string, 8)
	var failure error
	remove := h.OnLocalKeyChange(func() error {
		read <- h.VerifyLocalKey(owner.Account, "local-key.a", []byte(key))
		return failure
	})
	h.OnLocalKeyChange(nil)
	bearer := h.Store(owner, "", registration("bearer.a"))
	if r := h.Revoke(owner, bearer.Revision, "bearer.a"); r.Outcome != wire.RevokeOutcomeRevoked || len(read) != 0 {
		t.Fatalf("a bearer credential's revoke: %s, %d calls", r.Outcome, len(read))
	}
	stored := h.StoreLocalKey(owner, localKey("local-key.a", key))
	if len(read) != 0 {
		t.Fatal("storing a new local key called OnLocalKeyChange")
	}
	rotated := h.Rotate(owner, stored.Revision, wire.Rotation{Name: "local-key.a", Secret: []byte(key)})
	if rotated.Outcome != wire.RotateOutcomeRotated || len(read) != 1 {
		t.Fatalf("rotate: %s, %d calls", rotated.Outcome, len(read))
	}
	<-read
	failure = errors.New("a session did not close")
	if r := h.Revoke(owner, rotated.Revision, "local-key.a"); r.Outcome != wire.RevokeOutcomeUnavailable {
		t.Fatalf("a revoke whose function failed read %s", r.Outcome)
	}
	select {
	case got := <-read:
		if got != "revoked" {
			t.Fatalf("the function read the key %s while Revoke ran", got)
		}
	default:
		t.Fatal("Revoke returned before its function ran")
	}
	if got := h.VerifyLocalKey(owner.Account, "local-key.a", []byte(key)); got != "revoked" {
		t.Fatalf("the failed function undid the revoke: %s", got)
	}
	failure = nil
	h.StoreLocalKey(owner, localKey("local-key.c", key))
	store.mu.Lock()
	clear(store.items)
	store.mu.Unlock()
	if got := h.VerifyLocalKey(owner.Account, "local-key.c", []byte(key)); got != "lost" {
		t.Fatalf("store lost the item: %s", got)
	}
	select {
	case <-read:
	case <-t.Context().Done():
		t.Fatal("a lost local key never reached OnLocalKeyChange")
	}
	remove()
	again := h.StoreLocalKey(owner, localKey("local-key.d", key))
	if r := h.Revoke(owner, again.Revision, "local-key.d"); r.Outcome != wire.RevokeOutcomeRevoked || len(read) != 0 {
		t.Fatalf("a removed function was called: %s, %d calls", r.Outcome, len(read))
	}
}
