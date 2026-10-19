package service

import (
	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// wrapReceiver serves wrap@1 (CONTRACT.md CRED-W1) to the one program the
// receiving host designates, bound by native Program proof as the caller of
// every other contract here is. Every other caller reads forbidden.
type wrapReceiver struct{ receiver }

func (r *wrapReceiver) designated() (wire.Subject, bool) {
	if r.host.KeyWrapCaller == nil {
		return wire.Subject{}, false
	}
	subject, peer, ok := r.caller()
	if !ok || !r.host.KeyWrapCaller(r.ctx, peer) || r.ctx.Err() != nil {
		return wire.Subject{}, false
	}
	return subject, r.call.Recheck() == nil
}

func (r *wrapReceiver) WrapKey(scope string, key, aad []byte) (wire.WrapKeyResult, error) {
	defer clear(key)
	subject, ok := r.designated()
	if !ok {
		return wire.WrapKeyResult{Outcome: wire.WrapKeyOutcomeForbidden}, nil
	}
	return r.host.holder.WrapKey(subject, scope, key, aad), nil
}

func (r *wrapReceiver) UnwrapKey(scope string, wrapped, aad []byte) (wire.UnwrapKeyResult, error) {
	subject, ok := r.designated()
	if !ok {
		return wire.UnwrapKeyResult{Outcome: wire.UnwrapKeyOutcomeForbidden}, nil
	}
	return r.host.holder.UnwrapKey(subject, scope, wrapped, aad), nil
}
