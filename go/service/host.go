// Package service hosts the credentials holder and applier contracts on one
// shared framed IPC endpoint.
package service

import (
	"context"
	"errors"
	rightsclient "github.com/openabstractions/abstraction-rights/go/client"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
	"os/user"
	"sync"
	"time"

	credentials "github.com/openabstractions/abstraction-credentials/go"
	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
)

const MaxFrameBytes = 1 << 20

// AuthorizeEnforcer designates the consuming service programs allowed to call
// Check and Apply for a consumer contract and credential name. It receives the
// Program-proven peer. It must honor ctx and be safe for concurrent calls.
type AuthorizeEnforcer func(ctx context.Context, peer *identity.Peer, consumer, name string) bool

type Host struct {
	lifecycle sync.Mutex
	serving   bool
	listener  listen.Listener
	owner     string
	holder    *credentials.Holder
	decide    credentials.Decider
	enforcer  AuthorizeEnforcer
	ctx       context.Context
	cancel    context.CancelFunc
	once      sync.Once
	workers   sync.WaitGroup
	slots     listen.CallAdmission
	OnError   func(error)
	// Assign before Serve. Called when admission stops, before calls drain.
	OnStopped func()
	// OnStored observes an authorized successful Store, after persistence and
	// before replying. Assign before Serve. Only the bound subject and credential
	// name are passed; secrets remain in the holder. Observer failures go to
	// OnError and do not undo the stored credential.
	OnStored      func(context.Context, wire.Subject, string) error
	Authorization AuthorizationConfig
	// KeyWrapCaller designates the one program that may call wrap@1, the
	// runtime's model host (CRED-W1). It receives the Program-proven peer,
	// must honor ctx and be safe for concurrent calls. Nil refuses every
	// wrap@1 call. Assign before Serve.
	KeyWrapCaller func(ctx context.Context, peer *identity.Peer) bool
}

// Listen requires an explicit holder and decision function. A nil enforcer
// designation refuses every Check and Apply.
func Listen(endpoint string, holder *credentials.Holder, decide credentials.Decider, enforcer AuthorizeEnforcer) (*Host, error) {
	if holder == nil || decide == nil {
		return nil, errors.New("credentials service: holder and decision function required")
	}
	owner, err := user.Current()
	if err != nil {
		return nil, err
	}
	if owner.Uid == "" {
		return nil, errors.New("credentials service: service principal unavailable")
	}
	l, err := listen.ListenFramed(endpoint, listen.Program)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Host{listener: listen.Sessions(l, listen.SessionOptions{MaxSessions: 32}), owner: owner.Uid, holder: holder, decide: decide, enforcer: enforcer, ctx: ctx, cancel: cancel, slots: listen.NewCallAdmission(32)}, nil
}

// KeyWrapAvailable reports whether a wrap@1 caller designation is configured.
func (h *Host) KeyWrapAvailable() bool { return h.KeyWrapCaller != nil }

// ApplierAvailable reports whether an enforcer designation is configured.
func (h *Host) ApplierAvailable() bool { return h.enforcer != nil }

func (h *Host) Close() error {
	var err error
	h.once.Do(func() { h.cancel(); err = h.listener.Close() })
	return err
}

func (h *Host) Serve(ctx context.Context) error {
	h.lifecycle.Lock()
	if h.serving {
		h.lifecycle.Unlock()
		return errors.New("credentials service: host already served")
	}
	h.serving = true
	h.lifecycle.Unlock()
	//unchecked: Close is idempotent (sync.Once); this async cancellation callback has no caller to report the error to, and Serve's own deferred Close below is the same no-op afterward
	stop := context.AfterFunc(ctx, func() { h.Close() })
	defer stop()
	defer h.workers.Wait()
	defer func() {
		if h.OnStopped != nil {
			h.OnStopped()
		}
	}()
	defer h.Close()
	for {
		conn, err := h.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || h.ctx.Err() != nil {
				return nil
			}
			return err
		}
		release, admitted := h.slots.Take(conn)
		if !admitted {
			continue
		}
		h.workers.Add(1)
		go func() {
			defer h.workers.Done()
			defer release()
			defer conn.Close()
			// The request is read within the call budget. A manager@1 Store or
			// Rotate then runs as long as its caller's wait (CRED-B4); every
			// other call keeps the call budget.
			callCtx, cancel := context.WithTimeout(h.ctx, callCeiling)
			defer cancel()
			receiving := time.AfterFunc(callBudget, func() { conn.Close() })
			call, err := listen.ReceiveFramed(callCtx, conn, listen.Program, MaxFrameBytes)
			if call != nil {
				defer call.Close()
				defer clear(call.Frame)
			}
			if !receiving.Stop() && err == nil {
				err = context.DeadlineExceeded
			}
			if err == nil {
				budget := callCtx
				if !callerTimed(call.Frame) {
					var end context.CancelFunc
					budget, end = context.WithTimeout(callCtx, callBudget)
					defer end()
				}
				base := receiver{host: h, call: call, ctx: budget}
				contract, _, _ := wire.ServiceMethod(call.Frame)
				switch contract {
				case credentials.ManagerContract, credentials.ApplierV3Contract, credentials.ReaderV2Contract:
					base.refusal = &refusalEvidence{}
					if track := h.Authorization.TrackRefusalQuestions; track != nil {
						base.ctx, base.refusal.question = track(base.ctx)
					}
				}
				reader := &secretReaderReceiver{receiver: base}
				defer func() { clear(reader.value) }()
				var reply []byte
				reply, err = wire.ServeEndpoint(call.Frame, "openabstractions", "",
					&wire.HolderDispatcher{Handler: &holderReceiver{base}},
					&wire.ApplierDispatcher{Handler: &applierReceiver{base}},
					&wire.SecretReaderDispatcher{Handler: reader},
					&wire.ScopedHolderDispatcher{Handler: &scopedHolderReceiver{base}},
					&wire.ScopedApplierDispatcher{Handler: &scopedApplierReceiver{applierReceiver{base}}},
					&wire.ManagerDispatcher{Handler: &managerReceiver{holderReceiver{base}}},
					&wire.ApplierV3Dispatcher{Handler: &applierV3Receiver{applierReceiver{base}}},
					&wire.SecretReaderV2Dispatcher{Handler: &secretReaderV2Receiver{reader}},
					&wire.WrapDispatcher{Handler: &wrapReceiver{base}})
				defer clear(reply)
				if err == nil {
					// The reply is written, and the caller's close awaited,
					// within the call budget whatever the call's own budget.
					replying := time.AfterFunc(callBudget, func() { conn.Close() })
					err = call.Reply(reply)
					replying.Stop()
				}
			}
			if err != nil && h.OnError != nil && h.ctx.Err() == nil {
				h.OnError(err)
			}
		}()
	}
}

type receiver struct {
	host *Host
	call *listen.FramedCall
	ctx  context.Context
	// rightsOutage marks a next-version call whose rights decision could not
	// be made, so its unavailable result names no store cause.
	rightsOutage bool
	refusal      *refusalEvidence
}

// SubjectFromPeer is identity.SubjectOf at listen.Program, in the credentials
// contract's Subject.
func SubjectFromPeer(peer *identity.Peer) (wire.Subject, error) {
	s, err := identity.SubjectOf(peer, listen.Program)
	if err != nil {
		return wire.Subject{}, err
	}
	return wire.Subject{Account: s.Account, Program: s.Program}, nil
}

func (r *receiver) caller() (wire.Subject, *identity.Peer, bool) {
	peer, err := r.call.Peer()
	if err != nil {
		return wire.Subject{}, nil, false
	}
	subject, verdict := identity.AdmitOwner(peer, listen.Program, r.host.owner)
	if verdict != identity.OwnerAdmitted {
		return wire.Subject{}, nil, false
	}
	return wire.Subject{Account: subject.Account, Program: subject.Program}, peer, true
}

type holderReceiver struct{ receiver }

// authorize returns the bound subject and "" for a permit, or the refusal word.
func (r *holderReceiver) authorize(action string) (wire.Subject, string) {
	subject, _, ok := r.caller()
	if !ok {
		return wire.Subject{}, "forbidden"
	}
	word, err := r.host.decide(r.ctx, subject, action, credentials.ResourceAccount)
	if err != nil || r.ctx.Err() != nil {
		if err != nil && r.host.OnError != nil {
			r.host.OnError(err)
		}
		r.observeAuthorization(action, credentials.Authorization{Outcome: credentials.AuthorizationUnavailable})
		return wire.Subject{}, "unavailable"
	}
	outcome, _ := rightsclient.ParseDecisionOutcome(word)
	switch {
	case outcome == rightsclient.DecisionOutcomePermitted:
	case enforce.Evaluated(outcome):
		if r.call.Recheck() == nil {
			r.observeAuthorization(action, credentials.Authorization{Outcome: credentials.AuthorizationDenied, RightsOutcome: word})
		}
		return wire.Subject{}, "forbidden"
	default:
		r.observeAuthorization(action, credentials.Authorization{Outcome: credentials.AuthorizationUnavailable})
		return wire.Subject{}, "unavailable"
	}
	if r.call.Recheck() != nil {
		return wire.Subject{}, "forbidden"
	}
	return subject, ""
}

func storeRefusal(word string) wire.StoreOutcome {
	switch word {
	case "forbidden":
		return wire.StoreOutcomeForbidden
	case "unavailable":
		return wire.StoreOutcomeUnavailable
	}
	return 0
}
func rotateRefusal(word string) wire.RotateOutcome {
	switch word {
	case "forbidden":
		return wire.RotateOutcomeForbidden
	case "unavailable":
		return wire.RotateOutcomeUnavailable
	}
	return 0
}
func revokeRefusal(word string) wire.RevokeOutcome {
	switch word {
	case "forbidden":
		return wire.RevokeOutcomeForbidden
	case "unavailable":
		return wire.RevokeOutcomeUnavailable
	}
	return 0
}
func pageRefusal(word string) wire.PageOutcome {
	switch word {
	case "forbidden":
		return wire.PageOutcomeForbidden
	case "unavailable":
		return wire.PageOutcomeUnavailable
	}
	return 0
}

func (r *holderReceiver) Store(expected string, reg wire.Registration) (wire.StoreResult, error) {
	subject, guard, refusal := r.legacyNamedAdmission(credentials.ActionManage, credentials.ActionSecretCreate, reg.Name)
	if refusal != "" {
		clear(reg.Secret)
		return wire.StoreResult{Outcome: storeRefusal(refusal)}, nil
	}
	result := r.host.holder.StoreNamedAuthorized(subject, expected, reg, guard, credentials.WaitForUnlock(r.ctx, 0))
	if result.Outcome == wire.StoreOutcomeStored && r.host.OnStored != nil {
		if err := r.host.OnStored(r.ctx, subject, reg.Name); err != nil && r.host.OnError != nil {
			r.host.OnError(err)
		}
	}
	return result, nil
}

func (r *holderReceiver) Rotate(expected string, rotation wire.Rotation) (wire.RotateResult, error) {
	subject, guard, refusal := r.legacyNamedAdmission(credentials.ActionManage, credentials.ActionSecretRotate, rotation.Name)
	if refusal != "" {
		clear(rotation.Secret)
		return wire.RotateResult{Outcome: rotateRefusal(refusal)}, nil
	}
	return r.host.holder.RotateNamedAuthorized(subject, expected, rotation, guard, credentials.WaitForUnlock(r.ctx, 0)), nil
}

func (r *holderReceiver) Revoke(expected, name string) (wire.RevokeResult, error) {
	subject, guard, refusal := r.legacyNamedAdmission(credentials.ActionManage, credentials.ActionSecretRevoke, name)
	if refusal != "" {
		return wire.RevokeResult{Outcome: revokeRefusal(refusal)}, nil
	}
	return r.host.holder.RevokeNamedAuthorized(subject, expected, name, guard), nil
}

func (r *holderReceiver) List(cursor string, limit int64) (wire.MetadataPage, error) {
	subject, guard, refusal := r.legacyAdmission(credentials.ActionRead, nil)
	if refusal != "" {
		return credentials.RefusedMetadataPage(pageRefusal(refusal)), nil
	}
	return r.host.holder.ListAuthorized(subject.Account, cursor, limit, guard), nil
}

func (r *holderReceiver) Audit(cursor string, maxEntries int64) (wire.AuditPage, error) {
	subject, guard, refusal := r.legacyAdmission(credentials.ActionRead, nil)
	if refusal != "" {
		return wire.AuditPage{Outcome: pageRefusal(refusal), Entries: []wire.AuditEntry{}, Next: cursor}, nil
	}
	return r.host.holder.AuditAuthorized(subject.Account, cursor, maxEntries, guard), nil
}

type applierReceiver struct{ receiver }

func (r *applierReceiver) designated(use wire.Use) bool {
	if r.host.enforcer == nil {
		return false
	}
	_, peer, ok := r.caller()
	if !ok || use.Subject.Account != r.host.owner || !identity.ValidCallerProgram(use.Subject.Program) {
		return false
	}
	if !r.host.enforcer(r.ctx, peer, use.Consumer, use.Name) || r.ctx.Err() != nil {
		return false
	}
	return r.call.Recheck() == nil
}

func (r *applierReceiver) Check(use wire.Use) (wire.CheckResult, error) {
	if !r.designated(use) {
		return wire.CheckResult{Outcome: wire.ApplyOutcomeForbidden}, nil
	}
	decide, guard, evidence := r.legacyAuthorization(use)
	return r.host.holder.CheckAuthorized(r.ctx, use, decide, guard, evidence), nil
}

func (r *applierReceiver) Apply(use wire.Use) (wire.ApplyResult, error) {
	if !r.designated(use) {
		return wire.ApplyResult{Outcome: wire.ApplyOutcomeForbidden}, nil
	}
	decide, guard, evidence := r.legacyAuthorization(use)
	return r.host.holder.ApplyAuthorized(r.ctx, use, decide, guard, evidence), nil
}
