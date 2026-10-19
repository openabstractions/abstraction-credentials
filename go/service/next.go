package service

import (
	"context"
	"time"

	credentials "github.com/openabstractions/abstraction-credentials/go"
	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
	rightswire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// The next versions of ruling 2026-11-24 item 32 and its addendum: manager@1
// replaces holder@1 and holder@2, applier@3 replaces applier@1 and applier@2,
// and reader@2 replaces reader@1. Each method admits exactly the callers one of
// its predecessors admits for that method. Applier requests select their
// predecessor's route explicitly. The next versions report evaluated Rights
// refusals and the store's availability.

const (
	// maxUnlockWait bounds Store and Rotate's wait_ms (CRED-B4): the Secret
	// Service prompt's lifetime.
	maxUnlockWait = 120 * time.Second
	// callBudget is the budget of every call other than a waiting Store or
	// Rotate, and of reading any request.
	callBudget = 5 * time.Second
	// callCeiling bounds a manager@1 Store or Rotate, whose caller sets its
	// own wait.
	callCeiling = maxUnlockWait + callBudget
)

// callerTimed reports a call whose budget its caller sets: manager@1 Store
// and Rotate.
func callerTimed(frame []byte) bool {
	contract, method, err := wire.ServiceMethod(frame)
	return err == nil && contract == credentials.ManagerContract && (method == "Store" || method == "Rotate")
}

// availability fills the three availability members of an unavailable result
// from the store's lock state and the program's unlock gate, never from error
// text.
func (r *receiver) availability(program string) (*wire.AvailabilityCause, bool, *int64) {
	if r.rightsOutage || r.refusal != nil && r.refusal.unavailable {
		// The call could not be decided; the store did not answer it.
		cause := wire.AvailabilityCauseOther
		return &cause, false, nil
	}
	a := r.host.holder.AvailabilityFor(program)
	cause := wire.AvailabilityCauseOther
	if a.Locked {
		cause = wire.AvailabilityCauseLocked
	}
	var retry *int64
	if ms := a.RetryAfter.Milliseconds(); ms > 0 {
		retry = new(min(ms, 86_400_000))
	}
	return &cause, a.UnlockPrompt, retry
}

// refusalEvidence is scoped to one admitted wire call. Both the predecessor
// receiver and the next-version projection share it.
type refusalEvidence struct {
	action      string
	decision    rightswire.RefusalDecision
	question    func(wire.Subject) string
	unavailable bool
}

func (r *receiver) observeAuthorization(action string, result credentials.Authorization) credentials.Authorization {
	if r.refusal == nil {
		return result
	}
	r.refusal.action = action
	r.refusal.decision = 0
	r.refusal.unavailable = result.Outcome == credentials.AuthorizationUnavailable
	if result.Outcome == credentials.AuthorizationDenied {
		switch outcome, _ := rightswire.ParseDecisionOutcome(result.RightsOutcome); outcome {
		case rightswire.DecisionOutcomeDenied:
			r.refusal.decision = rightswire.RefusalDecisionDenied
		case rightswire.DecisionOutcomeNotGranted:
			r.refusal.decision = rightswire.RefusalDecisionNotGranted
		}
	}
	return result
}

func (r *receiver) forgetAuthorization() credentials.Authorization {
	if r.refusal != nil {
		r.refusal.decision = 0
		r.refusal.unavailable = false
	}
	return credentials.Authorization{Outcome: credentials.AuthorizationDenied}
}

func (r *receiver) refusalDetail(notPermitted bool, subject wire.Subject, name string) *rightswire.RefusalDetail {
	if evidence := r.refusal; notPermitted && evidence != nil && evidence.decision != 0 && r.ctx.Err() == nil && r.call.Recheck() == nil {
		detail := rightswire.RefusalDetail{Source: rightswire.RefusalSourceRights, Decision: evidence.decision, Ask: rightswire.RefusalAskNone, Action: evidence.action}
		if credentials.ValidName(name) {
			detail.Credential = name
		}
		if evidence.decision == rightswire.RefusalDecisionNotGranted && evidence.question != nil {
			if question := evidence.question(subject); question != "" {
				detail.Question, detail.Ask = question, rightswire.RefusalAskAvailable
			}
		}
		return &detail
	}
	return nil
}

func subjectV2(s wire.Subject) rightswire.Subject {
	return rightswire.Subject{Account: s.Account, Program: s.Program}
}

func metadataV2(m *wire.Metadata) *wire.MetadataV2 {
	if m == nil {
		return nil
	}
	return &wire.MetadataV2{Name: m.Name, Kind: m.Kind, Revision: m.Revision, State: m.State, Scope: m.Scope,
		RegisteredBy: subjectV2(m.RegisteredBy), Registered: m.Registered, Expires: m.Expires, Header: m.Header, LastApplied: m.LastApplied}
}

// refusal is how a manager@1 route refused before its holder call ran.
type refusal int

const (
	admitted refusal = iota
	// unbound is a caller the receiving boundary could not bind: forbidden.
	unbound
	// refused is an evaluated rights refusal of the bound caller, a boxed
	// caller holder@1 refuses included: not_permitted.
	refused
	// outage is a rights service that could not decide: unavailable.
	outage
)

// legacyWord is holder@1's refusal word for a bound caller: unavailable for
// an outage, and forbidden, which the next version reads as not_permitted,
// for every evaluated refusal.
func legacyWord(word string) string {
	if word == "unavailable" {
		return word
	}
	return "forbidden"
}

func refusalOf(word string) refusal {
	switch word {
	case "":
		return admitted
	case "unavailable":
		return outage
	}
	return refused
}

type managerReceiver struct{ holderReceiver }

// waiting returns this receiver bounded by the caller's wait: the call budget
// when wait is zero, and otherwise the longer of the wait and the budget.
func (r *managerReceiver) waiting(wait time.Duration) (*managerReceiver, context.CancelFunc) {
	budget := max(wait, callBudget)
	ctx, cancel := context.WithTimeout(r.ctx, budget)
	bounded := *r
	bounded.ctx = ctx
	return &bounded, cancel
}

func validWait(waitMs int64) bool {
	return waitMs >= 0 && waitMs <= maxUnlockWait.Milliseconds()
}

// storeV2 carries a predecessor's StoreResult over. A forbidden from the
// holder after the receiving boundary bound the caller is an evaluated
// refusal: not_permitted.
func (r *managerReceiver) storeV2(v wire.StoreResult, subject wire.Subject, name string) wire.StoreResultV2 {
	outcome, _ := wire.ParseStoreOutcomeV2(v.Outcome.String())
	if outcome == wire.StoreOutcomeV2Forbidden {
		outcome = wire.StoreOutcomeV2NotPermitted
	}
	out := wire.StoreResultV2{Outcome: outcome, Revision: v.Revision, Current: metadataV2(v.Current)}
	out.Refusal = r.refusalDetail(outcome == wire.StoreOutcomeV2NotPermitted, subject, name)
	if outcome == wire.StoreOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out
}

func (r *managerReceiver) storeRefused(why refusal, subject wire.Subject, name string) wire.StoreResultV2 {
	switch why {
	case unbound:
		return wire.StoreResultV2{Outcome: wire.StoreOutcomeV2Forbidden}
	case outage:
		r.rightsOutage = true
		return r.storeV2(wire.StoreResult{Outcome: wire.StoreOutcomeUnavailable}, subject, name)
	}
	return r.storeV2(wire.StoreResult{Outcome: wire.StoreOutcomeForbidden}, subject, name)
}

// Store runs holder@1's Store for a caller holder.manage admits, and
// otherwise holder@2's under the caller's secret.create grant.
func (r *managerReceiver) Store(expected string, reg wire.Registration, waitMs int64) (wire.StoreResultV2, error) {
	if !validWait(waitMs) {
		clear(reg.Secret)
		return wire.StoreResultV2{Outcome: wire.StoreOutcomeV2Invalid}, nil
	}
	wait := time.Duration(waitMs) * time.Millisecond
	r, cancel := r.waiting(wait)
	defer cancel()
	subject, _, ok := r.caller()
	if !ok {
		clear(reg.Secret)
		return r.storeRefused(unbound, wire.Subject{}, ""), nil
	}
	var result wire.StoreResult
	bound, guard, legacy := r.legacyNamedAdmission(credentials.ActionManage, credentials.ActionSecretCreate, reg.Name)
	if legacy == "" {
		subject = bound
		result = r.host.holder.StoreNamedAuthorized(subject, expected, reg, guard, credentials.WaitForUnlock(r.ctx, wait))
	} else if !r.host.ScopedAvailable() {
		// holder@2 is not served: holder@1's refusal stands.
		clear(reg.Secret)
		return r.storeRefused(refusalOf(legacy), subject, reg.Name), nil
	} else {
		authorization, valid := r.scoped(subject, credentials.ActionSecretCreate, credentials.NamedSecretResourceProfile, reg.Name)
		if !valid {
			clear(reg.Secret)
			return wire.StoreResultV2{Outcome: wire.StoreOutcomeV2Invalid}, nil
		}
		result = r.host.holder.StoreScoped(subject, expected, reg, authorization, credentials.WaitForUnlock(r.ctx, wait))
		if result.Outcome == wire.StoreOutcomeForbidden && refusalOf(legacy) == outage {
			return r.storeRefused(outage, subject, reg.Name), nil
		}
	}
	if result.Outcome == wire.StoreOutcomeStored && r.host.OnStored != nil {
		if err := r.host.OnStored(r.ctx, subject, reg.Name); err != nil && r.host.OnError != nil {
			r.host.OnError(err)
		}
	}
	return r.storeV2(result, subject, reg.Name), nil
}

func (r *managerReceiver) rotateV2(v wire.RotateResult, subject wire.Subject, name string) wire.RotateResultV2 {
	outcome, _ := wire.ParseRotateOutcomeV2(v.Outcome.String())
	if outcome == wire.RotateOutcomeV2Forbidden {
		outcome = wire.RotateOutcomeV2NotPermitted
	}
	out := wire.RotateResultV2{Outcome: outcome, Revision: v.Revision, Current: metadataV2(v.Current)}
	out.Refusal = r.refusalDetail(outcome == wire.RotateOutcomeV2NotPermitted, subject, name)
	if outcome == wire.RotateOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out
}

// Rotate runs holder@1's Rotate for a caller holder.manage admits, and
// otherwise holder@2's under the caller's secret.rotate grant.
func (r *managerReceiver) Rotate(expected string, rotation wire.Rotation, waitMs int64) (wire.RotateResultV2, error) {
	if !validWait(waitMs) {
		clear(rotation.Secret)
		return wire.RotateResultV2{Outcome: wire.RotateOutcomeV2Invalid}, nil
	}
	wait := time.Duration(waitMs) * time.Millisecond
	r, cancel := r.waiting(wait)
	defer cancel()
	subject, _, ok := r.caller()
	if !ok {
		clear(rotation.Secret)
		return wire.RotateResultV2{Outcome: wire.RotateOutcomeV2Forbidden}, nil
	}
	bound, guard, legacy := r.legacyNamedAdmission(credentials.ActionManage, credentials.ActionSecretRotate, rotation.Name)
	if legacy == "" {
		return r.rotateV2(r.host.holder.RotateNamedAuthorized(bound, expected, rotation, guard, credentials.WaitForUnlock(r.ctx, wait)), bound, rotation.Name), nil
	}
	if !r.host.ScopedAvailable() {
		clear(rotation.Secret)
		r.rightsOutage = legacy == "unavailable"
		return r.rotateV2(wire.RotateResult{Outcome: rotateRefusal(legacyWord(legacy))}, subject, rotation.Name), nil
	}
	authorization, valid := r.scoped(subject, credentials.ActionSecretRotate, credentials.NamedSecretResourceProfile, rotation.Name)
	if !valid {
		clear(rotation.Secret)
		return wire.RotateResultV2{Outcome: wire.RotateOutcomeV2Invalid}, nil
	}
	result := r.host.holder.RotateScoped(subject, expected, rotation, authorization, credentials.WaitForUnlock(r.ctx, wait))
	if result.Outcome == wire.RotateOutcomeForbidden && refusalOf(legacy) == outage {
		r.rightsOutage = true
		result = wire.RotateResult{Outcome: wire.RotateOutcomeUnavailable}
	}
	return r.rotateV2(result, subject, rotation.Name), nil
}

func (r *managerReceiver) revokeV2(v wire.RevokeResult, subject wire.Subject, name string) wire.RevokeResultV2 {
	outcome, _ := wire.ParseRevokeOutcomeV2(v.Outcome.String())
	if outcome == wire.RevokeOutcomeV2Forbidden {
		outcome = wire.RevokeOutcomeV2NotPermitted
	}
	out := wire.RevokeResultV2{Outcome: outcome, Revision: v.Revision}
	out.Refusal = r.refusalDetail(outcome == wire.RevokeOutcomeV2NotPermitted, subject, name)
	if outcome == wire.RevokeOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out
}

// Revoke runs holder@1's Revoke for a caller holder.manage admits, and
// otherwise holder@2's under the caller's secret.revoke grant.
func (r *managerReceiver) Revoke(expected, name string) (wire.RevokeResultV2, error) {
	subject, _, ok := r.caller()
	if !ok {
		return wire.RevokeResultV2{Outcome: wire.RevokeOutcomeV2Forbidden}, nil
	}
	bound, guard, legacy := r.legacyNamedAdmission(credentials.ActionManage, credentials.ActionSecretRevoke, name)
	if legacy == "" {
		return r.revokeV2(r.host.holder.RevokeNamedAuthorized(bound, expected, name, guard), bound, name), nil
	}
	if !r.host.ScopedAvailable() {
		r.rightsOutage = legacy == "unavailable"
		return r.revokeV2(wire.RevokeResult{Outcome: revokeRefusal(legacyWord(legacy))}, subject, name), nil
	}
	authorization, valid := r.scoped(subject, credentials.ActionSecretRevoke, credentials.NamedSecretResourceProfile, name)
	if !valid {
		return wire.RevokeResultV2{Outcome: wire.RevokeOutcomeV2Invalid}, nil
	}
	result := r.host.holder.RevokeScoped(subject, expected, name, authorization)
	if result.Outcome == wire.RevokeOutcomeForbidden && refusalOf(legacy) == outage {
		r.rightsOutage = true
		result = wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable}
	}
	return r.revokeV2(result, subject, name), nil
}

// Metadata is holder@2's Metadata under the caller's secret.metadata.read
// grant; holder@1 has no Metadata.
func (r *managerReceiver) Metadata(name string) (wire.MetadataReadResultV2, error) {
	subject, _, ok := r.caller()
	if !ok {
		return wire.MetadataReadResultV2{Outcome: wire.MetadataReadOutcomeV2Forbidden}, nil
	}
	v, err := (&scopedHolderReceiver{r.receiver}).Metadata(name)
	if err != nil {
		return wire.MetadataReadResultV2{}, err
	}
	outcome, _ := wire.ParseMetadataReadOutcomeV2(v.Outcome.String())
	if outcome == wire.MetadataReadOutcomeV2Forbidden {
		outcome = wire.MetadataReadOutcomeV2NotPermitted
	}
	out := wire.MetadataReadResultV2{Outcome: outcome, Current: metadataV2(v.Current), Refusal: r.refusalDetail(outcome == wire.MetadataReadOutcomeV2NotPermitted, subject, name)}
	if outcome == wire.MetadataReadOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out, nil
}

func pageOutcomeV2(v wire.PageOutcome) wire.PageOutcomeV2 {
	outcome, _ := wire.ParsePageOutcomeV2(v.String())
	if outcome == wire.PageOutcomeV2Forbidden {
		outcome = wire.PageOutcomeV2NotPermitted
	}
	return outcome
}

// List is holder@1's List under holder.read; holder@2 has no List.
func (r *managerReceiver) List(cursor string, limit int64) (wire.MetadataPageV2, error) {
	subject, _, ok := r.caller()
	if !ok {
		return wire.MetadataPageV2{Outcome: wire.PageOutcomeV2Forbidden, Records: []wire.MetadataV2{}}, nil
	}
	v, err := r.holderReceiver.List(cursor, limit)
	if err != nil {
		return wire.MetadataPageV2{}, err
	}
	out := wire.MetadataPageV2{Outcome: pageOutcomeV2(v.Outcome), Limits: v.Limits, Records: make([]wire.MetadataV2, 0, len(v.Records)), Next: v.Next, Complete: v.Complete}
	out.Refusal = r.refusalDetail(out.Outcome == wire.PageOutcomeV2NotPermitted, subject, "")
	for i := range v.Records {
		out.Records = append(out.Records, *metadataV2(&v.Records[i]))
	}
	if out.Outcome == wire.PageOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out, nil
}

// Audit is holder@1's Audit under holder.read; holder@2 has no Audit.
func (r *managerReceiver) Audit(cursor string, maxEntries int64) (wire.AuditPageV2, error) {
	subject, _, ok := r.caller()
	if !ok {
		return wire.AuditPageV2{Outcome: wire.PageOutcomeV2Forbidden, Entries: []wire.AuditEntryV2{}, Next: cursor}, nil
	}
	v, err := r.holderReceiver.Audit(cursor, maxEntries)
	if err != nil {
		return wire.AuditPageV2{}, err
	}
	out := wire.AuditPageV2{Outcome: pageOutcomeV2(v.Outcome), Entries: make([]wire.AuditEntryV2, 0, len(v.Entries)), Next: v.Next, AtEnd: v.AtEnd}
	out.Refusal = r.refusalDetail(out.Outcome == wire.PageOutcomeV2NotPermitted, subject, "")
	for _, e := range v.Entries {
		entry := wire.AuditEntryV2{Sequence: e.Sequence, Time: e.Time, Event: e.Event, Name: e.Name, Revision: e.Revision, Consumer: e.Consumer, Target: e.Target, Outcome: e.Outcome}
		if e.Subject != nil {
			s := subjectV2(*e.Subject)
			entry.Subject = &s
		}
		out.Entries = append(out.Entries, entry)
	}
	if out.Outcome == wire.PageOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out, nil
}

type applierV3Receiver struct{ applierReceiver }

func useV1(u wire.UseV2) wire.Use {
	return wire.Use{Subject: wire.Subject{Account: u.Subject.Account, Program: u.Subject.Program}, Consumer: u.Consumer, Name: u.Name, Target: u.Target, Challenge: u.Challenge}
}

// admitRoute checks designated-enforcer admission before preparing the selected
// route. A scoped call needs a valid named target for its owning profile.
func (r *applierV3Receiver) admitRoute(u wire.UseV2) (wire.Use, wire.ApplyOutcome) {
	use := useV1(u)
	if !r.designated(use) {
		return use, wire.ApplyOutcomeForbidden
	}
	switch u.ResourceProfile {
	case credentials.NamedUseResourceProfile:
		return use, 0
	case credentials.ScopedUseResourceProfile:
		if credentials.ValidName(use.Name) {
			return use, 0
		}
	}
	return use, wire.ApplyOutcomeInvalid
}

func (r *applierV3Receiver) Check(u wire.UseV2) (wire.CheckResultV2, error) {
	use, refusal := r.admitRoute(u)
	if refusal != 0 {
		return wire.CheckResultV2{Outcome: refusal}, nil
	}
	var v wire.CheckResult
	if u.ResourceProfile == credentials.NamedUseResourceProfile {
		decide, guard, evidence := r.legacyAuthorization(use)
		v = r.host.holder.CheckAuthorized(r.ctx, use, decide, guard, evidence)
	} else {
		authorization := (&scopedApplierReceiver{r.applierReceiver}).enforced(use)
		v = r.host.holder.CheckScoped(r.ctx, use, authorization)
	}
	out := wire.CheckResultV2{Outcome: v.Outcome, Revision: v.Revision, Refusal: r.refusalDetail(v.Outcome == wire.ApplyOutcomeNotPermitted, use.Subject, use.Name)}
	if v.Outcome == wire.ApplyOutcomeUnavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(use.Subject.Program)
	}
	return out, nil
}

func (r *applierV3Receiver) Apply(u wire.UseV2) (wire.ApplyResultV2, error) {
	use, refusal := r.admitRoute(u)
	if refusal != 0 {
		return wire.ApplyResultV2{Outcome: refusal}, nil
	}
	var v wire.ApplyResult
	if u.ResourceProfile == credentials.NamedUseResourceProfile {
		decide, guard, evidence := r.legacyAuthorization(use)
		v = r.host.holder.ApplyAuthorized(r.ctx, use, decide, guard, evidence)
	} else {
		authorization := (&scopedApplierReceiver{r.applierReceiver}).enforced(use)
		v = r.host.holder.ApplyScoped(r.ctx, use, authorization)
	}
	out := wire.ApplyResultV2{Outcome: v.Outcome, Revision: v.Revision, Headers: v.Headers, Refusal: r.refusalDetail(v.Outcome == wire.ApplyOutcomeNotPermitted, use.Subject, use.Name)}
	if v.Outcome == wire.ApplyOutcomeUnavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(use.Subject.Program)
	}
	return out, nil
}

type secretReaderV2Receiver struct{ *secretReaderReceiver }

// Read is reader@1's Read, whose value the shared receiver clears after the
// reply.
func (r *secretReaderV2Receiver) Read(name string) (wire.SecretReadResultV2, error) {
	subject, _, ok := r.caller()
	if !ok {
		return wire.SecretReadResultV2{Outcome: wire.SecretReadOutcomeV2Forbidden}, nil
	}
	v, err := r.secretReaderReceiver.Read(name)
	if err != nil {
		return wire.SecretReadResultV2{}, err
	}
	outcome, _ := wire.ParseSecretReadOutcomeV2(v.Outcome.String())
	if outcome == wire.SecretReadOutcomeV2Forbidden {
		outcome = wire.SecretReadOutcomeV2NotPermitted
	}
	out := wire.SecretReadResultV2{Outcome: outcome, Value: v.Value, Refusal: r.refusalDetail(outcome == wire.SecretReadOutcomeV2NotPermitted, subject, name)}
	if outcome == wire.SecretReadOutcomeV2Unavailable {
		out.AvailabilityCause, out.UnlockPrompt, out.RetryAfterMs = r.availability(subject.Program)
	}
	return out, nil
}
