package service

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	credentials "github.com/openabstractions/abstraction-credentials/go"
	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
	rightswire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// routeWords is the rights state of one caller under the two routes the next
// versions join: words[action] is holder@1's and applier@1's decision
// ("permitted", "denied" or "unavailable"), and grants[action] the scoped
// holder@2, applier@2 and reader@1 decision.
type routeWords struct {
	mu         sync.Mutex
	words      map[string]string
	grants     map[string]string
	admits     int
	legacyUses int
}

func (w *routeWords) set(legacy, scoped string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.words, w.grants = map[string]string{}, map[string]string{}
	for _, a := range []string{credentials.ActionManage, credentials.ActionRead, credentials.ActionApply} {
		w.words[a] = legacy
	}
	for _, a := range []string{credentials.ActionSecretCreate, credentials.ActionSecretRotate, credentials.ActionSecretRevoke, credentials.ActionSecretMetadataRead, credentials.ActionSecretRead, credentials.ActionApply} {
		w.grants[a] = scoped
	}
}

func outcomeOf(word string) credentials.Authorization {
	switch word {
	case "permitted":
		return credentials.Authorization{Outcome: credentials.Authorized, Revision: "policy-1"}
	case "unavailable":
		return credentials.Authorization{Outcome: credentials.AuthorizationUnavailable}
	}
	return credentials.Authorization{Outcome: credentials.AuthorizationDenied, RightsOutcome: word}
}

// nextFixture serves holder@1, holder@2, applier@1, applier@2, reader@1 and
// the next versions over one endpoint, with both routes configured.
type nextFixture struct {
	endpoint string
	routes   *routeWords
	self     wire.Subject
	backend  *lockedMemory
}

func startNext(t *testing.T, scoped bool) *nextFixture {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f := &nextFixture{endpoint: programEndpoint(t), routes: &routeWords{}, self: wire.Subject{Account: current.Uid, Program: identity.CanonicalProgramPath(exe)}}
	f.routes.set("denied", "denied")
	m := &memory{items: map[string][]byte{}}
	f.backend = &lockedMemory{memory: m, answer: func(context.Context) bool { return false }}
	holder, err := credentials.Open(credentials.Config{Backend: f.backend})
	if err != nil {
		t.Fatal(err)
	}
	decide := func(_ context.Context, s wire.Subject, action, _ string) (string, error) {
		f.routes.mu.Lock()
		defer f.routes.mu.Unlock()
		if action == credentials.ActionApply {
			f.routes.legacyUses++
		}
		if s != f.self {
			return "denied", nil
		}
		if word := f.routes.words[action]; word == "unavailable" {
			return "", fmt.Errorf("rights service unreachable")
		} else if word != "" {
			return word, nil
		}
		return "denied", nil
	}
	h, err := Listen(f.endpoint, holder, decide, func(_ context.Context, peer *identity.Peer, consumer, _ string) bool {
		bound, e := SubjectFromPeer(peer)
		return e == nil && bound == f.self && consumer == "abstraction.download/http-execution@1"
	})
	if err != nil {
		t.Fatal(err)
	}
	if scoped {
		grant := func(_ context.Context, s wire.Subject, op Operation, _ string) credentials.Authorization {
			f.routes.mu.Lock()
			defer f.routes.mu.Unlock()
			f.routes.admits++
			if s != f.self {
				return outcomeOf("denied")
			}
			return outcomeOf(f.routes.grants[op.Action])
		}
		legacy := func(_ context.Context, s wire.Subject, action, _ string, _ *Operation) credentials.Authorization {
			f.routes.mu.Lock()
			defer f.routes.mu.Unlock()
			if action == credentials.ActionApply {
				f.routes.legacyUses++
			}
			if s != f.self {
				return outcomeOf("denied")
			}
			return outcomeOf(f.routes.words[action])
		}
		h.Authorization = AuthorizationConfig{Admit: grant, Quiet: grant, Legacy: legacy,
			TrackRefusalQuestions: func(ctx context.Context) (context.Context, func(wire.Subject) string) {
				return ctx, func(subject wire.Subject) string {
					if subject == f.self {
						return "pending-question"
					}
					return ""
				}
			},
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	})
	return f
}

func (f *nextFixture) transport(timeout time.Duration) listen.FrameClient {
	return listen.FrameClient{Endpoint: f.endpoint}.WithDefaults(timeout, MaxFrameBytes)
}

func nextRegistration(name string) wire.Registration {
	return wire.Registration{Name: name, Kind: "bearer", Scope: wire.Scope{Targets: []string{"huggingface.co"}, Consumers: []string{"abstraction.download/http-execution@1"}}, Secret: []byte(secret)}
}

// TestManagerAdmitsExactlyThePredecessorsCallers: for each rights state of
// the two routes, manager@1 admits a method exactly when holder@1 or holder@2
// admits it, and reader@2 admits exactly when reader@1 does. An evaluated
// refusal reads not_permitted.
func TestManagerAdmitsExactlyThePredecessorsCallers(t *testing.T) {
	f := startNext(t, true)
	tr := f.transport(10 * time.Second)
	holder1, holder2, manager := wire.NewHolderClient(tr), wire.NewScopedHolderClient(tr), wire.NewManagerClient(tr)
	reader1, reader2 := wire.NewSecretReaderClient(tr), wire.NewSecretReaderV2Client(tr)
	words := []string{"permitted", "denied", "unavailable"}
	n := 0
	for _, legacy := range words {
		for _, scoped := range words {
			n++
			state := legacy + "/" + scoped
			f.routes.set(legacy, scoped)
			name := func(p string) string { return fmt.Sprintf("%s%d", p, n) }

			s1, _ := holder1.Store("", nextRegistration(name("a")))
			s2, _ := holder2.Store("", nextRegistration(name("b")))
			f.routes.mu.Lock()
			admitsBefore := f.routes.admits
			f.routes.mu.Unlock()
			sm, err := manager.Store("", nextRegistration(name("m")), 0)
			if err != nil {
				t.Fatalf("%s: manager Store: %v", state, err)
			}
			f.routes.mu.Lock()
			scopedAsked := f.routes.admits > admitsBefore
			f.routes.mu.Unlock()
			if legacy == "permitted" && scopedAsked {
				t.Fatalf("%s: a Store holder.manage admits asked the scoped route", state)
			}
			want := s1.Outcome == wire.StoreOutcomeStored || s2.Outcome == wire.StoreOutcomeStored
			if (sm.Outcome == wire.StoreOutcomeV2Stored) != want {
				t.Fatalf("%s: Store holder@1=%s holder@2=%s manager@1=%s", state, s1.Outcome, s2.Outcome, sm.Outcome)
			}
			if !want {
				wantWord := wire.StoreOutcomeV2NotPermitted
				if legacy == "unavailable" || scoped == "unavailable" {
					wantWord = wire.StoreOutcomeV2Unavailable
				}
				if sm.Outcome != wantWord {
					t.Fatalf("%s: refused Store read %s, want %s", state, sm.Outcome, wantWord)
				}
				if sm.Outcome == wire.StoreOutcomeV2NotPermitted && (sm.Refusal == nil || sm.Refusal.Action != credentials.ActionSecretCreate || sm.Refusal.Credential != name("m")) {
					t.Fatalf("%s: refused Store detail %+v", state, sm.Refusal)
				}
				if sm.Outcome == wire.StoreOutcomeV2Unavailable && (sm.AvailabilityCause == nil || *sm.AvailabilityCause != wire.AvailabilityCauseOther || sm.Refusal != nil) {
					t.Fatalf("%s: rights outage availability %v", state, sm.AvailabilityCause)
				}
				continue
			}
			if sm.Current == nil || sm.Current.RegisteredBy != (rightswire.Subject{Account: f.self.Account, Program: f.self.Program}) || sm.AvailabilityCause != nil {
				t.Fatalf("%s: stored result %+v", state, sm)
			}

			// Metadata exists only on holder@2; List and Audit only on holder@1.
			m2, _ := holder2.Metadata(name("m"))
			mm, _ := manager.Metadata(name("m"))
			if (mm.Outcome == wire.MetadataReadOutcomeV2Found) != (m2.Outcome == wire.MetadataReadOutcomeFound) {
				t.Fatalf("%s: Metadata holder@2=%s manager@1=%s", state, m2.Outcome, mm.Outcome)
			}
			l1, _ := holder1.List("", 64)
			lm, _ := manager.List("", 64)
			if (lm.Outcome == wire.PageOutcomeV2Page) != (l1.Outcome == wire.PageOutcomePage) || (l1.Outcome == wire.PageOutcomeForbidden) != (lm.Outcome == wire.PageOutcomeV2NotPermitted) {
				t.Fatalf("%s: List holder@1=%s manager@1=%s", state, l1.Outcome, lm.Outcome)
			}

			r1, _ := reader1.Read(name("m"))
			r2, _ := reader2.Read(name("m"))
			if (r2.Outcome == wire.SecretReadOutcomeV2Read) != (r1.Outcome == wire.SecretReadOutcomeRead) {
				t.Fatalf("%s: Read reader@1=%s reader@2=%s", state, r1.Outcome, r2.Outcome)
			}
			if r1.Outcome == wire.SecretReadOutcomeForbidden {
				if r2.Outcome != wire.SecretReadOutcomeV2NotPermitted || r2.Refusal == nil || r2.Refusal.Action != credentials.ActionSecretRead || r2.Refusal.Credential != name("m") {
					t.Fatalf("%s: refused Read reads %s with %+v", state, r2.Outcome, r2.Refusal)
				}
			}
			for _, v := range []*wire.SecretValue{r1.Value, r2.Value} {
				if v != nil {
					clear(v.Secret)
				}
			}

			mr, _ := manager.Revoke(sm.Revision, name("m"))
			want = legacy == "permitted" || scoped == "permitted"
			if (mr.Outcome == wire.RevokeOutcomeV2Revoked) != want {
				t.Fatalf("%s: Revoke manager@1=%s", state, mr.Outcome)
			}
		}
	}
}

func TestApplierV3SelectsOnlyTheNamedRightsProfile(t *testing.T) {
	f := startNext(t, true)
	f.routes.set("permitted", "permitted")
	tr := f.transport(10 * time.Second)
	stored, err := wire.NewManagerClient(tr).Store("", nextRegistration("hf"), 0)
	if err != nil || stored.Outcome != wire.StoreOutcomeV2Stored {
		t.Fatalf("store: %s %v", stored.Outcome, err)
	}
	client := wire.NewApplierV3Client(tr)
	for _, tc := range []struct {
		name, profile, legacy, scoped string
		want                          wire.ApplyOutcome
		decision                      rightswire.RefusalDecision
	}{
		{"legacy_permitted", credentials.NamedUseResourceProfile, "permitted", "denied", wire.ApplyOutcomeApplied, 0},
		{"scoped_permitted", credentials.ScopedUseResourceProfile, "denied", "permitted", wire.ApplyOutcomeApplied, 0},
		{"legacy_refusal", credentials.NamedUseResourceProfile, "not_granted", "permitted", wire.ApplyOutcomeNotPermitted, rightswire.RefusalDecisionNotGranted},
		{"scoped_refusal", credentials.ScopedUseResourceProfile, "permitted", "denied", wire.ApplyOutcomeNotPermitted, rightswire.RefusalDecisionDenied},
		{"legacy_unknown_action", credentials.NamedUseResourceProfile, "unknown_action", "permitted", wire.ApplyOutcomeNotPermitted, 0},
		{"scoped_unknown_action", credentials.ScopedUseResourceProfile, "permitted", "unknown_action", wire.ApplyOutcomeNotPermitted, 0},
		{"scoped_missing_outcome", credentials.ScopedUseResourceProfile, "permitted", "", wire.ApplyOutcomeNotPermitted, 0},
		{"legacy_outage", credentials.NamedUseResourceProfile, "unavailable", "permitted", wire.ApplyOutcomeUnavailable, 0},
		{"scoped_outage", credentials.ScopedUseResourceProfile, "permitted", "unavailable", wire.ApplyOutcomeUnavailable, 0},
		{"unknown_profile", "abstraction.credentials/unknown@1", "permitted", "permitted", wire.ApplyOutcomeInvalid, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.routes.set(tc.legacy, tc.scoped)
			f.routes.mu.Lock()
			legacy, scoped := f.routes.legacyUses, f.routes.admits
			f.routes.mu.Unlock()
			x := wire.UseV2{Subject: subjectV2(f.self), Consumer: "abstraction.download/http-execution@1", Name: "hf", Target: "huggingface.co", ResourceProfile: tc.profile}
			checked, err := client.Check(x)
			if err != nil || checked.Outcome != tc.want {
				t.Fatalf("check: %s %v", checked.Outcome, err)
			}
			applied, err := client.Apply(x)
			if err != nil || applied.Outcome != tc.want || (len(applied.Headers) > 0) != (tc.want == wire.ApplyOutcomeApplied) {
				t.Fatalf("apply: %s %v", applied.Outcome, err)
			}
			f.routes.mu.Lock()
			legacyUsed, scopedUsed := f.routes.legacyUses > legacy, f.routes.admits > scoped
			f.routes.mu.Unlock()
			if legacyUsed != (tc.profile == credentials.NamedUseResourceProfile) || scopedUsed != (tc.profile == credentials.ScopedUseResourceProfile) {
				t.Fatalf("evaluated routes: legacy=%t scoped=%t", legacyUsed, scopedUsed)
			}
			for _, detail := range []*rightswire.RefusalDetail{checked.Refusal, applied.Refusal} {
				if tc.decision == 0 {
					if detail != nil {
						t.Fatalf("unexpected authority refusal: %+v", detail)
					}
					continue
				}
				if detail == nil || detail.Source != rightswire.RefusalSourceRights || detail.Action != credentials.ActionApply || detail.Credential != "hf" || detail.Decision != tc.decision {
					t.Fatalf("authority refusal: %+v", detail)
				}
				if tc.decision == rightswire.RefusalDecisionNotGranted {
					if detail.Ask != rightswire.RefusalAskAvailable || detail.Question != "pending-question" {
						t.Fatalf("pending question: %+v", detail)
					}
				} else if detail.Ask != rightswire.RefusalAskNone || detail.Question != "" {
					t.Fatalf("explicit denial: %+v", detail)
				}
			}
		})
	}
}

// TestManagerStoreWaitsForTheCallersWait runs manager@1 over the real IPC
// endpoint, through holder@1's route and holder@2's. The person answers the
// unlock prompt 7 s after it shows. A zero wait_ms keeps the 5 s call budget
// and answers unavailable with the prompt showing; wait_ms 30000 answers
// stored, for a 3 s answer as the ruling's test states and for the 7 s one.
func TestManagerStoreWaitsForTheCallersWait(t *testing.T) {
	for _, route := range []struct {
		name           string
		scoped         bool
		legacy, grants string
	}{{"holder@1", false, "permitted", "denied"}, {"holder@2", true, "denied", "permitted"}} {
		t.Run(route.name, func(t *testing.T) {
			f := startNext(t, route.scoped)
			f.routes.set(route.legacy, route.grants)
			var answerAfter atomic.Int64
			answerAfter.Store(int64(7 * time.Second))
			f.backend.answer = func(ctx context.Context) bool {
				select {
				case <-time.After(time.Duration(answerAfter.Load())):
					return true
				case <-ctx.Done():
					return false
				}
			}
			manager := wire.NewManagerClient(f.transport(40 * time.Second))
			f.backend.setLocked(true)
			start := time.Now()
			r, err := manager.Store("", nextRegistration("hf"), 0)
			if err != nil || r.Outcome != wire.StoreOutcomeV2Unavailable || time.Since(start) > 5*time.Second {
				t.Fatalf("zero wait: %+v %v after %v", r, err, time.Since(start))
			}
			if r.AvailabilityCause == nil || *r.AvailabilityCause != wire.AvailabilityCauseLocked {
				t.Fatalf("zero wait availability: %+v", r)
			}
			for _, after := range []time.Duration{3 * time.Second, 7 * time.Second} {
				answerAfter.Store(int64(after))
				f.backend.setLocked(true)
				start = time.Now()
				r, err = manager.Store("", nextRegistration(fmt.Sprintf("hf%d", after/time.Second)), 30000)
				if err != nil || r.Outcome != wire.StoreOutcomeV2Stored {
					t.Fatalf("answer after %v: %+v %v after %v", after, r, err, time.Since(start))
				}
				if elapsed := time.Since(start); elapsed < after {
					t.Fatalf("store answered after %v", elapsed)
				}
			}
		})
	}
	f := startNext(t, false)
	manager := wire.NewManagerClient(f.transport(10 * time.Second))
	for _, wait := range []int64{-1, 120001, 9223372036855} {
		if r, err := manager.Store("", nextRegistration("bad"), wait); err != nil || r.Outcome != wire.StoreOutcomeV2Invalid {
			t.Fatalf("wait_ms %d: %+v %v", wait, r, err)
		}
	}
}

// TestLockedApplyAnswersAvailabilityLocked: on a locked store, a manager@1
// Store whose prompt the person dismissed, and an applier@3 Apply, a
// manager@1 Revoke and a reader@2 Read, answer unavailable with
// availability_cause=locked, and no reply carries the secret.
func TestLockedApplyAnswersAvailabilityLocked(t *testing.T) {
	f := startNext(t, true)
	f.routes.set("permitted", "permitted")
	tr := &recorder{inner: f.transport(10 * time.Second)}
	manager := wire.NewManagerClient(tr)
	stored, err := manager.Store("", nextRegistration("hf"), 0)
	if err != nil || stored.Outcome != wire.StoreOutcomeV2Stored {
		t.Fatalf("store: %+v %v", stored, err)
	}
	f.backend.setLocked(true)
	locked := func(what string, cause *wire.AvailabilityCause) {
		t.Helper()
		if cause == nil || *cause != wire.AvailabilityCauseLocked {
			t.Fatalf("%s: availability %v", what, cause)
		}
	}
	a, err := wire.NewApplierV3Client(tr).Apply(wire.UseV2{Subject: rightswire.Subject{Account: f.self.Account, Program: f.self.Program}, Consumer: "abstraction.download/http-execution@1", Name: "hf", Target: "huggingface.co", ResourceProfile: credentials.NamedUseResourceProfile})
	if err != nil || a.Outcome != wire.ApplyOutcomeUnavailable || a.Headers != nil {
		t.Fatalf("locked apply: %+v %v", a.Outcome, err)
	}
	locked("apply", a.AvailabilityCause)
	if a.UnlockPrompt || a.RetryAfterMs != nil || a.Refusal != nil {
		t.Fatalf("apply without a prompt: %+v", a)
	}
	rv, err := manager.Revoke(stored.Revision, "hf")
	if err != nil || rv.Outcome != wire.RevokeOutcomeV2Unavailable {
		t.Fatalf("locked revoke: %+v %v", rv, err)
	}
	locked("revoke", rv.AvailabilityCause)
	// The revoke is recorded before its bytes go (ruling 49.2): the name
	// reads revoked and hands out nothing while the store stays locked.
	rd, err := wire.NewSecretReaderV2Client(tr).Read("hf")
	if err != nil || rd.Outcome != wire.SecretReadOutcomeV2Revoked || rd.Value != nil {
		t.Fatalf("read of a revoke the locked store kept: %+v %v", rd.Outcome, err)
	}
	if f.backend.prompts.Load() != 0 {
		t.Fatalf("background calls prompted: %d", f.backend.prompts.Load())
	}

	// The person dismisses the prompt a Store raised.
	s, err := manager.Store("", nextRegistration("next"), 0)
	if err != nil || s.Outcome != wire.StoreOutcomeV2Unavailable || f.backend.prompts.Load() != 1 {
		t.Fatalf("dismissed store: %+v %v prompts=%d", s, err, f.backend.prompts.Load())
	}
	locked("store", s.AvailabilityCause)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, reply := range tr.replies {
		if strings.Contains(string(reply), secret) {
			t.Fatal("a reply carries the secret")
		}
	}
}
