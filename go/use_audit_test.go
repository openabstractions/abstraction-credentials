package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

func TestCredentialAuditAndEpochSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "holder.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"counter":0,"garbage":null,"accounts":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &clock{time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	backend := newMemory()
	cfg := Config{Backend: backend, StatePath: path, Now: c.Now, TombstoneRetention: time.Hour, AuditCapacity: 7}
	h := open(t, cfg)
	empty := h.Audit(owner.Account, "", 7)
	h = open(t, cfg)
	if got := h.Audit(owner.Account, empty.Next, 7); got.Outcome != wire.PageOutcomePage || len(got.Entries) != 0 || got.Next != empty.Next {
		t.Fatalf("the old layout did not acquire a durable empty audit epoch: %+v", got)
	}
	revisions := map[string]string{}
	for _, name := range []string{"current", "expiring", "removed", "missing"} {
		reg := registration(name)
		if name == "expiring" {
			reg.Expires = stamp(c.Now().Add(time.Hour))
		}
		got := h.Store(owner, "", reg)
		if got.Outcome != wire.StoreOutcomeStored {
			t.Fatalf("store %s: %v", name, got.Outcome)
		}
		revisions[name] = got.Revision
	}
	if got := h.Apply(t.Context(), use("current", "huggingface.co"), permit("permitted")); got.Outcome != wire.ApplyOutcomeApplied {
		t.Fatalf("apply: %v", got.Outcome)
	}
	if got := h.Check(t.Context(), use("current", "huggingface.co"), permit("denied")); got.Outcome != wire.ApplyOutcomeNotPermitted {
		t.Fatalf("check: %v", got.Outcome)
	}
	if got := h.Revoke(owner, revisions["removed"], "removed"); got.Outcome != wire.RevokeOutcomeRevoked {
		t.Fatalf("revoke: %v", got.Outcome)
	}
	if err := backend.Delete(h.storeKey(owner.Account, "missing", revisions["missing"])); err != nil {
		t.Fatal(err)
	}
	if got := h.Apply(t.Context(), use("missing", "huggingface.co"), permit("permitted")); got.Outcome != wire.ApplyOutcomeLost || len(got.Headers) != 0 {
		t.Fatalf("observe the missing item: %v, headers %d", got.Outcome, len(got.Headers))
	}
	c.now = c.now.Add(2 * time.Hour)
	if got := h.List(owner.Account, "", 64); got.Outcome != wire.PageOutcomePage || len(got.Records) != 3 {
		t.Fatalf("list after sweep: outcome %v, records %d", got.Outcome, len(got.Records))
	}
	before := h.Audit(owner.Account, "", 7)
	if before.Outcome != wire.PageOutcomePage || len(before.Entries) != cfg.AuditCapacity {
		t.Fatalf("audit before reopen: %+v", before)
	}
	events := map[string]bool{}
	for _, entry := range before.Entries {
		events[entry.Event] = true
	}
	for _, event := range []string{"applied", "refused", "revoked", "lost", "expired", "retired"} {
		if !events[event] {
			t.Fatalf("audit lacked %s after its state transition", event)
		}
	}
	cursor := h.Audit(owner.Account, "", 2).Next
	h = open(t, cfg)
	if got := h.Audit(owner.Account, "", 7); !reflect.DeepEqual(got, before) {
		t.Fatalf("audit changed across reopen: %+v", got)
	}
	if got := h.Audit(owner.Account, cursor, 7); got.Outcome != wire.PageOutcomePage || !reflect.DeepEqual(got.Entries, before.Entries[2:]) {
		t.Fatalf("pre-restart cursor did not resume the same journal: %+v", got)
	}
	if raw, err := os.ReadFile(path); err != nil || bytes.Contains(raw, []byte(testSecret)) {
		t.Fatal("the durable journal could not be read or disclosed a credential value")
	}
}

func TestCredentialApplyAuditSaveFailureWithholdsHeaders(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "holder.json")
	backend := newMemory()
	h := open(t, Config{Backend: backend, StatePath: path})
	if got := h.Store(owner, "", registration("credential")); got.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store: %v", got.Outcome)
	}
	baseline := h.Audit(owner.Account, "", 7)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "occupied")
	if err := os.WriteFile(blocked, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cfg.StatePath = filepath.Join(blocked, "holder.json")
	request := use("credential", "huggingface.co")
	got := h.Apply(t.Context(), request, permit("permitted"))
	h.cfg.StatePath = path
	if got.Outcome != wire.ApplyOutcomeUnavailable || len(got.Headers) != 0 {
		t.Fatalf("apply with unsaved audit: %v, headers %d", got.Outcome, len(got.Headers))
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, before) {
		t.Fatalf("failed audit changed the prior holder file: %v", err)
	}
	if got := h.Audit(owner.Account, "", 7); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("failed audit was visible: %+v", got)
	}
	if page := h.List(owner.Account, "", 7); len(page.Records) != 1 || page.Records[0].LastApplied != "" {
		t.Fatalf("failed audit changed the recorded last application: %+v", page)
	}
	if got := h.Apply(t.Context(), request, permit("permitted")); got.Outcome != wire.ApplyOutcomeApplied {
		t.Fatalf("retry after storage recovery: %v", got.Outcome)
	}
	reopened := open(t, Config{Backend: backend, StatePath: path})
	if got := reopened.Audit(owner.Account, baseline.Next, 7); got.Outcome != wire.PageOutcomePage || len(got.Entries) != 1 || got.Entries[0].Event != "applied" {
		t.Fatalf("reopen did not see exactly the committed application: %+v", got)
	}
}

func TestCredentialSweepAuditSaveFailureKeepsThePriorState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "holder.json")
	c := &clock{time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	backend := newMemory()
	cfg := Config{Backend: backend, StatePath: path, Now: c.Now}
	h := open(t, cfg)
	reg := registration("expiring")
	reg.Expires = stamp(c.Now().Add(time.Hour))
	if got := h.Store(owner, "", reg); got.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store: %v", got.Outcome)
	}
	before := h.Audit(owner.Account, "", 7)
	blocked := filepath.Join(dir, "occupied")
	if err := os.WriteFile(blocked, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.now = c.now.Add(2 * time.Hour)
	h.cfg.StatePath = filepath.Join(blocked, "holder.json")
	page := h.List(owner.Account, "", 7)
	h.cfg.StatePath = path
	if page.Outcome != wire.PageOutcomeUnavailable || len(page.Records) != 0 {
		t.Fatalf("failed sweep showed unverifiable metadata: %+v", page)
	}
	if got := h.state.Accounts[owner.Account][reg.Name].State; got != wire.StateActive || storedState(t, path, reg.Name) != wire.StateActive {
		t.Fatalf("failed sweep changed retained state: %v", got)
	}
	if got := h.List(owner.Account, "", 7); got.Outcome != wire.PageOutcomePage ||
		len(got.Records) != 1 || got.Records[0].State != wire.StateExpired {
		t.Fatalf("retry sweep: %+v", got)
	}
	h = open(t, cfg)
	if got := h.Audit(owner.Account, before.Next, 7); got.Outcome != wire.PageOutcomePage ||
		len(got.Entries) != 1 || got.Entries[0].Event != "expired" {
		t.Fatalf("reopen did not see exactly one committed expiry: %+v", got)
	}
}

func useAuditDecision(word string) Authorization {
	v := Authorization{Outcome: AuthorizationUnavailable, Revision: "policy-1", RightsOutcome: word}
	switch word {
	case "permitted":
		v.Outcome = Authorized
	case "denied", "not_granted", "unknown_action":
		v.Outcome = AuthorizationDenied
	}
	return v
}

func assertUseAudit(t *testing.T, h *Holder, want string) {
	t.Helper()
	page := h.Audit(owner.Account, "", 256)
	if len(page.Entries) != 2 || page.Entries[1].Event != "refused" || page.Entries[1].Outcome != want {
		t.Fatalf("one refused use with exact decision %q: %+v", want, page.Entries)
	}
	data, err := json.Marshal(page)
	if err != nil || strings.Contains(string(data), testSecret) {
		t.Fatal("use audit disclosed a value")
	}
}

func TestUseAuditRetainsFinalRightsDecision(t *testing.T) {
	for _, word := range []string{"denied", "not_granted", "unknown_action", "forbidden", "invalid", "unavailable"} {
		for _, scoped := range []bool{false, true} {
			for _, phase := range []string{"check", "before_get", "after_get"} {
				name := word + "/" + map[bool]string{false: "authorized", true: "scoped"}[scoped] + "/" + phase
				t.Run(name, func(t *testing.T) {
					m := &countedBackend{memoryBackend: newMemory()}
					h := open(t, Config{Backend: m})
					h.Store(owner, "", registration("alpha"))
					finalAt := 2
					if phase == "after_get" {
						finalAt = 3
					}
					calls := 0
					current := func() Authorization {
						calls++
						if calls == finalAt {
							return useAuditDecision(word)
						}
						return useAuditDecision("permitted")
					}
					var outcome wire.ApplyOutcome
					var headers map[string]string
					if scoped {
						authorization := ScopedAuthorization{Admit: func() Authorization { return useAuditDecision("permitted") }, Check: func(string) Authorization { return current() }}
						if phase == "check" {
							outcome = h.CheckScoped(context.Background(), use("alpha", "huggingface.co"), authorization).Outcome
						} else {
							r := h.ApplyScoped(context.Background(), use("alpha", "huggingface.co"), authorization)
							outcome, headers = r.Outcome, r.Headers
						}
					} else {
						var evidence Authorization
						guard := func() AuthorizationOutcome {
							evidence = current()
							return evidence.Outcome
						}
						if phase == "check" {
							outcome = h.CheckAuthorized(context.Background(), use("alpha", "huggingface.co"), permit("permitted"), guard, &evidence).Outcome
						} else {
							r := h.ApplyAuthorized(context.Background(), use("alpha", "huggingface.co"), permit("permitted"), guard, &evidence)
							outcome, headers = r.Outcome, r.Headers
						}
					}
					want, detail := wire.ApplyOutcomeNotPermitted, word
					if useAuditDecision(word).Outcome == AuthorizationUnavailable {
						want, detail = wire.ApplyOutcomeUnavailable, "rights:"+word
					}
					if outcome != want || len(headers) != 0 || calls != finalAt {
						t.Fatalf("final refusal: %s, headers=%d, calls=%d", outcome, len(headers), calls)
					}
					wantGets := int32(0)
					if phase == "after_get" {
						wantGets = 1
					}
					if m.gets.Load() != wantGets || strings.Contains(string(m.last), testSecret) {
						t.Fatal("refusal read early or retained backend scratch")
					}
					assertUseAudit(t, h, detail)
				})
			}
		}
	}
}

func TestUseAuditDoesNotReuseStaleOrUntrustedRightsEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, word, want string
		decision         AuthorizationOutcome
		write            bool
	}{
		{"native_refusal", "", "not_permitted", AuthorizationDenied, false},
		{"context_refusal", "", "unavailable", AuthorizationUnavailable, false},
		{"untrusted_detail", testSecret, "not_permitted", AuthorizationDenied, true},
		{"inconsistent_detail", "denied", "unavailable", AuthorizationUnavailable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := open(t, Config{Backend: newMemory()})
			h.Store(owner, "", registration("alpha"))
			evidence := useAuditDecision("denied")
			calls := 0
			guard := func() AuthorizationOutcome {
				calls++
				if calls == 1 {
					// A prior Rights word cannot survive the later guard.
					evidence = useAuditDecision("denied")
					return Authorized
				}
				if tc.write {
					evidence = Authorization{Outcome: tc.decision, RightsOutcome: tc.word}
				}
				return tc.decision
			}
			r := h.ApplyAuthorized(context.Background(), use("alpha", "huggingface.co"), permit("permitted"), guard, &evidence)
			if r.Outcome == wire.ApplyOutcomeApplied || len(r.Headers) != 0 || calls != 2 {
				t.Fatal("final non-Rights refusal applied")
			}
			assertUseAudit(t, h, tc.want)
		})
	}
}

func TestScopedUseAdmissionAuditRetainsRightsDecision(t *testing.T) {
	for _, word := range []string{"denied", "not_granted", "unknown_action", "forbidden", "invalid", "unavailable"} {
		for _, read := range []bool{false, true} {
			t.Run(word+map[bool]string{false: "/check", true: "/apply"}[read], func(t *testing.T) {
				m := &countedBackend{memoryBackend: newMemory()}
				h := open(t, Config{Backend: m})
				h.Store(owner, "", registration("alpha"))
				authorization := ScopedAuthorization{Admit: func() Authorization { return useAuditDecision(word) }, Check: func(string) Authorization { panic("refused admission reached quiet check") }}
				if read {
					h.ApplyScoped(context.Background(), use("alpha", "huggingface.co"), authorization)
				} else {
					h.CheckScoped(context.Background(), use("alpha", "huggingface.co"), authorization)
				}
				if m.gets.Load() != 0 {
					t.Fatal("refused admission read value")
				}
				detail := word
				if useAuditDecision(word).Outcome == AuthorizationUnavailable {
					detail = "rights:" + word
				}
				assertUseAudit(t, h, detail)
			})
		}
	}
}

func TestUseAuditBlockDuringBackendWait(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		t.Run(map[bool]string{false: "authorized", true: "scoped"}[scoped], func(t *testing.T) {
			m := &countedBackend{memoryBackend: newMemory(), entered: make(chan struct{}), resume: make(chan struct{})}
			h := open(t, Config{Backend: m})
			h.Store(owner, "", registration("alpha"))
			var blocked atomic.Bool
			current := func() Authorization {
				if blocked.Load() {
					return useAuditDecision("denied")
				}
				return useAuditDecision("permitted")
			}
			done := make(chan wire.ApplyResult, 1)
			go func() {
				if scoped {
					a := ScopedAuthorization{Admit: current, Check: func(string) Authorization { return current() }}
					done <- h.ApplyScoped(context.Background(), use("alpha", "huggingface.co"), a)
				} else {
					var evidence Authorization
					guard := func() AuthorizationOutcome {
						evidence = current()
						return evidence.Outcome
					}
					done <- h.ApplyAuthorized(context.Background(), use("alpha", "huggingface.co"), permit("permitted"), guard, &evidence)
				}
			}()
			<-m.entered
			blocked.Store(true)
			close(m.resume)
			r := <-done
			if r.Outcome != wire.ApplyOutcomeNotPermitted || len(r.Headers) != 0 || m.gets.Load() != 1 || strings.Contains(string(m.last), testSecret) {
				t.Fatal("otherwise-permitted backend wait released blocked headers or scratch")
			}
			assertUseAudit(t, h, "denied")
		})
	}
}
