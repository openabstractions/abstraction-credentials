package credentials

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	rightsclient "github.com/openabstractions/abstraction-rights/go/client"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
	cursorcodec "github.com/openabstractions/abstraction-watch/go/cursor"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/go/recordfile"
	"github.com/openabstractions/abstraction-identity/remote"
)

// Rights actions the holder and applier enforce, and their resources.
const (
	ActionManage    = "abstraction.credentials/holder.manage"
	ActionRead      = "abstraction.credentials/holder.read"
	ActionApply     = "abstraction.credentials/apply"
	ResourceAccount = "account"
	// HolderContract and ApplierContract are the wire contract names.
	HolderContract  = "abstraction.credentials/holder@1"
	ApplierContract = "abstraction.credentials/applier@1"
)

// ResourceFor is the rights resource of applying one named credential.
func ResourceFor(name string) string { return "credential:" + name }

// Decider asks the decision point about one subject. It returns the rights
// DecisionOutcome word; an error means no decision was obtained.
type Decider func(ctx context.Context, subject wire.Subject, action, resource string) (string, error)

// Config selects the store and bounds. Zero bounds take the defaults below.
type Config struct {
	// Backend is the one configured platform store. Nil means no_secure_store.
	Backend Backend
	// MachineScope marks a machine-scope runtime, which refuses with
	// no_secure_store in this version whatever Backend is.
	MachineScope bool
	// Namespace prefixes every platform store key: <namespace>/<account>/<name>/<revision>.
	// Empty selects DefaultNamespace. Tests use a unique namespace so they never
	// touch the items of a real installation.
	Namespace string
	// StatePath is the absolute service-owned metadata file. Empty keeps
	// metadata in memory for the holder's lifetime.
	StatePath          string
	MaxCredentials     int
	TombstoneRetention time.Duration
	AuditRetention     time.Duration
	AuditCapacity      int
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
	// OnError receives provider failures that no reply carries. Messages never
	// contain secret bytes.
	OnError func(error)
}

const (
	DefaultNamespace          = "openabstractions"
	DefaultMaxCredentials     = 64
	DefaultTombstoneRetention = 24 * time.Hour
	DefaultAuditRetention     = 30 * 24 * time.Hour
	DefaultAuditCapacity      = 4096
	maxCursorBytes            = 256
)

// SupportedKinds are the kinds this provider's applier can apply.
var SupportedKinds = []string{"bearer", "header"}

// KindLocalKey is the kind the runtime holds a gateway window's local key as
// (abstraction.inference local_key_kinds). Only StoreLocalKey registers it;
// Store refuses it as unsupported_kind, Apply and Check read unsupported_kind,
// and VerifyLocalKey compares a presented key with it.
const KindLocalKey = "openabstractions/local-key@1"

type record struct {
	Name         string       `json:"name"`
	Kind         string       `json:"kind"`
	Revision     string       `json:"revision"`
	State        wire.State   `json:"state"`
	Scope        wire.Scope   `json:"scope"`
	RegisteredBy wire.Subject `json:"registered_by"`
	Registered   time.Time    `json:"registered"`
	Expires      *time.Time   `json:"expires,omitempty"`
	Header       string       `json:"header,omitempty"`
	LastApplied  *time.Time   `json:"last_applied,omitempty"`
	Revoked      *time.Time   `json:"revoked,omitempty"`
	Key          string       `json:"key,omitempty"`
}

type stateFile struct {
	Version    int                           `json:"version"`
	Counter    uint64                        `json:"counter"`
	Garbage    []string                      `json:"garbage"`
	Accounts   map[string]map[string]*record `json:"accounts"`
	AuditEpoch string                        `json:"audit_epoch,omitempty"`
	Audit      map[string]*journal           `json:"audit,omitempty"`
}

type journal struct {
	Next    int64             `json:"next"`
	Entries []wire.AuditEntry `json:"entries"`
	Times   []time.Time       `json:"times"`
}

// Holder is safe for concurrent use.
type Holder struct {
	mu    sync.Mutex
	cfg   Config
	epoch string
	state stateFile
	// keyChanged holds the functions OnLocalKeyChange added; keyChangedMu
	// guards the slice, never a call.
	keyChangedMu sync.Mutex
	keyChanged   []*func() error
	// wrapCreating holds, by account, the wrapping key creation running in
	// this holder; it closes when that creation ends. Guarded by mu.
	wrapCreating map[string]chan struct{}
}

// OnLocalKeyChange adds changed, called after each committed revoke or
// rotation of a local key (KindLocalKey), before that method returns, and
// after a read that finds a local key the holder recorded gone from its
// store (VerifyLocalKey reads lost). A gateway window adds one to check its
// live sessions again, so a revoked key ends them before the revoke returns
// (abstraction-inference INF-W8). The functions run in the order they were
// added, outside the holder's lock, and may read the holder. An error makes
// the revoke or rotation read unavailable while the change stays committed,
// as rights RIGHTS-R23 says of the decision policy; a read's call runs on a
// goroutine of its own, and its error goes to Config.OnError. The returned
// function removes changed for every change after it returns; it does not
// wait for a call already running. A nil changed adds nothing.
func (h *Holder) OnLocalKeyChange(changed func() error) (remove func()) {
	if changed == nil {
		return func() {}
	}
	entry := &changed
	h.keyChangedMu.Lock()
	h.keyChanged = append(h.keyChanged, entry)
	h.keyChangedMu.Unlock()
	return func() {
		h.keyChangedMu.Lock()
		defer h.keyChangedMu.Unlock()
		h.keyChanged = slices.DeleteFunc(slices.Clone(h.keyChanged), func(e *func() error) bool { return e == entry })
	}
}

// localKeyChanged calls every OnLocalKeyChange function and joins their
// errors. Callers hold no holder lock.
func (h *Holder) localKeyChanged() error {
	h.keyChangedMu.Lock()
	changed := h.keyChanged
	h.keyChangedMu.Unlock()
	var err error
	for _, call := range changed {
		err = errors.Join(err, (*call)())
	}
	return err
}

// openHolderState lets a reader retain the previous holder record while
// the holder publishes its successor.
func openHolderState(path string) (*os.File, error) {
	return recordfile.Open(path)
}

func readHolderStateBytes(path string) ([]byte, error) {
	f, err := openHolderState(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// Open loads StatePath when present and removes store items a crash left
// behind. It performs no discovery and reads no environment.
func Open(cfg Config) (*Holder, error) {
	if cfg.Namespace == "" {
		cfg.Namespace = DefaultNamespace
	}
	if !namespacePattern.MatchString(cfg.Namespace) {
		return nil, errors.New("credentials: invalid store namespace")
	}
	if cfg.MaxCredentials == 0 {
		cfg.MaxCredentials = DefaultMaxCredentials
	}
	if cfg.TombstoneRetention == 0 {
		cfg.TombstoneRetention = DefaultTombstoneRetention
	}
	if cfg.AuditRetention == 0 {
		cfg.AuditRetention = DefaultAuditRetention
	}
	if cfg.AuditCapacity == 0 {
		cfg.AuditCapacity = DefaultAuditCapacity
	}
	if cfg.MaxCredentials < 1 || cfg.MaxCredentials > 64 || cfg.TombstoneRetention < 0 || cfg.AuditRetention < 0 || cfg.AuditCapacity < 1 {
		return nil, errors.New("credentials: invalid bounds")
	}
	if cfg.StatePath != "" && !filepath.IsAbs(cfg.StatePath) {
		return nil, errors.New("credentials: state path must be absolute")
	}
	if cfg.Backend != nil && (cfg.Backend.MaxSecretBytes() < 1 || cfg.Backend.MaxSecretBytes() > MaxSecretBytes) {
		return nil, errors.New("credentials: backend secret bound outside 1..4096")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var epoch [8]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return nil, err
	}
	h := &Holder{cfg: cfg, epoch: hex.EncodeToString(epoch[:]),
		state: stateFile{Version: 1, Accounts: map[string]map[string]*record{}}}
	if cfg.StatePath != "" {
		data, err := readHolderStateBytes(cfg.StatePath)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, fmt.Errorf("credentials: read state: %w", err)
		default:
			var loaded stateFile
			if err := json.Unmarshal(data, &loaded); err != nil || loaded.Version != 1 && loaded.Version != revokingStateVersion {
				return nil, errors.New("credentials: state file unreadable")
			}
			if loaded.Accounts == nil {
				loaded.Accounts = map[string]map[string]*record{}
			}
			h.state = loaded
		}
	}
	// A backend running with a weaker guarantee than its store word says so
	// once, as a compiled label.
	if d, ok := cfg.Backend.(degradable); ok {
		if reason := d.degraded(); reason != "" {
			h.report(fmt.Errorf("credentials: backend %s", reason))
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	changed, err := h.restoreAudit()
	if err != nil {
		return nil, err
	}
	if changed {
		if err := h.save(); err != nil {
			return nil, fmt.Errorf("credentials: save audit epoch: %w", err)
		}
	}
	h.completeRevokes()
	h.collectGarbage()
	return h, nil
}

// degradable is a backend that can run with a weaker guarantee than its store
// word promises, such as the Credential Manager without its session lock.
type degradable interface{ degraded() string }

func (h *Holder) report(err error) {
	if err != nil && h.cfg.OnError != nil {
		h.cfg.OnError(err)
	}
}

// reportBackend keeps provider diagnostics out of the holder's report sink.
// Operations are compiled labels; no key, value, backend text or wrapped cause
// crosses this boundary. State-file errors use report separately.
func (h *Holder) reportBackend(operation string, err error) {
	if err == nil {
		return
	}
	status := "failed"
	if errors.Is(err, ErrNotFound) {
		status = "not_found"
	} else if errors.Is(err, ErrLocked) {
		status = "locked"
	} else if errors.Is(err, ErrUnavailable) {
		status = "unavailable"
	}
	h.report(fmt.Errorf("credentials: backend %s %s", operation, status))
}

func (h *Holder) collectGarbage() {
	if h.cfg.Backend == nil || len(h.state.Garbage) == 0 {
		return
	}
	kept := h.state.Garbage[:0]
	for _, key := range h.state.Garbage {
		if err := h.cfg.Backend.Delete(key); err != nil {
			h.reportBackend("garbage_delete", err)
			kept = append(kept, key)
		}
	}
	h.state.Garbage = kept
	h.report(h.save())
}

func (h *Holder) save() error {
	if h.cfg.StatePath == "" {
		return nil
	}
	// A file holding a revoking record is version 2, which a runtime that
	// does not know revoking refuses rather than hand out its secret.
	state := h.state
	state.Version = 1
	for _, records := range state.Accounts {
		for _, r := range records {
			if r.State == stateRevoking {
				state.Version = revokingStateVersion
			}
		}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(h.cfg.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".credentials-state-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	//unchecked: best-effort permission tightening; CreateTemp's own default mode is already private on every supported platform
	_ = tmp.Chmod(0o600)
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = replaceHolderState(name, h.cfg.StatePath)
	}
	if err != nil {
		//unchecked: best-effort temp-file cleanup on a path that already returns a definite error
		os.Remove(name)
	}
	return err
}

// Limits reports the provider-declared bounds.
func (h *Holder) Limits() wire.Limits {
	store, max := StoreNone, int64(MaxSecretBytes)
	if h.cfg.Backend != nil && !h.cfg.MachineScope {
		store, max = h.cfg.Backend.Name(), int64(h.cfg.Backend.MaxSecretBytes())
	}
	return wire.Limits{MaxCredentials: int64(h.cfg.MaxCredentials), MaxSecretBytes: max,
		TombstoneRetentionMs: h.cfg.TombstoneRetention.Milliseconds(), AuditRetentionMs: h.cfg.AuditRetention.Milliseconds(),
		AuditCapacity: int64(h.cfg.AuditCapacity), SecureStore: wire.SecureStore(store), SupportedKinds: slices.Clone(SupportedKinds)}
}

// awaitStore lets a store that is reopening finish within ctx before the call
// takes the holder lock, so calls under that lock find it open or try once.
func (h *Holder) awaitStore(ctx context.Context) {
	if ctx == nil {
		return
	}
	if r, ok := h.store().(*recoveringStore); ok {
		r.await(ctx)
	}
}

func (h *Holder) store() Backend {
	if h.cfg.MachineScope {
		return nil
	}
	return h.cfg.Backend
}

var (
	namePattern      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	namespacePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	ownedKind        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9_.-]{0,62}@[1-9][0-9]{0,5}$`)
	consumerPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}/[a-z0-9][a-z0-9._-]{0,62}@[1-9][0-9]{0,5}$`)
	hostLabel        = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	headerToken      = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
)

func validHost(host string) bool {
	if len(host) < 1 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validSubject(s wire.Subject) bool {
	return s.Account != "" && len(s.Account) <= 128 && identity.ValidSubjectProgram(s.Program) &&
		!strings.ContainsAny(s.Account+s.Program, "\x00\r\n")
}

func unique(values []string, min, max int, valid func(string) bool) bool {
	if len(values) < min || len(values) > max {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		if !valid(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

// headerSafe refuses bytes that could end or split a header line.
func headerSafe(secret []byte) bool {
	for _, c := range secret {
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

func (h *Holder) validExpiry(value string) (*time.Time, bool) {
	if value == "" {
		return nil, true
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || !t.After(h.cfg.Now()) {
		return nil, false
	}
	t = t.UTC()
	return &t, true
}

func (h *Holder) nextRevision() (string, error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	h.state.Counter++
	return strconv.FormatUint(h.state.Counter, 10) + "-" + hex.EncodeToString(suffix[:]), nil
}

func (h *Holder) storeKey(account, name, revision string) string {
	return h.cfg.Namespace + "/" + account + "/" + name + "/" + revision
}

// stamp spells the definition's rfc3339-micros write grammar.
func stamp(t time.Time) string { return wire.FormatTimestamp(t) }

func metadata(r *record) *wire.Metadata {
	m := &wire.Metadata{Name: r.Name, Kind: r.Kind, Revision: r.Revision, State: publicState(r),
		Scope:        wire.Scope{Targets: slices.Clone(r.Scope.Targets), Consumers: slices.Clone(r.Scope.Consumers)},
		RegisteredBy: r.RegisteredBy, Registered: stamp(r.Registered), Header: r.Header}
	if r.Expires != nil {
		m.Expires = stamp(*r.Expires)
	}
	if r.LastApplied != nil {
		m.LastApplied = stamp(*r.LastApplied)
	}
	return m
}

// restoreAudit admits the old state layout and checks the journal's stored
// sequence before it serves cursors. The List epoch remains per-open.
func (h *Holder) restoreAudit() (bool, error) {
	changed := false
	if h.state.AuditEpoch == "" && len(h.state.Audit) == 0 {
		h.state.AuditEpoch = h.epoch
		changed = true
	}
	epoch, err := hex.DecodeString(h.state.AuditEpoch)
	if err != nil || len(epoch) != 8 || hex.EncodeToString(epoch) != h.state.AuditEpoch {
		return false, errors.New("credentials: invalid audit epoch")
	}
	if h.state.Audit == nil {
		h.state.Audit = map[string]*journal{}
	}
	cutoff := h.cfg.Now().Add(-h.cfg.AuditRetention)
	for account, j := range h.state.Audit {
		if account == "" || j == nil || j.Next <= int64(len(j.Entries)) || len(j.Entries) != len(j.Times) {
			return false, errors.New("credentials: invalid audit journal")
		}
		for i, entry := range j.Entries {
			if entry.Sequence != j.Next-int64(len(j.Entries)-i) || entry.Time != stamp(j.Times[i]) {
				return false, errors.New("credentials: invalid audit journal entry")
			}
		}
		if drop := j.auditDrop(cutoff, h.cfg.AuditCapacity); drop > 0 {
			j.Entries, j.Times = slices.Clone(j.Entries[drop:]), slices.Clone(j.Times[drop:])
			changed = true
		}
	}
	return changed, nil
}

func (j *journal) auditDrop(cutoff time.Time, capacity int) int {
	drop := max(0, len(j.Entries)-capacity)
	for drop < len(j.Times) && j.Times[drop].Before(cutoff) {
		drop++
	}
	return drop
}

// saveJournal commits audit and any staged credential state in one save.
// The caller owns rollback of its credential state on failure.
func (h *Holder) saveJournal(account string, next *journal) error {
	prior := h.state.Audit[account]
	h.state.Audit[account] = next
	if err := h.save(); err != nil {
		if prior != nil {
			h.state.Audit[account] = prior
		} else {
			delete(h.state.Audit, account)
		}
		h.report(err)
		return err
	}
	return nil
}

func (h *Holder) saveAudit(account string, entries ...wire.AuditEntry) error {
	next := journal{Next: 1}
	if prior := h.state.Audit[account]; prior != nil {
		next = journal{Next: prior.Next, Entries: slices.Clone(prior.Entries), Times: slices.Clone(prior.Times)}
	}
	if next.Next > math.MaxInt64-int64(len(entries)) {
		err := errors.New("credentials: audit sequence exhausted")
		h.report(err)
		return err
	}
	now := h.cfg.Now().UTC()
	for _, entry := range entries {
		entry.Sequence, entry.Time = next.Next, stamp(now)
		next.Next++
		next.Entries = append(next.Entries, entry)
		next.Times = append(next.Times, now)
	}
	drop := next.auditDrop(now.Add(-h.cfg.AuditRetention), h.cfg.AuditCapacity)
	next.Entries = slices.Delete(next.Entries, 0, drop)
	next.Times = slices.Delete(next.Times, 0, drop)
	return h.saveJournal(account, &next)
}

// sweep advances due records and their audit in one save.
func (h *Holder) sweep(account string) error {
	records := h.state.Accounts[account]
	now := h.cfg.Now()
	var next map[string]*record
	var entries []wire.AuditEntry
	for name, r := range records {
		switch {
		case r.State == "active" && r.Expires != nil && !now.Before(*r.Expires):
			if next == nil {
				next = maps.Clone(records)
			}
			expired := *r
			expired.State = "expired"
			next[name] = &expired
			entries = append(entries, wire.AuditEntry{Event: "expired", Name: name, Revision: r.Revision})
		case r.State == "revoked" && r.Revoked != nil && now.Sub(*r.Revoked) >= h.cfg.TombstoneRetention:
			if next == nil {
				next = maps.Clone(records)
			}
			delete(next, name)
			entries = append(entries, wire.AuditEntry{Event: "retired", Name: name, Revision: r.Revision})
		}
	}
	if next == nil {
		return nil
	}
	h.state.Accounts[account] = next
	if err := h.saveAudit(account, entries...); err != nil {
		h.state.Accounts[account] = records
		return err
	}
	return nil
}

// saveLost commits a missing backend item and the audit of the operation
// that found it. The caller has already checked the current revision.
func (h *Holder) saveLost(account string, r *record, entries ...wire.AuditEntry) error {
	prior := r.State
	r.State = wire.StateLost
	lost := wire.AuditEntry{Event: "lost", Name: r.Name, Revision: r.Revision}
	if err := h.saveAudit(account, append([]wire.AuditEntry{lost}, entries...)...); err != nil {
		r.State = prior
		return err
	}
	return nil
}

func subjectPtr(s wire.Subject) *wire.Subject { return &s }

// Store registers one secret for caller's account. The caller is the subject
// the receiving boundary bound; authorization happens before this call. The
// secret slice is zeroed before Store returns.
func (h *Holder) Store(caller wire.Subject, expected string, reg wire.Registration) wire.StoreResult {
	return h.register(caller, expected, reg, false, nil, false, UnlockWait{})
}

// StoreLocalKey registers a local key the runtime minted, as kind
// KindLocalKey, for caller's account. It is not reachable through holder@1.
func (h *Holder) StoreLocalKey(caller wire.Subject, reg wire.Registration) wire.StoreResult {
	if reg.Kind != KindLocalKey {
		defer clear(reg.Secret)
		return wire.StoreResult{Outcome: wire.StoreOutcomeInvalid}
	}
	return h.register(caller, "", reg, true, nil, false, UnlockWait{})
}

// register runs one Store. When w allows it and the admitted write found the
// store locked, it asks the OS to unlock outside the holder mutex and runs the
// whole Store once more, admission included.
func (h *Holder) register(caller wire.Subject, expected string, reg wire.Registration, localKey bool, guard AuthorizationGuard, scoped bool, w UnlockWait) wire.StoreResult {
	defer clear(reg.Secret)
	h.awaitStore(w.ctx)
	result, locked := h.registerOnce(caller, expected, reg, localKey, guard, scoped)
	if !locked {
		return result
	}
	if retry, _ := h.unlock(caller, w); retry {
		result, _ = h.registerOnce(caller, expected, reg, localKey, guard, scoped)
	}
	return result
}

// registerOnce reports locked when an admitted, valid write failed on a
// locked store.
func (h *Holder) registerOnce(caller wire.Subject, expected string, reg wire.Registration, localKey bool, guard AuthorizationGuard, scoped bool) (result wire.StoreResult, locked bool) {
	refuse := func(outcome wire.StoreOutcome) (wire.StoreResult, bool) {
		return wire.StoreResult{Outcome: outcome}, false
	}
	if !validSubject(caller) || !ValidName(reg.Name) || len(expected) > 128 ||
		!unique(reg.Scope.Targets, 1, 16, validHost) || !unique(reg.Scope.Consumers, 1, 8, ValidConsumer) {
		return refuse(wire.StoreOutcomeInvalid)
	}
	if !localKey && !slices.Contains(SupportedKinds, reg.Kind) {
		if ValidKind(reg.Kind) {
			return refuse(wire.StoreOutcomeUnsupportedKind)
		}
		return refuse(wire.StoreOutcomeInvalid)
	}
	if (reg.Kind == "header") != (reg.Header != "") || (reg.Header != "" && !headerToken.MatchString(reg.Header)) {
		return refuse(wire.StoreOutcomeInvalid)
	}
	expires, ok := h.validExpiry(reg.Expires)
	if !ok || len(reg.Secret) < 1 || len(reg.Secret) > MaxSecretBytes || !headerSafe(reg.Secret) {
		return refuse(wire.StoreOutcomeInvalid)
	}
	backend := h.store()
	if backend == nil {
		return refuse(wire.StoreOutcomeNoSecureStore)
	}
	if len(reg.Secret) > backend.MaxSecretBytes() {
		return refuse(wire.StoreOutcomeInvalid)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sweep(caller.Account) != nil {
		return refuse(wire.StoreOutcomeUnavailable)
	}
	if decision := runGuard(guard); decision != Authorized {
		if decision == AuthorizationDenied {
			return refuse(wire.StoreOutcomeForbidden)
		}
		return refuse(wire.StoreOutcomeUnavailable)
	}
	records := h.state.Accounts[caller.Account]
	if existing := records[reg.Name]; existing != nil {
		if scoped && !savedSecret(existing) {
			return refuse(wire.StoreOutcomeUnsupportedKind)
		}
		return wire.StoreResult{Outcome: wire.StoreOutcomeConflict, Revision: existing.Revision, Current: metadata(existing)}, false
	}
	if expected != "" {
		return refuse(wire.StoreOutcomeConflict)
	}
	if len(records) >= h.cfg.MaxCredentials {
		return refuse(wire.StoreOutcomeExhausted)
	}
	revision, err := h.nextRevision()
	if err != nil {
		h.report(err)
		return refuse(wire.StoreOutcomeUnavailable)
	}
	key := h.storeKey(caller.Account, reg.Name, revision)
	if err := h.write(backend, key, reg.Secret); err != nil {
		return wire.StoreResult{Outcome: wire.StoreOutcomeUnavailable}, errors.Is(err, ErrLocked)
	}
	r := &record{Name: reg.Name, Kind: reg.Kind, Revision: revision, State: "active",
		Scope:        wire.Scope{Targets: slices.Clone(reg.Scope.Targets), Consumers: slices.Clone(reg.Scope.Consumers)},
		RegisteredBy: caller, Registered: h.cfg.Now().UTC(), Expires: expires, Header: reg.Header, Key: key}
	if records == nil {
		records = map[string]*record{}
		h.state.Accounts[caller.Account] = records
	}
	records[reg.Name] = r
	h.forget(key)
	if err := h.saveAudit(caller.Account, wire.AuditEntry{Event: "stored", Name: reg.Name, Revision: revision, Subject: subjectPtr(caller), Outcome: "stored"}); err != nil {
		delete(records, reg.Name)
		h.reportBackend("store_cleanup_delete", backend.Delete(key))
		return refuse(wire.StoreOutcomeUnavailable)
	}
	return wire.StoreResult{Outcome: wire.StoreOutcomeStored, Revision: revision, Current: metadata(r)}, false
}

// write records key as garbage, then writes the item. A crash between the two
// leaves a garbage key that the next Open removes. A failed write returns its
// error; callers read it only as unavailable or locked.
func (h *Holder) write(backend Backend, key string, secret []byte) error {
	h.state.Garbage = append(h.state.Garbage, key)
	if err := h.save(); err != nil {
		h.state.Garbage = h.state.Garbage[:len(h.state.Garbage)-1]
		h.report(err)
		return err
	}
	if err := backend.Put(key, secret); err != nil {
		h.reportBackend("put", err)
		h.forget(key)
		h.report(h.save())
		return err
	}
	return nil
}

func (h *Holder) forget(key string) {
	if i := slices.Index(h.state.Garbage, key); i >= 0 {
		h.state.Garbage = slices.Delete(h.state.Garbage, i, i+1)
	}
}

// Rotate replaces the bytes and expiry of an existing record. The secret slice
// is zeroed before Rotate returns.
func (h *Holder) Rotate(caller wire.Subject, expected string, rotation wire.Rotation) wire.RotateResult {
	return h.rotate(caller, expected, rotation, nil, false, UnlockWait{})
}

// rotate runs one Rotate and, as register does, runs it once more after an OS
// unlock when w allows it and the admitted write found the store locked.
func (h *Holder) rotate(caller wire.Subject, expected string, rotation wire.Rotation, guard AuthorizationGuard, scoped bool, w UnlockWait) wire.RotateResult {
	defer clear(rotation.Secret)
	h.awaitStore(w.ctx)
	result, locked, localKey := h.rotateOnce(caller, expected, rotation, guard, scoped)
	if locked {
		if retry, _ := h.unlock(caller, w); retry {
			result, _, localKey = h.rotateOnce(caller, expected, rotation, guard, scoped)
		}
	}
	// A rotated local key reaches the sessions it opened before Rotate
	// returns (OnLocalKeyChange).
	if localKey && result.Outcome == wire.RotateOutcomeRotated {
		if err := h.localKeyChanged(); err != nil {
			h.report(err)
			return wire.RotateResult{Outcome: wire.RotateOutcomeUnavailable}
		}
	}
	return result
}

// rotateOnce reports localKey when the record it rotated is a local key.
func (h *Holder) rotateOnce(caller wire.Subject, expected string, rotation wire.Rotation, guard AuthorizationGuard, scoped bool) (result wire.RotateResult, locked, localKey bool) {
	name, secret := rotation.Name, rotation.Secret
	refuse := func(outcome wire.RotateOutcome) (wire.RotateResult, bool, bool) {
		return wire.RotateResult{Outcome: outcome}, false, false
	}
	due, ok := h.validExpiry(rotation.Expires)
	if !validSubject(caller) || !ValidName(name) || expected == "" || len(expected) > 128 || !ok ||
		len(secret) < 1 || len(secret) > MaxSecretBytes || !headerSafe(secret) {
		return refuse(wire.RotateOutcomeInvalid)
	}
	backend := h.store()
	if backend == nil {
		return refuse(wire.RotateOutcomeNoSecureStore)
	}
	if len(secret) > backend.MaxSecretBytes() {
		return refuse(wire.RotateOutcomeInvalid)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sweep(caller.Account) != nil {
		return refuse(wire.RotateOutcomeUnavailable)
	}
	if decision := runGuard(guard); decision != Authorized {
		if decision == AuthorizationDenied {
			return refuse(wire.RotateOutcomeForbidden)
		}
		return refuse(wire.RotateOutcomeUnavailable)
	}
	r := h.state.Accounts[caller.Account][name]
	if scoped && !savedSecret(r) {
		return refuse(wire.RotateOutcomeForbidden)
	}
	if r == nil || publicState(r) == wire.StateRevoked {
		return refuse(wire.RotateOutcomeUnknown)
	}
	if wrapKeyRotation(r) {
		return refuse(wire.RotateOutcomeInvalid)
	}
	if expected != r.Revision {
		return wire.RotateResult{Outcome: wire.RotateOutcomeConflict, Revision: r.Revision, Current: metadata(r)}, false, false
	}
	revision, err := h.nextRevision()
	if err != nil {
		h.report(err)
		return refuse(wire.RotateOutcomeUnavailable)
	}
	key := h.storeKey(caller.Account, name, revision)
	if err := h.write(backend, key, secret); err != nil {
		return wire.RotateResult{Outcome: wire.RotateOutcomeUnavailable}, errors.Is(err, ErrLocked), false
	}
	previous := *r
	oldKey := r.Key
	r.Revision, r.Key, r.State, r.Expires = revision, key, "active", due
	h.forget(key)
	if oldKey != "" {
		h.state.Garbage = append(h.state.Garbage, oldKey)
	}
	if err := h.saveAudit(caller.Account, wire.AuditEntry{Event: "rotated", Name: name, Revision: revision, Subject: subjectPtr(caller), Outcome: "rotated"}); err != nil {
		*r = previous
		h.forget(oldKey)
		h.reportBackend("rotate_cleanup_delete", backend.Delete(key))
		return refuse(wire.RotateOutcomeUnavailable)
	}
	if oldKey != "" {
		if err := backend.Delete(oldKey); err == nil {
			h.forget(oldKey)
			h.report(h.save())
		} else {
			h.reportBackend("rotate_delete", err)
		}
	}
	return wire.RotateResult{Outcome: wire.RotateOutcomeRotated, Revision: revision, Current: metadata(r)}, false, r.Kind == KindLocalKey
}

// Revoke destroys the bytes and keeps a tombstone. A revoked local key
// reaches the functions OnLocalKeyChange added before Revoke returns.
func (h *Holder) Revoke(caller wire.Subject, expected, name string) wire.RevokeResult {
	return h.revoke(caller, expected, name, nil, false)
}

func (h *Holder) revoke(caller wire.Subject, expected, name string, guard AuthorizationGuard, scoped bool) wire.RevokeResult {
	result, localKey := h.revokeOnce(caller, expected, name, guard, scoped)
	// A local key that reads revoking verifies no more, even when its bytes
	// could not go yet: its sessions are checked again either way.
	if localKey {
		if err := h.localKeyChanged(); err != nil {
			h.report(err)
			return wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable}
		}
	}
	return result
}

// revokeOnce reports localKey when the record it moved to revoking is a
// local key.
func (h *Holder) revokeOnce(caller wire.Subject, expected, name string, guard AuthorizationGuard, scoped bool) (wire.RevokeResult, bool) {
	result := func(r wire.RevokeResult) (wire.RevokeResult, bool) { return r, false }
	if !validSubject(caller) || !ValidName(name) || expected == "" || len(expected) > 128 {
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeInvalid})
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sweep(caller.Account) != nil {
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable})
	}
	if decision := runGuard(guard); decision != Authorized {
		if decision == AuthorizationDenied {
			return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeForbidden})
		}
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable})
	}
	r := h.state.Accounts[caller.Account][name]
	if scoped && !savedSecret(r) {
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeForbidden})
	}
	if r == nil || r.State == "revoked" {
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeUnknown})
	}
	if expected != r.Revision {
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeConflict, Revision: r.Revision})
	}
	if r.Key != "" && h.cfg.Backend == nil {
		return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable})
	}
	// The record reads revoking on disk before its bytes go. A failure past
	// this point leaves a revoke that a later Revoke or the next Open
	// completes.
	if r.State != stateRevoking {
		previous := *r
		r.State = stateRevoking
		if err := h.save(); err != nil {
			*r = previous
			h.report(err)
			return result(wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable})
		}
	}
	// From here the key verifies no more, whether or not its bytes go now.
	localKey := r.Kind == KindLocalKey
	if err := h.completeRevoke(caller.Account, r, subjectPtr(caller)); err != nil {
		return wire.RevokeResult{Outcome: wire.RevokeOutcomeUnavailable}, localKey
	}
	return wire.RevokeResult{Outcome: wire.RevokeOutcomeRevoked, Revision: r.Revision}, localKey
}

// stateRevoking is the state file's word for a revoke whose bytes may still
// be held. It reads revoked outward (publicState): its secret is never handed
// out, and Revoke or the next Open deletes the bytes and saves revoked.
const stateRevoking wire.State = "revoking"

// revokingStateVersion is the state file's version while a record is
// revoking (Holder.save).
const revokingStateVersion = 2

// publicState is the record's state as the contract names it.
func publicState(r *record) wire.State {
	if r.State == stateRevoking {
		return wire.StateRevoked
	}
	return r.State
}

// completeRevoke deletes a revoking record's bytes and saves it revoked. Bytes
// the store no longer holds are already deleted. A failure is reported and
// returned, and the record stays revoking. Callers hold h.mu.
func (h *Holder) completeRevoke(account string, r *record, subject *wire.Subject) error {
	if r.Key != "" {
		if h.cfg.Backend == nil {
			return ErrUnavailable
		}
		if err := h.cfg.Backend.Delete(r.Key); err != nil && !errors.Is(err, ErrNotFound) {
			h.reportBackend("revoke_delete", err)
			return err
		}
		h.forget(r.Key)
	}
	now := h.cfg.Now().UTC()
	pending := *r
	pending.Key = ""
	r.State, r.Revoked, r.Key = wire.StateRevoked, &now, ""
	if err := h.saveAudit(account, wire.AuditEntry{Event: "revoked", Name: r.Name, Revision: r.Revision, Subject: subject, Outcome: "revoked"}); err != nil {
		// The bytes are gone; the record stays revoking until a save lands.
		*r = pending
		return err
	}
	return nil
}

// completeRevokes finishes every revoke that a failure or a stop left
// revoking. Callers hold h.mu.
func (h *Holder) completeRevokes() {
	for account, records := range h.state.Accounts {
		for _, r := range records {
			if r.State == stateRevoking {
				_ = h.completeRevoke(account, r, nil)
			}
		}
	}
}

func accountTag(account string) string {
	sum := sha256.Sum256([]byte(account))
	return hex.EncodeToString(sum[:8])
}

// RefusedMetadataPage is the contract's refusal shape: zero limits, no records,
// empty next and complete=false.
func RefusedMetadataPage(outcome wire.PageOutcome) wire.MetadataPage {
	return wire.MetadataPage{Outcome: outcome, Limits: wire.Limits{SupportedKinds: []string{}}, Records: []wire.Metadata{}}
}

// List pages the account's records, tombstones included, in name order.
func (h *Holder) List(account, cursor string, limit int64) wire.MetadataPage {
	return h.ListAuthorized(account, cursor, limit, nil)
}

// ListAuthorized uses the legacy account-wide admission and its shared block
// fence in the same owner lock as metadata disclosure.
func (h *Holder) ListAuthorized(account, cursor string, limit int64, guard AuthorizationGuard) wire.MetadataPage {
	refuse := func(outcome wire.PageOutcome) wire.MetadataPage {
		return RefusedMetadataPage(outcome)
	}
	if account == "" || limit < 1 || limit > 64 || len(cursor) > maxCursorBytes {
		return refuse(wire.PageOutcomeInvalid)
	}
	after := ""
	if cursor != "" {
		envelope, ok := (cursorcodec.Codec{Separator: ".", Scoped: true}).Parse(cursor)
		if !ok {
			return refuse(wire.PageOutcomeInvalid)
		}
		if !envelope.Bound(h.epoch, accountTag(account)) {
			return refuse(wire.PageOutcomeGap)
		}
		raw, err := hex.DecodeString(envelope.Payload)
		if err != nil {
			return refuse(wire.PageOutcomeInvalid)
		}
		after = string(raw)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sweep(account) != nil {
		return refuse(wire.PageOutcomeUnavailable)
	}
	if decision := runGuard(guard); decision != Authorized {
		if decision == AuthorizationDenied {
			return refuse(wire.PageOutcomeForbidden)
		}
		return refuse(wire.PageOutcomeUnavailable)
	}
	records := h.state.Accounts[account]
	names := make([]string, 0, len(records))
	for name := range records {
		if name > after {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	page := wire.MetadataPage{Outcome: wire.PageOutcomePage, Limits: h.Limits(), Records: []wire.Metadata{}, Complete: true}
	if int64(len(names)) > limit {
		names, page.Complete = names[:limit], false
	}
	for _, name := range names {
		page.Records = append(page.Records, *metadata(records[name]))
	}
	if !page.Complete {
		page.Next = (cursorcodec.Codec{Separator: ".", Scoped: true}).Encode(cursorcodec.Envelope{Epoch: h.epoch, Scope: accountTag(account), Payload: hex.EncodeToString([]byte(names[len(names)-1]))})
	}
	return page
}

// Audit pages the account's retained journal after cursor.
func (h *Holder) Audit(account, cursor string, maxEntries int64) wire.AuditPage {
	return h.AuditAuthorized(account, cursor, maxEntries, nil)
}

func (h *Holder) AuditAuthorized(account, cursor string, maxEntries int64, guard AuthorizationGuard) wire.AuditPage {
	refuse := func(outcome wire.PageOutcome) wire.AuditPage {
		return wire.AuditPage{Outcome: outcome, Entries: []wire.AuditEntry{}, Next: cursor}
	}
	if account == "" || maxEntries < 1 || maxEntries > 256 || len(cursor) > maxCursorBytes {
		return refuse(wire.PageOutcomeInvalid)
	}
	var after int64
	if cursor != "" {
		envelope, ok := (cursorcodec.Codec{Separator: ".", Scoped: true}).Parse(cursor)
		if !ok {
			return refuse(wire.PageOutcomeInvalid)
		}
		n, err := strconv.ParseInt(envelope.Payload, 10, 64)
		if err != nil || n < 0 {
			return refuse(wire.PageOutcomeInvalid)
		}
		if !envelope.Bound(h.state.AuditEpoch, accountTag(account)) {
			return refuse(wire.PageOutcomeGap)
		}
		after = n
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sweep(account) != nil {
		return refuse(wire.PageOutcomeUnavailable)
	}
	if decision := runGuard(guard); decision != Authorized {
		if decision == AuthorizationDenied {
			return refuse(wire.PageOutcomeForbidden)
		}
		return refuse(wire.PageOutcomeUnavailable)
	}
	j := h.state.Audit[account]
	if j == nil {
		j = &journal{Next: 1}
	}
	cutoff := h.cfg.Now().Add(-h.cfg.AuditRetention)
	if drop := j.auditDrop(cutoff, h.cfg.AuditCapacity); drop > 0 {
		next := &journal{Next: j.Next, Entries: slices.Clone(j.Entries[drop:]), Times: slices.Clone(j.Times[drop:])}
		if h.saveJournal(account, next) != nil {
			return refuse(wire.PageOutcomeUnavailable)
		}
		j = next
	}
	oldest := j.Next
	if len(j.Entries) > 0 {
		oldest = j.Entries[0].Sequence
	}
	if after >= j.Next || (cursor != "" && after < oldest-1) {
		return refuse(wire.PageOutcomeGap)
	}
	page := wire.AuditPage{Outcome: wire.PageOutcomePage, Entries: []wire.AuditEntry{}, Next: cursor, AtEnd: true}
	for _, entry := range j.Entries {
		if entry.Sequence <= after {
			continue
		}
		if int64(len(page.Entries)) == maxEntries {
			page.AtEnd = false
			break
		}
		if entry.Subject != nil {
			entry.Subject = subjectPtr(*entry.Subject)
		}
		page.Entries = append(page.Entries, entry)
	}
	if n := len(page.Entries); n > 0 {
		page.Next = (cursorcodec.Codec{Separator: ".", Scoped: true}).Encode(cursorcodec.Envelope{Epoch: h.state.AuditEpoch, Scope: accountTag(account), Payload: strconv.FormatInt(page.Entries[n-1].Sequence, 10)})
	} else if cursor == "" {
		page.Next = (cursorcodec.Codec{Separator: ".", Scoped: true}).Encode(cursorcodec.Envelope{Epoch: h.state.AuditEpoch, Scope: accountTag(account), Payload: strconv.FormatInt(oldest-1, 10)})
	}
	return page
}

// VerifyLocalKey compares presented with the local key held under name in
// account, in constant time, without applying or returning it. It returns
// verified, mismatch, unknown (no local key of that name), revoked, expired,
// lost, or unavailable when the platform store cannot be read.
func (h *Holder) VerifyLocalKey(account, name string, presented []byte) string {
	if account == "" || !ValidName(name) || len(presented) == 0 || len(presented) > MaxSecretBytes {
		return "unknown"
	}
	h.mu.Lock()
	if h.sweep(account) != nil {
		h.mu.Unlock()
		return "unavailable"
	}
	r := h.state.Accounts[account][name]
	switch {
	case r == nil || r.Kind != KindLocalKey:
		h.mu.Unlock()
		return "unknown"
	case r.State != "active":
		state := string(publicState(r))
		h.mu.Unlock()
		return state
	}
	backend, key, revision := h.store(), r.Key, r.Revision
	h.mu.Unlock()
	if backend == nil || key == "" {
		return "unavailable"
	}
	held, err := backend.Get(key)
	defer clear(held)
	if errors.Is(err, ErrNotFound) {
		h.mu.Lock()
		found := false
		if r := h.state.Accounts[account][name]; r != nil && r.Revision == revision && r.State == "active" {
			if err := h.saveLost(account, r); err != nil {
				h.mu.Unlock()
				return "unavailable"
			}
			found = true
		}
		h.mu.Unlock()
		// The key's loss reaches the sessions it opened. The read may run
		// inside one of their checks, so the call runs on its own.
		if found {
			go func() { h.report(h.localKeyChanged()) }()
		}
		return "lost"
	}
	if err != nil {
		h.reportBackend("verify_get", err)
		return "unavailable"
	}
	if subtle.ConstantTimeCompare(held, presented) != 1 {
		return "mismatch"
	}
	return "verified"
}

// Check evaluates a use without reading the secret.
func (h *Holder) Check(ctx context.Context, use wire.Use, decide Decider) wire.CheckResult {
	outcome, revision, _ := h.evaluate(ctx, use, decide, false, nil, false, nil, true)
	return wire.CheckResult{Outcome: outcome, Revision: revision}
}

// RecordCancel appends one `cancel` entry for use: a consuming service sent
// headers an earlier Apply returned, once more, only to cancel upstream work
// after that use was refused (CRED-A7). It reads no secret and decides
// nothing; a use that names no credential this account holds records the
// entry with no revision.
func (h *Holder) RecordCancel(use wire.Use) {
	if !validUse(use) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	revision := ""
	if r := h.state.Accounts[use.Subject.Account][use.Name]; r != nil {
		revision = r.Revision
	}
	_ = h.saveAudit(use.Subject.Account, wire.AuditEntry{Event: "cancel", Name: use.Name, Revision: revision, Subject: subjectPtr(use.Subject), Consumer: use.Consumer, Target: use.Target, Outcome: "cancel"})
}

// RecordCancelAtRevision records a cancel attempt for an earlier credential
// use while its exact revision is still eligible. The entry records the
// holder's check. Delivery and the upstream outcome are separate.
func (h *Holder) RecordCancelAtRevision(ctx context.Context, use wire.Use, revision string) bool {
	if revision == "" || !validUse(use) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.state.Accounts[use.Subject.Account][use.Name]
	if r == nil || r.Revision != revision || r.Key == "" || useEligibility(r, use, false) != 0 {
		return false
	}
	if r.Expires != nil && !h.cfg.Now().Before(*r.Expires) {
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	return h.saveAudit(use.Subject.Account, wire.AuditEntry{Event: "cancel", Name: use.Name, Revision: revision, Subject: subjectPtr(use.Subject), Consumer: use.Consumer, Target: use.Target, Outcome: "cancel"}) == nil
}

// Apply evaluates a use and returns the headers for one request.
func (h *Holder) Apply(ctx context.Context, use wire.Use, decide Decider) wire.ApplyResult {
	outcome, revision, headers := h.evaluate(ctx, use, decide, true, nil, false, nil, false)
	return wire.ApplyResult{Outcome: outcome, Revision: revision, Headers: headers}
}

func matchesTarget(scope []string, target string) bool {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	for _, host := range scope {
		if target == strings.ToLower(strings.TrimSuffix(host, ".")) {
			return true
		}
	}
	return false
}

// useEligibility checks the current record under the holder lock, after sweep.
// A name can be retired and registered again while its rights decision waits.
func useEligibility(r *record, use wire.Use, scoped bool) wire.ApplyOutcome {
	if scoped && !savedSecret(r) {
		return wire.ApplyOutcomeUnsupportedKind
	}
	switch {
	case r == nil:
		return wire.ApplyOutcomeUnknown
	case r.State != wire.StateActive:
		// Only an active record is used; any other state word refuses.
		if outcome, ok := wire.ParseApplyOutcome(string(publicState(r))); ok {
			return outcome
		}
		return wire.ApplyOutcomeUnavailable
	case !slices.Contains(SupportedKinds, r.Kind):
		return wire.ApplyOutcomeUnsupportedKind
	case use.Challenge != "":
		return wire.ApplyOutcomeInvalid
	case !slices.Contains(r.Scope.Consumers, use.Consumer):
		return wire.ApplyOutcomeConsumerRefused
	case !matchesTarget(r.Scope.Targets, use.Target):
		return wire.ApplyOutcomeTargetRefused
	}
	return 0
}

func useRevision(r *record, scoped bool) string {
	if r == nil || scoped && !savedSecret(r) {
		return ""
	}
	return r.Revision
}

func validUse(use wire.Use) bool {
	// Internal receiving hosts may apply for an admitted canonical remote
	// program, or for one OA box, a boxed job's bound subject (RIGHTS-B1).
	// Manager and reader actors retain validSubject's native proof.
	subject := use.Subject
	valid := validSubject(subject) || (subject.Account != "" && len(subject.Account) <= 128 &&
		!strings.ContainsAny(subject.Account+subject.Program, "\x00\r\n") &&
		(remote.ValidSubjectProgram(subject.Program) || identity.ValidOneBoxSubject(subject.Program)))
	return valid && ValidConsumer(use.Consumer) && ValidName(use.Name) && validHost(use.Target) && len(use.Challenge) <= 4096
}

// useAuthorizationDetail accepts only evidence consistent with the same guard
// result. Identity/context refusals carry no Rights word; arbitrary diagnostics
// cannot enter audit through this trusted callback seam.
func useAuthorizationDetail(v Authorization, decision AuthorizationOutcome) string {
	if v.Outcome != decision {
		return ""
	}
	switch decision {
	case AuthorizationDenied:
		outcome, _ := rightsclient.ParseDecisionOutcome(v.RightsOutcome)
		if outcome != rightsclient.DecisionOutcomePermitted && enforce.Evaluated(outcome) {
			return v.RightsOutcome
		}
	case AuthorizationUnavailable:
		switch v.RightsOutcome {
		case "forbidden", "invalid", "unavailable":
			return "rights:" + v.RightsOutcome
		}
	}
	return ""
}

func (h *Holder) evaluate(ctx context.Context, use wire.Use, decide Decider, read bool, guard AuthorizationGuard, scoped bool, evidence *Authorization, checkCurrentBinding bool) (wire.ApplyOutcome, string, map[string]string) {
	event := "checked"
	if read {
		event = "applied"
	}
	if !validUse(use) {
		return wire.ApplyOutcomeInvalid, "", nil
	}
	h.awaitStore(ctx)
	h.mu.Lock()
	account := use.Subject.Account
	auditEntry := func(outcome wire.ApplyOutcome, revision, detail string) wire.AuditEntry {
		if detail == "" {
			detail = outcome.String()
		}
		word := event
		if outcome != wire.ApplyOutcomeApplied {
			word = "refused"
		}
		return wire.AuditEntry{Event: word, Name: use.Name, Revision: revision, Subject: subjectPtr(use.Subject), Consumer: use.Consumer, Target: use.Target, Outcome: detail}
	}
	finish := func(outcome wire.ApplyOutcome, revision, detail string) (wire.ApplyOutcome, string, map[string]string) {
		if h.saveAudit(account, auditEntry(outcome, revision, detail)) != nil {
			return wire.ApplyOutcomeUnavailable, "", nil
		}
		return outcome, revision, nil
	}
	checkGuard := func() (AuthorizationOutcome, string) {
		// Each invocation must replace its own per-call evidence. Clear first so
		// a guard that only returns a classification cannot reuse prior Rights.
		if evidence != nil {
			*evidence = Authorization{}
		}
		decision := runGuard(guard)
		var current Authorization
		if evidence != nil {
			current = *evidence
		}
		return decision, useAuthorizationDetail(current, decision)
	}
	if h.sweep(account) != nil {
		h.mu.Unlock()
		return wire.ApplyOutcomeUnavailable, "", nil
	}
	if decision, detail := checkGuard(); decision != Authorized {
		outcome := wire.ApplyOutcomeUnavailable
		if decision == AuthorizationDenied {
			outcome = wire.ApplyOutcomeNotPermitted
		}
		result, revision, headers := finish(outcome, "", detail)
		h.mu.Unlock()
		return result, revision, headers
	}
	r := h.state.Accounts[account][use.Name]
	if outcome := useEligibility(r, use, scoped); outcome != 0 {
		result, revision, headers := finish(outcome, useRevision(r, scoped), "")
		h.mu.Unlock()
		return result, revision, headers
	}
	h.mu.Unlock()
	word := "unavailable"
	if decide != nil {
		decided, err := decide(ctx, use.Subject, ActionApply, ResourceFor(use.Name))
		if err == nil {
			word = decided
		} else {
			h.report(err)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sweep(account) != nil {
		return wire.ApplyOutcomeUnavailable, "", nil
	}
	if decision, detail := checkGuard(); decision != Authorized {
		outcome := wire.ApplyOutcomeUnavailable
		if decision == AuthorizationDenied {
			outcome = wire.ApplyOutcomeNotPermitted
		}
		return finish(outcome, "", detail)
	}
	r = h.state.Accounts[account][use.Name]
	if r == nil {
		return finish(wire.ApplyOutcomeUnknown, "", "")
	}
	if checkCurrentBinding {
		// Internal no-secret eligibility is useful even when the exact Rights
		// result lacks a permit. The live record may have retired during Decide.
		if outcome := useEligibility(r, use, scoped); outcome != 0 {
			return finish(outcome, useRevision(r, scoped), "")
		}
		if ctx.Err() != nil || h.cfg.Backend == nil || r.Key == "" {
			return finish(wire.ApplyOutcomeUnavailable, "", "")
		}
	}
	outcome, _ := rightsclient.ParseDecisionOutcome(word)
	switch {
	case outcome == rightsclient.DecisionOutcomePermitted:
	case enforce.Evaluated(outcome):
		return finish(wire.ApplyOutcomeNotPermitted, r.Revision, word)
	default:
		return finish(wire.ApplyOutcomeUnavailable, r.Revision, "rights:"+word)
	}
	if outcome := useEligibility(r, use, scoped); outcome != 0 {
		return finish(outcome, useRevision(r, scoped), "")
	}
	if !read {
		return finish(wire.ApplyOutcomeApplied, r.Revision, "")
	}
	backend := h.cfg.Backend
	if backend == nil || r.Key == "" {
		return finish(wire.ApplyOutcomeUnavailable, r.Revision, "")
	}
	// Under the holder lock a store still reopening is tried once.
	getCtx, cancelGet := withoutWaiting(ctx)
	secret, err := backendGet(getCtx, backend, r.Key)
	cancelGet()
	defer clear(secret)
	if decision, detail := checkGuard(); decision != Authorized {
		outcome := wire.ApplyOutcomeUnavailable
		if decision == AuthorizationDenied {
			outcome = wire.ApplyOutcomeNotPermitted
		}
		return finish(outcome, "", detail)
	}
	if h.sweep(account) != nil {
		return wire.ApplyOutcomeUnavailable, "", nil
	}
	r = h.state.Accounts[account][use.Name]
	if outcome := useEligibility(r, use, scoped); outcome != 0 {
		return finish(outcome, useRevision(r, scoped), "")
	}
	if errors.Is(err, ErrNotFound) {
		if h.saveLost(account, r, auditEntry(wire.ApplyOutcomeLost, r.Revision, "")) != nil {
			return wire.ApplyOutcomeUnavailable, "", nil
		}
		return wire.ApplyOutcomeLost, r.Revision, nil
	}
	if err != nil {
		h.reportBackend("apply_get", err)
		return finish(wire.ApplyOutcomeUnavailable, r.Revision, "")
	}
	prior := r.LastApplied
	now := h.cfg.Now().UTC()
	r.LastApplied = &now
	if h.saveAudit(account, auditEntry(wire.ApplyOutcomeApplied, r.Revision, "")) != nil {
		r.LastApplied = prior
		return wire.ApplyOutcomeUnavailable, "", nil
	}
	headers := map[string]string{}
	if r.Kind == "bearer" {
		headers["Authorization"] = "Bearer " + string(secret)
	} else {
		headers[r.Header] = string(secret)
	}
	return wire.ApplyOutcomeApplied, r.Revision, headers
}
