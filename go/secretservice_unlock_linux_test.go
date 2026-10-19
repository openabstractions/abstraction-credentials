//go:build linux

package credentials

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-credentials/go/abstraction/credentials/api"
)

// The Secret Service names a fake service answers with.
const (
	fakeCollection = "/org/freedesktop/secrets/collection/login"
	fakeSession    = "/org/freedesktop/secrets/session/s1"
	fakePrompt     = "/org/freedesktop/secrets/prompt/p1"
)

// fakeSecrets is an org.freedesktop.secrets owner on a private session bus.
// It holds items in memory, starts locked or unlocked, and answers each
// unlock prompt as answer says: "unlock", "dismiss" or "ignore" (no answer).
type fakeSecrets struct {
	conn *dbusConn

	mu      sync.Mutex
	locked  bool
	answer  string
	items   map[string][]byte // item path -> secret
	keys    map[string]string // key attribute -> item path
	next    int
	prompts int // Prompt calls: prompts shown
	unlocks int // Service.Unlock calls
	calls   []string
}

func (f *fakeSecrets) snapshot() (prompts, unlocks int, locked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prompts, f.unlocks, f.locked
}

func (f *fakeSecrets) set(locked bool, answer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locked, f.answer = locked, answer
}

// privateBus starts a dbus-daemon with its own socket for this test.
func privateBus(t *testing.T) string {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon is not installed; the scripted-bus tests cover the protocol")
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "bus.conf")
	socket := filepath.Join(dir, "bus")
	if err := os.WriteFile(config, []byte(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path=`+socket+`</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(daemon, "--config-file="+config, "--nofork", "--nopidfile")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	address := "unix:path=" + socket
	for deadline := time.Now().Add(10 * time.Second); ; {
		if conn, err := dialBus(address, time.Second); err == nil {
			conn.Close()
			return address
		}
		if time.Now().After(deadline) {
			t.Fatal("private bus did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func startFakeSecrets(t *testing.T, address string, locked bool, answer string) *fakeSecrets {
	t.Helper()
	conn, err := dialBus(address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out, err := conn.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", "su", secretsBus, uint32(4))
	if err != nil || len(out) != 1 || out[0] != uint32(1) {
		t.Fatalf("own %s: %v %v", secretsBus, out, err)
	}
	if err := conn.setDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	f := &fakeSecrets{conn: conn, locked: locked, answer: answer, items: map[string][]byte{}, keys: map[string]string{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			m, err := conn.read()
			if err != nil {
				return
			}
			if m.kind == 1 {
				f.serve(m)
			}
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		<-done
	})
	return f
}

func (f *fakeSecrets) reply(call dbusMessage, sig string, args ...any) {
	fields := []any{
		[]any{byte(5), variant{"u", call.serial}},
		[]any{byte(6), variant{"s", call.sender}},
	}
	f.conn.send(2, fields, sig, args...)
}

func (f *fakeSecrets) fail(call dbusMessage, name string) {
	fields := []any{
		[]any{byte(4), variant{"s", name}},
		[]any{byte(5), variant{"u", call.serial}},
		[]any{byte(6), variant{"s", call.sender}},
	}
	f.conn.send(3, fields, "s", "fake secret service refusal")
}

func (f *fakeSecrets) completed(dismissed bool) {
	unlocked := []any{}
	if !dismissed {
		unlocked = []any{fakeCollection}
	}
	fields := []any{
		[]any{byte(1), variant{"o", fakePrompt}},
		[]any{byte(2), variant{"s", secretsPrompt}},
		[]any{byte(3), variant{"s", "Completed"}},
	}
	f.conn.send(4, fields, "bv", dismissed, variant{"ao", unlocked})
}

func (f *fakeSecrets) serve(m dbusMessage) {
	dec := decoder{buf: m.body}
	args, err := dec.values(m.sig)
	if err != nil {
		f.fail(m, "org.freedesktop.DBus.Error.InvalidArgs")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, m.member)
	collection := m.path == defaultCollection || m.path == fakeCollection
	switch {
	case m.iface == secretsService && m.member == "OpenSession":
		f.reply(m, "vo", variant{"s", ""}, fakeSession)
	case m.iface == secretsService && m.member == "ReadAlias":
		f.reply(m, "o", fakeCollection)
	case m.iface == secretsService && m.member == "SearchItems":
		attrs, _ := args[0].([]any)
		unlocked, locked := []any{}, []any{}
		for _, a := range attrs {
			pair, _ := a.([]any)
			if path, ok := f.keys[pair[1].(string)]; ok && pair[0] == keyAttribute {
				if f.locked {
					locked = append(locked, path)
				} else {
					unlocked = append(unlocked, path)
				}
			}
		}
		f.reply(m, "aoao", unlocked, locked)
	case m.iface == secretsService && m.member == "Unlock":
		f.unlocks++
		if !f.locked {
			f.reply(m, "aoo", args[0], "/")
			return
		}
		f.reply(m, "aoo", []any{}, fakePrompt)
	case m.iface == secretsPrompt && m.member == "Prompt" && m.path == fakePrompt:
		f.prompts++
		f.reply(m, "")
		switch f.answer {
		case "unlock":
			f.locked = false
			f.completed(false)
		case "dismiss":
			f.completed(true)
		}
	case m.iface == secretsPrompt && m.member == "Dismiss" && m.path == fakePrompt:
		f.reply(m, "")
		f.completed(true)
	case m.iface == "org.freedesktop.DBus.Properties" && m.member == "Get" && collection:
		f.reply(m, "v", variant{"b", f.locked})
	case m.iface == secretsCollection && m.member == "CreateItem" && collection:
		if f.locked {
			f.fail(m, "org.freedesktop.Secret.Error.IsLocked")
			return
		}
		key := ""
		for _, p := range args[0].([]any) {
			pair := p.([]any)
			if pair[0] == "org.freedesktop.Secret.Item.Attributes" {
				for _, a := range pair[1].(variant).value.([]any) {
					if kv := a.([]any); kv[0] == keyAttribute {
						key = kv[1].(string)
					}
				}
			}
		}
		f.next++
		path := fmt.Sprintf("%s/i%d", fakeCollection, f.next)
		f.items[path] = append([]byte(nil), args[1].([]any)[2].([]byte)...)
		f.keys[key] = path
		f.reply(m, "oo", path, "/")
	case m.iface == secretsItem && m.member == "GetSecret":
		secret, ok := f.items[m.path]
		if !ok || f.locked {
			f.fail(m, "org.freedesktop.Secret.Error.IsLocked")
			return
		}
		f.reply(m, "(oayays)", []any{fakeSession, []byte{}, secret, "application/octet-stream"})
	case m.iface == secretsItem && m.member == "Delete":
		if f.locked {
			f.fail(m, "org.freedesktop.Secret.Error.IsLocked")
			return
		}
		delete(f.items, m.path)
		for k, p := range f.keys {
			if p == m.path {
				delete(f.keys, k)
			}
		}
		f.reply(m, "o", "/")
	default:
		f.fail(m, "org.freedesktop.DBus.Error.UnknownMethod")
	}
}

// TestSecretServiceUnlockPromptOnSessionBus runs the production Secret
// Service backend over a private session bus against a Secret Service that
// starts locked. An admitted Store with WaitForUnlock shows the unlock prompt once and
// completes; Apply and a Store without WaitForUnlock never prompt and read
// locked; a dismissed prompt answers unavailable and opens no second prompt
// inside the quiet period.
func TestSecretServiceUnlockPromptOnSessionBus(t *testing.T) {
	address := privateBus(t)
	fake := startFakeSecrets(t, address, true, "unlock")
	backend, err := NewSecretService(address)
	if err != nil {
		t.Fatal(err)
	}
	var reportsMu sync.Mutex
	var reports []string
	h := open(t, Config{Backend: backend, OnError: func(err error) {
		reportsMu.Lock()
		reports = append(reports, err.Error())
		reportsMu.Unlock()
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if r := h.Store(owner, "", registration("quiet")); r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("in-process store: %s", r.Outcome)
	}
	if r := h.StoreScoped(owner, "", registration("quiet"), scopedPermit()); r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("store without WaitForUnlock: %s", r.Outcome)
	}
	if prompts, unlocks, _ := fake.snapshot(); prompts != 0 || unlocks != 0 {
		t.Fatalf("background store prompted: prompts=%d unlocks=%d", prompts, unlocks)
	}
	if r := h.StoreScoped(owner, "", registration("hf"), scopedPermit(), WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("person-started store: %s", r.Outcome)
	}
	if prompts, unlocks, locked := fake.snapshot(); prompts != 1 || unlocks != 1 || locked {
		t.Fatalf("after store: prompts=%d unlocks=%d locked=%v", prompts, unlocks, locked)
	}
	if got := h.Apply(ctx, use("hf", "huggingface.co"), permit("permitted")); got.Outcome != wire.ApplyOutcomeApplied || got.Headers["Authorization"] != "Bearer "+testSecret {
		t.Fatalf("unlocked apply: %s", got.Outcome)
	}

	fake.set(true, "unlock")
	if got := h.Apply(ctx, use("hf", "huggingface.co"), permit("permitted")).Outcome; got != wire.ApplyOutcomeUnavailable {
		t.Fatalf("locked apply: %s", got)
	}
	if prompts, unlocks, _ := fake.snapshot(); prompts != 1 || unlocks != 1 {
		t.Fatalf("apply prompted: prompts=%d unlocks=%d", prompts, unlocks)
	}
	reportsMu.Lock()
	joined := strings.Join(reports, "\n")
	reportsMu.Unlock()
	if !strings.Contains(joined, "credentials: backend put locked") || strings.Contains(joined, testSecret) {
		t.Fatalf("reports: %q", joined)
	}

	fake.set(true, "dismiss")
	current := h.state.Accounts[owner.Account]["hf"].Revision
	rotation := wire.Rotation{Name: "hf", Secret: []byte("hf_rotated_value")}
	if r := h.RotateScoped(owner, current, rotation, scopedPermit(), WaitForUnlock(ctx, 0)); r.Outcome != wire.RotateOutcomeUnavailable {
		t.Fatalf("dismissed rotate: %s", r.Outcome)
	}
	rotation.Secret = []byte("hf_rotated_value")
	if r := h.RotateScoped(owner, current, rotation, scopedPermit(), WaitForUnlock(ctx, 0)); r.Outcome != wire.RotateOutcomeUnavailable {
		t.Fatalf("rotate in quiet period: %s", r.Outcome)
	}
	if prompts, _, _ := fake.snapshot(); prompts != 2 {
		t.Fatalf("quiet period opened another prompt: prompts=%d", prompts)
	}
	if h.state.Accounts[owner.Account]["hf"].Revision != current {
		t.Fatal("refused rotate changed the record")
	}
}

// TestSecretServicePromptOutlivesTheCall: a prompt the person has not
// answered when the call's budget ends stays on screen; the call answers
// unavailable within its budget, and a repeated Store after the person
// unlocks completes without a second prompt.
func TestSecretServicePromptOutlivesTheCall(t *testing.T) {
	address := privateBus(t)
	fake := startFakeSecrets(t, address, true, "ignore")
	backend, err := NewSecretService(address)
	if err != nil {
		t.Fatal(err)
	}
	h := open(t, Config{Backend: backend})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if r := h.StoreScoped(owner, "", registration("hf"), scopedPermit(), WaitForUnlock(ctx, 0)); r.Outcome != wire.StoreOutcomeUnavailable {
		t.Fatalf("unanswered store: %s", r.Outcome)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second-unlockReplyMargin/2 {
		t.Fatalf("store overran its budget: %v", elapsed)
	}
	// The person unlocks in the prompt still showing.
	fake.mu.Lock()
	fake.locked = false
	fake.completed(false)
	fake.mu.Unlock()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	if r := h.StoreScoped(owner, "", registration("hf"), scopedPermit(), WaitForUnlock(ctx2, 0)); r.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("repeated store: %s", r.Outcome)
	}
	if prompts, unlocks, _ := fake.snapshot(); prompts != 1 || unlocks != 1 {
		t.Fatalf("prompts=%d unlocks=%d", prompts, unlocks)
	}
}

// TestSecretServiceStoreWaitsForTheCallersWait runs the production Secret
// Service backend over a private session bus. A Store given wait_ms 30000 on
// a locked collection answers stored when the person unlocks after 3 s.
func TestSecretServiceStoreWaitsForTheCallersWait(t *testing.T) {
	address := privateBus(t)
	fake := startFakeSecrets(t, address, true, "ignore")
	backend, err := NewSecretService(address)
	if err != nil {
		t.Fatal(err)
	}
	h := open(t, Config{Backend: backend})
	unlocked := time.AfterFunc(3*time.Second, func() {
		fake.mu.Lock()
		fake.locked = false
		fake.completed(false)
		fake.mu.Unlock()
	})
	defer unlocked.Stop()
	start := time.Now()
	if r := h.StoreScoped(owner, "", registration("hf"), scopedPermit(), WaitForUnlock(context.Background(), 30000*time.Millisecond)); r.Outcome != wire.StoreOutcomeStored {
		t.Fatalf("store: %s after %v", r.Outcome, time.Since(start))
	}
	if elapsed := time.Since(start); elapsed < 3*time.Second || elapsed > 29*time.Second {
		t.Fatalf("store answered after %v", elapsed)
	}
	if prompts, unlocks, locked := fake.snapshot(); prompts != 1 || unlocks != 1 || locked {
		t.Fatalf("prompts=%d unlocks=%d locked=%v", prompts, unlocks, locked)
	}
}

// TestSecretServiceBackoffIsPerProgram: after one program's prompt is
// dismissed, that program opens no prompt in its quiet period, and a second
// program's Store still shows the prompt and completes.
func TestSecretServiceBackoffIsPerProgram(t *testing.T) {
	address := privateBus(t)
	fake := startFakeSecrets(t, address, true, "dismiss")
	backend, err := NewSecretService(address)
	if err != nil {
		t.Fatal(err)
	}
	h := open(t, Config{Backend: backend})
	second := owner
	second.Program += "-second"
	store := func(caller wire.Subject, name string) wire.StoreOutcome {
		return h.StoreScoped(caller, "", registration(name), scopedPermit(), WaitForUnlock(context.Background(), 10*time.Second)).Outcome
	}
	if got := store(owner, "first"); got != wire.StoreOutcomeUnavailable {
		t.Fatalf("dismissed store: %s", got)
	}
	if got := store(owner, "first"); got != wire.StoreOutcomeUnavailable {
		t.Fatalf("store in the quiet period: %s", got)
	}
	if prompts, _, _ := fake.snapshot(); prompts != 1 {
		t.Fatalf("quiet period opened a prompt: prompts=%d", prompts)
	}
	fake.set(true, "unlock")
	if got := store(second, "second"); got != wire.StoreOutcomeStored {
		t.Fatalf("second program's store: %s", got)
	}
	if prompts, _, locked := fake.snapshot(); prompts != 2 || locked {
		t.Fatalf("second program: prompts=%d locked=%v", prompts, locked)
	}
	// The unlock ended the first program's backoff.
	fake.set(true, "unlock")
	if got := store(owner, "first"); got != wire.StoreOutcomeStored {
		t.Fatalf("first program after the unlock: %s", got)
	}
}

// scriptedPrompt answers unlockDefault's calls from a table.
type scriptedPrompt struct {
	replies   map[string][]any
	errs      map[string]error
	completed []any
	signalErr error
	calls     []string
}

func (s *scriptedPrompt) call(dest, path, iface, member, sig string, args ...any) ([]any, error) {
	s.calls = append(s.calls, member)
	if err := s.errs[member]; err != nil {
		return nil, err
	}
	return s.replies[member], nil
}

func (s *scriptedPrompt) signal(sender, path, iface, member string, deadline time.Time) ([]any, error) {
	s.calls = append(s.calls, "signal:"+sender+":"+path)
	return s.completed, s.signalErr
}

func (s *scriptedPrompt) setDeadline(time.Time) error { return nil }

// TestUnlockDefaultClassification drives unlockDefault over scripted replies.
func TestUnlockDefaultClassification(t *testing.T) {
	base := func() *scriptedPrompt {
		return &scriptedPrompt{replies: map[string][]any{
			"ReadAlias":    {fakeCollection},
			"GetNameOwner": {":1.7"},
			"Unlock":       {[]any{}, fakePrompt},
		}, errs: map[string]error{}, completed: []any{false, variant{"ao", []any{fakeCollection}}}}
	}
	for _, tc := range []struct {
		name   string
		edit   func(*scriptedPrompt)
		locked bool
		ok     bool
	}{
		{name: "unlocked by the person", ok: true},
		{name: "already unlocked", edit: func(s *scriptedPrompt) { s.replies["Unlock"] = []any{[]any{fakeCollection}, "/"} }, ok: true},
		{name: "no prompt yet locked", edit: func(s *scriptedPrompt) { s.replies["Unlock"] = []any{[]any{}, "/"} }, locked: true},
		{name: "dismissed", edit: func(s *scriptedPrompt) { s.completed = []any{true, variant{"ao", []any{}}} }, locked: true},
		{name: "unanswered", edit: func(s *scriptedPrompt) { s.signalErr = errors.New("deadline") }, locked: true},
		{name: "malformed completion", edit: func(s *scriptedPrompt) { s.completed = []any{"no"} }},
		{name: "wrong typed completion", edit: func(s *scriptedPrompt) { s.completed = []any{"false", variant{"ao", []any{}}} }, locked: true},
		{name: "no default alias", edit: func(s *scriptedPrompt) { s.replies["ReadAlias"] = []any{"/"} }},
		{name: "bad alias path", edit: func(s *scriptedPrompt) { s.replies["ReadAlias"] = []any{"/x'y"} }},
		{name: "bad prompt path", edit: func(s *scriptedPrompt) { s.replies["Unlock"] = []any{[]any{}, "/p',member='x"} }},
		{name: "no owner", edit: func(s *scriptedPrompt) {
			s.errs["GetNameOwner"] = &dbusError{name: "org.freedesktop.DBus.Error.NameHasNoOwner"}
		}},
		{name: "unlock refused", edit: func(s *scriptedPrompt) { s.errs["Unlock"] = errors.New("refused") }},
		{name: "short unlock reply", edit: func(s *scriptedPrompt) { s.replies["Unlock"] = []any{fakePrompt} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			if tc.edit != nil {
				tc.edit(s)
			}
			err := unlockDefault(s, time.Now().Add(time.Minute))
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrUnavailable)) || tc.locked != errors.Is(err, ErrLocked) {
				t.Fatalf("err=%v calls=%v", err, s.calls)
			}
			joined := strings.Join(s.calls, ",")
			if strings.Contains(joined, "signal:") && !strings.Contains(joined, "signal::1.7:"+fakePrompt) {
				t.Fatalf("signal not bound to the owner and prompt: %v", s.calls)
			}
			if tc.name == "unanswered" && !strings.HasSuffix(joined, "Dismiss") {
				t.Fatalf("unanswered prompt not dismissed: %v", s.calls)
			}
		})
	}
}

// TestCreateItemLockedReplies: a locked collection's IsLocked error and a
// prompt both read locked; other failures read unavailable only.
func TestCreateItemLockedReplies(t *testing.T) {
	for name, tc := range map[string]struct {
		reply  []any
		err    error
		locked bool
		ok     bool
	}{
		"written":   {reply: []any{"/item", "/"}, ok: true},
		"is locked": {err: &dbusError{name: "org.freedesktop.Secret.Error.IsLocked"}, locked: true},
		"prompt":    {reply: []any{"/", "/prompt/1"}, locked: true},
		"refused":   {err: &dbusError{name: "org.freedesktop.DBus.Error.AccessDenied"}},
		"short":     {reply: []any{"/item"}},
	} {
		bus := &scriptedPrompt{replies: map[string][]any{"CreateItem": tc.reply}, errs: map[string]error{"CreateItem": tc.err}}
		err := createItem(bus, nil, nil)
		if tc.ok != (err == nil) || tc.locked != errors.Is(err, ErrLocked) || (!tc.ok && !errors.Is(err, ErrUnavailable)) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
