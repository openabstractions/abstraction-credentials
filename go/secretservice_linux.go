//go:build linux

package credentials

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"
)

const (
	secretsBus        = "org.freedesktop.secrets"
	secretsPath       = "/org/freedesktop/secrets"
	secretsService    = "org.freedesktop.Secret.Service"
	secretsItem       = "org.freedesktop.Secret.Item"
	secretsCollection = "org.freedesktop.Secret.Collection"
	secretsPrompt     = "org.freedesktop.Secret.Prompt"
	defaultCollection = "/org/freedesktop/secrets/aliases/default"
	keyAttribute      = "openabstractions-key"
)

// secretService keeps its unlock gate behind a pointer, so copies of the
// backend share one prompt.
type secretService struct {
	address string
	gate    *unlockGate
}

// NewSecretService selects the Secret Service on the session bus at address,
// for example "unix:path=/run/user/1000/bus". An empty address uses
// DBUS_SESSION_BUS_ADDRESS, which locates the bus and carries no secret. Items
// go to the default collection; a missing bus, a missing secrets owner, a locked
// collection or a prompt reads ErrUnavailable, and a locked collection or item
// also ErrLocked. Get, Put and Delete never prompt. Unlock, which a holder calls
// only for an admitted Store or Rotate, shows the Secret Service's own
// unlock prompt. The constructor connects once.
func NewSecretService(address string) (Backend, error) {
	if address == "" {
		address = os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	}
	if address == "" {
		return nil, fmt.Errorf("%w: no session bus address", ErrUnavailable)
	}
	s := secretService{address: address, gate: &unlockGate{}}
	conn, err := dialBus(address, 5*time.Second)
	if err != nil {
		return nil, err
	}
	conn.Close()
	return s, nil
}

func (secretService) Name() string        { return StoreSecretService }
func (secretService) MaxSecretBytes() int { return MaxSecretBytes }

func (s secretService) session() (*dbusConn, string, error) {
	conn, err := dialBus(s.address, 5*time.Second)
	if err != nil {
		return nil, "", err
	}
	out, err := conn.call(secretsBus, secretsPath, secretsService, "OpenSession", "sv", "plain", variant{"s", ""})
	if err != nil {
		conn.Close()
		return nil, "", unavailable(err)
	}
	path := ""
	if len(out) == 2 {
		path, _ = out[1].(string)
	}
	if path == "" {
		conn.Close()
		return nil, "", fmt.Errorf("%w: OpenSession reply", ErrUnavailable)
	}
	return conn, path, nil
}

func unavailable(err error) error {
	if errors.Is(err, ErrUnavailable) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

// busCaller is the method call a session bus connection makes; tests script it.
type busCaller interface {
	call(dest, path, iface, member, sig string, args ...any) ([]any, error)
}

func (s secretService) find(conn busCaller, key string) (string, error) {
	out, err := conn.call(secretsBus, secretsPath, secretsService, "SearchItems", "a{ss}", []any{[]any{keyAttribute, key}})
	if err != nil {
		return "", unavailable(err)
	}
	if len(out) != 2 {
		return "", fmt.Errorf("%w: SearchItems reply", ErrUnavailable)
	}
	unlocked, unlockedOK := out[0].([]any)
	locked, lockedOK := out[1].([]any)
	if !unlockedOK || !lockedOK {
		return "", fmt.Errorf("%w: SearchItems reply", ErrUnavailable)
	}
	if len(unlocked) > 0 {
		path, ok := unlocked[0].(string)
		if !ok || path == "" {
			return "", fmt.Errorf("%w: SearchItems item path", ErrUnavailable)
		}
		return path, nil
	}
	if len(locked) > 0 {
		return "", fmt.Errorf("%w: secret service item is locked", ErrLocked)
	}
	return "", nil
}

func (s secretService) Put(key string, secret []byte) error {
	conn, session, err := s.session()
	if err != nil {
		return err
	}
	defer conn.Close()
	properties := []any{
		[]any{"org.freedesktop.Secret.Item.Label", variant{"s", "OpenAbstractions credential"}},
		[]any{"org.freedesktop.Secret.Item.Attributes", variant{"a{ss}", []any{[]any{keyAttribute, key}}}},
	}
	value := []any{session, []byte{}, secret, "application/octet-stream"}
	return createItem(conn, properties, value)
}

// createItem writes one item to the default collection without a prompt. A
// locked collection, which the service answers with IsLocked or a prompt,
// reads ErrLocked.
func createItem(conn busCaller, properties, value []any) error {
	out, err := conn.call(secretsBus, defaultCollection, secretsCollection, "CreateItem", "a{sv}(oayays)b", properties, value, true)
	var dbusErr *dbusError
	if errors.As(err, &dbusErr) && dbusErr.name == "org.freedesktop.Secret.Error.IsLocked" {
		return fmt.Errorf("%w: default collection is locked", ErrLocked)
	}
	if err != nil {
		return unavailable(err)
	}
	if len(out) != 2 {
		return fmt.Errorf("%w: CreateItem reply", ErrUnavailable)
	}
	if prompt, _ := out[1].(string); prompt != "/" {
		return fmt.Errorf("%w: secret service requires a prompt", ErrLocked)
	}
	return nil
}

func (s secretService) Get(key string) ([]byte, error) {
	conn, session, err := s.session()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return s.read(conn, session, key)
}

// read looks up key and returns its secret over an open session.
func (s secretService) read(conn busCaller, session, key string) ([]byte, error) {
	path, err := s.find(conn, key)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, confirmNotFound(func() error { return s.collectionReady(conn) })
	}
	out, err := conn.call(secretsBus, path, secretsItem, "GetSecret", "o", session)
	if err != nil {
		return nil, unavailable(err)
	}
	if len(out) != 1 {
		return nil, fmt.Errorf("%w: GetSecret reply", ErrUnavailable)
	}
	fields, _ := out[0].([]any)
	if len(fields) != 4 {
		return nil, fmt.Errorf("%w: GetSecret reply", ErrUnavailable)
	}
	secret, _ := fields[2].([]byte)
	if len(secret) == 0 {
		return nil, fmt.Errorf("%w: GetSecret returned no secret", ErrUnavailable)
	}
	return secret, nil
}

// collectionReady is the second signal before an empty search reads as an
// absent item: the default collection must exist and be unlocked. A missing
// alias, a locked or replaced collection, or a malformed reply reads
// ErrUnavailable.
func (s secretService) collectionReady(conn busCaller) error {
	out, err := conn.call(secretsBus, defaultCollection, "org.freedesktop.DBus.Properties", "Get", "ss", secretsCollection, "Locked")
	if err != nil {
		return unavailable(err)
	}
	return collectionLocked(out)
}

// collectionLocked reads the reply of Properties.Get(Collection, "Locked").
func collectionLocked(out []any) error {
	if len(out) != 1 {
		return fmt.Errorf("%w: Locked reply", ErrUnavailable)
	}
	v, ok := out[0].(variant)
	if !ok || v.sig != "b" {
		return fmt.Errorf("%w: Locked reply", ErrUnavailable)
	}
	locked, ok := v.value.(bool)
	if !ok {
		return fmt.Errorf("%w: Locked reply", ErrUnavailable)
	}
	if locked {
		return fmt.Errorf("%w: default collection is locked", ErrLocked)
	}
	return nil
}

// Unlock returns nil when the default collection is unlocked. A locked one
// shows the Secret Service's own unlock prompt, or joins the prompt already
// showing, and waits for the person until ctx ends (Unlocker). The backoff
// after a prompt that ends without unlocking is program's own.
func (s secretService) Unlock(ctx context.Context, program string) error {
	conn, err := dialBus(s.address, 5*time.Second)
	if err != nil {
		return err
	}
	err = s.collectionReady(conn)
	//unchecked: the probe's answer is already read; closing a finished connection has no outcome to report
	conn.Close()
	if !errors.Is(err, ErrLocked) {
		return err
	}
	return s.gate.wait(ctx, program, s.prompt)
}

// unlockState reports program's lockedState without asking for a prompt.
func (s secretService) unlockState(program string) lockedState {
	return s.gate.unlockState(program)
}

// Locked reports whether the default collection is locked now
// (LockReporter). A bus it cannot reach within a second reads unlocked.
func (s secretService) Locked() bool {
	conn, err := dialBus(s.address, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	return errors.Is(s.collectionReady(conn), ErrLocked)
}

// prompt runs one unlock prompt on its own connection, which stays open
// while the prompt shows, for at most unlockPromptLifetime.
func (s secretService) prompt() error {
	conn, err := dialBus(s.address, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	return unlockDefault(conn, time.Now().Add(unlockPromptLifetime))
}

// promptBus is a session bus connection that can also wait for a signal;
// tests script it.
type promptBus interface {
	busCaller
	signal(sender, path, iface, member string, deadline time.Time) ([]any, error)
	setDeadline(time.Time) error
}

// promptDismissBudget bounds the Dismiss call of an unanswered prompt.
const promptDismissBudget = 2 * time.Second

// objectPath is the D-Bus object path grammar.
var objectPath = regexp.MustCompile(`^/([A-Za-z0-9_]+(/[A-Za-z0-9_]+)*)?$`)

// unlockDefault asks the Secret Service to unlock the default collection. The
// service shows its own prompt; the person's answer arrives as the prompt's
// Completed signal. A prompt unanswered by deadline is dismissed.
func unlockDefault(bus promptBus, deadline time.Time) error {
	out, err := bus.call(secretsBus, secretsPath, secretsService, "ReadAlias", "s", "default")
	if err != nil {
		return unavailable(err)
	}
	collection := ""
	if len(out) == 1 {
		collection, _ = out[0].(string)
	}
	if collection == "" || collection == "/" || !objectPath.MatchString(collection) {
		return fmt.Errorf("%w: no default collection", ErrUnavailable)
	}
	out, err = bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", "s", secretsBus)
	owner := ""
	if err == nil && len(out) == 1 {
		owner, _ = out[0].(string)
	}
	if owner == "" {
		return fmt.Errorf("%w: no secrets owner", ErrUnavailable)
	}
	out, err = bus.call(secretsBus, secretsPath, secretsService, "Unlock", "ao", []any{collection})
	if err != nil {
		return unavailable(err)
	}
	if len(out) != 2 {
		return fmt.Errorf("%w: Unlock reply", ErrUnavailable)
	}
	unlocked, _ := out[0].([]any)
	prompt, _ := out[1].(string)
	if prompt == "/" {
		if slices.Contains(unlocked, any(collection)) {
			return nil
		}
		return fmt.Errorf("%w: Unlock left the collection locked", ErrLocked)
	}
	if !objectPath.MatchString(prompt) {
		return fmt.Errorf("%w: Unlock prompt path", ErrUnavailable)
	}
	match := "type='signal',sender='" + secretsBus + "',interface='" + secretsPrompt + "',member='Completed',path='" + prompt + "'"
	if _, err := bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", match); err != nil {
		return unavailable(err)
	}
	if _, err := bus.call(secretsBus, prompt, secretsPrompt, "Prompt", "s", ""); err != nil {
		return unavailable(err)
	}
	completed, err := bus.signal(owner, prompt, secretsPrompt, "Completed", deadline)
	if err != nil {
		//unchecked: a deadline that cannot be set only makes the best-effort Dismiss below fail
		_ = bus.setDeadline(time.Now().Add(promptDismissBudget))
		//unchecked: best-effort dismissal of an unanswered prompt; the answer is already locked
		_, _ = bus.call(secretsBus, prompt, secretsPrompt, "Dismiss", "")
		return fmt.Errorf("%w: unlock prompt unanswered", ErrLocked)
	}
	if len(completed) != 2 {
		return fmt.Errorf("%w: Completed signal", ErrUnavailable)
	}
	if dismissed, ok := completed[0].(bool); !ok || dismissed {
		return fmt.Errorf("%w: unlock prompt dismissed", ErrLocked)
	}
	return nil
}

func (s secretService) Delete(key string) error {
	conn, _, err := s.session()
	if err != nil {
		return err
	}
	defer conn.Close()
	path, err := s.find(conn, key)
	if err != nil || path == "" {
		return err
	}
	out, err := conn.call(secretsBus, path, secretsItem, "Delete", "")
	if err != nil {
		return unavailable(err)
	}
	if prompt, _ := out[0].(string); prompt != "/" {
		return fmt.Errorf("%w: secret service requires a prompt", ErrUnavailable)
	}
	return nil
}
