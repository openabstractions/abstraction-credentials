package credentials

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// A Secret Service out of reach at start reads unavailable, writes nothing,
// and serves once it answers, on the next call and without a restart. The
// file store is never opened in its place.
func TestLinuxSecretServiceRecoversOnTheNextCall(t *testing.T) {
	var up atomic.Bool
	service := newMemory()
	var reports []error
	backend, release, err := openLinuxStoreRecovering(filepath.Join(t.TempDir(), "credentials"), linuxConstructors{
		file: func(string) (Backend, error) {
			t.Fatal("the file store was opened in the Secret Service's place")
			return nil, nil
		},
		secretService: func() (Backend, error) {
			if !up.Load() {
				return nil, errors.New("no session bus")
			}
			return namedStore{memoryBackend: service, name: StoreSecretService, max: MaxSecretBytes}, nil
		},
	}, func(err error) { reports = append(reports, err) })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if backend.Name() != StoreSecretService {
		t.Fatalf("serves %s", backend.Name())
	}
	if err := backend.Put("key", []byte("v")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a write while the service is down: %v", err)
	}
	if _, err := backend.Get("key"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a read while the service is down: %v", err)
	}
	if len(service.items) != 0 {
		t.Fatal("a write reached the store while it was out of reach")
	}
	up.Store(true)
	if err := backend.Put("key", []byte("v")); err != nil {
		t.Fatalf("a write once the service answers: %v", err)
	}
	if got, err := backend.Get("key"); err != nil || string(got) != "v" {
		t.Fatalf("a read once the service answers: %q %v", got, err)
	}
	if len(reports) != 2 {
		t.Fatalf("reports %v, want the start's and the recovery's", reports)
	}
}

// A Keychain out of reach at start serves once it opens; no other Keychain
// is opened in its place.
func TestMacOSKeychainRecoversOnTheNextCall(t *testing.T) {
	var up atomic.Bool
	keychain := newMemory()
	backend, release := openMacOSStore(filepath.Join(t.TempDir(), "credentials"), macOSKeychainConstructors{
		dataProtection: func() (Backend, error) {
			t.Fatal("the data protection Keychain replaced the login Keychain")
			return nil, nil
		},
		loginPath: func() (string, error) { return "/native/login.keychain-db", nil },
		loginAt: func(string) (Backend, error) {
			if !up.Load() {
				return nil, errors.New("locked")
			}
			return keychainBackend{keychain}, nil
		},
		disableUI: func() error { return nil },
	}, nil)
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := backend.(ContextBackend).GetContext(ctx, "key"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a read while the Keychain is out of reach: %v", err)
	}
	up.Store(true)
	if err := backend.Put("key", []byte("v")); err != nil || len(keychain.items) != 1 {
		t.Fatalf("a write once the Keychain opens: %v", err)
	}
}

// keychainBackend is a memory store named as the login Keychain.
type keychainBackend struct{ *memoryBackend }

func (keychainBackend) Name() string { return StoreMacOSLoginKeychain }

// A store choice changed while the Secret Service was out of reach is not
// followed before a restart: the file store never serves the state.
func TestLinuxReopenKeepsTheStartsStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credentials")
	file := newMemory()
	backend, release, err := openLinuxStoreRecovering(dir, linuxConstructors{
		file: func(string) (Backend, error) {
			return namedStore{memoryBackend: file, name: StoreFile, max: MaxSecretBytes}, nil
		},
		secretService: func() (Backend, error) { return nil, errors.New("no session bus") },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := WriteLinuxStoreChoice(dir, StoreFile); err != nil {
		t.Fatal(err)
	}
	if err := backend.Put("key", []byte("v")); !errors.Is(err, ErrUnavailable) || len(file.items) != 0 {
		t.Fatalf("a write after the choice changed: %v, %d file items", err, len(file.items))
	}
}

// A Keychain the start was bound to is not replaced by the other Keychain
// on a reopen.
func TestMacOSReopenKeepsTheStartsKeychain(t *testing.T) {
	var reopened atomic.Bool
	other := newMemory()
	r, release := recovering(StoreMacOSLoginKeychain, unavailableMacOSKeychain, func(context.Context) (Backend, func(), error) {
		reopened.Store(true)
		return namedStore{memoryBackend: other, name: StoreMacOSKeychain, max: MaxSecretBytes}, func() {}, nil
	})
	defer release()
	if err := r.Put("key", []byte("v")); !errors.Is(err, ErrUnavailable) || !reopened.Load() || len(other.items) != 0 {
		t.Fatalf("a write onto the other Keychain: %v", err)
	}
}
