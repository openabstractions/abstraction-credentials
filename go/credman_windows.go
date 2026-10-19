//go:build windows

package credentials

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// credentialManagerMaxBlob is CRED_MAX_CREDENTIAL_BLOB_SIZE.
const credentialManagerMaxBlob = 5 * 512

var (
	advapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procCredWriteW = advapi32.NewProc("CredWriteW")
	procCredReadW  = advapi32.NewProc("CredReadW")
	procCredDelete = advapi32.NewProc("CredDeleteW")
	// CredEnumerateW serves Targets alone.
	procCredEnumerateW = advapi32.NewProc("CredEnumerateW")
	procCredFree       = advapi32.NewProc("CredFree")
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
)

// credentialW mirrors CREDENTIALW.
type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type credentialManager struct{}

// Overlapping calls on an account's Credential Manager lose written items and
// bring deleted ones back, whether they come from one process or several, and
// reads take part: an item read during another call's write can vanish
// (TODO "Windows Credential Manager loses and restores OA items", 2026-10-07).
// Every call this backend makes holds storeSlot in its process and, across the
// processes of the logon session, the named mutex sessionStoreMutex opens.
// The Local\ namespace does not reach the same user's other logon sessions.
// Calls of other programs on the same store are not serialized by it.
var (
	storeSlot      = make(chan struct{}, 1)
	storeMutexOnce sync.Once
	storeMutex     windows.Handle
)

// slotHolder names the operation holding storeSlot and since when, for the
// error a waiter returns when its context ends first.
var slotHolder struct {
	sync.Mutex
	operation string
	since     time.Time
}

func holdingSlot(operation string) {
	slotHolder.Lock()
	slotHolder.operation, slotHolder.since = operation, time.Now()
	slotHolder.Unlock()
}

// releaseSlot clears the holder's name and frees storeSlot.
func releaseSlot() {
	slotHolder.Lock()
	slotHolder.operation = ""
	slotHolder.Unlock()
	<-storeSlot
}

// callerlessLockWait bounds the store lock wait of a call whose caller passes
// no context: the holder's writes, and its reads outside Check and Apply. The
// generated service dispatchers hand their handlers no caller deadline until
// ruling 49.5 (FRAME-CALLER-DEADLINE) lands; such a call then takes its
// caller's context. The bound keeps a call that holds the holder's lock from
// waiting forever on a mutex another program of the account holds.
const callerlessLockWait = 10 * time.Second

func callerless() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), callerlessLockWait)
}

func slotHolderText() string {
	slotHolder.Lock()
	defer slotHolder.Unlock()
	if slotHolder.operation == "" {
		return "a call of this process"
	}
	return fmt.Sprintf("%s of this process since %s", slotHolder.operation, slotHolder.since.Format(time.RFC3339Nano))
}

// sessionStoreMutex is the account's Credential Manager lock in this logon
// session, or 0 when it cannot be opened; the process lock alone then remains
// and degraded reports it.
func sessionStoreMutex() windows.Handle {
	storeMutexOnce.Do(func() {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return
		}
		sid := user.User.Sid.String()
		name, err := windows.UTF16PtrFromString(`Local\openabstractions-credential-manager-` + sid)
		if err != nil {
			return
		}
		// An elevated process's default DACL leaves the user's unelevated
		// processes out, and its high label refuses them. The explicit
		// descriptor grants this user and SYSTEM, at medium integrity, so
		// whichever OA process creates the mutex first, the others open it.
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + sid + ")(A;;GA;;;SY)S:(ML;;NW;;;ME)")
		if err != nil {
			return
		}
		sa := windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(sa))
		// CreateMutex returns the existing mutex with ERROR_ALREADY_EXISTS; a
		// name another account created first refuses access and returns 0.
		//unchecked: the handle carries the outcome; ERROR_ALREADY_EXISTS is the shared mutex and a zero handle selects the process lock alone
		if h, _ := windows.CreateMutex(&sa, false, name); h != 0 {
			storeMutex = h
		}
	})
	return storeMutex
}

// degraded names a weaker guarantee than the store word promises, or "".
// Holder.Open reports it once.
func (credentialManager) degraded() string {
	if sessionStoreMutex() == 0 {
		return "store_lock process_only"
	}
	return ""
}

// lockStore serializes one call on the store for operation. The waits for
// this process's slot and for the session mutex both end with ctx. A waiter
// whose context ends names the holder: the operation of this process holding
// the slot, or another program of this logon session holding the mutex (a
// call in this process takes the slot before it waits for the mutex). An
// abandoned mutex (its holder exited inside a call) is taken over.
func lockStore(ctx context.Context, operation string) (func(), error) {
	select {
	case storeSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: Credential Manager lock held by %s: %s %v", ErrUnavailable, slotHolderText(), operation, ctx.Err())
	}
	holdingSlot(operation)
	release := releaseSlot
	h := sessionStoreMutex()
	if h == 0 {
		return release, nil
	}
	// The context's end signals cancel, which the wait takes with the mutex.
	cancel, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		release()
		return nil, fmt.Errorf("%w: Credential Manager lock event: %v", ErrUnavailable, err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			//unchecked: the event stays open until this goroutine ends; SetEvent on an open event succeeds
			windows.SetEvent(cancel)
		case <-stop:
		}
	}()
	// A Windows mutex belongs to a thread.
	runtime.LockOSThread()
	event, err := windows.WaitForMultipleObjects([]windows.Handle{h, cancel}, false, windows.INFINITE)
	close(stop)
	<-stopped
	//unchecked: this call created the event and no one else holds it
	windows.CloseHandle(cancel)
	if err == nil && (event == windows.WAIT_OBJECT_0 || event == windows.WAIT_ABANDONED) {
		return func() {
			//unchecked: this thread owns the mutex it waited for; release fails only for a mutex the thread does not own
			windows.ReleaseMutex(h)
			runtime.UnlockOSThread()
			release()
		}, nil
	}
	runtime.UnlockOSThread()
	release()
	if err != nil {
		return nil, fmt.Errorf("%w: Credential Manager lock wait: %v", ErrUnavailable, err)
	}
	return nil, fmt.Errorf("%w: Credential Manager lock held by another program of this logon session: %s %v", ErrUnavailable, operation, ctx.Err())
}

// NewCredentialManager selects the Windows Credential Manager of the account the
// holder runs as: generic credentials with local-machine persistence.
func NewCredentialManager() (Backend, error) {
	if err := advapi32.Load(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return credentialManager{}, nil
}

func (credentialManager) Name() string        { return StoreWindowsCredentialManager }
func (credentialManager) MaxSecretBytes() int { return credentialManagerMaxBlob }

func (c credentialManager) Put(key string, secret []byte) error {
	ctx, cancel := callerless()
	defer cancel()
	return c.PutContext(ctx, key, secret)
}

func (credentialManager) PutContext(ctx context.Context, key string, secret []byte) error {
	if len(secret) < 1 || len(secret) > credentialManagerMaxBlob {
		return fmt.Errorf("%w: secret outside the Credential Manager bound", ErrUnavailable)
	}
	target, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return fmt.Errorf("%w: target name", ErrUnavailable)
	}
	//unchecked: UTF16PtrFromString only fails on an embedded NUL, and this source is a fixed literal
	user, _ := windows.UTF16PtrFromString("openabstractions")
	cred := credentialW{Type: credTypeGeneric, TargetName: target, CredentialBlobSize: uint32(len(secret)),
		CredentialBlob: &secret[0], Persist: credPersistLocalMachine, UserName: user}
	unlock, err := lockStore(ctx, "CredWriteW")
	if err != nil {
		return err
	}
	defer unlock()
	if r, _, e := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0); r == 0 {
		return fmt.Errorf("%w: CredWriteW: %v", ErrUnavailable, e)
	}
	return nil
}

// Native calls remain at this boundary; tests replace them with inert answers.
var credentialRead = func(target *uint16, cred **credentialW) error {
	if r, _, e := procCredReadW.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0, uintptr(unsafe.Pointer(cred))); r == 0 {
		return e
	}
	return nil
}
var credentialFree = func(cred *credentialW) { procCredFree.Call(uintptr(unsafe.Pointer(cred))) }

func (c credentialManager) Get(key string) ([]byte, error) {
	ctx, cancel := callerless()
	defer cancel()
	return c.GetContext(ctx, key)
}

func (credentialManager) GetContext(ctx context.Context, key string) ([]byte, error) {
	target, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return nil, fmt.Errorf("%w: target name", ErrUnavailable)
	}
	unlock, err := lockStore(ctx, "CredReadW")
	if err != nil {
		return nil, err
	}
	defer unlock()
	var cred *credentialW
	if e := credentialRead(target, &cred); e != nil {
		if errors.Is(e, windows.ERROR_NOT_FOUND) {
			return nil, ErrNotFound
		}
		// A blob DPAPI can no longer decrypt is an item the store cannot return,
		// unless the user's DPAPI key is only unreachable for now (CRED-B2).
		if errors.Is(e, windows.ERROR_INVALID_PASSWORD) || errors.Is(e, nteBadKeyState) {
			if dpapiKeyWorks() {
				return nil, ErrNotFound
			}
			return nil, fmt.Errorf("%w: DPAPI user key unreachable: %v", ErrUnavailable, e)
		}
		return nil, fmt.Errorf("%w: CredReadW: %v", ErrUnavailable, e)
	}
	if cred == nil {
		return nil, fmt.Errorf("%w: CredReadW returned no credential", ErrUnavailable)
	}
	defer credentialFree(cred)
	// A successful generic read supplies application-defined bytes. The native
	// API gives no absence or decryption-failure proof for an empty/malformed blob.
	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil || cred.CredentialBlobSize > credentialManagerMaxBlob {
		return nil, fmt.Errorf("%w: CredReadW returned invalid data", ErrUnavailable)
	}
	blob := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)
	secret := append([]byte(nil), blob...)
	clear(blob)
	return secret, nil
}

// Targets lists the generic credential target names that start with prefix,
// under the store lock. It is not part of Backend: test cleanup reaches it by
// a type assertion on the NewCredentialManager result, so a test that removes
// its own namespace orders its calls with every OA process.
func (credentialManager) Targets(prefix string) ([]string, error) {
	filter, err := windows.UTF16PtrFromString(prefix + "*")
	if err != nil {
		return nil, fmt.Errorf("%w: target filter", ErrUnavailable)
	}
	ctx, cancel := callerless()
	defer cancel()
	unlock, err := lockStore(ctx, "CredEnumerateW")
	if err != nil {
		return nil, err
	}
	defer unlock()
	var count uint32
	var list **credentialW
	if r, _, e := procCredEnumerateW.Call(uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&list))); r == 0 {
		if errors.Is(e, windows.ERROR_NOT_FOUND) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: CredEnumerateW: %v", ErrUnavailable, e)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(list)))
	names := []string{}
	for _, cred := range unsafe.Slice(list, count) {
		names = append(names, windows.UTF16PtrToString(cred.TargetName))
	}
	return names, nil
}

func (c credentialManager) Delete(key string) error {
	ctx, cancel := callerless()
	defer cancel()
	return c.DeleteContext(ctx, key)
}

func (credentialManager) DeleteContext(ctx context.Context, key string) error {
	target, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return fmt.Errorf("%w: target name", ErrUnavailable)
	}
	unlock, err := lockStore(ctx, "CredDeleteW")
	if err != nil {
		return err
	}
	defer unlock()
	if r, _, e := procCredDelete.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0); r == 0 {
		if errors.Is(e, windows.ERROR_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("%w: CredDeleteW: %v", ErrUnavailable, e)
	}
	return nil
}
