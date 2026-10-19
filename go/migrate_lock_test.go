package credentials

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A start waiting for the migration lock takes it as soon as the holder
// releases it, on the lock file every start has used; a start whose wait ends
// first reads the lock as held elsewhere.
func TestMigrationLockPassesToTheWaitingStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credentials")
	release, ok := lockMigration(context.Background(), dir)
	if !ok {
		t.Fatal("the first start did not take the lock")
	}
	if _, err := os.Stat(windowsMigrationLock(dir)); err != nil {
		t.Fatalf("the lock is not the state's migration lock file: %v", err)
	}
	wait := migrationLockWait
	migrationLockWait = 50 * time.Millisecond
	if _, ok := lockMigration(context.Background(), dir); ok {
		migrationLockWait = wait
		t.Fatal("a second start took a held lock")
	}
	migrationLockWait = time.Minute
	defer func() { migrationLockWait = wait }()
	taken := make(chan func(), 1)
	go func() {
		second, ok := lockMigration(context.Background(), dir)
		if !ok {
			second = nil
		}
		taken <- second
	}()
	release()
	release()
	select {
	case second := <-taken:
		if second == nil {
			t.Fatal("the waiting start did not take the released lock")
		}
		second()
	case <-time.After(migrateTestWait(t)):
		t.Fatal("the waiting start did not take the released lock")
	}
}

// migrateTestWait is half the test's remaining time, or go test's default
// ten minutes when the run has no deadline.
func migrateTestWait(t *testing.T) time.Duration {
	if deadline, ok := t.Deadline(); ok {
		return time.Until(deadline) / 2
	}
	return 10 * time.Minute
}
