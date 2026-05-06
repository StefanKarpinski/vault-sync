//go:build windows

package locking

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// lockFilePerm is the mode applied when vault-sync creates the lock
// file at startup. Windows largely ignores Unix mode bits but we set
// 0o644 for symmetry with the unix path.
const lockFilePerm = fs.FileMode(0o644)

// lockRangeBytes is the byte range LockFileEx is applied to. We lock
// the maximum range so any external writer using LockFileEx with the
// full file range observes the lock.
const lockRangeBytes uint32 = 0xFFFFFFFF

// windowsLocker uses LockFileEx from the Win32 API to coordinate
// shared/exclusive locks on a regular file. Directory locking is not
// supported by LockFileEx so ModeDir is rejected at construction.
type windowsLocker struct {
	path string
}

// NewFile returns a Locker backed by LockFileEx. ModeDir is unsupported
// on Windows; vault-sync rejects --lock at config validation when
// running on Windows so this should never be reached with ModeDir.
func NewFile(path string, mode Mode) (Locker, error) {
	if path == "" {
		return nil, errors.New("lock path must not be empty")
	}

	if mode != ModeFile {
		return nil, errors.New("directory locking is not supported on Windows")
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolving lock path: %w", err)
	}

	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, lockFilePerm) //nolint:gosec // path comes from operator-supplied config
	if err != nil {
		return nil, fmt.Errorf("creating lock file %s: %w", abs, err)
	}

	_ = f.Close()

	return &windowsLocker{path: abs}, nil
}

func (l *windowsLocker) open() (*os.File, error) {
	return os.OpenFile(l.path, os.O_RDWR, 0) //nolint:gosec // path validated at NewFile
}

// lockFileEx wraps the syscall and converts EWOULDBLOCK-equivalent
// failures into ErrLocked.
func lockFileEx(handle windows.Handle, flags uint32) error {
	var overlapped windows.Overlapped

	err := windows.LockFileEx(handle, flags, 0, lockRangeBytes, lockRangeBytes, &overlapped)
	if err == nil {
		return nil
	}

	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
		return ErrLocked
	}

	return err
}

func (l *windowsLocker) acquire(flags uint32) (Releaser, error) {
	f, err := l.open()
	if err != nil {
		return nil, fmt.Errorf("opening lock target: %w", err)
	}

	if err := lockFileEx(windows.Handle(f.Fd()), flags); err != nil {
		_ = f.Close()

		return nil, fmt.Errorf("acquiring lock: %w", err)
	}

	return func() { _ = f.Close() }, nil
}

// RLock blocks until a shared lock is granted. On Windows shared locks
// are the default flag set (no LOCKFILE_EXCLUSIVE_LOCK).
func (l *windowsLocker) RLock() (Releaser, error) {
	return l.acquire(0)
}

// Lock blocks until an exclusive lock is granted.
func (l *windowsLocker) Lock() (Releaser, error) {
	return l.acquire(windows.LOCKFILE_EXCLUSIVE_LOCK)
}

// TryRLock attempts a non-blocking shared acquire. Returns ErrLocked
// if another holder currently has an incompatible lock.
func (l *windowsLocker) TryRLock() (Releaser, error) {
	f, err := l.open()
	if err != nil {
		return nil, fmt.Errorf("opening lock target: %w", err)
	}

	if err := lockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_FAIL_IMMEDIATELY); err != nil {
		_ = f.Close()

		if errors.Is(err, ErrLocked) {
			return nil, ErrLocked
		}

		return nil, fmt.Errorf("acquiring shared lock: %w", err)
	}

	return func() { _ = f.Close() }, nil
}

// Probe verifies the filesystem supports advisory locking by attempting
// a non-blocking shared acquire and immediately releasing it.
func (l *windowsLocker) Probe() error {
	rel, err := l.TryRLock()
	if err != nil {
		if errors.Is(err, ErrLocked) {
			return nil
		}

		return fmt.Errorf("LockFileEx not supported on this filesystem: %w", err)
	}

	rel()

	return nil
}
