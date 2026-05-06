//go:build !windows

package locking

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// lockFilePerm is the mode applied when vault-sync creates the lock
// file at startup. World-readable matches the request in the feature
// spec; no secrets are stored in the lock file.
const lockFilePerm = fs.FileMode(0o644)

// unixLocker uses POSIX flock(2). Each acquire opens a fresh open file
// description so concurrent shared holders within the same process
// don't trample one another's lock state when one of them releases.
//
// flock(2) on Linux/macOS/BSD ties the lock to the open file
// description (not the path or inode), which means closing the file
// descriptor releases the lock. We rely on that for cleanup.
type unixLocker struct {
	path string
	mode Mode
}

// NewFile returns a Locker that uses flock(2) on the given path.
//
// For ModeFile the path is created with mode 0644 if missing; if
// creation fails (e.g. parent directory missing or unwritable)
// NewFile returns an error so vault-sync can fail fast at startup.
//
// For ModeDir the directory must already exist. Directory locking is
// supported on Linux, macOS, and BSD via opening the directory and
// applying flock to its file descriptor.
func NewFile(path string, mode Mode) (Locker, error) {
	if path == "" {
		return nil, errors.New("lock path must not be empty")
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolving lock path: %w", err)
	}

	switch mode {
	case ModeFile:
		// Touch the file so subsequent acquires can open it read-write.
		f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, lockFilePerm) //nolint:gosec // path comes from operator-supplied config
		if err != nil {
			return nil, fmt.Errorf("creating lock file %s: %w", abs, err)
		}

		_ = f.Close()
	case ModeDir:
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("stat lock directory %s: %w", abs, err)
		}

		if !info.IsDir() {
			return nil, fmt.Errorf("lock path is not a directory: %s", abs)
		}
	default:
		return nil, fmt.Errorf("unknown lock mode: %d", mode)
	}

	return &unixLocker{path: abs, mode: mode}, nil
}

// open returns a fresh file descriptor for the lock target. Opening
// the directory or file with O_RDONLY is sufficient for flock; we
// don't read or write through this fd.
func (l *unixLocker) open() (*os.File, error) {
	return os.Open(l.path)
}

func (l *unixLocker) acquire(op int) (Releaser, error) {
	f, err := l.open()
	if err != nil {
		return nil, fmt.Errorf("opening lock target: %w", err)
	}

	if err := syscall.Flock(int(f.Fd()), op); err != nil {
		_ = f.Close()

		return nil, fmt.Errorf("acquiring lock: %w", err)
	}

	return func() { _ = f.Close() }, nil
}

// RLock blocks in the kernel until a shared lock is granted.
func (l *unixLocker) RLock() (Releaser, error) {
	return l.acquire(syscall.LOCK_SH)
}

// Lock blocks in the kernel until an exclusive lock is granted.
func (l *unixLocker) Lock() (Releaser, error) {
	return l.acquire(syscall.LOCK_EX)
}

// TryRLock attempts a non-blocking shared acquire. Returns ErrLocked
// if another holder currently has an incompatible lock.
func (l *unixLocker) TryRLock() (Releaser, error) {
	f, err := l.open()
	if err != nil {
		return nil, fmt.Errorf("opening lock target: %w", err)
	}

	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err != nil {
		_ = f.Close()

		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}

		return nil, fmt.Errorf("acquiring shared lock: %w", err)
	}

	return func() { _ = f.Close() }, nil
}

// Probe verifies the filesystem supports flock by attempting a
// non-blocking shared acquire. ErrLocked is treated as success: it
// proves flock works, even though we couldn't get the lock right now.
func (l *unixLocker) Probe() error {
	rel, err := l.TryRLock()
	if err != nil {
		if errors.Is(err, ErrLocked) {
			return nil
		}

		return fmt.Errorf("flock not supported on this filesystem: %w", err)
	}

	rel()

	return nil
}
