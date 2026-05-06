// Package locking provides advisory file-lock coordination between
// vault-sync and external writers. Callers take shared or exclusive
// locks around disk I/O without conditional branches: when the feature
// is disabled, a no-op Locker is used so call sites stay branch-free.
//
// External writers acquire conflicting POSIX flock(2) (or Windows
// LockFileEx) locks on the same file or directory to pause vault-sync
// for the duration of a critical section. See docs/design-decisions.md
// for the rationale and the per-file granularity choice.
package locking

import "errors"

// ErrLocked is returned by TryRLock when the lock is currently held in
// an incompatible mode by another holder.
var ErrLocked = errors.New("lock held by another process")

// Releaser releases a previously-acquired lock. Always safe to call,
// and idempotent for the noop locker. Real implementations are not
// idempotent; the caller must invoke them exactly once via defer.
type Releaser func()

// Locker coordinates advisory locks on a single file or directory.
// Implementations are safe for concurrent use from multiple goroutines.
type Locker interface {
	// RLock acquires a shared lock, blocking on the kernel until the
	// lock is granted. Multiple holders may hold a shared lock at once.
	RLock() (Releaser, error)

	// Lock acquires an exclusive lock, blocking on the kernel until the
	// lock is granted. Excludes all other holders (shared or exclusive).
	Lock() (Releaser, error)

	// TryRLock attempts to acquire a shared lock without blocking.
	// Returns ErrLocked if another holder has an incompatible lock.
	// Used by the watcher to avoid stalling its main goroutine on a
	// long-held external exclusive lock.
	TryRLock() (Releaser, error)

	// Probe verifies the underlying filesystem supports advisory locking.
	// Called once at startup; returns an error on filesystems where
	// flock(2) is not implemented (e.g. some network filesystems) so
	// vault-sync can fail fast instead of silently no-opping.
	Probe() error
}

// noopRelease is a shared sentinel so the noop locker doesn't allocate
// per call.
var noopRelease Releaser = func() {}

type noopLocker struct{}

func (noopLocker) RLock() (Releaser, error)    { return noopRelease, nil }
func (noopLocker) Lock() (Releaser, error)     { return noopRelease, nil }
func (noopLocker) TryRLock() (Releaser, error) { return noopRelease, nil }
func (noopLocker) Probe() error                { return nil }

// Noop returns a Locker that performs no actual locking. Use it when
// the feature is disabled so I/O call sites can take a Releaser
// unconditionally without paying for syscalls.
func Noop() Locker { return noopLocker{} }

// Mode controls whether the lock target is a regular file or a directory.
type Mode int

const (
	// ModeFile locks a regular file. The file is created if missing.
	ModeFile Mode = iota
	// ModeDir locks an existing directory. Not supported on all platforms.
	ModeDir
)
