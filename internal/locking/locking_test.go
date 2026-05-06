package locking

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const acquireTimeout = 5 * time.Second

func TestNoopLocker(t *testing.T) {
	t.Parallel()

	l := Noop()

	rel, err := l.RLock()
	require.NoError(t, err)
	rel()

	rel, err = l.Lock()
	require.NoError(t, err)
	rel()

	rel, err = l.TryRLock()
	require.NoError(t, err)
	rel()

	require.NoError(t, l.Probe())
}

func TestNewFileCreatesMissingFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")

	l, err := NewFile(path, ModeFile)
	require.NoError(t, err)
	require.NotNil(t, l)
	require.FileExists(t, path)

	require.NoError(t, l.Probe())
}

func TestNewFileRejectsEmptyPath(t *testing.T) {
	t.Parallel()

	_, err := NewFile("", ModeFile)
	require.Error(t, err)
}

func TestSharedLockConcurrency(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")

	l1, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	l2, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	rel1, err := l1.RLock()
	require.NoError(t, err)

	// Second shared acquirer must succeed without blocking.
	type result struct {
		rel Releaser
		err error
	}

	ch := make(chan result, 1)

	go func() {
		rel, err := l2.RLock()
		ch <- result{rel: rel, err: err}
	}()

	select {
	case r := <-ch:
		require.NoError(t, r.err)

		rel1()
		r.rel()
	case <-time.After(acquireTimeout):
		t.Fatal("second shared lock did not acquire concurrently with the first")
	}
}

func TestExclusiveLockExcludesShared(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")

	l1, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	l2, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	rel1, err := l1.Lock()
	require.NoError(t, err)

	// TryRLock must fail while exclusive is held by another holder.
	_, err = l2.TryRLock()
	require.ErrorIs(t, err, ErrLocked)

	rel1()

	// After release the shared acquirer succeeds.
	rel2, err := l2.TryRLock()
	require.NoError(t, err)
	rel2()
}

func TestExclusiveLockBlocksUntilRelease(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")

	l1, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	l2, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	rel1, err := l1.Lock()
	require.NoError(t, err)

	type result struct {
		rel Releaser
		err error
	}

	acquired := make(chan result, 1)

	go func() {
		rel, err := l2.Lock()
		acquired <- result{rel: rel, err: err}
	}()

	// l2 must remain blocked while l1 holds exclusive.
	select {
	case <-acquired:
		t.Fatal("second exclusive lock acquired while first was held")
	case <-time.After(100 * time.Millisecond):
	}

	rel1()

	select {
	case r := <-acquired:
		require.NoError(t, r.err)

		r.rel()
	case <-time.After(acquireTimeout):
		t.Fatal("second exclusive lock did not acquire after release")
	}
}

func TestTryRLockReleasesIndependently(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")

	l, err := NewFile(path, ModeFile)
	require.NoError(t, err)

	// Many concurrent shared try-locks should all succeed and not
	// interfere when individual holders release.
	const concurrency = 8

	wg := sync.WaitGroup{}
	wg.Add(concurrency)

	errs := make(chan error, concurrency)

	for range concurrency {
		go func() {
			defer wg.Done()

			rel, err := l.TryRLock()
			if err != nil {
				errs <- err

				return
			}

			time.Sleep(20 * time.Millisecond)
			rel()
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
}

func TestProbeReturnsNoErrorOnSupportedFS(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "lock")

	l, err := NewFile(path, ModeFile)
	require.NoError(t, err)
	require.NoError(t, l.Probe())
}

func TestErrLockedIsSentinel(t *testing.T) {
	t.Parallel()

	require.Error(t, ErrLocked)
	require.Equal(t, "lock held by another process", ErrLocked.Error())
}
