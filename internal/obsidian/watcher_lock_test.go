package obsidian

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/alexjbarnes/vault-sync/internal/locking"
	"github.com/alexjbarnes/vault-sync/internal/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingPusher captures every Push call so tests can assert on which
// events propagated to the sync server. Unlike the gomock variant, it
// happily accepts any number of calls — useful when the autostash test
// wants to verify "no delete was pushed" rather than "exactly N calls".
type recordingPusher struct {
	mu       sync.Mutex
	calls    []pushCall
	cache    map[string]string
	server   map[string]*state.ServerFile
	isOnline bool
}

type pushCall struct {
	path     string
	content  []byte
	isFolder bool
	isDelete bool
}

func newRecordingPusher() *recordingPusher {
	return &recordingPusher{
		cache:    make(map[string]string),
		server:   make(map[string]*state.ServerFile),
		isOnline: true,
	}
}

func (p *recordingPusher) Connected() bool { return p.isOnline }

func (p *recordingPusher) Push(_ context.Context, path string, content []byte, _ int64, _ int64, isFolder bool, isDelete bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.calls = append(p.calls, pushCall{
		path:     path,
		content:  append([]byte{}, content...),
		isFolder: isFolder,
		isDelete: isDelete,
	})

	return nil
}

func (p *recordingPusher) ContentHash(relPath string) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.cache[relPath]
}

func (p *recordingPusher) ServerFileState(path string) *state.ServerFile {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.server[path]
}

func (p *recordingPusher) deleteCalls() []pushCall {
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []pushCall

	for _, c := range p.calls {
		if c.isDelete {
			out = append(out, c)
		}
	}

	return out
}

// TestProcessPending_AutostashDoesNotPropagateDelete reproduces the
// motivating scenario from the feature request: while an external
// writer holds an exclusive lock, the file is briefly removed and then
// recreated. The watcher must not propagate the transient delete.
func TestProcessPending_AutostashDoesNotPropagateDelete(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".vault.lock")

	locker, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	v, err := NewVault(dir, locker)
	require.NoError(t, err)

	fileAbs := filepath.Join(v.Dir(), "foo.md")
	require.NoError(t, os.WriteFile(fileAbs, []byte("v1"), 0o644))

	pusher := newRecordingPusher()
	// Pretend the server already knows about foo.md so a delete would
	// actually propagate (handleDelete is a no-op when the server has
	// no record of the path, which would mask the bug).
	pusher.server["foo.md"] = &state.ServerFile{}

	w := newTestWatcher(t, v, pusher)

	// External writer holds LOCK_EX.
	external, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	rel, err := external.Lock()
	require.NoError(t, err)

	// Mid-critical-section: file is briefly removed, then recreated.
	// fsnotify would have fired a Remove and a Write event, both of
	// which the Watch loop records as a single entry in pending.
	require.NoError(t, os.Remove(fileAbs))
	require.NoError(t, os.WriteFile(fileAbs, []byte("v1"), 0o644))

	pending := map[string]time.Time{
		fileAbs: time.Now().Add(-time.Second), // past the 300ms debounce
	}

	// Tick 1: external lock still held. Nothing should propagate;
	// pending should retain the entry for the next tick.
	w.processPending(context.Background(), pending)
	require.Len(t, pending, 1, "pending should not drain while external lock held")
	require.Empty(t, pusher.calls, "no events should propagate while external lock held")

	// External writer releases.
	rel()

	// Tick 2: lock is free. processPending stats the file, finds it
	// exists, calls handleWrite. handleWrite reads the file (under its
	// own shared lock acquire) and pushes content. Crucially it does
	// NOT push a delete.
	w.processPending(context.Background(), pending)
	require.Empty(t, pending, "pending should drain after lock release")

	deletes := pusher.deleteCalls()
	assert.Empty(t, deletes, "autostash transient must not propagate as a delete")
}

// TestProcessPending_GenuineDeletePropagatesAfterRelease verifies the
// inverse of the autostash test: when the file is genuinely gone after
// the external lock releases, the delete does propagate.
func TestProcessPending_GenuineDeletePropagatesAfterRelease(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".vault.lock")

	locker, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	v, err := NewVault(dir, locker)
	require.NoError(t, err)

	fileAbs := filepath.Join(v.Dir(), "gone.md")
	require.NoError(t, os.WriteFile(fileAbs, []byte("doomed"), 0o644))

	pusher := newRecordingPusher()
	pusher.server["gone.md"] = &state.ServerFile{}

	w := newTestWatcher(t, v, pusher)

	external, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	rel, err := external.Lock()
	require.NoError(t, err)

	require.NoError(t, os.Remove(fileAbs))

	pending := map[string]time.Time{
		fileAbs: time.Now().Add(-time.Second),
	}

	// Skipped while held.
	w.processPending(context.Background(), pending)
	require.Len(t, pending, 1)
	require.Empty(t, pusher.calls)

	rel()

	w.processPending(context.Background(), pending)
	require.Empty(t, pending)

	deletes := pusher.deleteCalls()
	require.Len(t, deletes, 1, "genuine delete must propagate")
	assert.Equal(t, "gone.md", deletes[0].path)
}

// TestVaultWriteBlocksUnderExternalExclusiveLock verifies acceptance
// criterion 4: when an external process holds an exclusive flock on the
// configured lock file, vault-sync's local-disk write blocks until the
// external lock is released, and then sees the post-release state.
func TestVaultWriteBlocksUnderExternalExclusiveLock(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".vault.lock")

	locker, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	v, err := NewVault(dir, locker)
	require.NoError(t, err)

	external, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	rel, err := external.Lock()
	require.NoError(t, err)

	done := make(chan error, 1)

	go func() {
		done <- v.WriteFile("note.md", []byte("body"), time.Time{})
	}()

	select {
	case err := <-done:
		t.Fatalf("vault.WriteFile must block while external exclusive lock held; returned %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	rel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("vault.WriteFile did not unblock after external lock release")
	}

	got, err := os.ReadFile(filepath.Join(v.Dir(), "note.md"))
	require.NoError(t, err)
	assert.Equal(t, []byte("body"), got)
}

// TestVaultRespectsRealFlockCLI exercises the integration with the
// system flock(1) utility — the canonical external-writer tool the
// feature is designed to coordinate with. flock(1) is util-linux
// specific, so the test is skipped on platforms where it's missing.
func TestVaultRespectsRealFlockCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("flock(1) is unix-only")
	}

	flockBin, err := exec.LookPath("flock")
	if err != nil {
		t.Skipf("flock(1) not on PATH: %v", err)
	}

	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".vault.lock")

	locker, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	v, err := NewVault(dir, locker)
	require.NoError(t, err)

	// Spawn `flock --exclusive lockPath -c 'sleep 0.4'` to hold the
	// exclusive lock for ~400ms in a separate process.
	cmdCtx, cancelCmd := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelCmd()

	cmd := exec.CommandContext(cmdCtx, flockBin, "--exclusive", lockPath, "-c", "sleep 0.4")
	require.NoError(t, cmd.Start())

	// Give the child a moment to actually take the lock.
	time.Sleep(80 * time.Millisecond)

	done := make(chan error, 1)

	start := time.Now()

	go func() {
		done <- v.WriteFile("note.md", []byte("after release"), time.Time{})
	}()

	// While the external lock is held, the write must not complete.
	select {
	case err := <-done:
		t.Fatalf("vault.WriteFile returned %v while external flock(1) held the lock", err)
	case <-time.After(200 * time.Millisecond):
	}

	require.NoError(t, cmd.Wait())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("vault.WriteFile did not unblock after flock(1) released")
	}

	// Sanity check: the call took at least roughly the lifetime of the
	// child's hold, confirming it was actually blocked rather than
	// short-circuiting somehow.
	assert.GreaterOrEqual(t, time.Since(start), 200*time.Millisecond)

	got, err := os.ReadFile(filepath.Join(v.Dir(), "note.md"))
	require.NoError(t, err)
	assert.Equal(t, []byte("after release"), got)
}

// TestVaultLockDirectoryMode exercises VAULT_SYNC_LOCK=true semantics
// where the vault directory itself is the lock target. Skipped on
// Windows where directory locking is unsupported.
func TestVaultLockDirectoryMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory locking is unsupported on Windows")
	}

	dir := t.TempDir()

	locker, err := locking.NewFile(dir, locking.ModeDir)
	require.NoError(t, err)
	require.NoError(t, locker.Probe())

	v, err := NewVault(dir, locker)
	require.NoError(t, err)

	external, err := locking.NewFile(dir, locking.ModeDir)
	require.NoError(t, err)

	rel, err := external.Lock()
	require.NoError(t, err)

	done := make(chan error, 1)

	go func() {
		done <- v.WriteFile("note.md", []byte("body"), time.Time{})
	}()

	select {
	case <-done:
		t.Fatal("WriteFile completed while external directory lock held")
	case <-time.After(120 * time.Millisecond):
	}

	rel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("WriteFile did not unblock after directory lock release")
	}
}

// TestVaultWriteHoldsLockAgainstExternalAcquirers verifies acceptance
// criterion 5: while vault-sync holds an exclusive lock for a write,
// an external `flock --exclusive --timeout 0` (modeled here as a
// non-blocking try-acquire) cannot succeed.
func TestVaultWriteHoldsLockAgainstExternalAcquirers(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".vault.lock")

	locker, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	if _, err := NewVault(dir, locker); err != nil {
		t.Fatalf("creating vault: %v", err)
	}

	// Acquire the lock manually here, mirroring what WriteFile does
	// internally, so we can probe whether external acquirers are
	// excluded while the exclusive lock is held.
	gate := make(chan struct{})
	done := make(chan struct{})

	go func() {
		l, err := locker.Lock()
		assert.NoError(t, err)
		close(gate)
		<-done
		l()
	}()

	<-gate

	external, err := locking.NewFile(lockPath, locking.ModeFile)
	require.NoError(t, err)

	_, err = external.TryRLock()
	require.ErrorIs(t, err, locking.ErrLocked, "external try-acquire must fail while vault-sync holds exclusive")

	close(done)
}
