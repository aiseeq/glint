package toolcache

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func useDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := baseDir
	baseDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { baseDir = old })
	return dir
}

func TestExecutableHashIsReadOncePerProcess(t *testing.T) {
	previousRead, previous := readExecutableHash, processExecutableHash
	t.Cleanup(func() { readExecutableHash, processExecutableHash = previousRead, previous })
	reads := 0
	readExecutableHash = func() (string, error) {
		reads++
		return "synthetic-binary-hash", nil
	}
	processExecutableHash = onceExecutableHash()
	first, err := ExecutableHash()
	require.NoError(t, err)
	second, err := ExecutableHash()
	require.NoError(t, err)
	assert.Equal(t, "synthetic-binary-hash", first)
	assert.Equal(t, first, second)
	assert.Equal(t, 1, reads)
}

func TestStoreThenLoad(t *testing.T) {
	useDir(t)
	cache := New("shellcheck")
	key := Key([]byte("v1"), []byte("echo $x"))
	var got []string
	found, err := cache.Load(key, &got)
	require.NoError(t, err)
	assert.False(t, found)

	require.NoError(t, cache.Store(key, []string{"SC2086"}))
	found, err = cache.Load(key, &got)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []string{"SC2086"}, got)

	Disabled = true
	t.Cleanup(func() { Disabled = false })
	found, err = cache.Load(key, &got)
	require.NoError(t, err)
	assert.False(t, found, "--no-cache asks the program again")
}

func TestKeySeparatesParts(t *testing.T) {
	assert.NotEqual(t, Key([]byte("ab"), []byte("c")), Key([]byte("a"), []byte("bc")))
}

// An entry unused for a month goes on the next store; a fresh one stays.
func TestStorePrunesOldEntries(t *testing.T) {
	dir := useDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "tsc"), 0o755))
	old := filepath.Join(dir, "tsc", "old.json")
	require.NoError(t, os.WriteFile(old, []byte("[]"), 0o644))
	month := time.Now().Add(-31 * 24 * time.Hour)
	require.NoError(t, os.Chtimes(old, month, month))

	require.NoError(t, New("tsc").Store(Key([]byte("x")), []int{1}))
	assert.NoFileExists(t, old)
	assert.FileExists(t, filepath.Join(dir, "tsc", Key([]byte("x"))+".json"))
}

func TestDirPrunesOldFiles(t *testing.T) {
	dir := useDir(t)
	cache := New("tsc")
	toolDir := filepath.Join(dir, "tsc")
	require.NoError(t, os.MkdirAll(toolDir, 0o755))
	old := filepath.Join(toolDir, "old.tsbuildinfo")
	require.NoError(t, os.WriteFile(old, []byte("stale"), 0o600))
	month := time.Now().Add(-31 * 24 * time.Hour)
	require.NoError(t, os.Chtimes(old, month, month))

	got, err := cache.Dir()
	require.NoError(t, err)
	assert.Equal(t, toolDir, got)
	assert.NoFileExists(t, old)
}

// A tool no run on this machine uses any more never stores or reads its own
// entries, so its own pruning never runs: PruneAll ages out every tool.
func TestPruneAllRemovesOldEntriesOfUnusedTools(t *testing.T) {
	dir := useDir(t)
	month := time.Now().Add(-31 * 24 * time.Hour)
	var old, fresh []string
	for _, tool := range []string{"tsc", "shellcheck"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, tool), 0o755))
		stale := filepath.Join(dir, tool, "stale.json")
		require.NoError(t, os.WriteFile(stale, []byte("[]"), 0o644))
		require.NoError(t, os.Chtimes(stale, month, month))
		old = append(old, stale)
		recent := filepath.Join(dir, tool, "recent.json")
		require.NoError(t, os.WriteFile(recent, []byte("[]"), 0o644))
		fresh = append(fresh, recent)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "stray-file"), []byte("x"), 0o644))

	require.NoError(t, PruneAll())
	for _, path := range old {
		assert.NoFileExists(t, path)
	}
	for _, path := range fresh {
		assert.FileExists(t, path)
	}
	assert.FileExists(t, filepath.Join(dir, "stray-file"))
}

func TestPruneAllWithoutCacheDirectory(t *testing.T) {
	dir := useDir(t)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, PruneAll())
	assert.NoDirExists(t, dir)
}

// A sandbox that gives glint an empty home keeps its caches only under
// GLINT_CACHE_DIR: the answers of the tools must live there too, or every run
// in it asks every tool again.
func TestToolAnswersLiveUnderTheChosenCacheDirectory(t *testing.T) {
	chosen := t.TempDir()
	t.Setenv("GLINT_CACHE_DIR", chosen)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	cache := New("synthetic-tool")
	require.NoError(t, cache.Store("key", "answer"))
	dir, err := cache.Dir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(chosen, "tools", "synthetic-tool"), dir)
	var got string
	found, err := New("synthetic-tool").Load("key", &got)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "answer", got)
}

func TestARelativeChosenCacheDirectoryIsRefused(t *testing.T) {
	t.Setenv("GLINT_CACHE_DIR", "relative/cache")
	_, err := New("synthetic-tool").Dir()
	assert.ErrorContains(t, err, "GLINT_CACHE_DIR must be an absolute path")
}
