package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pruning a run does once also ages out the tool caches: a tool no run on
// this machine uses any more never prunes its own entries.
func TestResultCachePruneAlsoPrunesToolCaches(t *testing.T) {
	cacheHome := t.TempDir()
	rulestest.IsolateUserCache(t, cacheHome)
	stale := filepath.Join(cacheHome, "glint", "tools", "tsc", "stale.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(stale), 0o755))
	require.NoError(t, os.WriteFile(stale, []byte("[]"), 0o644))
	month := time.Now().Add(-31 * 24 * time.Hour)
	require.NoError(t, os.Chtimes(stale, month, month))
	results := filepath.Join(cacheHome, "glint", "results")
	require.NoError(t, os.MkdirAll(results, 0o755))

	previous := pruned.Swap(false)
	t.Cleanup(func() { pruned.Store(previous) })
	cache := &resultCache{path: filepath.Join(results, "project.gob"), build: "test-build"}
	require.NoError(t, cache.prune())
	assert.NoFileExists(t, stale)
}
