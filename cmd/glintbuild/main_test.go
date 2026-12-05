package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublishVerifiedKeepsThePreviousBinaryWhenVerificationFails(t *testing.T) {
	out := filepath.Join(t.TempDir(), "glint")
	require.NoError(t, os.WriteFile(out, []byte("previous"), 0o755))
	link := func(path string) error { return os.WriteFile(path, []byte("changed during build"), 0o755) }
	stale := errors.New("package BuildIDs changed during the graft build")

	err := publishVerified(out, link, func() error { return stale })

	require.ErrorIs(t, err, stale)
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "previous", string(got))
	assert.NoFileExists(t, out+".unverified")
}

func TestPublishVerifiedReplacesTheBinaryAfterVerification(t *testing.T) {
	out := filepath.Join(t.TempDir(), "glint")
	require.NoError(t, os.WriteFile(out, []byte("previous"), 0o755))
	link := func(path string) error { return os.WriteFile(path, []byte("verified"), 0o755) }

	require.NoError(t, publishVerified(out, link, func() error { return nil }))

	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "verified", string(got))
	assert.NoFileExists(t, out+".unverified")
}

// The link step writes the whole binary to disk on every build; without DWARF and
// the symbol table it writes about a third as much (aguard io: link of a full build
// was the main writer in a disk freeze). Panics and runtime/pprof profiles keep
// function names: they come from pclntab, which -s -w keeps.
func TestBuildLDFlagsStripDebugInfo(t *testing.T) {
	flags := buildLDFlags("v1.2.3", "bWFuaWZlc3Q=")

	assert.Equal(t, "-s -w -X main.version=v1.2.3 -X main.cacheBuildManifest=bWFuaWZlc3Q=", flags)
}
