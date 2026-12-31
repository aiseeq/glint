package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Settings in glint.yaml, a name glint no longer reads, are not left out in
// silence: a check without them would pass what they forbid.
func TestFindConfigNamesTheFormerFile(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "cmd")
	require.NoError(t, os.Mkdir(nested, 0o755))
	former := filepath.Join(root, "glint.yaml")
	require.NoError(t, os.WriteFile(former, []byte("version: 1\n"), 0o600))

	_, err := FindConfig(nested)
	require.ErrorContains(t, err, former)
	require.ErrorContains(t, err, "rename it to .glint.yaml")

	current := filepath.Join(root, ConfigFileName)
	require.NoError(t, os.WriteFile(current, []byte("version: 1\n"), 0o600))
	path, err := FindConfig(nested)
	require.NoError(t, err)
	assert.Equal(t, current, path)
}

// A .glint.yaml that is there and cannot be read is an error: the settings of
// a directory above are not the ones the project has.
func TestFindConfigReportsAnUnreadableFile(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "cmd")
	require.NoError(t, os.Mkdir(nested, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, ConfigFileName), []byte("version: 1\n"), 0o600))

	for _, name := range []string{ConfigFileName, "glint.yaml"} {
		loop := filepath.Join(nested, name)
		require.NoError(t, os.Symlink(name, loop))
		_, err := FindConfig(nested)
		require.ErrorContains(t, err, loop)
		require.NoError(t, os.Remove(loop))
	}
}
