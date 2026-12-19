package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserConfigTicketsDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	dir, err := UserConfigTicketsDir(path)
	require.NoError(t, err, "no file")
	assert.Empty(t, dir)

	for _, tc := range []struct{ name, config, want string }{
		{"empty file", "", ""},
		{"no key", "other: value\n", ""},
		{"absolute", "tickets_dir: /tasks/projectA/\n", "/tasks/projectA/"},
		{"relative", "tickets_dir: tasks/../projectA\n", "tasks/../projectA"},
	} {
		require.NoError(t, os.WriteFile(path, []byte(tc.config), 0o600))
		dir, err := UserConfigTicketsDir(path)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, dir, tc.name)
	}

	require.NoError(t, os.WriteFile(path, []byte("tickets_dir: [\n"), 0o600))
	_, err = UserConfigTicketsDir(path)
	require.ErrorContains(t, err, "parse glint user config")
	require.ErrorContains(t, err, path)

	_, err = UserConfigTicketsDir(filepath.Dir(path))
	require.ErrorContains(t, err, "read glint user config")
}
