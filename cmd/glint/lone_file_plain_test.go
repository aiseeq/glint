//go:build !race

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for path, contents := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, path), []byte(contents), 0o644))
	}
	return root
}

// A Go file of no module and no project lies among files that are nothing to
// it, as in a directory of temporary files: the refusal comes before they are
// read, and a tolerant run checks the file alone.
func TestCheckLoneGoFileReadsNothingElse(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{
		"old.go":            "package old\n\n// Sum adds.\nfunc Sum(a, b int) int { return a + b }\n",
		"foreign/secret.go": "package foreign\n",
	})
	foreign := filepath.Join(root, "foreign")
	require.NoError(t, os.Chmod(foreign, 0)) // whoever walks into it fails
	t.Cleanup(func() { require.NoError(t, os.Chmod(foreign, 0o755)) })
	run := func(args ...string) (string, int) {
		cmd := mainSubprocess(t, append([]string{"check", "--no-cache", filepath.Join(root, "old.go")}, args...))
		output, _ := cmd.CombinedOutput()
		return string(output), cmd.ProcessState.ExitCode()
	}

	output, code := run()
	assert.Equal(t, 1, code, output)
	assert.Contains(t, output, "outside a Go module")
	assert.Contains(t, output, "--tolerate-broken-packages")
	assert.NotContains(t, output, "permission denied")

	output, code = run("--tolerate-broken-packages")
	assert.Zero(t, code, output)
	assert.Contains(t, output, "Files analyzed: 1")
	assert.NotContains(t, output, "permission denied")
}

// A file is still compared with the files around it when they are its project:
// a configuration governs them or a module holds them. A document needs no
// module and is checked alone.
func TestCheckOneFileComparesWithItsProject(t *testing.T) {
	const file, neighbour = "package old\n", "package old\n\nvar Neighbour int\n"
	previous := flagTolerant
	flagTolerant = true
	t.Cleanup(func() { flagTolerant = previous })
	for name, test := range map[string]struct {
		files   map[string]string
		checked string
		want    []string
	}{
		"nothing above": {
			files:   map[string]string{"old.go": file, "other.go": neighbour},
			checked: "old.go", want: []string{"old.go"},
		},
		"configuration above, module beside": {
			files:   map[string]string{".glint.yaml": "version: 1\n", "backend/go.mod": "module example.com/projecta\n\ngo 1.24\n", "backend/a.go": neighbour, "tools/old.go": file},
			checked: "tools/old.go", want: []string{"backend/a.go", "tools/old.go"},
		},
		"module above": {
			files:   map[string]string{"go.mod": "module example.com/projecta\n\ngo 1.24\n", "old.go": file, "other.go": neighbour},
			checked: "old.go", want: []string{"old.go", "other.go"},
		},
		"a document": {
			files:   map[string]string{"old.md": "# Old\n", "other.go": neighbour},
			checked: "old.md", want: []string{"old.md"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			rulestest.IsolateUserCache(t, t.TempDir())
			roots, err := analysisRoots([]string{filepath.Join(writeTree(t, test.files), test.checked)})
			require.NoError(t, err)
			require.Len(t, roots, 1)
			cfg, enabled, err := loadConfig(roots[0].dir)
			require.NoError(t, err)
			rules.ResetState(enabled)
			prepared, err := prepareScopedAnalysis(core.NewGoProjectLoader(), roots[0], cfg, enabled, false)
			require.NoError(t, err)
			var read []string
			for _, ctx := range prepared.rootFiles {
				read = append(read, ctx.RelPath)
			}
			assert.Subset(t, read, test.want)
			assert.Equal(t, len(test.want) == 1, len(read) == 1, read)
		})
	}
}
