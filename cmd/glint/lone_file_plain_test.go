//go:build !race

package main

import (
	"os"
	"path/filepath"
	"strings"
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

const loneGoFile = "package old\n\n// Sum adds.\nfunc Sum(a, b int) int { return a + b }\n"

// checkIn runs glint check in a subprocess.
func checkIn(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := mainSubprocess(t, append([]string{"check"}, args...))
	output, _ := cmd.CombinedOutput()
	return string(output), cmd.ProcessState.ExitCode()
}

// A Go file of no module and no project lies among files that are nothing to
// it, as in a directory of temporary files: the refusal comes before they are
// read, whichever rule needs the module, and a tolerant run checks the file
// alone. Nothing beside the file can be read here, nor the directory listed.
func TestCheckLoneGoFileReadsNothingElse(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{
		".git/HEAD": "ref: refs/heads/main\n", ".git/objects/keep": "", ".git/refs/keep": "",
		".git/info/exclude": "", ".gitignore": "",
		"src/old.go":            loneGoFile,
		"src/beside.go":         "package old\n",
		"src/foreign/secret.go": "package foreign\n",
	})
	for path, mode := range map[string]os.FileMode{
		".git/info/exclude": 0, ".gitignore": 0, "src/beside.go": 0, "src/foreign": 0, "src": 0o311,
	} {
		full := filepath.Join(root, path)
		require.NoError(t, os.Chmod(full, mode))
		t.Cleanup(func() { require.NoError(t, os.Chmod(full, 0o755)) })
	}
	file := filepath.Join(root, "src/old.go")

	for name, args := range map[string][]string{
		"all rules":                  nil,
		"a rule that needs types":    {"-r", "fallback-return"},
		"a rule that needs an index": {"-r", "tls-verification-disabled"},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			output, code := checkIn(t, append([]string{"--no-cache", file}, args...)...)
			assert.Equal(t, 1, code, output)
			assert.Contains(t, output, "outside a Go module")
			assert.Contains(t, output, "--tolerate-broken-packages")
			assert.NotContains(t, output, "permission denied")
		})
	}
	for name, args := range map[string][]string{
		"no cache":  {"--no-cache"},
		"cache":     nil,
		"all rules": {"--no-cache", "--full"},
	} {
		t.Run("checked alone: "+name, func(t *testing.T) {
			output, code := checkIn(t, append([]string{"--tolerate-broken-packages", file}, args...)...)
			assert.Zero(t, code, output)
			assert.Contains(t, output, "Files analyzed: 1")
			assert.NotContains(t, output, "permission denied")
		})
	}
}

// A file of any other language that belongs to no project is checked alone as
// well, with no flag: neither its directory nor a Go file beside it matters.
func TestCheckLoneFileOfAnyLanguageReadsNothingElse(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	for name, contents := range map[string]string{
		"a.sh":           "#!/bin/bash\nset -euo pipefail\necho one\n",
		"run":            "#!/bin/bash\nset -euo pipefail\necho one\n",
		"a.ts":           "export const one = 1;\n",
		"a.tsx":          "export const one = 1;\n",
		"a.js":           "export const one = 1;\n",
		"Makefile":       "all:\n\t@echo one\n",
		"Dockerfile":     "FROM alpine:3.21\nUSER nobody\n",
		"a.md":           "# One\n",
		"a.sql":          "SELECT 1;\n",
		"a.html":         "<p>one</p>\n",
		"a.test.ts":      "export const one = 1;\n",
		".gitlab-ci.yml": "test:\n  image: golang:1.24\n  script: [go test ./...]\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := writeTree(t, map[string]string{name: contents, "old.go": loneGoFile, "foreign/secret.go": "package foreign\n", "jest.config.js": "// ts-jest\n"})
			directory := os.FileMode(0o311)
			if strings.HasPrefix(filepath.Ext(name), ".ts") {
				directory = 0o755 // the names in it, not the files, are part of the key of a tsc result
			}
			for path, mode := range map[string]os.FileMode{"old.go": 0, "foreign": 0, "jest.config.js": 0, ".": directory} {
				full := filepath.Join(root, path)
				require.NoError(t, os.Chmod(full, mode))
				t.Cleanup(func() { require.NoError(t, os.Chmod(full, 0o755)) })
			}
			for _, args := range [][]string{{"--no-cache", "--full"}, nil} {
				output, code := checkIn(t, append(args, filepath.Join(root, name))...)
				assert.Zero(t, code, output)
				assert.Contains(t, output, "Files analyzed: 1")
				assert.NotContains(t, output, "permission denied")
			}
		})
	}
}

// Several files of no project are checked alone together, and a directory by
// the name of a project's file makes no project.
func TestCheckSeveralLoneFilesReadNothingElse(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{
		"a.sh": "#!/bin/bash\nset -euo pipefail\necho one\n", "b.sh": "#!/bin/bash\nset -euo pipefail\necho two\n", "old.go": loneGoFile,
		"release.sh": "#!/bin/bash\nset -euo pipefail\ngo build -trimpath ./...\n", "a.test.ts": "export const one = 1;\n",
		"go.mod/keep": "", "package.json/keep": "", "tsconfig.json/keep": "", "go.work": "go 1.24\n\nuse ./other\n",
	})
	files := []string{"a.sh", "b.sh", "release.sh", "a.test.ts"}
	args := []string{"--no-cache", "--full"}
	for _, name := range files {
		args = append(args, filepath.Join(root, name))
	}
	output, code := checkIn(t, args...)
	assert.Zero(t, code, output)
	assert.Contains(t, output, "Files analyzed: 4")
	assert.Contains(t, output, "No issues found!")
}

// A project's file that cannot be looked up does not stop the check of a file
// beside it.
func TestCheckLoneFileBesideBrokenMarker(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{"a.sh": "#!/bin/bash\nset -euo pipefail\necho one\n"})
	require.NoError(t, os.Symlink("package.json", filepath.Join(root, "package.json")))
	output, code := checkIn(t, "--no-cache", "-r", "shellcheck", filepath.Join(root, "a.sh"))
	assert.Zero(t, code, output)
}

// A repository, a package.json or a tsconfig.json makes the files around a
// file its project, and it is compared with them.
func TestCheckOneFileComparesWithItsRepository(t *testing.T) {
	for _, marker := range []string{".git/HEAD", "package.json", "tsconfig.json"} {
		t.Run(marker, func(t *testing.T) {
			root := writeTree(t, map[string]string{marker: "ref: refs/heads/main\n", ".git/objects/keep": "", ".git/refs/keep": "", "src/a.sh": "echo one\n", "src/a.ts": "export const one = 1;\n"})
			for _, name := range []string{"src/a.sh", "src/a.ts"} {
				roots, err := analysisRoots([]string{filepath.Join(root, name)})
				require.NoError(t, err)
				require.Len(t, roots, 1)
				assert.False(t, roots[0].alone, name)
			}
		})
	}
}

// Files of other languages named beside a Go file of no module are still
// compared with their directory when it is a project of theirs; the modules below, which hold no named file,
// are not loaded.
func TestCheckLoneGoFileLeavesOtherLanguages(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{
		"package.json": "{}\n", "old.go": loneGoFile, "m.js": "export const ID = 0;\n", "m.ts": "export const ID = 1;\n",
		"foreign/go.mod": "invalid module\n", "foreign/a.go": "package foreign\n",
	})
	output, code := checkIn(t, "--no-cache", "--tolerate-broken-packages", filepath.Join(root, "old.go"), filepath.Join(root, "m.js"))
	assert.Equal(t, 1, code, output)
	assert.Contains(t, output, "js-file-shadows-ts-module")
	assert.Contains(t, output, "Files analyzed: 2")
}

// The Go file of a mixed run is skipped by the typed load once.
func TestCheckLoneGoFileBesideAnotherLanguageIsSkippedOnce(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{"old.go": loneGoFile, "m.js": "export const ID = 0;\n"})
	output, code := checkIn(t, "--no-cache", "--tolerate-broken-packages", "-o", "json", filepath.Join(root, "old.go"), filepath.Join(root, "m.js"))
	assert.Zero(t, code, output)
	assert.Contains(t, output, `"packagesSkipped": 1,`)
}

// A rule that needs no module does not ask for one.
func TestCheckLoneGoFileUnderDirectoryNamedGoMod(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{"old.go": loneGoFile, "go.mod/keep": ""})
	output, code := checkIn(t, "--no-cache", "--tolerate-broken-packages", "-r", "magic-number", filepath.Join(root, "old.go"))
	assert.Zero(t, code, output)
}

// skip_dirs: ["*"] of a configuration names a directory "*", not the project.
func TestCheckSkipDirsStarStillReadsTheProject(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := writeTree(t, map[string]string{
		".glint.yaml":      "version: 1\nsettings:\n  skip_dirs: [\"*\"]\n",
		"go.mod":           "module example.com/projecta\n\ngo 1.24\n",
		"data.go":          "package projecta\n\n// Page is shown.\ntype Page struct{ PairsJSON string }\n",
		"pages/index.html": "<script>const pairs = {{.PairsJSON}};</script>\n",
	})
	output, _ := checkIn(t, "--no-cache", "-r", "go-template-json-string-in-script-context", filepath.Join(root, "data.go"))
	assert.Contains(t, output, "PairsJSON holds JSON")
}

// The directory named beside its file is checked whole.
func TestAnalysisRootsWholeDirectoryCoversLoneFile(t *testing.T) {
	previous := flagTolerant
	flagTolerant = true
	t.Cleanup(func() { flagTolerant = previous })
	root := writeTree(t, map[string]string{"old.go": loneGoFile})
	file := filepath.Join(root, "old.go")
	for _, args := range [][]string{{root, file}, {file, root}} {
		roots, err := analysisRoots(args)
		require.NoError(t, err)
		require.Len(t, roots, 1)
		assert.True(t, roots[0].wholeRoot())
		assert.False(t, roots[0].alone)
	}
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
