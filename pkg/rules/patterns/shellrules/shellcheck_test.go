package shellrules

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shellcheckProject writes files under a fresh root, points the tool cache
// at a fresh directory, and returns the root.
func shellcheckProject(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck is not installed: the rule runs it")
	}
	rulestest.IsolateUserCache(t, t.TempDir())
	root := t.TempDir()
	for name, content := range files {
		patterntest.WriteProjectFile(t, root, name, content)
	}
	return root
}

func shellcheckFindings(t *testing.T, root, name string) []string {
	t.Helper()
	path := filepath.Join(root, name)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	ctx, err := core.NewFileContextChecked(path, root, content, core.DefaultConfig())
	require.NoError(t, err)
	var found []string
	for _, v := range NewShellcheckRule().AnalyzeFile(ctx) {
		code, _, _ := strings.Cut(v.Message, ":")
		found = append(found, fmt.Sprintf("%s %s:%d %s", v.Severity, v.File, v.Line, code))
	}
	return found
}

// shellcheck's errors are high and its warnings medium; its info notes (an
// unquoted $1, SC2086) are not reported, and a file that is not a shell
// script is not checked.
func TestShellcheckReportsErrorsAndWarnings(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		"deploy":        "#!/bin/bash\nrm -rf $1/*\nfor f in $(ls); do echo \"$f\"; done\n",
		"lib/common.sh": "greet() { echo hi; }\n",
		"notes.txt":     "#!/bin/bash\necho $1\n",
	})
	assert.Equal(t, []string{
		"medium deploy:2 SC2115",
		"high deploy:3 SC2045",
	}, shellcheckFindings(t, root, "deploy"))
	// A file without a shebang: shellcheck cannot tell its shell.
	assert.Equal(t, []string{"high lib/common.sh:1 SC2148"}, shellcheckFindings(t, root, "lib/common.sh"))
	assert.Empty(t, shellcheckFindings(t, root, "notes.txt"))
}

// The answer is cached, but a change to the project's .shellcheckrc or to
// a sourced file is a change of the input: shellcheck runs again.
func TestShellcheckCacheFollowsWhatShellcheckReads(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		".shellcheckrc": "external-sources=true\nsource-path=SCRIPTDIR\n",
		"run.sh":        "#!/bin/bash\n. ./env.sh\necho \"$target\"\n",
		"env.sh":        "#!/bin/bash\n# shellcheck disable=SC2034\ntarget=prod\n",
	})
	assert.Empty(t, shellcheckFindings(t, root, "run.sh"))

	patterntest.WriteProjectFile(t, root, "env.sh", "#!/bin/bash\n# shellcheck disable=SC2034\nother=prod\n")
	assert.Equal(t, []string{"medium run.sh:3 SC2154"}, shellcheckFindings(t, root, "run.sh"))

	patterntest.WriteProjectFile(t, root, ".shellcheckrc", "external-sources=true\nsource-path=SCRIPTDIR\ndisable=SC2154\n")
	assert.Empty(t, shellcheckFindings(t, root, "run.sh"))
}

// cachedShellcheckFindings is shellcheckFindings with a shellcheck that
// cannot run: an answer that is not in the cache is an error finding.
func cachedShellcheckFindings(t *testing.T, root, name string) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(root, name))
	require.NoError(t, err)
	ctx, err := core.NewFileContextChecked(filepath.Join(root, name), root, content, core.DefaultConfig())
	require.NoError(t, err)
	rule := NewShellcheckRule()
	_, err = rule.version()
	require.NoError(t, err)
	rule.program = filepath.Join(t.TempDir(), "no-shellcheck")
	var found []string
	for _, v := range rule.AnalyzeFile(ctx) {
		code, _, _ := strings.Cut(v.Message, ":")
		found = append(found, fmt.Sprintf("%s %s:%d %s", v.Severity, v.File, v.Line, code))
	}
	return found
}

const notCached = "shellcheck could not check this script, so nothing in it was checked"

// Another worktree of the repository holds the same files under another root,
// here also deeper: shellcheck reads the same, so its answer is taken from the
// cache. What differs inside the root still counts.
func TestShellcheckCacheServesAnotherWorktree(t *testing.T) {
	files := map[string]string{
		".shellcheckrc": "external-sources=true\nsource-path=SCRIPTDIR\n",
		"bin/run.sh":    "#!/bin/bash\n. ../lib/env.sh\n. ./missing.sh\necho \"$target\" \"$undefined\"\n",
		"lib/env.sh":    "#!/bin/bash\n# shellcheck disable=SC2034\ntarget=prod\n",
	}
	root := shellcheckProject(t, files)
	base := t.TempDir()
	worktree := func(name string, changes map[string]string) string {
		other := filepath.Join(base, name, "nested", "deeper")
		for _, set := range []map[string]string{files, changes} {
			for file, content := range set {
				patterntest.WriteProjectFile(t, other, file, content)
			}
		}
		return other
	}
	want := shellcheckFindings(t, root, "bin/run.sh")
	require.Equal(t, []string{"medium bin/run.sh:4 SC2154"}, want)

	same := worktree("same", nil)
	assert.Equal(t, want, cachedShellcheckFindings(t, same, "bin/run.sh"))

	uncached := []string{"high bin/run.sh:1 " + notCached}
	for name, changes := range map[string]map[string]string{
		"sourced file differs": {"lib/env.sh": "#!/bin/bash\nother=prod\n"},
		"sourced file appears": {"bin/missing.sh": "#!/bin/bash\nundefined=1\n"},
		"rc differs":           {".shellcheckrc": "disable=SC2154\n"},
		"nearer rc appears":    {"bin/.shellcheckrc": "disable=SC2154\n"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, uncached, cachedShellcheckFindings(t, worktree(name, changes), "bin/run.sh"))
		})
	}
}

// shellcheck looks for .shellcheckrc from the script a symlink leads to: which
// of the two directories holds the file is an input.
func TestShellcheckCacheTellsRCPlacesApart(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		"run.sh":            "#!/bin/bash\necho \"$undefined\"\n",
		"bin/.shellcheckrc": "disable=SC2154\n",
	})
	require.NoError(t, os.Symlink("../run.sh", filepath.Join(root, "bin", "run.sh")))
	require.Equal(t, []string{"medium bin/run.sh:2 SC2154"}, shellcheckFindings(t, root, "bin/run.sh"))
	require.NoError(t, os.Rename(filepath.Join(root, "bin", ".shellcheckrc"), filepath.Join(root, ".shellcheckrc")))
	require.Empty(t, shellcheckFindings(t, root, "bin/run.sh"))

	// A copy in the symlink's place has the nearest file for its own.
	patterntest.WriteProjectFile(t, root, "bin/.shellcheckrc", "# nothing\n")
	require.Empty(t, shellcheckFindings(t, root, "bin/run.sh"))
	require.NoError(t, os.Remove(filepath.Join(root, "bin", "run.sh")))
	patterntest.WriteProjectFile(t, root, "bin/run.sh", "#!/bin/bash\necho \"$undefined\"\n")
	assert.Equal(t, []string{"medium bin/run.sh:2 SC2154"}, shellcheckFindings(t, root, "bin/run.sh"))
}

// A root with shell scripts needs shellcheck; a root without them does not.
func TestShellcheckCheckToolsNeedsShellcheckForScripts(t *testing.T) {
	rule := NewShellcheckRule()
	rule.program = "shellcheck-that-is-not-installed"
	script, err := core.NewFileContextChecked("/p/run.sh", "/p", []byte("#!/bin/sh\n"), core.DefaultConfig())
	require.NoError(t, err)
	code, err := core.NewFileContextChecked("/p/main.go", "/p", []byte("package main\n"), core.DefaultConfig())
	require.NoError(t, err)

	assert.NoError(t, rule.CheckTools([]*core.FileContext{code}))
	err = rule.CheckTools([]*core.FileContext{code, script})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 shell scripts need shellcheck")
}
