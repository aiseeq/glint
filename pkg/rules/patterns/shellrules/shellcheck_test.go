package shellrules

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

// Every way of naming a sourced file that shellcheck follows is an input: with
// the answer cached, a change of the file runs shellcheck again. The answer of
// the changed tree is compared with the one of an empty cache, so a form
// shellcheck stops or starts following fails here too.
func TestShellcheckCacheFollowsEverySourceForm(t *testing.T) {
	const rc = "external-sources=true\nsource-path=SCRIPTDIR\n"
	for name, tc := range map[string]struct{ rc, source, file string }{
		"variable directory":     {rc, `. "$DIR/env.sh"`, "bin/env.sh"},
		"braces outside quotes":  {rc, `source "${DIR}"/env.sh`, "bin/env.sh"},
		"command substitution":   {rc, `source "$(dirname "$0")/env.sh"`, "bin/env.sh"},
		"after an operator":      {rc, `true && . ./env.sh`, "bin/env.sh"},
		"inside a condition":     {rc, `if [ -n "$DIR" ]; then . ./env.sh; fi`, "bin/env.sh"},
		"option end":             {rc, `. -- ./env.sh`, "bin/env.sh"},
		"blank in quotes":        {rc, `. "./my env.sh"`, "bin/my env.sh"},
		"escaped blank":          {rc, `. ./my\ env.sh`, "bin/my env.sh"},
		"ANSI quotes":            {rc, `. $'./env\x2esh'`, "bin/env.sh"},
		"continued line":         {rc, ". ./en\\\nv.sh", "bin/env.sh"},
		"directive":              {rc, "# shellcheck source=env.sh\n. \"$FILE\"", "bin/env.sh"},
		"directive after others": {rc, "# shellcheck disable=SC2034 source=\"my env.sh\"\n. \"$FILE\"", "bin/my env.sh"},
		"search directory":       {"external-sources=true\nsource-path=lib\n", `. env.sh`, "lib/env.sh"},
		"search directory above": {"external-sources=true\nsource-path=SCRIPTDIR/../lib\n", `. env.sh`, "lib/env.sh"},
		"options":                {rc, `. -p lib env.sh`, "bin/env.sh"},
		"option end after -p":    {rc, `. -p lib -- env.sh`, "bin/--"}, // bash runs env.sh, shellcheck reads "--"
		"backslash in quotes":    {rc, `. "./a\b.sh"`, `bin/a\b.sh`},
		"escapes in quotes":      {rc, `. ./"my\$\\env.sh"`, `bin/my$\env.sh`},
		"quoted option":          {rc, `. "--" env.sh`, "bin/env.sh"},
		"escaped command":        {rc, `\. ./env.sh`, "bin/env.sh"},
		"no blank before":        {rc, `case "$1" in *)source ./env.sh;; esac`, "bin/env.sh"},
		"continued command":      {rc, "source\\\n ./env.sh", "bin/env.sh"},
		"empty quotes":           {rc, `. """"$DIR/env.sh`, "bin/env.sh"},
		"quoted directory":       {"external-sources=true\nsource-path='my lib'\n", `. env.sh`, "my lib/env.sh"},
		"beside the script":      {"external-sources=true\n", `. SCRIPTDIR/env.sh`, "bin/env.sh"},
		"configured file":        {"external-sources=true\nsource=lib/env.sh\n", `. "$FILE"`, "lib/env.sh"},
		"absolute in the root":   {rc, `. /lib9/env.sh`, "lib9/env.sh"},
		"absolute in a place":    {"external-sources=true\nsource-path=rootfs\n", `. /lib9/env.sh`, "rootfs/lib9/env.sh"},
		"absolute":               {rc, `. BASE/shared/env.sh`, "../shared/env.sh"},
		"absolute place":         {"external-sources=true\nsource-path=BASE/shared\n", `. env.sh`, "../shared/env.sh"},
		"outside the project":    {rc, `. ../../shared/env.sh`, "../shared/env.sh"},
		"place outside":          {"external-sources=true\nsource-path=../shared\n", `. env.sh`, "../shared/env.sh"},
		"out of a place":         {"external-sources=true\nsource-path=bin\n", `. ../lib/env.sh`, "lib/env.sh"},
		"installed library":      {"external-sources=true\nsource-path=node_modules\n", `. env.sh`, "node_modules/env.sh"},
		"directive directory":    {rc, "# shellcheck source-path=lib\n. ./env.sh", "lib/env.sh"},
		"project root":           {rc, `. "$ROOT/lib/env.sh"`, "lib/env.sh"},
	} {
		t.Run(name, func(t *testing.T) {
			base := shellcheckProject(t, nil)
			root := filepath.Join(base, "project")
			for file, content := range map[string]string{
				".shellcheckrc": strings.ReplaceAll(tc.rc, "BASE", base),
				"bin/run.sh":    "#!/bin/bash\n" + strings.ReplaceAll(tc.source, "BASE", base) + "\necho \"$target\"\n",
				tc.file:         "#!/bin/bash\n# shellcheck disable=SC2034\ntarget=prod\n",
			} {
				patterntest.WriteProjectFile(t, root, file, content)
			}
			require.NotContains(t, strings.Join(shellcheckFindings(t, root, "bin/run.sh"), " "), "SC2154", "shellcheck does not follow this form")
			patterntest.WriteProjectFile(t, root, tc.file, "#!/bin/bash\n# shellcheck disable=SC2034\nother=prod\n")
			assert.Contains(t, strings.Join(shellcheckFindings(t, root, "bin/run.sh"), " "), "SC2154")
		})
	}
}

// A sourced file is read in the directories its sourcing file adds: the same
// file sourced twice is followed under both.
func TestShellcheckCacheFollowsAFileUnderEachSearchPath(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		".shellcheckrc": "external-sources=true\n",
		"run.sh":        "#!/bin/bash\n. ./a.sh\n. ./b.sh\necho \"$target\"\n",
		"a.sh":          ". ./lib/common.sh\n",
		"b.sh":          "# shellcheck source-path=lib\n. ./lib/common.sh\n",
		"lib/common.sh": ". ./vars.sh\n",
		"lib/vars.sh":   "target=prod\n",
	})
	require.Empty(t, shellcheckFindings(t, root, "run.sh"))
	patterntest.WriteProjectFile(t, root, "lib/vars.sh", "other=prod\n")
	assert.Equal(t, []string{"medium run.sh:4 SC2154"}, shellcheckFindings(t, root, "run.sh"))
}

// SHELLCHECK_OPTS configures shellcheck too.
func TestShellcheckCacheFollowsItsOptions(t *testing.T) {
	root := shellcheckProject(t, map[string]string{"run.sh": "#!/bin/bash\necho \"$target\"\n"})
	found := []string{"medium run.sh:2 SC2154"}
	require.Equal(t, found, shellcheckFindings(t, root, "run.sh"))
	t.Run("set", func(t *testing.T) {
		t.Setenv("SHELLCHECK_OPTS", "-e SC2154")
		assert.Empty(t, shellcheckFindings(t, root, "run.sh"))
	})
	assert.Equal(t, found, shellcheckFindings(t, root, "run.sh"))
}

// One rc file applies, the first of those shellcheck looks for: what it says is
// an input, wherever it is and whichever others there are.
func TestShellcheckCacheFollowsTheConfigurationThatApplies(t *testing.T) {
	const directory = "a directory"
	for name, tc := range map[string]struct {
		others  []string // rc files that say nothing
		changed string
	}{
		"without the dot":            {nil, "project/shellcheckrc"},
		"dot before no dot":          {[]string{"project/shellcheckrc"}, "project/.shellcheckrc"},
		"nearer before further":      {[]string{"project/.shellcheckrc"}, "project/bin/shellcheckrc"},
		"above the project":          {nil, ".shellcheckrc"},
		"past a directory":           {[]string{"project/bin/.shellcheckrc/" + directory}, "project/.shellcheckrc"},
		"user's":                     {nil, "home/.shellcheckrc"},
		"user's in the config place": {nil, "home/.config/shellcheckrc"},
		"user's own before config":   {[]string{"home/.config/shellcheckrc"}, "home/.shellcheckrc"},
		"project's before user's":    {[]string{"home/.shellcheckrc"}, "project/.shellcheckrc"},
	} {
		t.Run(name, func(t *testing.T) {
			base := shellcheckProject(t, map[string]string{"project/bin/run.sh": "#!/bin/bash\necho \"$target\"\n", tc.changed: "# nothing\n"})
			for _, other := range tc.others {
				patterntest.WriteProjectFile(t, base, other, "# nothing\n")
			}
			t.Setenv("HOME", filepath.Join(base, "home"))
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "home", ".config"))
			root := filepath.Join(base, "project")
			require.Equal(t, []string{"medium bin/run.sh:2 SC2154"}, shellcheckFindings(t, root, "bin/run.sh"))
			patterntest.WriteProjectFile(t, base, tc.changed, "disable=SC2154\n")
			assert.Empty(t, shellcheckFindings(t, root, "bin/run.sh"))
		})
	}
}

// SCRIPTDIR is the directory of the symlink a script is checked by, and the
// same for the files it sources.
func TestShellcheckCacheFollowsTheScriptsDirectory(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		".shellcheckrc": "external-sources=true\nsource-path=SCRIPTDIR\n",
		"run.sh":        "#!/bin/bash\n. ../lib/a.sh\necho \"$target\"\n",
		"lib/a.sh":      ". ./env.sh\n",
		"bin/env.sh":    "target=prod\n",
	})
	require.NoError(t, os.Symlink("../run.sh", filepath.Join(root, "bin", "run.sh")))
	require.Empty(t, shellcheckFindings(t, root, "bin/run.sh"))
	patterntest.WriteProjectFile(t, root, "bin/env.sh", "other=prod\n")
	assert.Equal(t, []string{"medium bin/run.sh:3 SC2154"}, shellcheckFindings(t, root, "bin/run.sh"))
}

// The same text under another name is another input.
func TestShellcheckCacheTellsTheNamesOfFilesApart(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		".shellcheckrc": "external-sources=true\nsource-path=a\nsource-path=b\n",
		"run.sh":        "#!/bin/bash\n. env.sh\n. lib.sh\necho \"$target\"\n",
		"a/env.sh":      "other=prod\n",
		"b/env.sh":      "target=prod\n",
	})
	require.Equal(t, []string{"medium run.sh:4 SC2154"}, shellcheckFindings(t, root, "run.sh"))
	require.NoError(t, os.Rename(filepath.Join(root, "b", "env.sh"), filepath.Join(root, "b", "lib.sh")))
	assert.Empty(t, shellcheckFindings(t, root, "run.sh"))
}

// A directive's source-path is searched for its own command only: a file moved
// there is no longer found for the others.
func TestShellcheckCacheTellsThePlacesOfFilesApart(t *testing.T) {
	root := shellcheckProject(t, map[string]string{
		".shellcheckrc": "external-sources=true\n",
		"run.sh":        "#!/bin/bash\n. ./env.sh\n# shellcheck source-path=lib\n. ./other.sh\necho \"$target\"\n",
		"env.sh":        "target=prod\n",
		"lib/other.sh":  "other=prod\n",
	})
	require.Empty(t, shellcheckFindings(t, root, "run.sh"))
	require.NoError(t, os.Rename(filepath.Join(root, "env.sh"), filepath.Join(root, "lib", "env.sh")))
	assert.Equal(t, []string{"medium run.sh:5 SC2154"}, shellcheckFindings(t, root, "run.sh"))
}

// A pipe or a device a script sources is not read: it may have no end.
func TestShellcheckCacheReadsNoPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	require.NoError(t, syscall.Mkfifo(path, 0o644))
	read := make(chan bool, 1)
	go func() {
		_, found := contentAt(path)
		read <- found
	}()
	select {
	case found := <-read:
		assert.True(t, found)
	case <-time.After(10 * time.Second):
		t.Fatal("waits for a writer of the pipe")
	}
}

// What a place holds is an input, not only the text of the files: a symlink led
// elsewhere and a directory that appears on the way change the answer.
func TestShellcheckCacheFollowsWherePathsLead(t *testing.T) {
	link := func(t *testing.T, root, name, to string) {
		path := filepath.Join(root, name)
		require.NoError(t, os.RemoveAll(path))
		require.NoError(t, os.Symlink(to, path))
	}
	found := "medium run.sh:5 SC2154"
	for name, tc := range map[string]struct {
		rc, source string
		change     func(t *testing.T, root string)
		want       []string
	}{
		"linked place":     {"source-path=current\n", ". env.sh", func(t *testing.T, root string) { link(t, root, "current", "r2") }, []string{found}},
		"linked directory": {"", ". ./r2/env.sh\n. ./current/env.sh", func(t *testing.T, root string) { link(t, root, "current", "r2") }, []string{"medium run.sh:6 SC2154"}},
		"above a link":     {"", ". ./current/../env.sh", func(t *testing.T, root string) { link(t, root, "current", "deep/r1") }, nil},
		"new directory":    {"", ". ./gen/../r1/env.sh", func(t *testing.T, root string) { require.NoError(t, os.Mkdir(filepath.Join(root, "gen"), 0o755)) }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			root := shellcheckProject(t, map[string]string{
				".shellcheckrc":  "external-sources=true\n" + tc.rc,
				"run.sh":         "#!/bin/bash\n# header\n\n" + tc.source + "\necho \"$target\"\n",
				"r1/env.sh":      "target=prod\n",
				"r2/env.sh":      "other=prod\n",
				"deep/env.sh":    "target=prod\n",
				"deep/r1/env.sh": "target=prod\n",
			})
			link(t, root, "current", "r1")
			before := shellcheckFindings(t, root, "run.sh")
			tc.change(t, root)
			require.NotEqual(t, before, tc.want, "the change is not one shellcheck answers differently")
			assert.Equal(t, tc.want, shellcheckFindings(t, root, "run.sh"))
		})
	}
}

// A file shellcheck cannot read is one it does not follow, and once it can, the
// answer is another. A file of the same name elsewhere is not its business.
func TestShellcheckCacheOfAnUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	root := shellcheckProject(t, map[string]string{
		".shellcheckrc":   "external-sources=true\nsource-path=SCRIPTDIR\n",
		"bin/run.sh":      "#!/bin/bash\n. ./env.sh\necho \"$target\"\n",
		"bin/env.sh":      "target=prod\n",
		"data/pg/env.sh":  "target=prod\n",
		"locked/skip.txt": "",
	})
	for _, name := range []string{"bin/env.sh", "data/pg/env.sh", "locked"} {
		path := filepath.Join(root, name)
		require.NoError(t, os.Chmod(path, 0))
		t.Cleanup(func() { require.NoError(t, os.Chmod(path, 0o755)) })
	}
	assert.Equal(t, []string{"medium bin/run.sh:3 SC2154"}, shellcheckFindings(t, root, "bin/run.sh"))
	require.NoError(t, os.Chmod(filepath.Join(root, "bin", "env.sh"), 0o644))
	assert.Empty(t, shellcheckFindings(t, root, "bin/run.sh"))

	// shellcheck stops at the first file it finds, also one it cannot read.
	patterntest.WriteProjectFile(t, root, "env.sh", "target=prod\n")
	require.NoError(t, os.Chmod(filepath.Join(root, "env.sh"), 0))
	assert.Equal(t, []string{"medium bin/run.sh:3 SC2154"}, shellcheckFindings(t, root, "bin/run.sh"))
}

// What the key cannot name leaves the answer out of the cache: the search
// directories of SHELLCHECK_OPTS, and the files of a script, or of a file it
// sources, that the bash grammar does not take.
func TestShellcheckCacheSkipsWhatTheKeyCannotName(t *testing.T) {
	answer := func(code int) string {
		return fmt.Sprintf(`{"comments":[{"file":"'"$3"'","line":1,"column":1,"level":"error","code":%d,"message":"m"}]}`, code)
	}
	for name, tc := range map[string]struct {
		options, script, sourced string
		cached                   bool
	}{
		"options":                   {options: "-x -P ../lib", script: ". ./env.sh"},
		"script does not parse":     {script: "if . ./env.sh; then"},
		"sourced does not parse":    {script: ". ./env.sh", sourced: "if source x; then"},
		"argument does not parse":   {script: ". ./lib.sh ./env.sh", sourced: "if source x; then", cached: true},
		"neither sources a file":    {script: "if true; then", cached: true},
		"sourced file names no one": {script: ". ./env.sh", sourced: "if true; then", cached: true},
	} {
		t.Run(name, func(t *testing.T) {
			root := shellcheckProject(t, map[string]string{"run.sh": "#!/bin/bash\n" + tc.script + "\n", "env.sh": tc.sourced + "\n"})
			t.Setenv("SHELLCHECK_OPTS", tc.options)
			content, err := os.ReadFile(filepath.Join(root, "run.sh"))
			require.NoError(t, err)
			ctx, err := core.NewFileContextChecked(filepath.Join(root, "run.sh"), root, content, core.DefaultConfig())
			require.NoError(t, err)
			// shellcheck's answer changes though nothing the key names does.
			rule := NewShellcheckRule()
			_, err = rule.version()
			require.NoError(t, err)
			rule.program = filepath.Join(t.TempDir(), "shellcheck")
			var got []string
			for _, code := range []int{1, 2} {
				require.NoError(t, os.WriteFile(rule.program, []byte("#!/bin/sh\necho '"+answer(code)+"'\n"), 0o755))
				for _, v := range rule.AnalyzeFile(ctx) {
					got = append(got, v.Message)
				}
			}
			want := []string{"SC1: m", "SC2: m"}
			if tc.cached {
				want[1] = want[0]
			}
			assert.Equal(t, want, got)
		})
	}
}

// Files that source each other end the search, however their paths are spelled,
// and every file down the chain is an input.
func TestShellcheckCacheFollowsALongChain(t *testing.T) {
	files := map[string]string{
		".shellcheckrc": "external-sources=true\n",
		"run.sh":        "#!/bin/bash\n. ./s0.sh\necho \"$target\"\n",
		"loop.sh":       "#!/bin/bash\n. \"$DIR/./loop.sh\"\n",
	}
	const last = 8
	for i := range last {
		files[fmt.Sprintf("s%d.sh", i)] = fmt.Sprintf(". ./s%d.sh\n", i+1)
	}
	files[fmt.Sprintf("s%d.sh", last)] = "target=prod\n"
	root := shellcheckProject(t, files)
	require.Empty(t, shellcheckFindings(t, root, "run.sh"))
	require.Empty(t, shellcheckFindings(t, root, "loop.sh"))
	patterntest.WriteProjectFile(t, root, fmt.Sprintf("s%d.sh", last), "other=prod\n")
	assert.Equal(t, []string{"medium run.sh:3 SC2154"}, shellcheckFindings(t, root, "run.sh"))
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
