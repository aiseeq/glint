package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWalkerVisitFileReportsFilesystemErrorAndContinues(t *testing.T) {
	walker := NewWalker(t.TempDir(), DefaultConfig())
	walkErr := errors.New("permission denied")
	walkErrors := make(chan error, 1)

	// Returning the error would abort the whole filepath.WalkDir; it must go to
	// the error channel instead so the rest of the tree is still discovered.
	err := walker.visitEntry(make(chan string, 1), walkErrors, &heldDirError{}, "blocked", nil, walkErr)
	require.NoError(t, err)
	require.Len(t, walkErrors, 1)
	require.ErrorIs(t, <-walkErrors, walkErr)
}

func TestWalkerDoesNotFollowDirectorySymlinks(t *testing.T) {
	root := t.TempDir()
	target := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(target, "hidden.go"), []byte("package hidden\n"), 0644))
	require.NoError(t, os.Symlink(target, filepath.Join(root, "linked")))

	contexts, errs := NewWalker(root, DefaultConfig()).WalkSync()
	require.Empty(t, errs)
	require.Empty(t, contexts)
}

func TestWalkerFileScopesDoNotBuildGitignoreIndex(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "selected.conf")
	require.NoError(t, os.WriteFile(filepath.Join(root, ".gitignore"), []byte("*.conf\n"), 0644))
	require.NoError(t, os.WriteFile(path, []byte("setting=value\n"), 0644))

	walker := NewWalker(root, DefaultConfig()).WithScopes([]string{path})
	contexts, errs := walker.WalkSync()

	require.Empty(t, errs)
	require.Len(t, contexts, 1)
	assert.Equal(t, "selected.conf", contexts[0].RelPath)
	assert.Nil(t, walker.gitignore)
}

func TestWalkerContinuesPastUnreadableDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	tmpDir := t.TempDir()
	blocked := filepath.Join(tmpDir, "aaa")
	require.NoError(t, os.MkdirAll(blocked, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(blocked, "hidden.go"), []byte("package aaa\n"), 0644))
	require.NoError(t, os.Chmod(blocked, 0))
	t.Cleanup(func() { _ = os.Chmod(blocked, 0755) })
	require.NoError(t, os.MkdirAll(filepath.Join(tmpDir, "zzz"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "zzz", "z.go"), []byte("package zzz\n"), 0644))

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()

	require.Len(t, errs, 1, "the unreadable directory must surface as exactly one error: %v", errs)
	require.Contains(t, errs[0].Error(), blocked, "the unreadable directory must be named in the error")
	require.Len(t, contexts, 1, "files after the unreadable directory must still be discovered")
	assert.Equal(t, filepath.Join("zzz", "z.go"), contexts[0].RelPath)
}

func TestWalkerReportsUnreadableGitignoreInReadableDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	tmpDir := t.TempDir()
	sub := filepath.Join(tmpDir, "sub")
	require.NoError(t, os.MkdirAll(sub, 0755))
	gitignore := filepath.Join(sub, ".gitignore")
	require.NoError(t, os.WriteFile(gitignore, []byte("*.gen.go\n"), 0644))
	require.NoError(t, os.Chmod(gitignore, 0))
	t.Cleanup(func() { _ = os.Chmod(gitignore, 0644) })

	_, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()

	require.Len(t, errs, 1, "an unreadable .gitignore must surface as one error: %v", errs)
	require.Contains(t, errs[0].Error(), gitignore)
}

func TestWalkerReportsGoParseError(t *testing.T) {
	tmpDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "invalid.go"), []byte("package"), 0644))

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()
	require.Len(t, contexts, 1, "regex rules should still analyze the invalid file")
	require.Len(t, errs, 1)
}

func TestWalkerIgnoresMalformedImportsOnlyFile(t *testing.T) {
	root := t.TempDir()
	source := `//go:build ignore

package ignored

import "github.com/gorilla/mux
`
	require.NoError(t, os.WriteFile(filepath.Join(root, "broken.go"), []byte(source), 0644))

	contexts, errs := NewWalker(root, DefaultConfig()).WithGoParsing(false).
		WithGoImportPaths([]string{"github.com/gorilla/mux"}).WalkSync()
	require.Empty(t, errs)
	require.Len(t, contexts, 1)
	assert.Empty(t, contexts[0].GoImports)
}

func TestWalkerSkipsParseErrorOfFileExcludedByBuild(t *testing.T) {
	tmpDir := t.TempDir()
	source := "//go:build ignore\n\npackage main\n\nfunc main() { {{ .Body }} }\n"
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "template.go"), []byte(source), 0644))

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()
	require.Empty(t, errs)
	require.Len(t, contexts, 1, "line rules still read the file")
	assert.Nil(t, contexts[0].GoAST)
}

func TestNewWalker(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := DefaultConfig()

	walker := NewWalker(tmpDir, cfg)
	assert.NotNil(t, walker)
}

func TestNewWalkerUsesSharedParser(t *testing.T) {
	// Rules that parse sibling files rely on hitting the same content-keyed
	// cache the walker fills; a private parser per walker breaks that sharing.
	walker := NewWalker(t.TempDir(), DefaultConfig())
	assert.Same(t, SharedParser(), walker.parser)
}

func TestWalkSyncHandlesMoreErrorsThanChannelBuffer(t *testing.T) {
	// The internal walk() channels are buffered at 100; a consumer that read
	// them sequentially would deadlock here. WalkSync must drain both
	// concurrently and return every error.
	tmpDir := t.TempDir()
	const files = 150
	for i := range files {
		path := filepath.Join(tmpDir, fmt.Sprintf("broken%03d.go", i))
		require.NoError(t, os.WriteFile(path, []byte("package broken\nfunc {"), 0644))
	}

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()

	assert.Len(t, errs, files)
	assert.Len(t, contexts, files, "regex rules still analyze files that fail Go parsing")
}

func TestWalkerAnalyzesNginxConfig(t *testing.T) {
	tmpDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "nginx.conf"), []byte("server {}"), 0644))

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()
	require.Empty(t, errs)
	require.Len(t, contexts, 1)
	assert.Equal(t, "nginx.conf", contexts[0].RelPath)
}

func TestWalkerAnalyzesModuleScriptExtensions(t *testing.T) {
	tmpDir := t.TempDir()
	names := []string{"sum.test.mjs", "sum.test.cjs", "sum.test.mts", "sum.test.cts"}
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(tmpDir, name), []byte("export const x = 1"), 0644))
	}

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()
	require.Empty(t, errs)

	var paths []string
	for _, ctx := range contexts {
		paths = append(paths, ctx.RelPath)
	}
	assert.ElementsMatch(t, names, paths)
}

// tsconfig.json and its variants reach the rules; other JSON does not.
func TestWalkerAnalyzesTSConfigs(t *testing.T) {
	tmpDir := t.TempDir()
	for _, name := range []string{"tsconfig.json", "tsconfig.test.json", "package.json", "data.json"} {
		require.NoError(t, os.WriteFile(filepath.Join(tmpDir, name), []byte("{}\n"), 0o644))
	}

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()
	require.Empty(t, errs)
	var paths []string
	for _, ctx := range contexts {
		assert.True(t, ctx.IsTSConfig(), ctx.RelPath)
		paths = append(paths, ctx.RelPath)
	}
	assert.ElementsMatch(t, []string{"tsconfig.json", "tsconfig.test.json"}, paths)
}

// A script without an extension is a shell script when its shebang runs a
// shell shellcheck reads; other extensionless files are not analyzed.
func TestWalkerAnalyzesShellScriptsByShebang(t *testing.T) {
	tmpDir := t.TempDir()
	files := map[string]string{
		"deploy":     "#!/bin/bash\necho deploy\n",
		"hook":       "#!/usr/bin/env sh\nexit 0\n",
		"runner":     "#! /usr/bin/env -S bash -eu\ntrue\n",
		"lib.bash":   "f() { :; }\n",
		"zshrc-tool": "#!/bin/zsh\necho z\n",
		"tool":       "#!/usr/bin/env node\nconsole.log(1)\n",
		"LICENSE":    "MIT\n",
		"bashful":    "#!/usr/bin/bashful\n",
	}
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(tmpDir, name), []byte(content), 0o755))
	}

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WalkSync()
	require.Empty(t, errs)
	var shell []string
	for _, ctx := range contexts {
		assert.True(t, ctx.IsShellFile(), ctx.RelPath)
		shell = append(shell, ctx.RelPath)
	}
	assert.ElementsMatch(t, []string{"deploy", "hook", "runner", "lib.bash"}, shell)
}

func TestWalkerWalkSync(t *testing.T) {
	// Create temp directory structure
	tmpDir := t.TempDir()

	// Create some Go files
	goDir := filepath.Join(tmpDir, "pkg")
	err := os.MkdirAll(goDir, 0755)
	require.NoError(t, err)

	files := map[string]string{
		"main.go":          "package main\n\nfunc main() {}\n",
		"pkg/util.go":      "package pkg\n\nfunc Util() {}\n",
		"pkg/util_test.go": "package pkg\n\nfunc TestUtil() {}\n",
	}

	for name, content := range files {
		path := filepath.Join(tmpDir, name)
		dir := filepath.Dir(path)
		if dir != tmpDir {
			err := os.MkdirAll(dir, 0755)
			require.NoError(t, err)
		}
		err := os.WriteFile(path, []byte(content), 0644)
		require.NoError(t, err)
	}

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg)

	contexts, errors := walker.WalkSync()

	assert.Empty(t, errors)
	assert.Len(t, contexts, 3)

	// Verify stats
	stats := walker.Stats()
	assert.Equal(t, 3, stats.TotalFiles)
	assert.Equal(t, 0, stats.SkippedFiles)
}

func TestWalkerExcludesVendor(t *testing.T) {
	tmpDir := t.TempDir()

	// Create vendor directory
	vendorDir := filepath.Join(tmpDir, "vendor", "pkg")
	err := os.MkdirAll(vendorDir, 0755)
	require.NoError(t, err)

	// Create files
	mainFile := filepath.Join(tmpDir, "main.go")
	vendorFile := filepath.Join(vendorDir, "lib.go")

	err = os.WriteFile(mainFile, []byte("package main"), 0644)
	require.NoError(t, err)
	err = os.WriteFile(vendorFile, []byte("package pkg"), 0644)
	require.NoError(t, err)

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg)

	contexts, errors := walker.WalkSync()

	assert.Empty(t, errors)
	assert.Len(t, contexts, 1) // Only main.go, vendor excluded

	// Verify the only file is main.go
	assert.Contains(t, contexts[0].Path, "main.go")
}

func TestWalkerExcludesNodeModules(t *testing.T) {
	tmpDir := t.TempDir()

	// Create node_modules directory
	nodeDir := filepath.Join(tmpDir, "node_modules", "pkg")
	err := os.MkdirAll(nodeDir, 0755)
	require.NoError(t, err)

	// Create files
	appFile := filepath.Join(tmpDir, "app.ts")
	nodeFile := filepath.Join(nodeDir, "index.js")

	err = os.WriteFile(appFile, []byte("export const x = 1"), 0644)
	require.NoError(t, err)
	err = os.WriteFile(nodeFile, []byte("module.exports = {}"), 0644)
	require.NoError(t, err)

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg)

	contexts, errors := walker.WalkSync()

	assert.Empty(t, errors)
	assert.Len(t, contexts, 1) // Only app.ts, node_modules excluded
}

func TestWalkerExcludesGitDir(t *testing.T) {
	tmpDir := t.TempDir()

	// Create .git directory
	gitDir := filepath.Join(tmpDir, ".git", "objects")
	err := os.MkdirAll(gitDir, 0755)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(tmpDir, ".git", "refs"), 0o755))

	// Create files
	mainFile := filepath.Join(tmpDir, "main.go")
	gitFile := filepath.Join(gitDir, "pack")

	err = os.WriteFile(mainFile, []byte("package main"), 0644)
	require.NoError(t, err)
	err = os.WriteFile(gitFile, []byte("binary"), 0644)
	require.NoError(t, err)

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg)

	contexts, errors := walker.WalkSync()

	assert.Empty(t, errors)
	assert.Len(t, contexts, 1) // Only main.go, .git excluded
}

func TestWalkerWithWorkers(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a test file
	testFile := filepath.Join(tmpDir, "main.go")
	err := os.WriteFile(testFile, []byte("package main"), 0644)
	require.NoError(t, err)

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg).WithWorkers(2)

	contexts, errors := walker.WalkSync()

	assert.Empty(t, errors)
	assert.Len(t, contexts, 1)
}

func TestWalkerOnlyAnalyzesCodeFiles(t *testing.T) {
	tmpDir := t.TempDir()

	// Create various file types
	files := map[string]string{
		"main.go":     "package main",
		"app.ts":      "export const x = 1",
		"script.js":   "const y = 2",
		"readme.md":   "# README",
		"config.yaml": "version: 1",
		"data.json":   "{}",
	}

	for name, content := range files {
		path := filepath.Join(tmpDir, name)
		err := os.WriteFile(path, []byte(content), 0644)
		require.NoError(t, err)
	}

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg)

	contexts, _ := walker.WalkSync()

	// Should only include Go, TypeScript, JavaScript, and Markdown files
	assert.Len(t, contexts, 4)

	var extensions []string
	for _, ctx := range contexts {
		extensions = append(extensions, ctx.Extension())
	}

	assert.Contains(t, extensions, ".go")
	assert.Contains(t, extensions, ".ts")
	assert.Contains(t, extensions, ".js")
	assert.Contains(t, extensions, ".md")
}

func TestWalkerParsesGoFiles(t *testing.T) {
	tmpDir := t.TempDir()

	testFile := filepath.Join(tmpDir, "main.go")
	content := `package main

import "fmt"

func main() {
	fmt.Println("hello")
}
`
	err := os.WriteFile(testFile, []byte(content), 0644)
	require.NoError(t, err)

	cfg := DefaultConfig()
	walker := NewWalker(tmpDir, cfg)

	contexts, _ := walker.WalkSync()

	require.Len(t, contexts, 1)
	ctx := contexts[0]

	assert.True(t, ctx.HasGoAST())
	assert.NotNil(t, ctx.GoAST)
	assert.NotNil(t, ctx.GoFileSet)
	assert.Equal(t, "main", ctx.GoPackage)
	assert.Contains(t, ctx.GoImports, "fmt")
}

func TestWalkerWithGoParsingDisabledLeavesGoASTForProjectLoader(t *testing.T) {
	tmpDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "main.go"), []byte("package main\n"), 0644))

	contexts, errs := NewWalker(tmpDir, DefaultConfig()).WithGoParsing(false).WalkSync()

	require.Empty(t, errs)
	require.Len(t, contexts, 1)
	assert.Nil(t, contexts[0].GoAST)
	assert.Nil(t, contexts[0].GoFileSet)
}

// A walk limited to scopes visits only their files and names them relative to
// the root, and a .gitignore between the root and a scope still applies.
func TestWalkerScopesKeepRootRelativePaths(t *testing.T) {
	root := t.TempDir()
	for path, content := range map[string]string{
		".gitignore":       "gen.go\n",
		"cmd/a/main.go":    "package main\n",
		"cmd/a/gen.go":     "package main\n",
		"cmd/b/main.go":    "package main\n",
		"internal/x/x.go":  "package x\n",
		"other/skipped.go": "package other\n",
	} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	walker := NewWalker(root, DefaultConfig()).WithGoParsing(false).
		WithScopes([]string{filepath.Join(root, "cmd/a"), filepath.Join(root, "cmd/b"), filepath.Join(root, "internal")})
	contexts, errs := walker.WalkSync()
	if len(errs) > 0 {
		t.Fatalf("walk errors: %v", errs)
	}
	var got []string
	for _, ctx := range contexts {
		got = append(got, ctx.RelPath)
	}
	sort.Strings(got)
	want := []string{"cmd/a/main.go", "cmd/b/main.go", "internal/x/x.go"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}
