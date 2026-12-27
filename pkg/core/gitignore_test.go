package core

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aiseeq/glint/internal/testtree"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	"github.com/stretchr/testify/require"
)

func sortedWalkPaths(t *testing.T, root string, cfg *Config) []string {
	t.Helper()
	paths := walkPaths(t, root, cfg)
	sort.Strings(paths)
	return paths
}

func TestGitignorePatternsAreAddedByDomain(t *testing.T) {
	root := t.TempDir()
	idx := &gitignoreIndex{root: root}
	path := filepath.Join(root, "generated.go")
	idx.addPatterns("other.go\n", nil)
	idx.addPatterns("generated.go\n", nil)
	ignored, err := idx.ignored(path, false)
	require.NoError(t, err)
	require.True(t, ignored)
}

func TestGitignoreDomainPatternsMatchFlatMatcher(t *testing.T) {
	root := t.TempDir()
	idx := &gitignoreIndex{root: root}
	var flat []gitignore.Pattern
	add := func(content string, domain []string) {
		idx.addPatterns(content, domain)
		for line := range strings.SplitSeq(content, "\n") {
			if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "#") {
				flat = append(flat, gitignore.ParsePattern(strings.TrimRight(line, "\r"), domain))
			}
		}
	}
	add("*.tmp\n/root.txt\nlogs/\n!logs/keep.tmp\n", nil)
	add("!*.tmp\nsub/*.tmp\nlogs/keep.tmp\n", []string{"a"})
	add("deep/*.tmp\n!deep/keep.tmp\n", []string{"a", "b"})
	add("!*.tmp\n", []string{"other"})

	paths := []struct {
		name  string
		isDir bool
	}{
		{name: "root.txt"},
		{name: "a/file.tmp"},
		{name: "a/keep.tmp"},
		{name: "a/sub/file.tmp"},
		{name: "a/logs", isDir: true},
		{name: "a/logs/keep.tmp"},
		{name: "a/logs/drop.tmp"},
		{name: "a/b/deep/file.tmp"},
		{name: "a/b/deep/keep.tmp"},
		{name: "other/file.tmp"},
	}
	for _, tc := range paths {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(root, filepath.FromSlash(tc.name))
			got, err := idx.ignored(path, tc.isDir)
			require.NoError(t, err)
			rel, err := filepath.Rel(root, path)
			require.NoError(t, err)
			want := gitignore.NewMatcher(flat).Match(strings.Split(rel, string(filepath.Separator)), tc.isDir)
			require.Equal(t, want, got)
		})
	}
}

// Генерируемые файлы, перечисленные в .gitignore, не должны попадать в анализ:
// отчёт тест-раннера с minified-бандлами внутри игнорируемого каталога даёт
// десятки ложных находок на чужом коде.
func TestWalkerRespectsGitignore(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".gitignore":          "generated/\n*.gen.go\n!keep.gen.go\n",
		"main.go":             "package main\n",
		"a.gen.go":            "package main\n",
		"keep.gen.go":         "package main\n",
		"generated/bundle.js": "var x = 1\n",
		"sub/.gitignore":      "local.ts\n",
		"sub/local.ts":        "export {}\n",
		"sub/ok.ts":           "export {}\n",
	})

	paths := sortedWalkPaths(t, root, &Config{})
	require.Equal(t, []string{"keep.gen.go", "main.go", "sub/ok.ts"}, paths)
}

// glint часто запускают на подкаталоге репозитория (glint check backend
// frontend), а .gitignore с паттерном вида /frontend/report/ лежит в корне
// репы. Git применяет ignore-файлы всех родителей до корня — walker обязан
// делать то же.
func TestWalkerRespectsAncestorGitignoreFromRepoRoot(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git"), 0o755))
	testtree.Write(t, repo, map[string]string{
		".git/HEAD":           "ref: refs/heads/main\n",
		".git/objects/.keep":  "",
		".git/refs/.keep":     "",
		".gitignore":          "/front/report/\n",
		"front/report/big.js": "var x = 1\n",
		"front/src/app.ts":    "export {}\n",
	})

	paths := sortedWalkPaths(t, filepath.Join(repo, "front"), &Config{})
	require.Equal(t, []string{"src/app.ts"}, paths)
}

// respect_gitignore: false возвращает старое поведение — анализировать всё.
func TestWalkerGitignoreCanBeDisabled(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".gitignore": "skipped.go\n",
		"skipped.go": "package main\n",
		"main.go":    "package main\n",
	})

	disabled := false
	cfg := &Config{Settings: SettingsConfig{RespectGitignore: &disabled}}
	paths := sortedWalkPaths(t, root, cfg)
	require.Equal(t, []string{"main.go", "skipped.go"}, paths)
}

// Локальные исключения клона живут в .git/info/exclude, а не в .gitignore:
// так прячут, например, git worktree агентов внутри репозитория. Без учёта
// exclude glint анализирует каждую копию репы и находит тысячи дублей между
// ними. Исключённый каталог отрезается целиком, а не пофайлово; отрицание из
// .gitignore сильнее exclude, как в git.
func TestWalkerRespectsGitInfoExclude(t *testing.T) {
	repo := t.TempDir()
	testtree.Write(t, repo, map[string]string{
		".git/HEAD":                    "ref: refs/heads/main\n",
		".git/objects/.keep":           "",
		".git/refs/.keep":              "",
		".git/info/exclude":            "# local\n.agents/worktrees/\n*.log.go\n",
		".gitignore":                   "!keep.log.go\n",
		"main.go":                      "package main\n",
		"debug.log.go":                 "package main\n",
		"keep.log.go":                  "package main\n",
		".agents/worktrees/a/main.go":  "package main\n",
		".agents/worktrees/a/lib.ts":   "export {}\n",
		".agents/settings/settings.go": "package settings\n",
	})

	w := NewWalker(repo, &Config{})
	contexts, errs := w.WalkSync()
	require.Empty(t, errs)
	paths := make([]string, 0, len(contexts))
	for _, ctx := range contexts {
		paths = append(paths, filepath.ToSlash(ctx.RelPath))
	}
	sort.Strings(paths)
	require.Equal(t, []string{".agents/settings/settings.go", "keep.log.go", "main.go"}, paths)
	// Только debug.log.go отсеян пофайлово; каталог worktree отрезан целиком.
	require.Equal(t, 1, w.Stats().SkippedFiles)
}

// В самом worktree .git — файл со ссылкой на свой git-dir, а info/exclude
// общий для всех worktree и лежит в основном git-dir (commondir).
func TestWalkerRespectsGitInfoExcludeFromWorktree(t *testing.T) {
	base := t.TempDir()
	testtree.Write(t, base, map[string]string{
		"main/.git/HEAD":                   "ref: refs/heads/main\n",
		"main/.git/objects/.keep":          "",
		"main/.git/refs/.keep":             "",
		"main/.git/info/exclude":           "generated/\n",
		"main/.git/worktrees/wt/commondir": "../..\n",
		"main/.git/worktrees/wt/HEAD":      "ref: refs/heads/wt\n",
		"wt/.git":                          "gitdir: " + filepath.Join(base, "main/.git/worktrees/wt") + "\n",
		"wt/app.go":                        "package app\n",
		"wt/generated/out.go":              "package generated\n",
		"rel/.git":                         "gitdir: ../main/.git/worktrees/wt\n",
		"rel/app.go":                       "package app\n",
		"rel/generated/out.go":             "package generated\n",
	})

	require.Equal(t, []string{"app.go"}, sortedWalkPaths(t, filepath.Join(base, "wt"), &Config{}))
	require.Equal(t, []string{"app.go"}, sortedWalkPaths(t, filepath.Join(base, "rel"), &Config{}))
}

// .git-файл без строки gitdir — повреждённый репозиторий: ошибка, а не
// молчаливый анализ того, что git, возможно, исключает.
func TestWalkerReportsMalformedGitFile(t *testing.T) {
	repo := t.TempDir()
	testtree.Write(t, repo, map[string]string{
		".git":    "garbage\n",
		"main.go": "package main\n",
	})

	_, errs := NewWalker(repo, &Config{}).WalkSync()
	require.Len(t, errs, 1)
	require.Contains(t, errs[0].Error(), "gitdir")
}

// A path in a worktree stands for the same path in the other worktrees of the
// repository, the main one first; a submodule and a tree outside git have none.
func TestOtherWorktreePaths(t *testing.T) {
	base := t.TempDir()
	at := func(path string) string { return filepath.Join(base, path) }
	testtree.Write(t, base, map[string]string{
		"main/.git/HEAD":                      "ref: refs/heads/main\n",
		"main/.git/objects/.keep":             "",
		"main/.git/refs/.keep":                "",
		"main/.git/worktrees/wt/HEAD":         "ref: refs/heads/main\n",
		"main/.git/worktrees/wt/commondir":    "../..\n",
		"main/.git/worktrees/wt/gitdir":       at("wt/.git") + "\n",
		"main/.git/worktrees/rel/commondir":   "../..\n",
		"main/.git/worktrees/rel/HEAD":        "ref: refs/heads/main\n",
		"main/.git/worktrees/rel/gitdir":      "../../../../rel/.git\n",
		"main/.git/modules/sub/HEAD":          "ref: refs/heads/main\n",
		"main/.git/modules/sub/objects/.keep": "",
		"main/.git/modules/sub/refs/.keep":    "",
		"main/sub/.git":                       "gitdir: ../.git/modules/sub\n",
		"wt/.git":                             "gitdir: " + at("main/.git/worktrees/wt") + "\n",
		"wt/cmd/tool/main.go":                 "package main\n",
		"rel/.git":                            "gitdir: ../main/.git/worktrees/rel\n",
		"plain/app.go":                        "package app\n",
		"stale/.git":                          "gitdir: /missing/worktrees/stale\n",
	})

	for path, want := range map[string][]string{
		"wt":          {at("main"), at("rel")},
		"wt/cmd/tool": {at("main/cmd/tool"), at("rel/cmd/tool")},
		"rel":         {at("main"), at("wt")},
		"main":        {at("rel"), at("wt")},
		"main/sub":    nil,
		"plain":       nil,
		// A file scope (VERSION, one changed file) resolves from its directory.
		"wt/cmd/tool/main.go": {at("main/cmd/tool/main.go"), at("rel/cmd/tool/main.go")},
		"plain/app.go":        nil,
		"wt/cmd/tool/gone.go": {at("main/cmd/tool/gone.go"), at("rel/cmd/tool/gone.go")},
		"wt/gone/dir/x.go":    {at("main/gone/dir/x.go"), at("rel/gone/dir/x.go")},
		"stale":               nil,
	} {
		got, err := OtherWorktreePaths(at(path))
		require.NoError(t, err, path)
		require.Equal(t, want, got, path)
	}
}
