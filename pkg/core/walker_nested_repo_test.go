package core

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aiseeq/glint/internal/testtree"
)

func walkedPaths(t *testing.T, walker *Walker) string {
	t.Helper()
	contexts, errs := walker.WithGoParsing(false).WalkSync()
	if len(errs) > 0 {
		t.Fatalf("walk errors: %v", errs)
	}
	var got []string
	for _, ctx := range contexts {
		got = append(got, ctx.RelPath)
	}
	sort.Strings(got)
	return strings.Join(got, ",")
}

// nestedRepoTree is a repository holding a linked worktree of itself (a .git
// file, as an agent's isolated worktree has) and a checkout of another
// repository (a .git directory), both carrying copies of the project's file.
var nestedRepoTree = map[string]string{
	".git/HEAD":                              "ref: refs/heads/main\n",
	".git/objects/.keep":                     "",
	".git/refs/.keep":                        "",
	"tools/run.sh":                           "#!/bin/bash\necho run\n",
	"main.go":                                "package main\n",
	".claude/worktrees/agent-1/.git":         "gitdir: /elsewhere/.git/worktrees/agent-1\n",
	".claude/worktrees/agent-1/tools/run.sh": "#!/bin/bash\necho run\n",
	".claude/worktrees/agent-1/main.go":      "package main\n",
	"third_party/lib/.git/HEAD":              "ref: refs/heads/main\n",
	"third_party/lib/lib.go":                 "package lib\n",
}

func TestWalkerSkipsNestedWorktreesAndRepositories(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, nestedRepoTree)
	got := walkedPaths(t, NewWalker(root, DefaultConfig()))
	if want := "main.go,tools/run.sh"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWalkerSkipsNestedRepositoryBelowSubdirectoryRoot(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, nestedRepoTree)
	got := walkedPaths(t, NewWalker(filepath.Join(root, ".claude"), DefaultConfig()))
	if got != "" {
		t.Fatalf("a project directory inside the repository walked the nested worktree: %s", got)
	}
}

func TestWalkerWalksRepositoriesUnderDirectoryOutsideAnyRepository(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		"a/.git/HEAD": "ref: refs/heads/main\n",
		"a/a.go":      "package a\n",
		"b/.git":      "gitdir: /elsewhere/.git/worktrees/b\n",
		"b/b.go":      "package b\n",
	})
	got := walkedPaths(t, NewWalker(root, DefaultConfig()))
	if want := "a/a.go,b/b.go"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWalkerWalksNestedWorktreeNamedAsScope(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, nestedRepoTree)
	scope := filepath.Join(root, ".claude/worktrees/agent-1")
	got := walkedPaths(t, NewWalker(root, DefaultConfig()).WithScopes([]string{scope}))
	if want := ".claude/worktrees/agent-1/main.go,.claude/worktrees/agent-1/tools/run.sh"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWalkerWalksNestedWorktreeAsProjectRoot(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, nestedRepoTree)
	got := walkedPaths(t, NewWalker(filepath.Join(root, ".claude/worktrees/agent-1"), DefaultConfig()))
	if want := "main.go,tools/run.sh"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWalkerSkipsEmptyGitMarker(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		"nested/main.go":     "package nested\n",
	})
	empty := filepath.Join(root, "nested", ".git")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := findGitRepoRoot(empty); err != nil || got != root {
		t.Fatalf("empty marker resolved to %s, want %s, error %v", got, root, err)
	}
	if nested, err := hasOwnGit(filepath.Join(root, "nested")); err != nil || nested {
		t.Fatalf("empty marker is a nested repository: %v, %v", nested, err)
	}
	if got := walkedPaths(t, NewWalker(root, DefaultConfig())); got != "nested/main.go" {
		t.Fatalf("empty marker hid its directory: %s", got)
	}
}

// A damaged .git marks a tree apart, as a whole one does: it must not stop the
// check of the project around it.
func TestWalkerSkipsDamagedNestedRepositories(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		"main.go":            "package main\n",
		"garbage/.git":       "garbage\n",
		"garbage/a.go":       "package a\n",
		"headless/.git/x":    "x\n",
		"headless/b.go":      "package b\n",
		"wrong/.git/HEAD":    "garbage\n",
		"wrong/c.go":         "package c\n",
	})
	if got := walkedPaths(t, NewWalker(root, DefaultConfig())); got != "main.go" {
		t.Fatalf("got %s, want main.go", got)
	}
}

// The .git of the checked project that git passes by belongs to no repository:
// the project is a directory of the one above, or of none. Only a damaged .git
// file stops git, and the check with it.
func TestProjectWithGitMarkerThatIsNoRepository(t *testing.T) {
	markers := map[string]func(t *testing.T, marker string){
		"directory without HEAD": func(t *testing.T, marker string) {
			testtree.Write(t, marker, map[string]string{"hooks/pre-commit": "#!/bin/sh\n"})
		},
		"directory with a damaged HEAD": func(t *testing.T, marker string) {
			testtree.Write(t, marker, map[string]string{"HEAD": "garbage\n", "objects/.keep": "", "refs/.keep": ""})
		},
		"directory without refs": func(t *testing.T, marker string) {
			testtree.Write(t, marker, map[string]string{"HEAD": "ref: refs/heads/main\n", "objects/.keep": ""})
		},
		"empty directory": func(t *testing.T, marker string) {
			if err := os.Mkdir(marker, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"link to nothing": func(t *testing.T, marker string) {
			if err := os.Symlink(marker+"-missing", marker); err != nil {
				t.Fatal(err)
			}
		},
		"link through a file": func(t *testing.T, marker string) {
			if err := os.Symlink("main.go/git", marker); err != nil {
				t.Fatal(err)
			}
		},
		"link to itself": func(t *testing.T, marker string) {
			if err := os.Symlink(".git", marker); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mark := range markers {
		t.Run(name, func(t *testing.T) {
			outer := t.TempDir()
			files := map[string]string{
				".git/HEAD": "ref: refs/heads/main\n", ".git/objects/.keep": "", ".git/refs/.keep": "",
				".git/info/exclude": "/project/private.go\n", ".gitignore": "/project/ignored.go\n",
				"project/main.go": "package main\n", "project/private.go": "package main\n", "project/ignored.go": "package main\n",
			}
			testtree.Write(t, outer, files)
			project := filepath.Join(outer, "project")
			mark(t, filepath.Join(project, ".git"))
			if root, err := findGitRepoRoot(project); err != nil || root != outer {
				t.Errorf("root is %s, want %s, error %v", root, outer, err)
			}
			if got := walkedPaths(t, NewWalker(project, DefaultConfig())); got != "main.go" {
				t.Errorf("walked %s, want main.go", got)
			}

			alone := t.TempDir()
			testtree.Write(t, alone, map[string]string{"main.go": "package main\n"})
			mark(t, filepath.Join(alone, ".git"))
			if got := walkedPaths(t, NewWalker(alone, DefaultConfig())); got != "main.go" {
				t.Errorf("outside a repository walked %s, want main.go", got)
			}
			if modes, err := GitIndexModes(alone, "bin"); err != nil || len(modes) != 0 {
				t.Errorf("outside a repository modes are %v, error %v", modes, err)
			}
		})
	}

	root := t.TempDir()
	testtree.Write(t, root, map[string]string{".git": "garbage\n", "main.go": "package main\n"})
	if _, err := ReadRepository(root); !errors.Is(err, ErrDamagedRepository) {
		t.Errorf("a damaged .git file gives %v", err)
	}
	if _, err := NewGitIgnoreChecker(root); !errors.Is(err, ErrDamagedRepository) {
		t.Errorf("patterns under a damaged .git file give %v", err)
	}
}

// A link into the middle of a repository has no path to its top: the patterns
// of the repository, written from the top, say nothing about paths below it.
func TestExcludeOfRepositoryBehindLinkIntoItsMiddle(t *testing.T) {
	base := t.TempDir()
	testtree.Write(t, filepath.Join(base, "repo"), map[string]string{
		".git/HEAD": "ref: refs/heads/main\n", ".git/objects/.keep": "", ".git/refs/.keep": "",
		".git/info/exclude": "/main.go\n", "sub/main.go": "package main\n",
	})
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(base, "repo", "sub"), link); err != nil {
		t.Fatal(err)
	}
	checker, err := NewGitIgnoreChecker(link)
	if err != nil {
		t.Fatal(err)
	}
	if ignored, err := checker.Ignored(filepath.Join(link, "main.go")); err != nil || ignored {
		t.Fatalf("a pattern from the top hid a file below it: %v, error %v", ignored, err)
	}
}

// The repository is found through a symbolic link in the terms of the link, so
// its .gitignore and its nested repositories hold there too.
func TestWalkerRespectsRepositoryBehindLink(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	testtree.Write(t, repo, map[string]string{
		".git/HEAD":            "ref: refs/heads/main\n",
		".git/objects/.keep":   "",
		".git/refs/.keep":      "",
		".git/info/exclude":    "/sub/private/\n",
		".gitignore":           "/sub/ignored/\n",
		"sub/main.go":          "package main\n",
		"sub/ignored/a.go":     "package a\n",
		"sub/private/b.go":     "package b\n",
		"sub/nested/.git/HEAD": "ref: refs/heads/main\n",
		"sub/nested/c.go":      "package c\n",
	})
	link := filepath.Join(base, "link")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	if got, err := findGitRepoRoot(filepath.Join(link, "sub")); err != nil || got != link {
		t.Fatalf("root is %s, want %s, error %v", got, link, err)
	}
	if got := walkedPaths(t, NewWalker(filepath.Join(link, "sub"), DefaultConfig())); got != "main.go" {
		t.Fatalf("got %s, want main.go", got)
	}
}

func TestWalkerSkipsUnreadableIgnoredDirectoryBeforeLookingForRepository(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		".gitignore":         "pgdata/\n",
		"main.go":            "package main\n",
		"pgdata/x.go":        "package x\n",
	})
	locked := filepath.Join(root, "pgdata")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if got := walkedPaths(t, NewWalker(root, DefaultConfig())); got != "main.go" {
		t.Fatalf("got %s, want main.go", got)
	}
}

func TestWalkerReportsUnreadableDirectoryOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		"main.go":            "package main\n",
		"locked/x.go":        "package x\n",
	})
	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	_, errs := NewWalker(root, DefaultConfig()).WithGoParsing(false).WalkSync()
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "locked") {
		t.Fatalf("want one error about the locked directory, got %v", errs)
	}
}

func TestWalkerWalksDirectoryWithDanglingGitLink(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		"main.go":            "package main\n",
		"sub/run.go":         "package sub\n",
	})
	if err := os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "sub", ".git")); err != nil {
		t.Fatal(err)
	}
	if got := walkedPaths(t, NewWalker(root, DefaultConfig())); got != "main.go,sub/run.go" {
		t.Fatalf("a .git link to nothing is no repository, as for git: got %s", got)
	}
}

func TestWalkerReportsDirectoryItCannotLookIntoForRepository(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		"main.go":            "package main\n",
		"listed/notes.txt":   "text\n",
	})
	listed := filepath.Join(root, "listed")
	if err := os.Chmod(listed, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(listed, 0o755) })
	_, errs := NewWalker(root, DefaultConfig()).WithGoParsing(false).WalkSync()
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "look for a repository") {
		t.Fatalf("want one error saying whether listed holds a repository is unknown, got %v", errs)
	}
}

func TestWalkerWalksDirectoryWithLoopingGitLink(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		"main.go":            "package main\n",
		"loop/run.go":        "package loop\n",
	})
	if err := os.Symlink(".git", filepath.Join(root, "loop", ".git")); err != nil {
		t.Fatal(err)
	}
	if got := walkedPaths(t, NewWalker(root, DefaultConfig())); got != "loop/run.go,main.go" {
		t.Fatalf("a .git link into a loop is no repository, as for git: got %s", got)
	}
}
