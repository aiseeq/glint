package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aiseeq/akit/v2/gitroot"
)

// journalProject is permanentProject for the run journal: a root whose
// project cannot be told is named on stderr and counts as temporary, for the
// bookkeeping of runs must not fail a check.
func journalProject(root string) string {
	project, err := permanentProject(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: run journal: the run of %s counts as temporary: %v\n", root, err)
		return ""
	}
	return project
}

// permanentProject resolves a checked root to its corresponding root in the
// main checkout. An empty result means it is not a permanent project: it is
// gone, outside any repository, or temporary.
func permanentProject(root string) (string, error) {
	if root == "" {
		return "", nil
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve project root: %w", err)
	}
	if isDir, err := directoryExists(abs); err != nil || !isDir {
		return "", err
	}
	checkout, err := enclosingCheckout(abs)
	if err != nil || checkout == "" {
		return "", err
	}
	main, err := mainCheckout(checkout)
	if err != nil || main == "" {
		return "", err
	}
	if temporary, err := temporaryPath(main); err != nil || temporary {
		return "", err
	}
	if main == checkout {
		return root, nil
	}
	rel, err := filepath.Rel(checkout, abs)
	if err != nil {
		return "", fmt.Errorf("resolve project root in the main checkout: %w", err)
	}
	return filepath.Join(main, rel), nil
}

// directoryExists reports a directory at path; a missing one is no error.
func directoryExists(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat project directory: %w", err)
	}
	return info.IsDir(), nil
}

// enclosingCheckout returns the nearest directory at or above dir with a .git
// entry, empty outside any repository.
func enclosingCheckout(dir string) (string, error) {
	for {
		_, err := os.Stat(filepath.Join(dir, ".git"))
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("look for a repository: %w", err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// mainCheckout returns the main checkout that a checkout belongs to: itself,
// unless its .git is a file that leads elsewhere. It is empty when that file
// leads to no repository, as after the main checkout is removed.
func mainCheckout(checkout string) (string, error) {
	marker := filepath.Join(checkout, ".git")
	if isDir, err := directoryExists(marker); err != nil || isDir {
		return checkout, err
	}
	content, err := os.ReadFile(marker)
	if err != nil {
		return "", fmt.Errorf("read the .git file: %w", err)
	}
	ref, ok := strings.CutPrefix(strings.TrimSpace(string(content)), "gitdir: ")
	if !ok {
		return "", nil
	}
	gitdir := resolveGitPath(checkout, strings.TrimSpace(ref))
	if isDir, err := directoryExists(gitdir); err != nil || !isDir {
		return "", err
	}
	commonBytes, err := os.ReadFile(filepath.Join(gitdir, "commondir"))
	if errors.Is(err, fs.ErrNotExist) {
		separator := string(os.PathSeparator)
		if strings.Contains(gitdir, separator+".git"+separator+"modules"+separator) {
			return checkout, nil // a submodule
		}
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the common directory of a worktree: %w", err)
	}
	return worktreeMain(gitdir, resolveGitPath(gitdir, strings.TrimSpace(string(commonBytes))))
}

// worktreeMain returns the main checkout of the worktree whose git directory
// is gitdir and whose repository is common.
func worktreeMain(gitdir, common string) (string, error) {
	rel, err := filepath.Rel(filepath.Join(common, "worktrees"), gitdir)
	if err != nil {
		return "", fmt.Errorf("place the worktree in its repository: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", nil
	}
	if main := gitroot.MainFromCommon(common); main != "" {
		return main, nil
	}
	// Submodules keep the main checkout's .git file in gitdir.
	ref, err := os.ReadFile(filepath.Join(common, "gitdir"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the checkout of a submodule: %w", err)
	}
	return filepath.Dir(resolveGitPath(common, strings.TrimSpace(string(ref)))), nil
}

func resolveGitPath(base, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	return filepath.Clean(path)
}

// temporaryPath reports a path no project lives at: under the temporary
// directories or the user's cache, where probes and benchmarks keep whole
// clones. A worktree there still counts for the main checkout it belongs to.
// Without a home there is no cache to look in.
func temporaryPath(path string) (bool, error) {
	bases := []string{os.TempDir(), "/var/tmp"}
	cache, err := os.UserCacheDir()
	switch {
	case err == nil:
		bases = append(bases, cache)
	case os.Getenv("HOME") != "" || os.Getenv("XDG_CACHE_HOME") != "":
		return false, fmt.Errorf("tell a project from a temporary clone: %w", err)
	}
	for _, base := range bases {
		base, err := filepath.Abs(base)
		if err != nil {
			return false, fmt.Errorf("resolve temporary directory: %w", err)
		}
		if path == base || strings.HasPrefix(path, base+string(os.PathSeparator)) {
			return true, nil
		}
	}
	return false, nil
}
