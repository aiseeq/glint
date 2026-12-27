package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aiseeq/akit/v2/gitroot"

	"github.com/aiseeq/glint/pkg/core"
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
// gone, outside any repository, in a damaged one, or temporary.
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
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve project root: %w", err)
	}
	repo, err := core.ReadRepository(abs)
	if errors.Is(err, gitroot.ErrNotRepository) || errors.Is(err, gitroot.ErrDanglingGitfile) || errors.Is(err, core.ErrDamagedRepository) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the repository of the project: %w", err)
	}
	main := repo.MainRoot
	if repo.GitDir == repo.CommonDir {
		if main, err = ownCheckout(repo); err != nil {
			return "", err
		}
	}
	if main == "" {
		return "", nil
	}
	if temporary, err := temporaryPath(main); err != nil || temporary {
		return "", err
	}
	if main == repo.Root {
		return root, nil
	}
	rel, err := filepath.Rel(repo.Root, abs)
	if err != nil {
		return "", fmt.Errorf("resolve project root in the main checkout: %w", err)
	}
	return filepath.Join(main, rel), nil
}

// ownCheckout returns the top of a checkout that shares its git directory with
// no other: a repository with a .git directory or a submodule. It is empty for
// a git directory kept apart from its checkout.
func ownCheckout(repo gitroot.Repository) (string, error) {
	isDir, err := directoryExists(filepath.Join(repo.Root, ".git"))
	if err != nil {
		return "", err
	}
	separator := string(os.PathSeparator)
	if isDir || strings.Contains(repo.GitDir, separator+".git"+separator+"modules"+separator) {
		return repo.Root, nil
	}
	return "", nil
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
