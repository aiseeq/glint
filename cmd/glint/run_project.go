package main

import (
	"os"
	"path/filepath"
	"strings"
)

// permanentProject resolves a checked root to its corresponding root in the
// main checkout. An empty result means it is not a permanent project.
func permanentProject(root string) string {
	if root == "" {
		return ""
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return ""
	}
	for dir := abs; ; dir = filepath.Dir(dir) {
		marker := filepath.Join(dir, ".git")
		info, err := os.Stat(marker)
		if err == nil {
			main := dir
			if !info.IsDir() {
				content, err := os.ReadFile(marker)
				if err != nil {
					return ""
				}
				line := strings.TrimSpace(string(content))
				if !strings.HasPrefix(line, "gitdir: ") {
					return ""
				}
				gitdir := resolveGitPath(dir, strings.TrimSpace(strings.TrimPrefix(line, "gitdir: ")))
				gitInfo, err := os.Stat(gitdir)
				if err != nil || !gitInfo.IsDir() {
					return ""
				}
				commonBytes, err := os.ReadFile(filepath.Join(gitdir, "commondir"))
				if err == nil {
					common := resolveGitPath(gitdir, strings.TrimSpace(string(commonBytes)))
					rel, err := filepath.Rel(filepath.Join(common, "worktrees"), gitdir)
					if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
						return ""
					}
					if filepath.Base(common) == ".git" {
						main = filepath.Dir(common)
					} else {
						// Submodules keep the main checkout's .git file in gitdir.
						ref, err := os.ReadFile(filepath.Join(common, "gitdir"))
						if err != nil {
							return ""
						}
						main = filepath.Dir(resolveGitPath(common, strings.TrimSpace(string(ref))))
					}
				} else if !strings.Contains(gitdir, string(os.PathSeparator)+".git"+string(os.PathSeparator)+"modules"+string(os.PathSeparator)) {
					return ""
				}
			}
			if temporaryPath(main) {
				return ""
			}
			rel, err := filepath.Rel(dir, abs)
			if err != nil {
				return ""
			}
			if main == dir {
				return root
			}
			return filepath.Join(main, rel)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
	}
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
func temporaryPath(path string) bool {
	bases := []string{os.TempDir(), "/var/tmp"}
	if cache, err := os.UserCacheDir(); err == nil {
		bases = append(bases, cache)
	}
	for _, base := range bases {
		base, err := filepath.Abs(base)
		if err == nil && (path == base || strings.HasPrefix(path, base+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}
