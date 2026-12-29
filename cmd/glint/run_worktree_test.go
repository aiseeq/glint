package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/core"
)

func TestWorktreeProjectJournalAndStats(t *testing.T) {
	project, err := filepath.Abs(permanentTestRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	worktree := t.TempDir()
	gitdir := filepath.Join(project, ".git", "worktrees", "branch")
	if err := os.MkdirAll(gitdir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitdir, "HEAD"), []byte("ref: refs/heads/main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitdir, "commondir"), []byte("../..\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: "+gitdir+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(worktree, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "runs.jsonl")
	t.Setenv("GLINT_RUN_LOG", log)
	entry := runJournalEntry{Time: time.Now().Format(time.RFC3339), Root: filepath.Join(worktree, "sub"), Findings: map[string]int{"example": 2}, RuleMS: map[string]int64{"example": 10}}
	if err := appendRunJournal(entry); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(project, "sub")
	if fields["project"] != want {
		t.Errorf("project = %v, want %s", fields["project"], want)
	}
	// Legacy rows can resolve a live worktree.
	data := map[string]*dailyRecord{}
	if err := addEntry(data, entry, map[string]string{}, nil); err != nil {
		t.Fatal(err)
	}
	day := data[time.Now().Format("2006-01-02")]
	if day.Runs != 1 || day.Roots[want] == nil {
		t.Errorf("legacy worktree = %#v", day)
	}
	if err := os.RemoveAll(worktree); err != nil {
		t.Fatal(err)
	}
	report, err := makeStatsReport(log, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if report.Runs != 1 || report.TempRuns != 0 || len(report.CPU) != 1 || report.CPU[0].MS != 10 {
		t.Errorf("report after removal: runs=%d temp=%d cpu=%v", report.Runs, report.TempRuns, report.CPU)
	}
	encoded, _ := json.Marshal(report.RulesWithFindings)
	if !strings.Contains(string(encoded), `"worktree_roots":1`) {
		t.Errorf("worktree findings = %s", encoded)
	}
	entry.Root = want
	if err := os.MkdirAll(want, 0755); err != nil {
		t.Fatal(err)
	}
	if err := appendRunJournal(entry); err != nil {
		t.Fatal(err)
	}
	report, err = makeStatsReport(log, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ = json.Marshal(report.RulesWithFindings)
	if report.Runs != 2 || len(report.CPU) != 1 || report.CPU[0].MS != 20 || !strings.Contains(string(encoded), `"main_roots":1`) || !strings.Contains(string(encoded), `"worktree_roots":1`) || !strings.Contains(string(encoded), `"roots":1`) {
		t.Errorf("combined report: runs=%d cpu=%v findings=%s", report.Runs, report.CPU, encoded)
	}
	var console bytes.Buffer
	if err := printStats(&console, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(console.String(), "main: 1") || !strings.Contains(console.String(), "worktree: 1") {
		t.Errorf("console does not show both kinds of findings")
	}
	journal, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log+".1", journal, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if err := foldRotatedJournal(log); err != nil {
		t.Fatal(err)
	}
	folded, err := makeStatsReport(log, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ = json.Marshal(folded.RulesWithFindings)
	if folded.Runs != 2 || len(folded.CPU) != 1 || folded.CPU[0].MS != 20 || !strings.Contains(string(encoded), `"main_roots":1`) || !strings.Contains(string(encoded), `"worktree_roots":1`) {
		t.Errorf("folded report: runs=%d cpu=%v findings=%s", folded.Runs, folded.CPU, encoded)
	}
}

func TestProjectRootClassificationAndLegacyDaily(t *testing.T) {
	project, err := filepath.Abs(permanentTestRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	submodule := filepath.Join(project, "module")
	gitdir := filepath.Join(project, ".git", "modules", "module")
	if err := os.MkdirAll(submodule, 0755); err != nil {
		t.Fatal(err)
	}
	writeGitDir(t, gitdir)
	if err := os.WriteFile(filepath.Join(submodule, ".git"), []byte("gitdir: ../.git/modules/module\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	data := map[string]*dailyRecord{}
	// t.TempDir would be under GOTMPDIR when it is set, and not under the
	// temporary directory permanentTestRoot gives the test and removes.
	temporaryClone := filepath.Join(os.TempDir(), "clone")
	writeGitDir(t, filepath.Join(temporaryClone, ".git"))
	for _, root := range []string{submodule, temporaryClone} {
		if err := addEntry(data, runJournalEntry{Time: now.Format(time.RFC3339), Root: root, Findings: map[string]int{"example": 1}}, map[string]string{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	d := data[now.Format("2006-01-02")]
	if d.Runs != 1 || d.TempRuns != 1 || d.Roots[submodule] == nil {
		t.Errorf("submodule and temp = %#v", d)
	}
	path := filepath.Join(t.TempDir(), "runs-daily.jsonl")
	legacy := `{"day":"` + now.Format("2006-01-02") + `","runs":1,"wall_ms":3,"temp_runs":0,"rule_ms":{"example":7},"roots":{"old":{"runs":1,"findings":{"example":2}}}}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	old := map[string]*dailyRecord{}
	if err := readDaily(path, old, &dailyHeader{}); err != nil {
		t.Fatal(err)
	}
	report, err := buildStats(old, dailyHeader{}, 1, localDay(now), localDay(now))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(report.RulesWithFindings)
	if !strings.Contains(string(encoded), `"main_roots":1`) {
		t.Errorf("legacy findings = %s", encoded)
	}
}

// Trees git itself makes without a main checkout glint can name: a worktree of
// a bare repository and a worktree of a submodule.
func TestWorktreesWithoutMainCheckout(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	at := func(path string) string { return filepath.Join(base, path) }
	git := func(dir string, args ...string) {
		t.Helper()
		settings := []string{"-C", dir, "-c", "protocol.file.allow=always", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}
		if out, err := exec.Command("git", append(settings, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	for _, dir := range []string{"library", "app"} {
		git(base, "init", "-q", dir)
		git(at(dir), "commit", "-q", "--allow-empty", "-m", "first")
	}
	git(base, "clone", "-q", "--bare", "library", "bare")
	git(at("bare"), "worktree", "add", "-q", at("of-bare"), "-b", "side")
	git(at("app"), "submodule", "--quiet", "add", at("library"), "module")
	git(at("app/module"), "worktree", "add", "-q", at("of-module"), "-b", "side")

	for dir, want := range map[string]string{
		"app": at("app"), "app/module": at("app/module"), "bare": "", "of-bare": "", "of-module": "",
	} {
		if got, err := permanentProject(at(dir)); err != nil || got != want {
			t.Errorf("project of %s = %q, want %q, error %v", dir, got, want, err)
		}
	}
	for _, dir := range []string{"bare", "of-bare", "of-module"} {
		if got, err := core.OtherWorktreePaths(at(dir)); err != nil || len(got) != 0 {
			t.Errorf("other worktrees of %s = %v, error %v", dir, got, err)
		}
	}
}

// A checkout with its git directory apart and a tree under a damaged .git file
// are no projects, and saying so is no error: one would warn on every run.
func TestCheckoutsThatAreNoProject(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	apart, damaged := filepath.Join(base, "apart"), filepath.Join(base, "damaged")
	if out, err := exec.Command("git", "init", "-q", "--separate-git-dir", filepath.Join(base, "store"), apart).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	if err := os.Mkdir(damaged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(damaged, ".git"), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{apart, damaged} {
		if got, err := permanentProject(dir); err != nil || got != "" {
			t.Errorf("project of %s = %q, error %v", dir, got, err)
		}
	}
}

// A .git that is a link to a directory makes a main checkout, as git sees it.
func TestProjectWithLinkedGitDirectory(t *testing.T) {
	root, err := filepath.Abs(permanentTestRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	apart := filepath.Join(root, "apart")
	if err := os.Rename(filepath.Join(root, ".git"), apart); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(apart, filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	if got, err := permanentProject(root); err != nil || got != root {
		t.Fatalf("project = %q, want %q, error %v", got, root, err)
	}
}

// A clone kept in the user's cache - a probe, a benchmark - is no project,
// and a day folded while it counted as one no longer shows its findings.
func TestCloneInTheUserCacheIsNoProject(t *testing.T) {
	project, err := filepath.Abs(permanentTestRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	clone := filepath.Join(cache, "bench", "clone")
	writeGitDir(t, filepath.Join(clone, ".git"))
	if got, err := permanentProject(clone); err != nil || got != "" {
		t.Fatalf("the clone counts as the project %q, error %v", got, err)
	}

	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.Local)
	day := newDaily(now.Format("2006-01-02"))
	day.Roots[clone] = &dailyRoot{Runs: 1, Findings: map[string]int{"bool-compare": 1}}
	day.Roots[project] = &dailyRoot{Runs: 1, Findings: map[string]int{"long-function": 1}}
	day.Runs = 2
	day.RuleMS["bool-compare"] = 100
	report, err := buildStats(map[string]*dailyRecord{day.Day: day}, dailyHeader{}, 1, localDay(now), localDay(now))
	if err != nil {
		t.Fatal(err)
	}
	if report.Runs != 1 || report.TempRuns != 1 {
		t.Fatalf("runs = %d, temporary = %d, want one of each", report.Runs, report.TempRuns)
	}
	if len(report.CPU) != 1 || report.CPU[0].MSPerRun != 50 {
		t.Fatalf("CPU = %+v, want 50 ms a run: the day's times cover both", report.CPU)
	}
	if len(report.RulesWithFindings) != 1 || report.RulesWithFindings[0].Rule != "long-function" {
		t.Fatalf("rules with findings = %+v, want long-function alone", report.RulesWithFindings)
	}
}
