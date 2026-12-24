package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if err := os.MkdirAll(gitdir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(submodule, ".git"), []byte("gitdir: ../.git/modules/module\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	data := map[string]*dailyRecord{}
	temporaryClone := t.TempDir()
	if err := os.Mkdir(filepath.Join(temporaryClone, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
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
	if err := os.MkdirAll(filepath.Join(clone, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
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
