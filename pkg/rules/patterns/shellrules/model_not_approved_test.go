package shellrules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aiseeq/glint/pkg/core"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const approvedModelList = `# approved models: <name> <id>
opus claude-opus-5-5

sol gpt-6.1-sol
`

func modelRule(t *testing.T, list string) *ModelNotApprovedRule {
	t.Helper()
	path := filepath.Join(t.TempDir(), "approved")
	require.NoError(t, os.WriteFile(path, []byte(list), 0o644))
	rule := NewModelNotApprovedRule()
	require.NoError(t, rule.Configure(map[string]any{"approved_file": path}))
	return rule
}

// A model named in code by a key, --model or -m has to be on the approved
// list, by name or by id: a default left at an older or unreviewed model
// keeps running it.
func TestModelNotApprovedGo(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/config/config.go", `package config

import "os/exec"

func defaults() *Config {
	return &Config{
		Jobs: JobConfig{
			Model:       "opus",
			TriageModel: "sonnet",
			Device:      Device{Model: "ThinkPad"},
			Fallback:    cfg.Model,
		},
	}
}

func run(model string) {
	exec.Command("claude", "-p", "--model", "haiku")
	exec.Command("claude", "-p", "--model", model)
	exec.Command("claude", "-p", "--model=claude-sonnet-4-5")
	exec.Command("codex", "exec", "-m", "gpt-5-codex")
	exec.Command("git", "commit", "-m", "fix: model")
	exec.Command("claude", "--model", "claude-opus-5-5")
	// The triage used to run on --model sonnet.
	if model == "sonnet" {
		return
	}
}
`)
	assert.Equal(t, []int{9, 17, 19, 20}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(ctx)))
}

func TestModelNotApprovedTypeScript(t *testing.T) {
	ctx := rulestest.TextFile(t, "src/review.ts", `const config = {
  model: 'claude-haiku-4-5',
  reviewModel: "sol",
  carModel: 'Corolla',
};
// model: 'gpt-4o' was the old default
const args = ['--model', 'gpt-4o', '--model', model];
const cmd = `+"`claude --model ${model}`"+`;
const other = `+"`claude --model sonnet -p`"+`;
`)
	assert.Equal(t, []int{2, 7, 9}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(ctx)))
}

func TestModelNotApprovedShell(t *testing.T) {
	ctx := rulestest.TextFile(t, "scripts/triage.sh", `#!/bin/bash
MODEL=sonnet
REVIEW_MODEL="opus"
claude -p --model haiku "$prompt"
claude -p --model "$MODEL" "$prompt"
codex exec -m gpt-5 "$prompt"
git commit -m "bump model"
# claude --model sonnet was too slow
claude --model opus[1m] -p "$prompt"
`)
	assert.Equal(t, []int{2, 4, 6}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(ctx)))
}

func TestModelNotApprovedMessageNamesTheList(t *testing.T) {
	ctx := rulestest.TextFile(t, "run.sh", "claude --model sonnet\n")
	rule := modelRule(t, approvedModelList)
	got := rule.AnalyzeFile(ctx)
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Message, `"sonnet"`)
	assert.Contains(t, got[0].Message, "opus, claude-opus-5-5, sol, gpt-6.1-sol")
	assert.Equal(t, core.SeverityHigh, got[0].Severity)
}

// The list is the source of truth: a missing or malformed list fails the
// run instead of passing every model.
func TestModelNotApprovedBadList(t *testing.T) {
	files := []*core.FileContext{rulestest.TextFile(t, "run.sh", "claude --model sonnet\n")}

	missing := NewModelNotApprovedRule()
	require.NoError(t, missing.Configure(map[string]any{"approved_file": filepath.Join(t.TempDir(), "absent")}))
	require.ErrorContains(t, missing.CheckTools(files), "absent")

	for _, list := range []string{"", "# only a comment\n", "opus\n", "opus claude-opus-5-5 extra\n"} {
		require.Error(t, modelRule(t, list).CheckTools(files), "%q", list)
	}
	require.NoError(t, modelRule(t, approvedModelList).CheckTools(files))
	require.NoError(t, missing.CheckTools([]*core.FileContext{rulestest.TextFile(t, "README.md", "--model sonnet\n")}))
}

// A Go or TypeScript test calls no model: the models in its data are what
// a parser under test reads from journals and launch scripts. Only a
// command the test starts names a model it runs; a shell test script runs
// its lines.
func TestModelNotApprovedTestData(t *testing.T) {
	ctx := rulestest.GoFile(t, "stats/tasks_test.go", `package stats

func TestCollect(t *testing.T) {
	calls := []call{
		{model: "claude-haiku-5-5", task: "claude/agent-a"},
		{model: "glm-5.3", task: "opencode/g"},
	}
	write(t, "launch.sh", "opencode run -m openai/gpt-6 --format json\n")
	exec.Command("claude", "-p", "--model", "sonnet")
}
`)
	assert.Equal(t, []int{9}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(ctx)))

	script := rulestest.TextFile(t, "scripts/review_test.sh", "MODEL=sonnet\nclaude -p --model haiku \"$prompt\"\n")
	assert.Equal(t, []int{1, 2}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(script)))
}

// A provider prefix names where the model runs, not another model.
func TestModelNotApprovedProviderPrefix(t *testing.T) {
	ctx := rulestest.TextFile(t, "launch.sh", "opencode run -m openai/gpt-6.1-sol --format json\nopencode run -m openai/gpt-6 --format json\n")
	assert.Equal(t, []int{2}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(ctx)))
}

// A quoted value that goes on past a space after its first word is text, a
// commit message after -m, not a model name; a quoted name that ends with
// its quote, with blanks before it too, and a bare name followed by more
// arguments are models.
func TestModelNotApprovedQuotedText(t *testing.T) {
	sh := rulestest.TextFile(t, "scripts/release.sh", `#!/bin/bash
git commit -m "codex exec --effort low"
git commit -m 'gpt-5 rollout notes'
codex exec -m "gpt-5" "$prompt"
codex exec -m gpt-5 "$prompt"
claude --model 'sonnet' -p "$prompt"
NOTE_MODEL="gpt-5 was retired"
MODEL="o3 "
MODEL='o3	'
MODEL="o3!"
git commit -m "gpt-5	rollout"
`)
	assert.Equal(t, []int{4, 5, 6, 8, 9, 10}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(sh)))
	goFile := rulestest.GoFile(t, "internal/agent/run.go", `package agent

import "os/exec"

func run(prompt string) {
	_ = exec.Command("git", "commit", "-m", "codex exec cleanup").Run()
	_ = exec.Command("codex", "exec", "-m", "gpt-5", prompt).Run()
	_ = exec.Command("claude", "-p", "--model", "haiku rollout")
	_ = exec.Command("codex", "exec", "-m", "gpt-5 ", prompt).Run()
	_ = exec.Command("codex", "exec", "-m", "gpt-5 \t", prompt).Run()
	_ = exec.Command("codex", "exec", "-m", "gpt-5 \t \n", prompt).Run()
	_ = exec.Command("git", "commit", "-m", "gpt-5 \tnotes").Run()
	_ = exec.Command("git", "commit", "-m", "gpt-5 \\").Run()
}
`)
	assert.Equal(t, []int{7, 9, 10, 11}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(goFile)))
	ts := rulestest.TextFile(t, "src/run.ts", "const a = ['commit', '-m', 'claude sonnet rollout'];\nconst b = ['--model', 'sonnet'];\nconst c = { model: \"o3 \" };\nconst d = { model: 'o3 \\t' };\n")
	assert.Equal(t, []int{2, 3, 4}, rulestest.ViolationLines(modelRule(t, approvedModelList).AnalyzeFile(ts)))
}

// An id of the list may name its provider; code names the model with it or
// without.
func TestModelNotApprovedProviderInTheList(t *testing.T) {
	ctx := rulestest.TextFile(t, "run.sh", "client --model gpt-6-luna\nclient --model openai/gpt-6-luna\nclient --model luna\nclient --model gpt-5-luna\n")
	for _, list := range []string{"luna openai/gpt-6-luna\n", "LUNA OpenAI/GPT-6-Luna[1m]\n"} {
		assert.Equal(t, []int{4}, rulestest.ViolationLines(modelRule(t, list).AnalyzeFile(ctx)), list)
	}
}
