package shellrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// The review probes of the first version: a line marked WANT is a finding,
// any other line is not. Effort words in text, task boards, levels of an
// effort type, -c with a value from a name, a commented Makefile line and an
// expansion in a condition set no effort of a model run.
var effortFPRestProbes = []struct {
	path   string
	source string
	want   []int
}{
	{"probes/gofp/board.go", `package gofp

type Task struct{ Title, Assignee, Effort string }

var Seed = []Task{
	{Title: "Fix login", Assignee: "Luna", Effort: "low"},
	{Title: "Explain the reasoning in docs", Effort: "medium"},
}
`, nil},
	{"probes/gofp/cli.go", `package gofp

import "flag"

// A task tracker: --effort is a people estimate.
var estimate = flag.String("effort", "medium", "estimate of the task: low, medium or high")
`, nil},
	{"probes/gofp/enum.go", `package gofp

import "os/exec"

// Untyped constants of the effort levels.
const (
	EffortLow    = "low"
	EffortMedium = "medium"
	EffortHigh   = "high"
)

var effortNames = map[string]int{"low": 1, "medium": 2, "high": 3}

func run(p, e string) *exec.Cmd {
	if e == EffortLow || e == "medium" {
		e = EffortHigh
	}
	switch e {
	case "low":
	}
	return exec.Command("claude", "-p", "--effort", e, p)
}
`, nil},
	{"probes/gofp/prompt.go", `package gofp

import (
	"fmt"
	"os/exec"
)

const prompt = ` + "`" + `Classify each task and answer
effort: low
Effort = "medium"` + "`" + `

func ask(p string) {
	fmt.Printf("effort: %s\n", "low")
	m := map[string]string{"text": ` + "`" + `{"effort": "low"}` + "`" + `}
	_ = m
	_ = exec.Command("claude", "-p", "--effort", "high", "--append-system-prompt", "effort low is refused", p)
	_ = exec.Command("echo", "codex", "exec")
	_ = exec.Command("git", "log", "--grep", "codex", "exec")
}
`, nil},
	{"probes/gotest/run_test.go", `package gotest

import (
	"os/exec"
	"testing"
)

func TestJudge(t *testing.T) {
	cases := []struct{ in, want string }{{"effort: low", "low"}}
	_ = cases
	cfg := map[string]string{"effort": "low"}
	_ = cfg
	_ = exec.Command("claude", "-p", "--effort", "low", "x") // WANT test launch
}
`, []int{13}},
	{"probes/mkfp/Makefile", `# Judge on claude.
JUDGE := claude
# EFFORT := low
EFFORT := high
define PROMPT
Rate it. effort = low
endef
effort-report: ; @echo report
ifeq ($(EFFORT),low)
$(error effort low)
endif
review:
	$(JUDGE) -p --effort $(EFFORT) "$$P"
`, nil},
	{"probes/shfp/a.sh", `#!/bin/bash
# Runs claude for review.
claude -p --effort high "$p"
log() { printf '%s\n' "$*" >&2; }
log "effort ${EFFORT:-medium}"
[[ ${EFFORT:-medium} == high ]] || exit 1
case ${EFFORT:-low} in high|xhigh|max) ;; *) exit 1;; esac
git commit -m "effort: low"
grep -r 'effort=low' .
jq -r '.effort // "low"' f.json
cjxl --effort 7 in.png out.jxl
notify-send "effort ${EFFORT:-medium}"
`, nil},
	{"probes/shfp/b.sh", `#!/bin/bash
p=$1
codex exec -c model_reasoning_effort=high "$p"
ssh host "codex exec -c model_reasoning_effort=high '$p'"
echo codex exec
man codex exec
type codex
codex exec --profile deep -- "$p"
`, nil},
	{"probes/tests/run_test.sh", `#!/bin/bash
claude -p --effort low "$p" # WANT shell test runs
`, []int{2}},
	{"probes/tscodex/go.go", `package tscodex

import "os/exec"

func run(p, cfg string) {
	_ = exec.Command("codex", "exec", "-c", cfg, p)
	_ = exec.Command("codex", "exec", "-c", cfg, "--json", p)
}
`, nil},
	{"probes/tscodex/run.ts", `import { spawn } from 'node:child_process';
export function run(prompt: string, cfg: string, profile: string) {
  spawn('codex', ['exec', '-c', cfg, prompt]);
  spawn('codex', ['exec', '-c', cfg, '--json', prompt]);
  spawn('codex', ['exec', '-c', ` + "`" + `model_reasoning_effort=${cfg}` + "`" + `, prompt]);
  spawn('codex', ['exec', '--profile', profile, prompt]);
  spawn('codex', ['exec', prompt]); // WANT plain codex exec
}
`, []int{7}},
	{"probes/tsfp/ai-ideas.ts", `export const ideas = [
  { title: 'Try GPT for summaries', effort: 'medium' },
];
`, nil},
	{"probes/tsfp/argv.ts", `import { spawn } from 'node:child_process';
const args = ['--effort', 'high', '--priority', 'low'];
spawn('claude', ['-p', '--effort', 'high', '--permission-mode', 'plan', prompt]);
spawn('cjxl', ['--effort', 'low', 'in.png', 'out.jxl']);
const options = ['--effort', 'max', '--log-level', 'none'];
`, nil},
	{"probes/tsfp/board.ts", `// Seed data of a task board: people estimates, no model runs here.
export const tasks = [
  { title: 'Fix login', assignee: 'Luna', effort: 'low' },
  { title: 'Write the docs', assignee: 'Sol', effort: 'medium' },
];
`, nil},
	{"probes/tsfp/prompt.ts", `import Anthropic from '@anthropic-ai/sdk';
const prompt = ` + "`" + `
Classify each task. Reply as:
effort: low
effort = medium
` + "`" + `;
const p2 = "effort = low";
console.log(` + "`" + `effort: low` + "`" + `);
log.info('effort=low ignored, using high');
const effortOptions = ['low', 'medium', 'high'];
const EFFORT_HELP = 'one of: low | medium | high';
const schema = z.object({ effort: z.enum(['low', 'medium', 'high']).default('high') });
function judge(o: { effort: 'low' | 'medium' | 'high' }) {}
switch (effort) { case 'low': return 1; }
const rank = { low: 1, medium: 2, high: 3 }[effort];
const args = ['-p', '--effort', 'high', '--output-format', 'stream-json'];
const help = "args = ['--effort', 'low']";
`, nil},
	{"probes/tsfp/reason.ts", `export const backlog = [
  { title: 'Explain the reasoning behind the pricing', effort: 'low' },
];
`, nil},
	{"probes/tsfp/typeline.ts", `import Anthropic from '@anthropic-ai/sdk';
const judge = {
  type: 'llm',
  model: 'opus',
  effort: 'high',
};
export type Level = 'low' | 'medium';
const levelDefault: Level = 'low';
`, nil},
	{"probes/tsfp/verbosity.ts", `import OpenAI from 'openai';
const client = new OpenAI();
export async function ask(opts: { effort?: string; verbosity?: string }, input: string) {
  return client.responses.create({ model: 'gpt-6.1-sol', input, reasoning: { effort: opts.effort ?? 'high' }, text: { verbosity: opts.verbosity ?? 'low' } });
}
const body = { model: 'opus', effort: 'high', verbosity: 'low' };
`, nil},
	{"probes/rv4-tsfp/f.ts", `import OpenAI from 'openai';
const client = new OpenAI();
export enum Effort { Low = 'low', Medium = 'medium', High = 'high' }
const EFFORT_LABELS: Record<string, string> = { low: 'Low', medium: 'Medium', high: 'High' };
const prompt = { role: 'user', content: 'Answer as JSON {"effort": "low"} for each task' };
const estimate = { title: 'x', note: ` + "`" + `effort: low` + "`" + ` };
const msg = ` + "`" + `options: ['--effort', 'low'] is refused` + "`" + `;
if (opts.effort === 'low' || opts.effort == 'medium') throw new Error('too low');
const effortOk = (e: string) => e !== 'low';
const levels = ['low', 'medium', 'high'] as const;
const e = opts.effort ?? 'high';
spawn('codex', ['exec', '-p', 'deep', prompt]);
spawn('codex', ['login']);
console.log(` + "`" + `spawn('codex', ['exec', prompt])` + "`" + `);
`, nil},
}

func TestEffortBelowHighReviewProbes(t *testing.T) {
	for _, probe := range effortFPRestProbes {
		t.Run(probe.path, func(t *testing.T) {
			var got []int
			if strings.HasSuffix(probe.path, ".go") {
				got = rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(rulestest.GoFile(t, probe.path, probe.source)))
			} else {
				got = rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, probe.path, probe.source)))
			}
			assert.Equal(t, probe.want, got)
		})
	}
}
