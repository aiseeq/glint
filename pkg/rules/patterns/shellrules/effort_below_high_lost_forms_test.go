package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A default below high joined to --effort= or to model_reasoning_effort= in
// a codex -c sets the effort of the run.
func TestEffortBelowHighShellDefaultJoinedToOption(t *testing.T) {
	sh := rulestest.TextFile(t, "scripts/run.sh", `#!/bin/bash
claude -p --effort="${EFFORT:-low}" "$p"
opencode run --effort=${LEVEL:-minimal} "$p"
codex exec -c model_reasoning_effort=${EFFORT:-low} "$p"
codex exec -c "model_reasoning_effort=${CODEX_EFFORT:-medium}" "$p"
codex exec -c model_reasoning_effort="${E:-low}" "$p"
claude -p --effort="${EFFORT:-high}" "$p"
codex exec -c "model_reasoning_effort=${EFFORT:-xhigh}" "$p"
claude -p --verbose="${VERBOSE:-low}" --effort=high "$p"
`)
	assert.Equal(t, []int{2, 3, 4, 5, 6}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(sh)))
}

// A fallback below high after --effort in an argv array sets the effort when
// the value is missing; a fallback after another flag sets nothing.
func TestEffortBelowHighJSFallbackArgvElement(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn } from 'node:child_process';
export function r(p: string, level?: string, mode?: string) {
  spawn('claude', ['-p', p, '--effort', level ?? 'low']);
  spawn('claude', ['-p', p, '--effort', level || 'medium']);
  spawn('claude', ['-p', p, '--model', mode ?? 'low']);
  spawn('claude', ['-p', p, '--effort', level ?? 'high', '--verbose', mode ?? 'low']);
}
`)
	assert.Equal(t, []int{3, 4}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}

// A constant that names a level holds that level and sets nothing; a
// constant that holds the default effort sets it wherever it is used.
func TestEffortBelowHighGoDefaultConstant(t *testing.T) {
	src := rulestest.GoFile(t, "agent/run.go", `package agent

import "os/exec"

const effortDefault = "low"
const defaultEffort = "medium"
const EffortLow = "low"
const ReasoningEffortMedium = "medium"

func run(p string) error {
	return exec.Command("claude", "-p", "--effort", effortDefault, p).Run()
}
`)
	assert.Equal(t, []int{5, 6}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(src)))
}
