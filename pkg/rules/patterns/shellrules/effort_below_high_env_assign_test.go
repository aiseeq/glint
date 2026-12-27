package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// env takes every word with = before the command as an assignment, whatever
// its name, also one whose value is an expansion or quoted: the model behind
// such a word still runs. A word without = that is not a literal leaves the
// command unknown.
func TestEffortBelowHighEnvAssignmentOfExpansion(t *testing.T) {
	sh := rulestest.TextFile(t, "scripts/review.sh", `#!/bin/bash
env X="$v" codex exec -c model_reasoning_effort=low "hi"
env -i HOME="$HOME" PATH="$PATH" claude -p --effort low "$p"
env -i HOME="$HOME" claude -p --effort high "$p"
env CODEX_HOME=$(mktemp -d) claude -p --effort medium "$p"
env -u X Y="${p:-x}" claude -p --effort low "$p"
env "$cmd" -p --effort low "$p"
env CODEX_HOME="$tmp" codex exec -c model_reasoning_effort=high "$p"
env run"$n" claude -p --effort low "$p"
env /x="$v" claude -p --effort low "$p"
`)
	assert.Equal(t, []int{2, 3, 5, 6, 10}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(sh)))
}

// A make assignment may have tabs around its operator and a comment after
// the value; only a line that starts with a tab is a recipe, and a commented
// assignment or an escaped # in the value sets nothing.
func TestEffortBelowHighMakeAssignmentTabsAndComments(t *testing.T) {
	mk := rulestest.TextFile(t, "Makefile", "JUDGE := claude\n"+
		"EFFORT\t?= medium\n"+
		"CODEX_EFFORT := low # cheap\n"+
		"# EFFORT ?= low\n"+
		"OK_EFFORT ?= high\n"+
		"EFFORT2 = low\t# x\n"+
		"REASONING_EFFORT\t:=\tlow\n"+
		"review:\n"+
		"\techo EFFORT := low\n"+
		"LABEL_EFFORT := high\\#low\n"+
		"  EFFORT := minimal\n"+
		"HIGH_EFFORT := high # not low\n")
	assert.Equal(t, []int{2, 3, 6, 7, 11}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(mk)))
}
