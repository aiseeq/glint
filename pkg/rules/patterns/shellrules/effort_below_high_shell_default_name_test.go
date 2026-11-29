package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A default of low or none sets an effort only when the variable is one: a
// priority, a proxy or a verbosity with the same word is something else, even
// in a script that runs a model.
func TestEffortBelowHighShellDefaultOfAnotherVariable(t *testing.T) {
	sh := rulestest.TextFile(t, "scripts/judge.sh", `#!/bin/bash
PRIORITY=${PRIORITY:-low}
PROXY=${PROXY:-none}
CODEX_VERBOSITY=${CODEX_VERBOSITY:-low}
: "${VERBOSITY:=low}"
EFFORT=${EFFORT:-medium}
: "${CLAUDE_EFFORT:=low}"
level=${EFFORT:-low}
claude -p --effort "$EFFORT" "$p"
`)
	assert.Equal(t, []int{6, 7, 8}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(sh)))
}
