package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// An argv element chosen by a condition runs with each of its branches: a
// low branch is a low run.
func TestEffortBelowHighConditionalArgvElement(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn } from 'node:child_process';
spawn('claude', ['-p', '--effort', quick ? 'low' : 'high']);
spawn('claude', ['-p', '--effort', quick ? 'high' : 'xhigh']);
`)
	assert.Equal(t, []int{2}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}
