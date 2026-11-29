package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An argv built with concat passes the arrays, spreads of arrays and single
// values given to concat.
func TestEffortBelowHighJSConcatArgv(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn } from 'node:child_process';
export function run(p: string, o: { fast?: boolean }) {
  spawn('claude', ['-p', p].concat(o.fast ? ['--effort', 'low'] : []));
  spawn('claude', ['-p', p].concat(['--effort', 'medium']));
  spawn('codex', ['exec'].concat(['-c', 'model_reasoning_effort=low'], [p]));
  spawn('claude', ['-p'].concat([p]).concat(['--effort', 'minimal']));
  spawn('codex', ['exec'].concat(['-c', 'model_reasoning_effort=high'], [p]));
  spawn('claude', ['-p', p].concat(['--effort', 'high']));
  spawn('claude', ['-p', p].concat(['--verbose', 'low'], ['--effort', 'xhigh']));
  spawn('claude', ['-p', p].concat('--effort', 'low'));
  spawn('claude', ['-p', p].concat('--effort', 'max'));
}
`)
	violations := NewEffortBelowHighRule().AnalyzeFile(ts)
	assert.Equal(t, []int{3, 4, 5, 6, 10}, rulestest.ViolationLines(violations))
	want := map[int]string{3: "low", 4: "medium", 5: "low", 6: "minimal", 10: "low"}
	for _, v := range violations {
		require.Contains(t, v.Message, `"`+want[v.Line]+`"`, "line %d", v.Line)
	}
}
