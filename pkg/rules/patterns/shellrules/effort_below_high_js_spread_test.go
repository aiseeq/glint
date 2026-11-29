package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An argv element gives the values of its alternatives: a spread of a ternary
// of arrays gives the array of either branch, a branch may carry a type
// assertion (as const), and a codex -c value may be a ternary of literals.
func TestEffortBelowHighJSSpreadAndConfigBranches(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn, execFile } from 'node:child_process';
export function run(p: string, o: { fast?: boolean; cheap?: boolean; level?: string }) {
  spawn('claude', [...(o.fast ? ['--effort', 'low'] : ['--effort', 'high']), p]);
  spawn('claude', ['-p', p, ...(o.cheap ? ['--effort', 'medium'] : [])]);
  execFile('claude', ['--effort', o.fast ? 'low' as const : 'high', p]);
  spawn('codex', ['exec', '-c', o.fast ? 'model_reasoning_effort=low' : 'model_reasoning_effort=high', p]);
  spawn('codex', ['exec', '--config', o.cheap ? 'model_reasoning_effort=medium' : 'model_reasoning_effort=xhigh', p]);
  spawn('claude', [...(o.fast ? ['--effort', 'high'] : ['--effort', 'low']), p]);
  spawn('claude', ['--effort', o.fast ? 'high' : 'minimal' as const, p]);
  spawn('claude', [...(o.fast ? ['--effort', 'high'] : ['--effort', 'xhigh']), p]);
  spawn('claude', [...(o.fast ? ['--verbose', 'low'] : []), '--effort', 'high', p]);
  spawn('codex', ['exec', '-c', o.fast ? 'model_reasoning_effort=high' : 'model_reasoning_effort=xhigh', p]);
  spawn('codex', ['exec', '-c', o.fast ? 'model_verbosity=low' : 'model_verbosity=high', '-c', 'model_reasoning_effort=high', p]);
  execFile('claude', ['--effort', o.level === ('low' as string) ? 'high' : 'xhigh', p]);
  spawn('claude', [...(o.fast ? ['--effort', 'high'] : ['--effort', 'max']), ...(o.cheap ? ['--model', 'low'] : []), p]);
}
`)
	violations := NewEffortBelowHighRule().AnalyzeFile(ts)
	assert.Equal(t, []int{3, 4, 5, 6, 7, 8, 9}, rulestest.ViolationLines(violations))
	want := map[int]string{3: "low", 4: "medium", 5: "low", 6: "low", 7: "medium", 8: "low", 9: "minimal"}
	for _, v := range violations {
		require.Contains(t, v.Message, `"`+want[v.Line]+`"`, "line %d", v.Line)
	}
}
