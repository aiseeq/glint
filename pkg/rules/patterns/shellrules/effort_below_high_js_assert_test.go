package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A value keeps its effort under satisfies T and <T>x; an argv array kept in
// args, argv or options passes the value right after --effort; a spread
// array that sets an effort of high or above makes codex explicit.
func TestEffortBelowHighJSAssertionsAndArgvNames(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn } from 'node:child_process';
type Effort = 'low' | 'high';
export function run(p: string, o: { fast?: boolean }) {
  spawn('claude', ['-p', p, '--effort', o.fast ? <Effort>'low' : 'high']);
  spawn('claude', ['-p', p, '--effort', o.fast ? ('low' satisfies Effort) : 'high']);
  spawn('claude', ['-p', p, '--effort', 'medium' satisfies string]);
  const argv = ['-p', p, '--effort', 'medium'];
  const options = ['-p', p, '--effort', 'low'];
  spawn('codex', ['exec', ...(o.fast ? ['-c', 'model_reasoning_effort=high'] : ['-c', 'model_reasoning_effort=xhigh']), p]);
  spawn('codex', ['exec', ...['-c', 'model_reasoning_effort=high'], p]);
  spawn('codex', ['exec', ...(o.fast ? ['--config', 'model_reasoning_effort=high'] : ['--config', 'model_reasoning_effort=max']), p]);
  const args = ['-p', p, '--effort', 'max', '--log-level', 'none'];
  const msg = `+"`"+`options: ['--effort', 'low'] is refused`+"`"+`;
  spawn('claude', ['-p', p, '--effort', o.fast ? <Effort>'high' : 'xhigh']);
  spawn('codex', ['exec', p]);
  return [argv, options, args, msg];
}
`)
	violations := NewEffortBelowHighRule().AnalyzeFile(ts)
	assert.Equal(t, []int{4, 5, 6, 7, 8, 15}, rulestest.ViolationLines(violations))
	want := map[int]string{4: `"low"`, 5: `"low"`, 6: `"medium"`, 7: `"medium"`, 8: `"low"`, 15: "without explicit effort"}
	for _, v := range violations {
		require.Contains(t, v.Message, want[v.Line], "line %d", v.Line)
	}
}
