package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An argv array kept in args, argv or options is read element by element the
// same way as the argv of a launch call: the value after --effort is any value
// its expression can give, under any chain of type assertions, and concat
// may follow other array methods. Text inside a string is not an array.
func TestEffortBelowHighJSArgvVariableElements(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn } from 'node:child_process';
type Effort = 'low' | 'high';
export function run(p: string, o: { level?: string; fast?: boolean }) {
  const args = ['-p', p, '--effort', o.level ?? 'low'];
  const argv = ['-p', p, '--effort', o.fast ? 'low' as Effort : 'high'];
  const options = ['-p', p, '--effort', process.env.CLAUDE_EFFORT || 'medium'];
  spawn('claude', ['-p', p, '--effort', 'low' satisfies Effort as string]);
  spawn('claude', ['-p', p, '--effort', 'minimal' as const satisfies Effort]);
  spawn('claude', ['-p', p].filter(Boolean).concat(['--effort', 'low']));
  const many = {
    args: [
      '-p', p,
      '--effort', <Effort>'medium',
    ],
  };
  const quiet = ['-p', p, '--effort', o.level ?? 'high', '--priority', 'low'];
  const said = "args = ['--effort', 'low'] is refused";
  const shown = `+"`"+`options: ['--effort', 'medium']`+"`"+`;
  const top = ['-p', p, '--effort', o.fast ? 'high' : 'max'];
  spawn('claude', ['-p', p].map(String).concat(['--effort', 'xhigh']));
  const opts = { argv: ['-p', p, '--verbose', '--model', 'opus', '--effort', 'low'] };
  return [args, argv, options, many, quiet, said, shown, top, opts];
}
`)
	violations := NewEffortBelowHighRule().AnalyzeFile(ts)
	assert.Equal(t, []int{4, 5, 6, 7, 8, 9, 11, 21}, rulestest.ViolationLines(violations))
	want := map[int]string{4: "low", 5: "low", 6: "medium", 7: "low", 8: "minimal", 9: "low", 11: "medium", 21: "low"}
	for _, v := range violations {
		require.Contains(t, v.Message, `"`+want[v.Line]+`"`, "line %d", v.Line)
	}
}
