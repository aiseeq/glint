package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The value after --effort or of an effort key is any value its expression
// can give: both branches of a ternary but not its condition, the right side
// of ??, || and &&, the inside of parentheses and of a call such as String().
func TestEffortBelowHighJSExpressionValues(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", `import { spawn } from 'node:child_process';
import OpenAI from 'openai';
export function run(p: string, o: { effort?: string; level?: string; fast?: boolean }, cfg: { level?: string; effort?: string }) {
  spawn('claude', ['-p', '--effort', o.effort ?? (o.fast ? 'low' : 'high'), p]);
  spawn('claude', ['-p', '--effort', o.fast ? (o.level ?? 'medium') : 'high', p]);
  spawn('claude', ['-p', '--effort', String(o.effort || 'low'), p]);
  spawn('claude', ['-p', '--effort', o.effort && 'minimal', p]);
  spawn('claude', ['-p', '--effort', o.effort || 'medium', p]);
  spawn('claude', ['-p', '--effort', o.effort ?? o.level ?? 'minimal', p]);
  const a = { output_config: { effort: cfg.level ?? 'low' } };
  const b = { reasoning: { effort: o.fast ? 'low' : 'high' } };
  const c = { reasoningEffort: process.env.EFFORT || 'medium' };
  spawn('claude', ['-p', '--effort', (o.level ?? 'low') === 'low' ? 'high' : 'max', p]);
  spawn('claude', ['-p', '--effort', o.effort === 'low' || o.effort === 'medium' ? 'high' : o.effort, p]);
  spawn('claude', ['-p', '--effort', o.effort ?? 'high', '--verbose', o.level ?? 'low', p]);
  spawn('claude', ['-p', '--effort', String(o.effort ?? 'xhigh'), p]);
  const d = { effort: cfg.effort ?? 'high', tier: cfg.level ?? 'low' };
  const e = { effort: o.fast ? 'high' : 'max' };
  return [a, b, c, d, e, OpenAI];
}
`)
	violations := NewEffortBelowHighRule().AnalyzeFile(ts)
	assert.Equal(t, []int{4, 5, 6, 7, 8, 9, 10, 11, 12}, rulestest.ViolationLines(violations))
	want := map[int]string{4: "low", 5: "medium", 6: "low", 7: "minimal", 8: "medium", 9: "minimal", 10: "low", 11: "low", 12: "medium"}
	for _, v := range violations {
		require.Contains(t, v.Message, `"`+want[v.Line]+`"`, "line %d", v.Line)
	}
}
