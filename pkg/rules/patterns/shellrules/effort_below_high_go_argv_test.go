package shellrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// argv that Go builds in a slice before exec.Command("claude", args...): a
// slice literal, append to it or to a parameter, append in the call itself.
// The launch reports the effort the slice gives; a slice that a later
// assignment replaces, another variable of the same name in another function
// and a slice passed to something else set nothing.
func TestEffortBelowHighGoArgvSlice(t *testing.T) {
	src := strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func b(p string, extra []string) {",
		`	extra = append(extra, "--effort", "medium")`,
		`	_ = exec.Command("claude", extra...)`,
		"}",
		"",
		"func c(p string, base []string) {",
		`	_ = exec.Command("claude", append(base, "--effort", "low", p)...)`,
		"}",
		"",
		"func d(p string) {",
		`	args := []string{"-p", p}`,
		`	args = append(args, "--effort", "high")`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func e(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		`	args = []string{"-p", "--effort", "high", p}`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func f(p string) {",
		`	args := []string{"-p", p}`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func g(p string) {",
		`	args := []string{"exec", "-c", "model_reasoning_effort=low", p}`,
		`	_ = exec.Command("codex", args...)`,
		"}",
		"",
		"func h(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		`	_ = exec.Command("git", args...)`,
		`	var more = []string{"--effort", "minimal"}`,
		`	_ = exec.Command("claude", append([]string{"-p"}, more...)...)`,
		"}",
		"",
		"func i(p string) {",
		`	args := []string{"-p", p}`,
		"	run := func() {",
		`		args := []string{"-p", "--effort", "low", p}`,
		`		_ = exec.Command("claude", args...)`,
		"	}",
		"	run()",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func j(p string, keep func(func())) {",
		`	args := []string{"-p", "--effort", "medium", p}`,
		`	keep(func() { args = []string{"-p", "--effort", "high", p} })`,
		`	_ = exec.Command("claude", args...)`,
		`	args = []string{"-p", "--effort", "high", p}`,
		"}",
		"",
		"func k(p string, base []string) {",
		`	args := []string{"--effort", "low"}`,
		`	args = append(base, "-p", p)`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
	}, "\n")
	ctx := rulestest.GoFile(t, "internal/judge/run.go", src)
	assert.Equal(t, []int{7, 12, 16, 38, 45, 52, 61}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))
}

// An argv array in a variable of any name, written over several lines as
// Prettier leaves it, and the values push adds to it before the launch. A
// launch that passes another array, an array whose text is inside a string
// and a push after the launch set nothing; an args array keeps its finding
// on the element line, once.
func TestEffortBelowHighJSArgvAnyName(t *testing.T) {
	ts := rulestest.TextFile(t, "src/run.ts", strings.Join([]string{
		"export function run(p: string) {",
		"  const claudeArgs = [",
		"    '-p',",
		"    p,",
		"    '--effort',",
		"    'low',",
		"  ];",
		"  spawn('claude', claudeArgs);",
		"  const flags: string[] = ['-p', p];",
		"  flags.push('--effort', 'minimal');",
		"  spawn('claude', flags);",
		"  const ok = ['-p', p, '--effort', 'high'];",
		"  spawn('claude', ok);",
		`  const msg = "const hint = ['--effort', 'low']";`,
		"  const hint = ['-p', p];",
		"  obj.hint = ['--effort', 'low'];",
		"  spawn('claude', hint);",
		"  const late = ['-p', p];",
		"  spawn('claude', late);",
		"  late.push('--effort', 'low');",
		"  const args = ['-p', p, '--effort', 'medium'];",
		"  spawn('claude', args);",
		"  let again = ['-p', p, '--effort', 'low'];",
		"  again = ['-p', p, '--effort', 'high'];",
		"  spawn('claude', again);",
		"  const self = [spawn('claude', self), '--effort', 'low'];",
		"  console.log(msg);",
		"}",
		"",
	}, "\n"))
	violations := NewEffortBelowHighRule().AnalyzeFile(ts)
	assert.Equal(t, []int{8, 11, 21}, rulestest.ViolationLines(violations))
}

// A slice declared in a block the launch is outside of is another variable;
// a slice that a spread of unknown elements comes into has a hole there, so
// a value after it is not the value of a flag before it.
func TestEffortBelowHighGoArgvSliceScope(t *testing.T) {
	src := strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string, x bool) {",
		`	args := []string{"-p", "--effort", "high", p}`,
		"	if x {",
		`		args := []string{"--effort", "low"}`,
		`		_ = exec.Command("git", args...)`,
		"	}",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func b(p string, extra []string) {",
		`	args := []string{"-p", "--effort"}`,
		"	args = append(args, extra...)",
		`	args = append(args, "low")`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func c(p string, x bool) {",
		`	args := []string{"-p", p}`,
		"	if x {",
		`		args := []string{"-p", "--effort", "high", p}`,
		`		_ = exec.Command("claude", args...)`,
		"	}",
		`	args = append(args, "--effort", "low")`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func d(p string) {",
		`	if args := []string{"-p", "--effort", "medium", p}; p != "" {`,
		`		_ = exec.Command("claude", args...)`,
		"	}",
		"}",
		"",
		"func e(p string, pick func() []string) {",
		"	args := pick()",
		`	args = append(args, "low")`,
		`	_ = exec.Command("claude", "--effort", args...)`,
		"}",
		"",
		"func f(p string, x bool) {",
		`	args := []string{"-p", "--effort", "high", p}`,
		`	if args := []string{"--effort", "low"}; x {`,
		"		_ = args",
		"	}",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
	}, "\n")
	ctx := rulestest.GoFile(t, "internal/judge/scope.go", src)
	assert.Equal(t, []int{28, 33}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))
}

// An array of another function, a parameter with a default after the launched
// one and an object key of the same name before the launch set nothing for
// it; an array of the same block does, with or without semicolons.
func TestEffortBelowHighJSArgvScope(t *testing.T) {
	ts := rulestest.TextFile(t, "src/scope.ts", strings.Join([]string{
		"export function first(p: string) {",
		"  const flags = ['-p', p, '--effort', 'low'];",
		"  spawn('git', flags);",
		"}",
		"export function second(flags: string[]) {",
		"  spawn('claude', flags);",
		"}",
		"export function third(flags: string[], extra = ['--effort', 'low']) {",
		"  spawn('claude', flags);",
		"  return extra;",
		"}",
		"export function fourth(cliArgs: string[], p: string) {",
		"  const conf = { cliArgs: ['-p'] }",
		"  const extra = ['--effort', 'low']",
		"  spawn('claude', cliArgs)",
		"  return [conf, extra, p]",
		"}",
		"export function fifth(p: string, x: boolean) {",
		"  const opts = ['-p', p]",
		"  if (x) { const opts = ['--effort', 'low']; spawn('git', opts) }",
		"  spawn('claude', opts)",
		"  const more = ['-p', p, '--effort', 'medium']",
		"  if (x) { spawn('claude', more) }",
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{23}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}
