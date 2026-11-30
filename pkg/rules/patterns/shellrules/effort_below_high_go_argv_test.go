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
// assignment replaces, another variable of the same name in another function,
// a slice a closure writes, which may run before the launch, and a slice
// passed to something else set nothing.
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
	assert.Equal(t, []int{7, 12, 16, 38, 45, 52}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))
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

// A write to the slice that may or may not run before the launch (in a
// branch, another case, a branch that returns, a closure) or that gives a
// value not followed (a multi-value assignment, a range variable) leaves
// the slice unknown; a write to another variable of the same name in an
// inner scope is passed over.
func TestEffortBelowHighGoArgvSliceStraightChain(t *testing.T) {
	src := strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string, x bool) {",
		`	args := []string{"-p", "--effort", "high", p}`,
		"	if x {",
		`		args := []string{"-p"}`,
		`		args = append(args, "--effort", "low")`,
		"		_ = args",
		"	}",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func b(p string, x bool) {",
		`	args := []string{"-p", p}`,
		"	if x {",
		`		args = append(args, "--effort", "low")`,
		"	} else {",
		`		_ = exec.Command("claude", args...)`,
		"	}",
		"}",
		"",
		"func c(p string, fast bool) {",
		`	args := []string{"-p", p}`,
		"	if fast {",
		`		args = append(args, "--effort", "low")`,
		`		_ = exec.Command("claude", args...)`,
		"		return",
		"	}",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func d(p, mode string) {",
		`	args := []string{"-p", p}`,
		"	switch mode {",
		`	case "fast":`,
		`		args = append(args, "--effort", "low")`,
		`	case "slow":`,
		`		_ = exec.Command("claude", args...)`,
		"	}",
		"}",
		"",
		"func e(p string, build func() ([]string, error)) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	args, err := build()",
		"	_ = err",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func f(p string, sets [][]string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	_ = args",
		"	for _, args := range sets {",
		`		_ = exec.Command("claude", args...)`,
		"	}",
		"}",
		"",
		"func g(args []string) {",
		`	args = append(args, "--effort", "low")`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
	}, "\n")
	ctx := rulestest.GoFile(t, "internal/judge/chain.go", src)
	assert.Equal(t, []int{28, 61}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))
}

// In TypeScript an array variable is read from its declaration or default
// to the launch only when nothing else uses the name between: a parameter,
// a for-of or callback variable of the same name, a push in another function
// or a reassignment in a branch leave it unknown; a reassignment in the same
// block replaces it.
func TestEffortBelowHighJSArgvUsesBetween(t *testing.T) {
	ts := rulestest.TextFile(t, "src/uses.ts", strings.Join([]string{
		"const modFlags = ['-p', '--effort', 'low'];",
		"export function a(modFlags: string[]) {",
		"  spawn('claude', modFlags);",
		"}",
		"export function b(cflags: string[] = ['-p', '--effort', 'low']) {",
		"  spawn('claude', cflags);",
		"}",
		"export function c(dflags = ['-p', '--effort', 'low']) {",
		"  return dflags;",
		"}",
		"export function d(dflags: string[]) {",
		"  spawn('claude', dflags);",
		"}",
		"const gflags = ['-p'];",
		"function e() {",
		"  const gflags: string[] = [];",
		"  gflags.push('--effort', 'low');",
		"  return gflags;",
		"}",
		"spawn('claude', gflags);",
		"export function g(p: string, x: boolean) {",
		"  let rflags = [\x27-p\x27, p, \x27--effort\x27, \x27high\x27];",
		"  rflags = [\x27-p\x27, p, \x27--effort\x27, \x27low\x27];",
		"  spawn(\x27claude\x27, rflags);",
		"  let sflags = [\x27-p\x27, p, \x27--effort\x27, \x27low\x27];",
		"  if (x) { sflags = [\x27-p\x27, p, \x27--effort\x27, \x27high\x27]; }",
		"  spawn(\x27claude\x27, sflags);",
		"}",
		"export function f(sets: string[][]) {",
		"  const eflags = ['-p', '--effort', 'low'];",
		"  for (const eflags of sets) {",
		"    spawn('claude', eflags);",
		"  }",
		"  const hflags = ['-p', '--effort', 'low'];",
		"  sets.forEach((hflags) => spawn('claude', hflags));",
		"  const iflags = ['-p'];",
		"  if (sets.length) { iflags.push('--effort', 'low'); }",
		"  spawn('claude', iflags);",
		"  const kflags = ['-p'];",
		"  kflags.push('--effort', 'medium');",
		"  spawn('claude', kflags);",
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{6, 24, 41}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}

// An element or the address of the slice may change it; an argv built by
// more writes or pushes than the rule follows is not read.
func TestEffortBelowHighArgvUnfollowedWrites(t *testing.T) {
	lines := []string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string, fill func(*[]string)) {",
		`	args := []string{"-p", "--effort", "low"}`,
		"	args[2] = p",
		`	_ = exec.Command("claude", args...)`,
		`	more := []string{"-p", "--effort", "low"}`,
		"	fill(&more)",
		`	_ = exec.Command("claude", more...)`,
		"}",
		"",
		"func b(p string) {",
		`	args := []string{"-p"}`,
	}
	for range 33 {
		lines = append(lines, `	args = append(args, "-v")`)
	}
	lines = append(lines, `	args = append(args, "--effort", "low")`, `	_ = exec.Command("claude", args...)`, "}", "")
	ctx := rulestest.GoFile(t, "internal/judge/writes.go", strings.Join(lines, "\n"))
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ctx))

	ts := []string{"export function run(p: string) {", "  const flags = ['-p'];"}
	for range 33 {
		ts = append(ts, "  flags.push('-v');")
	}
	ts = append(ts, "  flags.push('--effort', 'low');", "  spawn('claude', flags);", "}", "")
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, "src/many.ts", strings.Join(ts, "\n"))))
}
