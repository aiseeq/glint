package shellrules

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/core"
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

// An element or the address of the slice may change it; an argv of up to
// 256 elements is read, a longer one is not.
func TestEffortBelowHighArgvUnfollowedWrites(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/writes.go", strings.Join([]string{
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
	}, "\n"))
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ctx))

	for appends, want := range map[int]int{33: 1, 300: 0} {
		lines := []string{"package judge", "", `import "os/exec"`, "", "func b(p string) {", `	args := []string{"-p"}`}
		for range appends {
			lines = append(lines, `	args = append(args, "-v")`)
		}
		lines = append(lines, `	args = append(args, "--effort", "low")`, `	_ = exec.Command("claude", args...)`, "}", "")
		ctx := rulestest.GoFile(t, "internal/judge/many.go", strings.Join(lines, "\n"))
		assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(ctx), want, appends)

		ts := []string{"export function run(p: string) {", "  const flags = ['-p'];"}
		for range appends {
			ts = append(ts, "  flags.push('-v');")
		}
		ts = append(ts, "  flags.push('--effort', 'low');", "  spawn('claude', flags);", "}", "")
		assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, "src/many.ts", strings.Join(ts, "\n"))), want, appends)
	}
}

// A slice copied or appended to another variable holds what it held there,
// not what is appended to it later. A TypeScript name declared more than
// once in a file (a parameter default and a module array) or pushed to in a
// function that may never run is not read.
func TestEffortBelowHighArgvCopiesAndDefaults(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/copies.go", strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string) {",
		`	args := []string{"-p", "--effort", "high", p}`,
		"	saved := args",
		`	args = append(args, "--effort", "low")`,
		`	_ = exec.Command("claude", saved...)`,
		"}",
		"",
		"func b(p string) {",
		`	common := []string{"-p", p}`,
		`	review := append(common, "--effort", "high")`,
		`	common = append(common, "--effort", "low")`,
		`	_ = exec.Command("claude", review...)`,
		`	_ = exec.Command("claude", common...)`,
		"}",
		"",
		"func c(p string, x bool) {",
		"	if x {",
		"		var args []string",
		`		args = append(args, "-p", "--effort", "low", p)`,
		`		_ = exec.Command("claude", args...)`,
		"	}",
		"}",
		"",
		"func d(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		`	run := func() { _ = exec.Command("claude", args...) }`,
		`	args = append(args, "--effort", "high")`,
		"	run()",
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{17, 24}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))

	ts := rulestest.TextFile(t, "src/defaults.ts", strings.Join([]string{
		"const claudeFlags = ['-p', '--effort', 'high'];",
		"export function quick(prompt: string, claudeFlags = ['-p', '--effort', 'low']) {",
		"  return spawn('claude', [...claudeFlags, prompt]);",
		"}",
		"export function full() {",
		"  return spawn('claude', claudeFlags);",
		"}",
		"const reviewFlags = ['-p', '--effort', 'high'];",
		"export function noop(reviewFlags = ['-p', '--effort', 'low']) {",
		"  return 0;",
		"}",
		"export function review() {",
		"  return spawn('claude', reviewFlags);",
		"}",
		"export function later(p: string) {",
		"  const dflags = ['-p', p, '--effort', 'high'];",
		"  const lower = () => dflags.push('--effort', 'low');",
		"  spawn('claude', dflags);",
		"  return lower;",
		"}",
		"export function again(p: string) {",
		"  let mflags = ['-p', p, '--effort', 'high'];",
		"  mflags = ['-p', p, '--effort', 'low'];",
		"  spawn('claude', mflags);",
		"}",
		"export function first() {",
		"  const oflags = ['-p', '--effort', 'low'];",
		"  spawn('git', oflags);",
		"}",
		"export function second() {",
		"  spawn('claude', oflags);",
		"}",
		"export function third() {",
		"  const lflags = ['-p', '--effort', 'low'];",
		"  const run = () => spawn('claude', lflags);",
		"  lflags.push('--effort', 'high');",
		"  run();",
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{24}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}

// Forms whose reading grows with the file: an argv appended to itself, many
// blocks each with its own args, many launches of one long argv.
func TestEffortBelowHighArgvLargeForms(t *testing.T) {
	self := []string{"package judge", "", `import "os/exec"`, "", "func a(p string) {", `	args := []string{"-p", "--effort", "low"}`}
	for range 40 {
		self = append(self, "	args = append(args, args...)")
	}
	self = append(self, `	_ = exec.Command("claude", args...)`, "}", "")
	ctx := rulestest.GoFile(t, "internal/judge/self.go", strings.Join(self, "\n"))
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ctx))

	blocks := []string{"package judge", "", `import "os/exec"`, "", "func b(p string, x bool) {", `	args := []string{"-p", "--effort", "high"}`}
	for range 2000 {
		blocks = append(blocks, "	if x {", `		args := []string{"-p"}`, `		args = append(args, "z")`, `		_ = exec.Command("claude", args...)`, "	}", `	_ = exec.Command("claude", args...)`)
	}
	blocks = append(blocks, "}", "")
	ctx = rulestest.GoFile(t, "internal/judge/blocks.go", strings.Join(blocks, "\n"))
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ctx))

	// second declarators, defaults of many functions and many defaults of
	// one function: each is placed in one pass over the file
	var decls, fns, defaults strings.Builder
	defaults.WriteString("export function f(p: string")
	for i := range 20000 {
		fmt.Fprintf(&decls, "let a%d = 0, b%d = ['x', 'y'];\n", i, i)
		fmt.Fprintf(&fns, "export function f%d(p: string, xs = ['-p', '--effort', 'high']): void {\n  spawn('claude', xs);\n}\n", i)
		fmt.Fprintf(&defaults, ", x%d = ['x']", i)
	}
	defaults.WriteString(") {\n  spawn('claude', x19999);\n}\n")
	// many defaults before a long return type, and many assignments in a
	// call before a long tail: the tail after the parenthesis is read once
	var typed, call strings.Builder
	typed.WriteString("export function f(p: string")
	call.WriteString("export const v = c ? g(0")
	for i := range 20000 {
		fmt.Fprintf(&typed, ", x%d = ['x']", i)
		fmt.Fprintf(&call, ", x%d = ['x']", i)
	}
	typed.WriteString("): T0")
	call.WriteString(") : a0")
	for i := range 20000 {
		fmt.Fprintf(&typed, " | T%d", i)
		fmt.Fprintf(&call, " + a%d", i)
	}
	typed.WriteString(" {\n  spawn('claude', x19999);\n}\n")
	call.WriteString(";\n")
	for _, src := range []string{decls.String() + "spawn('claude', b7);\n", fns.String(), defaults.String(), typed.String(), call.String()} {
		start := time.Now()
		ctx := rulestest.TextFile(t, "src/many.ts", "import { spawn } from 'node:child_process';\n"+src)
		assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(ctx))
		assert.Less(t, time.Since(start), 10*time.Second)
	}
}

// A copy of a slice shares its array: a change of an element, a call it is
// passed to or an append through either name after the copy may change what
// the other holds, which is not read then; a copy nothing changes is read.
func TestEffortBelowHighArgvAliases(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/alias.go", strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	saved := args",
		`	args[2] = "high"`,
		`	_ = exec.Command("claude", saved...)`,
		"}",
		"",
		"func b(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	saved := args",
		`	saved[2] = "high"`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func c(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	saved := args",
		"	setHigh(args)",
		`	_ = exec.Command("claude", saved...)`,
		"}",
		"",
		"func d(p string) {",
		"	common := make([]string, 0, 8)",
		`	common = append(common, "-p", p)`,
		`	review := append(common, "--effort", "low")`,
		`	full := append(common, "--effort", "high")`,
		`	_ = exec.Command("claude", review...)`,
		"}",
		"",
		"func e(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	var saved = args",
		`	_ = exec.Command("claude", saved...)`,
		"}",
		"",
		"func f(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		`	other := []string{"-p"}`,
		"	other = args",
		`	other[2] = "high"`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func g(p string) {",
		"	common := make([]string, 0, 8)",
		`	review := append(common, "-p", "--effort", "low")`,
		`	common = append(common, "-p", "--effort", "high")`,
		`	_ = exec.Command("claude", review...)`,
		"}",
		"",
		"func h(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		`	spread := append([]string{"-p"}, args...)`,
		`	args[2] = "high"`,
		`	_ = exec.Command("claude", spread...)`,
		"}",
		"",
		"func i(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	copied := args",
		`	moved := []string{"-p", "--effort", "high"}`,
		"	copied = moved",
		`	copied[2] = "max"`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{37, 59, 68}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))

	ts := rulestest.TextFile(t, "src/scopes.ts", strings.Join([]string{
		"import { spawn } from 'node:child_process';",
		"const lflags = ['-p', '--effort', 'high'];",
		"export function forInit(ps: string[]): void {",
		"  for (let lflags = ['-p', '--effort', 'low'], i = 0; i < 1; i++) {",
		"    spawn('claude', lflags);",
		"  }",
		"  spawn('claude', lflags);",
		"  for (let i = 0, lflags = ['-p', '--effort', 'low']; i < 1; i++) {",
		"    spawn('claude', lflags);",
		"  }",
		"  for (let lflags = ['-p', '--effort', 'low']; ps.length > 0; ps.pop()) ps.shift();",
		"  spawn('claude', lflags);",
		"}",
		"export function hoisted(p: string): void {",
		"  const hflags = ['-p', '--effort', 'low', p];",
		"  raise();",
		"  spawn('claude', hflags);",
		"  function raise(): void {",
		"    hflags[2] = 'high';",
		"  }",
		"}",
		"const mflags = ['-p', '--effort', 'low'];",
		"raiseModule();",
		"spawn('claude', mflags);",
		"function raiseModule(): void {",
		"  mflags.splice(2, 1, 'high');",
		"}",
		"export function later(p: string): void {",
		"  const gflags = ['-p', '--effort', 'low', p];",
		"  spawn('claude', gflags);",
		"  gflags.push('--effort', 'high');",
		"  const run = function (): void {};",
		"  run();",
		"}",
		"g(xs = ['-p', '--effort', 'low']);",
		"function h(): void { spawn('claude', xs); }",
		"g(ys = ['-p', '--effort', 'low']).then(() => { spawn('claude', ys); });",
		"const r = g(zs = ['-p', '--effort', 'low']) || { run: spawn('claude', zs) };",
		"const q = ok ? g(ws = ['-p', '--effort', 'low']) : 0;",
		"function k(): void { spawn('claude', ws); }",
		"",
	}, "\n"))
	assert.Equal(t, []int{5, 9, 30}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}

// A value assigned to the slice as a statement replaces it, and one after
// the launch does not reach it; several names declared together each hold
// their value. In TypeScript the array of a launch is the one declared in
// the block that holds it, and a change after a launch that is a statement
// of that block does not reach it.
func TestEffortBelowHighArgvWritesAfterLaunch(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/after.go", strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func a(p string) {",
		`	args := []string{"-p", "--effort", "medium", p}`,
		`	cmd := exec.Command("claude", args...)`,
		`	args = []string{"-p", "--effort", "high", p}`,
		"	_, _ = cmd, args",
		"}",
		"",
		"func b(p string) {",
		`	args, n := []string{"-p", "--effort", "low", p}, 1`,
		"	_ = n",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func c(p string, hard bool) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	if hard {",
		`		args = []string{"-p", "--effort", "high", p}`,
		"	}",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func d(p string) {",
		`	args := []string{"-p", p}`,
		`	raise := func() { args = append(args, "--effort", "high") }`,
		`	args, n := []string{"-p", "--effort", "low", p}, 1`,
		"	raise()",
		"	_ = n",
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{7, 15}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))

	ts := rulestest.TextFile(t, "src/after.ts", strings.Join([]string{
		"export function a(p: string) {",
		"  let after = ['-p', p, '--effort', 'medium'];",
		"  cp.spawn('claude', after);",
		"  after = ['-p', p, '--effort', 'high'];",
		"  return after;",
		"}",
		"export function b(p: string) {",
		"  { const args: string[] = ['-p', p, '--effort', 'low']; spawn('claude', args); }",
		"  { const args: string[] = ['-p', p, '--effort', 'medium']; spawn('claude', args); }",
		"}",
		"export function c(p: string) {",
		"  const late = ['-p', p, '--effort', 'low'];",
		"  const child = spawn('claude', late);",
		"  late.push('--effort', 'high');",
		"  return child;",
		"}",
		"export function d(p: string) {",
		"  const later = ['-p', p, '--effort', 'low'];",
		"  const run = () => { spawn('claude', later); };",
		"  later.push('--effort', 'high');",
		"  run();",
		"}",
		"export function e() {",
		"  const spliced = ['-p', '--effort', 'low'];",
		"  const run = () => spawn('claude', spliced);",
		"  spliced.splice(1, 2, '--effort', 'high');",
		"  run();",
		"}",
		"const quick = (qargs = ['-p', '--effort', 'low']) => 0;",
		"spawn('claude', qargs);",
		"",
	}, "\n"))
	assert.Equal(t, []int{3, 8, 9}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))
}

// A write after a launch within a loop that holds the launch and not the
// declaration, or within the stretch from a label to a goto back to it,
// may run before the launch on the next pass: the slice is not read then.
// In TypeScript a launch in a function declaration runs where the function
// is called, which may be before the writes above the launch.
func TestEffortBelowHighArgvRepeatsAndCallers(t *testing.T) {
	ctx := rulestest.GoFile(t, "internal/judge/repeat.go", strings.Join([]string{
		"package judge",
		"",
		`import "os/exec"`,
		"",
		"func k1(ps []string) {",
		`	args := []string{"-p", "--effort", "low"}`,
		"	for i := range ps {",
		"		if i > 0 {",
		`			_ = exec.Command("claude", args...)`,
		"		}",
		`		args[2] = "high"`,
		"	}",
		"}",
		"",
		"func k2(ps []string) {",
		`	args := []string{"-p", "--effort", "low"}`,
		"	saved := args",
		"	for i := range ps {",
		"		if i > 0 {",
		`			_ = exec.Command("claude", saved...)`,
		"		}",
		`		args[2] = "high"`,
		"	}",
		"}",
		"",
		"func k3(ps []string) {",
		`	args := []string{"-p", "--effort", "low"}`,
		"	for i := 0; i < len(ps); i++ {",
		`		_ = exec.Command("claude", args...)`,
		`		args = []string{"-p", "--effort", "high"}`,
		"	}",
		"}",
		"",
		"func k4(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	done := false",
		"again:",
		"	if done {",
		`		_ = exec.Command("claude", args...)`,
		"		return",
		"	}",
		`	args[2] = "high"`,
		"	done = true",
		"	goto again",
		"}",
		"",
		"func kept(ps []string) {",
		`	args := []string{"-p", "--effort", "low"}`,
		"	for range ps {",
		`		_ = exec.Command("claude", args...)`,
		"	}",
		`	args = []string{"-p", "--effort", "high"}`,
		`	_ = exec.Command("claude", args...)`,
		"}",
		"",
		"func forward(p string) {",
		`	args := []string{"-p", "--effort", "low", p}`,
		"	goto run",
		"run:",
		`	_ = exec.Command("claude", args...)`,
		`	args[2] = "high"`,
		"}",
		"",
		"func fresh(ps []string) {",
		"	for range ps {",
		`		args := []string{"-p", "--effort", "low"}`,
		`		_ = exec.Command("claude", args...)`,
		`		args[2] = "high"`,
		"	}",
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{50, 60, 67}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ctx)))

	ts := rulestest.TextFile(t, "src/callers.ts", strings.Join([]string{
		"import { spawn } from 'node:child_process';",
		"let pflags = ['-p', '--effort', 'high'];",
		"launchP();",
		"pflags = ['-p', '--effort', 'low'];",
		"function launchP(): void {",
		"  spawn('claude', pflags);",
		"}",
		"const qflags = ['-p'];",
		"launchQ();",
		"qflags.push('--effort', 'low');",
		"function launchQ(): void {",
		"  spawn('claude', qflags);",
		"}",
		"const rflags = ['-p'];",
		"rflags.push('--effort', 'low');",
		"launchR();",
		"function launchR(): void {",
		"  spawn('claude', rflags);",
		"}",
		"const sflags = ['-p'];",
		"outer();",
		"sflags.push('--effort', 'low');",
		"function outer(): void { launchS(); }",
		"function launchS(): void {",
		"  spawn('claude', sflags);",
		"}",
		"let uflags = ['-p', '--effort', 'high'];",
		"for (let i = 0; i < 1; i++, uflags = ['-p', '--effort', 'low']) {",
		"  spawn('claude', uflags);",
		"}",
		"const cflags = ['-p', '--effort', 'high'];",
		"export function commentedFor(): void {",
		"  for /* the retry loop */ (let cflags = ['-p', '--effort', 'low']; ; ) {",
		"    break;",
		"  }",
		"  spawn('claude', cflags);",
		"}",
		"export function caseHoist(k: number, p: string): void {",
		"  switch (k) {",
		"    case 1:",
		"      const kflags = ['-p', '--effort', 'low', p];",
		"      raiseK();",
		"      spawn('claude', kflags);",
		"      break;",
		"    default: function raiseK(): void { kflags[2] = 'high'; }",
		"  }",
		"}",
		"let gflags = ['-p', '--effort', 'high'];",
		"launchG<string>('x');",
		"gflags = ['-p', '--effort', 'low'];",
		"function launchG<T>(x: T): void {",
		"  spawn('claude', gflags);",
		"}",
		"launchV();",
		"var vflags = ['-p', '--effort', 'low'];",
		"function launchV(): void {",
		"  spawn('claude', vflags);",
		"}",
		"var wflags = ['-p', '--effort', 'low'];",
		"function launchW(): void {",
		"  spawn('claude', wflags);",
		"}",
		"launchW();",
		"",
	}, "\n"))
	assert.Equal(t, []int{18, 61}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))

	// each function of a chain calls the one before many times: each body
	// is followed once
	var chain strings.Builder
	chain.WriteString("import { spawn } from 'node:child_process';\nlet flags = ['-p', '--effort', 'high'];\nflags = ['-p', '--effort', 'low'];\nfunction f0(): void { spawn('claude', flags); }\n")
	for i := 1; i <= 7; i++ {
		fmt.Fprintf(&chain, "function f%d(): void {", i)
		for range 20 {
			fmt.Fprintf(&chain, " f%d();", i-1)
		}
		chain.WriteString(" }\n")
	}
	chain.WriteString("f7();\n")
	start := time.Now()
	assert.Equal(t, []int{4}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, "src/chain.ts", chain.String()))))
	assert.Less(t, time.Since(start), 10*time.Second)
}

// A hoisted function called before the write runs while the array still
// has its first value, whatever its signature: a return type with braces,
// parentheses or => and type parameters with them.
func TestEffortBelowHighHoistedSignatures(t *testing.T) {
	ts := rulestest.TextFile(t, "src/sign.ts", strings.Join([]string{
		"import { spawn } from 'node:child_process';",
		"let r = ['-p', '--effort', 'high'];",
		"launchR();",
		"r = ['-p', '--effort', 'low'];",
		"function launchR(): { ok: boolean } {",
		"  spawn('claude', r);",
		"  return { ok: true };",
		"}",
		"let p = ['-p', '--effort', 'high'];",
		"void launchP();",
		"p = ['-p', '--effort', 'low'];",
		"async function launchP(): Promise<{ code: number }> {",
		"  spawn('claude', p);",
		"  return { code: 0 };",
		"}",
		"let c = ['-p', '--effort', 'high'];",
		"launchC(() => 1);",
		"c = ['-p', '--effort', 'low'];",
		"function launchC<T extends () => number>(cb: T): void {",
		"  spawn('claude', c);",
		"}",
		"let d = ['-p', '--effort', 'high'];",
		"launchD();",
		"d = ['-p', '--effort', 'low'];",
		"function launchD<T = (x: string) => void>(cb?: T): void {",
		"  spawn('claude', d);",
		"}",
		"let f = ['-p', '--effort', 'high'];",
		"launchF();",
		"f = ['-p', '--effort', 'low'];",
		"function launchF(): () => void {",
		"  spawn('claude', f);",
		"  return () => undefined;",
		"}",
		"let g = ['-p', '--effort', 'high'];",
		"launchG();",
		"g = ['-p', '--effort', 'low'];",
		"function launchG(): x is { a: number } {",
		"  spawn('claude', g);",
		"  return true;",
		"}",
		"let n = ['-p', '--effort', 'high'];",
		"n = ['-p', '--effort', 'low'];",
		"function launchN(): { ok: boolean } {",
		"  spawn('claude', n);",
		"  return { ok: true };",
		"}",
		"launchN();",
		"let s = ['-p', '--effort', 'high'];",
		"launchS();",
		"s = ['-p', '--effort', 'low'];",
		"function launchS(): 'a' | 'b' {",
		"  spawn('claude', s);",
		"  return 'a';",
		"}",
		"let t = ['-p', '--effort', 'high'];",
		"launchT();",
		"t = ['-p', '--effort', 'low'];",
		"function launchT(): `v${number}` | { a: 1 } {",
		"  spawn('claude', t);",
		"  return 'v1';",
		"}",
		"let u = ['-p', '--effort', 'high'];",
		"запуск();",
		"u = ['-p', '--effort', 'low'];",
		"function запуск(): void {",
		"  spawn('claude', u);",
		"}",
		"declare namespace api {",
		"  function first(): void",
		"  function second(): string",
		"}",
		"let q = ['-p', '--effort', 'high'];",
		"ping(0);",
		"q = ['-p', '--effort', 'low'];",
		"function ping(k: number): void {",
		"  spawn('claude', q);",
		"  if (k < 2) pong(k + 1);",
		"}",
		"function pong(k: number): void {",
		"  spawn('claude', q);",
		"  ping(k + 1);",
		"}",
		"",
	}, "\n"))
	assert.Equal(t, []int{45}, rulestest.ViolationLines(NewEffortBelowHighRule().AnalyzeFile(ts)))

	// the walk kept for b passes g, which holds no declaration, so a is
	// read as called early through g too
	scoped := rulestest.TextFile(t, "src/scoped.ts", strings.Join([]string{
		"import { spawn } from 'node:child_process';",
		"let a = ['-p', '--effort', 'high'];",
		"g();",
		"a = ['-p', '--effort', 'low'];",
		"function g(): void { h(); }",
		"let b = ['-p', '--effort', 'high'];",
		"b = ['-p', '--effort', 'low'];",
		"function h(): void {",
		"  spawn('claude', b);",
		"  spawn('claude', a);",
		"}",
		"",
	}, "\n"))
	assert.Empty(t, NewEffortBelowHighRule().AnalyzeFile(scoped))

	// The CPU time of the walk grows with the file, not with its square:
	// see assertEffortBelowHighLinearGrowth.
	const n = 200
	assertEffortBelowHighLinearGrowth(t, "chain", n/2, func(size int) string {
		var src strings.Builder
		src.WriteString("import { spawn } from 'node:child_process';\nlet flags = ['-p', '--effort', 'high'];\nflags = ['-p', '--effort', 'low'];\nfunction f0(): void {\n")
		for range size {
			src.WriteString("  spawn('claude', flags);\n")
		}
		src.WriteString("}\n")
		for i := 1; i <= size; i++ {
			fmt.Fprintf(&src, "function f%d(): void { f%d(); }\n", i, i-1)
		}
		fmt.Fprintf(&src, "f%d();\n", size)
		return src.String()
	}, nil)

	assertEffortBelowHighLinearGrowth(t, "arrays", n/2, func(size int) string {
		var src strings.Builder
		src.WriteString("import { spawn } from 'node:child_process';\n")
		for i := range size {
			fmt.Fprintf(&src, "let a%d = ['-p', '--effort', 'high'];\na%d = ['-p', '--effort', 'low'];\n", i, i)
		}
		src.WriteString("function f0(): void {\n")
		for i := range size {
			fmt.Fprintf(&src, "  spawn('claude', a%d);\n", i)
		}
		src.WriteString("}\n")
		for i := 1; i <= size; i++ {
			fmt.Fprintf(&src, "function f%d(): void { f%d(); }\n", i, i-1)
		}
		fmt.Fprintf(&src, "f%d();\n", size)
		return src.String()
	}, nil)

	assertEffortBelowHighLinearGrowth(t, "signatures", n, func(size int) string {
		var src strings.Builder
		src.WriteString("import { spawn } from 'node:child_process';\nconst flags = ['-p', '--effort', 'low'];\nspawn('claude', flags);\ndeclare namespace api {\n")
		for i := range size {
			fmt.Fprintf(&src, "  function s%d(): void\n", i)
		}
		src.WriteString("}\n")
		return src.String()
	}, nil)

	for _, chainFirst := range []bool{true, false} {
		name := "blocks-chain-last"
		if chainFirst {
			name = "blocks-chain-first"
		}
		assertEffortBelowHighLinearGrowth(t, name, n/4, func(size int) string {
			var src strings.Builder
			src.WriteString("import { spawn } from 'node:child_process';\n")
			block := func() {
				for i := range size {
					fmt.Fprintf(&src, "{ let a%d = ['-p', '--effort', 'high']; a%d = ['-p', '--effort', 'low']; function x(): void { spawn('claude', a%d); } }\n", i, i, i)
				}
			}
			chain := func() {
				src.WriteString("function c1(): void { x(); }\n")
				for i := 2; i <= size; i++ {
					fmt.Fprintf(&src, "function c%d(): void { c%d(); }\n", i, i-1)
				}
			}
			if chainFirst {
				chain()
				block()
			} else {
				block()
				chain()
			}
			fmt.Fprintf(&src, "c%d();\n", size)
			return src.String()
		}, nil)
	}

	shortScopes := func(size int) string {
		var src strings.Builder
		src.WriteString("import { spawn } from 'node:child_process';\n")
		for i := range size {
			fmt.Fprintf(&src, "{ let a%d = ['-p', '--effort', 'high']; a%d = ['-p', '--effort', 'low']; function x%d(): void { spawn('claude', a%d); } x%d(); }\n", i, i, i, i, i)
		}
		return src.String()
	}
	assertEffortBelowHighLinearGrowth(t, "short-scopes", n/4, shortScopes, func(size int) int { return size })
	// more findings than jsArgvMaxSteps: a budget shared without the length
	// of the file loses some
	const k = jsArgvMaxSteps + 400
	assert.Len(t, NewEffortBelowHighRule().AnalyzeFile(rulestest.TextFile(t, "src/short.ts", shortScopes(k))), k)
}

// effortGrowthScale and effortGrowthLimit: a walk linear in the file costs
// 16 times as much for 16 times the file, a quadratic one 256 times; the
// limit leaves three times the linear growth.
const effortGrowthScale, effortGrowthLimit = 16, 48

// assertEffortBelowHighLinearGrowth checks that the rule's CPU time grows
// linearly from n to effortGrowthScale*n and, when findings is set, that it
// reports findings(size) at each size: a walk cut short is fast too.
func assertEffortBelowHighLinearGrowth(t *testing.T, name string, n int, source func(int) string, findings func(int) int) {
	t.Helper()
	files := map[int]*core.FileContext{}
	for _, size := range []int{n, effortGrowthScale * n} {
		files[size] = rulestest.TextFile(t, fmt.Sprintf("src/scale%d.ts", size), source(size))
	}
	growth := rulestest.GrowthAtScale(t, func(size int) {
		got := NewEffortBelowHighRule().AnalyzeFile(files[size])
		if findings != nil {
			assert.Len(t, got, findings(size), "%s: findings at %d", name, size)
		}
	}, n, effortGrowthScale)
	t.Logf("%s: n=%d, %dn took %.1fx (limit %d)", name, n, effortGrowthScale, growth, effortGrowthLimit)
	assert.LessOrEqual(t, growth, float64(effortGrowthLimit), "%s scaled superlinearly", name)
}
