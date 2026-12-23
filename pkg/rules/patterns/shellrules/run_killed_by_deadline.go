package shellrules

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiseeq/akit/v2/shellcmd"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// runDeadlineRule reports a deadline that kills tests, a build or a deploy:
// the work done by then is lost, and a run slowed by a busy machine fails.
// AnalyzeFile reads shell text, the typed check the contexts of Go code.
type runDeadlineRule struct{ *patternkit.TypedFuncRule }

func init() {
	rules.Register(&runDeadlineRule{&patternkit.TypedFuncRule{
		BaseRule: rules.NewBaseRule("run-killed-by-deadline", "patterns",
			"Detects a deadline on a run of tests, a build or a deploy in .graft.yaml, shell scripts and Go: go test without -timeout 0 (its default is 10 minutes), timeout N around the run, a context.WithTimeout its command gets or that stops the jobs waited for — the deadline throws away the work done and fails a run slowed by a busy machine",
			core.SeverityHigh),
		Suggestion: goDeadlineFix,
		Check:      goDeadlines,
	}})
}

// ReadsNonGoFiles lets the check flow analyze shell text alongside Go.
func (r *runDeadlineRule) ReadsNonGoFiles() {}

// ReportsOn includes Go files, shell scripts and .graft.yaml.
func (r *runDeadlineRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() || ctx.IsShellFile() || ctx.IsGraftConfig()
}

const (
	goTestDeadlineFix = "Pass -timeout 0 to go test; look into a run that takes too long instead of killing it"
	timeoutFix        = "Drop timeout; report that the run takes long and let it finish"
)

// AnalyzeFile reads a .graft.yaml file or a shell script.
func (r *runDeadlineRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	src := &patternkit.ShellSource{Ctx: ctx}
	if commands, ok := patternkit.ReadGraftCommands(ctx); ok {
		var out []*core.Violation
		for _, c := range commands {
			out = append(out, r.check(src, c.Text, c.GoFlags, c.LineAt, true)...)
		}
		return out
	}
	if !ctx.IsShellFile() {
		return nil
	}
	return r.check(src, string(ctx.Content), "", func(line int) int { return line }, !testScript.MatchString(ctx.RelPath))
}

// check reads one shell text; lineAt turns its lines into lines of the file.
func (r *runDeadlineRule) check(src *patternkit.ShellSource, text, goFlags string, lineAt func(int) int, timeouts bool) []*core.Violation {
	if !goTestText.MatchString(text) && (!timeouts || !strings.Contains(text, "timeout")) {
		return nil
	}
	calls := shellCalls(text)
	seen := make(map[int]bool)
	var out []*core.Violation
	report := func(line int, message, suggestion string) {
		if line = lineAt(line); !seen[line] {
			seen[line] = true
			out = appendReport(out, src.Report(r, line, message, suggestion))
		}
	}
	for i := range calls {
		call := &calls[i]
		if timeouts && killsRun(call, testDir.MatchString(src.Ctx.RelPath)) {
			report(call.Line, "timeout stops a run of tests, a build or a deploy, and the work done by then is lost", timeoutFix)
		}
	}
	for i := range calls {
		call := &calls[i]
		sub, args := goArgs(call)
		if sub != "test" {
			continue
		}
		if deadline := goTestDeadline(args, scriptText{text, max(call.Offset, 0)}, goFlagsAt(text, call, goFlags)); deadline != "" {
			report(call.Line, "go test runs under a deadline of "+deadline+": it kills the package with the work done, also when the machine is just busy", goTestDeadlineFix)
		}
	}
	return out
}

// shellCalls returns the calls of a shell text, none of a text that does not
// parse.
func shellCalls(text string) []shellcmd.Call {
	calls, err := shellcmd.Calls(text)
	var nested *shellcmd.NestedError
	if err != nil && !errors.As(err, &nested) {
		return nil
	}
	return calls
}

// killsRun reports timeout N around tests, a build or a deploy. Among tests,
// a script the call runs may be the one under test.
func killsRun(call *shellcmd.Call, amongTests bool) bool {
	if call.Name != "timeout" && call.Name != "gtimeout" {
		return false
	}
	args := call.Args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if slices.Contains([]string{"-k", "--kill-after", "-s", "--signal"}, args[0]) {
			args = args[1:]
		}
		args = args[min(1, len(args)):]
	}
	if len(args) < 2 || noDeadline(args[0]) {
		return false
	}
	words := make([]string, 0, len(args))
	for _, a := range args[1:] {
		if !strings.ContainsAny(a, "$`") {
			a = patternkit.QuoteShellWord(a)
		}
		words = append(words, a)
	}
	inner := shellCalls(strings.Join(words, " "))
	for i := range inner {
		if runsWork(&inner[i]) && (!amongTests || calledScript(&inner[i]) == "") {
			return true
		}
	}
	return false
}

// noDeadline reports a duration of zero, which is no deadline: 0, 0s, the
// default of an expansion ${T:-0}.
func noDeadline(value string) bool {
	value = strings.Trim(value, `"'`)
	if m := expansionDefault.FindStringSubmatch(value); m != nil {
		value = m[1]
	}
	d, err := time.ParseDuration(value)
	return err == nil && d == 0
}

var (
	expansionDefault = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}$`)
	timeoutFlag      = regexp.MustCompile(`(?:^|[\s"'(=])--?(?:test\.)?timeout(?:=|["']?\s+)["']?([^\s"')]+)`)
	expandedName     = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)
	goTestText       = regexp.MustCompile(`(?s)\bgo\b.*\btest\b`)
	goFlagsSet       = regexp.MustCompile(`(export\s+)?\bGOFLAGS=("[^"]*"|'[^']*'|\S*)`)
)

const goTestDefault = "10m, its default"

// goTestDeadline returns the deadline go test runs under, "" when there is
// none or the text does not tell.
func goTestDeadline(args []string, text scriptText, goFlags string) string {
	deadline := goTestDefault
	if m := timeoutFlag.FindAllStringSubmatch(goFlags, -1); m != nil {
		deadline = knownDeadline(m[len(m)-1][1])
	}
	for i := 0; i < len(args); i++ {
		name, value, assigned := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		switch {
		case !strings.HasPrefix(args[i], "-"):
			for _, v := range text.values(args[i]) {
				if m := timeoutFlag.FindAllStringSubmatch(v, -1); m != nil {
					deadline = knownDeadline(m[len(m)-1][1])
				}
			}
		case name == "args":
			return deadline
		case name == "c" && value != "false":
			return "" // it builds the test binary and runs no test
		case name == "timeout" || name == "test.timeout":
			if !assigned && i+1 < len(args) {
				i++
				value = args[i]
			}
			if values := text.values(value); len(values) > 0 {
				value = values[len(values)-1]
			}
			deadline = knownDeadline(value)
		}
	}
	return deadline
}

// knownDeadline returns a -timeout value, "" for none and for a value that
// is not in the text.
func knownDeadline(value string) string {
	if d, err := time.ParseDuration(strings.Trim(value, `"'`)); err == nil && d > 0 {
		return value
	}
	return ""
}

// scriptText is a script up to a call in it.
type scriptText struct {
	text string
	call int
}

// values returns what the script puts in the variables of a word before the
// call - after it when only there (a function above the assignment) - or the
// default the word itself gives.
func (s scriptText) values(word string) []string {
	if m := expansionDefault.FindStringSubmatch(strings.Trim(word, `"`)); m != nil {
		return m[1:]
	}
	var out []string
	for _, name := range expandedName.FindAllStringSubmatch(word, -1) {
		set := regexp.MustCompile(`(?m)\b` + name[1] + `\+?=(\([^)]*\)|"[^"]*"|'[^']*'|\S*)`)
		values := set.FindAllStringSubmatch(s.text[:min(s.call, len(s.text))], -1)
		if values == nil {
			values = set.FindAllStringSubmatch(s.text, -1)
		}
		for _, value := range values {
			out = append(out, value[1])
		}
	}
	return out
}

// goFlagsAt returns the GOFLAGS of a call: set before it on its line, or
// exported above it; those of the task otherwise.
func goFlagsAt(text string, call *shellcmd.Call, task string) string {
	if call.Offset < 0 || call.Offset > len(text) {
		return task
	}
	flags := task
	for _, m := range goFlagsSet.FindAllStringSubmatchIndex(text[:call.Offset], -1) {
		sameLine := !strings.Contains(text[m[1]:call.Offset], "\n")
		if m[2] >= 0 || sameLine {
			flags = strings.Trim(text[m[4]:m[5]], `"'`)
		}
	}
	return flags
}
