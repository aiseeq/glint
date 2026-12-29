package shellrules

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"

	"github.com/aiseeq/akit/v2/shellcmd"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// runDeadlineRule reports a deadline that kills tests, a build, a deploy or
// other long work: what is done by then is lost, and a run slowed by a busy
// machine fails.
type runDeadlineRule struct{ *rules.BaseRule }

func init() {
	rules.Register(&runDeadlineRule{rules.NewBaseRule("run-killed-by-deadline", "patterns",
		"Detects a deadline on a run of tests, a build or a deploy in .graft.yaml, shell scripts and systemd units: go test without -timeout 0 (its default is 10 minutes), timeout N around the run, timeout of 10 minutes or longer around any script, and a start timeout of 30 minutes or longer in a oneshot systemd unit — the deadline throws away the work done and fails a run slowed by a busy machine",
		core.SeverityHigh)})
}

const (
	goTestDeadlineFix = "Pass -timeout 0 to go test; look into a run that takes too long instead of killing it"
	// longScriptDeadline is the length from which a script under timeout is a
	// run of work and not one command or request.
	longScriptDeadline = 10 * time.Minute

	timeoutFix = "Drop timeout; report that the run takes long and let it finish"
)

// AnalyzeFile reads a .graft.yaml file, a shell script or a systemd unit.
func (r *runDeadlineRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if ctx.IsSystemdService() || ctx.IsSystemdServiceDropIn() {
		return r.checkUnit(ctx)
	}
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
	if timeouts {
		amongTests := testDir.MatchString(src.Ctx.RelPath)
		var found [][]string // the arguments of the calls found in variables
		for _, command := range assignedCommands(text, calls) {
			for i := range command.calls {
				call := &command.calls[i]
				if message := killedRun(call, amongTests); message != "" {
					found = append(found, call.Args)
					report(command.line+call.Line-1, message, timeoutFix)
				}
			}
		}
		for i := range calls {
			call := &calls[i]
			// ssh host "$cmd" is found where the text is assigned; the script
			// may have added arguments to it since.
			if call.Offset < 0 && slices.ContainsFunc(found, func(args []string) bool {
				return len(args) <= len(call.Args) && slices.Equal(args, call.Args[:len(args)])
			}) {
				continue
			}
			if message := killedRun(call, amongTests); message != "" {
				report(call.Line, message, timeoutFix)
			}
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

// assignedCommand is a command text a script keeps in a variable, to run it
// later or on another host.
type assignedCommand struct {
	calls []shellcmd.Call
	line  int
}

// assignedCommands returns the texts with a timeout in them that the script
// assigns in quotes: cmd+=" timeout 1200 tools/trace.sh $port". Such a text
// may be a part of a command; one that does not parse alone is passed over, as
// is one that no call but a printing one gets: the text of a help.
func assignedCommands(text string, calls []shellcmd.Call) []assignedCommand {
	if !assignedTimeout.MatchString(text) {
		return nil
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(text), "")
	if err != nil {
		return nil // expected for a text outside the bash grammar
	}
	var out []assignedCommand
	syntax.Walk(file, func(node syntax.Node) bool {
		assign, ok := node.(*syntax.Assign)
		if !ok || assign.Name == nil || assign.Value == nil || len(assign.Value.Parts) != 1 {
			return true
		}
		quoted := assign.Value.Parts[0]
		start, end := int(quoted.Pos().Offset())+1, int(quoted.End().Offset())-1
		var command string
		switch quoted := quoted.(type) {
		case *syntax.SglQuoted:
			if quoted.Dollar {
				return true
			}
			command = quoted.Value
		case *syntax.DblQuoted:
			if quoted.Dollar {
				return true
			}
			command = quotedEscape.ReplaceAllString(text[start:end], "$1")
		default:
			return true
		}
		if strings.Contains(command, "timeout") && runsVariable(calls, assign.Name.Value) {
			out = append(out, assignedCommand{shellCalls(command), int(quoted.Pos().Line())})
		}
		return true
	})
	return out
}

// runsVariable reports a call that gets the value of a variable and does not
// just print or test it.
func runsVariable(calls []shellcmd.Call, name string) bool {
	for i := range calls {
		if printingCommand.MatchString(calls[i].Name) {
			continue
		}
		for _, m := range expandedName.FindAllStringSubmatch(calls[i].Raw, -1) {
			if m[1] == name {
				return true
			}
		}
	}
	return false
}

// killedRun returns what timeout N around a call stops: tests, a build or a
// deploy at any length, any other script at a long one; "" for no run. Among
// tests, a script the call runs may be the one under test.
func killedRun(call *shellcmd.Call, amongTests bool) string {
	if call.Name != "timeout" && call.Name != "gtimeout" {
		return ""
	}
	// The options are read here and not by shellcmd.Unwrap: it gives the command
	// behind timeout but not the duration, and a duration of zero is no deadline.
	args := call.Args
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if slices.Contains([]string{"-k", "--kill-after", "-s", "--signal"}, args[0]) {
			args = args[1:]
		}
		args = args[min(1, len(args)):]
	}
	if len(args) < 2 {
		return ""
	}
	deadline, err := timeoutLength(args[0])
	if err == nil && deadline == 0 {
		return ""
	}
	// A length the text does not tell is still a deadline, of zero below: it
	// stops tests, a build or a deploy and is not known to be a long one.
	words := make([]string, 0, len(args))
	for _, a := range args[1:] {
		// A word with an expansion comes as it is written, the script of
		// bash -c '... "$@"' without its quotes.
		if !strings.ContainsAny(a, "$`") || !isShellWord(a) {
			a = patternkit.QuoteShellWord(a)
		}
		words = append(words, a)
	}
	inner := shellCalls(strings.Join(words, " "))
	for i := range inner {
		script := calledScript(&inner[i])
		if amongTests && script != "" {
			continue
		}
		if runsWork(&inner[i]) {
			return "timeout stops a run of tests, a build or a deploy, and the work done by then is lost"
		}
		if script != "" && deadline >= longScriptDeadline && !lookScript.MatchString(path.Base(script)) {
			return "timeout of " + deadline.String() + " stops the script " + path.Base(script) + ": a deadline this long covers a run of work, and what is done by then is lost"
		}
	}
	return ""
}

// isShellWord reports a text that bash reads as one word.
func isShellWord(text string) bool {
	file, err := syntax.NewParser().Parse(strings.NewReader(text), "")
	if err != nil || len(file.Stmts) != 1 {
		return false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	return ok && len(call.Assigns) == 0 && len(call.Args) == 1
}

// timeoutLength reads the duration of timeout: a number with s, m, h or d, in
// the word itself or as the default of its expansion (${T:-20m}). Zero is no
// deadline. An error means that the word does not tell: which value a variable
// has at the call depends on the branches the script takes.
func timeoutLength(word string) (time.Duration, error) {
	word = strings.Trim(word, `"'`)
	if m := expansionDefault.FindStringSubmatch(word); m != nil {
		word = m[1]
	}
	m := timeoutNumber.FindStringSubmatch(word)
	if m == nil {
		return 0, fmt.Errorf("%q is no duration of timeout", word)
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, fmt.Errorf("read the duration of timeout: %w", err)
	}
	return time.Duration(n * float64(unitLengths[m[2]])), nil
}

var (
	expansionDefault = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}$`)
	timeoutFlag      = regexp.MustCompile(`(?:^|[\s"'(=])--?(?:test\.)?timeout(?:=|["']?\s+)["']?([^\s"')]+)`)
	expandedName     = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)
	goTestText       = regexp.MustCompile(`(?s)\bgo\b.*\btest\b`)
	timeoutNumber    = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)([smhd]?)$`)
	assignedTimeout  = regexp.MustCompile(`(?s)=["'].*\btimeout\b`)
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
