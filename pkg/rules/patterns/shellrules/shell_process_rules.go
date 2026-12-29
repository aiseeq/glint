package shellrules

import (
	"go/ast"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aiseeq/akit/v2/shellcmd"
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"mvdan.cc/sh/v3/syntax"
)

func init() {
	rules.Register(newShellRule("shell-file-name-from-time-of-day",
		"Detects a file name built from $(date) with the time of day only (%H%M%S, no date, no $$), or a name stamp taken twice for files that belong together — parallel runs collide, and two stamps of one run differ by a second",
		core.SeverityMedium, checkTimeOfDayNames))
	rules.Register(newShellPgrepRule())
	rules.Register(newShellRule("shell-background-job-without-trap",
		"Detects a background job the script kills only at the end of its normal path, with no trap — an error, a timeout or Ctrl-C leaves the job running",
		core.SeverityMedium, checkBackgroundWithoutTrap))
	rules.Register(newShellRule("shell-trap-in-loop",
		"Detects trap ... EXIT set inside a loop — each iteration replaces the trap of the previous one, and only the last cleanup runs",
		core.SeverityMedium, checkTrapInLoop))
	rules.Register(newShellRule("shell-trap-removes-results",
		"Detects trap 'rm -rf \"$dir\"' EXIT while the results are copied out of $dir only at the end of the normal path, after an exit on failure — the log of a failed run is removed with the directory",
		core.SeverityMedium, checkTrapRemovesResults))
	rules.Register(newShellRule("shell-lock-inherited-by-background",
		"Detects flock without -o (or a lock descriptor left open) in a script that starts a background job — the job inherits the lock and holds it after the script is done",
		core.SeverityMedium, checkLockInherited))
	rules.Register(newShellRule("shell-self-relaunch-outside-lock",
		"Detects a script serialized with flock that restarts itself in the background — the background run goes on without the lock while the next caller takes it",
		core.SeverityMedium, checkSelfRelaunch))
	rules.Register(newShellRule("shell-lock-failure-ignored",
		"Detects flock (or a function taking it) followed by || true — after the timeout the script goes on without the lock as if it held it",
		core.SeverityHigh, checkLockFailureIgnored))
	rules.Register(newShellRule("shell-shared-worktree-without-lock",
		"Detects git checkout -B, rebase, reset --hard or branch -D in a fixed directory taken from an environment default, with no lock — two runs rewrite the same worktree under each other",
		core.SeverityMedium, checkSharedWorktree))
	rules.Register(newShellRule("shell-cmdline-pattern-with-space",
		"Detects grep for a pattern with a space in /proc/<pid>/cmdline — the arguments there are separated by NUL, so the pattern never matches",
		core.SeverityHigh, checkCmdlineSpace))
	rules.Register(newShellRule("shell-poll-loop-relaunches",
		"Detects a polling loop that starts a process whenever a check does not see it yet, with no counter or time limiting the starts — a slow start is answered with another copy every iteration",
		core.SeverityMedium, checkPollRelaunches))
	rules.Register(newShellRule("shell-fixed-sleep-after-start",
		"Detects a fixed sleep of seconds right after starting a process, a container or a service — a slow start breaks the next step, a fast one wastes the wait",
		core.SeverityLow, checkFixedSleepAfterStart))
}

var (
	workerVariable = regexp.MustCompile(`(?im)^\s*(?:local\s+|export\s+)?\w*worker\w*=|\bxargs\b[^|;]*\s-P\s*\d|(?:^|[|;&]\s*)parallel\s`)
	mktempDir      = regexp.MustCompile(`(?m)^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\(mktemp\b`)
	workerRef      = regexp.MustCompile(`(?i)\$\{?\w*worker`)
	scriptsCopy    = regexp.MustCompile(`\bscp\b[^;&|]*\s\S*\*\.sh"?\s+"?[^\s":]+:([^\s"]*)"?`)
	stagingDir     = regexp.MustCompile(`(?i)incoming|staging|\.new|tmp|\.part`)
)

// builtByWorkers reports go build -o onto a shared path in a script that runs
// as one of several workers: a worker starts a binary another one writes.
func builtByWorkers(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	code := make([]string, len(src.Lines))
	for i, l := range src.Lines {
		code[i] = patternkit.WithoutComment(l.Text)
	}
	whole := strings.Join(code, "\n")
	if !workerVariable.MatchString(whole) || strings.Contains(whole, "flock") {
		return nil
	}
	perRun := map[string]bool{}
	for _, m := range mktempDir.FindAllStringSubmatch(whole, -1) {
		perRun[m[1]] = true
	}
	var out []*core.Violation
	for _, l := range src.Lines {
		m := goBuildOutput.FindStringSubmatchIndex(l.Text)
		if m == nil {
			continue
		}
		target := l.Text[m[2]:m[3]]
		if stagingPath.MatchString(target) || workerRef.MatchString(target) || perRun[rootVariable(target)] {
			continue
		}
		out = appendReport(out, src.Report(r, l.LineAt(m[2]),
			"Parallel workers build straight onto "+target+" — a worker starts or copies the binary while another one writes it",
			"Build to a temporary name and rename it into place (go build -o \"$out.new\" && mv -f \"$out.new\" \"$out\"), under a lock if workers share it"))
	}
	return out
}

// rootVariable returns the variable a path starts with: built of
// "$built/x/y".
func rootVariable(path string) string {
	path = strings.TrimPrefix(strings.Trim(path, `"`), "$")
	path = strings.TrimPrefix(path, "{")
	end := strings.IndexFunc(path, func(c rune) bool { return !patternkit.IsIdentChar(byte(c)) })
	if end < 0 {
		return path
	}
	return path[:end]
}

// scriptsOverRunning reports scp of *.sh straight into the directory a host
// runs them from: bash reads a script while it runs it.
func scriptsOverRunning(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	var out []*core.Violation
	for _, l := range src.Lines {
		m := scriptsCopy.FindStringSubmatchIndex(l.Text)
		if m == nil || stagingDir.MatchString(l.Text[m[2]:m[3]]) {
			continue
		}
		out = appendReport(out, src.Report(r, l.LineAt(m[0]),
			"Scripts are copied over the copies the host runs — bash reads a script while it runs it, and a running one reads a half-written file",
			"Copy into a staging directory and rename each file into place on the host (mv is atomic on one filesystem)"))
	}
	return out
}

var (
	dateStamp  = regexp.MustCompile(`\$\(date\s+['"]?\+([^)'"]+)['"]?\)`)
	stampVar   = regexp.MustCompile(`^(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\(date\s+['"]?\+([^)'"]+)['"]?\)$`)
	pathValue  = regexp.MustCompile(`^(?:local\s+)?[A-Za-z_][A-Za-z0-9_]*=("(.*)"|[^"\s]*)$`)
	uniquePart = regexp.MustCompile(`\$\$|\$\{?RANDOM|\$\{?BASHPID|mktemp|%N`)
	timeToken  = regexp.MustCompile(`%[HMSTRIlkp]`)
	dateToken  = regexp.MustCompile(`%[YymdFDjseBbhCGgVUWu]`)
)

// timeOfDayOnly reports a date format with a time and no date.
func timeOfDayOnly(format string) bool {
	return timeToken.MatchString(format) && !dateToken.MatchString(format) && !strings.Contains(format, "%N")
}

// checkTimeOfDayNames reports file names stamped with the time of day only,
// and a stamp taken twice for names of one run.
func checkTimeOfDayNames(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	stamps := map[string]bool{}
	taken := map[string]int{}
	reported := map[int]bool{}
	var out []*core.Violation
	report := func(line int, message string) {
		if reported[line] {
			return
		}
		reported[line] = true
		out = appendReport(out, src.Report(r, line, message,
			"Take the stamp once per run and make it unique: ts=$(date +%Y%m%d-%H%M%S)-$$, and build every name of the run from it"))
	}
	for _, l := range src.Lines {
		text := patternkit.WithoutComment(strings.TrimSpace(l.Text))
		if m := stampVar.FindStringSubmatch(text); m != nil {
			stamps[m[1]] = timeOfDayOnly(m[2])
			continue
		}
		m := pathValue.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		// The value inside its quotes, which may hold "$(f "$x")".
		if strings.HasPrefix(m[1], `"`) {
			m[1] = m[2]
		}
		if !looksLikePath(m[1]) {
			continue
		}
		unique := uniquePart.MatchString(m[1])
		for _, d := range dateStamp.FindAllStringSubmatch(m[1], -1) {
			taken[d[1]]++
			if taken[d[1]] > 1 {
				report(l.LineAt(0), "The name stamp is taken again here — the files of one run get stamps a second apart and no longer match by it")
			}
			if timeOfDayOnly(d[1]) && !unique {
				report(l.LineAt(0), "The file name is unique only by the time of day — parallel runs within one second (or runs on two days) get the same name")
			}
		}
		// The stamp named is the first one in the name: one line gives
		// one finding, and the stamps are a map.
		first, at := "", len(m[1])
		for name, timeOnly := range stamps {
			if !timeOnly || unique {
				continue
			}
			if loc := regexp.MustCompile(`\$\{?` + name + `\b`).FindStringIndex(m[1]); loc != nil && (loc[0] < at || loc[0] == at && name < first) {
				first, at = name, loc[0]
			}
		}
		if first != "" {
			report(l.LineAt(0), "The file name is unique only by the time of day ($"+first+") — parallel runs within one second (or runs on two days) get the same name")
		}
	}
	return out
}

// looksLikePath reports a value with a directory or an extension.
func looksLikePath(value string) bool {
	return strings.Contains(value, "/") || regexp.MustCompile(`\.[A-Za-z][A-Za-z0-9]{1,9}$`).MatchString(value)
}

var (
	pgrepCommand   = regexp.MustCompile(`\b(pgrep|pkill)\s+`)
	capturedScript = regexp.MustCompile(`^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\(\s*cat\s*<<`)
)

type shellPgrepRule struct{ *shellRule }

func newShellPgrepRule() *shellPgrepRule {
	return &shellPgrepRule{newShellRule("shell-pgrep-matches-own-wrapper",
		"Detects pgrep -f or pkill -f whose literal pattern matches its shell wrapper or the script running it",
		core.SeverityMedium, checkPgrepOwnWrapper)}
}

func (r *shellPgrepRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() || ctx.IsShellFile() || ctx.IsMakefile()
}

// ReadsNonGoFiles: shell scripts and Makefiles go through AnalyzeFile, Go files
// through AnalyzeGoProject.
func (r *shellPgrepRule) ReadsNonGoFiles() {}

func (r *shellPgrepRule) RequiresSSA() bool { return false }

var inDoubleQuotes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`")

func (r *shellPgrepRule) AnalyzeGoProject(project *core.GoProjectContext) ([]*core.Violation, error) {
	var out []*core.Violation
	for _, file := range project.Files {
		if file.GoAST == nil || file.IsTestFile() {
			continue
		}
		ast.Inspect(file.GoAST, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Command" || len(call.Args) < 3 {
				return true
			}
			binary, ok := helpers.StringLiteral(call.Args[0])
			binary = filepath.Base(binary)
			if !ok || binary != "sh" && binary != "bash" {
				return true
			}
			args := make([]string, len(call.Args)-1)
			for i, arg := range call.Args[1:] {
				args[i], _ = helpers.StringLiteral(arg) // "" for a word known at run time
			}
			source, _, body := shellcmd.ShellScript(binary, args)
			if source != shellcmd.ScriptText {
				return true
			}
			// Escaped, a $( ... ) of the script is run by the shell of the script.
			wrapped := `bash -c "` + inDoubleQuotes.Replace(body) + `"`
			ctx := core.NewFileContext(filepath.Join(project.ProjectRoot, "exec-wrapper.sh"), project.ProjectRoot, []byte(wrapped), nil)
			src, ok := patternkit.ReadShell(ctx)
			if !ok {
				return true
			}
			if found := checkPgrepOwnWrapper(r.shellRule, src); len(found) > 0 {
				v := found[0]
				v.File = file.RelPath
				v.Line = file.GoFileSet.Position(call.Pos()).Line
				v.Code = strings.TrimSpace(file.GetLine(v.Line))
				out = append(out, v)
			}
			return true
		})
	}
	return out, nil
}

// checkPgrepOwnWrapper reports pgrep -f inside a quoted script run by
// another shell: a quoted string on one line, a quoted script of bash -c,
// sh -c or ssh spanning lines, or a heredoc captured into a variable that is
// passed to one of them.
func checkPgrepOwnWrapper(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	var out []*core.Violation
	reported := map[int]bool{}
	// A make recipe runs under make, not as a script of its own.
	script := ""
	if !src.Make {
		script = src.Ctx.RelPath
	}
	report := func(line int, self bool, command string) {
		if reported[line] {
			return
		}
		reported[line] = true
		message := "A process command with -f runs inside a script passed to another shell, whose command line carries the same pattern — the wrapper matches too"
		suggestion := "Use a pidfile, match the process name exactly (pkill -x), or change one pattern character to a class ([w]orker-loop)"
		if self {
			// A class does not help here: the script's command line holds
			// the name itself, not the pattern, and the class matches it.
			message = "The -f pattern matches the command line of this script (bash " + filepath.Base(script) + ") — the process command also matches the script and its $( ) subshell"
			suggestion = "Leave out the ancestors of pgrep (pgrep -Af), or match the process name exactly (pgrep -x)"
			if command == "pkill" {
				suggestion = "Use a pidfile or match the intended process name exactly (pkill -x)"
			}
		}
		out = appendReport(out, src.Report(r, line, message, suggestion))
	}
	heredoc := heredocBodies(src.Ctx.Lines)
	for _, l := range src.Lines {
		if heredoc[l.LineAt(0)] {
			continue
		}
		var spans []quotedSpan
		for _, loc := range pgrepCommand.FindAllStringSubmatchIndex(l.Text, -1) {
			if inComment(l.Text, loc[0]) {
				continue
			}
			if spans == nil {
				spans = quotedSpans(l.Text)
			}
			runs, wrapped, open, end := pgrepRuns(l.Text, spans, loc[0])
			if !runs {
				continue
			}
			command := l.Text[loc[2]:loc[3]]
			pattern := selfFindingPattern(l.Text[open:end], loc[0]-open)
			// The script's own command line comes first: inside bash -c the
			// script still matches, and a class would cure only the wrapper.
			if namesScript(pattern, script) {
				report(l.LineAt(loc[0]), true, command)
			} else if wrapped && findsWrapper(pattern) {
				report(l.LineAt(loc[0]), false, command)
			}
		}
	}
	if src.Make {
		return out
	}
	text, starts := blankedScript(src.Ctx.Lines)
	for _, sp := range quotedSpans(text) {
		body := text[sp.open:sp.close]
		if !strings.Contains(body, "\n") || !runsScript(text, sp.open) {
			continue
		}
		for _, loc := range pgrepCommand.FindAllStringSubmatchIndex(body, -1) {
			if substitutes(body[:loc[0]]) {
				continue
			}
			if findsWrapper(selfFindingPattern(body[1:], loc[0]-1)) {
				report(lineOf(starts, sp.open+loc[0]), false, body[loc[2]:loc[3]])
			}
		}
	}
	for _, line := range wrappedHeredocPgreps(src.Ctx.Lines, text) {
		report(line, false, "")
	}
	return out
}

// wrappedHeredocPgreps returns the lines of the heredocs captured into a
// variable and passed to bash -c or ssh whose pgrep finds that wrapper.
func wrappedHeredocPgreps(lines []string, text string) []int {
	var out []int
	for _, h := range capturedHeredocs(lines) {
		if !regexp.MustCompile(`(?:\s-c|\bssh\b[^\n]*)\s+"\$\{?` + h.name + `\}?"`).MatchString(text) {
			continue
		}
		script := strings.Join(lines[h.first:h.last], "\n")
		for _, loc := range pgrepCommand.FindAllStringIndex(script, -1) {
			if findsWrapper(selfFindingPattern(script, loc[0])) {
				out = append(out, h.first+1+strings.Count(script[:loc[0]], "\n"))
			}
		}
	}
	return out
}

// pgrepRuns tells whether the pgrep at an offset of a line is a command, not
// a word of a message, and whether the shell that runs it was given the text
// as its script (bash -c '...', ssh host '...'): only then does a command line
// carry the pattern. The script runs what stands outside quotes, in a $( ) of
// a double-quoted string, in trap and in eval. The string the command stands
// in goes from start to end.
func pgrepRuns(text string, spans []quotedSpan, offset int) (runs, wrapped bool, start, end int) {
	runs, end = true, len(text)
	for _, sp := range spans {
		if sp.open >= offset || offset >= sp.close || substitutes(text[sp.open:offset]) {
			continue
		}
		if runsScript(text, sp.open) {
			return true, true, sp.open + 1, sp.close
		}
		command := invokedCommand(text[:sp.open])
		runs, start, end = command == "trap" || command == "eval", sp.open+1, sp.close
	}
	return runs, false, start, end
}

// substitutes reports a text that starts with a double quote and ends inside
// a $( ) or a backtick of that string: the shell that reads the string runs
// the command, before the string becomes a script. An escaped \$( is left to
// the script.
func substitutes(text string) bool {
	if text[0] != '"' {
		return false
	}
	backtick := false
	for i := 1; i < len(text); i++ {
		switch {
		case text[i] == '\\':
			i++
		case text[i] == '`':
			backtick = !backtick
		case strings.HasPrefix(text[i:], "$("):
			end := substitutionEnd(text, i+2)
			if end < 0 {
				return true
			}
			i = end
		}
	}
	return backtick
}

// inComment reports an offset inside a comment of its line.
func inComment(text string, offset int) bool {
	head := text[:offset] + "x"
	return len(patternkit.WithoutComment(head)) < len(head)
}

// findsWrapper reports a pattern of pgrep -f that matches the command line of
// a wrapper carrying it: no [x] class and no ^ anchor.
func findsWrapper(pattern string) bool {
	return pattern != "" && !strings.ContainsAny(pattern, "[$`") && !strings.HasPrefix(pattern, "^")
}

// namesScript reports a pattern of pgrep -f that matches a command line the
// script at rel runs with: the interpreter of its shebang or of the caller
// followed by the path it is started by. pgrep takes an extended POSIX regular
// expression; a pattern RE2 does not compile (a back reference, or one pgrep
// rejects as well) matches nothing here, and the rule says nothing about a
// pattern it cannot read.
func namesScript(pattern, rel string) bool {
	if pattern == "" || strings.ContainsAny(pattern, "$`") || rel == "" {
		return false
	}
	base := filepath.Base(rel)
	var lines []string
	for _, shell := range []string{"bash", "sh", "/bin/bash", "/bin/sh", "/usr/bin/bash"} {
		for _, path := range []string{base, "./" + base, rel} {
			lines = append(lines, shell+" "+path)
		}
	}
	re, err := regexp.Compile(pattern)
	if err != nil || !slices.ContainsFunc(lines, re.MatchString) {
		return false
	}
	return true
}

// selfFindingPattern returns the pattern of the pgrep or pkill at an offset of
// a script when it reads whole command lines and may find the shell that runs
// it. It is "" for other calls: without -f, with -A, which leaves out the
// ancestors, and with -v, which returns what does not match.
func selfFindingPattern(script string, offset int) string {
	call, ok := commandAt(script, offset)
	if !ok {
		return ""
	}
	pgrep := shellcmd.ParsePgrep(call.Name, call.Args)
	if pgrep.Pattern == len(call.Args) || !pgrep.Full || pgrep.IgnoreAncestors || pgrep.Inverse {
		return ""
	}
	return call.Args[pgrep.Pattern]
}

// commandAt returns the command whose name stands at an offset of a script,
// false for a name in a comment or in the text of a printing command.
func commandAt(script string, offset int) (shellcmd.Call, bool) {
	calls, err := shellcmd.Calls(script)
	if err != nil { //nolint:silent-error-handling // a line such as "if pgrep -f x; then" does not parse alone, its command does
		return firstCommand(script[offset:])
	}
	around := ""
	for i := range calls {
		call := &calls[i]
		if call.Offset < 0 || call.Offset > offset || offset >= call.Offset+len(call.Raw) {
			continue
		}
		if !strings.ContainsAny(script[call.Offset:offset], " \t\n") {
			return *call, true // its name may begin with a directory
		}
		around = call.Name
	}
	if around == "" || printingCommand.MatchString(around) {
		return shellcmd.Call{}, false
	}
	return firstCommand(script[offset:]) // in a text the call around may run
}

// firstCommand reads the command text starts with. The text may go on with
// what does not parse alone: the ) of a $( ) around the command, or "; then".
// A command inside a double-quoted text ends with it at the latest and has its
// expansions escaped: ssh host "pkill -u \$(id -u) x".
func firstCommand(text string) (shellcmd.Call, bool) {
	call, ok := leadingCall(text)
	if !ok {
		return leadingCall(doubleQuotedText(text))
	}
	return call, ok
}

// doubleQuotedText reads the text up to the quote that closes it as the shell
// hands it over, without the escapes.
func doubleQuotedText(text string) string {
	var out strings.Builder
	for i := 0; i < len(text) && text[i] != '"'; i++ {
		if text[i] == '\\' && i+1 < len(text) && strings.IndexByte("$`\"\\", text[i+1]) >= 0 {
			i++
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

func leadingCall(text string) (shellcmd.Call, bool) {
	if end := substitutionEnd(text, 0); end >= 0 {
		text = text[:end]
	}
	calls := shellCalls(patternkit.Segments(text)[0].Text)
	if len(calls) == 0 || calls[0].Offset != 0 {
		return shellcmd.Call{}, false
	}
	return calls[0], true
}

// userShell is su or runuser before the script of its -c.
var userShell = regexp.MustCompile(`\b(?:su|runuser)\s[^;|&]*-\w*c\s+$`)

// groupStart is what opens a group before its first command: stop() {,
// function stop {, case ... in, a pattern of it, ( and {.
var groupStart = regexp.MustCompile(`^\s*(?:case\s.*?\sin\s|function\s+[^\s(]+\s*(?:\(\s*\)\s*)?[{(]|[^\s()]+\s*\(\s*\)\s*[{(]|[^\s()"'$]+\)|[({])\s*`)

// commandInGroup is invokedCommand that looks into a group still open where
// prefix ends, and past the pipes of it.
func commandInGroup(prefix string) string {
	segs := flatSegments(openCommand(prefix))
	elements := pipeElements(segs[len(segs)-1].Text)
	last := elements[len(elements)-1]
	for {
		loc := groupStart.FindStringIndex(last)
		if loc == nil {
			return commandWord(last)
		}
		last = last[loc[1]:]
	}
}

// runsScript reports a quoted string at open that is the script of bash -c,
// sh -c, su -c or a remote runner.
func runsScript(text string, open int) bool {
	prefix := text[strings.LastIndexByte(text[:open], '\n')+1 : open]
	_, local := cShellBefore(prefix)
	return local || userShell.MatchString(prefix) || remoteRunner.MatchString(path.Base(commandInGroup(prefix)))
}

// heredocCapture is a heredoc read into a variable by name=$(cat <<TAG: the
// 0-based indexes of its first body line and of its terminator.
type heredocCapture struct {
	name        string
	first, last int
}

func capturedHeredocs(lines []string) []heredocCapture {
	var out []heredocCapture
	var open *heredocCapture
	terminator := ""
	for i, line := range lines {
		if open != nil {
			if strings.TrimRight(strings.TrimSpace(line), `"')`) == terminator {
				open.last = i
				out = append(out, *open)
				open = nil
			}
			continue
		}
		m := capturedScript.FindStringSubmatch(line)
		start := helpers.ShellHeredocOpen.FindStringSubmatch(line)
		if m != nil && start != nil {
			open, terminator = &heredocCapture{name: m[1], first: i + 1}, start[1]
		}
	}
	return out
}

var (
	savedPid = regexp.MustCompile(`^(?:local\s+|declare\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$!$`)
	trapLine = regexp.MustCompile(`(?m)^\s*trap\s+.*\b(?:EXIT|INT|TERM|0)\b`)
	detached = regexp.MustCompile(`^(?:nohup|setsid|disown)\b`)
)

// checkBackgroundWithoutTrap reports a background job in a script with no
// trap, which the script kills only at the end of its normal path or leaves
// behind on an exit for failure.
func checkBackgroundWithoutTrap(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	whole := strings.Join(src.Ctx.Lines, "\n")
	// A bare wait lets every job finish on its own; wait "$pid" at the end
	// of the normal path does not stop the job on an error or Ctrl-C.
	if src.Make || trapLine.MatchString(whole) || regexp.MustCompile(`(?m)^\s*wait\s*(?:$|[;&|#])`).MatchString(whole) {
		return nil
	}
	var out []*core.Violation
	steps := src.Steps()
	for i, s := range steps {
		if s.Sep != "&" || detached.MatchString(patternkit.CommandPrefix.ReplaceAllString(s.Text, "")) {
			continue
		}
		killedLater := false
		if i+1 < len(steps) {
			if m := savedPid.FindStringSubmatch(patternkit.WithoutComment(steps[i+1].Text)); m != nil {
				killedLater = regexp.MustCompile(`\bkill\b[^;|&]*\$\{?` + m[1] + `\b`).MatchString(whole)
				// A job waited for by its pid and never killed runs to its
				// end: a fan-out of short jobs.
				if !killedLater && regexp.MustCompile(`\bwait\b[^;|&]*\$\{?`+m[1]+`\b`).MatchString(whole) {
					continue
				}
			}
		}
		failsLater := false
		for _, later := range steps[i+1:] {
			failsLater = failsLater || failExit.MatchString(later.Text) || shellReturnFailRe.MatchString(later.Text)
		}
		if !killedLater && !failsLater {
			continue
		}
		out = appendReport(out, src.Report(r, s.Line,
			"The background job is stopped only on the normal path, and nothing stops it on an error, a timeout or Ctrl-C — it is left running",
			backgroundJobTrapSuggestion))
	}
	return out
}

// backgroundJobTrapSuggestion stops the job on every way out. INT and TERM
// get their own trap that exits: a trap on them that only kills the job
// swallows the signal, and the script runs on after Ctrl-C. The exit runs the
// EXIT trap, which kills the job.
const backgroundJobTrapSuggestion = "Save its pid and kill it from an EXIT trap, and make INT and TERM exit: " +
	"pid=$!; trap 'kill \"$pid\" 2>/dev/null || true' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM"

var (
	trapExit    = regexp.MustCompile(`^trap\s+.*\b(?:EXIT|0)\b`)
	trapOptions = regexp.MustCompile(`^trap\s+-\w`)
)

const (
	trapInLoopMessage    = "trap ... EXIT inside a loop replaces the trap of the previous iteration — only the last cleanup runs"
	trapInLoopSuggestion = "Set one trap before the loop that cleans up everything the loop made (collect the paths in an array), or clean up at the end of each iteration"
)

// checkTrapInLoop reports trap ... EXIT set inside a loop. A trap set in a
// subshell the loop body opens — ( … ), $( … ), <( … ) — belongs to that
// subshell: it replaces neither the trap of the script nor the one of the
// previous iteration. The syntax tree tells the subshell; a script bash does
// not parse is read by its steps, without subshells.
func checkTrapInLoop(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	text := strings.Join(src.Ctx.Lines, "\n")
	file, err := syntax.NewParser().Parse(strings.NewReader(text), src.Ctx.Path)
	if err != nil {
		// Expected for a script outside the bash grammar (zsh, a template):
		// it is read by its steps.
		return trapInLoopSteps(r, src)
	}
	var out []*core.Violation
	var stack []syntax.Node
	reader := newTrapReader(file)
	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		// The command from its name: an assignment before it is no part of it.
		if call, ok := node.(*syntax.CallExpr); ok && trapSetsExit(reader, call) && loopShell(stack) {
			out = appendReport(out, src.Report(r, int(call.Pos().Line()), trapInLoopMessage, trapInLoopSuggestion))
		}
		stack = append(stack, node)
		return true
	})
	return out
}

// trapSetsExit reports whether the command is trap with EXIT among its
// signals, by its name in any case or by its number (00 is EXIT); SIGEXIT is no
// signal. The words of the command are read by readTrap.
func trapSetsExit(reader trapReader, call *syntax.CallExpr) bool {
	words, _ := reader.readTrap(call, "exit", "0")
	for _, w := range words.signals {
		v := wordLit(w)
		if strings.ToUpper(v) == "EXIT" {
			return true
		}
		if n, number := signalNumber(v); number && n == 0 {
			return true
		}
	}
	return false
}

// wordLit is the value of a word bash leaves as it is, or "" for one it
// expands at run time.
func wordLit(w *syntax.Word) string {
	v, _ := shellcmd.WordValue(w)
	return v
}

// bashWordText returns the word bash passes for one word of command text: its
// value without quotes and escapes, as shellcmd.WordValue reads it, or the text itself
// for a word bash expands at run time, an assignment and text that is not one
// word.
func bashWordText(raw string) string {
	if !strings.ContainsAny(raw, `"'\$`) {
		return raw // nothing for bash to unquote or expand
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(raw), "")
	if err != nil {
		// Expected for text outside the bash grammar (a template, an
		// unclosed quote): it is passed on as it is written.
		return raw
	}
	if len(file.Stmts) != 1 {
		return raw
	}
	call, isCall := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !isCall || len(call.Assigns) != 0 || len(call.Args) != 1 {
		return raw
	}
	if value, literal := shellcmd.WordValue(call.Args[0]); literal {
		return value
	}
	return raw
}

// unescapeLit drops the backslashes of an unquoted word: \trap is trap.
func unescapeLit(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// loopShell reports whether the innermost of the enclosing nodes that is a
// loop or a subshell is a loop: the trap runs in the shell the loop repeats.
// An element of a pipeline, a background job and a coprocess run in a
// subshell of their own, as ( … ) and $( … ) do.
func loopShell(stack []syntax.Node) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i].(type) {
		case *syntax.ForClause, *syntax.WhileClause:
			return true
		}
		if startsShell(stack[i]) {
			return false
		}
	}
	return false
}

// ownShell returns the innermost of the enclosing nodes that runs in a shell of
// its own, nil when it is the script's.
func ownShell(stack []syntax.Node) syntax.Node {
	for i := len(stack) - 1; i >= 0; i-- {
		if startsShell(stack[i]) {
			return stack[i]
		}
	}
	return nil
}

// startsShell reports a node whose commands run in a subshell.
func startsShell(node syntax.Node) bool {
	switch n := node.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.CoprocClause:
		return true
	case *syntax.BinaryCmd:
		return n.Op == syntax.Pipe || n.Op == syntax.PipeAll
	case *syntax.Stmt:
		return n.Background || n.Coprocess || n.Disown
	}
	return false
}

// trapInLoopSteps reads a script the parser rejects by its steps: a trap
// between a loop start and its done.
func trapInLoopSteps(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	var out []*core.Violation
	depth := 0
	for _, s := range src.Steps() {
		text := strings.TrimSpace(patternkit.CommandPrefix.ReplaceAllString(s.Text, ""))
		switch {
		case shellLoopStart(s.Text):
			depth++
		case loopEnd.MatchString(text):
			depth--
		case depth > 0 && trapExit.MatchString(text) && !trapOptions.MatchString(text):
			out = appendReport(out, src.Report(r, s.Line, trapInLoopMessage, trapInLoopSuggestion))
		}
	}
	return out
}

var (
	trapRemove = regexp.MustCompile(`^\s*trap\s+(['"])(.*?)['"]\s+.*\b(?:EXIT|0)\b`)
	removedDir = regexp.MustCompile(`\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+"?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"?`)
	failExit   = regexp.MustCompile(`\bexit\s+(?:[1-9]|"?\$)`)
)

// checkTrapRemovesResults reports trap 'rm -rf "$dir"' EXIT when the results
// are copied out of dir only after an exit on failure.
func checkTrapRemovesResults(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	options := scriptOptionsOf(src)
	if options == nil {
		return nil
	}
	traps := removingTraps(src)
	if len(traps) == 0 {
		return nil
	}
	// The copies of each line and its exit on failure are found once for
	// all the traps. Under set -e any failed command between the trap and
	// the copy exits; without it only an explicit exit does.
	lines := make([]trapLaterLine, len(src.Lines))
	for j, later := range src.Lines {
		lines[j] = trapLaterLine{lineCopies(later.Text), failExit.MatchString(later.Text) || options.line(src, j).may(stateErrexit, true)}
	}
	var out []*core.Violation
	for _, trap := range traps {
		failed := options.line(src, trap.index).may(stateErrexit, true)
		for _, later := range lines[trap.index+1:] {
			if copiesOut(later.copies, trap.fromDir, trap.inDir) {
				if failed {
					out = appendReport(out, src.Report(r, src.Lines[trap.index].LineAt(0),
						"The trap removes $"+trap.dir+" on exit, and a failed run exits before the results are copied out of it — the log of the failure is removed with the directory",
						"Copy the results out in the trap before removing the directory, or copy them before any exit on failure"))
				}
				break
			}
			failed = failed || later.exits
		}
	}
	return out
}

// removingTrap is a trap that removes a directory on exit: the logical line
// it is on and the patterns of a path from and in the directory.
type removingTrap struct {
	index          int
	dir            string
	fromDir, inDir *regexp.Regexp
}

// trapLaterLine is what a line after a trap does: its copies, and whether a
// failure there exits.
type trapLaterLine struct {
	copies []lineCopy
	exits  bool
}

func removingTraps(src *patternkit.ShellSource) []removingTrap {
	var out []removingTrap
	for i, l := range src.Lines {
		m := trapRemove.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		// The pattern ends the action at a quote before a blank, as in
		// [ "$rc" = 0 ]; the parser reads it whole.
		action, read := trapAction(l.Text)
		if !read {
			action = m[2]
		}
		if shellCopyCommandRe.MatchString(action) {
			continue
		}
		dir := removedDir.FindStringSubmatch(action)
		if dir == nil || (read && keepsFailedRun(action, dir[1])) {
			continue
		}
		out = append(out, removingTrap{i, dir[1],
			regexp.MustCompile(`^"?\$\{?` + dir[1] + `\}?/`),
			regexp.MustCompile(`^"?\$\{?(?:` + strings.Join(append(variablesInside(src, dir[1]), dir[1]), "|") + `)\}?(?:/|"|$)`)})
	}
	return out
}

var pathAssignment = regexp.MustCompile(`(?:^|[\s;(])([A-Za-z_][A-Za-z0-9_]*)=(\S*)`)

// variablesInside names the variables that hold a path in the directory and
// nothing else: data="$dir/data".
func variablesInside(src *patternkit.ShellSource, dir string) []string {
	inside := regexp.MustCompile(`^"?\$(?:` + dir + `|\{` + dir + `\})"?/`)
	holds := make(map[string]bool)
	for _, l := range src.Lines {
		for _, m := range pathAssignment.FindAllStringSubmatch(l.Text, -1) {
			before, seen := holds[m[1]]
			holds[m[1]] = (before || !seen) && inside.MatchString(m[2])
		}
	}
	var names []string
	for name, only := range holds {
		if only {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// lineCopy is a cp or mv of a line: its sources and its destination.
type lineCopy struct {
	sources []string
	dest    string
}

// lineCopies returns the first cp or mv of each command of the line.
func lineCopies(line string) []lineCopy {
	var found []lineCopy
	for _, seg := range flatSegments(line) {
		words := commandWords(seg.Text)
		if k := slices.IndexFunc(words, func(w string) bool { return w == "cp" || w == "mv" }); k >= 0 {
			sources, dest := copyArgs(words[k+1:])
			found = append(found, lineCopy{sources: sources, dest: dest})
		}
	}
	return found
}

// copiesOut reports a copy of the line that takes a source from the
// directory and puts it outside; a copy into it (cp "$bin" "$work/") or
// within it does not count.
func copiesOut(copies []lineCopy, fromDir, inDir *regexp.Regexp) bool {
	return slices.ContainsFunc(copies, func(c lineCopy) bool {
		return c.dest != "" && !inDir.MatchString(c.dest) && slices.ContainsFunc(c.sources, fromDir.MatchString)
	})
}

var redirectOp = regexp.MustCompile(`^(?:\d*[<>]+&?|&>>?)`)

// commandWords splits a command into its words, quoted parts kept with
// their quotes, redirections (2>/dev/null, > "$log", 2>&1) left out. It
// stops at a pipe, a list operator or the end of a group.
func commandWords(text string) []string {
	var words []string
	for i := 0; i < len(text); {
		c := text[i]
		if c == ' ' || c == '\t' || c == '\n' {
			i++
			continue
		}
		if op := redirectOp.FindString(text[i:]); op != "" {
			i += len(op)
			for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
				i++
			}
			i, _ = shellWordEnd(text, i)
			continue
		}
		end, _ := shellWordEnd(text, i)
		word := text[i:end]
		if end == i || word == ")" || word == "}" {
			return words
		}
		words = append(words, word)
		i = end
	}
	return words
}

// copyArgs returns the sources and the destination of cp or mv arguments:
// the directory of -t or --target-directory, else the last operand.
func copyArgs(args []string) (sources []string, dest string) {
	target, options := "", true
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case !options || a == "-" || !strings.HasPrefix(a, "-"):
			sources = append(sources, a)
		case a == "--":
			options = false
		case strings.HasPrefix(a, "--target-directory="):
			target = strings.TrimPrefix(a, "--target-directory=")
		case a == "--target-directory":
			target = next()
		case a == "--suffix":
			next()
		case !strings.HasPrefix(a, "--"):
			// A short cluster ends at -t or -S: the rest of it, or the next
			// word, is their value.
			if at := strings.IndexAny(a, "tS"); at > 0 {
				value := a[at+1:]
				if value == "" {
					value = next()
				}
				if a[at] == 't' {
					target = value
				}
			}
		}
	}
	if target != "" {
		return sources, target
	}
	if len(sources) == 0 {
		return nil, ""
	}
	return sources[:len(sources)-1], sources[len(sources)-1]
}

var (
	flockCommand = regexp.MustCompile(`\bflock\b((?:\s+-[A-Za-z-]+(?:\s+(?:\d+|"[^"]*"|\$\S+))?)*)\s+"?[^\s"]+"?\s+\S`)
	flockFd      = regexp.MustCompile(`\bflock\b(?:\s+-[A-Za-z-]+(?:\s+(?:\d+|"[^"]*"|\$\S+))?)*\s+(\d+)\s*(?:$|[;&|)]|\s\d*[<>])`)
	lockClose    = regexp.MustCompile(`(?:^|\s)-o\b|--close\b`)
)

// checkLockInherited reports flock that a background job of the script
// inherits. The descriptor lives in the shell that opened it: of a lock held
// in a subshell or by a background flock only the jobs started there count.
func checkLockInherited(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	steps := src.Steps()
	tree := sync.OnceValue(func() *syntax.File {
		// nil for a script outside the bash grammar (zsh, a template): its
		// locks count as held by the whole script.
		file, err := syntax.NewParser().Parse(strings.NewReader(strings.Join(src.Ctx.Lines, "\n")), src.Ctx.Path)
		if err != nil { //nolint:silent-error-handling -- see above
			return nil
		}
		return file
	})
	var out []*core.Violation
	for _, l := range src.Lines {
		text := patternkit.WithoutComment(l.Text)
		if loc := shellFlockWordRe.FindStringIndex(text); loc == nil || insideQuotes(text, loc[0]) {
			continue // a lock taken by a remote or nested shell
		}
		if fd := flockFd.FindStringSubmatch(text); fd != nil {
			// A descriptor opened for a subshell, ( flock 9; ... ) 9>file,
			// ends with it; exec 9>file keeps it for the whole script.
			if !opensForScript(src, fd[1]) {
				continue
			}
			if backgroundKeeps(steps, l.LineAt(0), lockShell(tree(), l.LineAt(0), fd[1]), regexp.MustCompile(`\b`+fd[1]+`>&-`)) {
				out = appendReport(out, src.Report(r, l.LineAt(0),
					"The lock descriptor "+fd[1]+" stays open in a background job the script starts — the job holds the lock after the script is done",
					"Close it for the job: cmd "+fd[1]+">&- &"))
			}
			continue
		}
		m := flockCommand.FindStringSubmatch(text)
		if m == nil || lockClose.MatchString(m[1]) {
			continue
		}
		// A script that runs itself under flock holds the lock in every job
		// it starts, whichever shell ran flock.
		var shell syntax.Node
		if !selfLock.MatchString(text) {
			shell = lockShell(tree(), l.LineAt(0), "")
		}
		if !backgroundKeeps(steps, l.LineAt(0), shell, nil) {
			continue
		}
		out = appendReport(out, src.Report(r, l.LineAt(0),
			"flock runs the command with the lock descriptor open, and a background job the script starts inherits it — the lock is held after the script is done",
			"Pass -o (--close) so the command does not keep the lock descriptor, or close it for the job (cmd 9>&- &)"))
	}
	return out
}

// opensForScript reports exec N>file outside quotes: a descriptor the
// script keeps open from there on.
func opensForScript(src *patternkit.ShellSource, fd string) bool {
	open := regexp.MustCompile(`\bexec\s+` + fd + `>`)
	for _, l := range src.Lines {
		for _, loc := range open.FindAllStringIndex(l.Text, -1) {
			if !insideQuotes(l.Text, loc[0]) {
				return true
			}
		}
	}
	return false
}

// lockShell returns the innermost shell of its own (startsShell) that holds
// the lock flock takes on the line: for a descriptor, the one whose exec
// opened it; for a command, the one that runs flock. It is nil when that is
// the script itself or is not known.
func lockShell(file *syntax.File, line int, fd string) syntax.Node {
	if file == nil {
		return nil
	}
	var stack, around []syntax.Node
	opened := make(map[syntax.Node]bool)
	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, node)
		if stmt, ok := node.(*syntax.Stmt); ok && execOpens(stmt, fd) {
			opened[ownShell(stack)] = true
		}
		if call, ok := node.(*syntax.CallExpr); ok && around == nil && int(call.Pos().Line()) == line &&
			slices.ContainsFunc(call.Args, func(w *syntax.Word) bool { return w.Lit() == "flock" }) {
			around = slices.Clone(stack)
		}
		return true
	})
	if fd == "" {
		return ownShell(around)
	}
	for len(around) > 0 {
		shell := ownShell(around)
		if shell == nil || opened[shell] {
			return shell
		}
		around = around[:slices.Index(around, shell)]
	}
	return nil
}

// execOpens reports exec N>file, which opens descriptor fd for the shell it
// runs in. exec N>&- closes it, and exec N>&M copies one opened elsewhere.
func execOpens(stmt *syntax.Stmt, fd string) bool {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 1 || call.Args[0].Lit() != "exec" {
		return false
	}
	return slices.ContainsFunc(stmt.Redirs, func(r *syntax.Redirect) bool {
		return r.N != nil && r.N.Value == fd && r.Op != syntax.DplOut && r.Op != syntax.DplIn
	})
}

// backgroundKeeps reports a background job after the lock that does not
// close the lock descriptor (closed matches its closing redirection; nil: none
// closes it). shell holds the lock: only the jobs inside it count; nil is the
// whole script.
func backgroundKeeps(steps []patternkit.ShellStep, after int, shell syntax.Node, closed *regexp.Regexp) bool {
	for _, s := range steps {
		if shell != nil && s.Line >= int(shell.End().Line()) {
			return false
		}
		if s.Line > after && s.Sep == "&" && (closed == nil || !closed.MatchString(s.Text)) {
			return true
		}
	}
	return false
}

var (
	selfLock       = regexp.MustCompile(`\bflock\b[^;|&]*\s"?\$0"?`)
	selfBackground = regexp.MustCompile(`(?:^|\s)(?:nohup\s+|setsid\s+)?"?\$0"?\s`)
)

// checkSelfRelaunch reports a script serialized with flock that starts
// itself in the background.
func checkSelfRelaunch(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	code := make([]string, len(src.Lines))
	for i, l := range src.Lines {
		code[i] = patternkit.WithoutComment(l.Text)
	}
	whole := strings.Join(code, "\n")
	if src.Make || !selfLock.MatchString(whole) || len(shellFlockWordRe.FindAllString(whole, -1)) > 1 {
		return nil // a second flock: the background branch takes a lock of its own
	}
	var out []*core.Violation
	for _, s := range src.Steps() {
		if s.Sep != "&" || selfLock.MatchString(s.Text) || !selfBackground.MatchString(" "+s.Text) {
			continue
		}
		out = appendReport(out, src.Report(r, s.Line,
			"The script runs under flock but restarts itself in the background — that run goes on without the lock while the next caller takes it",
			"Take the lock in the background branch too (flock on the same file before it touches shared state)"))
	}
	return out
}

// checkLockFailureIgnored reports flock, or a function taking it, followed
// by || true.
func checkLockFailureIgnored(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	funcs := src.Functions()
	locking := map[string]bool{}
	for name, fn := range funcs {
		for _, l := range src.Body(fn) {
			if shellFlockWordRe.MatchString(l.Text) {
				locking[name] = true
			}
		}
	}
	var out []*core.Violation
	steps := src.Steps()
	for i := 0; i+1 < len(steps); i++ {
		word := commandWord(steps[i].Text)
		_, via := unwrapStep(steps[i].Text) // flock FILE COMMAND wraps the command
		if steps[i].Sep != "||" || !excuses(steps[i+1].Text) || (word != "flock" && !slices.Contains(via, "flock") && !locking[word]) {
			continue
		}
		out = appendReport(out, src.Report(r, steps[i].Line,
			"A failure to take the lock is excused with || true — after the timeout the script goes on without the lock as if it held it",
			"Stop (or skip the work) when the lock is not taken: flock -w 30 9 || { echo 'busy' >&2; exit 1; }"))
	}
	return out
}

var (
	envDefault = regexp.MustCompile(`^(?:local\s+|export\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\{[A-Za-z_][A-Za-z0-9_]*:-[^}]+\}$`)
	gitRewrite = regexp.MustCompile(`\bgit\s+(?:-C\s+\S+\s+)?(?:checkout\s+(?:-q\s+)?-[bB]\b|rebase\b|reset\s+--hard\b|branch\s+-D\b)`)
	// A script lock: flock, or a lock directory. A mention of git's own
	// index.lock is no lock of the script.
	lockPresent = regexp.MustCompile(`\bflock\b|mkdir\s+[^;|&]*lock`)
)

// checkSharedWorktree reports git rewriting a fixed worktree from an
// environment default with no lock in the script.
func checkSharedWorktree(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make || lockPresent.MatchString(strings.Join(src.Ctx.Lines, "\n")) {
		return nil
	}
	shared := map[string]bool{}
	inShared := false
	var out []*core.Violation
	for _, l := range src.Lines {
		text := patternkit.WithoutComment(strings.TrimSpace(l.Text))
		if m := envDefault.FindStringSubmatch(text); m != nil && !strings.Contains(text, "mktemp") {
			shared[m[1]] = true
		}
		for name := range shared {
			if regexp.MustCompile(`(?:^|[;&|]\s*)cd\s+"?\$\{?` + name + `\b`).MatchString(text) {
				inShared = true
			}
		}
		if inShared && gitRewrite.MatchString(text) {
			out = appendReport(out, src.Report(r, l.LineAt(0),
				"git rewrites a fixed worktree taken from an environment default, with no lock — two runs check out and rebase under each other",
				"Take a lock on the worktree first (exec 9>\"$wt.lock\"; flock -n 9 || exit 1), or make a worktree per run"))
			return out
		}
	}
	return out
}

var cmdlineGrep = regexp.MustCompile(`\bgrep\b[^|;]*?(["'])([^"']*\s[^"']*)["'][^|;]*?/proc/\S*cmdline`)

// checkCmdlineSpace reports grep for a pattern with a space in a cmdline
// file read as is.
func checkCmdlineSpace(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	var out []*core.Violation
	for _, l := range src.Lines {
		for _, seg := range patternkit.Segments(l.Text) {
			loc := cmdlineGrep.FindStringIndex(seg.Text)
			if loc == nil || strings.Contains(seg.Text, "tr ") {
				continue
			}
			out = appendReport(out, src.Report(r, l.LineAt(seg.Offset+loc[0]),
				"The pattern has a space, and /proc/<pid>/cmdline separates arguments with NUL — it never matches",
				"Turn the NULs into spaces first: tr '\\0' ' ' < /proc/$p/cmdline | grep -q -- \"...\""))
		}
	}
	return out
}

var (
	launchWord   = regexp.MustCompile(`(?i)^(?:launch|start|spawn|restart|run)(?:_|$)|_(?:launch|start|spawn|restart)$`)
	counterGuard = regexp.MustCompile(`\s-(?:ge|gt|le|lt|eq)\s|\$\(\(|SECONDS|date\s+\+%s`)
	notRunning   = regexp.MustCompile(`\[\[?\s*-z\s|^!|^if\s+!|^if\s+\[\[?\s*-z\s`)
)

// checkPollRelaunches reports a polling loop that starts a process whenever
// a check does not see it, with no limit on the starts.
func checkPollRelaunches(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	steps := src.Steps()
	var out []*core.Violation
	var open []int
	for i, s := range steps {
		text := strings.TrimSpace(patternkit.CommandPrefix.ReplaceAllString(s.Text, ""))
		switch {
		case shellLoopStart(s.Text):
			open = append(open, i)
			continue
		case loopEnd.MatchString(text) && len(open) > 0:
			start := open[len(open)-1]
			open = open[:len(open)-1]
			out = append(out, relaunches(r, src, steps[start:i+1])...)
		}
	}
	return out
}

// relaunches reports the starts in one loop body guarded by a check that the
// process is not there and by nothing that counts.
func relaunches(r *shellRule, src *patternkit.ShellSource, body []patternkit.ShellStep) []*core.Violation {
	sleeps := false
	for _, s := range body {
		sleeps = sleeps || strings.HasPrefix(patternkit.CommandPrefix.ReplaceAllString(s.Text, ""), "sleep")
	}
	if !sleeps {
		return nil
	}
	var out []*core.Violation
	for k := 1; k < len(body); k++ {
		launch := body[k]
		word := commandWord(launch.Text)
		if !launchWord.MatchString(word) && launch.Sep != "&" {
			continue
		}
		guard := body[k-1]
		guarded := guard.Sep == "&&" || guard.Sep == "||" || strings.HasPrefix(guard.Text, "if ") || strings.HasPrefix(guard.Text, "elif ")
		if !guarded || !notRunning.MatchString(strings.TrimSpace(guard.Text)) && guard.Sep != "||" || counterGuard.MatchString(guard.Text) {
			continue
		}
		out = appendReport(out, src.Report(r, launch.Line,
			word+" is started on every iteration the check does not see the process yet — a slow start gets another copy each time",
			"Start once and wait, or remember when it was started and start again only after a timeout (last=$i; [ $((i - last)) -ge 20 ])"))
	}
	return out
}

var (
	sleepSeconds = regexp.MustCompile(`^sleep\s+(\d+)\s*$`)
	startStep    = regexp.MustCompile(`\bdocker\s+(?:compose\s+[^;|&]*\bup\b[^;|&]*\s-d\b|run\s+[^;|&]*-d\b|start\b)|\bsystemctl\s+(?:re)?start\b|\bservice\s+\S+\s+(?:re)?start\b|^nohup\b`)
)

// afterStart reports a step i that follows a start: a background job, a
// container or service start, a start_* function, or a polling wait for the
// thing to appear (and its check) - its insides are still coming up.
func afterStart(steps []patternkit.ShellStep, i int) bool {
	prev := steps[i-1]
	text := patternkit.CommandPrefix.ReplaceAllString(prev.Text, "")
	if prev.Sep == "&" || startStep.MatchString(text) || launchWord.MatchString(commandWord(text)) {
		return true
	}
	// A wait for the thing to appear, checked: [ -n "$c" ] || { ...; return 1; }.
	j := i - 1
	if j < 2 || !strings.HasPrefix(steps[j].Text, "{") || steps[j-1].Sep != "||" || !testCommand.MatchString(steps[j-1].Text) {
		return false
	}
	return loopEnd.MatchString(strings.TrimSpace(steps[j-2].Text))
}

// checkFixedSleepAfterStart reports sleep N (N >= 3) right after a start,
// outside loops.
func checkFixedSleepAfterStart(r *shellRule, src *patternkit.ShellSource) []*core.Violation {
	if src.Make {
		return nil
	}
	steps := src.Steps()
	heredoc := heredocBodies(src.Ctx.Lines)
	var out []*core.Violation
	depth := 0
	for i, s := range steps {
		text := patternkit.WithoutComment(strings.TrimSpace(patternkit.CommandPrefix.ReplaceAllString(s.Text, "")))
		switch {
		case heredoc[s.Line]:
			continue
		case shellLoopStart(s.Text):
			depth++
			continue
		case loopEnd.MatchString(text):
			depth--
			continue
		}
		m := sleepSeconds.FindStringSubmatch(text)
		if m == nil || i == 0 {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err != nil || n < 3 {
			continue
		}
		switch {
		case depth == 0 && afterStart(steps, i):
			out = appendReport(out, src.Report(r, s.Line,
				"A fixed sleep waits for what was just started — a slow start breaks the next step, a fast one wastes the wait",
				"Poll for readiness with a deadline: for i in $(seq 1 30); do ready && break; sleep 1; done; ready || exit 1"))
		case depth > 0 && actsOnTimer(steps, i):
			out = appendReport(out, src.Report(r, s.Line,
				"The loop acts, waits a fixed time and looks once — a miss is a silent wait, and a slow response reads as a refusal",
				"After the action poll for its effect with a short sleep and a deadline (for j in $(seq 1 8); do effect && break 2; sleep 1; done)"))
		}
	}
	return out
}

var loopExitWord = regexp.MustCompile(`^(?:break|return|exit)\b`)

// actsOnTimer reports a sleep inside a retry loop that stands between an
// action and the one check that leaves the loop: act; sleep 8; seen && break.
func actsOnTimer(steps []patternkit.ShellStep, i int) bool {
	prev := strings.TrimSpace(patternkit.CommandPrefix.ReplaceAllString(steps[i-1].Text, ""))
	if shellLoopStart(steps[i-1].Text) || testCommand.MatchString(prev) || sleepSeconds.MatchString(patternkit.WithoutComment(prev)) {
		return false
	}
	for j := i + 1; j+1 < len(steps) && steps[j].Sep == "&&"; j++ {
		if loopExitWord.MatchString(strings.TrimSpace(steps[j+1].Text)) {
			return true
		}
	}
	return false
}

var shellReturnFailRe = regexp.MustCompile(`\breturn\s+[1-9]`)

var shellCopyCommandRe = regexp.MustCompile(`\b(?:cp|mv|rsync|tar)\b`)

var shellFlockWordRe = regexp.MustCompile(`\bflock\b`)
