package shellrules

import (
	"github.com/aiseeq/akit/v2/shellcmd"

	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

const signalSuggestion = "Prefer not to signal another process: exit with a status code so the parent can handle the failure. If emergency termination is unavoidable, signal only a process you started, using its PID from $!."
const goSignalSuggestion = "Prefer returning an error or exit code so the caller can handle failure. If emergency termination is unavoidable, signal only your own child process using cmd.Process."

type signalImplicitTargetRule struct{ *rules.BaseRule }

var (
	signalShellAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=.*$`)
)

func init() {
	rules.Register(newSignalImplicitTargetRule())
}

func newSignalImplicitTargetRule() *signalImplicitTargetRule {
	return &signalImplicitTargetRule{rules.NewBaseRule("signal-implicit-target", "patterns", "Detects a terminating signal sent to the parent, every process or the caller's process group", core.SeverityHigh)}
}

// AnalyzeFile reads shell scripts and Makefiles; Go files are read by
// AnalyzeGoProject.
func (r *signalImplicitTargetRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if ctx.GoAST != nil || !strings.Contains(string(ctx.Content), "kill") {
		return nil
	}
	src, ok := patternkit.ReadShell(ctx)
	if !ok {
		return nil
	}
	return r.shell(ctx, src)
}

func (r *signalImplicitTargetRule) RequiresSSA() bool { return false }

// ReadsNonGoFiles: shell scripts and Makefiles go through AnalyzeFile, cached
// by the file.
func (r *signalImplicitTargetRule) ReadsNonGoFiles() {}

func (r *signalImplicitTargetRule) AnalyzeGoProject(project *core.GoProjectContext) ([]*core.Violation, error) {
	return analyzeSignalProject(project, r.goTypedFile)
}

// ReportsOn reports whether signalImplicitTargetRule can report on this file:
// Go (tests too: their scripts run), shell scripts and Makefiles.
func (r *signalImplicitTargetRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() || ctx.IsShellFile() || ctx.IsMakefile()
}

func (r *signalImplicitTargetRule) shell(ctx *core.FileContext, src *patternkit.ShellSource) []*core.Violation {
	var inputs []signalInput
	if src.Make {
		for _, l := range src.Lines {
			next := ""
			if last := l.Nums[len(l.Nums)-1]; last < len(ctx.Lines) {
				next = ctx.Lines[last]
			}
			inputs = append(inputs, signalInput{text: l.Text, lineAt: l.LineAt, next: next})
		}
	} else {
		inputs = []signalInput{{text: string(ctx.Content)}}
	}
	var out []*core.Violation
	for _, line := range scanSignalLines(inputs, src.Make) {
		out = append(out, signalViolationAt(r, ctx, line))
	}
	return out
}

// textInputs reads lines of text as scanner inputs; line gives the source
// line of the i-th one.
func textInputs(lines []string, line func(i int) int) []signalInput {
	inputs := make([]signalInput, len(lines))
	for i, text := range lines {
		num := line(i)
		inputs[i] = signalInput{text: text, line: num}
		if i+1 < len(lines) {
			inputs[i].next = lines[i+1]
		}
	}
	return inputs
}

type shellCommand struct {
	text   string
	offset int
}

type shellWord struct {
	text  string
	start int
}

func shellCommands(line string) []shellCommand {
	line = withoutComment(line)
	return commandsInScript(line, 0, 0)
}

func commandsInScript(text string, base, depth int) []shellCommand {
	if depth > 8 {
		return nil
	}
	var out []shellCommand
	for _, segment := range shellSegments(text, base) {
		words := signalShellWords(segment.text, segment.offset)
		idx := shellCommandIndex(words)
		if idx < 0 || idx >= len(words) {
			continue
		}
		command := filepath.Base(unquote(words[idx].text))
		if command == "kill" {
			args := words[idx+1:]
			out = append(out, shellCommand{text: "kill " + joinShellWords(args), offset: words[idx].start})
		}
		if command == "sh" || command == "bash" {
			if source, index, script := shellcmd.ShellScript(command, unquotedWords(words[idx+1:])); source == shellcmd.ScriptText {
				out = append(out, commandsInScript(script, words[idx+1+index].start, depth+1)...)
			}
		}
		if command == "trap" && idx+1 < len(words) {
			out = append(out, commandsInScript(unquote(words[idx+1].text), words[idx+1].start, depth+1)...)
		}
	}
	return out
}

type shellSyntax struct {
	quote             signalQuote
	substitutionQuote signalQuote
	substitutionDepth int
	parameterDepth    int
	backtick          bool
}

func (s *shellSyntax) Step(text string, i int) int {
	if s.substitutionDepth > 0 {
		if n := s.substitutionQuote.Step(text, i); n > 0 {
			return n
		}
		if text[i] == '(' {
			s.substitutionDepth++
			return 1
		}
		if text[i] == ')' {
			s.substitutionDepth--
			return 1
		}
		return 1
	}
	if s.parameterDepth > 0 {
		if text[i] == '}' {
			s.parameterDepth--
		}
		return 1
	}
	if s.backtick {
		if text[i] == '\\' && i+1 < len(text) {
			return 2
		}
		if text[i] == '`' {
			s.backtick = false
		}
		return 1
	}
	if n := s.quote.Step(text, i); n > 0 {
		return n
	}
	if text[i] == '$' && i+1 < len(text) && text[i+1] == '(' {
		s.substitutionDepth = 1
		return 2
	}
	if text[i] == '$' && i+1 < len(text) && text[i+1] == '{' {
		s.parameterDepth = 1
		return 2
	}
	if text[i] == '`' {
		s.backtick = true
		return 1
	}
	return 0
}

func shellSegments(text string, base int) []shellCommand {
	var out []shellCommand
	start := 0
	var syntax shellSyntax
	for i := 0; i < len(text); {
		if n := syntax.Step(text, i); n > 0 {
			i += n
			continue
		}
		c := text[i]
		if c == ';' || c == '|' || c == '&' || c == '\n' || c == '(' || c == ')' || c == '{' || c == '}' {
			if strings.TrimSpace(text[start:i]) != "" {
				out = append(out, shellCommand{text: text[start:i], offset: base + start})
			}
			if (c == '|' || c == '&') && i+1 < len(text) && text[i+1] == c {
				i++
			}
			start = i + 1
		}
		i++
	}
	if strings.TrimSpace(text[start:]) != "" {
		out = append(out, shellCommand{text: text[start:], offset: base + start})
	}
	return out
}

func signalShellWords(segment string, base int) []shellWord {
	var out []shellWord
	var syntax shellSyntax
	start := -1
	for i := 0; i < len(segment); {
		if n := syntax.Step(segment, i); n > 0 {
			if start < 0 {
				start = i
			}
			i += n
			continue
		}
		if segment[i] == ' ' || segment[i] == '\t' || segment[i] == '\r' {
			if start >= 0 {
				out = append(out, shellWord{text: segment[start:i], start: base + start})
				start = -1
			}
			i++
			continue
		}
		if start < 0 {
			start = i
		}
		i++
	}
	if start >= 0 {
		out = append(out, shellWord{text: segment[start:], start: base + start})
	}
	return out
}

// shellCommandIndex is the word of the program a segment runs, after the words
// of the shell grammar, assignments and wrappers; -1 when there is none.
func shellCommandIndex(words []shellWord) int {
	for i := range words {
		w := unquote(words[i].text)
		if shellGrammarWords[w] || signalShellAssignment.MatchString(w) {
			continue
		}
		start, _ := shellcmd.Unwrap(unquotedWords(words[i:]))
		return i + start
	}
	return -1
}

var shellGrammarWords = patternkit.WordSet("if", "then", "do", "elif", "else", "while", "until", "!", "(", ")", "{", "}")

func unquotedWords(words []shellWord) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = unquote(w.text)
	}
	return out
}

func joinShellWords(words []shellWord) string {
	var parts []string
	for _, w := range words {
		parts = append(parts, w.text)
	}
	return strings.Join(parts, " ")
}

func shellHeredocFeedsInterpreter(line string) bool {
	for _, segment := range shellSegments(withoutComment(line), 0) {
		words := signalShellWords(segment.text, segment.offset)
		idx := shellCommandIndex(words)
		if idx < 0 {
			continue
		}
		name := filepath.Base(unquote(words[idx].text))
		if name == "sh" || name == "bash" || name == "ssh" {
			return true
		}
	}
	return false
}

func badKill(s string) bool {
	words := signalShellWords(s, 0)
	if len(words) == 0 || unquote(words[0].text) != "kill" {
		return false
	}
	args := make([]string, len(words)-1)
	for i, word := range words[1:] {
		args[i] = unquote(word.text)
	}
	return badKillArgs(args, nil)
}

// oneQuotedWord is a word in one pair of double quotes, which stays one word
// whatever its variables hold; "$@" and "${list[@]}" do not.
var oneQuotedWord = regexp.MustCompile(`^"[^"@]*"$`)

// badKillArgs reports a terminating kill of the parent, every process or the
// process group. literal(i) tells that args[i] reaches kill as written, so a
// $PPID there is text, not the parent; nil means no word is known literal.
func badKillArgs(args []string, literal func(int) bool) bool {
	// An expansion outside quotes, or "$@", may bring more words: with sig='TERM 0' the
	// command kill -s $sig -s 0 sends TERM.
	splits := make([]bool, len(args))
	for i, arg := range args {
		splits[i] = strings.ContainsAny(arg, "$`") && !oneQuotedWord.MatchString(arg) && (literal == nil || !literal(i))
		args[i] = unquote(arg)
	}
	kill := shellcmd.ParseKill(args)
	if kill.Lists || !terminatingShellSignal(kill.Signal()) && !slices.ContainsFunc(kill.Signals, func(s shellcmd.KillSignal) bool {
		return splits[s.Index] || s.Later && terminatingShellSignal(s.Value)
	}) {
		return false
	}
	for j := kill.Targets; j < len(args); j++ {
		if args[j] == "-1" || args[j] == "0" {
			return true
		}
		if (args[j] == "$PPID" || args[j] == "${PPID}") && (literal == nil || !literal(j)) {
			return true
		}
	}
	return false
}

// harmlessSignals are the signals that end no process by default: 0 only
// checks the target, CHLD, WINCH and URG are ignored, CONT resumes it. The
// numbers are Linux's.
var harmlessSignals = map[string]bool{
	"0": true, "CHLD": true, "17": true, "CONT": true, "18": true,
	"URG": true, "23": true, "WINCH": true, "28": true,
}

func terminatingShellSignal(sig string) bool {
	name := strings.ToUpper(sig)
	return !harmlessSignals[strings.TrimPrefix(name, "SIG")]
}

func unquote(s string) string { return strings.Trim(s, `"'`) }

func (r *signalImplicitTargetRule) goTypedFile(f *core.FileContext, pkg *signalPackage) []*core.Violation {
	if f.GoAST == nil {
		return nil
	}
	var out []*core.Violation
	for _, site := range fileSignalSites(f, pkg) {
		if site.implicitTarget() {
			out = append(out, signalViolation(r, f, site.node))
		}
	}
	if !strings.Contains(string(f.Content), "kill") {
		return out
	}
	var info *types.Info
	if pkg != nil {
		info = pkg.info
	}
	return append(out, goStringFindings(r, f, info, pkg)...)
}

func goStringFindings(r *signalImplicitTargetRule, f *core.FileContext, info *types.Info, pkg *signalPackage) []*core.Violation {
	var out []*core.Violation
	executed := shellExecutedLiterals(f.GoAST, info)
	data := dataLiterals(f.GoAST, info)
	ast.Inspect(f.GoAST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if script, ok := sshExecutionScript(call, info); ok {
			calls, err := shellcmd.Calls(script)
			if err == nil {
				for i := range calls {
					remote := &calls[i]
					if remote.Name != "kill" {
						continue
					}
					if len(scanSignalLines([]signalInput{{text: remote.Raw}}, false)) > 0 {
						out = append(out, signalViolation(r, f, call))
						break
					}
				}
			}
		}
		return true
	})
	if info != nil {
		rangeData, rangeExecuted := rangeStringLiterals(f.GoAST, info, pkg)
		for literal := range rangeData {
			data[literal] = true
		}
		for literal := range rangeExecuted {
			executed[literal] = true
		}
	}
	ast.Inspect(f.GoAST, func(n ast.Node) bool {
		l, ok := n.(*ast.BasicLit)
		if !ok || l.Kind != token.STRING {
			return true
		}
		value, e := strconv.Unquote(l.Value)
		if e != nil {
			return true
		}
		script := executed[l] || strings.HasPrefix(value, "#!")
		if !script && (data[l] || singleKillFixture(value) || strings.Contains(value, "\n")) {
			return true
		}
		start := f.LineFor(l)
		rawLines := l.Value[0] == '`'
		inputs := textInputs(strings.Split(value, "\n"), func(i int) int {
			if rawLines {
				return start + i
			}
			return start
		})
		for _, line := range scanSignalLines(inputs, false) {
			out = append(out, signalViolationAt(r, f, line))
		}
		return true
	})
	return out
}

// sshExecutionScript models exec.Command's argv as the shell text ssh sends to
// the remote shell. shellcmd parses ssh options and finds the remote command.
func sshExecutionScript(call *ast.CallExpr, info *types.Info) (string, bool) {
	name, ok := shellCommandName(call, info)
	if !ok {
		return "", false
	}
	start := 0
	if name == "CommandContext" {
		start = 1
	}
	if len(call.Args) <= start {
		return "", false
	}
	command, ok := helpers.StringLiteral(call.Args[start])
	if !ok || filepath.Base(command) != "ssh" {
		return "", false
	}
	words := []string{"ssh"}
	for _, arg := range call.Args[start+1:] {
		word, literal := helpers.StringLiteral(arg)
		if !literal {
			words = append(words, `"$ARG"`)
			continue
		}
		words = append(words, shellQuote(word))
	}
	return strings.Join(words, " "), true
}

func shellQuote(word string) string {
	return "'" + strings.ReplaceAll(word, "'", "'\\''") + "'"
}

func singleKillFixture(value string) bool {
	trimmed := strings.TrimSpace(value)
	if strings.ContainsAny(trimmed, "\r\n") || strings.ContainsAny(trimmed, ";&|") {
		return false
	}
	word := signalShellWords(trimmed, 0)
	if len(word) > 0 && unquote(word[0].text) == "kill" {
		return len(shellCommands(trimmed)) == 1
	}
	return isWrappedKillFixture(trimmed)
}

// directKillWrappers run the command they wrap themselves, not through a shell.
var directKillWrappers = map[string]bool{
	"sudo": true, "doas": true, "timeout": true, "nice": true, "ionice": true, "env": true,
	"nohup": true, "setsid": true, "stdbuf": true, "taskset": true, "chrt": true,
	"pkexec": true, "run0": true,
}

// isWrappedKillFixture reports a lone kill behind wrappers that run it directly,
// the same fixture as a bare kill: every other call of the text is one of those
// wrappers or an assignment shellcmd lists after sudo's options, so a nested
// shell — itself a call — leaves its kill a finding.
func isWrappedKillFixture(text string) bool {
	calls, err := shellcmd.Calls(text)
	if err != nil {
		return false
	}
	kills := 0
	for i := range calls {
		call := &calls[i]
		switch {
		case call.Name == "kill":
			kills++
		case directKillWrappers[call.Name], strings.Contains(call.Name, "="):
		default:
			return false
		}
	}
	return kills == 1
}

func shellExecutedLiterals(file *ast.File, info *types.Info) map[*ast.BasicLit]bool {
	executed := make(map[*ast.BasicLit]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		script, ok := shellExecutionScript(call, info)
		if !ok {
			return true
		}
		if literal, ok := ast.Unparen(script).(*ast.BasicLit); ok && literal.Kind == token.STRING {
			executed[literal] = true
		} else if info != nil {
			markLocalScriptLiterals(file, call, script, info, executed)
		}
		return true
	})
	return executed
}

// markLocalScriptLiterals follows a directly assigned string within the
// function containing the exec call. It intentionally does not follow helper
// calls or values from other functions.
func markLocalScriptLiterals(file *ast.File, call *ast.CallExpr, script ast.Expr, info *types.Info, executed map[*ast.BasicLit]bool) {
	id, ok := ast.Unparen(script).(*ast.Ident)
	if !ok {
		return
	}
	object := info.Uses[id]
	if object == nil {
		return
	}
	var function ast.Node
	var best int
	ast.Inspect(file, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			if n.Pos() <= call.Pos() && call.End() <= n.End() {
				size := int(n.End() - n.Pos())
				if function == nil || size < best {
					function, best = n, size
				}
			}
		}
		return true
	})
	if function == nil {
		return
	}
	mark := func(lhs ast.Expr, rhs ast.Expr) {
		left, ok := ast.Unparen(lhs).(*ast.Ident)
		if !ok || info.ObjectOf(left) != object {
			return
		}
		literal, ok := ast.Unparen(rhs).(*ast.BasicLit)
		if ok && literal.Kind == token.STRING {
			executed[literal] = true
		}
	}
	ast.Inspect(function, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if i < len(n.Rhs) {
					mark(lhs, n.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, lhs := range n.Names {
				if i < len(n.Values) {
					mark(lhs, n.Values[i])
				}
			}
		}
		return true
	})
}

// dataLiterals returns the string literals that code reads as text rather
// than runs: what it compares with, logs or names a subtest by.
func dataLiterals(file *ast.File, info *types.Info) map[*ast.BasicLit]bool {
	data := make(map[*ast.BasicLit]bool)
	mark := func(e ast.Expr) {
		if lit, ok := ast.Unparen(e).(*ast.BasicLit); ok && lit.Kind == token.STRING {
			data[lit] = true
		}
	}
	markAll := func(args []ast.Expr) {
		for _, arg := range args {
			ast.Inspect(arg, func(child ast.Node) bool {
				if e, ok := child.(ast.Expr); ok {
					mark(e)
				}
				return true
			})
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if n.Op == token.EQL || n.Op == token.NEQ {
				mark(n.X)
				mark(n.Y)
			}
		case *ast.CallExpr:
			switch {
			case isLoggingCall(n, info) || isTextComparison(n):
				markAll(n.Args)
			case isSubtest(n, info):
				mark(n.Args[0])
			}
		}
		return true
	})
	return data
}

// textComparisons are the functions of strings and bytes that look for or
// compare text.
var textComparisons = map[string]bool{
	"Contains": true, "ContainsAny": true, "HasPrefix": true, "HasSuffix": true,
	"Index": true, "IndexAny": true, "LastIndex": true, "LastIndexAny": true,
	"EqualFold": true, "Compare": true, "Count": true, "Cut": true,
	"CutPrefix": true, "CutSuffix": true, "TrimPrefix": true, "TrimSuffix": true,
}

func isTextComparison(call *ast.CallExpr) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || !textComparisons[sel.Sel.Name] {
		return false
	}
	pkg, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && (pkg.Name == "strings" || pkg.Name == "bytes")
}

// isSubtest reports t.Run or b.Run, whose first argument names a subtest.
func isSubtest(call *ast.CallExpr, info *types.Info) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Run" || len(call.Args) == 0 {
		return false
	}
	// A receiver typed only partially (a test file on an unloaded import) is
	// known by its name.
	if info != nil {
		if t := info.TypeOf(sel.X); t != nil && !signalInvalidType(t) {
			return testingReceiver(t)
		}
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && (id.Name == "t" || id.Name == "b")
}

func signalInvalidType(t types.Type) bool {
	switch t := t.(type) {
	case *types.Pointer:
		return signalInvalidType(t.Elem())
	case *types.Named:
		return signalInvalidType(t.Underlying())
	default:
		return t == types.Typ[types.Invalid]
	}
}

// loggerPrefixes start the names of logging functions and methods, whatever
// their receiver.
var loggerPrefixes = []string{"Print", "Info", "Warn", "Error", "Debug", "Fatal", "Log"}

func isLoggingCall(call *ast.CallExpr, info *types.Info) bool {
	var name string
	var receiver ast.Expr
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name, receiver = fun.Sel.Name, fun.X
	default:
		return false
	}
	for _, prefix := range loggerPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	id, ok := receiver.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name {
	case "log", "slog":
		return true
	case "fmt":
		return strings.HasPrefix(name, "Sprint") || strings.HasPrefix(name, "Fprint")
	case "errors":
		return name == "New"
	}
	if name != "Skipf" {
		return false
	}
	if info == nil {
		return true
	}
	return testingReceiver(info.TypeOf(receiver))
}

func testingReceiver(t types.Type) bool {
	if pointer, ok := t.(*types.Pointer); ok {
		t = pointer.Elem()
	}
	named, ok := t.(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "testing" &&
		(named.Obj().Name() == "T" || named.Obj().Name() == "B" || named.Obj().Name() == "TB")
}

func signalViolation(r *signalImplicitTargetRule, f *core.FileContext, n ast.Node) *core.Violation {
	return signalViolationAt(r, f, f.LineFor(n))
}
func signalViolationAt(r *signalImplicitTargetRule, f *core.FileContext, line int) *core.Violation {
	v := r.CreateViolation(f.RelPath, line, "This signal targets the parent, every process or the caller's process group; after orphaning, $PPID may be init or the service manager, and the signal can end the whole session")
	v.WithCode(strings.TrimSpace(f.GetLine(line)))
	if filepath.Ext(f.RelPath) == ".go" {
		v.WithSuggestion(goSignalSuggestion)
	} else {
		v.WithSuggestion(signalSuggestion)
	}
	return v
}

func infoObject(i *types.Info, id *ast.Ident) types.Object {
	if i == nil {
		return nil
	}
	return i.ObjectOf(id)
}
func pidsFrom(e ast.Expr, i *types.Info, p map[types.Object]bool) bool {
	id, ok := unconverted(e, i).(*ast.Ident)
	return ok && p[infoObject(i, id)]
}

// isParentTarget reports the parent's PID or an alias of it.
func isParentTarget(e ast.Expr, i *types.Info, parent processAliases) bool {
	return isParentProcessID(e, i) || pidsFrom(e, i, parent.PIDs)
}

// isTarget reports an implicit target of kill: the parent, a constant pid of
// -1 or 0 or any negative group however it is written, or the caller's own
// process group negated. kill answers ESRCH to math.MinInt32, which negates
// to no group.
func isTarget(e ast.Expr, i *types.Info, parent processAliases) bool {
	if isParentTarget(e, i, parent) {
		return true
	}
	if value, known := pidValue(e, i); known {
		return value <= 0 && value != math.MinInt32
	}
	u, ok := unconverted(e, i).(*ast.UnaryExpr)
	return ok && u.Op == token.SUB && (isOwnProcessGroup(u.X, i) || pidsFrom(u.X, i, parent.Groups))
}

// pidValue is the constant e passes as a pid: the kernel reads pid_t, a
// signed 32-bit int, so a raw system call's ^uintptr(0) is -1.
func pidValue(e ast.Expr, i *types.Info) (int32, bool) {
	value := i.Types[e].Value
	if value == nil || value.Kind() != constant.Int {
		return 0, false
	}
	if n, exact := constant.Int64Val(value); exact {
		return int32(n), true
	}
	n, exact := constant.Uint64Val(value)
	return int32(n), exact
}

// harmlessSignal reports a signal value that ends no process by default.
func harmlessSignal(e ast.Expr, i *types.Info) bool { return harmlessSignals[iValue(e, i)] }
func iValue(e ast.Expr, i *types.Info) string {
	if i != nil {
		if v := i.Types[e].Value; v != nil {
			return v.ExactString()
		}
	}
	if b, ok := e.(*ast.BasicLit); ok {
		return b.Value
	}
	return ""
}
