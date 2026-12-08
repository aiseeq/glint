package shellrules

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"math"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"mvdan.cc/sh/v3/syntax"
)

func init() { rules.Register(NewEffortBelowHighRule()) }

// EffortBelowHighRule finds reasoning effort below high in model invocations,
// provider SDK requests, model settings, and model-related flag defaults.
type EffortBelowHighRule struct{ *rules.BaseRule }

// NewEffortBelowHighRule creates the rule.
func NewEffortBelowHighRule() *EffortBelowHighRule {
	return &EffortBelowHighRule{BaseRule: rules.NewBaseRule(
		"effort-below-high", "patterns",
		"Detects model reasoning effort set to low, medium, minimal or none in Go, TypeScript, JavaScript, shell and Make files, including CLI flags, model settings and SDK requests; codex exec without an explicit effort or profile may run below the required high. Text, comments and tests' data are not settings",
		core.SeverityHigh,
	)}
}

// AnalyzeFile reports model settings below the required reasoning effort.
func (r *EffortBelowHighRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !modelCodeFile(ctx) {
		return nil
	}
	if ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile() {
		if len(ctx.Content) > 256*1024 && !jsEffortRelevant(ctx.Content) {
			return nil
		}
		if !effortRelevant(ctx.Content) {
			return nil
		}
	} else if !effortRelevant(ctx.Content) {
		return nil
	}
	lines := effortCodeLines(ctx)
	modelFile := hasModelContext(ctx, lines)
	flagValues := effortFlagDefaults(ctx, modelFile)
	var settingValues, codexFindings, cliValues map[int]string
	if ctx.IsShellFile() || ctx.IsMakefile() {
		settingValues, codexFindings = shellFindings(ctx)
		if !modelFile {
			settingValues = map[int]string{}
		}
	} else {
		settingValues = settingFindings(ctx, modelFile)
		if ctx.IsGoFile() {
			codexFindings, cliValues = goLaunchFindings(ctx)
		} else {
			codexFindings, cliValues = jsLaunchFindings(ctx)
		}
	}

	return analyzeModelCodeLinesFromLines(ctx, r, lines, func(line int, code string) *core.Violation {
		value, message := settingValues[line], ""
		if value == "" {
			value = flagValues[line]
		}
		if value == "" {
			value = cliValues[line]
		}
		if codexMessage := codexFindings[line]; codexMessage != "" {
			message = codexMessage
		}
		if value == "" && message == "" {
			return nil
		}
		if message == "" {
			message = fmt.Sprintf("Model reasoning effort %q is below the required high", value)
		}
		v := r.CreateViolation(ctx.RelPath, line, message)
		v.WithCode(ctx.GetLine(line))
		v.WithSuggestion("Set the model reasoning effort explicitly to high or higher")
		return v
	})
}

var (
	// All supported values are matched as complete tokens by the setting
	// helpers, so lowEffort and low_budget remain variables/other values.
	effortValuePattern = regexp.MustCompile(`(?i)^(low|medium|minimal|none)$`)
	// providerContextPattern is a provider or the reasoning setting as a word.
	providerContextPattern = `(?i)\b(?:claude|codex|opencode|anthropic|openai|reasoning)\b`
	// modelContextPattern is either context word, in one scan of the line.
	modelContextPattern = regexp.MustCompile(providerContextPattern + "|" + modelFamilyContextPattern.String())
	// A model family, with a version right after it (qwen3-coder, llama3.1).
	modelFamilyContextPattern = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.])(?:[\w.-]+/)*(?:claude|anthropic|sonnet|haiku|opus|fable|gpt|chatgpt|codex|gemini|gemma|llama|mistral|mixtral|codestral|qwen|deepseek|grok|kimi|glm)\d*(?:$|[^A-Za-z0-9_])`)
	// Model names that are also common words, names and variables (sol,
	// luna, o1) name a model only where a model is named: the value of a
	// Model key or of a variable named for a model.
	modelNamePattern       = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.])(?:[\w.-]+/)*(?:o[1-9]|sol|luna)(?:$|[^A-Za-z0-9_])`)
	effortCallPattern      = regexp.MustCompile(`(?i)\b(?:StringVarP?|StringP)\s*\(`)
	jsEffortNullishPattern = regexp.MustCompile("(?i)\\b[\\w$]*effort[\\w$]*\\s*\\?\\?\\s*[\"'`](low|medium|minimal|none)[\"'`]")
	jsTypeDeclPattern      = regexp.MustCompile(`(?i)^\s*(?:export\s+)?(?:type|interface)\b`)
	jsArgvVariable         = regexp.MustCompile(`(?i)\b(?:args|argv|options)\s*[:=]\s*\[`)
)

// effortRelevant cheaply rejects files with no effort or codex references.
func effortRelevant(content []byte) bool {
	return containsFold(string(content), "effort") || containsFold(string(content), "codex")
}

func jsEffortRelevant(content []byte) bool {
	lower := strings.ToLower(string(content))
	for _, keyword := range []string{"effort", "codex", "claude", "anthropic", "openai", "opencode"} {
		for start := 0; start < len(lower); {
			relative := strings.Index(lower[start:], keyword)
			if relative < 0 {
				break
			}
			position := start + relative
			lineStart := strings.LastIndexByte(lower[:position], '\n') + 1
			prefix := strings.TrimSpace(lower[lineStart:position])
			if !strings.HasPrefix(prefix, "//") && !strings.HasPrefix(prefix, "/*") {
				return true
			}
			start = position + len(keyword)
		}
	}
	return false
}

func effortCodeLines(ctx *core.FileContext) []string {
	if ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile() {
		return helpers.FileJSCode(ctx)
	}
	return modelCodeLines(ctx)
}

// lineRelevant cheaply rejects lines before rule-specific parsing.
func lineRelevant(s string) bool {
	return containsFold(s, "effort") || containsFold(s, "codex")
}

// containsFold checks for an ASCII keyword without allocating a lowercased copy.
func containsFold(s, keyword string) bool {
	if len(keyword) == 0 || len(s) < len(keyword) {
		return len(keyword) == 0
	}
	for i := 0; i <= len(s)-len(keyword); i++ {
		matched := true
		for j := range keyword {
			a, b := s[i+j], keyword[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if a != b {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// hasModelContext finds a model/provider marker anywhere in the source file.
func hasModelContext(ctx *core.FileContext, lines []string) bool {
	if (ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()) && jsModelSDKImport(ctx.Lines) {
		return true
	}
	if (ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()) && jsHasModelLaunch(ctx) {
		return true
	}
	if ctx.IsGoFile() && goModelSDKImport(ctx.GoAST) {
		return true
	}
	if ctx.IsGoFile() && ctx.GoAST != nil {
		return goASTHasModelContext(ctx.GoAST)
	}
	code := lines
	js := ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()
	if js {
		code = helpers.FileJSCode(ctx)
	}
	for _, line := range code {
		// A shell or Makefile line keeps reading sol, luna and oN as model
		// words: no consumer has an effort setting in such a file.
		if modelContextPattern.MatchString(line) || !js && modelNamePattern.MatchString(line) {
			return true
		}
	}
	return false
}

func goASTHasModelContext(file *ast.File) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if goNodeHasModelContext(n) {
			found = true
			return false
		}
		return true
	})
	return found
}

func goNodeHasModelContext(n ast.Node) bool {
	if call, ok := n.(*ast.CallExpr); ok {
		launch, err := goModelLaunchCall(call)
		if err != nil || launch {
			return true
		}
	}
	if pair, ok := n.(*ast.KeyValueExpr); ok {
		if key, ok := pair.Key.(*ast.Ident); ok && (strings.EqualFold(key.Name, "Model") || strings.EqualFold(key.Name, "Name")) {
			if value, ok := pair.Value.(*ast.BasicLit); ok && value.Kind == token.STRING {
				if name, err := strconv.Unquote(value.Value); err == nil && (modelFamilyContextPattern.MatchString(name) || strings.EqualFold(key.Name, "Model") && modelNamePattern.MatchString(name)) {
					return true
				}
			}
		}
	}
	if spec, ok := n.(*ast.ValueSpec); ok {
		for i, name := range spec.Names {
			if strings.Contains(strings.ToLower(name.Name), "model") && i < len(spec.Values) {
				if value, ok := spec.Values[i].(*ast.BasicLit); ok && value.Kind == token.STRING {
					if model, err := strconv.Unquote(value.Value); err == nil && (modelFamilyContextPattern.MatchString(model) || modelNamePattern.MatchString(model)) {
						return true
					}
				}
			}
		}
	}
	if id, ok := n.(*ast.Ident); ok && modelFamilyContextPattern.MatchString(id.Name) {
		return true
	}
	return false
}

func goModelLaunchCall(call *ast.CallExpr) (bool, error) {
	if !strings.Contains(goCallName(call.Fun), "Command") || len(call.Args) == 0 {
		return false, nil
	}
	name, ok := call.Args[0].(*ast.BasicLit)
	if !ok || name.Kind != token.STRING {
		return false, nil
	}
	binary, err := strconv.Unquote(name.Value)
	if err != nil {
		return false, fmt.Errorf("unquote command name: %w", err)
	}
	return isModelCLI(binary[strings.LastIndexAny(binary, "/\\")+1:]), nil
}

func jsModelSDKImport(lines []string) bool {
	for _, line := range lines {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "import ") && (strings.Contains(lower, "from 'openai'") || strings.Contains(lower, `from "openai"`) || strings.Contains(lower, "from '@anthropic-ai/sdk'") || strings.Contains(lower, `from "@anthropic-ai/sdk"`)) {
			return true
		}
	}
	return false
}

func jsHasModelLaunch(ctx *core.FileContext) bool {
	masked := strings.Join(helpers.FileJSCode(ctx), "\n")
	raw := strings.Join(ctx.Lines, "\n")
	for start := 0; start < len(masked); {
		relative := processLaunch.FindStringIndex(masked[start:])
		if relative == nil {
			return false
		}
		locEnd := start + relative[1]
		command, ok := jsLaunchCommand(raw, masked, locEnd-1)
		if !ok || !isModelCLI(command) {
			start = locEnd
			continue
		}
		return true
	}
	return false
}

func jsLaunchCommand(raw, masked string, open int) (string, bool) {
	start := open + 1
	if start >= len(masked) {
		return "", false
	}
	comma := strings.IndexByte(masked[start:], ',')
	if comma < 0 {
		return "", false
	}
	return jsStringValue(raw[start : start+comma])
}

func isModelCLI(command string) bool {
	name := strings.TrimSuffix(strings.ToLower(command), ".exe")
	return name == "claude" || name == "codex" || name == "opencode" || strings.Contains(name, "anthropic") || strings.Contains(name, "openai")
}

func goModelSDKImport(file *ast.File) bool {
	if file == nil {
		return false
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err == nil && (strings.Contains(strings.ToLower(path), "openai") || strings.Contains(strings.ToLower(path), "anthropic")) {
			return true
		}
	}
	return false
}

// effortFlagDefaults reads defaults from effort-named command flags.
func effortFlagDefaults(ctx *core.FileContext, modelContext bool) map[int]string {
	defaults := map[int]string{}
	if ctx.IsGoFile() && ctx.GoAST != nil {
		cobraEffortFlag := hasCobraEffortFlag(ctx.GoAST)
		ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if ok {
				effortFlagDefault(ctx, call, modelContext || cobraEffortFlag, defaults)
			}
			return true
		})
	}
	return defaults
}

func hasCobraEffortFlag(file *ast.File) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := goCallName(call.Fun)
		index, _, valid := effortFlagArgIndexes(name)
		if !valid || (name != "StringVar" && name != "StringVarP" && name != "StringP") || index >= len(call.Args) {
			return true
		}
		literal, ok := call.Args[index].(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING {
			return true
		}
		value, err := strconv.Unquote(literal.Value)
		if err == nil && strings.Contains(strings.ToLower(value), "effort") {
			found = true
		}
		return !found
	})
	return found
}

func effortFlagDefault(ctx *core.FileContext, call *ast.CallExpr, allowStdlib bool, defaults map[int]string) {
	name := goCallName(call.Fun)
	flagString := name == "String" && isStdlibFlagString(call.Fun)
	if flagString && !allowStdlib {
		return
	}
	if (!effortCallPattern.MatchString(name+"(") && !flagString) || len(call.Args) == 0 {
		return
	}
	nameIndex, valueIndex, valid := effortFlagArgIndexes(name)
	if !valid || nameIndex >= len(call.Args) || valueIndex >= len(call.Args) {
		return
	}
	flag, ok := call.Args[nameIndex].(*ast.BasicLit)
	if !ok || flag.Kind != token.STRING {
		return
	}
	flagName, err := strconv.Unquote(flag.Value)
	if err != nil || !strings.Contains(strings.ToLower(flagName), "effort") {
		return
	}
	value, ok := call.Args[valueIndex].(*ast.BasicLit)
	if !ok || value.Kind != token.STRING {
		return
	}
	text, err := strconv.Unquote(value.Value)
	if err == nil && effortValuePattern.MatchString(text) {
		defaults[ctx.GoFileSet.Position(value.Pos()).Line] = strings.ToLower(text)
	}
}

func isStdlibFlagString(fun ast.Expr) bool {
	selector, ok := fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "String" {
		return false
	}
	packageName, ok := selector.X.(*ast.Ident)
	return ok && packageName.Name == "flag"
}

// literalEffort returns a supported below-high literal value.
func literalEffort(s string) string {
	token, _ := unquoteToken(s)
	if effortValuePattern.MatchString(token) {
		return strings.ToLower(token)
	}
	return ""
}

// effortFlagArgIndexes returns the flag-name and default-value positions.
func effortFlagArgIndexes(name string) (int, int, bool) {
	switch strings.ToLower(name) {
	case "stringvar":
		return 1, 2, true
	case "stringvarp":
		return 1, 3, true
	case "stringp":
		return 0, 2, true
	case "string":
		return 0, 1, true
	default:
		return 0, 0, false
	}
}

// unquoteToken removes matching single, double, or backtick delimiters.
func unquoteToken(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || !strings.ContainsRune("'\"`", rune(s[0])) || s[len(s)-1] != s[0] {
		return s, false
	}
	if s[0] == '"' {
		if decoded, err := strconv.Unquote(s); err == nil {
			return decoded, true
		}
	}
	return strings.ReplaceAll(strings.ReplaceAll(s[1:len(s)-1], `\'`, `'`), `\\`, `\`), true
}

// effortArgumentValue reads a literal --effort=value or --effort value pair.
func effortArgumentValue(arg, next string, nextLiteral bool) string {
	if value, ok := strings.CutPrefix(arg, "--effort="); ok {
		return literalEffort(value)
	}
	if arg == "--effort" && nextLiteral {
		return literalEffort(next)
	}
	return ""
}

// codexEffortMessage formats a low value or a codex invocation with no setting.
func codexEffortMessage(value string, explicit bool) string {
	if value != "" {
		return fmt.Sprintf("Model reasoning effort %q is below the required high", value)
	}
	if !explicit {
		return "codex exec without explicit effort; required effort is at least high"
	}
	return ""
}

// settingFindings dispatches model-setting analysis to the source language.
func settingFindings(ctx *core.FileContext, modelFile bool) map[int]string {
	if ctx.IsGoFile() {
		if modelFile {
			return goSettingFindings(ctx)
		}
		return map[int]string{}
	}
	if ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile() {
		if !modelFile {
			return map[int]string{}
		}
		return jsSettingFindings(ctx)
	}
	return map[int]string{}
}

// goLaunchFindings inspects only Go AST process launches and their literal arguments.
func goLaunchFindings(ctx *core.FileContext) (map[int]string, map[int]string) {
	codex, cli := map[int]string{}, map[int]string{}
	if ctx.GoAST == nil || ctx.GoFileSet == nil {
		return codex, cli
	}
	argv := goArgvIndexOf(ctx.GoAST)
	ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			goLaunchCallFindings(ctx, call, argv, codex, cli)
		}
		return true
	})
	return codex, cli
}

func goLaunchCallFindings(ctx *core.FileContext, call *ast.CallExpr, argv *goArgvIndex, codex, cli map[int]string) {
	name := goCallName(call.Fun)
	if !strings.Contains(name, "Command") {
		return
	}
	args := call.Args
	if call.Ellipsis.IsValid() && len(args) > 0 {
		last := len(args) - 1
		args = append(slices.Clone(args[:last]), argv.spread(args[last], 0)...)
	}
	values, literals := goCallArguments(args)
	line := ctx.GoFileSet.Position(call.Pos()).Line
	if goCodexLaunchFinding(values, literals, name, line, codex) {
		return
	}
	goCLIlaunchFinding(values, literals, name, line, cli)
}

// goArgvVar is a local variable of a function that may hold an argv slice:
// the value it is declared with (nil for a parameter, whose elements are
// unknown) and the statements that write it: v = append(v, …) and v =
// value. Any other use of it (an assignment within a statement, an element,
// its address, a call it is passed to) leaves it unread after the use, and
// a use in a closure, which may run at any time, everywhere.
type goArgvVar struct {
	fn      ast.Node
	name    *ast.Ident
	decl    ast.Expr
	writes  []goArgvWrite
	bad     bool
	usedAt  token.Pos // the first use of another kind, after which it is not read
	start   []ast.Expr
	started bool
	// group holds the variables that may share its array with it: a copy
	// (t := v, t := append(v, …)) and what it was copied from. A use of
	// another kind, an append or a copy of any of them after linkedAt may
	// change its elements.
	group    *goArgvGroup
	linkedAt token.Pos
}

// goArgvGroup is the events that may change the elements of the variables
// that share an array; over is set past goArgvMaxElems.
type goArgvGroup struct {
	events []goArgvEvent
	over   bool
}

// goArgvEvent is a use of a variable of a group that may change the
// elements of the others: what it does to its own is followed by itself.
type goArgvEvent struct {
	by *goArgvVar
	at token.Pos
}

// goArgvSource is a variable read as the array of another one, where.
type goArgvSource struct {
	v  *goArgvVar
	at token.Pos
}

// goArgvWrite is a v = append(v, …) or v = value statement and the
// statement list that holds it: it has run before a launch inside that list
// after it.
type goArgvWrite struct {
	block ast.Node
	end   token.Pos
	call  *ast.CallExpr // the append, nil for a value
	value ast.Expr
	elems []ast.Expr // what the append adds, or the value's elements
	done  bool
}

// goArgvMaxElems bounds the elements of an argv read: a longer one is not
// read, so each read stays within a bound.
const goArgvMaxElems = 256

// goArgvMaxDepth bounds the variables followed one through another.
const goArgvMaxDepth = 64

// goArgvIndex resolves the names of the functions of a file lexically, once,
// and keeps for each identifier read as an argv (a launch spread, a value a
// tracked variable is declared or appended with) the variable it names.
type goArgvIndex struct {
	reads  map[*ast.Ident]*goArgvVar
	scopes []map[string]*goArgvVar
	fns    []ast.Node
	// collecting is set while the value of a variable is read: sources
	// gets the variables whose array it may take.
	collecting bool
	sources    []goArgvSource
	// repeats are the loops and the spans from a label to a goto back to
	// it: what is after a read within one may run before it on the next
	// pass. reachMax[k][i] is, once they are sorted by start, the furthest
	// end of the 2^k from i.
	repeats  []goArgvSpan
	reachMax [][]token.Pos
	labels   []map[string]token.Pos
}

// goArgvSpan is a stretch of a function that may run again.
type goArgvSpan struct{ from, to token.Pos }

func goArgvIndexOf(file *ast.File) *goArgvIndex {
	x := &goArgvIndex{reads: map[*ast.Ident]*goArgvVar{}}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			x.function(fn, fn.Recv, fn.Type, fn.Body)
		}
	}
	return x
}

func (x *goArgvIndex) function(fn ast.Node, recv *ast.FieldList, typ *ast.FuncType, body *ast.BlockStmt) {
	x.fns = append(x.fns, fn)
	x.labels = append(x.labels, map[string]token.Pos{})
	x.scopes = append(x.scopes, map[string]*goArgvVar{})
	for _, list := range []*ast.FieldList{recv, typ.Params, typ.Results} {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			for _, id := range field.Names {
				// a receiver or a named result is not followed
				x.declare(id, nil, list != typ.Params)
			}
		}
	}
	x.list(body, body.List)
	x.scopes = x.scopes[:len(x.scopes)-1]
	x.labels = x.labels[:len(x.labels)-1]
	x.fns = x.fns[:len(x.fns)-1]
}

func (x *goArgvIndex) declare(id *ast.Ident, decl ast.Expr, bad bool) {
	if id.Name == "_" {
		return
	}
	x.scopes[len(x.scopes)-1][id.Name] = &goArgvVar{fn: x.fns[len(x.fns)-1], name: id, decl: decl, bad: bad}
}

// declareFrom declares a variable with a value that may take the array of
// the sources.
func (x *goArgvIndex) declareFrom(id *ast.Ident, decl ast.Expr, sources []goArgvSource) {
	x.declare(id, decl, false)
	if t := x.scopes[len(x.scopes)-1][id.Name]; t != nil && id.Name != "_" {
		for _, src := range sources {
			x.link(src, t)
		}
	}
}

func (x *goArgvIndex) resolve(name string) *goArgvVar {
	for i := len(x.scopes) - 1; i >= 0; i-- {
		if v, ok := x.scopes[i][name]; ok {
			return v
		}
	}
	return nil
}

// list walks a statement list in a scope of its own.
func (x *goArgvIndex) list(holder ast.Node, stmts []ast.Stmt) {
	x.scopes = append(x.scopes, map[string]*goArgvVar{})
	for _, stmt := range stmts {
		x.stmt(holder, stmt)
	}
	x.scopes = x.scopes[:len(x.scopes)-1]
}

func (x *goArgvIndex) stmt(holder ast.Node, stmt ast.Stmt) {
	if x.write(holder, stmt) || x.define(stmt) {
		return
	}
	x.node(stmt)
}

// write records a statement v = append(v, …) or v = value. A write in a
// closure is held by its body, which holds no launch that reads the
// variable.
func (x *goArgvIndex) write(holder ast.Node, stmt ast.Stmt) bool {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return false
	}
	lhs, ok := ast.Unparen(assign.Lhs[0]).(*ast.Ident)
	if !ok {
		return false
	}
	v := x.resolve(lhs.Name)
	if v == nil {
		return false
	}
	w := goArgvWrite{block: holder, end: assign.End(), value: assign.Rhs[0]}
	if call, isCall := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr); isCall && goIsAppend(call) {
		if first, ok := ast.Unparen(call.Args[0]).(*ast.Ident); ok && first.Name == lhs.Name {
			w.call = call
		}
	}
	if w.call != nil {
		x.appendArgs(w.call)
		x.event(v, assign.Pos())
	} else {
		for _, src := range x.readValue(w.value) {
			x.link(src, v)
		}
	}
	v.writes = append(v.writes, w)
	return true
}

// readValue reads the value of a variable and returns the variables it
// may take its array from.
func (x *goArgvIndex) readValue(expr ast.Expr) []goArgvSource {
	collecting, sources := x.collecting, x.sources
	x.collecting, x.sources = true, nil
	x.read(expr)
	got := x.sources
	x.collecting, x.sources = collecting, sources
	return got
}

// link puts t in the group of src: from then on they may share an array.
// A t assigned from another group leaves its own: its events there stay.
func (x *goArgvIndex) link(src goArgvSource, t *goArgvVar) {
	s := src.v
	if s == t {
		return
	}
	if s.group == nil {
		s.group, s.linkedAt = &goArgvGroup{}, src.at
	}
	t.group, t.linkedAt = s.group, src.at
	x.event(s, src.at)
}

// event records at a change of the elements for the group of v.
func (x *goArgvIndex) event(v *goArgvVar, at token.Pos) {
	g := v.group
	if g == nil {
		return
	}
	if len(g.events) >= goArgvMaxElems {
		g.over = true
		return
	}
	g.events = append(g.events, goArgvEvent{by: v, at: at})
}

func goIsAppend(call *ast.CallExpr) bool {
	fun, ok := call.Fun.(*ast.Ident)
	return ok && fun.Name == "append" && len(call.Args) > 0
}

// appendArgs walks what an append adds: a spread last argument is read.
func (x *goArgvIndex) appendArgs(call *ast.CallExpr) {
	last := len(call.Args) - 1
	collecting := x.collecting
	x.collecting = false
	for i, arg := range call.Args[1:] {
		if i+1 == last && call.Ellipsis.IsValid() {
			x.read(arg)
		} else {
			x.node(arg)
		}
	}
	x.collecting = collecting
}

// define declares the variables of v := value (a, b := x, y with a value
// each, all new in the scope) or var v = value: the values are read.
func (x *goArgvIndex) define(stmt ast.Stmt) bool {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		if s.Tok != token.DEFINE || len(s.Lhs) != len(s.Rhs) {
			return false
		}
		ids := make([]*ast.Ident, len(s.Lhs))
		for i, lhs := range s.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok {
				return false
			}
			if _, declared := x.scopes[len(x.scopes)-1][id.Name]; declared {
				return false
			}
			ids[i] = id
		}
		sources := make([][]goArgvSource, len(s.Rhs))
		for i, rhs := range s.Rhs {
			sources[i] = x.readValue(rhs)
		}
		for i, id := range ids {
			x.declareFrom(id, s.Rhs[i], sources[i])
		}
		return true
	case *ast.DeclStmt:
		gen, ok := s.Decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR || len(gen.Specs) != 1 {
			return false
		}
		spec, ok := gen.Specs[0].(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || len(spec.Values) > 1 {
			return false
		}
		var value ast.Expr = &ast.CompositeLit{}
		var sources []goArgvSource
		if len(spec.Values) == 1 {
			value = spec.Values[0]
			sources = x.readValue(value)
		}
		x.declareFrom(spec.Names[0], value, sources)
		return true
	}
	return false
}

// read walks an expression whose value is an argv: a variable of this
// function is resolved for it, one of an outer function may change before
// the closure runs.
func (x *goArgvIndex) read(expr ast.Expr) {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if v := x.resolve(e.Name); v != nil {
			if v.fn != x.fns[len(x.fns)-1] {
				v.bad = true
				return
			}
			x.reads[e] = v
			if x.collecting {
				x.sources = append(x.sources, goArgvSource{v: v, at: e.Pos()})
			}
		}
		return
	case *ast.CallExpr:
		if goIsAppend(e) {
			x.read(e.Args[0])
			x.appendArgs(e)
			return
		}
	}
	x.node(expr)
}

// node walks a node whose value is no argv of a variable.
func (x *goArgvIndex) node(n ast.Node) {
	if n == nil {
		return
	}
	collecting := x.collecting
	x.collecting = false
	ast.Inspect(n, x.visit)
	x.collecting = collecting
}

func (x *goArgvIndex) visit(n ast.Node) bool {
	if x.scopeStmt(n) {
		return false
	}
	switch n := n.(type) {
	case *ast.AssignStmt:
		x.assign(n)
	case *ast.ValueSpec:
		for _, value := range n.Values {
			x.node(value)
		}
		for _, id := range n.Names {
			x.declare(id, nil, true)
		}
	case *ast.SelectorExpr:
		x.node(n.X)
	case *ast.LabeledStmt:
		x.labels[len(x.labels)-1][n.Label.Name] = n.Pos()
		x.node(n.Stmt)
	case *ast.BranchStmt:
		if from, back := x.labels[len(x.labels)-1][goBranchLabel(n)]; back && n.Tok == token.GOTO {
			x.repeats = append(x.repeats, goArgvSpan{from, n.End()})
		}
	case *ast.CallExpr:
		if !strings.Contains(goCallName(n.Fun), "Command") || !n.Ellipsis.IsValid() || len(n.Args) == 0 {
			return true
		}
		x.node(n.Fun)
		last := len(n.Args) - 1
		for _, arg := range n.Args[:last] {
			x.node(arg)
		}
		x.read(n.Args[last])
	case *ast.Ident:
		if v := x.resolve(n.Name); v != nil {
			if !v.usedAt.IsValid() {
				v.usedAt = n.Pos()
			}
			x.event(v, n.Pos())
		}
		return true
	default:
		return true
	}
	return false
}

// scopeStmt walks a node that opens a scope: a function literal, a block,
// a clause, if, for, switch and range with their init.
func (x *goArgvIndex) scopeStmt(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.FuncLit:
		x.function(n, nil, n.Type, n.Body)
	case *ast.BlockStmt:
		x.list(n, n.List)
	case *ast.CaseClause:
		for _, expr := range n.List {
			x.node(expr)
		}
		x.list(n, n.Body)
	case *ast.CommClause:
		x.scoped(func() {
			if n.Comm != nil {
				x.node(n.Comm)
			}
			x.list(n, n.Body)
		})
	case *ast.IfStmt:
		x.scoped(func() {
			x.init(n.Init)
			x.node(n.Cond)
			x.node(n.Body)
			if n.Else != nil {
				x.node(n.Else)
			}
		})
	case *ast.ForStmt:
		x.repeats = append(x.repeats, goArgvSpan{n.Pos(), n.End()})
		x.scoped(func() {
			x.init(n.Init)
			if n.Cond != nil {
				x.node(n.Cond)
			}
			if n.Post != nil {
				x.node(n.Post)
			}
			x.node(n.Body)
		})
	case *ast.SwitchStmt:
		x.scoped(func() {
			x.init(n.Init)
			if n.Tag != nil {
				x.node(n.Tag)
			}
			x.node(n.Body)
		})
	case *ast.TypeSwitchStmt:
		x.scoped(func() {
			x.init(n.Init)
			x.node(n.Assign)
			x.node(n.Body)
		})
	case *ast.RangeStmt:
		x.repeats = append(x.repeats, goArgvSpan{n.Pos(), n.End()})
		x.scoped(func() { x.rangeStmt(n) })
	default:
		return false
	}
	return true
}

func (x *goArgvIndex) scoped(walk func()) {
	x.scopes = append(x.scopes, map[string]*goArgvVar{})
	walk()
	x.scopes = x.scopes[:len(x.scopes)-1]
}

// init walks the init statement of an if, for or switch: v := value there
// declares a variable of the statement.
func (x *goArgvIndex) init(stmt ast.Stmt) {
	if stmt != nil && !x.define(stmt) {
		x.node(stmt)
	}
}

func (x *goArgvIndex) rangeStmt(n *ast.RangeStmt) {
	x.node(n.X)
	for _, expr := range []ast.Expr{n.Key, n.Value} {
		if expr == nil {
			continue
		}
		if id, ok := expr.(*ast.Ident); ok && n.Tok == token.DEFINE {
			x.declare(id, nil, true)
		} else {
			x.node(expr)
		}
	}
	x.node(n.Body)
}

// assign walks an assignment that is not followed: what it assigns to is
// bad, and so are the names a := of several declares.
func (x *goArgvIndex) assign(n *ast.AssignStmt) {
	for _, rhs := range n.Rhs {
		x.node(rhs)
	}
	for _, lhs := range n.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && n.Tok == token.DEFINE {
			// a name declared before in the scope is assigned, and the
			// variable declared here in its place is the one read after
			x.declare(id, nil, true)
		} else {
			x.node(lhs)
		}
	}
}

// spread returns the elements a []string expression spread into a call
// gives: a slice literal, append to a slice, or a variable with the slice
// it holds there. What it cannot follow stays as the expression itself, a
// value no literal reading takes.
func (x *goArgvIndex) spread(expr ast.Expr, depth int) []ast.Expr {
	if elems, ok := x.elements(expr, depth); ok {
		return elems
	}
	return []ast.Expr{expr}
}

func (x *goArgvIndex) elements(expr ast.Expr, depth int) ([]ast.Expr, bool) {
	if depth > goArgvMaxDepth {
		return nil, false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.CompositeLit:
		return e.Elts, true
	case *ast.CallExpr:
		if !goIsAppend(e) {
			return nil, false
		}
		return append(x.spread(e.Args[0], depth+1), x.appended(e, depth)...), true
	case *ast.Ident:
		if v := x.reads[e]; v != nil {
			return x.value(v, e.Pos(), depth+1)
		}
	}
	return nil, false
}

// appended returns what an append call adds after its first argument, with
// a spread last argument followed.
func (x *goArgvIndex) appended(call *ast.CallExpr, depth int) []ast.Expr {
	added := call.Args[1:]
	if !call.Ellipsis.IsValid() || len(added) == 0 {
		return added
	}
	last := len(added) - 1
	return append(slices.Clone(added[:last]), x.spread(added[last], depth+1)...)
}

// value returns what a variable holds where it is read at: its declared
// value and what the writes before at make of it. A write in a statement
// list that does not hold at (a branch, another case, a loop the read is
// after) may or may not have run: the value is not read then.
func (x *goArgvIndex) value(v *goArgvVar, at token.Pos, depth int) ([]ast.Expr, bool) {
	if v.bad || (v.usedAt.IsValid() && v.usedAt < at) || v.groupChanged(at) {
		return nil, false
	}
	if again := x.reach(v.name.Pos(), at); again > at {
		// what follows the read up to the end of a loop or a goto back
		// around it and the declaration may run before it on the next pass
		if (v.usedAt.IsValid() && v.usedAt < again) || v.groupChanged(again) {
			return nil, false
		}
		for _, w := range v.writes {
			if w.end > at && w.end < again {
				return nil, false
			}
		}
	}
	if !v.started {
		v.started = true
		v.start = []ast.Expr{v.name}
		if v.decl != nil {
			v.start = x.spread(v.decl, depth)
		}
	}
	elems := slices.Clone(v.start)
	for i := range v.writes {
		w := &v.writes[i]
		if w.end > at {
			break
		}
		if !goEncloses(w.block, at) || i >= goArgvMaxElems {
			return nil, false
		}
		if !w.done {
			w.done = true
			if w.call != nil {
				w.elems = x.appended(w.call, depth)
			} else {
				w.elems = x.spread(w.value, depth)
			}
		}
		if w.call == nil {
			elems = slices.Clone(w.elems)
		} else if elems = append(elems, w.elems...); len(elems) > goArgvMaxElems {
			return nil, false
		}
	}
	if len(elems) > goArgvMaxElems {
		return nil, false
	}
	return elems, true
}

// reach returns the furthest end of a loop or of a goto back that starts
// after decl and holds at, at itself for none: one around the declaration
// declares the variable anew on each pass.
func (x *goArgvIndex) reach(decl, at token.Pos) token.Pos {
	if x.reachMax == nil {
		slices.SortFunc(x.repeats, func(a, b goArgvSpan) int { return cmp.Compare(a.from, b.from) })
		ends := make([]token.Pos, len(x.repeats))
		for i, span := range x.repeats {
			ends[i] = span.to
		}
		x.reachMax = [][]token.Pos{ends}
		for k := 1; 1<<k <= len(ends); k++ {
			prev, half := x.reachMax[k-1], 1<<(k-1)
			level := make([]token.Pos, len(ends)-1<<k+1)
			for i := range level {
				level[i] = max(prev[i], prev[i+half])
			}
			x.reachMax = append(x.reachMax, level)
		}
	}
	search := func(span goArgvSpan, at token.Pos) int { return cmp.Compare(span.from, at) }
	lo, _ := slices.BinarySearchFunc(x.repeats, decl+1, search)
	hi, _ := slices.BinarySearchFunc(x.repeats, at+1, search)
	if lo >= hi {
		return at
	}
	k := bits.Len(uint(hi-lo)) - 1
	return max(at, x.reachMax[k][lo], x.reachMax[k][hi-1<<k])
}

func goBranchLabel(n *ast.BranchStmt) string {
	if n.Label == nil {
		return ""
	}
	return n.Label.Name
}

// groupChanged reports whether the elements of v may have changed through a
// variable it shares an array with between their link and at.
func (v *goArgvVar) groupChanged(at token.Pos) bool {
	g := v.group
	if g == nil || at <= v.linkedAt {
		return false
	}
	if g.over {
		return true
	}
	for _, e := range g.events {
		if e.by != v && v.linkedAt < e.at && e.at < at {
			return true
		}
	}
	return false
}

func goEncloses(n ast.Node, at token.Pos) bool {
	return n.Pos() <= at && at < n.End()
}

func goCallName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	default:
		return ""
	}
}

func goCallArguments(args []ast.Expr) ([]string, []bool) {
	values, literals := make([]string, len(args)), make([]bool, len(args))
	for i, arg := range args {
		literal := arg
		if binary, ok := arg.(*ast.BinaryExpr); ok && binary.Op == token.ADD {
			literal = binary.X
		}
		basic, ok := literal.(*ast.BasicLit)
		if !ok || basic.Kind != token.STRING {
			continue
		}
		if value, err := strconv.Unquote(basic.Value); err == nil {
			values[i], literals[i] = value, true
		}
	}
	return values, literals
}

func goCodexLaunchFinding(values []string, literals []bool, callName string, line int, codex map[int]string) bool {
	command := 0
	if callName == "CommandContext" {
		command = 1
	}
	command = goWrappedCommandIndex(values, literals, command)
	if command < 0 || (values[command] != "codex" && values[command] != "codex.exe") {
		return false
	}
	start := command + 1
	idx, sub := codexSubcommand(values, literals, start)
	if idx < 0 || (sub != "exec" && sub != "e") {
		return false
	}
	if hasArg(values[start:], literals[start:], "--help") || hasArg(values[start:], literals[start:], "-h") {
		return true
	}
	value, explicit := shellCodexOptions(values, literals, start)
	if message := codexEffortMessage(value, explicit); message != "" {
		codex[line] = message
	}
	return false
}

func goCLIlaunchFinding(values []string, literals []bool, name string, line int, cli map[int]string) {
	commandIndex := 0
	if name == "CommandContext" {
		commandIndex = 1
	}
	commandIndex = goWrappedCommandIndex(values, literals, commandIndex)
	if commandIndex < 0 || !goCLICommand(values[commandIndex]) {
		return
	}
	for i := commandIndex; i < len(values); i++ {
		arg := values[i]
		if !literals[i] {
			continue
		}
		var next string
		nextLiteral := i+1 < len(values) && literals[i+1]
		if nextLiteral {
			next = values[i+1]
		}
		if value := effortArgumentValue(arg, next, nextLiteral); value != "" {
			cli[line] = value
		}
	}
}

// goCLICommand reports a model CLI other than codex, whose options
// goCodexLaunchFinding reads.
func goCLICommand(command string) bool {
	return isModelCLI(command) && strings.TrimSuffix(strings.ToLower(command), ".exe") != "codex"
}

var (
	jsEffortAssignForm = regexp.MustCompile(`(?i)\b([\w$]*effort[\w$]*)(?:\s*:\s*string)?\s*(?::=|=|\?=|\?\?)\s*["'` + "`" + `]?(low|medium|minimal|none)(?:[^A-Za-z0-9_$]|$)`)
	jsEffortObjectForm = regexp.MustCompile(`(?i)(?:^\s*|[,{]\s*)["']?([\w$]*effort[\w$]*)["']?\s*:\s*["'` + "`" + `]?(low|medium|minimal|none)(?:[^A-Za-z0-9_$]|$)`)
)

// jsSettingFindings reads setting forms from masked JavaScript and TypeScript.
// jsEffortExprForm is an effort key of an object or an effort variable set
// to an expression: the value starts at the end of the match.
var jsEffortExprForm = regexp.MustCompile(`(?i)(?:^\s*|[,{(]\s*|\b(?:const|let|var)\s+)["']?([\w$]*effort[\w$]*)["']?\s*(:|=)\s*`)

// jsExpressionEnd returns where an expression starting at start ends: at a
// top-level comma, semicolon or closing bracket.
func jsExpressionEnd(masked string, start int) int {
	depth := 0
	for i := start; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',', ';':
			if depth == 0 {
				return i
			}
		}
	}
	return len(masked)
}

func jsSettingFindings(ctx *core.FileContext) map[int]string {
	out := map[int]string{}
	code := helpers.FileJSCode(ctx)
	raw := ctx.Lines
	typeBody := jsTypeBodyLines(code)
	for i, line := range raw {
		if i >= len(code) || !lineRelevant(line) || typeBody[i] || jsTypeDeclPattern.MatchString(code[i]) {
			continue
		}
		masked := code[i]
		matches := jsEffortAssignForm.FindAllStringSubmatchIndex(line, -1)
		matches = append(matches, jsEffortObjectForm.FindAllStringSubmatchIndex(line, -1)...)
		for _, m := range matches {
			end := m[1]
			keyStart, keyEnd := m[2], m[3]
			if !jsSettingKeyInCode(line, masked, keyStart, keyEnd) {
				continue
			}
			value := line[m[4]:m[5]]
			// Type unions and comparisons are declarations/conditions, not settings.
			after := strings.TrimSpace(line[end:])
			if strings.HasPrefix(after, "|") || strings.HasPrefix(after, "==") || strings.HasPrefix(after, "!=") {
				continue
			}
			if effortValuePattern.MatchString(value) {
				out[i+1] = strings.ToLower(value)
			}
		}
		// An effort key set by an expression: a ternary or a fallback. A
		// value without ?, | or & is a literal, which the forms above read.
		if !strings.ContainsAny(masked, "?|&") {
			continue
		}
		for _, m := range jsEffortExprForm.FindAllStringSubmatchIndex(masked, -1) {
			if !jsSettingKeyInCode(line, masked, m[2], m[3]) || len(masked) != len(line) {
				continue
			}
			// == and => after an effort name compare or start a function.
			if masked[m[4]] == '=' && m[4]+1 < len(masked) && (masked[m[4]+1] == '=' || masked[m[4]+1] == '>') {
				continue
			}
			stop := jsExpressionEnd(masked, m[1])
			if low := jsLowValue(line[m[1]:stop], masked[m[1]:stop]); low != "" {
				out[i+1] = low
			}
		}
		// Nullish fallback is a setting only when attached to an effort expression.
		if strings.Contains(masked, "??") {
			if m := jsEffortNullishPattern.FindStringSubmatch(line); m != nil {
				out[i+1] = strings.ToLower(m[1])
			}
		}
	}
	return out
}

// jsSettingKeyInCode distinguishes a quoted property key from text in a string.
func jsSettingKeyInCode(raw, code string, start, end int) bool {
	if start > 0 && (raw[start-1] == '\'' || raw[start-1] == '"') {
		colon := end + 1
		for colon < len(code) && (code[colon] == ' ' || code[colon] == '\t') {
			colon++
		}
		return colon < len(code) && code[colon] == ':'
	}
	return strings.Contains(strings.ToLower(code[start:end]), "effort")
}

// jsTypeBodyLines marks TypeScript interface and type literal bodies in one pass.
func jsTypeBodyLines(code []string) []bool {
	marked := make([]bool, len(code))
	depth, pending := 0, false
	for i, line := range code {
		marked[i] = depth > 0
		if jsTypeDeclPattern.MatchString(line) {
			trim := strings.TrimSpace(line)
			pending = strings.Contains(trim, "interface") || strings.Contains(trim, "{") || strings.HasSuffix(trim, "=")
		}
		opens, closes := strings.Count(line, "{"), strings.Count(line, "}")
		if pending && opens == 0 && !strings.HasSuffix(strings.TrimSpace(line), "=") {
			pending = false
		}
		if pending && opens > 0 {
			depth, pending = opens-closes, false
		} else if depth > 0 {
			depth += opens - closes
		}
		if depth <= 0 {
			depth = 0
		}
	}
	return marked
}

// goSettingFindings visits Go AST setting nodes without rescanning source text.
func goSettingFindings(ctx *core.FileContext) map[int]string {
	out := map[int]string{}
	file := ctx.GoAST
	if file == nil || ctx.GoFileSet == nil {
		return out
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		line := ctx.GoFileSet.Position(n.Pos()).Line
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			goSettingKeyValue(x, line, out)
		case *ast.AssignStmt:
			goSettingAssignment(x, line, out)
		case *ast.ValueSpec:
			if !goConstValueSpec(file, x) {
				goSettingValueSpec(x, line, out)
			}
		}
		return true
	})
	return out
}

func goConstValueSpec(file *ast.File, spec *ast.ValueSpec) bool {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, item := range gen.Specs {
			if item == spec {
				return goLevelNameConst(spec)
			}
		}
	}
	return false
}

// goLevelNameConst tells a constant that names the level it holds, as
// EffortLow = "low" or ReasoningEffortMedium = "medium" in a list of levels,
// from a default such as effortDefault = "low" that sets the effort.
func goLevelNameConst(spec *ast.ValueSpec) bool {
	for k, name := range spec.Names {
		if k >= len(spec.Values) {
			return false
		}
		literal, ok := spec.Values[k].(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING {
			return false
		}
		value, err := strconv.Unquote(literal.Value)
		if err != nil || value == "" || !strings.HasSuffix(strings.ToLower(name.Name), strings.ToLower(value)) {
			return false
		}
	}
	return len(spec.Names) > 0
}

func goSettingLiteral(expr ast.Expr) string {
	literal, ok := expr.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return ""
	}
	value, err := strconv.Unquote(literal.Value)
	if err != nil { //nolint:error-masking,silent-error-handling // Parsed string literals are valid; malformed AST data is ignored.
		return ""
	}
	if effortValuePattern.MatchString(value) {
		return strings.ToLower(value)
	}
	return ""
}

func goSettingKeyValue(expr *ast.KeyValueExpr, line int, out map[int]string) {
	key := ""
	switch value := expr.Key.(type) {
	case *ast.Ident:
		key = value.Name
	case *ast.BasicLit:
		if value.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(value.Value); err == nil {
				key = unquoted
			}
		}
	}
	if strings.Contains(strings.ToLower(key), "effort") {
		if value := goSettingLiteral(expr.Value); value != "" {
			out[line] = value
		}
	}
}

func goSettingAssignment(assign *ast.AssignStmt, line int, out map[int]string) {
	for i, lhs := range assign.Lhs {
		name := ""
		switch value := lhs.(type) {
		case *ast.Ident:
			name = value.Name
		case *ast.SelectorExpr:
			name = value.Sel.Name
		}
		if strings.Contains(strings.ToLower(name), "effort") && i < len(assign.Rhs) {
			if value := goSettingLiteral(assign.Rhs[i]); value != "" {
				out[line] = value
			}
		}
	}
}

func goSettingValueSpec(spec *ast.ValueSpec, line int, out map[int]string) {
	if typ, ok := spec.Type.(*ast.Ident); ok && strings.Contains(strings.ToLower(typ.Name), "effort") {
		return
	}
	for i, name := range spec.Names {
		if strings.Contains(strings.ToLower(name.Name), "effort") && i < len(spec.Values) {
			if value := goSettingLiteral(spec.Values[i]); value != "" {
				out[line] = value
			}
		}
	}
}

// shellFindings parses each logical shell unit once for assignments and model commands.
func shellFindings(ctx *core.FileContext) (map[int]string, map[int]string) {
	settings, codex := map[int]string{}, map[int]string{}
	src, ok := patternkit.ReadShell(ctx)
	if !ok {
		return settings, codex
	}
	if src.Make {
		settings = makeEffortFindings(ctx.Lines)
	}
	units := src.Units()
	files := make([]*syntax.File, len(units))
	for i, unit := range units {
		file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(unit.Text), ctx.Path)
		if err != nil { //nolint:silent-error-handling // Parse each logical unit independently; a malformed one must not hide later lines.
			continue
		}
		files[i] = file
	}
	fed := shellEffortVariables(files)
	for i, file := range files {
		if file != nil {
			analyzeShellUnit(file, units[i], settings, codex, fed)
		}
	}
	return settings, codex
}

// shellEffortVariables returns the variables a launch of the file takes for
// its effort as a whole word: --effort "$X", --effort=$X and codex -c
// model_reasoning_effort=$X, whatever their names.
func shellEffortVariables(files []*syntax.File) map[string]bool {
	fed := map[string]bool{}
	for _, file := range files {
		if file == nil {
			continue
		}
		syntax.Walk(file, func(n syntax.Node) bool {
			call, ok := n.(*syntax.CallExpr)
			if !ok {
				return true
			}
			command := effortShellCommandIndex(call)
			if command < 0 || command >= len(call.Args) {
				return true
			}
			words, literals := shellCallWords(call)
			option := "--effort="
			switch words[command] {
			case "claude", "opencode":
			case "codex":
				option = "model_reasoning_effort="
			default:
				return true
			}
			for i := command + 1; i < len(words); i++ {
				name := shellParamAfter(call.Args[i], option)
				if name == "" && option == "--effort=" && literals[i] && words[i] == "--effort" && i+1 < len(words) {
					name = shellParamAfter(call.Args[i+1], "")
				}
				if name != "" {
					fed[name] = true
				}
			}
			return true
		})
	}
	return fed
}

// shellParamAfter returns the variable of a word that is the literal prefix
// and then one plain expansion ($X, ${X}, in double quotes too), "" for any
// other word.
func shellParamAfter(word *syntax.Word, prefix string) string {
	var parts []syntax.WordPart
	for _, part := range word.Parts {
		if q, ok := part.(*syntax.DblQuoted); ok {
			parts = append(parts, q.Parts...)
			continue
		}
		parts = append(parts, part)
	}
	for len(parts) > 0 && prefix != "" {
		lit, ok := parts[0].(*syntax.Lit)
		if !ok || !strings.HasPrefix(prefix, lit.Value) {
			return ""
		}
		prefix = prefix[len(lit.Value):]
		parts = parts[1:]
	}
	if prefix != "" || len(parts) != 1 {
		return ""
	}
	p, ok := parts[0].(*syntax.ParamExp)
	if !ok || p.Param == nil || p.Exp != nil || p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Names != 0 {
		return ""
	}
	return p.Param.Value
}

func makeEffortFindings(lines []string) map[int]string {
	settings := map[int]string{}
	defineDepth := 0
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "define ") {
			defineDepth++
			continue
		}
		if defineDepth > 0 {
			if trim == "endef" {
				defineDepth--
			}
			continue
		}
		if strings.HasPrefix(line, "\t") {
			continue // a recipe line, read as shell
		}
		trim = makeWithoutComment(trim)
		key, rhs, found := strings.Cut(trim, "?=")
		if !found {
			key, rhs, found = strings.Cut(trim, ":=")
		}
		if !found {
			key, rhs, _ = strings.Cut(trim, "=")
		}
		if strings.Contains(strings.ToLower(key), "effort") {
			if value := literalEffort(strings.TrimSpace(rhs)); value != "" {
				settings[i+1] = value
			}
		}
	}
	return settings
}

// makeWithoutComment cuts a make line at its comment: a # anywhere, unless a
// backslash escapes it.
func makeWithoutComment(line string) string {
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '#':
			return line[:i]
		}
	}
	return line
}

func analyzeShellUnit(file *syntax.File, unit patternkit.ShellLine, settings, codex map[int]string, fed map[string]bool) {
	syntax.Walk(file, func(n syntax.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Assign:
			analyzeShellAssign(node, unit, settings, fed)
		case *syntax.CallExpr:
			analyzeShellCall(node, unit, settings, codex, fed)
		case *syntax.ForClause:
			analyzeShellLoop(node, unit, settings, fed)
		}
		return true
	})
}

// analyzeShellLoop takes the low words of a for loop over a variable a
// launch takes for its effort.
func analyzeShellLoop(loop *syntax.ForClause, unit patternkit.ShellLine, settings map[int]string, fed map[string]bool) {
	iter, ok := loop.Loop.(*syntax.WordIter)
	if !ok || iter.Name == nil || !fed[iter.Name.Value] {
		return
	}
	for _, item := range iter.Items {
		if value, literal := wordValue(item); literal {
			if low := literalEffort(value); low != "" {
				settings[unit.LineAt(int(item.Pos().Offset()))] = low
			}
		}
	}
}

func analyzeShellAssign(assign *syntax.Assign, unit patternkit.ShellLine, settings map[int]string, fed map[string]bool) {
	named := assign.Name != nil && (effortVariable(assign.Name.Value) || fed[assign.Name.Value])
	if named && assign.Value != nil {
		if value, literal := wordValue(assign.Value); literal {
			if low := literalEffort(value); low != "" {
				settings[unit.LineAt(int(assign.Pos().Offset()))] = low
			}
		}
	}
	if assign.Value == nil {
		return
	}
	syntax.Walk(assign.Value, func(child syntax.Node) bool {
		param, ok := child.(*syntax.ParamExp)
		if ok && isDefaultExpansion(param) && param.Exp.Word != nil && (named || param.Param != nil && (effortVariable(param.Param.Value) || fed[param.Param.Value])) {
			if value, literal := wordValue(param.Exp.Word); literal {
				if low := literalEffort(value); low != "" {
					settings[unit.LineAt(int(param.Pos().Offset()))] = low
				}
			}
		}
		return true
	})
}

// effortVariable tells a variable that holds an effort by its name: a low
// priority or a verbosity of none sets no effort.
func effortVariable(name string) bool {
	return strings.Contains(strings.ToLower(name), "effort")
}

func analyzeShellCall(call *syntax.CallExpr, unit patternkit.ShellLine, settings, codex map[int]string, fed map[string]bool) {
	words, literals := shellCallWords(call)
	if len(words) > 0 && literals[0] && words[0] == ":" {
		for _, arg := range call.Args[1:] {
			syntax.Walk(arg, func(node syntax.Node) bool {
				param, ok := node.(*syntax.ParamExp)
				if ok && param.Exp != nil && (param.Exp.Op == syntax.AssignUnset || param.Exp.Op == syntax.AssignUnsetOrNull) && param.Exp.Word != nil && param.Param != nil && (effortVariable(param.Param.Value) || fed[param.Param.Value]) {
					if raw, literal := wordValue(param.Exp.Word); literal {
						if value := literalEffort(raw); value != "" {
							settings[unit.LineAt(int(param.Pos().Offset()))] = value
						}
					}
				}
				return true
			})
		}
	}
	command := effortShellCommandIndex(call)
	if command < 0 || command >= len(words) {
		return
	}
	line := unit.LineAt(int(call.Pos().Offset()))
	if words[command] == "claude" || words[command] == "opencode" {
		shellCLIArguments(call, command, words, literals, line, settings)
	}
	if words[command] == "codex" {
		shellCodexArguments(call, words, literals, command, line, codex)
	}
}

func shellCallWords(call *syntax.CallExpr) ([]string, []bool) {
	words, literals := make([]string, len(call.Args)), make([]bool, len(call.Args))
	for i, arg := range call.Args {
		words[i], literals[i] = wordValue(arg)
	}
	return words, literals
}

func shellCLIArguments(call *syntax.CallExpr, command int, words []string, literals []bool, line int, settings map[int]string) {
	for i := command + 1; i < len(words); i++ {
		if !literals[i] {
			if strings.HasPrefix(shellWordLiteralPrefix(call.Args[i]), "--effort=") {
				if low := shellWordFallback(call.Args[i]); low != "" {
					settings[line] = low
				}
			}
			continue
		}
		nextLiteral := i+1 < len(words) && literals[i+1]
		next := ""
		if nextLiteral {
			next = words[i+1]
		}
		if low := effortArgumentValue(words[i], next, nextLiteral); low != "" {
			settings[line] = low
		} else if words[i] == "--effort" && i+1 < len(words) {
			if low := shellWordFallback(call.Args[i+1]); low != "" {
				settings[line] = low
			}
		}
	}
}

func shellCodexArguments(call *syntax.CallExpr, words []string, literals []bool, command, line int, codex map[int]string) {
	idx, sub := codexSubcommand(words, literals, command+1)
	if idx < 0 || (sub != "exec" && sub != "e") || hasArg(words[command+1:], literals[command+1:], "--help") || hasArg(words[command+1:], literals[command+1:], "-h") {
		return
	}
	for i := command + 1; i+1 < len(words); i++ {
		if !literals[i] || (words[i] != "-c" && words[i] != "--config") || literals[i+1] {
			continue
		}
		if strings.HasPrefix(strings.ToLower(shellWordLiteralPrefix(call.Args[i+1])), "model_reasoning_effort=") {
			if low := shellWordFallback(call.Args[i+1]); low != "" {
				codex[line] = codexEffortMessage(low, true)
				return
			}
		}
	}
	value, explicit := shellCodexOptions(words, literals, command+1)
	if message := codexEffortMessage(value, explicit); message != "" {
		codex[line] = message
	}
}

// shellWordLiteralPrefix returns the literal text a word starts with, inside
// double quotes too: --effort= of --effort="${E:-low}".
func shellWordLiteralPrefix(word *syntax.Word) string {
	var b strings.Builder
	var parts func([]syntax.WordPart) bool
	parts = func(list []syntax.WordPart) bool {
		for _, part := range list {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if !parts(p.Parts) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	parts(word.Parts)
	return b.String()
}

// shellWordFallback returns a low default nested in a shell parameter expansion.
func shellWordFallback(word *syntax.Word) string {
	value := ""
	syntax.Walk(word, func(node syntax.Node) bool {
		p, ok := node.(*syntax.ParamExp)
		if ok && isDefaultExpansion(p) && p.Exp.Word != nil {
			if raw, literal := wordValue(p.Exp.Word); literal {
				if low := literalEffort(raw); low != "" {
					value = low
				}
			}
		}
		return true
	})
	return value
}

// isDefaultExpansion accepts only shell default and assignment operators.
func isDefaultExpansion(p *syntax.ParamExp) bool {
	if p.Exp == nil {
		return false
	}
	switch p.Exp.Op {
	case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
		return true
	default:
		return false
	}
}

// effortShellCommandIndex follows wrappers to the model executable.
func effortShellCommandIndex(c *syntax.CallExpr) int {
	i := 0
	for i < len(c.Args) {
		w, lit := wordValue(c.Args[i])
		if !lit {
			return -1
		}
		if w == "claude" || w == "codex" || w == "opencode" {
			return i
		}
		if !wrapperName(w) {
			return -1
		}
		i++
		i = skipWrapperOptions(c.Args, i, w)
		if w == "timeout" && i < len(c.Args) {
			i++
		}
		if w == "env" {
			i = skipEnvAssignments(c.Args, i)
		}
	}
	return -1
}

func skipWrapperOptions(args []*syntax.Word, i int, wrapper string) int {
	for i < len(args) {
		arg, literal := wordValue(args[i])
		if !literal || !strings.HasPrefix(arg, "-") {
			break
		}
		i++
		if wrapperOptionTakesValue(wrapper, arg) && i < len(args) {
			i++
		}
	}
	return i
}

func skipEnvAssignments(args []*syntax.Word, i int) int {
	for i < len(args) && envAssignmentWord(args[i]) {
		i++
	}
	return i
}

// envAssignmentWord reports a NAME=value word for env: its value may be an
// expansion or quoted, only NAME= has to be a literal at the start.
func envAssignmentWord(w *syntax.Word) bool {
	if arg, literal := wordValue(w); literal {
		return isAssignmentWord(arg)
	}
	if len(w.Parts) == 0 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	if !ok {
		return false
	}
	name, _, found := strings.Cut(lit.Value, "=")
	return found && isAssignmentWord(name+"=")
}

// jsLaunchFindings inspects process launches and their literal command arguments.
func jsLaunchFindings(ctx *core.FileContext) (map[int]string, map[int]string) {
	codex, cli := map[int]string{}, map[int]string{}
	maskedLines := helpers.FileJSCode(ctx)
	joined := strings.Join(maskedLines, "\n")
	raw := strings.Join(ctx.Lines, "\n")
	lastOffset, line := 0, 1
	vars := &jsArgvVars{raw: raw, masked: joined}
	for _, loc := range processLaunch.FindAllStringIndex(joined, -1) {
		open := loc[1] - 1
		command, ok := jsLaunchCommand(raw, joined, open)
		if !ok || !isModelCLI(command) {
			continue
		}
		argv, literals, ok := jsLaunchArgv(vars, jsCalleeStart(joined, loc[0]), open)
		if !ok {
			continue
		}
		line += strings.Count(joined[lastOffset:loc[0]], "\n")
		lastOffset = loc[0]
		codexLine, cliLine := jsLaunchArgumentFindings(command, argv, literals)
		if codexLine != "" {
			codex[line] = codexLine
		}
		if cliLine != "" {
			cli[line] = cliLine
		}
	}
	maps.Copy(cli, jsArgvVariableFindings(raw, joined))
	return codex, cli
}

// jsCalleeStart returns where the callee of a launch matched at starts,
// before an object it is a member of (child_process.spawn).
func jsCalleeStart(code string, at int) int {
	for at > 0 && (code[at-1] == '.' || code[at-1] == '$' || code[at-1] == '_' || unicode.IsLetter(rune(code[at-1])) || unicode.IsDigit(rune(code[at-1]))) {
		at--
	}
	return at
}

func jsLaunchArgv(vars *jsArgvVars, call, open int) ([]string, []bool, bool) {
	raw, masked := vars.raw, vars.masked
	ranges, end := scanCallArgRanges(masked, open)
	if end < 0 || len(ranges) < 2 {
		return nil, nil, false
	}
	argv, literals := []string{}, []bool{}
	for _, span := range ranges[1:] {
		arg, mask := raw[span[0]:span[1]], masked[span[0]:span[1]]
		trim := strings.TrimSpace(arg)
		if strings.HasPrefix(trim, "[") {
			values, literal := jsArrayValues(arg, mask)
			argv, literals = append(argv, values...), append(literals, literal...)
			argv, literals = jsConcatValues(raw, masked, span, argv, literals)
			continue
		}
		if jsIdentifier.MatchString(trim) {
			if values, valueLiterals, ok := vars.argv(trim, call, span[0]); ok {
				argv, literals = append(argv, values...), append(literals, valueLiterals...)
				continue
			}
		}
		value, literal := jsStringValue(trim)
		argv = append(argv, value)
		literals = append(literals, literal)
	}
	return argv, literals, true
}

var (
	jsIdentifier = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	// const name = [, let name: Type = [ or a parameter name = [ with its
	// default, the type within one line and one declarator
	jsForHead      = regexp.MustCompile(`(?:^|[^\w$.])for$`)
	jsFunctionDecl = regexp.MustCompile(`(?m)(?:^|[;{}:])\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\b`)
	jsArrayDecl    = regexp.MustCompile(`(?:\b(?:const|let|var)\s+|[(,]\s*)([A-Za-z_$][\w$]*)\s*(?::[^=;,\n(){}]*)?=\s*\[`)
	jsWord         = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	jsPushCall     = regexp.MustCompile(`^\s*\.\s*push\s*\(`)
	jsReassign     = regexp.MustCompile(`^\s*=\s*\[`)
)

// jsArgvMaxPushes bounds the pushes read into an argv: a longer one is not
// read, so each read stays within a bound.
const jsArgvMaxPushes = 256

// jsArgvVars finds the arrays that variables of a file hold where a launch
// passes them. The declarations, the uses of each name, the blocks and the
// launches of the file are found once, and each name is judged once.
type jsArgvVars struct {
	raw, masked string
	indexed     bool
	decls       map[string][][]int // name -> [declaration start, name, open bracket, scope end, bad], in order
	uses        map[string][]int   // name -> offsets of the name, not as a member
	blockEnd    []int32            // offset -> end of the innermost {} around it
	launches    [][2]int           // open and close parenthesis of each launch, by open
	launchEnd   []int              // the furthest close of the launches up to each
	vars        map[int]*jsArgvVar // by declaration start
	opener      []int32            // offset -> the innermost bracket open before it, -1 for none
	closer      []int32            // offset of an open bracket -> its close, -1 for none
	hoisting    map[int32]bool     // the end of each block a function declaration stands in
	hoisted     map[int32]string   // the { of the body of each function declaration -> its name
	refs        map[string][]int   // the name of a function declaration -> the offsets of the other uses of it
	paramBody   map[int32]int32    // close of a parameter list -> the { of its body, -1 for none
	forSemi     map[int32]int32    // open of the head of a for -> its first ;
	reached     map[[2]int32]int   // a body and the scope of a declaration -> the first offset its function is reached from
	spent       int                // the brackets calledEarly passed for the file so far
	stepLimit   int                // the brackets reach may pass for the launch it walks for
}

// jsArgvVar is an array variable of a declaration, with the push and
// assignment statements of its block after it; ok is false for one whose
// name is used there any other way or declared there again.
type jsArgvVar struct {
	ok             bool
	start, at, end int
	scope          int32 // the end of the block it is visible in
	usedAt         int   // the first use of another kind, -1 for none
	mods           []jsArgvMod
	lastReset      []int // index of the last assignment up to each mod, -1 for none
}

// jsArgvMod is name.push(…) (open: its parenthesis) or name = [ (open: the
// bracket) as a statement.
type jsArgvMod struct {
	pos, open int
	push      bool
}

func (v *jsArgvVars) index() {
	v.indexed = true
	v.decls, v.uses, v.vars = map[string][][]int{}, map[string][]int{}, map[int]*jsArgvVar{}
	v.blockEnd = jsBlockEnds(v.masked)
	v.opener, v.closer = jsBrackets(v.masked)
	v.hoisting, v.hoisted, v.paramBody, v.forSemi = map[int32]bool{}, map[int32]string{}, map[int32]int32{}, map[int32]int32{}
	v.reached = map[[2]int32]int{}
	for _, m := range jsFunctionDecl.FindAllStringIndex(v.masked, -1) {
		v.hoisting[v.blockEnd[m[1]-1]] = true
		if name, body, ok := v.declBody(m[1]); ok {
			v.hoisted[int32(body)] = name
		}
	}
	for _, m := range jsArrayDecl.FindAllStringSubmatchIndex(v.masked, -1) {
		name := v.masked[m[2]:m[3]]
		scope, ok := v.declScope(m[0])
		bad := 0
		if !ok {
			bad = 1
		}
		v.decls[name] = append(v.decls[name], []int{m[0], m[2], m[1] - 1, scope, bad})
	}
	for _, m := range jsWord.FindAllStringIndex(v.masked, -1) {
		if m[0] > 0 && v.masked[m[0]-1] == '.' {
			continue
		}
		name := v.masked[m[0]:m[1]]
		v.uses[name] = append(v.uses[name], m[0])
	}
	furthest := -1
	for _, loc := range processLaunch.FindAllStringIndex(v.masked, -1) {
		open := loc[1] - 1
		end := patternkit.MatchingClose(v.masked, open)
		if end < 0 {
			continue
		}
		v.launches = append(v.launches, [2]int{open, end})
		furthest = max(furthest, end)
		v.launchEnd = append(v.launchEnd, furthest)
	}
}

// jsBlockEnds returns for each offset of code the offset of the } that
// closes the innermost block around it, or the length of code outside any.
func jsBlockEnds(code string) []int32 {
	closing := make([]int32, len(code))
	var stack []int
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '{':
			stack = append(stack, i)
		case '}':
			if len(stack) > 0 {
				closing[stack[len(stack)-1]] = int32(i)
				stack = stack[:len(stack)-1]
			}
		}
	}
	for _, open := range stack {
		closing[open] = int32(len(code))
	}
	ends := make([]int32, len(code)+1)
	stack = stack[:0]
	for i := 0; i < len(code); i++ {
		if len(stack) == 0 {
			ends[i] = int32(len(code))
		} else {
			ends[i] = closing[stack[len(stack)-1]]
		}
		switch code[i] {
		case '{':
			stack = append(stack, i)
		case '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	ends[len(code)] = int32(len(code))
	return ends
}

// inLaunch reports whether an offset is within the arguments of a launch.
func (v *jsArgvVars) inLaunch(at int) bool {
	i, _ := slices.BinarySearchFunc(v.launches, at, func(l [2]int, at int) int { return cmp.Compare(l[0], at) })
	return i > 0 && v.launchEnd[i-1] > at
}

// declScope returns the end of the block a declaration at is visible in:
// the block around it; for a parameter default (at its ( or ,) the body of
// the function, and for one in the head of a for the body of the loop. A
// function body that is an expression, a loop body without braces or a
// default that is no parameter is not found.
func (v *jsArgvVars) declScope(at int) (int, bool) {
	code := v.masked
	open := int(v.opener[at])
	if c := code[at]; c == '(' || c == ',' {
		if c == '(' {
			open = at
		}
		if open < 0 || code[open] != '(' {
			return 0, false
		}
		if v.forHead(open) && v.forUpdate(open, at) {
			// an assignment in the test or update of a for, not a declaration
			return 0, false
		}
		body, ok := v.paramsBody(int(v.closer[open]))
		if !ok {
			return 0, false
		}
		return int(v.blockEnd[body+1]), true
	}
	if open >= 0 && code[open] == '(' && v.forHead(open) {
		end := int(v.closer[open])
		if end < 0 {
			return 0, false
		}
		body := end + 1 + len(code[end+1:]) - len(strings.TrimLeft(code[end+1:], " \t\r\n"))
		if body+1 >= len(code) || code[body] != '{' {
			return 0, false
		}
		return int(v.blockEnd[body+1]), true
	}
	return int(v.blockEnd[at]), true
}

// forHead reports whether the parenthesis at open is the head of a for.
func (v *jsArgvVars) forHead(open int) bool {
	before := strings.TrimRight(v.masked[:open], " \t\r\n")
	return jsForHead.MatchString(before[max(0, len(before)-4):])
}

// forUpdate reports whether at, in the head of a for that opens at open,
// is past its first ;.
func (v *jsArgvVars) forUpdate(open, at int) bool {
	semi, seen := v.forSemi[int32(open)]
	if !seen {
		semi = int32(len(v.masked))
		if end := int(v.closer[open]); end > open {
			if i := strings.IndexByte(v.masked[open:end], ';'); i >= 0 {
				semi = int32(open + i)
			}
		}
		v.forSemi[int32(open)] = semi
	}
	return at > int(semi)
}

// paramsBody is jsParamBody once for each parameter list.
func (v *jsArgvVars) paramsBody(end int) (int, bool) {
	if end < 0 {
		return 0, false
	}
	if body, seen := v.paramBody[int32(end)]; seen {
		return int(body), body >= 0
	}
	body, ok := jsParamBody(v.masked, end)
	if !ok {
		body = -1
	}
	v.paramBody[int32(end)] = int32(body)
	return body, ok
}

// calledEarly reports whether call is in the body of a function declaration
// that stands after from and is named before last, or in one named in such
// a body: the function may run before the declaration or the writes up to
// last.
func (v *jsArgvVars) calledEarly(call, from, last int) bool {
	// launches whose walks are bounded each would together walk more than
	// the file: they share a bound in its size
	v.stepLimit = min(jsArgvMaxSteps, len(v.masked)+jsArgvMaxSteps-v.spent)
	steps := 0
	first, _ := v.reach(call, from, map[int32]int{}, &steps)
	v.spent += steps
	return first < last
}

// reach returns the first offset at which a function declaration around
// at, after from, is named, or one around such a name in turn, and the
// least depth of the walk's own bodies it came back to. A body's offset is
// kept once its walk is whole. math.MinInt when the walk is bounded.
func (v *jsArgvVars) reach(at, from int, active map[int32]int, steps *int) (int, int) {
	first, low := math.MaxInt, math.MaxInt
	// a bracket that holds from is the scope of the declaration: a call
	// of it declares anew. A use before from is early on its own, so the
	// walk from it may pass brackets that hold no from and keep its offset
	// for every declaration in the same scope.
	scope := v.opener[from]
	for open, n := v.opener[at], 0; open >= 0 && (int(open) > from || v.closer[open] >= 0 && int(v.closer[open]) < from); open, n = v.opener[open], n+1 {
		if *steps++; n >= jsArgvMaxDecls || *steps > v.stepLimit {
			return math.MinInt, low
		}
		name, hoisted := v.hoisted[open]
		if !hoisted {
			continue
		}
		key := [2]int32{open, scope}
		if r, ok := v.reached[key]; ok {
			first = min(first, r)
			continue
		}
		if depth, ok := active[open]; ok {
			low = min(low, depth)
			continue
		}
		refs := v.declRefs()[name]
		if name == "" || len(refs) > jsArgvMaxDecls {
			v.reached[key] = math.MinInt
			return math.MinInt, low
		}
		depth := len(active)
		active[open] = depth
		r, back := math.MaxInt, math.MaxInt
		for _, ref := range refs {
			up, l := v.reach(ref, from, active, steps)
			r, back = min(r, ref, up), min(back, l)
			if r == math.MinInt {
				break
			}
		}
		delete(active, open)
		if back >= depth {
			v.reached[key] = r
		}
		first, low = min(first, r), min(low, back)
		if first == math.MinInt {
			return first, low
		}
	}
	return first, low
}

// declBody returns the name of the function declaration whose keyword ends
// at at and the { of its body: past *, the <…> of its type parameters, its
// parameter list and a return type, whose own {…}, (…) and <…> are passed.
func (v *jsArgvVars) declBody(at int) (string, int, bool) {
	code := v.masked
	i := jsSkipSpace(code, at)
	if i < len(code) && code[i] == '*' {
		i = jsSkipSpace(code, i+1)
	}
	j := i
	for j < len(code) && (isJSWordByte(code[j])) {
		j++
	}
	name := code[i:j]
	if strings.IndexFunc(name, func(r rune) bool { return r >= 0x80 }) >= 0 {
		// a name the uses of jsWord do not find: its calls are unknown
		name = ""
	}
	i = jsSkipSpace(code, j)
	if i < len(code) && code[i] == '<' {
		if i = v.angleEnd(i); i < 0 {
			return "", 0, false
		}
		i = jsSkipSpace(code, i+1)
	}
	if i >= len(code) || code[i] != '(' || v.closer[i] < 0 {
		return "", 0, false
	}
	i = jsSkipSpace(code, int(v.closer[i])+1)
	if i < len(code) && code[i] == '{' {
		return name, i, true
	}
	if i >= len(code) || code[i] != ':' {
		return "", 0, false
	}
	if body := v.typedBody(i + 1); body >= 0 {
		return name, body, true
	}
	return "", 0, false
}

// typedBody returns the { of the body after the return type that starts at
// from, -1 for none: a { that follows a whole type opens the body, any
// other one a type.
func (v *jsArgvVars) typedBody(from int) int {
	code := v.masked
	typed := false
	for i := from; i < len(code); i++ {
		switch c := code[i]; {
		case c == '\n' && typed && jsWordAt(code, jsSkipSpace(code, i)):
			// a signature with no ; ends its line before the next one
			return -1
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		case c == '{' && typed:
			return i
		case c == '{' || c == '(' || c == '[':
			if v.closer[i] < 0 {
				return -1
			}
			i, typed = int(v.closer[i]), true
		case c == '<':
			if i = v.angleEnd(i); i < 0 {
				return -1
			}
			typed = true
		case isJSWordByte(c):
			j := i
			for j < len(code) && isJSWordByte(code[j]) {
				j++
			}
			typed = !jsTypeOperators[code[i:j]]
			i = j - 1
		case c == '\'' || c == '"' || c == '`':
			// a literal type, a template with its ${…} too: on to its
			// closing quote
			if k := strings.IndexByte(code[i+1:], c); k >= 0 {
				i += 1 + k
			} else {
				i = len(code)
			}
			typed = true
		case c == ';' || c == '}' || c == ')' || c == ']':
			return -1
		default:
			typed = false
		}
	}
	return -1
}

// jsTypeOperators are the words of a type that a type follows.
var jsTypeOperators = map[string]bool{"is": true, "asserts": true, "extends": true, "keyof": true, "typeof": true, "infer": true, "readonly": true, "unique": true, "new": true}

// angleEnd returns the > that closes the < at open, past the brackets and
// the => within it; -1 for none.
func (v *jsArgvVars) angleEnd(open int) int {
	code, depth := v.masked, 0
	for i := open; i < len(code); i++ {
		switch c := code[i]; {
		case c == '(' || c == '[' || c == '{':
			if v.closer[i] < 0 {
				return -1
			}
			i = int(v.closer[i])
		case c == '<':
			depth++
		case c == '>' && code[i-1] != '=':
			if depth--; depth == 0 {
				return i
			}
		case c == ';' || c == ')' || c == ']' || c == '}':
			return -1
		}
	}
	return -1
}

func jsSkipSpace(code string, i int) int {
	for i < len(code) && strings.ContainsRune(" \t\r\n", rune(code[i])) {
		i++
	}
	return i
}

// jsWordAt reports whether a word starts at i.
func jsWordAt(code string, i int) bool { return i < len(code) && isJSWordByte(code[i]) }

func isJSWordByte(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// declRefs returns the uses of the names of the function declarations,
// past each declaration's own name.
func (v *jsArgvVars) declRefs() map[string][]int {
	if v.refs != nil {
		return v.refs
	}
	v.refs = map[string][]int{}
	for _, name := range v.hoisted {
		v.refs[name] = nil
	}
	for _, m := range jsWord.FindAllStringIndex(v.masked, -1) {
		name := v.masked[m[0]:m[1]]
		refs, ok := v.refs[name]
		if !ok || len(refs) > jsArgvMaxDecls || strings.HasSuffix(strings.TrimRight(v.masked[:m[0]], " \t\r\n*"), "function") {
			continue
		}
		if m[0] > 0 && (v.masked[m[0]-1] == '.' || v.masked[m[0]-1] >= '0' && v.masked[m[0]-1] <= '9') {
			continue
		}
		v.refs[name] = append(refs, m[0])
	}
	return v.refs
}

// jsBrackets returns for each offset of code the innermost bracket opened
// before it and not closed, and for each open bracket its close.
func jsBrackets(code string) ([]int32, []int32) {
	opener, closer := make([]int32, len(code)+1), make([]int32, len(code)+1)
	var stack []int32
	for i := 0; i < len(code); i++ {
		opener[i], closer[i] = -1, -1
		if len(stack) > 0 {
			opener[i] = stack[len(stack)-1]
		}
		switch code[i] {
		case '(', '[', '{':
			stack = append(stack, int32(i))
		case ')', ']', '}':
			if len(stack) > 0 {
				closer[stack[len(stack)-1]] = int32(i)
				stack = stack[:len(stack)-1]
			}
		}
	}
	opener[len(code)], closer[len(code)] = -1, -1
	return opener, closer
}

// jsParamBody returns the { of the body of the function whose parameter
// list closes at end: after it, a return type or =>; a body that is an
// expression is not found.
func jsParamBody(code string, end int) (int, bool) {
	if end < 0 {
		return 0, false
	}
	i := end + 1
	for ; i < len(code); i++ {
		switch c := code[i]; {
		case c == '{':
			return i, i+1 < len(code)
		case c == '=' && i+1 < len(code) && code[i+1] == '>':
			rest := strings.TrimLeft(code[i+2:], " \t\r\n")
			at := len(code) - len(rest)
			return at, at+1 < len(code) && code[at] == '{'
		case c == ':' || c == ' ' || c == '\t' || c == '\r' || c == '\n':
		case i == end+1 || strings.TrimSpace(code[end+1:i]) == "":
			return 0, false
		case c == ';' || c == '}' || c == ')':
			return 0, false
		}
	}
	return 0, false
}

// jsArgvMaxDecls bounds the declarations of a name passed over back from a
// launch to the one whose block holds it.
const jsArgvMaxDecls = 64

// jsArgvMaxSteps bounds the brackets calledEarly passes for one launch; all
// launches of a file pass at most its length more.
const jsArgvMaxSteps = 4096

// judge reads the uses of the name of declaration d in its block after it:
// launches, push and assignment statements of the block, up to the first use
// of another kind (a declaration of the name again in the block is one). A
// parameter default of a function whose body is an expression is not read.
func (v *jsArgvVars) judge(name string, d int) *jsArgvVar {
	decl := v.decls[name][d]
	if vr, ok := v.vars[decl[0]]; ok {
		return vr
	}
	vr := &jsArgvVar{start: decl[0], at: decl[2], scope: int32(decl[3]), usedAt: -1}
	v.vars[decl[0]] = vr
	block := vr.scope
	if decl[4] != 0 || jsArgvVariable.MatchString(v.masked[decl[0]:decl[2]+1]) {
		return vr
	}
	if vr.end = patternkit.MatchingClose(v.masked, vr.at); vr.end < 0 {
		return vr
	}
	reset := -1
	uses := v.uses[name]
	first, _ := slices.BinarySearch(uses, decl[1])
	for _, use := range uses[first:] {
		if use > int(block) {
			break
		}
		if use == decl[1] || (use > vr.at && use < vr.end) || v.inLaunch(use) {
			continue
		}
		after := v.masked[use+len(name):]
		push, again := jsPushCall.FindStringIndex(after), jsReassign.FindStringIndex(after)
		if v.blockEnd[use] != block || !jsStatementStart(v.masked, use) || (push == nil && again == nil) {
			vr.usedAt = use
			break
		}
		if push != nil {
			vr.mods = append(vr.mods, jsArgvMod{pos: use, open: use + len(name) + push[1] - 1, push: true})
		} else {
			vr.mods = append(vr.mods, jsArgvMod{pos: use, open: use + len(name) + again[1] - 1})
			reset = len(vr.mods) - 1
		}
		vr.lastReset = append(vr.lastReset, reset)
	}
	vr.ok = true
	return vr
}

// jsStatementStart reports whether code at starts a statement: after ;, {
// or } and the space before it.
func jsStatementStart(code string, at int) bool {
	prev := strings.TrimRight(code[:at], " \t\r\n")
	return prev == "" || strings.ContainsRune(";{}", rune(prev[len(prev)-1]))
}

// argv returns the argv an array variable holds where a launch, whose
// callee starts at call, passes it at before: the array of the last
// declaration whose block holds the launch and what the push and assignment
// statements of that block before the launch make of it. A name declared
// again in the block, or used there any other way (a parameter, a push in
// another block or function, a spread, a call it is passed to) before the
// launch, is not read; nor is one changed or used so after a launch that is
// not a statement of the block, which may be in a function that runs later,
// or in a block with a function declaration, which may run before. An args, argv or
// options array is read where it is written, by jsArgvVariableFindings.
func (v *jsArgvVars) argv(name string, call, before int) ([]string, []bool, bool) {
	if !v.indexed {
		v.index()
	}
	decls := v.decls[name]
	d, _ := slices.BinarySearchFunc(decls, before, func(decl []int, at int) int { return cmp.Compare(decl[0], at) })
	for d--; d >= 0 && decls[d][3] < before; d-- {
		if len(decls)-d > jsArgvMaxDecls {
			return nil, nil, false
		}
	}
	if d < 0 {
		return nil, nil, false
	}
	vr := v.judge(name, d)
	if !vr.ok || vr.end >= before || (vr.usedAt >= 0 && vr.usedAt < before) {
		return nil, nil, false
	}
	n, _ := slices.BinarySearchFunc(vr.mods, before, func(m jsArgvMod, at int) int { return cmp.Compare(m.pos, at) })
	if (n < len(vr.mods) || vr.usedAt >= 0) && (v.blockEnd[call] != vr.scope || !jsStatementStart(v.masked, call) || v.hoisting[vr.scope]) {
		return nil, nil, false
	}
	last := vr.start
	if n > 0 {
		last = vr.mods[n-1].pos
	}
	if v.calledEarly(call, vr.start, last) {
		// the function may be called before the declaration or the writes
		// that precede it
		return nil, nil, false
	}
	open, end, from := vr.at, vr.end, 0
	if n > 0 && vr.lastReset[n-1] >= 0 {
		from = vr.lastReset[n-1]
		open = vr.mods[from].open
		if end = patternkit.MatchingClose(v.masked, open); end < 0 || end >= before {
			return nil, nil, false
		}
		from++
	}
	if n-from > jsArgvMaxPushes {
		return nil, nil, false
	}
	argv, literals := jsArrayValues(v.raw[open:end+1], v.masked[open:end+1])
	for _, mod := range vr.mods[from:n] {
		ranges, _ := scanCallArgRanges(v.masked, mod.open)
		for _, arg := range ranges {
			argv, literals = jsAppendConcatArg(v.raw[arg[0]:arg[1]], v.masked[arg[0]:arg[1]], argv, literals)
		}
	}
	return argv, literals, true
}

// jsConcatValues appends what .concat(...) calls after the array that starts
// the span add to it: the values of an array argument, or of the array a
// spread of it would give, and any other argument as one value. Other method
// calls in the chain, as .filter(Boolean), are passed over.
func jsConcatValues(raw, masked string, span [2]int, argv []string, literals []bool) ([]string, []bool) {
	at := span[0] + strings.IndexByte(masked[span[0]:span[1]], '[')
	end := patternkit.MatchingClose(masked, at)
	for end > 0 && end < span[1] {
		rest := masked[end+1 : span[1]]
		call := jsMethodCall.FindStringSubmatch(rest)
		if call == nil {
			break
		}
		open := end + len(call[0])
		ranges, close := scanCallArgRanges(masked, open)
		if close < 0 {
			break
		}
		end = close
		if call[1] != "concat" {
			continue
		}
		for _, arg := range ranges {
			argv, literals = jsAppendConcatArg(raw[arg[0]:arg[1]], masked[arg[0]:arg[1]], argv, literals)
		}
	}
	return argv, literals
}

// jsAppendConcatArg appends what one concat argument adds to the array: the
// values of an array, the arguments a spread array literal stands for, the
// array a spread can give, or else the argument as one value.
func jsAppendConcatArg(raw, masked string, argv []string, literals []bool) ([]string, []bool) {
	trim := strings.TrimSpace(masked)
	if inner, ok := strings.CutPrefix(trim, "..."); ok && strings.HasPrefix(strings.TrimSpace(inner), "[") {
		at := strings.Index(masked, "...") + 3
		for _, item := range jsArrayItems(masked[at:]) {
			argv, literals = jsAppendConcatArg(raw[at+item[0]:at+item[1]], masked[at+item[0]:at+item[1]], argv, literals)
		}
		return argv, literals
	}
	if branch, branchMask, ok := jsSpreadBranch(raw, masked); ok {
		values, valueLiterals := jsArrayValues(branch, branchMask)
		return append(argv, values...), append(literals, valueLiterals...)
	}
	if strings.HasPrefix(trim, "[") {
		values, valueLiterals := jsArrayValues(raw, masked)
		return append(argv, values...), append(literals, valueLiterals...)
	}
	return jsAppendArrayValue(raw, masked, argv, literals)
}

// jsMethodCall matches a method call that follows an array, up to its opening
// parenthesis, as .concat( or .filter(.
var jsMethodCall = regexp.MustCompile(`^\s*\.\s*([\w$]+)\s*\(`)

// jsArgvVariableFindings returns, by line, the effort below high that an argv
// array kept in args, argv or options passes after --effort; the array is
// read like the argv of a launch call, from masked code.
func jsArgvVariableFindings(raw, masked string) map[int]string {
	out := map[int]string{}
	for _, loc := range jsArgvVariable.FindAllStringIndex(masked, -1) {
		open := loc[1] - 1
		close := patternkit.MatchingClose(masked, open)
		if close < 0 {
			continue
		}
		argv, literals := jsArrayValues(raw[open:close+1], masked[open:close+1])
		if _, value := jsLaunchArgumentFindings("claude", argv, literals); value != "" {
			out[strings.Count(masked[:loc[0]], "\n")+1] = value
		}
	}
	return out
}

func jsLaunchArgumentFindings(command string, argv []string, literals []bool) (string, string) {
	name := strings.ToLower(command)
	var codexLine, cliLine string
	if name == "codex" || name == "codex.exe" {
		idx, sub := codexSubcommand(argv, literals, 0)
		if idx >= 0 && (sub == "exec" || sub == "e") && !hasArg(argv, literals, "--help") && !hasArg(argv, literals, "-h") {
			value, explicit := shellCodexOptions(argv, literals, 0)
			codexLine = codexEffortMessage(value, explicit)
		}
	}
	if isEffortCLIName(name) {
		for i, arg := range argv {
			var next string
			nextLiteral := i+1 < len(argv) && literals[i+1]
			if nextLiteral {
				next = argv[i+1]
			}
			if arg == "--effort" && i+1 < len(argv) && strings.HasPrefix(argv[i+1], jsConditionalLowArg) {
				cliLine = strings.TrimPrefix(argv[i+1], jsConditionalLowArg)
				continue
			}
			if value := effortArgumentValue(arg, next, nextLiteral); value != "" {
				cliLine = value
			}
		}
	}
	return codexLine, cliLine
}

func isEffortCLIName(name string) bool {
	return name == "claude" || name == "opencode" || strings.Contains(name, "anthropic") || strings.Contains(name, "openai")
}

func jsArrayValues(raw, masked string) ([]string, []bool) {
	values, literals := []string{}, []bool{}
	for _, item := range jsArrayItems(masked) {
		values, literals = jsAppendArrayValue(raw[item[0]:item[1]], masked[item[0]:item[1]], values, literals)
	}
	return values, literals
}

// jsArrayItems returns the offsets of the elements of the first array literal
// in masked code, the text between its commas.
func jsArrayItems(masked string) [][2]int {
	var items [][2]int
	open := strings.IndexByte(masked, '[')
	if open < 0 {
		return items
	}
	start, depth := open+1, 0
	for i := open + 1; i < len(masked); i++ {
		switch masked[i] {
		case '[', '{', '(':
			depth++
		case ']', '}', ')':
			if masked[i] == ']' && depth == 0 {
				return append(items, [2]int{start, i})
			}
			depth--
		case ',':
			if depth == 0 {
				items = append(items, [2]int{start, i})
				start = i + 1
			}
		}
	}
	return items
}

// jsConditionalLowArg marks an argv element whose expression can give an
// effort below high; the value follows the mark.
const jsConditionalLowArg = "\x00conditional-low-effort\x00"

// jsAppendArrayValue appends an argv element. A spread of an array that can
// pass a low effort appends that array; an element that can be a literal
// model_reasoning_effort setting below high becomes that literal; another
// element that can give a low effort carries jsConditionalLowArg.
func jsAppendArrayValue(raw, masked string, values []string, literals []bool) ([]string, []bool) {
	if at := strings.Index(masked, "..."); at >= 0 && strings.TrimSpace(masked[:at]) == "" {
		if branch, branchMask, ok := jsSpreadBranch(raw[at+3:], masked[at+3:]); ok {
			spread, spreadLiterals := jsArrayValues(branch, branchMask)
			return append(values, spread...), append(literals, spreadLiterals...)
		}
	}
	value, literal := jsLiteralValue(raw, masked)
	if !literal {
		if setting := jsLowCodexSetting(raw, masked); setting != "" {
			value, literal = setting, true
		} else if low := jsLowValue(raw, masked); low != "" {
			value = jsConditionalLowArg + low
		}
	}
	values = append(values, value)
	literals = append(literals, literal)
	return values, literals
}

// jsTypeKeyword matches the keyword of a type assertion or check, as in 'low'
// as const or 'low' satisfies Effort.
var jsTypeKeyword = regexp.MustCompile(`\s(?:as|satisfies)\s`)

// jsTypeAssertionStart returns the offset of a trailing type assertion or
// check in masked code: the last as or satisfies outside brackets whose type
// holds no ternary, comma or logical operator outside brackets; or -1.
func jsTypeAssertionStart(masked string) int {
	locs := jsTypeKeyword.FindAllStringIndex(masked, -1)
	for k := len(locs) - 1; k >= 0; k-- {
		at := locs[k][0]
		if jsBracketDepth(masked[:at]) != 0 {
			continue
		}
		if typ := masked[locs[k][1]:]; !jsTopLevelOperator(typ) {
			return at
		}
		return -1
	}
	return -1
}

// jsBracketDepth returns how many brackets masked code leaves open.
func jsBracketDepth(masked string) int {
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
	return depth
}

// jsTopLevelOperator tells whether masked code has, outside brackets, an
// operator a type cannot hold: ?, :, a comma, &&, || or ??.
func jsTopLevelOperator(masked string) bool {
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch c := masked[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?', ':', ',':
			if depth == 0 {
				return true
			}
		case '&', '|':
			if depth == 0 && i+1 < len(masked) && masked[i+1] == c {
				return true
			}
		}
	}
	return false
}

// jsTypeCastEnd returns the offset after a leading cast such as <Effort> or
// <Level<Effort>> in masked code, or -1.
func jsTypeCastEnd(masked string) int {
	if !strings.HasPrefix(masked, "<") {
		return -1
	}
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '<':
			depth++
		case '>':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// jsAlternatives calls visit with each value an expression can give, until
// visit returns true: either branch of a ternary but not its condition, the
// right side of ??, || and &&, the inside of parentheses and the argument of
// a call such as String(x), without a trailing type assertion. raw and masked
// are the same text, masked with literals blanked.
func jsAlternatives(raw, masked string, visit func(raw, masked string) bool) bool {
	lead := len(masked) - len(strings.TrimLeft(masked, " \t\r\n"))
	raw, masked = raw[lead:], masked[lead:]
	trimmed := len(strings.TrimRight(masked, " \t\r\n"))
	raw, masked = raw[:trimmed], masked[:trimmed]
	for {
		if at := jsTypeAssertionStart(masked); at > 0 {
			raw, masked = strings.TrimRight(raw[:at], " \t\r\n"), strings.TrimRight(masked[:at], " \t\r\n")
		} else if end := jsTypeCastEnd(masked); end > 0 {
			raw, masked = strings.TrimLeft(raw[end:], " \t\r\n"), strings.TrimLeft(masked[end:], " \t\r\n")
		} else {
			break
		}
	}
	if _, literal := jsLiteralValue(raw, masked); literal {
		return visit(raw, masked)
	}
	if consequent, consequentMask, alternate, alternateMask, ok := jsConditionalBranches(raw, masked); ok {
		return jsAlternatives(consequent, consequentMask, visit) || jsAlternatives(alternate, alternateMask, visit)
	}
	if at := jsTopLevelFallback(masked); at >= 0 {
		return jsAlternatives(raw[at+2:], masked[at+2:], visit)
	}
	if open := jsWholeCallOpen(masked); open >= 0 {
		return jsAlternatives(raw[open+1:len(raw)-1], masked[open+1:len(masked)-1], visit)
	}
	return visit(raw, masked)
}

// jsLowValue returns an effort below high that an expression can give as a
// literal (jsAlternatives), or "".
func jsLowValue(raw, masked string) string {
	low := ""
	jsAlternatives(raw, masked, func(raw, masked string) bool {
		if value, literal := jsLiteralValue(raw, masked); literal && effortValuePattern.MatchString(value) {
			low = strings.ToLower(value)
			return true
		}
		return false
	})
	return low
}

// jsLowCodexSetting returns a literal model_reasoning_effort setting below
// high that an expression can give, or "".
func jsLowCodexSetting(raw, masked string) string {
	setting := ""
	jsAlternatives(raw, masked, func(raw, masked string) bool {
		if value, literal := jsLiteralValue(raw, masked); literal && lowCodexSetting(value) {
			setting = value
			return true
		}
		return false
	})
	return setting
}

// lowCodexSetting tells a codex -c value that sets an effort below high.
func lowCodexSetting(value string) bool {
	effort, ok := strings.CutPrefix(strings.ToLower(value), "model_reasoning_effort=")
	return ok && effortValuePattern.MatchString(strings.Trim(effort, "\"'"))
}

// jsSpreadBranch returns the array literal of a spread expression to read in
// place of the spread: one that passes an effort below high, as
// ...(fast ? ['--effort', 'low'] : []), or else one that sets an effort, so
// that codex is not taken for running without one.
func jsSpreadBranch(raw, masked string) (string, string, bool) {
	if branch, branchMask, ok := jsSpreadBranchWith(raw, masked, true); ok {
		return branch, branchMask, true
	}
	return jsSpreadBranchWith(raw, masked, false)
}

// jsSpreadBranchWith returns the first array literal a spread expression can
// give that passes an effort below high (low) or any effort setting.
func jsSpreadBranchWith(raw, masked string, low bool) (string, string, bool) {
	var branch, branchMask string
	found := jsAlternatives(raw, masked, func(raw, masked string) bool {
		if !strings.HasPrefix(masked, "[") {
			return false
		}
		values, literals := jsArrayValues(raw, masked)
		for i, value := range values {
			if !literals[i] {
				continue
			}
			next, nextLiteral := "", i+1 < len(values) && literals[i+1]
			if nextLiteral {
				next = values[i+1]
			}
			sets := effortArgumentValue(value, next, nextLiteral) != "" || lowCodexSetting(value)
			if !low {
				sets = value == "--effort" || strings.HasPrefix(value, "--effort=") ||
					strings.HasPrefix(strings.ToLower(value), "model_reasoning_effort=")
			}
			if sets {
				branch, branchMask = raw, masked
				return true
			}
		}
		return false
	})
	return branch, branchMask, found
}

// jsTopLevelFallback returns the offset of the last top-level ??, || or && of
// an expression, whose right side is a value it can give, or -1.
func jsTopLevelFallback(masked string) int {
	depth, at := 0, -1
	for i := 0; i+1 < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?', '|', '&':
			if depth == 0 && masked[i+1] == masked[i] {
				at = i
				i++
			}
		}
	}
	return at
}

// jsWholeCallOpen returns the offset of the opening parenthesis of an
// expression that is all one parenthesized group or one call with a single
// argument, as (x) or String(x), or -1.
func jsWholeCallOpen(masked string) int {
	if !strings.HasSuffix(masked, ")") {
		return -1
	}
	open := strings.IndexByte(masked, '(')
	if open < 0 || strings.TrimLeft(masked[:open], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.") != "" {
		return -1
	}
	depth := 0
	for i := open; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 && i != len(masked)-1 {
				return -1
			}
		case ',':
			if depth == 1 {
				return -1
			}
		}
	}
	return open
}

// jsConditionalBranches returns the branches of a top-level ternary. Offsets
// are scanned in masked source so delimiters inside literals are ignored.
func jsConditionalBranches(raw, masked string) (string, string, string, string, bool) {
	depth, question := 0, -1
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?':
			if depth != 0 || i+1 < len(masked) && (masked[i+1] == '?' || masked[i+1] == '.') {
				continue
			}
			question = i
		}
		if question >= 0 {
			break
		}
	}
	if question < 0 {
		return "", "", "", "", false
	}
	depth, nested := 0, 0
	for i := question + 1; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '?':
			if depth == 0 && (i+1 >= len(masked) || masked[i+1] != '?' && masked[i+1] != '.') {
				nested++
			}
		case ':':
			if depth != 0 {
				continue
			}
			if nested > 0 {
				nested--
				continue
			}
			branch := question + 1
			return raw[branch:i], masked[branch:i], raw[i+1:], masked[i+1:], true
		}
	}
	return "", "", "", "", false
}

func scanCallArgRanges(source string, open int) ([][2]int, int) {
	ranges := [][2]int{}
	start, depth := open+1, 0
	var quote byte
	for i := open + 1; i < len(source); i++ {
		c := source[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
			continue
		case '(', '[', '{':
			depth++
		case ')':
			if depth == 0 {
				ranges = append(ranges, [2]int{start, i})
				return ranges, i
			}
			depth--
		case ']', '}':
			depth--
		case ',':
			if depth == 0 {
				ranges = append(ranges, [2]int{start, i})
				start = i + 1
			}
		}
	}
	return nil, -1
}

// jsLiteralValue returns the value of an expression that is one string
// literal: its masked text is blank between the quotes, unlike
// 'low' as 'low' or 'a' + 'b'.
func jsLiteralValue(raw, masked string) (string, bool) {
	value, literal := jsStringValue(raw)
	inner := strings.TrimSpace(masked)
	if !literal || len(inner) < 2 || strings.TrimSpace(inner[1:len(inner)-1]) != "" {
		return value, false
	}
	return value, true
}

// jsStringValue decodes one quoted JavaScript string literal.
func jsStringValue(s string) (string, bool) {
	return unquoteToken(strings.TrimSpace(s))
}

// wrapperName reports shell utilities that can precede a model executable.
func wrapperName(s string) bool {
	if directKillWrappers[s] {
		return true
	}
	switch s {
	case "xargs", "command", "exec":
		return true
	}
	return false
}

// goWrappedCommandIndex follows wrappers from the argv word at start to the
// command they run, as effortShellCommandIndex does for a shell call: -1
// when a word on the way is not a literal or no command is left.
func goWrappedCommandIndex(values []string, literals []bool, start int) int {
	i := start
	for i < len(values) && literals[i] {
		wrapper := values[i]
		if !wrapperName(wrapper) {
			return i
		}
		i++
		for i < len(values) && literals[i] && strings.HasPrefix(values[i], "-") {
			option := values[i]
			i++
			if wrapperOptionTakesValue(wrapper, option) && i < len(values) {
				i++
			}
		}
		if wrapper == "timeout" && i < len(values) {
			i++
		}
		for wrapper == "env" && i < len(values) && literals[i] && isAssignmentWord(values[i]) {
			i++
		}
	}
	return -1
}

// wrapperOptionTakesValue reports wrapper options that consume the next word.
func wrapperOptionTakesValue(cmd, opt string) bool {
	switch cmd {
	case "timeout":
		return opt == "-k" || opt == "--kill-after" || opt == "-s" || opt == "--signal"
	case "sudo":
		return opt == "-u" || opt == "-g" || opt == "-h" || opt == "-p" || opt == "-C" || opt == "-D"
	case "nice":
		return opt == "-n"
	case "xargs":
		return opt == "-I" || opt == "-i" || opt == "-n" || opt == "-s" || opt == "-d" || opt == "-P" || opt == "-L" || opt == "-a"
	case "env":
		return opt == "-u" || opt == "--unset" || opt == "-C" || opt == "--chdir"
	}
	return false
}

// isAssignmentWord recognizes a shell-style NAME=value word.
func isAssignmentWord(s string) bool {
	p := strings.SplitN(s, "=", 2)
	return len(p) == 2 && p[0] != "" && !strings.ContainsAny(p[0], " /\t")
}

// codexSubcommand finds exec/e while skipping codex global options.
func codexSubcommand(w []string, lit []bool, start int) (int, string) {
	for i := start; i < len(w); i++ {
		if !lit[i] {
			return -1, ""
		}
		a := w[i]
		if a == "exec" || a == "e" {
			return i, a
		}
		if a == "--" {
			return -1, ""
		}
		if strings.HasPrefix(a, "-") {
			if (a == "-c" || a == "--config" || a == "-a" || a == "--ask-for-approval" || a == "--model" || a == "-m" || a == "-p" || a == "--profile") && i+1 < len(w) {
				i++
			}
			continue
		}
		return -1, ""
	}
	return -1, ""
}

// shellCodexOptions reports low effort and explicit profile/config options.
func shellCodexOptions(w []string, lit []bool, start int) (string, bool) {
	explicit := false
	for i := start; i < len(w); i++ {
		if !lit[i] {
			continue
		}
		a := w[i]
		if a == "-p" || a == "--profile" {
			explicit = true
			if i+1 < len(w) {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--profile=") {
			explicit = true
			continue
		}
		if a == "-c" || a == "--config" {
			if i+1 < len(w) {
				if !lit[i+1] {
					explicit = true
					i++
					continue
				}
				v := w[i+1]
				if strings.HasPrefix(strings.ToLower(v), "model_reasoning_effort=") {
					explicit = true
					effort := strings.SplitN(v, "=", 2)[1]
					if effortValuePattern.MatchString(strings.Trim(effort, "\"'")) {
						return strings.ToLower(strings.Trim(effort, "\"'")), true
					}
				}
				i++
				continue
			}
			continue
		}
		if strings.HasPrefix(a, "-cmodel_reasoning_effort=") {
			v := strings.SplitN(a, "=", 2)[1]
			if effortValuePattern.MatchString(strings.Trim(v, "\"'")) {
				return strings.ToLower(strings.Trim(v, "\"'")), true
			}
			return "", true
		}
		if strings.HasPrefix(a, "--config=") || strings.HasPrefix(a, "-c=") {
			config := strings.SplitN(a, "=", 2)[1]
			if strings.HasPrefix(strings.ToLower(config), "model_reasoning_effort=") {
				v := strings.SplitN(config, "=", 2)[1]
				if low := literalEffort(v); low != "" {
					return low, true
				}
				return "", true
			}
		}
	}
	return "", explicit
}

// hasArg reports whether literal arguments contain a target token.
func hasArg(w []string, lit []bool, target string) bool {
	for i, s := range w {
		if i < len(lit) && lit[i] && s == target {
			return true
		}
	}
	return false
}
