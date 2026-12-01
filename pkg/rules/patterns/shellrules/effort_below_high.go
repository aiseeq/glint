package shellrules

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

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
	effortValuePattern     = regexp.MustCompile(`(?i)^(low|medium|minimal|none)$`)
	providerContextPattern = regexp.MustCompile(`(?i)\b(?:claude|codex|opencode|anthropic|openai|reasoning)\b`)
	// A model family, with a version right after it (qwen3-coder, llama3.1).
	modelFamilyContextPattern = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.])(?:[\w.-]+/)*(?:claude|anthropic|sonnet|haiku|opus|fable|gpt|chatgpt|codex|gemini|gemma|llama|mistral|mixtral|codestral|qwen|deepseek|grok|kimi|glm)\d*(?:$|[^A-Za-z0-9_])`)
	// Model names that are also common words, names and variables (sol,
	// luna, o1) name a model only where a model is named: the value of a
	// Model key or of a variable named for a model.
	modelNamePattern = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.])(?:[\w.-]+/)*(?:o[1-9]|sol|luna)(?:$|[^A-Za-z0-9_])`)
	// A name for a model (a variable, key or flag whose name holds model)
	// where it is set, compared or passed: its value follows.
	modelValueHead = regexp.MustCompile(`(?i)(?:^|[^\w$-])(-{0,2})\$?\{?[\w-]*model[\w-]*\}?(?:\\?["'])?`)
	// case "$MODEL" in: the patterns that follow are values of the model.
	modelCaseHead = regexp.MustCompile(`(?i)^\s*case\s+\S*model\S*\s+in\b`)
	modelCaseEnd  = regexp.MustCompile(`\besac\b`)
	// sol, luna and o1-o9 as a word of such a value, with one provider
	// segment before (openai/o3) but not in a path (./models/luna).
	modelValueToken        = regexp.MustCompile(`[\w./-]+`)
	modelValueWord         = regexp.MustCompile(`(?i)^(?:[A-Za-z][\w.-]*/)?(?:o[1-9]|sol|luna)(?:-[\w.-]*|\.v?\d[\w.-]*)?$`)
	modelParamDefault      = regexp.MustCompile(`(\$\{\w+):?[-=?+]`)
	modelJQArg             = regexp.MustCompile(`--arg\s+$`)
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
	if ctx.IsGoFile() && goModelSDKImport(ctx.GoAST) {
		return true
	}
	if ctx.IsGoFile() && ctx.GoAST != nil {
		return goASTHasModelContext(ctx.GoAST)
	}
	code := lines
	if ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile() {
		code = helpers.FileJSCode(ctx)
	}
	for _, line := range code {
		if providerContextPattern.MatchString(line) || modelFamilyContextPattern.MatchString(line) {
			return true
		}
	}
	if modelValueLines(ctx, lines, code) {
		return true
	}
	if (ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()) && jsHasModelLaunch(ctx) {
		return true
	}
	return false
}

type modelValueKind int

const (
	modelValueShell modelValueKind = iota
	modelValueMake
	modelValueJS
)

// modelValueLines reports whether a line of the file gives a model name
// that is also a common word (sol, luna, o3) as the value of a name for a
// model: MODEL=${MODEL:-o3}, MODELS=(o3 sol), [[ $MODEL == o3 ]], --model
// o4-mini, MODEL := $(or $(M),o3), { model: 'luna' }, or a pattern of case
// "$MODEL" in. A word of text (echo "model review with o3") or another key
// of the same object is no value of it.
func modelValueLines(ctx *core.FileContext, lines, code []string) bool {
	kind, text := modelValueShell, lines
	switch {
	case ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile():
		kind, text = modelValueJS, helpers.FileJSText(ctx)
	case ctx.IsMakefile():
		kind = modelValueMake
	}
	textAt := shellTextAt(kind, text)
	inCase := false
	for i, line := range text {
		if kind == modelValueShell {
			switch loc := modelCaseHead.FindStringIndex(line); {
			case inCase && modelCaseEnd.MatchString(line):
				inCase = false
			case inCase:
				if modelCasePattern(line) {
					return true
				}
			case loc != nil:
				if modelCasePattern(line[loc[1]:]) {
					return true
				}
				inCase = !modelCaseEnd.MatchString(line[loc[1]:])
			}
		}
		codeLine := ""
		if kind == modelValueJS && i < len(code) {
			codeLine = code[i]
		}
		if modelValueLine(line, codeLine, kind, func(col int) (bool, bool) { return textAt(i, col) }) {
			return true
		}
	}
	return false
}

// modelCasePattern reports whether the pattern of a case item, the text
// before its ), lists a model.
func modelCasePattern(line string) bool {
	pattern, _, found := strings.Cut(strings.TrimLeft(strings.TrimSpace(line), "("), ")")
	if !found {
		return false
	}
	for word := range strings.SplitSeq(pattern, "|") {
		if modelValueWord.MatchString(strings.TrimRight(strings.Trim(strings.TrimSpace(word), `"'*?`), ".")) {
			return true
		}
	}
	return false
}

// shellString returns where the quoted string that a line running to s
// ends within starts, past its quote, or -1 when s ends outside quotes: a
// Makefile recipe and a shell file that does not parse read so.
func shellString(s string) int {
	start, quote := -1, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quote != '\'':
			i++
		case quote == 0 && (c == '"' || c == '\''):
			start, quote = i+1, c
		case c == quote:
			start, quote = -1, 0
		}
	}
	return start
}

// shellStringCode returns the code bash passes for text of a string, in "
// when dq: \" is a quote of the code.
func shellStringCode(text string, dq bool) string {
	if !dq {
		return text
	}
	return strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`").Replace(text)
}

// shellTextAt returns for a line and a column whether a string holds it and
// whether the code of that string up to the column leaves a { or a call's (
// open (openGroup): a string, or an argument of echo or printf, holds no
// value of a setting but one of JSON form, or any in ' within an object.
// Code and the text of a heredoc hold none. A shell file reads by its
// syntax tree, a Makefile and a file that does not parse by its quotes.
func shellTextAt(kind modelValueKind, lines []string) func(i, col int) (bool, bool) {
	if kind == modelValueJS {
		return func(int, int) (bool, bool) { return false, false }
	}
	var tree *shellText
	parsed := false
	return func(i, col int) (bool, bool) {
		if !parsed && kind == modelValueShell {
			tree, parsed = parseShellText(lines), true
		}
		if tree != nil {
			return tree.at(i, col)
		}
		str := shellString(lines[i][:col])
		if str < 0 {
			return false, false
		}
		var g groupScan
		g.feed(shellStringCode(lines[i][str:col], str > 0 && lines[i][str-1] == '"'))
		return true, g.open()
	}
}

// shellText is the text of a shell file by its syntax tree: its strings
// and the arguments of echo and printf, and the commands of their own
// within them ($(…)). A heredoc body is none: the tree holds no string in
// it. Spans go by byte offset, ordered by start, the outer of two that
// start together first; parent is the span that holds each.
type shellText struct {
	src       string
	lineStart []int
	spans     []shellSpan
	parent    []int
	// the code of a span read so far: keys come in order, so each string
	// is read once however many keys it holds
	read map[int]*spanRead
}

// spanRead is the code of a string read up to an offset.
type spanRead struct {
	to    int
	group groupScan
}

// shellSpan is a range of byte offsets; text is where its text starts, -1
// for a command of its own.
type shellSpan struct {
	from, to, text int
	dq             bool
}

// parseShellText returns the text of a shell file; nil when it does not
// parse.
func parseShellText(lines []string) *shellText {
	src := strings.Join(lines, "\n")
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		// Expected for a file outside the bash grammar (zsh, a template):
		// it reads by its quotes.
		return nil
	}
	t := &shellText{src: src, lineStart: make([]int, len(lines)), read: map[int]*spanRead{}}
	for i := 1; i < len(lines); i++ {
		t.lineStart[i] = t.lineStart[i-1] + len(lines[i-1]) + 1
	}
	add := func(n syntax.Node, skip int, dq bool) {
		from := int(n.Pos().Offset())
		text := from + skip
		if skip < 0 {
			text = -1
		}
		t.spans = append(t.spans, shellSpan{from, int(n.End().Offset()), text, dq})
	}
	// $"…" and $'…' open their text past $ and the quote
	quote := func(dollar bool) int {
		if dollar {
			return 2
		}
		return 1
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.DblQuoted:
			add(x, quote(x.Dollar), true)
		case *syntax.SglQuoted:
			add(x, quote(x.Dollar), false)
		case *syntax.CmdSubst:
			add(x, -1, false)
		case *syntax.CallExpr:
			if len(x.Args) > 1 && (x.Args[0].Lit() == "echo" || x.Args[0].Lit() == "printf") {
				for _, arg := range x.Args[1:] {
					add(arg, 0, false)
				}
			}
		}
		return true
	})
	// the walk meets a node before those within it, so of two that start
	// together the outer stays first
	slices.SortStableFunc(t.spans, func(a, b shellSpan) int { return cmp.Compare(a.from, b.from) })
	t.parent = make([]int, len(t.spans))
	var open []int
	for k, span := range t.spans {
		for len(open) > 0 && t.spans[open[len(open)-1]].to <= span.from {
			open = open[:len(open)-1]
		}
		t.parent[k] = -1
		if len(open) > 0 {
			t.parent[k] = open[len(open)-1]
		}
		open = append(open, k)
	}
	return t
}

// at returns whether a string holds column col of line i and whether its
// code up to it leaves a group open. The span that starts last at or before
// the column holds it, or one that holds that span does.
func (t *shellText) at(i, col int) (bool, bool) {
	at := t.lineStart[i] + col
	k := sort.Search(len(t.spans), func(k int) bool { return t.spans[k].from > at }) - 1
	// a string that a key's own quote opens ("…", $"…") does not hold the
	// key
	for k >= 0 && (t.spans[k].to <= at || at < t.spans[k].text) {
		k = t.parent[k]
	}
	if k < 0 || t.spans[k].text < 0 {
		return false, false
	}
	span := t.spans[k]
	r := t.read[k]
	if r == nil || r.to > at {
		r = &spanRead{to: span.text}
		t.read[k] = r
	}
	r.group.feed(shellStringCode(t.src[r.to:at], span.dq))
	r.to = at
	return true, r.group.open()
}

// groupScan reads the code of a shell string piece by piece and tells
// whether it leaves a { or a call's ( open: a key past it is one of an
// object or of keyword arguments (JavaScript, Python, Ruby). Brackets in
// the code's own strings and comments (a // that starts its line, /* … */)
// are text.
type groupScan struct {
	groups  []bool // each bracket left open: whether it is a { or a call's (
	quote   byte   // the quote of a string of the code, or / and * for a comment
	prev    byte   // the byte read before the next one
	escaped bool   // the next byte is escaped
	code    bool   // code other than blanks stands on the line so far
	slash   bool   // the previous byte is a / that starts its line
}

func (g *groupScan) feed(s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		first := !g.code && c == '/'
		switch {
		case g.escaped:
			g.escaped = false
		case g.quote == '/':
			if c == '\n' {
				g.quote = 0
			}
		case g.quote == '*':
			if c == '/' && g.prev == '*' {
				g.quote, c = 0, ' '
			}
		case c == '\\':
			g.escaped = true
		case g.quote != 0:
			if c == g.quote {
				g.quote = 0
			}
		case c == '/' && g.slash:
			g.quote = '/'
		case c == '*' && g.prev == '/':
			g.quote = '*'
		case c == '\'' || c == '"' || c == '`':
			g.quote = c
		case c == '{' || c == '(' || c == '[':
			g.groups = append(g.groups, c == '{' || c == '(' && isWordByte(g.prev))
		case (c == '}' || c == ')' || c == ']') && len(g.groups) > 0:
			g.groups = g.groups[:len(g.groups)-1]
		}
		g.slash = first && g.quote == 0
		g.code = c != '\n' && (g.code || c != ' ' && c != '\t')
		g.prev = c
	}
}

// open reports whether the code read so far leaves a { or a call's ( open.
func (g *groupScan) open() bool { return slices.Contains(g.groups, true) }

func isWordByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func modelValueLine(line, codeLine string, kind modelValueKind, textAt func(col int) (bool, bool)) bool {
	for _, m := range modelValueHead.FindAllStringSubmatchIndex(line, -1) {
		if kind == modelValueJS {
			// the name must stand in code, not in a string
			at := m[0] + strings.Index(strings.ToLower(line[m[0]:m[1]]), "model")
			if at >= len(codeLine) || codeLine[at] != line[at] {
				continue
			}
		}
		// a key that starts its line (YAML in a heredoc), stands in quotes
		// (JSON, escaped too) or after { or , (a jq object) takes : too
		quoted := m[2] > 0 && strings.ContainsRune(`"'`, rune(line[m[2]-1])) && line[m[1]-1] == line[m[2]-1]
		name := m[3] + len(line[m[3]:m[1]]) - len(strings.TrimLeft(line[m[3]:m[1]], "${"))
		before := strings.TrimRight(line[:name], " \t")
		key := kind == modelValueJS || quoted || strings.Trim(before, " \t-") == "" || strings.HasSuffix(before, "{") || strings.HasSuffix(before, ",")
		// JSON or a jq program in a shell string takes after : and |= a
		// value of JSON form; text that reads so, as echo "{model: o3}",
		// has none. A heredoc, YAML and a parameter default take any.
		start := m[2] // where the key starts, with its quote
		if quoted {
			start--
		}
		// a key in a { or a call's ( open within the string, on its line or
		// above, is one of an object or of keyword arguments, whose value
		// may be a string in '
		strict, object := false, false
		if !strings.HasSuffix(before, "${") {
			strict, object = textAt(start)
		}
		// jq --arg model o3 names its value after a space, as a flag does
		flag := m[3] > m[2] || modelJQArg.MatchString(line[:m[2]])
		if value, ok := modelValueAfter(line[m[1]:], flag, key, strict, object, kind); ok && modelValueNames(value) {
			return true
		}
	}
	return false
}

// modelValueAfter returns the value that follows a name for a model: after
// =, :=, ?=, +=, |=, == or != (and : of a key in TypeScript or of one that
// starts its line, is quoted or follows { or ,), or after the space
// of a flag. A Makefile value runs to the end of the line, any other to the
// end of the shell word or literal.
func modelValueAfter(rest string, flag, key, strict, object bool, kind modelValueKind) (string, bool) {
	trimmed := strings.TrimLeft(rest, " \t")
	value := ""
	switch {
	case strings.HasPrefix(trimmed, "=="), strings.HasPrefix(trimmed, "!="), strings.HasPrefix(trimmed, ":="),
		strings.HasPrefix(trimmed, "?="), strings.HasPrefix(trimmed, "+="):
		value = trimmed[2:]
	case strings.HasPrefix(trimmed, "|="), key && strings.HasPrefix(trimmed, ":"):
		value = strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(trimmed, "|="), ":"), " \t")
		// in a shell string: a string, an array, an object or a group
		if strict && !strings.HasPrefix(strings.TrimPrefix(value, `\`), `"`) && (value == "" || !strings.ContainsRune("[{(", rune(value[0]))) && (!object || !strings.HasPrefix(value, "'")) {
			return "", false
		}
	case strings.HasPrefix(trimmed, "="):
		value = trimmed[1:]
	case flag && len(trimmed) < len(rest):
		value = trimmed
	default:
		return "", false
	}
	value = strings.TrimLeft(value, " \t")
	if kind == modelValueMake {
		return value, true
	}
	return modelValueWordOf(value), true
}

// modelValueWordOf returns the shell word or literal value starts with:
// quotes and brackets kept whole, to a space, ;, &, |, , or a closing
// bracket outside them.
func modelValueWordOf(value string) string {
	depth := 0
	var quote byte
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '{' || c == '[':
			depth++
		case c == ')' || c == '}' || c == ']':
			if depth == 0 {
				return value[:i]
			}
			depth--
		case depth == 0 && strings.IndexByte(" \t;&|,", c) >= 0:
			return value[:i]
		}
	}
	return value
}

// modelValueNames reports whether a word of a value names a model: a
// variable it expands ($MODEL_DIR/sol) does not.
func modelValueNames(value string) bool {
	// the default of ${M-o3} and ${1:-sol} is a word of its own
	value = modelParamDefault.ReplaceAllString(value, "$1 ")
	for _, loc := range modelValueToken.FindAllStringIndex(value, -1) {
		if loc[0] > 0 && value[loc[0]-1] == '$' {
			continue
		}
		if modelValueWord.MatchString(strings.TrimLeft(value[loc[0]:loc[1]], "-")) {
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
	for _, loc := range processLaunch.FindAllStringIndex(masked, -1) {
		command, ok := jsLaunchCommand(raw, masked, loc[1]-1)
		if !ok || !isModelCLI(command) {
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
	var bodies []*ast.BlockStmt
	ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
		switch fn := n.(type) {
		case *ast.FuncDecl:
			bodies = append(bodies, fn.Body)
		case *ast.FuncLit:
			bodies = append(bodies, fn.Body)
		case *ast.CallExpr:
			goLaunchCallFindings(ctx, fn, innermostBody(bodies, fn), codex, cli)
		}
		return true
	})
	return codex, cli
}

// innermostBody returns the function body of bodies that holds n most
// closely, or nil outside any.
func innermostBody(bodies []*ast.BlockStmt, n ast.Node) *ast.BlockStmt {
	var inner *ast.BlockStmt
	for _, body := range bodies {
		if body != nil && body.Pos() <= n.Pos() && n.End() <= body.End() && (inner == nil || body.Pos() > inner.Pos()) {
			inner = body
		}
	}
	return inner
}

func goLaunchCallFindings(ctx *core.FileContext, call *ast.CallExpr, body *ast.BlockStmt, codex, cli map[int]string) {
	name := goCallName(call.Fun)
	if !strings.Contains(name, "Command") {
		return
	}
	args := call.Args
	if call.Ellipsis.IsValid() && len(args) > 0 {
		last := len(args) - 1
		args = append(slices.Clone(args[:last]), goSliceElements(body, args[last], call.Pos(), 0)...)
	}
	values, literals := goCallArguments(args)
	line := ctx.GoFileSet.Position(call.Pos()).Line
	if goCodexLaunchFinding(values, literals, name, line, codex) {
		return
	}
	goCLIlaunchFinding(values, literals, name, line, cli)
}

// goSliceElements returns the elements a []string expression spread into a
// call gives before at: a slice literal, append to a slice, or a variable
// of body with the slice its assignments before at leave in it. An element
// it cannot follow is left out.
func goSliceElements(body *ast.BlockStmt, expr ast.Expr, at token.Pos, depth int) []ast.Expr {
	if depth > 4 {
		return nil
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.CompositeLit:
		return e.Elts
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); !ok || id.Name != "append" || len(e.Args) == 0 {
			return nil
		}
		elems := goSliceElements(body, e.Args[0], at, depth+1)
		return append(slices.Clone(elems), goAppendedElements(body, e, at, depth)...)
	case *ast.Ident:
		return goVariableElements(body, e.Name, at, depth)
	}
	return nil
}

// goAppendedElements returns what an append call adds after its first
// argument, with a spread last argument followed.
func goAppendedElements(body *ast.BlockStmt, call *ast.CallExpr, at token.Pos, depth int) []ast.Expr {
	added := call.Args[1:]
	if !call.Ellipsis.IsValid() || len(added) == 0 {
		return added
	}
	last := len(added) - 1
	return append(slices.Clone(added[:last]), goSliceElements(body, added[last], at, depth+1)...)
}

// goVariableElements follows the assignments to a slice variable of body
// before at: a new value replaces the elements, append(name, …) adds to them.
func goVariableElements(body *ast.BlockStmt, name string, at token.Pos, depth int) []ast.Expr {
	if body == nil {
		return nil
	}
	var elems []ast.Expr
	set := func(rhs ast.Expr) {
		if call, ok := ast.Unparen(rhs).(*ast.CallExpr); ok && len(call.Args) > 0 {
			if fun, ok := call.Fun.(*ast.Ident); ok && fun.Name == "append" {
				if first, ok := ast.Unparen(call.Args[0]).(*ast.Ident); ok && first.Name == name {
					elems = append(elems, goAppendedElements(body, call, at, depth)...)
					return
				}
			}
		}
		elems = goSliceElements(body, rhs, at, depth+1)
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil || n.Pos() >= at {
			return false
		}
		switch s := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == name && len(s.Lhs) == len(s.Rhs) {
					set(s.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, id := range s.Names {
				if id.Name == name && i < len(s.Values) {
					set(s.Values[i])
				}
			}
		}
		return true
	})
	return elems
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
	if command >= len(values) || !literals[command] || (values[command] != "codex" && values[command] != "codex.exe") {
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
	if commandIndex >= len(values) || !literals[commandIndex] || !goCLICommand(values[commandIndex]) {
		return
	}
	for i, arg := range values {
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
	for _, unit := range src.Units() {
		file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(unit.Text), ctx.Path)
		if err != nil { //nolint:silent-error-handling // Parse each logical unit independently; a malformed one must not hide later lines.
			continue
		}
		analyzeShellUnit(file, unit, settings, codex)
	}
	return settings, codex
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

func analyzeShellUnit(file *syntax.File, unit patternkit.ShellLine, settings, codex map[int]string) {
	syntax.Walk(file, func(n syntax.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Assign:
			analyzeShellAssign(node, unit, settings)
		case *syntax.CallExpr:
			analyzeShellCall(node, unit, settings, codex)
		}
		return true
	})
}

func analyzeShellAssign(assign *syntax.Assign, unit patternkit.ShellLine, settings map[int]string) {
	named := assign.Name != nil && effortVariable(assign.Name.Value)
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
		if ok && isDefaultExpansion(param) && param.Exp.Word != nil && (named || param.Param != nil && effortVariable(param.Param.Value)) {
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

func analyzeShellCall(call *syntax.CallExpr, unit patternkit.ShellLine, settings, codex map[int]string) {
	words, literals := shellCallWords(call)
	if len(words) > 0 && literals[0] && words[0] == ":" {
		for _, arg := range call.Args[1:] {
			syntax.Walk(arg, func(node syntax.Node) bool {
				param, ok := node.(*syntax.ParamExp)
				if ok && param.Exp != nil && (param.Exp.Op == syntax.AssignUnset || param.Exp.Op == syntax.AssignUnsetOrNull) && param.Exp.Word != nil && param.Param != nil && effortVariable(param.Param.Value) {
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
	for _, loc := range processLaunch.FindAllStringIndex(joined, -1) {
		open := loc[1] - 1
		command, ok := jsLaunchCommand(raw, joined, open)
		if !ok || !isModelCLI(command) {
			continue
		}
		argv, literals, ok := jsLaunchArgv(raw, joined, open)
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

func jsLaunchArgv(raw, masked string, open int) ([]string, []bool, bool) {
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
			if values, valueLiterals, ok := jsVariableArgv(raw, masked, trim, span[0]); ok {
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

var jsIdentifier = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)

// jsVariableArgv returns the argv an array variable holds where a launch
// passes it: the array last assigned to it before, with or without a type,
// and the values push adds to it between. An args, argv or options array is
// read where it is written, by jsArgvVariableFindings.
func jsVariableArgv(raw, masked, name string, before int) ([]string, []bool, bool) {
	assigned := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\s*(?::[^=;]*)?=\s*\[`)
	locs := assigned.FindAllStringIndex(masked[:before], -1)
	if len(locs) == 0 {
		return nil, nil, false
	}
	loc := locs[len(locs)-1]
	if jsArgvVariable.MatchString(masked[loc[0]:loc[1]]) {
		return nil, nil, false
	}
	at := loc[1] - 1
	end := patternkit.MatchingClose(masked, at)
	if end < 0 || end >= before {
		return nil, nil, false
	}
	argv, literals := jsArrayValues(raw[at:end+1], masked[at:end+1])
	push := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\s*\.\s*push\s*\(`)
	for _, call := range push.FindAllStringIndex(masked[end:before], -1) {
		ranges, _ := scanCallArgRanges(masked, end+call[1]-1)
		for _, arg := range ranges {
			argv, literals = jsAppendConcatArg(raw[arg[0]:arg[1]], masked[arg[0]:arg[1]], argv, literals)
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
