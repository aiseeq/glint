package patternkit

import (
	"regexp"
	"sort"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"gopkg.in/yaml.v3"
)

// ShellLine is one logical command line of a shell script or a make recipe:
// physical lines joined at their trailing backslash. In a make recipe the
// leading tab and the @, - and + prefixes are dropped and $$ reads as $, so
// the text is what the shell runs.
type ShellLine struct {
	Text   string
	starts []int // offset in text where each physical line begins
	Nums   []int // the 1-based number of each of those physical lines
	block  int   // make: index of the recipe; a script is one block
}

// LineAt returns the physical line of an offset in the text.
func (l ShellLine) LineAt(offset int) int {
	i := max(sort.Search(len(l.starts), func(i int) bool { return l.starts[i] > offset })-1, 0)
	return l.Nums[i]
}

// BlockID identifies a shell block such as a graft step.
func (l ShellLine) BlockID() int { return l.block }

// lineBuilder joins physical lines into a logical one.
type lineBuilder struct {
	text   strings.Builder
	starts []int
	nums   []int
}

// add appends a physical line.
func (b *lineBuilder) add(num int, text string) {
	b.starts = append(b.starts, b.text.Len())
	b.nums = append(b.nums, num)
	b.text.WriteString(text)
}

// addLine appends a logical line with its physical lines.
func (b *lineBuilder) addLine(l ShellLine) {
	base := b.text.Len()
	for j := range l.starts {
		b.starts = append(b.starts, base+l.starts[j])
		b.nums = append(b.nums, l.Nums[j])
	}
	b.text.WriteString(l.Text)
}

// line returns the logical line built so far.
func (b *lineBuilder) line(block int) ShellLine {
	return ShellLine{Text: b.text.String(), starts: b.starts, Nums: b.nums, block: block}
}

// ShellSource is a script or a make file read as shell.
type ShellSource struct {
	Ctx   *core.FileContext
	Make  bool
	Graft bool
	Lines []ShellLine
	// MakeShell is the SHELL a make file sets outside its recipes, "" when
	// it sets none; makeFlags its .SHELLFLAGS.
	MakeShell, MakeFlags string
}

// ReadShell returns the shell of a script (.sh) or of the recipes of a make
// file; false for any other file.
func ReadShell(ctx *core.FileContext) (*ShellSource, bool) {
	switch {
	case ctx.IsShellFile():
		return &ShellSource{Ctx: ctx, Lines: scriptLines(ctx.Lines)}, true
	case ctx.IsMakefile():
		src := &ShellSource{Ctx: ctx, Make: true}
		src.Lines = recipeLines(ctx.Lines, src)
		return src, true
	}
	return nil, false
}

// ReadGraftShell reads each sh: scalar in a .graft.yaml file as an independent
// shell script. Literal and quoted YAML scalars retain their source line.
func ReadGraftShell(ctx *core.FileContext) (*ShellSource, bool) {
	if !ctx.IsGraftConfig() {
		return nil, false
	}
	var doc yaml.Node
	if yaml.Unmarshal(ctx.Content, &doc) != nil {
		return nil, false
	}
	src := &ShellSource{Ctx: ctx, Graft: true}
	if len(doc.Content) == 0 {
		return src, true
	}
	root := doc.Content[0]
	tasks := mappingValue(root, "tasks")
	block := 0
	if tasks != nil && tasks.Kind == yaml.MappingNode {
		for i := 1; i < len(tasks.Content); i += 2 {
			run := mappingValue(tasks.Content[i], "run")
			if run == nil || run.Kind != yaml.SequenceNode {
				continue
			}
			for _, step := range run.Content {
				if !isGraftShellStep(step) {
					continue
				}
				src.Lines = append(src.Lines, graftScalarLines(step.Content[1], block)...)
				block++
			}
		}
	}
	if gate := mappingValue(root, "gate"); gate != nil && gate.Kind == yaml.SequenceNode {
		for _, step := range gate.Content {
			if isGraftShellStep(step) {
				src.Lines = append(src.Lines, graftScalarLines(step.Content[1], block)...)
				block++
			}
		}
	}
	return src, true
}

func isGraftShellStep(step *yaml.Node) bool {
	return step != nil && step.Kind == yaml.MappingNode && len(step.Content) == 2 &&
		step.Content[0].Value == "sh" && step.Content[1].Kind == yaml.ScalarNode
}

func graftScalarLines(v *yaml.Node, block int) []ShellLine {
	lines := scriptLines(strings.Split(v.Value, "\n"))
	for i := range lines {
		for j := range lines[i].Nums {
			if v.Style == yaml.LiteralStyle {
				lines[i].Nums[j] += v.Line
			} else {
				lines[i].Nums[j] = v.Line
			}
		}
		lines[i].block = block
	}
	return lines
}

func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// Units returns what one shell runs: the whole script, or each logical line
// of a recipe (make starts a shell per line). A script's lines are joined
// with newlines, which segments treats as a list operator.
func (src *ShellSource) Units() []ShellLine {
	if src.Make {
		return src.Lines
	}
	if len(src.Lines) == 0 {
		return nil
	}
	var whole lineBuilder
	for i, l := range src.Lines {
		if i > 0 {
			whole.text.WriteString("\n")
		}
		whole.addLine(l)
	}
	return []ShellLine{whole.line(0)}
}

// BlockUnits groups source lines that graft executes in one shell step or
// make executes in one .ONESHELL recipe block.
func (src *ShellSource) BlockUnits() []ShellLine {
	var out []ShellLine
	for i := 0; i < len(src.Lines); {
		j := i + 1
		for j < len(src.Lines) && src.Lines[j].block == src.Lines[i].block {
			j++
		}
		var b lineBuilder
		for k := i; k < j; k++ {
			if k > i {
				b.text.WriteString("\n")
			}
			b.addLine(src.Lines[k])
		}
		out = append(out, b.line(src.Lines[i].block))
		i = j
	}
	return out
}

var makeShellAssign = regexp.MustCompile(`^\s*(?:export\s+)?(SHELL|\.SHELLFLAGS)\s*[:?+!]?=\s*(.*)$`)

func scriptLines(lines []string) []ShellLine {
	var out []ShellLine
	var cur *lineBuilder
	for i, raw := range lines {
		if cur == nil {
			if t := strings.Trim(raw, " \t"); t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			cur = &lineBuilder{}
		}
		body, more := strings.CutSuffix(raw, "\\")
		cur.add(i+1, body)
		if more {
			cur.text.WriteString(" ")
			continue
		}
		if continuesCommand(cur.text.String()) {
			cur.text.WriteString(" ")
			continue
		}
		out = append(out, cur.line(0))
		cur = nil
	}
	if cur != nil {
		out = append(out, cur.line(0))
	}
	return out
}

// continuesCommand reports a command line ending in an unquoted |, && or
// ||: the command goes on on the next line.
func continuesCommand(text string) bool {
	trimmed := strings.TrimRight(WithoutComment(text), " \t")
	if !strings.HasSuffix(trimmed, "|") && !strings.HasSuffix(trimmed, "&&") {
		return false
	}
	return QuoteAt(trimmed, len(trimmed)-1) == 0
}

func recipeLines(lines []string, src *ShellSource) []ShellLine {
	var out []ShellLine
	var cur *lineBuilder
	block := 0
	for i, raw := range lines {
		if cur == nil {
			if !strings.HasPrefix(raw, "\t") {
				src.readMakeSetting(raw)
				if strings.TrimSpace(raw) != "" {
					block++
				}
				continue
			}
			body := strings.TrimLeft(raw[1:], " \t")
			if strings.HasPrefix(body, "#") || body == "" {
				continue
			}
			cur = &lineBuilder{}
			raw = strings.TrimLeft(body, "@-+ \t")
		}
		body, more := strings.CutSuffix(raw, "\\")
		if strings.HasPrefix(strings.TrimSpace(body), "#") {
			body = "" // a comment ends at its newline; the next line still runs
		}
		cur.add(i+1, strings.ReplaceAll(body, "$$", "$"))
		if more {
			cur.text.WriteString(" ")
			continue
		}
		out = append(out, unwrapBashC(cur.line(block)))
		cur = nil
	}
	if cur != nil {
		out = append(out, unwrapBashC(cur.line(block)))
	}
	return out
}

// readMakeSetting records a SHELL or .SHELLFLAGS assignment of a make file.
func (src *ShellSource) readMakeSetting(raw string) {
	m := makeShellAssign.FindStringSubmatch(raw)
	switch {
	case m == nil:
	case m[1] == "SHELL":
		src.MakeShell = m[2]
	default:
		src.MakeFlags = m[2]
	}
}

var bashCScript = regexp.MustCompile(`^(\s*(?:bash|sh)\s+-c\s+')(.*)'\s*$`)

// unwrapBashC turns a recipe line written as bash -c '<script>' into the
// script: the wrapper is blanked, and each escaped quote inside the script
// (closing quote, escaped quote, reopening quote) becomes the one quote it
// stands for, padded so that the offsets keep their lines.
func unwrapBashC(l ShellLine) ShellLine {
	m := bashCScript.FindStringSubmatchIndex(l.Text)
	if m == nil {
		return l
	}
	raw := l.Text[m[4]:m[5]]
	script := strings.ReplaceAll(raw, `'"'"'`, `    '`)
	script = strings.ReplaceAll(script, `'\''`, `   '`)
	if strings.Count(raw, "'") != 3*strings.Count(raw, `'"'"'`)+3*strings.Count(raw, `'\''`) {
		return l // a bare quote closes the script early: not one script
	}
	l.Text = strings.Repeat(" ", m[3]) + script + strings.Repeat(" ", len(l.Text)-m[5])
	return l
}

// suppressed reports a "# nolint:<rule>" or "# <rule>: safe" comment on the
// line or the one above it.
func (src *ShellSource) suppressed(line int, rule string) bool {
	return src.Ctx.IsSuppressed(line, rule)
}

// QuoteScanner walks a command line and tells which bytes stand outside
// quotes.
type QuoteScanner struct{ Quote byte }

// Step returns how many bytes at i are quoted or escaped and so are no
// shell syntax; 0 when text[i] is an unquoted byte to look at.
func (q *QuoteScanner) Step(text string, i int) int {
	c := text[i]
	switch {
	case q.Quote != 0:
		if c == '\\' && q.Quote == '"' {
			return 2
		}
		if c == q.Quote {
			q.Quote = 0
		}
		return 1
	case c == '\\':
		return 2
	case c == '\'' || c == '"':
		q.Quote = c
		return 1
	}
	return 0
}

// QuoteAt returns the quote open at an offset of the text, 0 outside quotes.
func QuoteAt(text string, offset int) byte {
	var q QuoteScanner
	for i := 0; i < offset && i < len(text); {
		if n := q.Step(text, i); n > 0 {
			i += n
			continue
		}
		i++
	}
	return q.Quote
}

// ShellSegment is a command between the list operators of a line (;, &&,
// ||, &, newline); a pipeline stays one segment. Groups, subshells and
// command substitutions are part of the segment they are written in.
type ShellSegment struct {
	Text   string
	Offset int    // in the line text
	Sep    string // the operator after it, "" at the end
}

// Trimmed returns the segment without surrounding blanks.
func (s ShellSegment) Trimmed() string { return strings.TrimSpace(s.Text) }

// Segments splits a command line at the list operators outside quotes and
// groups.
func Segments(text string) []ShellSegment { return SplitList(text, false) }

func SplitList(text string, flat bool) []ShellSegment {
	var out []ShellSegment
	var q QuoteScanner
	depth, start := 0, 0
	emit := func(end int, sep string) {
		// The segment starts at its command, so that it reports that line.
		for start < end && strings.ContainsRune(" \t\n", rune(text[start])) {
			start++
		}
		out = append(out, ShellSegment{Text: text[start:end], Offset: start, Sep: sep})
	}
	for i := 0; i < len(text); {
		if n := q.Step(text, i); n > 0 {
			i += n
			continue
		}
		depth += groupChange(text, i, depth)
		if sep := listOperator(text, i); sep != "" && (depth == 0 || flat) {
			emit(i, sep)
			i += len(sep)
			start = i
			continue
		}
		i++
	}
	emit(len(text), "")
	return out
}

// groupChange returns how an unquoted byte changes the group depth: ( and
// "{ " open a group, ) and a "}" ending a command close one.
func groupChange(text string, i, depth int) int {
	switch text[i] {
	case '(':
		return 1
	case ')':
		// An unopened ")" ends a case pattern, not a group.
		if depth > 0 {
			return -1
		}
	case '{':
		// A brace ending its line - f() { or f() { # comment - leaves the
		// body's commands at the level of the line, closed by a } in the
		// first column; one followed by a command on the line opens a group.
		if i+1 < len(text) && (text[i+1] == ' ' || text[i+1] == '\t') && !restIsComment(text[i+1:]) {
			return 1
		}
	case '}':
		if depth > 0 && (i == 0 || strings.ContainsRune(" ;\t", rune(text[i-1]))) {
			return -1
		}
	}
	return 0
}

// WithoutComment cuts a trailing comment: an unquoted # that starts a word.
func WithoutComment(text string) string {
	var q QuoteScanner
	for i := 0; i < len(text); {
		if n := q.Step(text, i); n > 0 {
			i += n
			continue
		}
		if text[i] == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t') {
			return strings.TrimRight(text[:i], " \t")
		}
		i++
	}
	return text
}

// restIsComment reports a line remainder that holds only blanks and a
// comment, or nothing.
func restIsComment(rest string) bool {
	line, _, _ := strings.Cut(rest, "\n")
	line = strings.TrimLeft(line, " \t")
	return line == "" || line[0] == '#'
}

// listOperator returns the list operator at an unquoted byte: a newline, ;,
// &&, || or &; "" for anything else, a pipe and the &> and >& redirections
// included.
func listOperator(text string, i int) string {
	c := text[i]
	double := i+1 < len(text) && text[i+1] == c
	switch {
	case c == '\n' || c == ';':
		return text[i : i+1]
	case (c == '&' || c == '|') && double:
		return text[i : i+2]
	case c == '&' && !isRedirection(text, i):
		return text[i : i+1]
	}
	return ""
}

// isRedirection reports an & that belongs to >&, <& or &>.
func isRedirection(text string, i int) bool {
	before := i > 0 && (text[i-1] == '>' || text[i-1] == '<')
	return before || (i+1 < len(text) && text[i+1] == '>')
}

type compoundFrame struct {
	kind                    string
	startLine, startSegment int
}

// OutputRedirectState describes whether a segment's stdout is redirected,
// explicitly returned to the caller's capture, or unchanged.
type OutputRedirectState uint8

const (
	OutputUnchanged OutputRedirectState = iota
	OutputRedirected
	OutputRestored
)

// RedirectedCompoundSegments returns the stdout state of affected segments.
// A command's own redirection overrides enclosing compound redirects. The
// first key is the index in lines; the second is the segment offset.
func RedirectedCompoundSegments(lines []ShellLine) map[int]map[int]OutputRedirectState {
	states := make(map[int]map[int]OutputRedirectState)
	depths := make(map[int]map[int]int)
	ignored := heredocBodyLines(lines)
	var stack []compoundFrame
	for lineIndex, line := range lines {
		if ignored[lineIndex] {
			continue
		}
		for _, segment := range Segments(line.Text) {
			text := segment.Trimmed()
			if text == "" {
				continue
			}
			for _, syntax := range compoundTokens(text) {
				stack = processCompoundToken(text, syntax, lineIndex, segment.Offset, stack, states, depths, lines)
			}
		}
	}
	// A command's own redirection takes precedence over every enclosing
	// compound command. In particular, 1>&3 may restore the capture.
	for lineIndex, line := range lines {
		if ignored[lineIndex] {
			continue
		}
		for _, segment := range Segments(line.Text) {
			state := stdoutRedirectState(segment.Trimmed())
			if state != OutputUnchanged {
				setOutputState(states, depths, lineIndex, segment.Offset, state, int(^uint(0)>>1))
			}
		}
	}
	return states
}

func processCompoundToken(text string, syntax compoundToken, lineIndex, segmentOffset int, stack []compoundFrame, states map[int]map[int]OutputRedirectState, depths map[int]map[int]int, lines []ShellLine) []compoundFrame {
	switch syntax.word {
	case "if", "while", "until", "for", "select", "case", "{", "(":
		if compoundCommandPosition(text, syntax.start) {
			return append(stack, compoundFrame{syntax.word, lineIndex, segmentOffset})
		}
	case "fi", "done", "esac", "}", ")":
		// An unquoted ")" is never an argument: it closes a subshell
		// after its last command too, as in (cd dir && make).
		if syntax.word != ")" && !compoundCommandPosition(text, syntax.start) {
			return stack
		}
		if len(stack) == 0 || !compoundCloseMatches(stack[len(stack)-1].kind, syntax.word) {
			return stack
		}
		state := stdoutRedirectState(text[syntax.end:])
		if state != OutputUnchanged {
			markCompoundRange(states, depths, lines, stack[len(stack)-1], lineIndex, segmentOffset, state, len(stack)-1)
		}
		return stack[:len(stack)-1]
	}
	return stack
}

type compoundToken struct {
	word       string
	start, end int
}

var compoundTokenPattern = regexp.MustCompile(`\b(?:if|while|until|for|select|case|fi|done|esac)\b|[{}()]`)

func markCompoundRange(states map[int]map[int]OutputRedirectState, depths map[int]map[int]int, lines []ShellLine, open compoundFrame, endLine, endSegment int, state OutputRedirectState, depth int) {
	for i := open.startLine; i <= endLine; i++ {
		for _, covered := range Segments(lines[i].Text) {
			if i == open.startLine && covered.Offset < open.startSegment || i == endLine && covered.Offset > endSegment {
				continue
			}
			setOutputState(states, depths, i, covered.Offset, state, depth)
		}
	}
}

func setOutputState(states map[int]map[int]OutputRedirectState, depths map[int]map[int]int, line, offset int, state OutputRedirectState, depth int) {
	if depths[line] != nil && depths[line][offset] > depth {
		return
	}
	if states[line] == nil {
		states[line] = make(map[int]OutputRedirectState)
		depths[line] = make(map[int]int)
	}
	states[line][offset] = state
	depths[line][offset] = depth
}

func compoundTokens(text string) []compoundToken {
	var tokens []compoundToken
	expansions := compoundExpansions(text)
	for _, loc := range compoundTokenPattern.FindAllStringIndex(text, -1) {
		if QuoteAt(text, loc[0]) != 0 {
			continue
		}
		inExpansion := false
		for _, expansion := range expansions {
			if loc[0] >= expansion[0] && loc[0] < expansion[1] {
				inExpansion = true
				break
			}
		}
		if !inExpansion {
			tokens = append(tokens, compoundToken{text[loc[0]:loc[1]], loc[0], loc[1]})
		}
	}
	return tokens
}

func compoundExpansions(text string) [][2]int {
	var expansions [][2]int
	var quote QuoteScanner
	for i := 0; i < len(text); {
		if n := quote.Step(text, i); n > 0 {
			i += n
			continue
		}
		if text[i] == '$' && i+1 < len(text) && (text[i+1] == '{' || text[i+1] == '(') {
			end := compoundExpansionEnd(text, i)
			expansions = append(expansions, [2]int{i, end})
			i = end
			continue
		}
		i++
	}
	return expansions
}

func compoundExpansionEnd(text string, start int) int {
	open := text[start+1]
	close := byte('}')
	if open == '(' {
		close = ')'
	}
	depth := 1
	var quote QuoteScanner
	for i := start + 2; i < len(text); {
		if n := quote.Step(text, i); n > 0 {
			i += n
			continue
		}
		if text[i] == '$' && i+1 < len(text) && (text[i+1] == '{' || text[i+1] == '(') {
			i = compoundExpansionEnd(text, i)
			continue
		}
		switch text[i] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return len(text)
}

func compoundCommandPosition(text string, offset int) bool {
	prefix := text[:offset]
	for _, sep := range []string{";", "&&", "||", "|", "{"} {
		if i := strings.LastIndex(prefix, sep); i >= 0 {
			prefix = prefix[i+len(sep):]
		}
	}
	prefix = strings.TrimSpace(prefix)
	return prefix == "" || prefix == "then" || prefix == "do" || prefix == "else"
}

func compoundCloseMatches(open, close string) bool {
	switch open {
	case "if":
		return close == "fi"
	case "while", "until", "for", "select":
		return close == "done"
	case "case":
		return close == "esac"
	case "{":
		return close == "}"
	case "(":
		return close == ")"
	default:
		return false
	}
}

type heredocDelimiter struct {
	word      string
	stripTabs bool
}

var heredocRedirect = regexp.MustCompile(`<<(-?)\s*(?:'([^']*)'|"([^"]*)"|([^\s;|&]+))`)

// HeredocRedirect is a here-document opened on a command line: the word that
// ends its body, and whether <<- strips the leading tabs of the body lines.
type HeredocRedirect struct {
	Word      string
	StripTabs bool
}

// HeredocDelimiters returns the here-documents a command line opens, in
// order; their bodies follow the line one after another.
func HeredocDelimiters(text string) []HeredocRedirect {
	var out []HeredocRedirect
	for _, d := range heredocDelimiters(text) {
		out = append(out, HeredocRedirect{Word: d.word, StripTabs: d.stripTabs})
	}
	return out
}

func heredocBodyLines(lines []ShellLine) map[int]bool {
	ignored := make(map[int]bool)
	var pending []heredocDelimiter
	for i, line := range lines {
		if len(pending) > 0 {
			ignored[i] = true
			content := line.Text
			if pending[0].stripTabs {
				content = strings.TrimLeft(content, "\t")
			}
			if content == pending[0].word {
				pending = pending[1:]
			}
			continue
		}
		pending = append(pending, heredocDelimiters(line.Text)...)
	}
	return ignored
}

func heredocDelimiters(text string) []heredocDelimiter {
	var delimiters []heredocDelimiter
	var arith []bool
	for i, loc := range heredocRedirect.FindAllStringSubmatchIndex(WithoutComment(text), -1) {
		start := loc[0]
		if i == 0 {
			arith = arithmeticMask(text)
		}
		hereString := start+2 < len(text) && text[start+2] == '<'
		if QuoteAt(text, start) != 0 || start > 0 && text[start-1] == '<' || loc[1] < len(text) && text[loc[1]] == '<' ||
			hereString || arith != nil && arith[start] {
			continue
		}
		word := ""
		if loc[4] >= 0 {
			word = text[loc[4]:loc[5]]
		} else if loc[6] >= 0 {
			word = text[loc[6]:loc[7]]
		} else if loc[8] >= 0 {
			word = strings.TrimPrefix(text[loc[8]:loc[9]], `\`) // <<\EOF quotes the word like <<'EOF'
		}
		delimiters = append(delimiters, heredocDelimiter{word: word, stripTabs: text[start+2] == '-'})
	}
	return delimiters
}

// arithmeticMask marks the bytes of the text inside an arithmetic expansion
// $(( )) or command (( )), where << is a shift; nil when there is none. A
// (( closed by a single ) was two subshell parens, not arithmetic.
func arithmeticMask(text string) []bool {
	if !strings.Contains(text, "((") {
		return nil
	}
	type frame struct{ start, parens int }
	mask := make([]bool, len(text))
	var frames []frame
	var q QuoteScanner
	for i := 0; i < len(text); {
		step := q.Step(text, i)
		top := len(frames) - 1
		switch {
		case step > 0:
		case strings.HasPrefix(text[i:], "$(("):
			frames = append(frames, frame{start: i})
			step = 3
		case top < 0 && strings.HasPrefix(text[i:], "(("):
			frames = append(frames, frame{start: i})
			step = 2
		case top >= 0 && text[i] == '(':
			frames[top].parens++
		case top >= 0 && text[i] == ')' && frames[top].parens > 0:
			frames[top].parens--
		case top >= 0 && strings.HasPrefix(text[i:], "))"):
			frames = frames[:top]
			step = 2
		case top >= 0 && text[i] == ')':
			start := frames[top].start
			frames = frames[:top]
			for j := start; j < i; j++ {
				mask[j] = len(frames) > 0
			}
		}
		if step == 0 {
			step = 1
		}
		for j := i; j < i+step && j < len(text); j++ {
			mask[j] = len(frames) > 0
		}
		i += step
	}
	return mask
}

func stdoutIsRedirected(tail string) bool {
	return stdoutRedirectState(tail) == OutputRedirected
}

func stdoutRedirectState(tail string) OutputRedirectState {
	descriptors := map[int]bool{1: true, 2: false} // true means this fd reaches captured stdout.
	fd1Touched := false
	tail = WithoutComment(tail)
	var quote QuoteScanner
	for i := 0; i < len(tail); {
		if n := quote.Step(tail, i); n > 0 {
			i += n
			continue
		}
		if tail[i] == '|' || tail[i] == ';' || tail[i] == '&' && (i+1 >= len(tail) || tail[i+1] != '>') {
			break
		}
		if next, changed := parseRedirect(tail, i, descriptors, &fd1Touched); changed {
			i = next
		} else {
			i++
		}
	}
	if !fd1Touched {
		return OutputUnchanged
	}
	if descriptors[1] {
		return OutputRestored
	}
	return OutputRedirected
}

// redirectDescriptor reads the descriptor number written before a < or >
// at start: 1 without one. ok is false when the digits there are a word rather
// than a descriptor.
func redirectDescriptor(text string, start int) (fd, end int, ok bool) {
	end = start
	if start > 0 && helpers.IsIdentifierChar(text[start-1]) {
		return 1, start, true
	}
	for end < len(text) && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	switch {
	case end == start:
		return 1, end, true
	case end >= len(text) || text[end] != '<' && text[end] != '>':
		return 0, start, false
	default:
		fd, ok := decimalDescriptor(text[start:end])
		return fd, end, ok
	}
}

func decimalDescriptor(text string) (int, bool) {
	maxInt := int(^uint(0) >> 1)
	value := 0
	for i := 0; i < len(text); i++ {
		digit := int(text[i] - '0')
		if value > (maxInt-digit)/10 {
			return 0, false
		}
		value = value*10 + digit
	}
	return value, true
}

// skipOperator skips the bytes of a redirection operator and its target.
func skipOperator(text string, i int, operator string) int {
	for i < len(text) && strings.IndexByte(operator, text[i]) >= 0 {
		i++
	}
	return skipRedirectTarget(text, i)
}

func parseRedirect(text string, start int, descriptors map[int]bool, fd1Touched *bool) (int, bool) {
	fd, i, ok := redirectDescriptor(text, start)
	if !ok {
		return start, false
	}
	if i < len(text) && text[i] == '<' {
		// An input redirection, <> included, leaves stdout where it is.
		return skipOperator(text, i, "<>&"), true
	}
	if i == start && i+1 < len(text) && text[i] == '&' && text[i+1] == '>' {
		i += 2
		if i < len(text) && text[i] == '>' {
			i++
		}
		setDescriptor(1, false, descriptors, fd1Touched)
		setDescriptor(2, false, descriptors, fd1Touched)
		return skipRedirectTarget(text, i), true
	}
	if i >= len(text) || text[i] != '>' {
		return start, false
	}
	i++
	if i < len(text) && text[i] == '>' {
		i++
	}
	if i < len(text) && text[i] == '&' {
		i++
		if i < len(text) && text[i] >= '0' && text[i] <= '9' {
			targetStart := i
			for i < len(text) && text[i] >= '0' && text[i] <= '9' {
				i++
			}
			if target, valid := decimalDescriptor(text[targetStart:i]); valid {
				setDescriptor(fd, dupCaptured(descriptors, target), descriptors, fd1Touched)
			}
			return i, true
		}
		setDescriptor(fd, false, descriptors, fd1Touched)
		return skipRedirectTarget(text, i), true
	}
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	if strings.HasPrefix(text[i:], ">(") {
		// A process substitution runs its command on the stdout the
		// compound command had: its output stays in the capture.
		setDescriptor(fd, true, descriptors, fd1Touched)
		return compoundExpansionEnd(text, i), true
	}
	end := skipRedirectTarget(text, i)
	setDescriptor(fd, fileTargetCaptured(descriptors, text[i:end]), descriptors, fd1Touched)
	return end, true
}

// dupCaptured reports whether a duplicate of target reaches the captured
// stdout. A descriptor the text has not set yet may be one the caller opened
// on the capture, as in $(job 3>&1).
func dupCaptured(descriptors map[int]bool, target int) bool {
	captured, exists := descriptors[target]
	if !exists {
		captured = target != 2
	}
	return captured
}

// fileTargetCaptured reports whether a redirection to the file named by
// target reaches the captured stdout: /dev/stdout, /dev/stderr and
// /dev/fd/N reopen a descriptor rather than a file.
func fileTargetCaptured(descriptors map[int]bool, target string) bool {
	name := strings.Trim(strings.TrimSpace(target), `"'`)
	switch name {
	case "/dev/stdout":
		return dupCaptured(descriptors, 1)
	case "/dev/stderr":
		return dupCaptured(descriptors, 2)
	}
	for _, prefix := range []string{"/dev/fd/", "/proc/self/fd/"} {
		if number, ok := strings.CutPrefix(name, prefix); ok && number != "" && strings.Trim(number, "0123456789") == "" {
			if fd, valid := decimalDescriptor(number); valid {
				return dupCaptured(descriptors, fd)
			}
		}
	}
	return false
}

func setDescriptor(fd int, captured bool, descriptors map[int]bool, fd1Touched *bool) {
	descriptors[fd] = captured
	if fd == 1 {
		*fd1Touched = true
	}
}

func skipRedirectTarget(text string, i int) int {
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	var quote QuoteScanner
	for i < len(text) {
		if n := quote.Step(text, i); n > 0 {
			i += n
			continue
		}
		if text[i] == ' ' || text[i] == '\t' || text[i] == ';' || text[i] == '&' || text[i] == '|' {
			break
		}
		i++
	}
	return i
}

// ShellFunc is a function of a script.
type ShellFunc struct {
	Name   string
	First  int    // index of its first logical line
	Last   int    // index of its last logical line
	inline string // the body written on the definition line after "{"
	indent int    // the indent of the definition line
}

var ShellFuncStart = regexp.MustCompile(`^(\s*)(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{(.*)$`)

// Functions returns the functions of a script by name. A one-line function
// ends on its own line; a longer one at the first "}" indented as its
// definition.
func (src *ShellSource) Functions() map[string]ShellFunc {
	funcs := make(map[string]ShellFunc)
	if src.Make {
		return funcs
	}
	var open *ShellFunc
	for i, l := range src.Lines {
		if open != nil {
			if strings.TrimSpace(l.Text) == "}" && len(l.Text)-len(strings.TrimLeft(l.Text, " \t")) <= open.indent {
				open.Last = i
				funcs[open.Name] = *open
				open = nil
			}
			continue
		}
		m := ShellFuncStart.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		fn := ShellFunc{Name: m[2], First: i, Last: i, inline: m[3], indent: len(m[1])}
		if strings.HasSuffix(strings.TrimSpace(WithoutComment(m[3])), "}") {
			funcs[fn.Name] = fn
			continue
		}
		open = &fn
	}
	if open != nil {
		funcs[open.Name] = *open // never closed: only its definition line
	}
	return funcs
}

// Body returns the logical lines of a function's body with the text of the
// definition line cut to what follows its "{".
func (src *ShellSource) Body(fn ShellFunc) []ShellLine {
	var out []ShellLine
	for i := fn.First; i <= fn.Last && i < len(src.Lines); i++ {
		l := src.Lines[i]
		if i == fn.First {
			inline := strings.TrimSuffix(strings.TrimSpace(fn.inline), "}")
			l = ShellLine{Text: inline, starts: []int{0}, Nums: []int{l.Nums[0]}}
		}
		out = append(out, l)
	}
	return out
}

// ViolationMaker is what a shell rule reports with.
type ViolationMaker interface {
	Name() string
	CreateViolation(string, int, string) *core.Violation
}

// Report builds a violation of a shell rule at a physical line, nil when a
// comment there suppresses the rule.
func (src *ShellSource) Report(rule ViolationMaker, line int, message, suggestion string) *core.Violation {
	if src.suppressed(line, rule.Name()) {
		return nil
	}
	v := rule.CreateViolation(src.Ctx.RelPath, line, message)
	if line >= 1 && line <= len(src.Ctx.Lines) {
		v.WithCode(strings.TrimSpace(src.Ctx.Lines[line-1]))
	}
	v.WithSuggestion(suggestion)
	return v
}
