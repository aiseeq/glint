package duplication

import (
	"slices"
	"strconv"
	"strings"
)

// minTSExactCopyTokens keeps bodies that agree by chance out of the exact
// comparison of the short ones; minObjectCopyShare keeps out an object that
// happens to hold the members of a library object among many of its own.
const (
	minTSExactCopyTokens = 12
	minObjectCopyShare   = 0.5
)

// tsExact is the form in which a copy agrees token for token: a short body
// (Short), which a near copy of would agree by chance, or the object of
// functions a function returns (Object), which a copy may hold among members
// of its own.
type tsExact struct {
	Short  string         `json:"short,omitempty"`
	Object *tsExactObject `json:"object,omitempty"`
}

// tsExactToken is a token as written, but for the variables of the function,
// which are numbered: tsNoVariable for another token, tsOwnName for a name of
// the file itself, which the same name in another file does not mean.
type tsExactToken struct {
	Text string `json:"t"`
	Var  int    `json:"v"`
	at   int
}

const (
	tsNoVariable = -1
	tsOwnName    = -2
)

// tsExactObject is a function that returns an object: the tokens outside the
// object, the parameters among them, and the members.
type tsExactObject struct {
	Frame   []tsExactToken  `json:"frame"`
	Members []tsExactMember `json:"members"`
}

// tsExactMember is a member of an object; Key is empty for one that may write
// any other over: a spread, a computed key.
type tsExactMember struct {
	Key      string         `json:"key"`
	Tokens   []tsExactToken `json:"tokens"`
	function bool
}

// tsExactOf is the exact form of f, whose near body has the tokens given, or
// nil when f has none. The semicolons a style leaves out do not make a body
// longer.
func (s *tsSource) tsExactOf(f tsFunc, body []string) *tsExact {
	tokens := 0
	for _, tok := range body {
		if tok != ";" {
			tokens++
		}
	}
	if tokens < minTSExactCopyTokens {
		return nil
	}
	if tokens < minTSNearCopyTokens {
		if key := tsShortKey(s.exactTokens(f)); key != "" {
			return &tsExact{Short: key}
		}
		return nil
	}
	if object := s.exactObject(f); object != nil {
		return &tsExact{Object: object}
	}
	return nil
}

// tsShortKey is the key of a short function, empty when it has no parameters
// to compare or a name of its file is among its tokens.
func tsShortKey(toks []tsExactToken) string {
	if slices.ContainsFunc(toks, func(tok tsExactToken) bool { return tok.Var == tsOwnName }) {
		return ""
	}
	return tsTokensKey(toks)
}

// tsTokensKey is the tokens with the variables numbered by their first
// appearance.
func tsTokensKey(toks []tsExactToken) string {
	numbers := make(map[int]int)
	var b strings.Builder
	for _, tok := range toks {
		b.WriteString(tok.Text)
		if tok.Var >= 0 {
			number, known := numbers[tok.Var]
			if !known {
				number = len(numbers)
				numbers[tok.Var] = number
			}
			b.WriteString("\x01" + strconv.Itoa(number))
		}
		b.WriteByte(0)
	}
	return b.String()
}

// exactTokens are the tokens of f that decide what it does: its kind, its
// parameters and its body; none when its type parameters, which stand between
// them and async, cannot be read.
func (s *tsSource) exactTokens(f tsFunc) []tsExactToken {
	if end := s.text(f.paramsOpen - 1); end == ">" || end == ">>" {
		return nil
	}
	e := s.exactWriter(f)
	e.kind()
	if s.text(f.paramsOpen) == "(" {
		e.span(f.paramsOpen, s.match[f.paramsOpen]+1)
	} else {
		e.add("(", f.paramsOpen)
		e.name(f.paramsOpen)
		e.add(")", f.paramsOpen)
	}
	e.span(f.bodyOpen, f.bodyClose+1)
	return e.out
}

func (s *tsSource) exactWriter(f tsFunc) *tsExactWriter {
	return &tsExactWriter{s: s, names: s.nameTable(), f: f, jsx: s.hasJSX(f)}
}

// parameterDefaults is the key of the parameters that open at i in the body
// of f, when they have defaults.
func (s *tsSource) parameterDefaults(f tsFunc, i int) (string, bool) {
	if s.text(i) != "(" {
		return "", false
	}
	fn, ok := s.functionAt(i)
	if !ok || !slices.ContainsFunc(s.toks[i:fn.close], func(tok tsToken) bool { return tok.text == "=" }) {
		return "", false
	}
	e := s.exactWriter(f)
	e.span(i, fn.close+1)
	return tsTokensKey(e.out), true
}

// nameTable is the declarations of the file, read once.
func (s *tsSource) nameTable() *tsNames {
	if s.names == nil {
		s.names = newTSNames(s)
	}
	return s.names
}

// hasJSX reports whether f holds markup, in which a name before = is an
// attribute: the variables there keep their names.
func (s *tsSource) hasJSX(f tsFunc) bool {
	for i := f.bodyOpen + 1; i < f.bodyClose; i++ {
		if s.toks[i].kind == tsRegex && s.text(i-1) == "<" || s.text(i) == "/" && s.text(i+1) == ">" {
			return true
		}
	}
	return false
}

// tsExactWriter writes the exact tokens of f; a template hole is written by a
// writer of its own inside outer, at the token at.
type tsExactWriter struct {
	s     *tsSource
	names *tsNames
	f     tsFunc
	jsx   bool
	out   []tsExactToken

	outer *tsExactWriter
	at    int
	base  int
}

func (e *tsExactWriter) add(text string, at int) { e.addVar(text, at, tsNoVariable) }

func (e *tsExactWriter) addVar(text string, at, variable int) {
	e.out = append(e.out, tsExactToken{Text: text, Var: variable, at: at})
}

// kind writes what f is besides its parameters and body: async, a generator,
// an accessor, a constructor; and an arrow, whose this and arguments are of another
// function, when f reads them.
func (e *tsExactWriter) kind() {
	s, f := e.s, e.f
	i := f.paramsOpen - 1
	if s.text(i) == "constructor" {
		e.add("constructor", f.paramsOpen)
	}
	if s.text(f.bodyOpen-1) != "=>" {
		i--
	}
	for ; slices.Contains([]string{"function", "async", "*", "get", "set"}, s.text(i)); i-- {
		if s.text(i) != "function" {
			e.add(s.text(i), f.paramsOpen)
		}
	}
	for j := f.bodyOpen + 1; j < f.bodyClose && s.text(f.bodyOpen-1) == "=>"; j++ {
		if s.text(j) == "this" || s.text(j) == "arguments" {
			e.add("=>", f.paramsOpen)
			return
		}
	}
}

func (e *tsExactWriter) span(from, to int) {
	s := e.s
	for i := from; i < to; i++ {
		tok, next := s.toks[i], s.text(i+1)
		if s.newStatement(i) {
			e.add(";", i)
		}
		switch {
		case tok.kind == tsIdent:
			e.name(i)
		case tok.kind == tsString:
			e.add(`"`+tok.text[1:max(1, len(tok.text)-1)], i)
		case tok.kind == tsTemplate:
			e.template(i)
		case tok.text == "," && (next == ")" || next == "}" || next == "]"):
		default:
			if tok.text == "}" && len(e.out) > 0 && e.out[len(e.out)-1].Text == ";" {
				e.out = e.out[:len(e.out)-1]
			}
			e.add(tok.text, i)
		}
	}
}

// template writes the text of a template literal and the tokens of its holes.
func (e *tsExactWriter) template(i int) {
	text := e.s.text(i)
	for {
		start := templateHole(text)
		if start < 0 {
			e.add(text, i)
			return
		}
		e.add(text[:start], i)
		depth, end := 1, start
		for ; end < len(text) && depth > 0; end++ {
			switch text[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		hole := parseTSSource(strings.Split("("+text[start:max(start, end-1)]+")", "\n"))
		inner := &tsExactWriter{s: hole, names: hole.nameTable(), jsx: e.jsx, outer: e, at: i, base: e.base + tsHoleBase}
		inner.span(0, len(hole.toks))
		for _, tok := range inner.out {
			e.addVar(tok.Text, i, tok.Var)
		}
		text = text[end:]
	}
}

// tsHoleBase keeps the variables of the holes of a template literal apart
// from the ones outside it.
const tsHoleBase = 1 << 20

// templateHole is the index after the first ${ of a template literal, or -1.
func templateHole(text string) int {
	for i := 0; i+1 < len(text); i++ {
		if text[i] == '\\' {
			i++
		} else if text[i] == '$' && text[i+1] == '{' {
			return i + 2
		}
	}
	return -1
}

// name writes the name at i: a property, a key or a keyword as written, a
// variable of f as a variable, a name of a package by the package, another
// name of the file as its own, a global as written.
func (e *tsExactWriter) name(i int) {
	s, text := e.s, e.s.text(i)
	prev, next := s.text(i-1), s.text(i+1)
	element := e.names.parent[i] >= 0 && s.text(e.names.parent[i]) == "{" && (prev == "{" || prev == ",")
	property := prev == "." || prev == "?." || prev == "#" || prev == "as"
	if property || element && next == ":" || tsKeywords[text] || e.methodName(i) {
		e.add(text, i)
		return
	}
	if s.shorthand[i] || element && (next == "," || next == "}") {
		e.add(text, i)
		e.add(":", i)
	}
	e.variable(text, i)
}

// methodName reports whether the name at i is the key of a method.
func (e *tsExactWriter) methodName(i int) bool {
	_, ok := e.s.functionAt(i + 1)
	return ok && e.s.text(i-1) != "function"
}

func (e *tsExactWriter) variable(text string, i int) {
	w, at := e, i
	for {
		d, found := w.names.resolve(text, at)
		switch {
		case !found && w.outer != nil:
			w, at = w.outer, w.at
			continue
		case !found:
			e.add(text, i)
		case w.outer != nil || w.f.paramsOpen <= d.at && d.at <= w.f.bodyClose:
			e.addVar(e.variableText(text), i, w.base+d.at)
		case d.from != "":
			e.add(d.from, i)
		default:
			e.addVar(text, i, tsOwnName)
		}
		return
	}
}

func (e *tsExactWriter) variableText(name string) string {
	if e.jsx {
		return name
	}
	return ""
}

// exactObject reads the first object f returns, or nil.
func (s *tsSource) exactObject(f tsFunc) *tsExactObject {
	open := f.bodyOpen + 1
	for open < f.bodyClose && (s.text(open-1) != "return" || s.text(open) != "{") {
		open++
	}
	if open >= f.bodyClose {
		return nil
	}
	closing := s.match[open]
	toks := s.exactTokens(f)
	object := &tsExactObject{}
	for start := open + 1; start < closing; {
		end := s.elementEnd(start, closing)
		member := s.exactMember(start, end)
		for _, tok := range toks {
			if start <= tok.at && tok.at < end {
				member.Tokens = append(member.Tokens, tok)
			}
		}
		object.Members = append(object.Members, member)
		start = end + 1
	}
	for _, tok := range toks {
		if tok.at <= open || tok.at >= closing {
			object.Frame = append(object.Frame, tok)
		}
	}
	return object
}

// exactMember reads the key of the member from start to end, and whether it
// is a function.
func (s *tsSource) exactMember(start, end int) tsExactMember {
	at := start
	for at+1 < end && (s.text(at) == "*" || tsMemberModifiers[s.text(at)] && !slices.Contains([]string{"(", ":"}, s.text(at+1))) {
		at++
	}
	var m tsExactMember
	switch text := s.text(at); s.toks[at].kind {
	case tsIdent:
		m.Key = text
	case tsString:
		if !strings.Contains(text, `\`) {
			m.Key = strings.Trim(text, `"'`)
		}
	case tsNumber:
		m.Key = text
		if value, err := strconv.ParseFloat(text, 64); err == nil {
			m.Key = strconv.FormatFloat(value, 'g', -1, 64)
		}
	}
	if s.text(at+1) == "(" {
		m.function = true
		return m
	}
	value := at + 2
	if s.text(value) == "async" {
		value++
	}
	m.function = s.text(max(value, s.match[value])+1) == "=>"
	return m
}

// tsMemberModifiers are the words before the key of a member.
var tsMemberModifiers = map[string]bool{"get": true, "set": true, "async": true}

// libraryExact is the exact form of a library function. Only an object whose
// members are all functions counts: it is what the library offers to import,
// while a record with a field more is another record.
func (s *tsSource) libraryExact(f tsFunc, body []string) *tsExact {
	exact := s.tsExactOf(f, body)
	if exact == nil || exact.Object == nil {
		return exact
	}
	members := exact.Object.Members
	if len(members) == 0 || slices.ContainsFunc(members, func(m tsExactMember) bool { return !m.function }) {
		return nil
	}
	return exact
}

// tsExactIndex finds the library functions by their exact form.
type tsExactIndex struct {
	short   map[string]*nearCandidate
	objects map[string][]*nearCandidate
}

func newTSExactIndex(candidates []*nearCandidate) *tsExactIndex {
	idx := &tsExactIndex{short: make(map[string]*nearCandidate), objects: make(map[string][]*nearCandidate)}
	for _, c := range candidates {
		switch exact := c.body.Exact; {
		case exact == nil:
		case exact.Object != nil:
			key := tsFrameKey(exact.Object.Frame)
			idx.objects[key] = append(idx.objects[key], c)
		case idx.short[exact.Short] == nil:
			idx.short[exact.Short] = c
		}
	}
	return idx
}

func tsFrameKey(frame []tsExactToken) string {
	var b strings.Builder
	for _, tok := range frame {
		b.WriteString(tok.Text)
		b.WriteByte(0)
	}
	return b.String()
}

// find returns the library function that f, of the near tokens given, copies
// exactly or holds the members of, the share of it in f and whether f is all
// of it.
func (idx *tsExactIndex) find(s *tsSource, f tsFunc, body []string) (*nearCandidate, float64, bool) {
	exact := s.tsExactOf(f, body)
	switch {
	case exact == nil:
	case exact.Object == nil:
		if c := idx.short[exact.Short]; c != nil {
			return c, 1, true
		}
	default:
		for _, c := range idx.objects[tsFrameKey(exact.Object.Frame)] {
			share := float64(len(c.body.Tokens)) / float64(max(1, len(body)))
			if share >= minObjectCopyShare && holdsObject(c.body.Exact.Object, exact.Object) {
				return c, share, false
			}
		}
	}
	return nil, 0, false
}

// holdsObject reports whether own has the members of lib in their order and
// among members that change none of them.
func holdsObject(lib, own *tsExactObject) bool {
	vars := make(tsVariablePairs)
	if !vars.same(lib.Frame, own.Frame) {
		return false
	}
	keys := make(map[string]bool)
	for _, m := range lib.Members {
		keys[m.Key] = true
	}
	matched := 0
	for _, m := range own.Members {
		if matched < len(lib.Members) && m.Key == lib.Members[matched].Key && vars.same(lib.Members[matched].Tokens, m.Tokens) {
			matched++
			continue
		}
		if m.Key == "" || keys[m.Key] || !m.function && m.readsVariable() {
			return false
		}
	}
	return matched == len(lib.Members)
}

// readsVariable reports whether a member, which the function makes as it
// returns, reads a variable of the function, which it may change.
func (m *tsExactMember) readsVariable() bool {
	return slices.ContainsFunc(m.Tokens, func(tok tsExactToken) bool { return tok.Var >= 0 })
}

// tsVariablePairs are the variables of a function by the ones of another. The
// tokens that declare them are compared too, so they pair one to one.
type tsVariablePairs map[int]int

func (p tsVariablePairs) same(a, b []tsExactToken) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		av, bv := a[i].Var, b[i].Var
		if a[i].Text != b[i].Text || av == tsOwnName || bv == tsOwnName {
			return false
		}
		if av < 0 {
			continue
		}
		if mapped, known := p[av]; known && mapped != bv {
			return false
		}
		p[av] = bv
	}
	return true
}
