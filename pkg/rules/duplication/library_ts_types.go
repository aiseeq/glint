package duplication

import (
	"slices"

	"github.com/aiseeq/glint/pkg/core"
)

// withoutTypes is the source without what changes no behavior: the type
// annotations of the parameters, results and variables, and the type
// parameters of the functions. A name whose annotation is gone stands next to
// the token after the annotation, as in the code written without it.
func (s *tsSource) withoutTypes() *tsSource {
	drop := make([]bool, len(s.toks))
	mark := func(from, to int) {
		for i := from; i < to; i++ {
			drop[i] = true
		}
	}
	found := false
	for i := range s.toks {
		switch s.text(i) {
		case "(":
			if fn, ok := s.functionAt(i); ok {
				found = s.markSignature(fn, mark) || found
			}
		case "let", "const", "var":
			if s.toks[i].kind == tsIdent {
				found = s.markVariableType(i+1, mark) || found
			}
		}
	}
	if !found {
		return s
	}
	return s.without(drop)
}

// without is the source without the tokens marked in drop. The lines a
// dropped run spans close up, so that a statement whose annotation takes
// several lines does not end in the middle.
func (s *tsSource) without(drop []bool) *tsSource {
	index := make([]int, len(s.toks))
	out := &tsSource{shorthand: make(map[int]bool, len(s.shorthand))}
	shift, runLine := 0, 0
	for i, tok := range s.toks {
		if drop[i] {
			if i == 0 || !drop[i-1] {
				runLine = tok.line
			}
			if i+1 == len(drop) || !drop[i+1] {
				shift += tok.line - runLine
			}
			index[i] = -1
			continue
		}
		index[i] = len(out.toks)
		tok.line -= shift
		out.toks = append(out.toks, tok)
	}
	out.match = make([]int, 0, len(out.toks))
	for i := range s.toks {
		if index[i] < 0 {
			continue
		}
		match := s.match[i]
		if match >= 0 {
			match = index[match]
		}
		out.match = append(out.match, match)
	}
	for _, d := range s.decls {
		if index[d] >= 0 {
			out.decls = append(out.decls, index[d])
		}
	}
	for i := range s.shorthand {
		if index[i] >= 0 {
			out.shorthand[index[i]] = true
		}
	}
	for _, f := range s.funcs {
		if index[f.paramsOpen] < 0 || index[f.bodyOpen] < 0 {
			continue
		}
		f.paramsOpen, f.bodyOpen, f.bodyClose = index[f.paramsOpen], index[f.bodyOpen], index[f.bodyClose]
		out.funcs = append(out.funcs, f)
	}
	return out
}

// tsSignature is a function by its parentheses: the type parameters before
// them, the same as open when there are none, and the body after them.
type tsSignature struct {
	generics, open, close int
	body                  int
}

// functionAt reads the parenthesis at open as the parameters of a function:
// an arrow, a function, a method or a catch, whose result may be annotated.
func (s *tsSource) functionAt(open int) (tsSignature, bool) {
	fn := tsSignature{generics: open, open: open, close: s.match[open]}
	if fn.close < open {
		return fn, false
	}
	fn.body = fn.close + 1
	if s.text(fn.body) == ":" {
		if !s.annotationColon(fn.body) {
			return fn, false
		}
		fn.body = s.typeEnd(fn.body + 1)
	}
	if end := s.text(open - 1); end == ">" || end == ">>" {
		if start := s.angleStart(open - 1); s.typeParametersEnd(start) == open {
			fn.generics = start
		}
	}
	switch s.text(fn.body) {
	case "=>":
		return fn, true
	case "{":
		name := fn.generics - 1
		word := s.text(name)
		if slices.Contains(core.JSParenControlKeywords, word) {
			return fn, word == "catch"
		}
		if word == "" || s.text(name-1) == "." || s.text(name-1) == "new" || s.toks[fn.body].line != s.toks[fn.body-1].line {
			return fn, false
		}
		return fn, true
	}
	return fn, false
}

// angleStart is the < that the token at end closes, or -1.
func (s *tsSource) angleStart(end int) int {
	depth := 0
	for i := end; i >= 0; i-- {
		switch s.text(i) {
		case ">":
			depth++
		case ">>":
			depth += 2
		case "<":
			depth--
			if depth == 0 {
				return i
			}
		case ")", "]", "}":
			i = s.match[i]
		case "(", "[", "{", ";":
			return -1
		}
	}
	return -1
}

// annotationColon reports whether the colon after a parenthesis annotates a
// result: it parts no branches of a conditional and ends no case. A question
// mark before it in its expression leaves that open, so it counts as a
// conditional.
func (s *tsSource) annotationColon(colon int) bool {
	angle := 0
	for j := colon - 1; j >= 0; j-- {
		switch s.text(j) {
		case ")", "]", "}":
			if s.match[j] < 0 {
				return false
			}
			j = s.match[j]
		case "?", "case":
			return false
		case ">":
			angle++
		case ">>":
			angle += 2
		case "<":
			angle--
		case ",":
			if angle <= 0 {
				return true
			}
		case ";", "(", "[", "{", "const", "let", "var", "return":
			return true
		}
	}
	return true
}

// markSignature marks the types of a function: its type parameters, the
// annotations and the question marks of its parameters, and its result.
func (s *tsSource) markSignature(fn tsSignature, mark func(from, to int)) bool {
	found := fn.generics < fn.open || fn.body > fn.close+1
	mark(fn.generics, fn.open)
	mark(fn.close+1, fn.body)
	for start := fn.open + 1; start < fn.close; {
		at := s.parameterEnd(start)
		if s.text(at) == "?" && slices.Contains([]string{":", ",", ")"}, s.text(at+1)) {
			mark(at, at+1)
			at++
			found = true
		}
		if s.text(at) == ":" {
			if end := s.typeEnd(at + 1); end == fn.close || slices.Contains([]string{",", "="}, s.text(end)) {
				mark(at, end)
				at = end
				found = true
			}
		}
		start = s.elementEnd(at, fn.close) + 1
	}
	return found
}

// parameterEnd is the token after the name or the pattern of the parameter
// that starts at start, or start when none does.
func (s *tsSource) parameterEnd(start int) int {
	at := start
	if s.text(at) == "..." {
		at++
	}
	for tsParameterModifiers[s.text(at)] && s.isWord(at+1) {
		at++
	}
	switch {
	case (s.text(at) == "{" || s.text(at) == "[") && s.match[at] > at:
		return s.match[at] + 1
	case s.isWord(at):
		return at + 1
	}
	return start
}

// isWord reports whether the token at i is a name or a keyword.
func (s *tsSource) isWord(i int) bool { return i >= 0 && i < len(s.toks) && s.toks[i].kind == tsIdent }

var tsParameterModifiers = map[string]bool{"public": true, "private": true, "protected": true, "readonly": true, "override": true}

// elementEnd is the comma that ends the element at start of a list that
// closes at end, or end.
func (s *tsSource) elementEnd(start, end int) int {
	for j := start; j < end; j++ {
		if s.match[j] > j {
			j = s.match[j]
		} else if s.text(j) == "," {
			return j
		}
	}
	return end
}

// markVariableType marks the annotation of the variable declared at i, up to
// its value, the next variable or the end of its line.
func (s *tsSource) markVariableType(i int, mark func(from, to int)) bool {
	at := s.parameterEnd(i)
	colon := at
	if s.text(colon) == "!" {
		colon++
	}
	if at == i || s.text(colon) != ":" {
		return false
	}
	end := s.typeEnd(colon + 1)
	if end < 0 || end < len(s.toks) && s.toks[end].line == s.toks[end-1].line &&
		!slices.Contains([]string{"=", ";", ",", "of", "in", ")", "}"}, s.text(end)) {
		return false
	}
	mark(at, end)
	return true
}

// typeEnd is the token after the type that starts at start, or -1 when the
// tokens there are no type.
func (s *tsSource) typeEnd(start int) int {
	p := &tsTypeReader{s: s, i: start}
	if !p.readType() {
		return -1
	}
	return p.i
}

// typeParametersEnd is the token after the type parameters that start at
// start, or -1.
func (s *tsSource) typeParametersEnd(start int) int {
	p := &tsTypeReader{s: s, i: start}
	if !p.readTypeParameters() {
		return -1
	}
	return p.i
}

// tsTypeReader reads a type; taken is how much of the token at i is read,
// since >> closes two lists of type arguments.
type tsTypeReader struct {
	s     *tsSource
	i     int
	taken int
}

func (p *tsTypeReader) text() string { return p.s.text(p.i)[p.taken:] }

func (p *tsTypeReader) sameLine() bool {
	return p.i > 0 && p.i < len(p.s.toks) && p.s.toks[p.i].line == p.s.toks[p.i-1].line
}

func (p *tsTypeReader) accept(text string) bool {
	if p.taken > 0 || p.text() != text {
		return false
	}
	p.i++
	return true
}

// closeAngle takes one > of >, >> or >>>.
func (p *tsTypeReader) closeAngle() bool {
	text := p.text()
	if text == "" || text[0] != '>' {
		return false
	}
	p.taken++
	if len(text) == 1 {
		p.i++
		p.taken = 0
	}
	return true
}

func (p *tsTypeReader) readType() bool {
	if !p.readUnion() {
		return false
	}
	if p.text() != "extends" {
		return true
	}
	p.i++
	return p.readUnion() && p.accept("?") && p.readType() && p.accept(":") && p.readType()
}

func (p *tsTypeReader) readUnion() bool {
	if p.text() == "|" || p.text() == "&" {
		p.i++
	}
	for p.readOperand() {
		if p.text() != "|" && p.text() != "&" {
			return true
		}
		p.i++
	}
	return false
}

func (p *tsTypeReader) readOperand() bool {
	if p.i >= len(p.s.toks) || p.taken > 0 {
		return false
	}
	s, i := p.s, p.i
	switch s.toks[i].kind {
	case tsString, tsNumber, tsTemplate:
		p.i++
		return p.readPostfix()
	case tsRegex:
		return false
	case tsPunct:
		return p.readPunctOperand()
	}
	switch s.text(i) {
	case "keyof", "unique", "readonly", "infer":
		p.i++
		return p.readOperand()
	case "abstract", "new":
		p.i++
		return p.readOperand()
	case "asserts":
		if s.isWord(i+1) && s.toks[i+1].line == s.toks[i].line {
			p.i++
		}
	case "typeof":
		p.i++
	}
	if text := p.text(); !s.isWord(p.i) || tsKeywords[text] && !tsTypeWords[text] {
		return false
	}
	p.i++
	if p.text() == "(" && s.text(p.i-1) == "import" && s.match[p.i] > p.i {
		p.i = s.match[p.i] + 1
	}
	for p.accept(".") {
		if !s.isWord(p.i) {
			return false
		}
		p.i++
	}
	if p.text() == "is" && p.sameLine() {
		p.i++
		return p.readType()
	}
	if p.text() == "<" && p.sameLine() && !p.readTypeArguments() {
		return false
	}
	return p.readPostfix()
}

// tsTypeWords are the keywords that are types, or start one.
var tsTypeWords = map[string]bool{
	"void": true, "null": true, "undefined": true, "this": true, "true": true, "false": true, "import": true,
}

func (p *tsTypeReader) readPunctOperand() bool {
	s, i := p.s, p.i
	switch s.text(i) {
	case "-":
		p.i += 2
		return i+1 < len(s.toks) && s.toks[i+1].kind == tsNumber
	case "<":
		return p.readTypeParameters() && p.text() == "(" && p.readFunctionType()
	case "(":
		if s.functionTypeAt(i) {
			return p.readFunctionType()
		}
		fallthrough
	case "{", "[":
		if s.match[i] < i {
			return false
		}
		p.i = s.match[i] + 1
		return p.readPostfix()
	}
	return false
}

// functionTypeAt reports whether the parenthesis at i opens the parameters of
// a function type, (a: T) => U, and not a type in parentheses.
func (s *tsSource) functionTypeAt(i int) bool {
	if s.text(i+1) == ")" {
		return true
	}
	at := s.parameterEnd(i + 1)
	if at == i+1 {
		return false
	}
	switch s.text(at) {
	case ":", ",", "?", "=":
		return true
	}
	return s.text(at) == ")" && s.text(at+1) == "=>"
}

func (p *tsTypeReader) readFunctionType() bool {
	if p.s.match[p.i] < p.i {
		return false
	}
	p.i = p.s.match[p.i] + 1
	return p.accept("=>") && p.readType()
}

// readPostfix reads the brackets of an array type or of an indexed access.
func (p *tsTypeReader) readPostfix() bool {
	for p.taken == 0 && p.text() == "[" && p.sameLine() {
		if p.s.match[p.i] < p.i {
			return false
		}
		p.i = p.s.match[p.i] + 1
	}
	return true
}

func (p *tsTypeReader) readTypeArguments() bool {
	p.i++
	for p.readType() {
		if !p.accept(",") {
			return p.closeAngle()
		}
	}
	return false
}

func (p *tsTypeReader) readTypeParameters() bool {
	if !p.accept("<") {
		return false
	}
	for p.s.isWord(p.i) {
		for p.text() == "const" || p.text() == "in" || p.text() == "out" && p.s.isIdent(p.i+1) {
			p.i++
		}
		p.i++
		if p.accept("extends") && !p.readType() || p.accept("=") && !p.readType() {
			return false
		}
		if !p.accept(",") {
			return p.closeAngle()
		}
	}
	return p.closeAngle()
}
