package duplication

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// minTSTailTokens is the size from which the last statements of a function
// that agree with the body of a library function are a copy of it.
const minTSTailTokens = 16

// tsConversions are the functions of the language that make a value of
// another type; a file may declare its own (tsFileFacts).
var tsConversions = map[string]bool{"String": true, "Number": true}

// tsStatementWords are the words after which a new line starts a statement.
var tsStatementWords = map[string]bool{
	"const": true, "let": true, "var": true, "return": true, "if": true, "for": true, "while": true, "switch": true,
	"throw": true, "try": true, "do": true, "break": true, "continue": true, "function": true, "class": true, "export": true,
	"import": true, "type": true, "interface": true, "enum": true, "declare": true, "abstract": true, "async": true, "namespace": true,
}

// tsStep is a statement of straight code: const name = expression, or the
// return at its end, which has no name.
type tsStep struct {
	name       string
	start, end int
}

// tsExpressionPrinter prints an expression as the tokens of a key. names are
// the names it may read, and what stands for each; free names the rest.
type tsExpressionPrinter struct {
	src   *tsSource
	names map[string][]string
	free  func(name string) string
	// wide reads the text of templates, regular expressions and the
	// conversions as well.
	wide bool
}

// print returns the tokens from start to end, or false when one of them is
// none of an expression that calls nothing but methods of its values.
func (p *tsExpressionPrinter) print(start, end int) ([]string, bool) {
	s := p.src
	var out []string
	for i := start; i < end; i++ {
		tok := s.toks[i]
		value, known := p.names[tok.text]
		switch {
		case tok.kind == tsNumber || tok.kind == tsString || p.wide && tok.kind == tsRegex:
		case p.wide && tok.kind == tsTemplate:
			parts, ok := p.template(tok.text)
			if !ok {
				return nil, false
			}
			out = append(out, parts...)
			continue
		case tok.kind == tsIdent && (s.text(i-1) == "." || s.text(i-1) == "?."):
		case known:
			if len(value) > 1 && !tsChain(value) && (i > start && !strings.Contains("(,[", s.text(i-1)) || i+1 < end && !strings.Contains("),]", s.text(i+1))) {
				value = slices.Concat([]string{"("}, value, []string{")"})
			}
			out = append(out, value...)
			continue
		case tok.text == "!" && i > 0 && tok.line != s.toks[i-1].line:
			// A line end makes a! of one function and a; !b of the other.
			return nil, false
		case tsExpressionTokens[tok.text]:
		case p.wide && tsConversions[tok.text] && s.text(i+1) == "(":
		case p.free != nil && s.isIdent(i) && s.text(i+1) != "(":
			out = append(out, p.free(tok.text))
			continue
		default:
			return nil, false
		}
		out = append(out, tok.text)
	}
	return out, true
}

// tsChain reports a value that needs no brackets in another expression: a name
// with the properties, the calls and the indexes after it. After ?. the
// brackets end what is left out.
func tsChain(value []string) bool {
	depth := 0
	for i, tok := range value {
		switch {
		case tok == "(" || tok == "[":
			depth++
		case tok == ")" || tok == "]":
			depth--
		case depth > 0 || tok == "." || i > 0 && value[i-1] == ".":
		case i > 0 || !strings.HasPrefix(tok, "$") && !tsConversions[tok]:
			return false
		}
	}
	return true
}

// template prints the text of a template and the expressions in it. A piece
// of the text begins with a backquote, so that a bracket in it is none of the
// code.
func (p *tsExpressionPrinter) template(text string) ([]string, bool) {
	var out []string
	rest := strings.TrimSuffix(strings.TrimPrefix(text, "`"), "`")
	for {
		open := strings.Index(rest, "${")
		if open < 0 {
			return append(out, "`"+rest), true
		}
		depth, end := 1, open+2
		for ; end < len(rest); end++ {
			switch rest[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				break
			}
		}
		if depth != 0 || open > 0 && rest[open-1] == '\\' {
			return nil, false
		}
		hole := parseTSSource(strings.Split(rest[open+2:end], "\n"))
		inner := *p
		inner.src = hole
		parts, ok := inner.print(0, len(hole.toks))
		if !ok {
			return nil, false
		}
		out = append(append(append(out, "`"+rest[:open], "${"), parts...), "}")
		rest = rest[end+1:]
	}
}

// steps reads the statements from start to limit, or none unless they are
// constants and a return at the end.
func (s *tsSource) steps(start, limit int) []tsStep {
	var out []tsStep
	for i := start; i < limit; {
		step := tsStep{start: i + 1}
		switch {
		case s.text(i) == "return" && i+1 < limit && s.toks[i+1].line == s.toks[i].line:
		case s.text(i) == "const" && s.isIdent(i+1) && s.text(i+2) == "=":
			step.name, step.start = s.text(i+1), i+3
		default:
			return nil
		}
		step.end = s.expressionEnd(step.start, limit)
		out = append(out, step)
		i = step.end
		if s.text(i) == ";" {
			i++
		}
		if step.name == "" {
			if i < limit {
				return nil
			}
			return out
		}
	}
	return nil
}

// expressionEnd is the token after the expression that starts at start.
func (s *tsSource) expressionEnd(start, limit int) int {
	for i := start; i < limit; i++ {
		if s.text(i) == ";" || i > start && s.toks[i].line != s.toks[i-1].line && tsStatementWords[s.text(i)] {
			return i
		}
		if s.match[i] > i {
			i = s.match[i]
		}
	}
	return limit
}

// foldedKey is the text of a top-level function that returns one expression
// of its parameters, with its constants put in their places: a function that
// names the parts of a text and one that writes them in it are copies. A day
// cut from an ISO text is inlineCalendarLines' to find.
func (s *tsSource) foldedKey(f tsFunc) string {
	if !s.plainDeclaration(f) || s.fileFacts().ownConversion() {
		return ""
	}
	steps := []tsStep{{start: f.bodyOpen, end: s.expressionEnd(f.bodyOpen, len(s.toks))}}
	if f.bodyClose >= 0 {
		steps = s.steps(f.bodyOpen+1, f.bodyClose)
	}
	places := make(map[string]string)
	params, ok := s.plainParams(f, places)
	if !ok || len(steps) == 0 {
		return ""
	}
	names := make(map[string][]string, len(places))
	for name, place := range places {
		names[name] = []string{place}
	}
	printer := tsExpressionPrinter{src: s, names: names, wide: true}
	constants := make(map[string][]string)
	order := make([]string, 0, len(steps))
	for _, step := range steps[:len(steps)-1] {
		value, ok := printer.print(step.start, step.end)
		if !ok || constants[step.name] != nil || names[step.name] != nil {
			return ""
		}
		constants[step.name] = value
		order = append(order, "\x01"+step.name)
	}
	last := steps[len(steps)-1]
	if len(order) > 0 && !s.readsInOrder(printer, last, constants, order) {
		return ""
	}
	maps.Copy(names, constants)
	value, ok := printer.print(last.start, last.end)
	if !ok || len(value) < minTSOneReturnTokens || slices.Contains(value, "toISOString") {
		return ""
	}
	params = params[:slices.Index(params, "=>")]
	return "folded\x00" + strings.Join(slices.Concat(params, []string{"=>"}, value), "\x00")
}

// readsInOrder reports a result that reads every constant once, in the order
// of their declarations, before anything it reads or decides itself: put in
// its place, no constant is then read at another time.
func (s *tsSource) readsInOrder(printer tsExpressionPrinter, last tsStep, constants map[string][]string, order []string) bool {
	marks := maps.Clone(printer.names)
	for name := range constants {
		marks[name] = []string{"\x01" + name}
	}
	printer.names = marks
	value, ok := printer.print(last.start, last.end)
	if !ok {
		return false
	}
	next := 0
	for _, tok := range value {
		switch {
		case strings.HasPrefix(tok, "\x01"):
			if next == len(order) || tok != order[next] {
				return false
			}
			next++
		case next < len(order) && (strings.HasPrefix(tok, "$") && tok != "${" || slices.Contains([]string{"?", "?.", "&&", "||", "??"}, tok)):
			return false
		}
	}
	return next == len(order)
}

// tailKey is the text of steps with the names they declare and the names they
// read numbered as they come; "" when they are no copy of anything.
func (s *tsSource) tailKey(steps []tsStep) string {
	own := make(map[string][]string)
	read := make(map[string]string)
	printer := tsExpressionPrinter{src: s, names: own, wide: true, free: func(name string) string {
		if read[name] == "" {
			read[name] = fmt.Sprintf("$P%d", len(read))
		}
		return read[name]
	}}
	var out []string
	for _, step := range steps {
		value, ok := printer.print(step.start, step.end)
		if !ok || own[step.name] != nil {
			return ""
		}
		out = append(append(out, "="), value...)
		if step.name != "" {
			own[step.name] = []string{fmt.Sprintf("$L%d", len(own))}
		}
	}
	if len(out) < minTSTailTokens || len(read) == 0 {
		return ""
	}
	return "tail\x00" + strings.Join(out, "\x00")
}

// libraryShapeKeys are the keys a copy of f in another writing has.
func (s *tsSource) libraryShapeKeys(f tsFunc) []string {
	var keys []string
	if key := s.foldedKey(f); key != "" {
		keys = append(keys, key)
	}
	if f.bodyClose < 0 || !s.plainDeclaration(f) || s.fileFacts().ownConversion() {
		return keys
	}
	places := make(map[string]string)
	if _, ok := s.plainParams(f, places); !ok {
		return keys
	}
	steps := s.steps(f.bodyOpen+1, f.bodyClose)
	if len(steps) < 2 {
		return keys
	}
	// Every name the body reads is a parameter, and every parameter is read:
	// a copy has a value for each.
	declared, read := make(map[string]bool), make(map[string]bool)
	printer := tsExpressionPrinter{src: s, wide: true, free: func(name string) string {
		if !declared[name] {
			read[name] = true
		}
		return name
	}}
	for _, step := range steps {
		if _, ok := printer.print(step.start, step.end); !ok {
			return keys
		}
		declared[step.name] = true
	}
	if len(read) != len(places) {
		return keys
	}
	for name := range read {
		if places[name] == "" {
			return keys
		}
	}
	if key := s.tailKey(steps); key != "" {
		keys = append(keys, key)
	}
	return keys
}

// tail finds the library function whose body f ends with, and the line where
// it starts; whole reports that f does nothing else.
func (l *tsLibrary) tail(s *tsSource, f tsFunc) (match libraryMatch, line int, whole, found bool) {
	if facts := s.fileFacts(); !l.tails || f.bodyClose < 0 || len(facts.declared) > 0 {
		return libraryMatch{}, 0, false, false
	}
	first := f.bodyOpen + 1
	for i := first; i < f.bodyClose; i++ {
		if s.text(i) == "const" && (i == first || s.text(i-1) == ";" || s.toks[i-1].line != s.toks[i].line) {
			if steps := s.steps(i, f.bodyClose); len(steps) > 1 {
				if fn, ok := l.one[s.tailKey(steps)]; ok {
					return fn, s.toks[i].line, i == first, true
				}
			}
		}
		if s.match[i] > i {
			i = s.match[i]
		}
	}
	return libraryMatch{}, 0, false, false
}
