package duplication

import (
	"fmt"
	"strings"
	"unicode"
)

// minTSOneReturnTokens keeps one-return bodies that agree by chance, like
// return value.length, out of the comparison.
const minTSOneReturnTokens = 12

// tsPlainTypes are the types of the language, and their punctuators, that
// mean the same in every file; a file may declare a Date of its own
// (tsFileFacts).
var tsPlainTypes = map[string]bool{
	"string": true, "number": true, "boolean": true, "bigint": true, "unknown": true, "any": true, "void": true,
	"null": true, "undefined": true, "Date": true,
	"|": true, "[": true, "]": true,
}

// tsExpressionTokens are the keywords and punctuators of an expression that
// reads no name but the parameters, holds no function and assigns nothing.
var tsExpressionTokens = map[string]bool{
	"typeof": true, "in": true, "true": true, "false": true, "null": true, "undefined": true,
	"(": true, ")": true, "[": true, "]": true, ".": true, "?.": true, ",": true, "?": true, ":": true,
	"!": true, "+": true, "-": true, "*": true, "/": true, "%": true, "**": true,
	"===": true, "!==": true, "==": true, "!=": true, "<=": true, ">=": true, "&&": true, "||": true, "??": true,
	"&": true, "|": true, "^": true, "<<": true,
}

// tsFileFacts is what oneReturnKey asks of a file, read once: the tokens no
// bracket holds, whether the file is read without doubt — every bracket has
// its pair, every string its end, every blank is plain —, how many functions
// have a name, how many times a name is assigned or extended, and whether a
// type Date of the file's own may stand for the one of the language.
type tsFileFacts struct {
	top       []bool
	certain   bool
	functions map[string]int
	extended  map[string]int
	ownDate   bool
}

func (s *tsSource) fileFacts() *tsFileFacts {
	if s.facts != nil {
		return s.facts
	}
	facts := &tsFileFacts{top: make([]bool, len(s.toks)), certain: !s.oddSpace, functions: make(map[string]int), extended: make(map[string]int)}
	inside := -1
	for i, tok := range s.toks {
		if i > inside {
			facts.top[i] = true
			inside = s.match[i]
		}
		switch {
		case tok.kind == tsPunct && strings.Contains("()[]{}", tok.text):
			facts.certain = facts.certain && s.match[i] >= 0
		case tok.kind == tsIdent:
			s.nameFacts(facts, i)
		case tok.kind == tsString && strings.HasSuffix(tok.text, "\\"):
			// tsTokens ends a string at its line.
			facts.certain = false
		case strings.Contains(tok.text, "Date") && tok.kind != tsNumber:
			// Text of JSX may hide a declaration in what looks like a string.
			facts.ownDate = facts.ownDate || hasDateDeclaration(tok.text)
		}
	}
	s.facts = facts
	return facts
}

// tsOddSpace reports a line with a CR inside it or a blank that is not ASCII.
func tsOddSpace(line string) bool {
	return strings.Contains(strings.TrimSuffix(line, "\r"), "\r") ||
		strings.ContainsFunc(line, func(r rune) bool { return r >= 0x80 && unicode.IsSpace(r) || r == '\uFEFF' })
}

func (s *tsSource) nameFacts(facts *tsFileFacts, i int) {
	name, prev, next := s.text(i), s.text(i-1), s.text(i+1)
	if prev == "." || prev == "?." {
		return
	}
	switch {
	case prev == "function":
		facts.functions[name]++
	case next == "=" || next == "." || prev == "namespace" || prev == "module" || prev == "interface":
		facts.extended[name]++
	}
	if name == "Date" && next != "." && next != "(" && !tsTypeUseBefore[prev] {
		facts.ownDate = true
	}
}

// tsTypeUseBefore are the tokens after which a name is read as a type or a
// value, not declared or imported.
var tsTypeUseBefore = map[string]bool{
	":": true, "|": true, "&": true, "<": true, "=": true, "=>": true, "(": true, "instanceof": true, "typeof": true, "extends": true, "new": true,
}

func hasDateDeclaration(text string) bool {
	for _, word := range []string{"class ", "type ", "interface ", "enum ", "import "} {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

// oneReturnKey is the text of a top-level function that does nothing but
// return an expression of its parameters: the tokens as written, a parameter
// as its place; "" for any other function. Functions of one key are copies
// whatever their length.
func (s *tsSource) oneReturnKey(f tsFunc) string {
	end := f.bodyClose
	if s.text(end-1) == ";" {
		end--
	}
	first := f.bodyOpen + 1
	if s.text(first) != "return" || end-first < minTSOneReturnTokens || s.toks[first+1].line != s.toks[first].line || !s.plainDeclaration(f) {
		return ""
	}
	places := make(map[string]string)
	parts, ok := s.plainParams(f, places)
	if !ok {
		return ""
	}
	for i := first + 1; i < end; i++ {
		tok := s.toks[i]
		place, isParam := places[tok.text]
		switch {
		case tok.kind == tsNumber || tok.kind == tsString:
		case tok.kind == tsIdent && (s.text(i-1) == "." || s.text(i-1) == "?."):
		case isParam:
			parts = append(parts, place)
			continue
		case tok.text == "!" && tok.line != s.toks[i-1].line:
			// A line end makes a! of one function and a; !b of the other.
			return ""
		case !tsExpressionTokens[tok.text]:
			return ""
		}
		parts = append(parts, tok.text)
	}
	return strings.Join(parts, "\x00")
}

// plainDeclaration reports that f is declared at the top level of its file,
// once and for all, as function name(…) or const name = (…) =>, and is not
// async, a generator or generic.
func (s *tsSource) plainDeclaration(f tsFunc) bool {
	open := f.paramsOpen
	if s.text(open) != "(" {
		return false
	}
	assigned := 0
	switch {
	case s.text(open-1) == "=":
		if s.text(open-3) != "const" {
			return false
		}
		assigned = 1
	case s.text(open-2) != "function" || s.text(open-3) == "async":
		return false
	}
	facts := s.fileFacts()
	return facts.certain && facts.top[open] && facts.functions[f.name] <= 1-assigned && facts.extended[f.name] == assigned
}

// plainParams reads the signature of f: the place of every parameter by its
// name and the types as written. It fails unless every parameter is a name
// with a plain type.
func (s *tsSource) plainParams(f tsFunc, places map[string]string) ([]string, bool) {
	var parts []string
	closeParen := s.match[f.paramsOpen]
	for i := f.paramsOpen + 1; i < closeParen; i++ {
		name := s.text(i)
		if !s.isIdent(i) {
			return nil, false
		}
		places[name] = fmt.Sprintf("$%d", len(places))
		i++
		if s.text(i) == "?" {
			parts = append(parts, "?")
			i++
		}
		if s.text(i) != ":" {
			return nil, false
		}
		typeEnd := i + 1
		for typeEnd < closeParen && s.text(typeEnd) != "," {
			typeEnd++
		}
		if !s.plainType(i+1, typeEnd) {
			return nil, false
		}
		parts = append(parts, s.texts(i, typeEnd)...)
		i = typeEnd
	}
	resultEnd := f.bodyOpen
	if s.text(resultEnd-1) == "=>" {
		resultEnd--
	}
	parts = append(parts, "=>")
	parts = append(parts, s.texts(closeParen+1, resultEnd)...)
	return append(parts, "{"), s.plainType(closeParen+2, resultEnd)
}

func (s *tsSource) texts(start, end int) []string {
	var out []string
	for i := start; i < end; i++ {
		out = append(out, s.text(i))
	}
	return out
}

func (s *tsSource) plainType(start, end int) bool {
	for i := start; i < end; i++ {
		if !tsPlainTypes[s.text(i)] || s.text(i) == "Date" && s.fileFacts().ownDate {
			return false
		}
	}
	return true
}
