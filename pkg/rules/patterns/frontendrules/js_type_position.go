package frontendrules

import (
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// typeCode answers where a TypeScript text has types and where values: an
// import whose names stand among types only is dropped by the compiler.
type typeCode string

const (
	// typeNesting bounds the types followed outwards from a name.
	typeNesting = 40
	// typeHead is room for "export type Name<Params>" before a '='.
	typeHead = 400
)

var (
	typeAliasHead = regexp.MustCompile(`(?:^|[;{}\n]|\bexport\s|\bdeclare\s)\s*type\s+[\w$]+\s*(?:<[^;{}]*>)?\s*$`)
	typeListHead  = regexp.MustCompile(`\bimplements\b[^;{}]*$|\binterface\b[^;{}]*\bextends\b[^;{}]*$`)
	typeBodyHead  = regexp.MustCompile(`\b(?:class|interface)\b[^;{}()]*(?:\((?:[^;{}()]|\([^;{}()]*\))*\)[^;{}()]*)*$`)
	classWord     = regexp.MustCompile(`\bclass\b`)
	typedVariable = regexp.MustCompile(`\b(?:const|let|var)\s*$`)
)

// typeAt reports a type at pos: judged by what stands before it.
func (c typeCode) typeAt(pos int) bool { return c.isType(pos, 0) }

func (c typeCode) isType(pos, depth int) bool {
	i := c.lastBefore(pos)
	if i < 0 || depth > typeNesting {
		return false
	}
	depth++
	switch c[i] {
	case ':':
		return c.colonOfType(i, depth)
	case '|', '&':
		return (i == 0 || c[i-1] != c[i]) && c.isType(c.operandStart(i), depth) // not a || b
	case '=':
		return c.equalsOfType(i)
	case '>':
		return i > 0 && c[i-1] == '=' && c.returnOfType(i-1, depth)
	case '?':
		return c.wordBefore(c.unionStart(i)) == "extends" // T extends U ? X : Y
	case '<':
		return c.opensTypes(i)
	case '[':
		return c.isType(c.operandStart(i), depth)
	case '(':
		return c.isType(i, depth)
	case ',':
		return c.inTypeList(i, depth)
	case '{':
		return c.wordBefore(i) == "type" // export type { X }
	}
	return c.wordOfType(c.wordBefore(pos), i+1, depth)
}

// wordOfType reports a word that ends at end and has a type after it.
func (c typeCode) wordOfType(word string, end, depth int) bool {
	switch word {
	case "as", "satisfies", "implements", "keyof", "readonly", "is", "infer":
		return true
	case "typeof":
		return c.isType(end-len(word), depth)
	case "extends":
		return !c.classExtends(end - len(word))
	}
	return false
}

// equalsOfType reports the '=' of type A = B and of <T = Default>.
func (c typeCode) equalsOfType(pos int) bool {
	if pos > 0 && strings.IndexByte("=!<>+-*/%|&?^", c[pos-1]) >= 0 {
		return false
	}
	open := c.openBefore(pos)
	return open >= 0 && c[open] == '<' || typeAliasHead.MatchString(string(c[max(0, pos-typeHead):pos]))
}

// inTypeList reports a comma of a type list: Map<K, V>, [A, B], implements A, B,
// export type { A, B }.
func (c typeCode) inTypeList(comma, depth int) bool {
	if typeListHead.MatchString(string(c[c.statementStart(comma):comma])) {
		return true
	}
	open := c.openBefore(comma)
	if open >= 0 && c[open] == '{' {
		return c.wordBefore(open) == "type" // export type { A, X }
	}
	return open >= 0 && (c[open] == '<' || c[open] == '[' && c.isType(open, depth))
}

// colonOfType reports a colon that gives a type, not a value of an object or
// the other branch of a condition.
func (c typeCode) colonOfType(colon, depth int) bool {
	if question, ok := c.questionOf(colon); ok {
		return c.isType(question+1, depth)
	}
	if last := c.lastBefore(colon); last >= 0 && strings.IndexByte("?!)", c[last]) >= 0 {
		return true // name?: T, name!: T, (): T
	}
	open := c.openBefore(colon)
	switch {
	case open >= 0 && (c[open] == '(' || c[open] == '['):
		return true // a parameter, a member of a tuple
	case open >= 0 && c[open] == '{' && (typeBodyHead.MatchString(string(c[c.statementStart(open):open])) || c.isType(open, depth)):
		return true
	}
	name := c.operandStart(colon)
	return typedVariable.MatchString(string(c[max(0, name-declaringWord):name]))
}

// questionOf finds the '?' of the condition a colon belongs to.
func (c typeCode) questionOf(colon int) (int, bool) {
	nested, colons := 0, 0
	for i := colon - 1; i >= 0; i-- {
		switch c[i] {
		case ')', ']', '}':
			nested++
		case '(', '[', '{':
			if nested--; nested < 0 {
				return 0, false
			}
		case ',', ';':
			if nested == 0 {
				return 0, false
			}
		case ':':
			if nested == 0 {
				colons++
			}
		case '?':
			if nested > 0 || c[i+1] == '.' || c[i+1] == '?' || i > 0 && c[i-1] == '?' {
				continue
			}
			if colons == 0 {
				return i, c[i+1] != ':'
			}
			colons--
		}
	}
	return 0, false
}

// returnOfType reports the result of a function type: (raw: string) => T.
func (c typeCode) returnOfType(arrow, depth int) bool {
	last := c.lastBefore(arrow)
	if last < 0 || c[last] != ')' {
		return false
	}
	start := c.openBefore(last)
	if before := c.lastBefore(start); before >= 0 && c[before] == '>' && c[before-1] != '=' {
		angles := 1 // <T>(raw: T) => T
		for start = before; start > 0 && angles > 0; {
			switch start--; {
			case c[start] == '>' && c[start-1] != '=':
				angles++
			case c[start] == '<':
				angles--
			}
		}
	}
	if c.wordBefore(start) == "new" {
		start = c.lastBefore(start) + 1 - len("new")
	}
	return start >= 0 && c.isType(start, depth)
}

// classExtends reports "class A extends", the class of which is a value.
func (c typeCode) classExtends(pos int) bool {
	open := c.openBefore(pos)
	return (open < 0 || c[open] != '<') && classWord.MatchString(string(c[c.statementStart(pos):pos]))
}

// opensTypes reports a '<' that opens type arguments or parameters: it stands
// right after a name, where that of a comparison and of JSX has a space before.
func (c typeCode) opensTypes(pos int) bool { return pos > 0 && c.inWord(pos-1) }

// openBefore returns the bracket pos stands in, -1 at the top level.
func (c typeCode) openBefore(pos int) int {
	nested, angles := 0, 0
	for i := pos - 1; i >= 0; i-- {
		switch c[i] {
		case ')', ']', '}':
			nested++
		case '(', '[', '{':
			if nested--; nested < 0 {
				return i
			}
		case ';':
			if nested == 0 {
				angles = 0
			}
		case '>':
			if nested == 0 && i > 0 && c[i-1] != '=' && c[i-1] != ' ' {
				angles++
			}
		case '<':
			if nested > 0 || !c.opensTypes(i) {
				continue
			}
			if angles--; angles < 0 {
				return i
			}
		}
	}
	return -1
}

// unionStart returns where the union that ends before pos starts.
func (c typeCode) unionStart(pos int) int {
	for {
		start := c.operandStart(pos)
		i := c.lastBefore(start)
		if start == pos || i <= 0 || c[i] != '|' && c[i] != '&' || c[i-1] == c[i] {
			return start
		}
		pos = i
	}
}

// operandStart returns where the name, literal or bracket that ends before pos
// starts, with what it is called or indexed on; pos when there is none.
func (c typeCode) operandStart(pos int) int {
	start := pos
	for i := c.lastBefore(pos); i >= 0; i = start - 1 {
		switch {
		case c.inWord(i) || c[i] == '.':
			start = i
			for start > 0 && (c.inWord(start-1) || c[start-1] == '.') {
				start--
			}
			return start
		case strings.IndexByte(")]}", c[i]) >= 0 || c[i] == '>' && i > 0 && c[i-1] != '=':
			open := c.openBefore(i)
			if open < 0 {
				return start
			}
			start = open
		case strings.IndexByte("'\"`", c[i]) >= 0:
			if quote := strings.LastIndexByte(string(c[:i]), c[i]); quote >= 0 {
				return quote
			}
			return start
		default:
			return start
		}
	}
	return start
}

func (c typeCode) statementStart(pos int) int {
	return strings.LastIndexAny(string(c[:pos]), ";{}") + 1
}

func (c typeCode) lastBefore(pos int) int {
	return len(strings.TrimRight(string(c[:max(0, pos)]), " \t\r\n")) - 1
}

func (c typeCode) wordBefore(pos int) string {
	end := c.lastBefore(pos) + 1
	start := end
	for start > 0 && c.inWord(start-1) {
		start--
	}
	return string(c[start:end])
}

func (c typeCode) inWord(i int) bool { return patternkit.IsWordChar(c[i]) || c[i] == '$' }
