package patternkit

import (
	"regexp"
	"strings"
)

// TopLevelStatement returns the statement of the file's top level that holds
// pos: from a line that starts at the margin outside every bracket to the next
// such line. A line that starts with a closing bracket or an operator continues
// the one above.
func (f JsFlat) TopLevelStatement(pos int) JsSpanRange {
	statement := JsSpanRange{End: len(f.Code)}
	depth, margin := 0, true
	for i := 0; i < len(f.Code); i++ {
		c := f.Code[i]
		if margin && depth == 0 && !strings.ContainsRune(" \t\r\n)]}.,;?:|&+-*/<>=%", rune(c)) {
			if i > pos {
				statement.End = i
				return statement
			}
			statement.Start = i
		}
		margin = c == '\n'
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(0, depth-1)
		}
	}
	return statement
}

var (
	jsClassHeader  = regexp.MustCompile(`(?:^|\s)class\b`)
	jsControlParen = regexp.MustCompile(`\b(?:if|for|while|switch|catch|with|await)\s*$`)
	jsAfterParams  = regexp.MustCompile(`^\s*(?::[^=;{}]*)?(?:=>|\{)`)
)

// RunsAtLoad reports code that runs as the module is loaded: in no function,
// neither in its body nor in the defaults of its parameters, and in no class.
func (f JsFlat) RunsAtLoad(pos int) bool {
	for brace := f.EnclosingBrace(pos); brace >= 0; brace = f.EnclosingBrace(brace) {
		head, _ := f.Header(brace)
		if _, function := f.FunctionAtBrace(brace); function || jsClassHeader.MatchString(head) {
			return false
		}
	}
	start := f.TopLevelStatement(pos).Start
	for at := start; ; {
		arrow := strings.Index(f.Code[at:pos], "=>")
		if arrow < 0 {
			break
		}
		at += arrow + len("=>")
		if f.arrowReaches(at, pos) {
			return false
		}
	}
	depth := 0
	for i := pos - 1; i >= start; i-- {
		switch f.Code[i] {
		case ')', ']', '}':
			depth++
		case '[', '{':
			depth = max(0, depth-1)
		case '(':
			if depth > 0 {
				depth--
				continue
			}
			if end, ok := f.Closing(i); ok && jsAfterParams.MatchString(f.Code[end+1:]) && !jsControlParen.MatchString(f.Code[start:i]) {
				return false // the default of a parameter
			}
		}
	}
	return true
}

// arrowReaches reports an arrow function whose body, an expression that starts
// at from, holds pos.
func (f JsFlat) arrowReaches(from, pos int) bool {
	if strings.HasPrefix(strings.TrimLeft(f.Code[from:], " \t\r\n"), "{") {
		return false // a block, found by its brace
	}
	depth := 0
	for _, c := range f.Code[from:pos] {
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return false
			}
		case ',', ';':
			if depth == 0 {
				return false
			}
		}
	}
	return true
}
