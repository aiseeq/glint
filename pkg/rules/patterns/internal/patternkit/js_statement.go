package patternkit

import (
	"regexp"
	"sort"
	"strings"
)

// TopLevelStatement returns the statement of the file's top level that holds
// pos: from a line that starts at the margin outside every bracket to the next
// such line. A line that starts with a closing bracket or an operator continues
// the one above.
func (f JsFlat) TopLevelStatement(pos int) JsSpanRange {
	starts := f.statements
	if starts == nil {
		starts = func() []int { return topLevelStarts(f.Code) }
	}
	offsets := starts()
	next := sort.SearchInts(offsets, pos+1)
	statement := JsSpanRange{End: len(f.Code)}
	if next > 0 {
		statement.Start = offsets[next-1]
	}
	if next < len(offsets) {
		statement.End = offsets[next]
	}
	return statement
}

// topLevelStarts returns where the statements of the top level start.
func topLevelStarts(code string) []int {
	var starts []int
	depth, margin := 0, true
	for i := 0; i < len(code); i++ {
		c := code[i]
		if margin && depth == 0 && !strings.ContainsRune(" \t\r\n{)]}.,;?:|&+-*/<>=%", rune(c)) {
			starts = append(starts, i)
		}
		margin = c == '\n'
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(0, depth-1)
		}
	}
	return starts
}

var (
	jsClassHeader  = regexp.MustCompile(`(?:^|\s)class\b`)
	jsControlParen = regexp.MustCompile(`\b(?:if|for|while|switch|catch|with|await)\s*$`)
	// jsBeforeBody ends what stands above the brace of a body: the parameters,
	// the type of the result or an arrow.
	jsBeforeBody  = regexp.MustCompile(`(?:\)|=>|\)\s*:\s*[\w$.<>\[\]| ]+)\s*$`)
	jsAfterParams = regexp.MustCompile(`^\s*(?::[^=;{}]*)?(?:=>|\{)`)
)

// bodyLead is room for the type of a result before the brace of a body.
const bodyLead = 200

// RunsAtLoad reports code that runs as the module is loaded: in no function,
// neither in its body nor in the defaults of its parameters, and in no class.
func (f JsFlat) RunsAtLoad(pos int) bool {
	for brace := f.EnclosingBrace(pos); brace >= 0; brace = f.EnclosingBrace(brace) {
		head, _ := f.Header(brace)
		if _, function := f.FunctionAtBrace(brace); function || jsClassHeader.MatchString(head) {
			return false
		}
		if head == "" && jsBeforeBody.MatchString(f.Code[max(0, brace-bodyLead):brace]) {
			return false // a body whose brace stands on a line of its own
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
