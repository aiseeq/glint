package frontendrules

import (
	"iter"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// nameOffsets yields where a name stands whole in the code. A regular
// expression built for the name reads a large file far slower, and rules ask
// for a name at every finding.
func nameOffsets(code, name string) iter.Seq[int] {
	return func(yield func(int) bool) {
		inName := func(i int) bool {
			return i >= 0 && i < len(code) && (patternkit.IsWordChar(code[i]) || code[i] == '$')
		}
		for from := 0; name != ""; {
			i := strings.Index(code[from:], name)
			if i < 0 {
				return
			}
			at := from + i
			from = at + len(name)
			if !inName(at-1) && !inName(from) && !yield(at) {
				return
			}
		}
	}
}

// declaringWord is room for const, let or var and the space before a name.
const declaringWord = 40

// variableOffsets yields where const, let or var declares the name.
func variableOffsets(code, name string) iter.Seq[int] {
	return func(yield func(int) bool) {
		for at := range nameOffsets(code, name) {
			before := strings.TrimRight(code[max(0, at-declaringWord):at], " \t\r\n")
			if len(before) == min(declaringWord, at) {
				continue
			}
			word := before[strings.LastIndexFunc(before, func(c rune) bool { return c < 'a' || c > 'z' })+1:]
			if (word == "const" || word == "let" || word == "var") && !yield(at) {
				return
			}
		}
	}
}
