package doccheck

import (
	"strings"

	"github.com/aiseeq/akit/v2/mdfence"
)

// The one recognizer of Markdown code for the md-* rules: fenced and indented
// code blocks, inline code spans and HTML comments, following CommonMark.
// Everything inside them is an example or hidden text, not prose the rules
// judge.

// markdownLine is one line of a Markdown document as the md-* rules see it.
type markdownLine struct {
	// code is true for a line of a fenced code block (fences included) or of
	// an indented code block.
	code bool
	// prose is the line with inline code spans and HTML comments blanked out
	// by spaces, so columns stay where they were. Empty for a code line.
	prose string
}

// scanMarkdown classifies every line of a Markdown document. A comment and a
// code block hide each other's marks: a fence inside a comment opens no block,
// and a comment opens on a line of prose only. A comment that begins its line is
// a block of its own; one inside a line of text belongs to the paragraph, which
// goes on after it.
func scanMarkdown(lines []string) []markdownLine {
	result := make([]markdownLine, len(lines))
	var blocks mdfence.Walker
	inComment, hidden := false, ""
	for i, line := range lines {
		outside := line
		if inComment {
			outside = hidden
		}
		if block := blocks.Next(outside); block.Kind != mdfence.TextLine || block.Block > 0 {
			result[i].code = true
			continue
		}
		wasInComment := inComment
		result[i].prose, inComment = blankInlineCode(line, inComment)
		if inComment && !wasInComment {
			hidden = "text"
			if strings.HasPrefix(strings.TrimLeft(line, " \t-*+"), "<!--") {
				hidden = ""
			}
		}
	}
	return result
}

// leadingColumns returns the indentation of a line in columns (a tab advances
// to the next multiple of four) and the text after it.
func leadingColumns(line string) (int, string) {
	columns := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			columns++
		case '\t':
			columns += 4 - columns%4
		default:
			return columns, line[i:]
		}
	}
	return columns, ""
}

func runLength(s string, char byte) int {
	n := 0
	for n < len(s) && s[n] == char {
		n++
	}
	return n
}

// blankInlineCode replaces the content of inline code spans and HTML comments
// with spaces. inComment says whether the line starts inside an HTML comment
// opened on an earlier line; the result says whether it ends inside one. A
// backtick run without a closing run of the same length is literal text.
func blankInlineCode(line string, inComment bool) (string, bool) {
	out := []byte(line)
	for i := 0; i < len(out); {
		if inComment {
			end := strings.Index(line[i:], "-->")
			if end < 0 {
				blank(out, i, len(out))
				return string(out), true
			}
			blank(out, i, i+end+3)
			i += end + 3
			inComment = false
			continue
		}
		switch {
		case strings.HasPrefix(line[i:], "<!--"):
			inComment = true
		case line[i] == '`':
			open := runLength(line[i:], '`')
			closeAt := closingBacktickRun(line, i+open, open)
			if closeAt < 0 {
				i += open
				continue
			}
			blank(out, i, closeAt+open)
			i = closeAt + open
		default:
			i++
		}
	}
	return string(out), inComment
}

// closingBacktickRun finds a run of exactly n backticks at or after from.
func closingBacktickRun(line string, from, n int) int {
	for i := from; i < len(line); {
		if line[i] != '`' {
			i++
			continue
		}
		run := runLength(line[i:], '`')
		if run == n {
			return i
		}
		i += run
	}
	return -1
}

func blank(b []byte, from, to int) {
	for i := from; i < to; i++ {
		b[i] = ' '
	}
}
