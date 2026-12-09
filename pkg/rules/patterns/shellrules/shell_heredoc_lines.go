package shellrules

import (
	"math"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// shellText is the text a tree is parsed from, the lines of the file it is
// read from, and the line of the file each offset of the text is on. The
// text of a unit joins the lines of a command that a backslash, a |, a &&
// or a || carries on, and drops blank and comment lines between commands.
type shellText struct {
	text string
	file []string
	line func(offset int) int
}

// plainText is the shellText of a script read as it is.
func plainText(script string) shellText {
	return shellText{script, strings.Split(script, "\n"), func(offset int) int { return strings.Count(script[:offset], "\n") + 1 }}
}

// heredocLines gathers, in the walk over a tree, what tells whether the
// parser reads each heredoc body where bash does: the heredocs by the line of
// the text their operator is on, and the nodes that start on a line and run
// past it, by that line.
type heredocLines struct {
	src      shellText
	heredocs map[uint][]heredocOp
	// lines are the lines of heredocs, in the order the walk sees the first
	// one on each.
	lines    []uint
	spanning map[uint][]runOn
	// substs are the substitutions the walk has seen that may hold the node
	// it sees next, the innermost last.
	substs []textSpan
}

// heredocOp is a heredoc redirection, and whether its operator is in a
// substitution.
type heredocOp struct {
	r       *syntax.Redirect
	inSubst bool
}

// runOn is a node that runs past the line it starts on: its offset and the
// line it ends on.
type runOn struct {
	start   int
	endLine uint
}

func newHeredocLines(src shellText) *heredocLines {
	return &heredocLines{src: src, heredocs: map[uint][]heredocOp{}, spanning: map[uint][]runOn{}}
}

// see takes one node of the walk. The walk sees the heredocs of a line in the
// order of their operators, but for the ones in a substitution, which it
// sees with the words of the command before its redirections.
func (h *heredocLines) see(n syntax.Node) {
	switch x := n.(type) {
	case *syntax.File, *syntax.Stmt, *syntax.BinaryCmd:
		// Their ends take in the heredoc bodies of the statements in them. A
		// line a |, a || or a && carries on is one the unit joins, and the
		// parser reads the bodies before a |& at the newline after it, as
		// bash does.
		return
	case *syntax.Redirect:
		if x.Op == syntax.Hdoc || x.Op == syntax.DashHdoc {
			line := x.OpPos.Line()
			if len(h.heredocs[line]) == 0 {
				h.lines = append(h.lines, line)
			}
			h.heredocs[line] = append(h.heredocs[line], heredocOp{x, h.inSubst(int(x.OpPos.Offset()))})
		}
		return // its end is the end of the body; its words are seen next
	case *syntax.CmdSubst, *syntax.ProcSubst:
		h.substs = append(h.substs, textSpan{int(n.Pos().Offset()), int(n.End().Offset())})
	}
	if line, end := n.Pos().Line(), n.End().Line(); end > line {
		h.spanning[line] = append(h.spanning[line], runOn{int(n.Pos().Offset()), end})
	}
}

// inSubst reports an offset in a substitution. The walk goes into a node
// right after it sees it, so a substitution that does not hold the offset
// has no node left to see: it is dropped.
func (h *heredocLines) inSubst(offset int) bool {
	for len(h.substs) > 0 {
		s := h.substs[len(h.substs)-1]
		if s.start < offset && offset < s.end {
			return true
		}
		h.substs = h.substs[:len(h.substs)-1]
	}
	return false
}

// deferred returns the ranges of the heredocs whose body the parser may read
// otherwise than bash: from the operator to the delimiter the parser ends
// the body at, or to the end of the script where it ends none. Bash runs
// such a body as commands, or the commands as a body, so the tree there may
// not be the script bash runs. Where the parser ends the body before a node
// that starts on the line after its first operator ends, bash may read the
// body only after the node, from the lines the parser runs as commands: the
// range runs to the end of the script.
//
// Only a plain line is sure, read in the lines of the file and not in the
// text of the unit: the line of the operator is a line of the file of its
// own, which the unit joins with no other; no node starts on it and runs
// past it but the heredoc bodies; and each body the parser reads ends at the
// first line bash ends it at, in the order of the operators. With heredocs
// in a substitution and others on one line, bash reads them in another order
// than their operators; they are not sure either.
func (h *heredocLines) deferred() []textSpan {
	var spans []textSpan
	for _, line := range h.lines {
		docs := h.heredocs[line]
		sure := 0
		if h.plainLine(line, docs) {
			sure = h.readInTurn(docs)
		}
		after := h.lastLineAfter(line, docs)
		for _, d := range docs[sure:] {
			// A body the parser does not end has no delimiter: line 0.
			end := math.MaxInt
			if d.r.ClosePos.Line() > after {
				end = int(d.r.ClosePos.Offset())
			}
			spans = append(spans, textSpan{int(d.r.OpPos.Offset()), end})
		}
	}
	return mergeSpans(spans)
}

// lastLineAfter returns the last line a node that starts on a line of
// heredocs after the first of their operators runs to, or 0 where none does.
func (h *heredocLines) lastLineAfter(line uint, docs []heredocOp) uint {
	first := math.MaxInt
	for _, d := range docs {
		first = min(first, int(d.r.OpPos.Offset()))
	}
	var last uint
	for _, n := range h.spanning[line] {
		if n.start > first {
			last = max(last, n.endLine)
		}
	}
	return last
}

// plainLine reports a line of operators that is a line of the file of its
// own, with no node that starts on it and runs past it, and with no heredoc
// in a substitution next to another one. A line the unit joins with the next
// one, by a backslash, a | or a && at its end, is not a line of the file of
// its own.
func (h *heredocLines) plainLine(line uint, docs []heredocOp) bool {
	if len(h.spanning[line]) > 0 {
		return false
	}
	if len(docs) > 1 && slices.ContainsFunc(docs, func(d heredocOp) bool { return d.inSubst }) {
		return false
	}
	_, ok := h.fileLine(int(docs[0].r.OpPos.Offset()))
	return ok
}

// readInTurn returns how many of the heredocs of a plain line, in the order
// of their operators, have the body bash reads: the line of the delimiter
// the parser ends it at is a line of the file of its own, and no line of the
// file before it, from the line after the operator or after the body before,
// is the delimiter for bash. Such a line is one the text of the unit joins
// with the next one or drops; the parser reads the body on, and bash ends it
// there. Nor is a body sure that bash reads otherwise than its lines before
// it matches them: one with an unquoted delimiter that has a line ending in
// a backslash, which bash joins with the next one, or one with a $'…' or
// $"…" delimiter, which bash matches with what its escapes give.
func (h *heredocLines) readInTurn(docs []heredocOp) int {
	next := h.src.line(int(docs[0].r.OpPos.Offset())) + 1
	for i, d := range docs {
		if !d.r.ClosePos.IsValid() {
			return i
		}
		closeAt := int(d.r.ClosePos.Offset())
		delim, ok := h.fileLine(closeAt)
		if !ok {
			return i
		}
		word := h.src.text[d.r.Word.Pos().Offset():d.r.Word.End().Offset()]
		if strings.Contains(word, "$'") || strings.Contains(word, `$"`) {
			return i
		}
		joins := !strings.ContainsAny(word, `'"\`)
		last := h.src.line(closeAt)
		for k := next; k < last; k++ {
			line := h.src.file[k-1]
			if joins && strings.HasSuffix(line, `\`) || delimiterLine(line, d.r.Op) == delimiterLine(delim, d.r.Op) {
				return i
			}
		}
		next = last + 1
	}
	return len(docs)
}

// fileLine returns the line of the file an offset of the text is on, if the
// line of the text there is that line alone.
func (h *heredocLines) fileLine(offset int) (string, bool) {
	text := h.src.text
	start := strings.LastIndexByte(text[:offset], '\n') + 1
	end := strings.IndexByte(text[offset:], '\n')
	if end < 0 {
		end = len(text)
	} else {
		end += offset
	}
	line := text[start:end]
	return line, h.src.file[h.src.line(offset)-1] == line
}

// delimiterLine is a line of a body as bash matches it with the delimiter:
// <<- drops its leading tabs.
func delimiterLine(line string, op syntax.RedirOperator) string {
	if op == syntax.DashHdoc {
		return strings.TrimLeft(line, "\t")
	}
	return line
}
