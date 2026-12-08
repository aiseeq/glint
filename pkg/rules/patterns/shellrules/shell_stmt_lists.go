package shellrules

import (
	"slices"
	"sort"

	"mvdan.cc/sh/v3/syntax"
)

// stmtLists finds the statement of a list that holds an offset without
// reading the whole list. Statements start in ascending order, so the last one
// starting at or before the offset is found by binary search. An earlier
// statement holds the offset too only when its range overlaps statements
// after it; the greatest end before the found one tells.
// A statement is in one list only, so the first one names the list.
type stmtLists struct {
	indexes      map[*syntax.Stmt]*stmtListIndex
	firstHeredoc map[uint]uint
	argumentDocs map[*syntax.Stmt]bool
	delayed      []textSpan
	legacy       bool
}

// newStmtLists records the first body of each line's pending heredocs. Later
// bodies can start several lines later because preceding documents come first.
func newStmtLists(tree *syntax.File) stmtLists {
	l := stmtLists{indexes: make(map[*syntax.Stmt]*stmtListIndex), firstHeredoc: make(map[uint]uint), argumentDocs: make(map[*syntax.Stmt]bool)}
	var parents []syntax.Node
	var statements []*syntax.Stmt
	var subshells []*syntax.Subshell
	firstOp := make(map[uint]uint)
	syntax.Walk(tree, func(node syntax.Node) bool {
		if node == nil {
			parents = parents[:len(parents)-1]
			return true
		}
		if stmt, ok := node.(*syntax.Stmt); ok && len(stmt.Redirs) > 0 && inQuotedArgument(parents, stmt) {
			l.argumentDocs[stmt] = true
		}
		if stmt, ok := node.(*syntax.Stmt); ok && len(stmt.Redirs) > 0 {
			statements = append(statements, stmt)
		}
		if r, ok := node.(*syntax.Redirect); ok && r.Hdoc != nil {
			line, body := r.OpPos.Line(), r.Hdoc.Pos().Line()
			if first, ok := firstOp[line]; !ok || r.OpPos.Offset() < first {
				firstOp[line] = r.OpPos.Offset()
			}
			if first := l.firstHeredoc[line]; first == 0 || body < first {
				l.firstHeredoc[line] = body
			}
		}
		if sub, ok := node.(*syntax.Subshell); ok {
			subshells = append(subshells, sub)
		}
		parents = append(parents, node)
		return true
	})
	for _, stmt := range statements {
		if l.argumentDocs[stmt] {
			continue
		}
		for _, redir := range stmt.Redirs {
			if redir.Hdoc != nil && l.end(stmt) == int(stmt.End().Offset()) {
				l.delayed = append(l.delayed, textSpan{int(stmt.Pos().Offset()), int(stmt.End().Offset())})
				break
			}
		}
	}
	for _, sub := range subshells {
		if first, ok := firstOp[sub.Pos().Line()]; ok && first < sub.Pos().Offset() {
			l.delayed = append(l.delayed, textSpan{int(sub.Pos().Offset()), int(sub.End().Offset())})
		}
	}
	l.delayed = mergeSpans(l.delayed)
	return l
}

// A quoted substitution used as a command argument does not determine that
// command's status. Preserve the old range for its heredocs.
func inQuotedArgument(parents []syntax.Node, stmt *syntax.Stmt) bool {
	quoted := false
	for i := len(parents) - 1; i >= 0; i-- {
		switch x := parents[i].(type) {
		case *syntax.DblQuoted:
			quoted = true
		case *syntax.CallExpr:
			if quoted && slices.ContainsFunc(x.Args, func(arg *syntax.Word) bool {
				return arg.Pos().Offset() <= stmt.Pos().Offset() && stmt.Pos().Offset() < arg.End().Offset()
			}) {
				return true
			}
		}
	}
	return false
}

func (l stmtLists) end(stmt *syntax.Stmt) int {
	if l.legacy || l.argumentDocs[stmt] {
		return int(stmt.End().Offset())
	}
	return stmtEndWithoutHeredocs(stmt, l.firstHeredoc)
}

func (l stmtLists) contains(stmt *syntax.Stmt, offset int) bool {
	return offset >= int(stmt.Pos().Offset()) && offset < l.end(stmt)
}

type stmtListIndex struct {
	starts, ends []int
	// endBefore[i] is the greatest end of the statements before statement i.
	endBefore []int
	ordered   bool
}

func (l stmtLists) newIndex(stmts []*syntax.Stmt) *stmtListIndex {
	index := &stmtListIndex{
		starts:    make([]int, len(stmts)),
		ends:      make([]int, len(stmts)),
		endBefore: make([]int, len(stmts)),
		ordered:   true,
	}
	greatest := 0
	for i, stmt := range stmts {
		index.starts[i], index.ends[i], index.endBefore[i] = int(stmt.Pos().Offset()), l.end(stmt), greatest
		greatest = max(greatest, index.ends[i])
		if i > 0 && index.starts[i] < index.starts[i-1] {
			index.ordered = false
		}
	}
	return index
}

// holding returns the index of the only statement of stmts that holds offset,
// as stmtContainsOffset tells, or -1 when none does. It returns false when more
// than one statement may hold it: the caller reads the list then.
func (l *stmtLists) holding(stmts []*syntax.Stmt, offset int) (int, bool) {
	if len(stmts) == 0 {
		return -1, true
	}
	if l.indexes == nil {
		l.indexes = make(map[*syntax.Stmt]*stmtListIndex)
	}
	index := l.indexes[stmts[0]]
	if index == nil {
		index = l.newIndex(stmts)
		l.indexes[stmts[0]] = index
	}
	if !index.ordered {
		return -1, false
	}
	at := sort.Search(len(index.starts), func(i int) bool { return index.starts[i] > offset }) - 1
	if at < 0 {
		return -1, true
	}
	if index.endBefore[at] > offset {
		return -1, false
	}
	if index.ends[at] > offset {
		return at, true
	}
	return -1, true
}
