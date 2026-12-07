package shellrules

import (
	"sort"

	"mvdan.cc/sh/v3/syntax"
)

// stmtLists finds the statement of a list that holds an offset without
// reading the whole list. Statements start in ascending order, so the last one
// starting at or before the offset is found by binary search. An earlier
// statement holds the offset too only when a heredoc body extends it past the
// statements after it; the greatest end before the found one tells.
// A statement is in one list only, so the first one names the list.
type stmtLists map[*syntax.Stmt]*stmtListIndex

type stmtListIndex struct {
	starts, ends []int
	// endBefore[i] is the greatest end of the statements before statement i.
	endBefore []int
	ordered   bool
}

func newStmtListIndex(stmts []*syntax.Stmt) *stmtListIndex {
	index := &stmtListIndex{
		starts:    make([]int, len(stmts)),
		ends:      make([]int, len(stmts)),
		endBefore: make([]int, len(stmts)),
		ordered:   true,
	}
	greatest := 0
	for i, stmt := range stmts {
		index.starts[i], index.ends[i], index.endBefore[i] = int(stmt.Pos().Offset()), int(stmt.End().Offset()), greatest
		greatest = max(greatest, index.ends[i])
		if i > 0 && index.starts[i] < index.starts[i-1] {
			index.ordered = false
		}
	}
	return index
}

// holding returns the index of the only statement of stmts that holds offset,
// as containsOffset tells, or -1 when none does. It returns false when more
// than one statement may hold it: the caller reads the list then.
func (l stmtLists) holding(stmts []*syntax.Stmt, offset int) (int, bool) {
	if len(stmts) == 0 {
		return -1, true
	}
	index := l[stmts[0]]
	if index == nil {
		index = newStmtListIndex(stmts)
		l[stmts[0]] = index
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
