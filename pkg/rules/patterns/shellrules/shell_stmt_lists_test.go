package shellrules

import (
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"mvdan.cc/sh/v3/syntax"
)

const commentedPipe = "curl -fsS u | jq . # c"

// Scripts of statements that do not overlap and of statements a heredoc body
// extends past the next ones: two heredocs on one line, a heredoc on a
// compound command, heredocs in nested lists.
var stmtListScripts = []string{
	"#!/bin/bash\n" + commentedPipe + "\nexit\n",
	"#!/bin/bash\ntrue;" + commentedPipe + "\necho x\n",
	"#!/bin/bash\nf() {\n  " + commentedPipe + "\n}\ng() {\n  " + commentedPipe + "\n  echo x\n}\nexit\n",
	"#!/bin/bash\n{ " + commentedPipe + "\n  rc=$?\n} || exit 1\n( " + commentedPipe + "\n  echo x\n)\n",
	"#!/bin/bash\nif true; then\n  " + commentedPipe + "\n  echo x\nelif false; then\n  " + commentedPipe + "\nelse\n  " + commentedPipe + "\nfi\n",
	"#!/bin/bash\nwhile :; do\n  " + commentedPipe + "\n  break\ndone\nfor i in 1 2; do " + commentedPipe + "\ndone\nexit $?\n",
	"#!/bin/bash\ncase $1 in\n  a) " + commentedPipe + "\n  ;;\n  b) " + commentedPipe + "\n  exit\n  ;;\nesac\n",
	"#!/bin/bash\nx=$(" + commentedPipe + "\n)\ncat <(" + commentedPipe + "\n)\n" + commentedPipe + " ||\n  exit 1\n",
	"#!/bin/bash\ncat <<A; " + commentedPipe + "\nbody\nA\n",
	"#!/bin/bash\ncat <<A; " + commentedPipe + "\nbody\nA\nexit\n",
	"#!/bin/bash\ncat <<A; cat <<B; " + commentedPipe + "\na\nA\nb\nB\necho x\n",
	"#!/bin/bash\ncat <<A; while :; do " + commentedPipe + "\nbody a\nA\ndone <<B\nbody b\nB\nexit\n",
	"#!/bin/bash\ncat <<A; { " + commentedPipe + "\nbody a\nA\n  echo x\n} <<B\nb\nB\nexit\n",
	"#!/bin/bash\ncat <<A; ( " + commentedPipe + "\nbody a\nA\n  echo x\n) <<B\nb\nB\n",
	"#!/bin/bash\ncat <<A; if true; then " + commentedPipe + "\nbody a\nA\n  echo x\nfi <<B\nb\nB\nexit\n",
	"#!/bin/bash\ncat <<A; f() { " + commentedPipe + "\nbody a\nA\n  echo x\n}\nexit\n",
	"#!/bin/bash\nf() {\n  cat <<A; " + commentedPipe + "\nbody\nA\n}\ng() {\n  cat <<A; cat <<B; " + commentedPipe + "\na\nA\nb\nB\n  exit\n}\n",
	"#!/bin/bash\nf() {\n  cat <<A; { " + commentedPipe + "\nbody a\nA\n    rc=$?\n  } <<B\nb\nB\n  return\n}\n",
	"#!/bin/bash\nx=$(cat <<A; " + commentedPipe + "\nbody\nA\n)\ncat <(cat <<A; " + commentedPipe + "\nbody\nA\necho x\n)\nexit\n",
	"#!/bin/bash\ncase $1 in\n  a) cat <<A; " + commentedPipe + "\nbody\nA\n  exit\n  ;;\nesac <<B\nb\nB\necho z\n",
	"#!/bin/bash\nfor i in 1; do cat <<A; " + commentedPipe + "\nbody\nA\ndone\nwhile cat <<A; do " + commentedPipe + "\nbody\nA\n  exit\ndone\n",
	"#!/bin/bash\ncat <<A || true; " + commentedPipe + "\nbody\nA\nexit\n",
	"#!/bin/bash\ncat <<A; true; " + commentedPipe + "\nbody\nA\nexit\n",
	"true;" + commentedPipe + "\nexit\n",
	"#!/bin/bash\ncat <<A; " + commentedPipe + " ||\nbody\nA\n  exit\n",
}

// commandAfterPipelineCommentWalk is commandAfterPipelineComment that reads
// every statement of every list, as the rule did before stmtLists.
func commandAfterPipelineCommentWalk(tree *syntax.File, pipelineStart int) bool {
	later := false
	inList := func(stmts []*syntax.Stmt) {
		for i, stmt := range stmts {
			if i+1 < len(stmts) && containsOffset(stmt, pipelineStart) {
				later = !handsOnStatus(stmts[i+1])
			}
		}
	}
	inList(tree.Stmts)
	syntax.Walk(tree, func(node syntax.Node) bool {
		if _, ok := node.(*syntax.File); ok {
			return true
		}
		if node == nil || !containsOffset(node, pipelineStart) {
			return false
		}
		switch x := node.(type) {
		case *syntax.Block:
			inList(x.Stmts)
		case *syntax.Subshell:
			inList(x.Stmts)
		case *syntax.IfClause:
			inList(x.Then)
		case *syntax.WhileClause:
			inList(x.Do)
		case *syntax.ForClause:
			inList(x.Do)
		case *syntax.CaseItem:
			inList(x.Stmts)
		case *syntax.FuncDecl:
			later = false
		case *syntax.CmdSubst:
			later = false
			inList(x.Stmts)
		case *syntax.ProcSubst:
			inList(x.Stmts)
		case *syntax.BinaryCmd:
			if x.Op == syntax.OrStmt && containsOffset(x.X, pipelineStart) {
				later = !handsOnStatus(x.Y)
			}
		}
		return true
	})
	return later
}

func parsedStmtListScript(t *testing.T, script string) *syntax.File {
	t.Helper()
	tree := parseShellUnit(script)
	require.NotNil(t, tree, script)
	return tree
}

// Every offset of every script, a pipeline start or not: the answer is the
// one of reading every statement.
func TestCommandAfterPipelineCommentMatchesWalk(t *testing.T) {
	for _, script := range stmtListScripts {
		tree := parsedStmtListScript(t, script)
		lists := stmtLists{}
		for offset := range len(script) + 1 {
			assert.Equal(t, commandAfterPipelineCommentWalk(tree, offset), commandAfterPipelineComment(tree, offset, lists), "offset %d of %q", offset, script)
		}
	}
}

func stmtListsOf(tree *syntax.File) [][]*syntax.Stmt {
	lists := [][]*syntax.Stmt{tree.Stmts}
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch x := node.(type) {
		case *syntax.Block:
			lists = append(lists, x.Stmts)
		case *syntax.Subshell:
			lists = append(lists, x.Stmts)
		case *syntax.IfClause:
			lists = append(lists, x.Cond, x.Then)
		case *syntax.WhileClause:
			lists = append(lists, x.Cond, x.Do)
		case *syntax.ForClause:
			lists = append(lists, x.Do)
		case *syntax.CaseItem:
			lists = append(lists, x.Stmts)
		case *syntax.CmdSubst:
			lists = append(lists, x.Stmts)
		case *syntax.ProcSubst:
			lists = append(lists, x.Stmts)
		}
		return true
	})
	return lists
}

func holdingStmts(stmts []*syntax.Stmt, offset int) []int {
	var at []int
	for i, stmt := range stmts {
		if containsOffset(stmt, offset) {
			at = append(at, i)
		}
	}
	return at
}

// holding answers without reading the list wherever no statement before the
// last one starting at the offset reaches past it, and then names the one
// statement that holds the offset; elsewhere it leaves the list to the caller.
func TestStmtListsHolding(t *testing.T) {
	overlaps, answered := 0, 0
	for _, script := range stmtListScripts {
		tree := parsedStmtListScript(t, script)
		lists := stmtLists{}
		for _, stmts := range stmtListsOf(tree) {
			for offset := range len(script) + 1 {
				last := -1
				for i, stmt := range stmts {
					if int(stmt.Pos().Offset()) <= offset {
						last = i
					}
				}
				reached := last > 0 && slices.ContainsFunc(stmts[:last], func(stmt *syntax.Stmt) bool { return int(stmt.End().Offset()) > offset })
				held := holdingStmts(stmts, offset)
				at, ok := lists.holding(stmts, offset)
				if len(held) > 1 {
					overlaps++
					assert.True(t, reached, "offset %d of %q", offset, script)
				}
				if reached {
					assert.False(t, ok, "offset %d of %q", offset, script)
					continue
				}
				answered++
				want := -1
				if len(held) == 1 {
					want = held[0]
				}
				assert.Equal(t, []any{want, true}, []any{at, ok}, "offset %d of %q", offset, script)
			}
		}
	}
	assert.Positive(t, overlaps, "no script has overlapping statements")
	assert.Positive(t, answered)
}

// Statements out of order, or two of one start, are not searched.
func TestStmtListsHoldingUnordered(t *testing.T) {
	script := "#!/bin/bash\na\nb\nc\n"
	tree := parsedStmtListScript(t, script)
	a, b, c := tree.Stmts[0], tree.Stmts[1], tree.Stmts[2]
	for _, reversed := range [][]*syntax.Stmt{{c, b, a}, {b, a}} {
		for offset := range len(script) + 1 {
			_, ok := stmtLists{}.holding(reversed, offset)
			assert.False(t, ok, "offset %d of %d statements", offset, len(reversed))
		}
	}
	at, ok := stmtLists{}.holding([]*syntax.Stmt{a, a, c}, int(c.Pos().Offset()))
	assert.Equal(t, []any{2, true}, []any{at, ok})
	at, ok = stmtLists{}.holding(nil, 0)
	assert.Equal(t, []any{-1, true}, []any{at, ok})
}

// The statement a heredoc body extends holds a pipeline after it on its line:
// the pipeline is then followed by a statement in the list even as the last
// one, and the rule reads every statement of that list.
func TestShellStatusOfPipeTailHeredocExtendsStatementOverPipeline(t *testing.T) {
	assert.Equal(t, []string{"plain.sh:5"}, patterntest.ShellFindings(t, "shell-status-of-pipe-tail", map[string]string{
		"plain.sh":    "#!/bin/bash\ncat <<A\nbody\nA\n" + commentedPipe + "\n",
		"top.sh":      "#!/bin/bash\ncat <<A; " + commentedPipe + "\nbody\nA\n",
		"function.sh": "#!/bin/bash\nf() {\n  cat <<A; " + commentedPipe + "\nbody\nA\n}\n",
		"block.sh":    "#!/bin/bash\ncat <<A; { " + commentedPipe + "\nbody a\nA\n  echo x\n} <<B\nb\nB\nexit\n",
	}))
}
