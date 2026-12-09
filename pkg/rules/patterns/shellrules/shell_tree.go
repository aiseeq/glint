package shellrules

import (
	"sort"

	"mvdan.cc/sh/v3/syntax"
)

// shellTree holds the decisions about each pipeline of a syntax tree: the
// condition it is in, the exit before it, the command that runs after it.
// Each decision climbs from the pipeline through the nodes above it, which
// the walk holds when it reaches the pipeline, so it takes time in the depth
// of the pipeline, not in the length of the script. It reads no offsets: a
// heredoc body stretches the range of its statement over the commands after
// it on its line, and a range would put those commands inside the statement.
type shellTree struct {
	pipes map[*syntax.BinaryCmd]pipePlace
	// deferred are the ranges where the parser may read a heredoc body
	// otherwise than bash does, so the tree there may not be the script bash
	// runs, and the rule reads ranges there as it did before it read the
	// tree.
	deferred []textSpan
}

type pipePlace struct {
	// cond: the pipeline is in the condition of an if, elif, while or
	// until, however deep.
	cond bool
	// stopped: an exit, or a return in a function, ends a list that holds
	// the pipeline before it runs.
	stopped bool
	// after: a command runs after the pipeline and replaces its status.
	after bool
}

type treePlace struct {
	// list and at place a statement in a list of statements; list is nil
	// for a statement of its own: a side of && or ||, a function body.
	list []*syntax.Stmt
	at   int
	// cond: the list is the condition of if, elif, while or until.
	cond bool
	// stopped: an exit, or a return in a function, earlier in the list ends
	// the list before the statement runs.
	stopped bool
}

// treeNode reports a node the tree places: commands, statements and the
// nodes that hold them, not the parts of words.
func treeNode(n syntax.Node) bool {
	switch n.(type) {
	case *syntax.File, *syntax.Stmt, *syntax.CaseItem, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.Assign, *syntax.Redirect:
		return true
	}
	_, ok := n.(syntax.Command)
	return ok
}

// treeFrame is a node on the path from the file to the node being walked.
// A node that holds lists of statements places its statements as the walk
// reaches them, in the order of the lists.
type treeFrame struct {
	node  syntax.Node
	place treePlace
	lists [2]stmtList
	// li and at are the list and the statement the walk is at; stopped
	// tells an exit or a return before it in the list.
	li, at     int
	stopped    bool
	inFunction bool
	// open counts the nodes below it the walk is in, none of them placed.
	open int
}

type stmtList struct {
	stmts []*syntax.Stmt
	cond  bool
}

// locate finds a statement of the frame's lists, from the statement the walk
// was at before.
func (f *treeFrame) locate(stmt *syntax.Stmt, place *treePlace) {
	for ; f.li < len(f.lists); f.li, f.at, f.stopped = f.li+1, 0, false {
		l := f.lists[f.li]
		for ; f.at < len(l.stmts); f.at++ {
			if l.stmts[f.at] == stmt {
				place.list, place.at, place.cond, place.stopped = l.stmts, f.at, l.cond, f.stopped
				return
			}
			f.stopped = f.stopped || endsList(l.stmts[f.at], f.inFunction)
		}
	}
}

// newShellTree walks the tree once and decides about each pipeline when the
// walk reaches it, from the path that leads to it. The walk shows each node
// that may hold a command to also, when it is not nil.
func newShellTree(file *syntax.File, src shellText, also func(syntax.Node)) *shellTree {
	t := &shellTree{pipes: make(map[*syntax.BinaryCmd]pipePlace)}
	var path []treeFrame
	functions := 0
	heredocs := newHeredocLines(src)
	syntax.Walk(file, func(n syntax.Node) bool {
		if n == nil {
			top := &path[len(path)-1]
			if top.open > 0 {
				top.open--
				return true
			}
			if _, ok := top.node.(*syntax.FuncDecl); ok {
				functions--
			}
			path = path[:len(path)-1]
			return true
		}
		heredocs.see(n)
		switch n.(type) {
		case *syntax.Lit, *syntax.SglQuoted, *syntax.Comment:
			return false // holds no command
		}
		if also != nil {
			also(n)
		}
		if !treeNode(n) {
			path[len(path)-1].open++
			return true
		}
		frame := treeFrame{node: n}
		if stmt, ok := n.(*syntax.Stmt); ok && len(path) > 0 {
			path[len(path)-1].locate(stmt, &frame.place)
		}
		if _, ok := n.(*syntax.FuncDecl); ok {
			functions++
		}
		frame.inFunction = functions > 0
		switch x := n.(type) {
		case *syntax.File:
			frame.lists[0].stmts = x.Stmts
		case *syntax.Block:
			frame.lists[0].stmts = x.Stmts
		case *syntax.Subshell:
			frame.lists[0].stmts = x.Stmts
		case *syntax.IfClause:
			frame.lists = [2]stmtList{{x.Cond, true}, {x.Then, false}}
		case *syntax.WhileClause:
			frame.lists = [2]stmtList{{x.Cond, true}, {x.Do, false}}
		case *syntax.ForClause:
			frame.lists[0].stmts = x.Do
		case *syntax.CaseItem:
			frame.lists[0].stmts = x.Stmts
		case *syntax.CmdSubst:
			frame.lists[0].stmts = x.Stmts
		case *syntax.ProcSubst:
			frame.lists[0].stmts = x.Stmts
		}
		path = append(path, frame)
		if b, ok := n.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
			t.pipes[b] = placePipe(path)
		}
		return true
	})
	t.deferred = heredocs.deferred()
	return t
}

// placePipe decides about the pipeline at the end of the path.
func placePipe(path []treeFrame) pipePlace {
	var p pipePlace
	for i := range path {
		p.cond = p.cond || path[i].place.cond
		p.stopped = p.stopped || path[i].place.stopped
	}
	p.after = commandAfter(path)
	return p
}

// commandAfter reports a command that runs after the pipeline at the end of
// the path and replaces its status: one after it in its list of statements,
// after the compound command the list is in, or after the || that follows
// it. The body of a function has a status of its own, whatever runs after
// it, and so does a command substitution, unless its status is lost: in a
// word of a command or of a redirection, not in an assignment alone.
func commandAfter(path []treeFrame) bool {
	for i := len(path) - 1; i > 0; i-- {
		child, place := path[i].node, path[i].place
		if place.list != nil && !place.cond && place.at+1 < len(place.list) {
			return !handsOnStatus(place.list[place.at+1])
		}
		switch x := path[i-1].node.(type) {
		case *syntax.FuncDecl:
			return false
		case *syntax.CmdSubst:
			return substStatusLost(path[:i])
		case *syntax.BinaryCmd:
			if x.Op == syntax.OrStmt && x.X == child {
				return !handsOnStatus(x.Y)
			}
		}
	}
	return false
}

// substStatusLost reports a command substitution, at the end of the path,
// whose status no command takes: an argument of a command, a redirection
// target, the value of an assignment before a command. An assignment alone
// takes the status of its last substitution. A declaration (local, export,
// declare, readonly) returns 0 whatever its substitution returns; the rule
// takes its status for kept all the same, as it did before it read the tree.
func substStatusLost(path []treeFrame) bool {
	n := len(path)
	if n < 2 {
		return false
	}
	switch path[n-2].node.(type) {
	case *syntax.CallExpr, *syntax.Redirect:
		return true
	case *syntax.Assign:
		if n < 3 {
			return false
		}
		call, ok := path[n-3].node.(*syntax.CallExpr)
		return ok && len(call.Args) > 0
	}
	return false
}

// endsList reports an exit, or a return in a function, that runs in the
// shell of its list: the statements after it in the list never run. Outside
// a function return fails in a script that is run, not sourced, and the list
// goes on.
func endsList(stmt *syntax.Stmt, inFunction bool) bool {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || stmt.Background || stmt.Coprocess || stmt.Disown {
		return false
	}
	switch call.Args[0].Lit() {
	case "exit":
		return true
	case "return":
		return inFunction
	}
	return false
}

func (t *shellTree) inDeferredHeredoc(offset int) bool {
	i := sort.Search(len(t.deferred), func(i int) bool { return t.deferred[i].end > offset })
	return i < len(t.deferred) && t.deferred[i].start <= offset
}

// inCondition reports a pipeline in the condition of an if, elif, while or
// until, however deep.
func (t *shellTree) inCondition(pipeline *syntax.BinaryCmd) bool { return t.pipes[pipeline].cond }

// unreachable reports a pipeline after an exit, or a return in a function,
// in a list that holds it.
func (t *shellTree) unreachable(pipeline *syntax.BinaryCmd) bool { return t.pipes[pipeline].stopped }

// commandAfter reports a command that runs after the pipeline and replaces
// its status.
func (t *shellTree) commandAfter(pipeline *syntax.BinaryCmd) bool { return t.pipes[pipeline].after }
