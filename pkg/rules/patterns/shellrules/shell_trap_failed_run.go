package shellrules

import (
	"maps"
	"strings"

	"github.com/aiseeq/akit/v2/shellcmd"

	"mvdan.cc/sh/v3/syntax"
)

// trapAction is the action of a trap command as bash reads it; ok is false
// for one with expansions of the time the trap is set.
func trapAction(line string) (string, bool) {
	file := parseShellUnit(line)
	if file == nil || len(file.Stmts) == 0 {
		return "", false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 3 {
		return "", false
	}
	args := call.Args[1:]
	if wordLit(args[0]) == "--" {
		args = args[1:]
	}
	return shellcmd.WordValue(args[0])
}

// keepsFailedRun reports a trap action that does not remove dir after a
// failed run: it starts with a non-zero $?, and the rm stands where only
// status zero leads (trap '[[ $? == 0 ]] && rm -rf "$dir"' EXIT). A function
// the action calls is not followed: one that changes the saved status goes
// unseen.
func keepsFailedRun(text, dir string) bool {
	action := parseShellUnit(text)
	if action == nil {
		return false
	}
	run := failedRun{text: text, dir: dir}
	run.list(action.Stmts, runState{status: exitStatus{nonZero: true}})
	return !run.removes
}

// exitStatus says which values a status may have; neither for a path that
// has ended.
type exitStatus struct {
	zero, nonZero bool
}

var anyStatus = exitStatus{zero: true, nonZero: true}

func (s exitStatus) join(o exitStatus) exitStatus {
	return exitStatus{zero: s.zero || o.zero, nonZero: s.nonZero || o.nonZero}
}

func (s exitStatus) not() exitStatus {
	return exitStatus{zero: s.nonZero, nonZero: s.zero}
}

// runState is $? and the variables known to hold a status.
type runState struct {
	status exitStatus
	vars   map[string]exitStatus
}

func (s runState) ended() bool {
	return s.status == exitStatus{}
}

func (s runState) with(status exitStatus) runState {
	s.status = status
	return s
}

func (s runState) set(name string, value exitStatus) runState {
	vars := maps.Clone(s.vars)
	if vars == nil {
		vars = make(map[string]exitStatus)
	}
	vars[name] = value
	s.vars = vars
	return s
}

// join keeps the values of either path; a variable one of them does not know
// is unknown.
func (s runState) join(o runState) runState {
	switch {
	case s.ended():
		return o
	case o.ended():
		return s
	}
	vars := make(map[string]exitStatus)
	for name, value := range s.vars {
		if other, ok := o.vars[name]; ok {
			vars[name] = value.join(other)
		}
	}
	return runState{status: s.status.join(o.status), vars: vars}
}

// failedRun follows a trap action from a failed run and notes a removal of
// dir on the way.
type failedRun struct {
	text, dir string
	removes   bool
}

func (r *failedRun) list(stmts []*syntax.Stmt, in runState) runState {
	for _, stmt := range stmts {
		in = r.stmt(stmt, in)
	}
	return in
}

func (r *failedRun) stmt(stmt *syntax.Stmt, in runState) runState {
	if in.ended() {
		return in
	}
	for _, redirect := range stmt.Redirs {
		r.leaf(redirect)
	}
	out := r.command(stmt.Cmd, in)
	switch {
	case stmt.Background || stmt.Coprocess || stmt.Disown:
		// The child has its own variables, and its exit is not the trap's.
		return in.with(exitStatus{zero: true})
	case stmt.Negated:
		return out.with(out.status.not())
	case len(stmt.Redirs) > 0 && !out.ended():
		return out.with(out.status.join(exitStatus{nonZero: true}))
	}
	return out
}

func (r *failedRun) command(cmd syntax.Command, in runState) runState {
	switch x := cmd.(type) {
	case *syntax.CallExpr:
		return r.call(x, in)
	case *syntax.DeclClause:
		r.leaf(x)
		if x.Variant.Value == "local" {
			// The action is outside any function: local fails and sets nothing.
			return in.with(exitStatus{nonZero: true})
		}
		return assigned(x.Args, in)
	case *syntax.LetClause:
		r.leaf(x)
		return runState{status: anyStatus}
	case *syntax.TestClause:
		r.leaf(x)
		return in.with(testStatus(x.X, in))
	case *syntax.ArithmCmd:
		r.leaf(x)
		if arithmAssigns(x.X) {
			return runState{status: anyStatus}
		}
		return in.with(arithmStatus(x.X, in))
	case *syntax.Block:
		return r.list(x.Stmts, in)
	case *syntax.Subshell:
		out := r.list(x.Stmts, in)
		if out.ended() {
			return in.with(anyStatus)
		}
		return in.with(out.status)
	case *syntax.IfClause:
		return r.ifClause(x, in)
	case *syntax.BinaryCmd:
		return r.binary(x, in)
	case *syntax.CaseClause:
		r.leaf(x.Word)
		return r.caseClause(x, in)
	case *syntax.WhileClause:
		return r.loop(append(append([]*syntax.Stmt(nil), x.Cond...), x.Do...), in)
	case *syntax.ForClause:
		r.leaf(x.Loop)
		return r.loop(x.Do, in)
	case *syntax.TimeClause:
		if x.Stmt != nil {
			return r.stmt(x.Stmt, in)
		}
	case nil:
		return in.with(exitStatus{zero: true})
	default:
		r.leaf(cmd)
	}
	return in.with(anyStatus)
}

// leaf reads a command by its text: rm in a command substitution or behind
// sudo removes as well.
func (r *failedRun) leaf(node syntax.Node) {
	text := r.text[node.Pos().Offset():node.End().Offset()]
	for _, m := range removedDir.FindAllStringSubmatch(text, -1) {
		r.removes = r.removes || m[1] == r.dir
	}
}

func (r *failedRun) call(call *syntax.CallExpr, in runState) runState {
	r.leaf(call)
	if len(call.Args) == 0 {
		return assigned(call.Assigns, in)
	}
	args, _ := unprefixed(call.Args)
	if len(args) == 0 {
		return in.with(anyStatus)
	}
	switch wordLit(args[0]) {
	case "exit", "return":
		return runState{}
	case "true", ":":
		return in.with(exitStatus{zero: true})
	case "false":
		return in.with(exitStatus{nonZero: true})
	case "[":
		if len(args) < 2 || wordLit(args[len(args)-1]) != "]" {
			return in.with(exitStatus{nonZero: true})
		}
		return in.with(testArgs(args[1:len(args)-1], in))
	case "test":
		return in.with(testArgs(args[1:], in))
	case "eval", ".", "source":
		return runState{status: anyStatus}
	}
	// read rc, unset rc, printf -v rc: the variable is not the status any more.
	for _, arg := range args[1:] {
		if name := wordLit(arg); name != "" {
			if _, ok := in.vars[name]; ok {
				in = in.set(name, anyStatus)
			}
		}
	}
	return in.with(anyStatus)
}

// assigned reads rc=$?, code=$rc and rc=0; a command substitution among the
// values gives its own status.
func assigned(assigns []*syntax.Assign, in runState) runState {
	out := in.with(exitStatus{zero: true})
	for _, a := range assigns {
		if a.Name == nil {
			continue
		}
		value := anyStatus
		if a.Value != nil && !a.Append && a.Index == nil {
			value = wordStatus(a.Value, runState{status: in.status, vars: out.vars})
			if hasCommandSubst(a.Value) {
				out.status = anyStatus
			}
		}
		out = out.set(a.Name.Value, value)
	}
	return out
}

func hasCommandSubst(word *syntax.Word) bool {
	found := false
	syntax.Walk(word, func(node syntax.Node) bool {
		_, subst := node.(*syntax.CmdSubst)
		found = found || subst
		return !found
	})
	return found
}

// wordStatus is the status a word holds: $?, "$rc", ${rc}, or a number.
func wordStatus(word *syntax.Word, in runState) exitStatus {
	if value, ok := shellcmd.WordValue(word); ok {
		return literalStatus(value)
	}
	if len(word.Parts) != 1 {
		return anyStatus
	}
	part := word.Parts[0]
	if quoted, ok := part.(*syntax.DblQuoted); ok && len(quoted.Parts) == 1 {
		part = quoted.Parts[0]
	}
	param, ok := part.(*syntax.ParamExp)
	if !ok || param.Param == nil || param.Excl || param.Length || param.Width || param.Index != nil ||
		param.Slice != nil || param.Repl != nil || param.Exp != nil || param.Names != 0 {
		return anyStatus
	}
	if param.Param.Value == "?" {
		return in.status
	}
	return variableStatus(param.Param.Value, in)
}

func variableStatus(name string, in runState) exitStatus {
	if value, ok := in.vars[name]; ok {
		return value
	}
	return anyStatus
}

func literalStatus(value string) exitStatus {
	switch {
	case value == "0":
		return exitStatus{zero: true}
	case value == "" || value[0] == '0' || strings.Trim(value, "0123456789") != "":
		// 00 is the number zero and not the string "0".
		return anyStatus
	}
	return exitStatus{nonZero: true}
}

// comparedStatus is the outcome of left op right, where one side is the
// number that tells zero from the rest.
func comparedStatus(op string, left, right exitStatus, leftText, rightText string) exitStatus {
	if leftText == "0" && rightText != "0" {
		switch op {
		case "=", "==", "-eq", "!=", "-ne":
			left, rightText = right, "0"
		}
	}
	isZero := exitStatus{zero: left.zero, nonZero: left.nonZero}
	switch op + " " + rightText {
	case "= 0", "== 0", "-eq 0", "-le 0", "<= 0", "-lt 1", "< 1":
		return isZero
	case "!= 0", "-ne 0", "-gt 0", "> 0", "-ge 1", ">= 1":
		return isZero.not()
	}
	return anyStatus
}

func testArgs(args []*syntax.Word, in runState) exitStatus {
	if len(args) > 0 && wordLit(args[0]) == "!" {
		return testArgs(args[1:], in).not()
	}
	if len(args) != 3 {
		return anyStatus
	}
	return comparedStatus(wordLit(args[1]), wordStatus(args[0], in), wordStatus(args[2], in), wordLit(args[0]), wordLit(args[2]))
}

func both(left, right exitStatus) exitStatus {
	return exitStatus{zero: left.zero && right.zero, nonZero: left.nonZero || right.nonZero}
}

func testStatus(expr syntax.TestExpr, in runState) exitStatus {
	switch x := expr.(type) {
	case *syntax.ParenTest:
		return testStatus(x.X, in)
	case *syntax.UnaryTest:
		if x.Op == syntax.TsNot {
			return testStatus(x.X, in).not()
		}
	case *syntax.BinaryTest:
		switch x.Op {
		case syntax.AndTest:
			return both(testStatus(x.X, in), testStatus(x.Y, in))
		case syntax.OrTest:
			return both(testStatus(x.X, in).not(), testStatus(x.Y, in).not()).not()
		}
		left, leftOK := x.X.(*syntax.Word)
		right, rightOK := x.Y.(*syntax.Word)
		if leftOK && rightOK {
			op := x.Op.String()
			if op == "<" || op == ">" {
				// [[ ]] compares the strings there.
				return anyStatus
			}
			return comparedStatus(op, wordStatus(left, in), wordStatus(right, in), wordLit(left), wordLit(right))
		}
	}
	return anyStatus
}

// arithmStatus is the status of (( expr )): zero where the value is not.
func arithmStatus(expr syntax.ArithmExpr, in runState) exitStatus {
	switch x := expr.(type) {
	case *syntax.Word:
		return arithmOperand(x, in).not()
	case *syntax.ParenArithm:
		return arithmStatus(x.X, in)
	case *syntax.UnaryArithm:
		if x.Op == syntax.Not {
			return arithmStatus(x.X, in).not()
		}
	case *syntax.BinaryArithm:
		switch x.Op {
		case syntax.AndArit:
			return both(arithmStatus(x.X, in), arithmStatus(x.Y, in))
		case syntax.OrArit:
			return both(arithmStatus(x.X, in).not(), arithmStatus(x.Y, in).not()).not()
		}
		left, leftOK := x.X.(*syntax.Word)
		right, rightOK := x.Y.(*syntax.Word)
		if leftOK && rightOK {
			return comparedStatus(x.Op.String(), arithmOperand(left, in), arithmOperand(right, in), wordLit(left), wordLit(right))
		}
	}
	return anyStatus
}

// arithmAssigns reports an expression that changes a variable.
func arithmAssigns(expr syntax.ArithmExpr) bool {
	found := false
	syntax.Walk(expr, func(node syntax.Node) bool {
		switch x := node.(type) {
		case *syntax.UnaryArithm:
			found = found || x.Op == syntax.Inc || x.Op == syntax.Dec
		case *syntax.BinaryArithm:
			switch op := x.Op.String(); op {
			case "==", "!=", "<=", ">=":
			default:
				found = found || strings.HasSuffix(op, "=")
			}
		}
		return !found
	})
	return found
}

// arithmOperand reads a name without $ as well.
func arithmOperand(word *syntax.Word, in runState) exitStatus {
	if name := word.Lit(); name != "" && literalStatus(name) == anyStatus {
		return variableStatus(name, in)
	}
	return wordStatus(word, in)
}

func (r *failedRun) ifClause(x *syntax.IfClause, in runState) runState {
	cond := r.list(x.Cond, in)
	out := runState{}
	if cond.status.zero {
		out = r.list(x.Then, cond.with(exitStatus{zero: true}))
	}
	if cond.status.nonZero {
		failed := cond.with(exitStatus{nonZero: true})
		switch {
		case x.Else == nil:
			out = out.join(cond.with(exitStatus{zero: true}))
		case len(x.Else.Cond) == 0:
			out = out.join(r.list(x.Else.Then, failed))
		default:
			out = out.join(r.ifClause(x.Else, failed))
		}
	}
	return out
}

func (r *failedRun) binary(x *syntax.BinaryCmd, in runState) runState {
	left := r.stmt(x.X, in)
	if x.Op != syntax.AndStmt && x.Op != syntax.OrStmt {
		// The commands of a pipeline run in child shells.
		r.stmt(x.Y, in.with(anyStatus))
		return in.with(anyStatus)
	}
	runs, skips := exitStatus{zero: left.status.zero}, exitStatus{nonZero: left.status.nonZero}
	if x.Op == syntax.OrStmt {
		runs, skips = skips, runs
	}
	return left.with(skips).join(r.stmt(x.Y, left.with(runs)))
}

func (r *failedRun) caseClause(x *syntax.CaseClause, in runState) runState {
	left := wordStatus(x.Word, in)
	out, falls := runState{}, runState{}
	for _, item := range x.Items {
		enters := exitStatus{}
		for _, pattern := range item.Patterns {
			switch text := wordLit(pattern); {
			case text == "*":
				enters, left = enters.join(left), exitStatus{}
			case literalStatus(text) == exitStatus{zero: true}:
				enters.zero, left.zero = enters.zero || left.zero, false
			case literalStatus(text) == exitStatus{nonZero: true}:
				enters.nonZero = enters.nonZero || left.nonZero
			default:
				enters = enters.join(left)
			}
		}
		start := falls
		if enters != (exitStatus{}) {
			start = start.join(in)
		}
		done := r.list(item.Stmts, start)
		falls = runState{}
		if item.Op != syntax.Break {
			falls = done
		}
		out = out.join(done)
	}
	if left != (exitStatus{}) {
		out = out.join(in.with(exitStatus{zero: true}))
	}
	return out
}

// loop runs the body twice: the second time with what the first one left.
func (r *failedRun) loop(body []*syntax.Stmt, in runState) runState {
	out := in.with(anyStatus)
	for range 2 {
		if next := r.list(body, out); !next.ended() {
			out = out.join(next).with(anyStatus)
		}
	}
	return out
}
