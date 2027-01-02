package errrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// funcDecls are the function declarations of the loaded packages.
type funcDecls map[*types.Func]patternkit.TypedFuncDecl

// resultsLostOnFailure returns the results of a failed call that hold no good
// value: all but those the callee answers with the variable passed to it,
//
//	spot, err = better(f, spot)
//
// where better returns its parameter both beside the error of its query and
// when the query succeeds and finds nothing.
func resultsLostOnFailure(ctx *core.FileContext, stmt ast.Stmt, results map[string]bool, decls funcDecls) map[string]bool {
	info := ctx.GoTypesInfo
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || info == nil || len(assign.Rhs) != 1 {
		return results
	}
	call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return results
	}
	callee := patternkit.StaticFunc(info, call)
	if callee == nil {
		return results
	}
	decl, ok := decls[callee.Origin()]
	if !ok {
		return results
	}
	params := patternkit.ParamObjects(decl)
	if len(call.Args) != len(params) {
		return results
	}
	lost := maps.Clone(results)
	for i, lhs := range assign.Lhs[:len(assign.Lhs)-1] {
		target, ok := lhs.(*ast.Ident)
		if !ok || !results[target.Name] {
			continue
		}
		for j, arg := range call.Args {
			passed, ok := ast.Unparen(arg).(*ast.Ident)
			if ok && params[j] != nil && info.ObjectOf(passed) == info.ObjectOf(target) && keepsArgument(decl, params[j], i, len(assign.Lhs)) {
				delete(lost, target.Name)
			}
		}
	}
	return lost
}

// keepsArgument reports a function whose result at the index is the untouched
// parameter on every path with an error, and for which that is an ordinary
// answer: after the very query that can fail there is a path that returns the
// parameter without an error, and another value is returned without one too.
func keepsArgument(decl patternkit.TypedFuncDecl, param *types.Var, result, resultCount int) bool {
	body := decl.Decl.Body
	if sharesMemory(param.Type(), nil) || patternkit.MayMutateVar(decl.Info, body, param) || stepsVar(decl.Info, body, param) {
		return false
	}
	// A deferred call may change a named result after the return.
	for _, field := range decl.Decl.Type.Results.List {
		for _, name := range field.Names {
			if v, ok := decl.Info.Defs[name].(*types.Var); ok && writtenAside(decl.Info, body, v) {
				return false
			}
		}
	}
	flow := &keptArgumentFlow{
		info: decl.Info, body: body, param: param, result: result, resultCount: resultCount,
		failed: map[*ast.CallExpr]bool{}, kept: map[*ast.CallExpr]bool{},
	}
	walker := &patternkit.FlowWalker[*queryState, struct{}]{Rule: flow}
	walker.Walk(body, &queryState{errs: map[types.Object]queryError{}, answered: map[*ast.CallExpr]bool{}}, struct{}{})
	if flow.unknown || !flow.replaced || len(flow.failed) == 0 {
		return false
	}
	for query := range flow.failed {
		if !flow.kept[query] {
			return false
		}
	}
	return true
}

// writtenAside reports a variable that a closure or a holder of its address may
// write: the flow does not follow such writes.
func writtenAside(info *types.Info, body ast.Node, v *types.Var) bool {
	return patternkit.MutatedVarInClosure(info, body, v) || patternkit.AddressTakenVar(info, body, v)
}

// stepsVar reports a write AssignsVar does not see: v++, v.field = x, &v.field
// and a method call on v that takes its address.
func stepsVar(info *types.Info, body ast.Node, v *types.Var) bool {
	isVar := func(expr ast.Expr) bool { return patternkit.RootObject(info, expr) == v }
	return helpers.ContainsNode(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IncDecStmt:
			return isVar(node.X)
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if isVar(lhs) {
					return true
				}
			}
		case *ast.UnaryExpr:
			return node.Op == token.AND && isVar(node.X)
		case *ast.SelectorExpr:
			method, ok := info.Uses[node.Sel].(*types.Func)
			if !ok || !isVar(node.X) {
				return false
			}
			receiver := method.Signature().Recv()
			if receiver == nil {
				return false
			}
			_, pointer := types.Unalias(receiver.Type()).(*types.Pointer)
			return pointer
		}
		return false
	})
}

// sharesMemory reports a type whose copy still leads to memory a callee can
// write: the same variable then need not hold the same value after a failed
// query. An array counts as one: stepsVar does not see v[i] = x. time.Time and
// decimal.Decimal hold a pointer that none of their methods writes through.
func sharesMemory(t types.Type, seen []types.Type) bool {
	if patternkit.IsTimeTimeType(t) || patternkit.IsNamedType(t, "github.com/shopspring/decimal", "Decimal") {
		return false
	}
	for _, outer := range seen {
		if types.Identical(outer, t) {
			return false
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	case *types.Struct:
		for field := range u.Fields() {
			if sharesMemory(field.Type(), append(seen, t)) {
				return true
			}
		}
		return false
	}
	return true
}

// queryError is what an error variable may hold: nil, the error of one of the
// queries, an error of unknown origin.
type queryError struct {
	queries          map[*ast.CallExpr]bool
	mayNil, mayError bool
	foreign          bool
}

// foreignError is an error that no query of the function returned.
var foreignError = queryError{mayError: true, foreign: true}

// queryState holds the error variables and the queries that may have
// succeeded on a path to this point.
type queryState struct {
	errs     map[types.Object]queryError
	answered map[*ast.CallExpr]bool
}

// keptArgumentFlow walks a function and notes, by query, whether its failure
// is returned and whether the parameter is returned after its success.
type keptArgumentFlow struct {
	info                *types.Info
	body                *ast.BlockStmt
	param               *types.Var
	result, resultCount int

	failed   map[*ast.CallExpr]bool // queries whose error a return hands on
	kept     map[*ast.CallExpr]bool // queries after whose success the parameter is returned
	replaced bool                   // another value is returned without an error
	unknown  bool                   // a return with an error gives another value or an error of no known query
}

func (f *keptArgumentFlow) CloneState(s *queryState) *queryState {
	if s == nil {
		return nil
	}
	return &queryState{errs: maps.Clone(s.errs), answered: maps.Clone(s.answered)}
}

func (f *keptArgumentFlow) JoinStates(left, right *queryState) *queryState {
	joined := f.CloneState(left)
	maps.Copy(joined.answered, right.answered)
	joinErrors(joined.errs, right.errs)
	return joined
}

// joinErrors adds to the variables what they hold on another path. One that
// path does not know holds an error from outside the function there.
func joinErrors(into, from map[types.Object]queryError) {
	for obj, held := range into {
		if _, known := from[obj]; !known {
			into[obj] = joinQueryErrors(held, foreignError)
		}
	}
	for obj, held := range from {
		before, known := into[obj]
		if !known {
			before = foreignError
		}
		into[obj] = joinQueryErrors(before, held)
	}
}

func joinQueryErrors(left, right queryError) queryError {
	queries := make(map[*ast.CallExpr]bool, len(left.queries)+len(right.queries))
	maps.Copy(queries, left.queries)
	maps.Copy(queries, right.queries)
	return queryError{
		queries: queries, mayNil: left.mayNil || right.mayNil,
		mayError: left.mayError || right.mayError, foreign: left.foreign || right.foreign,
	}
}

func (f *keptArgumentFlow) LiveState(s *queryState) bool { return s != nil }

func (f *keptArgumentFlow) DeadState() *queryState { return nil }

// EnterScope adds to the state of a loop body the errors an earlier iteration
// may have left: the walker goes through the body once.
func (f *keptArgumentFlow) EnterScope(kind patternkit.FlowScopeKind, node ast.Node, scope struct{}, state *queryState) (struct{}, *queryState) {
	if kind == patternkit.FlowScopeForBody || kind == patternkit.FlowScopeRangeBody {
		before := f.CloneState(state)
		patternkit.ForEachOwnStatement(node, func(stmt ast.Stmt) {
			if assign, ok := stmt.(*ast.AssignStmt); ok {
				later := f.CloneState(before)
				f.assign(assign, later)
				joinErrors(state.errs, later.errs)
			}
		})
	}
	return scope, state
}

func (f *keptArgumentFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[*queryState]) {
}

func (f *keptArgumentFlow) SimpleStmt(stmt ast.Stmt, state *queryState, _ struct{}) (*queryState, bool) {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		f.returned(s, state)
		return nil, true
	case *ast.AssignStmt:
		f.assign(s, state)
	case *ast.DeclStmt:
		f.declare(s, state)
	case *ast.BranchStmt:
		f.unknown = f.unknown || s.Tok == token.GOTO
	}
	return state, patternkit.StmtNoReturn(stmt, f.info, nil) != patternkit.CallReturns
}

// declare records the nil of `var err error`; a variable declared with a value
// is left unknown.
func (f *keptArgumentFlow) declare(stmt *ast.DeclStmt, state *queryState) {
	decl, ok := stmt.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range decl.Specs {
		if value, ok := spec.(*ast.ValueSpec); ok && len(value.Values) == 0 {
			for _, name := range value.Names {
				if obj := f.info.ObjectOf(name); obj != nil && patternkit.IsErrorType(obj.Type()) {
					state.errs[obj] = queryError{mayNil: true}
				}
			}
		}
	}
}

// assign records the query behind an error variable. The error of a call that
// returns nothing else may come from a constructor, which never returns nil:
// only a check of it tells that it may be nil.
func (f *keptArgumentFlow) assign(assign *ast.AssignStmt, state *queryState) {
	for i, lhs := range assign.Lhs {
		ident, ok := ast.Unparen(lhs).(*ast.Ident)
		if !ok || !patternkit.IsErrorType(f.info.TypeOf(ident)) {
			continue
		}
		value := assign.Rhs[0]
		if len(assign.Rhs) == len(assign.Lhs) {
			value = assign.Rhs[i]
		}
		held := f.errorOf(value, state)
		if call, ok := ast.Unparen(value).(*ast.CallExpr); ok && held.foreign && !f.buildsError(call) {
			held = queryError{queries: map[*ast.CallExpr]bool{call: true}, mayNil: len(assign.Lhs) > 1 && len(assign.Rhs) == 1, mayError: true}
			state.answered[call] = true
		}
		state.errs[f.info.ObjectOf(ident)] = held
	}
}

// buildsError reports errors.New and fmt.Errorf: no query stands behind them.
func (f *keptArgumentFlow) buildsError(call *ast.CallExpr) bool {
	callee := patternkit.StaticFunc(f.info, call)
	return callee != nil && callee.Pkg() != nil && (callee.Pkg().Path() == "errors" || callee.FullName() == "fmt.Errorf")
}

// errorOf tells what an error expression holds: nil, a variable, or an error
// built around one.
func (f *keptArgumentFlow) errorOf(expr ast.Expr, state *queryState) queryError {
	expr = ast.Unparen(expr)
	if helpers.IsNilValue(expr, f.info) {
		return queryError{mayNil: true}
	}
	if ident, ok := expr.(*ast.Ident); ok {
		if held, ok := state.errs[f.info.ObjectOf(ident)]; ok {
			return held
		}
		return foreignError
	}
	wrapped := queryError{mayError: true}
	ast.Inspect(expr, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok {
			if held, ok := state.errs[f.info.ObjectOf(ident)]; ok {
				wrapped = joinQueryErrors(wrapped, queryError{queries: held.queries})
			}
		}
		return true
	})
	wrapped.foreign = len(wrapped.queries) == 0
	return wrapped
}

func (f *keptArgumentFlow) returned(ret *ast.ReturnStmt, state *queryState) {
	if len(ret.Results) != f.resultCount {
		f.unknown = true
		return
	}
	for obj := range state.errs {
		if v, ok := obj.(*types.Var); ok && writtenAside(f.info, f.body, v) {
			f.unknown = true
			return
		}
	}
	value, ok := ast.Unparen(ret.Results[f.result]).(*ast.Ident)
	own := ok && f.info.ObjectOf(value) == f.param
	held := f.errorOf(ret.Results[f.resultCount-1], state)
	if held.mayError {
		f.unknown = f.unknown || !own || held.foreign
		maps.Copy(f.failed, held.queries)
	}
	if held.mayNil {
		f.replaced = f.replaced || !own
		if own {
			maps.Copy(f.kept, state.answered)
		}
	}
}

func (f *keptArgumentFlow) IfCondition(stmt *ast.IfStmt, state *queryState, _ struct{}) (*queryState, *queryState) {
	holds := f.CloneState(state)
	f.refine(stmt.Cond, true, holds)
	f.refine(stmt.Cond, false, state)
	return holds, state
}

// refine applies to the state what the condition says of the error variables
// when it comes out as told.
func (f *keptArgumentFlow) refine(cond ast.Expr, outcome bool, state *queryState) {
	switch e := ast.Unparen(cond).(type) {
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			f.refine(e.X, !outcome, state)
		}
	case *ast.BinaryExpr:
		switch {
		case e.Op == token.LAND && outcome, e.Op == token.LOR && !outcome:
			f.refine(e.X, outcome, state)
			f.refine(e.Y, outcome, state)
		case e.Op == token.EQL || e.Op == token.NEQ:
			f.compared(e, (e.Op == token.EQL) == outcome, state)
		}
	}
}

// compared applies err == nil, or its negation, to the state.
func (f *keptArgumentFlow) compared(e *ast.BinaryExpr, equal bool, state *queryState) {
	x, y := ast.Unparen(e.X), ast.Unparen(e.Y)
	if helpers.IsNilIdent(x) {
		x, y = y, x
	}
	ident, ok := x.(*ast.Ident)
	if !ok || !helpers.IsNilIdent(y) {
		return
	}
	obj := f.info.ObjectOf(ident)
	held, ok := state.errs[obj]
	if !ok {
		return
	}
	held.mayNil, held.mayError = equal, !equal
	state.errs[obj] = held
	if !equal {
		for query := range held.queries {
			delete(state.answered, query)
		}
	}
}

func (f *keptArgumentFlow) FlowExpr(_ ast.Expr, state *queryState, _ struct{}) *queryState {
	return state
}

func (f *keptArgumentFlow) RangeVars(_ *ast.RangeStmt, state *queryState, _ struct{}) *queryState {
	return state
}

func (f *keptArgumentFlow) TypeSwitchGuard(_ ast.Stmt, state *queryState, _ struct{}) *queryState {
	return state
}

func (f *keptArgumentFlow) CaseClause(sw ast.Stmt, clause *ast.CaseClause, state *queryState, scope struct{}) (*queryState, struct{}) {
	if s, ok := sw.(*ast.SwitchStmt); ok && s.Tag == nil && len(clause.List) == 1 {
		f.refine(clause.List[0], true, state)
	}
	return state, scope
}

func (f *keptArgumentFlow) CommClause(_ *ast.CommClause, state *queryState, scope struct{}) (*queryState, struct{}) {
	return state, scope
}

func (f *keptArgumentFlow) Normalize(*patternkit.FlowEdges[*queryState]) {}
