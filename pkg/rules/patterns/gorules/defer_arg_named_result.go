package gorules

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() { rules.Register(NewDeferArgNamedResultRule()) }

// NewDeferArgNamedResultRule creates the rule for a named result passed to a
// deferred call and set after the defer.
func NewDeferArgNamedResultRule() *patternkit.TypedFuncRule {
	r := &patternkit.TypedFuncRule{BaseRule: rules.NewBaseRule(
		"defer-arg-named-result", "patterns",
		"Detects a named result passed as an argument of a deferred call and set after the defer — arguments are evaluated at the defer statement, so the call sees the old value, not the returned one",
		core.SeverityHigh,
	), Suggestion: "Read the result when the deferred call runs: defer func() { f(err) }(), or pass a pointer: defer f(&err)"}
	r.Check = func(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
		if fn.Body == nil || scope.Info == nil {
			return nil
		}
		out := deferredStaleResults(scope.Info, fn.Type, fn.Body)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				out = append(out, deferredStaleResults(scope.Info, lit.Type, lit.Body)...)
			}
			return true
		})
		return out
	}
	return r
}

// deferredStaleResults reports the defers of one function body whose call
// takes a named result that the function sets after the defer.
func deferredStaleResults(info *types.Info, ftype *ast.FuncType, body *ast.BlockStmt) []patternkit.FuncFinding {
	results := namedResults(info, ftype)
	if len(results) == 0 {
		return nil
	}
	var out []patternkit.FuncFinding
	patternkit.InspectOwnBody(body, func(n ast.Node) {
		deferStmt, ok := n.(*ast.DeferStmt)
		if !ok {
			return
		}
		for _, obj := range deferredResultArgs(info, deferStmt.Call, results) {
			if resultSetAfter(info, body, obj, results, deferStmt) {
				out = append(out, patternkit.FuncFinding{Node: deferStmt,
					Message: "The deferred call takes named result " + obj.Name() + " as an argument: it is evaluated at the defer, so the call sees its value then, not the one the function returns"})
				return
			}
		}
	})
	return out
}

// namedResults returns the results of a function in their order, nil for a
// blank one, or nil if none is named.
func namedResults(info *types.Info, ftype *ast.FuncType) []types.Object {
	var out []types.Object
	if ftype.Results == nil {
		return nil
	}
	named := false
	for _, field := range ftype.Results.List {
		for _, name := range field.Names {
			var obj types.Object
			if name.Name != "_" {
				obj = info.Defs[name]
				named = named || obj != nil
			}
			out = append(out, obj) // nil keeps the place of a blank result
		}
	}
	if !named {
		return nil
	}
	return out
}

// deferredResultArgs returns the named results read by the arguments of a
// deferred call, outside a function literal and an address &result.
func deferredResultArgs(info *types.Info, call *ast.CallExpr, results []types.Object) []types.Object {
	var out []types.Object
	seen := map[types.Object]bool{}
	for _, arg := range call.Args {
		ast.Inspect(arg, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					return false
				}
			case *ast.Ident:
				obj := info.Uses[x]
				if obj != nil && !seen[obj] && slices.Contains(results, obj) {
					seen[obj] = true
					out = append(out, obj)
				}
			}
			return true
		})
	}
	return out
}

// resultSetAfter reports whether the function sets a named result after a
// defer, or anywhere in a loop around the defer, which runs again: an
// assignment or increment of it, its address taken, or a return whose value
// for it is another expression. Closures called on the spot or deferred run
// within the function and count; their own returns do not.
func resultSetAfter(info *types.Info, body *ast.BlockStmt, obj types.Object, results []types.Object, deferStmt *ast.DeferStmt) bool {
	from := repeatFrom(info, body, deferStmt)
	index := slices.Index(results, obj)
	isObj := func(expr ast.Expr) bool {
		id, ok := ast.Unparen(expr).(*ast.Ident)
		return ok && info.ObjectOf(id) == obj
	}
	set := false
	inspectRunBody(body, false, func(n ast.Node, nested bool) {
		if set || n.Pos() < from {
			return
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			set = slices.ContainsFunc(x.Lhs, isObj)
		case *ast.IncDecStmt:
			set = isObj(x.X)
		case *ast.RangeStmt:
			set = isObj(x.Key) || isObj(x.Value) // := declares other objects
		case *ast.UnaryExpr:
			set = x.Op == token.AND && isObj(x.X)
		case *ast.ReturnStmt:
			if nested {
				return
			}
			if len(x.Results) != len(results) || index < 0 {
				// a call returning all results at once sets them
				set = len(x.Results) > 0
				return
			}
			set = !isObj(x.Results[index])
		}
	})
	return set
}

// repeatFrom returns where the code that runs after the defer starts: the
// end of the defer, the repeated part of the outermost loop around it that
// a pass started before the defer goes on with, past the init of a for,
// which runs once, or the label above that a goto after the defer jumps back
// to, whichever comes first. A return, a call that does not return, a goto or
// a break that every path after the defer takes ends that pass for the loops
// it leaves. A chain of gotos back, each reached only through the one before,
// takes a walk per goto: past deferLoopMaxWalks one more walk, which
// enters no label, lets a path go on past a goto back instead, which keeps
// the time linear and the loops it reaches repeated.
func repeatFrom(info *types.Info, body *ast.BlockStmt, deferStmt *ast.DeferStmt) token.Pos {
	flow := &deferLoopFlow{info: info, deferStmt: deferStmt, repeats: map[ast.Stmt]bool{}, backTo: map[string]bool{}, reenter: map[string]bool{}}
	settled := false
	for range deferLoopMaxWalks {
		walker := &patternkit.FlowWalker[deferLoopState, struct{}]{Rule: flow}
		walker.Walk(body, deferLoopState{live: true}, struct{}{})
		if settled = len(flow.reenter) == len(flow.backTo); settled {
			break
		}
		// walk again with the paths of the gotos back entering at their labels
		maps.Copy(flow.reenter, flow.backTo)
	}
	if !settled {
		// past the bound a path goes on past a goto back, as if the jump ran
		// what follows it, and enters no label: the loops it reaches are
		// repeated either way, the labels it jumps to may be reached only
		// by a goto before the defer and stay unmarked
		backTo := maps.Clone(flow.backTo)
		flow.flowOn, flow.reenter = true, map[string]bool{}
		walker := &patternkit.FlowWalker[deferLoopState, struct{}]{Rule: flow}
		walker.Walk(body, deferLoopState{live: true}, struct{}{})
		flow.backTo = backTo
	}
	from := deferStmt.End()
	for _, n := range pathTo(body, deferStmt) {
		loop, isLoop := n.(ast.Stmt)
		if !isLoop || !flow.repeats[loop] {
			continue
		}
		from = loop.Pos()
		if f, isFor := loop.(*ast.ForStmt); isFor && f.Init != nil {
			from = f.Init.End()
		}
		break
	}
	patternkit.InspectOwnBody(body, func(n ast.Node) {
		if labeled, ok := n.(*ast.LabeledStmt); ok && flow.backTo[labeled.Label.Name] {
			from = min(from, labeled.Pos())
		}
	})
	return from
}

// deferLoopMaxWalks bounds the walks of repeatFrom, each over the whole body.
const deferLoopMaxWalks = 8

// deferLoopState is a path of the function body: live, and whether it has
// passed the defer.
type deferLoopState struct{ live, deferred bool }

// deferLoopFlow marks the loops whose next pass a path that passed the
// defer goes on with.
type deferLoopFlow struct {
	info      *types.Info
	deferStmt *ast.DeferStmt
	repeats   map[ast.Stmt]bool
	backTo    map[string]bool // labels a path after the defer jumps back to
	reenter   map[string]bool // labels where such a path enters this walk
	flowOn    bool            // a path goes on past a goto back
}

func (f *deferLoopFlow) CloneState(state deferLoopState) deferLoopState { return state }

func (f *deferLoopFlow) JoinStates(left, right deferLoopState) deferLoopState {
	return deferLoopState{live: left.live || right.live, deferred: left.deferred || right.deferred}
}

func (f *deferLoopFlow) LiveState(state deferLoopState) bool { return state.live }

func (f *deferLoopFlow) DeadState() deferLoopState { return deferLoopState{} }

func (f *deferLoopFlow) EnterScope(_ patternkit.FlowScopeKind, _ ast.Node, parent struct{}, state deferLoopState) (struct{}, deferLoopState) {
	return parent, state
}

func (f *deferLoopFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[deferLoopState]) {
}

func (f *deferLoopFlow) SimpleStmt(stmt ast.Stmt, state deferLoopState, _ struct{}) (deferLoopState, bool) {
	switch s := stmt.(type) {
	case *ast.DeferStmt:
		state.deferred = state.deferred || s == f.deferStmt
	case *ast.ReturnStmt:
		return deferLoopState{}, true
	}
	return state, patternkit.StmtNoReturn(stmt, f.info, nil) != helpers.CallReturns
}

func (f *deferLoopFlow) IfCondition(_ *ast.IfStmt, state deferLoopState, _ struct{}) (deferLoopState, deferLoopState) {
	return state, state
}

func (f *deferLoopFlow) FlowExpr(_ ast.Expr, state deferLoopState, _ struct{}) deferLoopState {
	return state
}

func (f *deferLoopFlow) RangeVars(_ *ast.RangeStmt, state deferLoopState, _ struct{}) deferLoopState {
	return state
}

func (f *deferLoopFlow) TypeSwitchGuard(_ ast.Stmt, state deferLoopState, _ struct{}) deferLoopState {
	return state
}

func (f *deferLoopFlow) CaseClause(_ ast.Stmt, _ *ast.CaseClause, state deferLoopState, parent struct{}) (deferLoopState, struct{}) {
	return state, parent
}

func (f *deferLoopFlow) CommClause(_ *ast.CommClause, state deferLoopState, parent struct{}) (deferLoopState, struct{}) {
	return state, parent
}

func (f *deferLoopFlow) Normalize(*patternkit.FlowEdges[deferLoopState]) {}

// FlowLoopIteration marks a loop whose next pass a path after the defer
// starts.
func (f *deferLoopFlow) FlowLoopIteration(loop ast.Stmt, state deferLoopState) {
	if state.deferred {
		f.repeats[loop] = true
	}
}

// FlowBackwardGoto ends a path after the defer at a goto back: the code
// from its label runs again: repeatFrom starts there, and the next walk
// enters the label with it. A path before the defer flows on as the walker
// lets it.
func (f *deferLoopFlow) FlowBackwardGoto(stmt *ast.BranchStmt, state deferLoopState) deferLoopState {
	if !state.deferred {
		return state
	}
	f.backTo[stmt.Label.Name] = true
	if f.flowOn {
		return state
	}
	return deferLoopState{}
}

// FlowLabel lets a path that passed the defer and jumped back go on from
// the label, joined with the paths that reach it in order.
func (f *deferLoopFlow) FlowLabel(stmt *ast.LabeledStmt, state deferLoopState) deferLoopState {
	if f.reenter[stmt.Label.Name] {
		return deferLoopState{live: true, deferred: true}
	}
	return state
}

// inspectRunBody visits the nodes of a function body that run as part of it:
// outside function literals, except one called on the spot or deferred, whose
// nodes come with nested set. A go statement runs apart and is passed over.
func inspectRunBody(node ast.Node, nested bool, visit func(n ast.Node, nested bool)) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case nil:
			return false
		case *ast.GoStmt:
			return false
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if lit, ok := ast.Unparen(x.Fun).(*ast.FuncLit); ok {
				visit(x, nested)
				for _, arg := range x.Args {
					inspectRunBody(arg, nested, visit)
				}
				inspectRunBody(lit.Body, true, visit)
				return false
			}
		}
		visit(n, nested)
		return true
	})
}
