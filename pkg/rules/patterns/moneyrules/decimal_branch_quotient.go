package moneyrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// decimalValues tells what the decimal variables of a function hold where they
// are read: the value of a variable defined once, and what each branch gave a
// variable set in several.
type decimalValues struct {
	info   *types.Info
	fn     *ast.FuncDecl
	defs   map[types.Object]ast.Expr
	writes map[types.Object][]decimalWrite
	reads  map[*ast.Ident][]*ast.CallExpr // the Div calls a variable set in several places may hold there
}

type decimalWrite struct {
	pos   token.Pos
	value ast.Expr // nil when the variable gets a result among several or an element of a range
}

func newDecimalValues(info *types.Info, fn *ast.FuncDecl) *decimalValues {
	return &decimalValues{info: info, fn: fn, defs: patternkit.SingleDefinitions(info, fn.Body)}
}

// quotients returns the Div calls an expression may be: the call itself, or a
// local variable that holds one on some path to the expression.
func (d *decimalValues) quotients(expr ast.Expr, depth int) []*ast.CallExpr {
	if depth > 3 {
		return nil
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		if len(e.Args) == 1 && decimalMethodCall(d.info, e, "Div") {
			return []*ast.CallExpr{e}
		}
	case *ast.Ident:
		obj := d.info.ObjectOf(e)
		if def, ok := d.defs[obj]; ok {
			return d.quotients(def, depth+1)
		}
		if d.reads == nil && d.setInPlaces(obj) {
			d.walk()
		}
		return d.reads[e]
	}
	return nil
}

// every reports whether an expression, or each value the local variable it
// names was given above it, passes the test.
func (d *decimalValues) every(expr ast.Expr, depth int, test func(ast.Expr) bool) bool {
	if depth > 3 {
		return false
	}
	if test(expr) {
		return true
	}
	ident, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return false
	}
	obj := d.info.ObjectOf(ident)
	if def, ok := d.defs[obj]; ok {
		return d.every(def, depth+1, test)
	}
	if !d.setInPlaces(obj) || obj.Pos() < d.owner(obj).Pos() { // the first value of a parameter is the caller's
		return false
	}
	given := false
	for _, write := range d.writes[obj] {
		if write.pos >= ident.Pos() {
			continue
		}
		if write.value == nil || !d.every(write.value, depth+1, test) {
			return false
		}
		given = true
	}
	return given
}

// setInPlaces reports a local variable that only the assignments of the
// function declaring it set: no closure and no pointer does.
func (d *decimalValues) setInPlaces(obj types.Object) bool {
	v, ok := obj.(*types.Var)
	if !ok || v.IsField() || !isShopspringDecimalType(v.Type()) {
		return false
	}
	if d.writes == nil {
		d.collectWrites()
	}
	owner := d.owner(v)
	return owner != nil && len(d.writes[v]) > 0 && !patternkit.AddressTakenVar(d.info, owner, v) &&
		!patternkit.MutatedVarInClosure(d.info, owner, v)
}

// owner returns the body of the innermost function that declares a variable,
// a parameter included; nil for a variable of the package.
func (d *decimalValues) owner(obj types.Object) *ast.BlockStmt {
	var owner *ast.BlockStmt
	ast.Inspect(d.fn, func(n ast.Node) bool {
		if n == nil || obj.Pos() < n.Pos() || obj.Pos() >= n.End() {
			return false
		}
		switch f := n.(type) {
		case *ast.FuncDecl:
			owner = f.Body
		case *ast.FuncLit:
			owner = f.Body
		}
		return true
	})
	return owner
}

func (d *decimalValues) collectWrites() {
	d.writes = map[types.Object][]decimalWrite{}
	ast.Inspect(d.fn.Body, func(n ast.Node) bool {
		if n != nil {
			d.eachWrite(n, func(obj types.Object, value ast.Expr) {
				d.writes[obj] = append(d.writes[obj], decimalWrite{pos: n.Pos(), value: value})
			})
		}
		return true
	})
}

// eachWrite hands over every variable a node gives a value. var x T gives none.
func (d *decimalValues) eachWrite(n ast.Node, write func(types.Object, ast.Expr)) {
	give := func(target, value ast.Expr) {
		if ident, ok := ast.Unparen(target).(*ast.Ident); ok {
			if obj := d.info.ObjectOf(ident); obj != nil {
				write(obj, value)
			}
		}
	}
	switch node := n.(type) {
	case *ast.AssignStmt:
		for i, target := range node.Lhs {
			if len(node.Lhs) == len(node.Rhs) {
				give(target, node.Rhs[i])
			} else {
				give(target, nil)
			}
		}
	case *ast.ValueSpec:
		for i, name := range node.Names {
			if len(node.Names) == len(node.Values) {
				give(name, node.Values[i])
			} else if len(node.Values) > 0 {
				give(name, nil)
			}
		}
	case *ast.RangeStmt:
		for _, target := range []ast.Expr{node.Key, node.Value} {
			if target != nil {
				give(target, nil)
			}
		}
	}
}

// walk follows the paths of the function and of each closure in it, and
// records the Div calls every read of a variable may see.
func (d *decimalValues) walk() {
	d.reads = map[*ast.Ident][]*ast.CallExpr{}
	bodies := []*ast.BlockStmt{d.fn.Body}
	ast.Inspect(d.fn.Body, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok {
			bodies = append(bodies, lit.Body)
		}
		return true
	})
	tracked := map[types.Object]*ast.BlockStmt{}
	for obj := range d.writes {
		if _, single := d.defs[obj]; !single && d.setInPlaces(obj) {
			tracked[obj] = d.owner(obj)
		}
	}
	for _, body := range bodies {
		walker := &patternkit.FlowWalker[quotientState, struct{}]{Rule: &quotientFlow{values: d, body: body, tracked: tracked}}
		walker.Walk(body, quotientState{}, struct{}{})
	}
}

// quotientState maps a variable to the Div calls it may hold on the paths
// walked so far. A nil state is a path that ended.
type quotientState map[types.Object][]*ast.CallExpr

type quotientFlow struct {
	values  *decimalValues
	body    *ast.BlockStmt
	tracked map[types.Object]*ast.BlockStmt // the body each variable is local to
}

func (r *quotientFlow) CloneState(state quotientState) quotientState { return maps.Clone(state) }

func (r *quotientFlow) JoinStates(left, right quotientState) quotientState {
	joined := maps.Clone(left)
	for obj, calls := range right {
		joined[obj] = joinQuotients(joined[obj], calls)
	}
	return joined
}

func joinQuotients(left, right []*ast.CallExpr) []*ast.CallExpr {
	joined := slices.Clone(left)
	for _, call := range right {
		if !slices.Contains(joined, call) {
			joined = append(joined, call)
		}
	}
	return joined
}

func (r *quotientFlow) LiveState(state quotientState) bool { return state != nil }

func (r *quotientFlow) DeadState() quotientState { return nil }

func (r *quotientFlow) EnterScope(_ patternkit.FlowScopeKind, _ ast.Node, parent struct{}, state quotientState) (struct{}, quotientState) {
	return parent, state
}

func (r *quotientFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[quotientState]) {
}

func (r *quotientFlow) SimpleStmt(stmt ast.Stmt, state quotientState, _ struct{}) (quotientState, bool) {
	r.read(stmt, state)
	given := quotientState{}
	set := func(obj types.Object, value ast.Expr) {
		if r.tracked[obj] == r.body {
			given[obj] = nil
			if value != nil {
				given[obj] = r.values.quotients(value, 0)
			}
		}
	}
	r.values.eachWrite(stmt, set)
	if decl, ok := stmt.(*ast.DeclStmt); ok {
		if gen, ok := decl.Decl.(*ast.GenDecl); ok {
			for _, spec := range gen.Specs {
				r.values.eachWrite(spec, set)
			}
		}
	}
	maps.Copy(state, given)
	_, returns := stmt.(*ast.ReturnStmt)
	return state, returns || patternkit.StmtNoReturn(stmt, r.values.info, nil) != patternkit.CallReturns
}

// read records what the variables read in a node may hold. A closure runs
// later, and has a walk of its own.
func (r *quotientFlow) read(node ast.Node, state quotientState) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.Ident:
			if calls := state[r.values.info.ObjectOf(x)]; len(calls) > 0 {
				r.values.reads[x] = joinQuotients(r.values.reads[x], calls)
			}
		}
		return true
	})
}

func (r *quotientFlow) IfCondition(stmt *ast.IfStmt, state quotientState, _ struct{}) (quotientState, quotientState) {
	r.read(stmt.Cond, state)
	return state, maps.Clone(state)
}

func (r *quotientFlow) FlowExpr(expr ast.Expr, state quotientState, _ struct{}) quotientState {
	r.read(expr, state)
	return state
}

func (r *quotientFlow) RangeVars(stmt *ast.RangeStmt, state quotientState, _ struct{}) quotientState {
	r.values.eachWrite(stmt, func(obj types.Object, _ ast.Expr) { delete(state, obj) })
	return state
}

func (r *quotientFlow) TypeSwitchGuard(stmt ast.Stmt, state quotientState, _ struct{}) quotientState {
	r.read(stmt, state)
	return state
}

func (r *quotientFlow) CaseClause(_ ast.Stmt, clause *ast.CaseClause, state quotientState, parent struct{}) (quotientState, struct{}) {
	for _, expr := range clause.List {
		r.read(expr, state)
	}
	return state, parent
}

func (r *quotientFlow) CommClause(_ *ast.CommClause, state quotientState, parent struct{}) (quotientState, struct{}) {
	return state, parent
}

func (r *quotientFlow) Normalize(*patternkit.FlowEdges[quotientState]) {}
