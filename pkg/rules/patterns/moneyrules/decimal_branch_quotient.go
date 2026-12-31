package moneyrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// decimalValues tells what the decimal variables of a function hold: the value
// of a variable defined once, and what each branch gave a variable set in
// several.
type decimalValues struct {
	info   *types.Info
	fn     *ast.FuncDecl
	defs   map[types.Object]ast.Expr
	vars   map[types.Object]*decimalVar
	bodies []*ast.BlockStmt // of the function and of each closure in it
	ratios bool             // the function divides
	reads  map[*ast.Ident]*ast.CallExpr
}

type decimalVar struct {
	owner    *ast.BlockStmt // the body of the function the variable belongs to
	param    bool           // the first value comes from outside: a parameter, a type switch
	shared   bool           // a closure or a pointer may set it at any time
	followed bool           // SingleDefinitions does not tell its value, the paths do
	writes   []ast.Expr     // nil for a result among several or an element of a range
}

func newDecimalValues(info *types.Info, fn *ast.FuncDecl) *decimalValues {
	return &decimalValues{info: info, fn: fn, defs: patternkit.SingleDefinitions(info, fn.Body)}
}

// ratio returns the Div call that computed the ratio an expression is: the
// call itself, or what a local variable holds on some path to the expression.
// A division by a scale and a share of time are no ratios.
func (d *decimalValues) ratio(expr ast.Expr, depth int) *ast.CallExpr {
	if depth > 3 {
		return nil
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		if len(e.Args) == 1 && decimalMethodCall(d.info, e, "Div") && !d.scale(e.Args[0], 0) &&
			!patternkit.HasTokenIn(types.ExprString(e), timeFractionTokens) {
			return e
		}
	case *ast.Ident:
		if def, ok := d.defs[d.info.ObjectOf(e)]; ok {
			return d.ratio(def, depth+1)
		}
		return d.reaching()[e]
	}
	return nil
}

// assigned is ratio for a value a branch passes on to another variable. The
// single assignment of a parameter or of a named result need not reach it, nor
// any variable it is copied through.
func (d *decimalValues) assigned(value ast.Expr, depth int) *ast.CallExpr {
	ident, ok := ast.Unparen(value).(*ast.Ident)
	if !ok {
		return d.ratio(value, depth)
	}
	obj := d.info.ObjectOf(ident)
	switch v := d.variable(obj); {
	case v == nil || v.shared || depth > 3:
		return nil
	case v.followed:
		return d.reads[ident]
	}
	return d.assigned(d.defs[obj], depth+1)
}

// constant reports an expression, or the only value of the local variable it
// names, that the code fixes.
func (d *decimalValues) constant(expr ast.Expr, depth int) bool {
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok && depth <= 3 {
		if def, ok := d.defs[d.info.ObjectOf(ident)]; ok {
			return d.constant(def, depth+1)
		}
	}
	return depth <= 3 && constantDecimal(d.info, expr)
}

// scale reports a divisor that only changes the unit: a constant or a power of
// ten, by itself, as the only value of a variable, or as each value a local
// variable is given.
func (d *decimalValues) scale(expr ast.Expr, depth int) bool {
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok && depth <= 3 {
		if def, ok := d.defs[d.info.ObjectOf(ident)]; ok {
			return d.scale(def, depth+1)
		}
	}
	return depth <= 3 && d.givenScales(expr, depth)
}

// givenScales is scale by all the function writes: the only assignment of a
// parameter is not its only value.
func (d *decimalValues) givenScales(expr ast.Expr, depth int) bool {
	if depth > 3 {
		return false
	}
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok {
		if v := d.variable(d.info.ObjectOf(ident)); v != nil {
			return !v.param && !v.shared && len(v.writes) > 0 &&
				!slices.ContainsFunc(v.writes, func(value ast.Expr) bool { return value == nil || !d.givenScales(value, depth+1) })
		}
	}
	return constantDecimal(d.info, expr) || unitScale(d.info, expr)
}

// variable returns what the function does with a local decimal variable, nil
// for anything else.
func (d *decimalValues) variable(obj types.Object) *decimalVar {
	if d.vars == nil {
		d.vars = map[types.Object]*decimalVar{}
		d.collect(d.fn.Type, d.fn.Body)
	}
	return d.vars[obj]
}

func (d *decimalValues) collect(signature *ast.FuncType, body *ast.BlockStmt) {
	d.bodies = append(d.bodies, body)
	// A variable is declared above its uses, so the first body to name it is
	// the one it belongs to.
	local := func(obj types.Object) *decimalVar {
		v, ok := obj.(*types.Var)
		if !ok || v.IsField() || !isShopspringDecimalType(v.Type()) || helpers.IsPackageLevel(v) {
			return nil
		}
		if d.vars[obj] == nil {
			_, single := d.defs[obj]
			d.vars[obj] = &decimalVar{owner: body, followed: !single}
		}
		return d.vars[obj]
	}
	for _, list := range []*ast.FieldList{signature.Params, signature.Results} {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			for _, name := range field.Names {
				if v := local(d.info.Defs[name]); v != nil {
					v.param, v.followed = list == signature.Params, true
				}
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case nil:
			return false
		case *ast.FuncLit:
			d.collect(node.Type, node.Body)
			return false
		case *ast.CallExpr:
			d.ratios = d.ratios || decimalMethodCall(d.info, node, "Div")
		case *ast.UnaryExpr:
			if ident, ok := ast.Unparen(node.X).(*ast.Ident); ok && node.Op == token.AND {
				if v := local(d.info.ObjectOf(ident)); v != nil {
					v.shared = true
				}
			}
		case *ast.SelectorExpr:
			// s.Scan(src) and s.UnmarshalText(data) write to s.
			if ident, ok := ast.Unparen(node.X).(*ast.Ident); ok && pointerMethod(d.info, node) {
				if v := local(d.info.ObjectOf(ident)); v != nil {
					v.shared = true
				}
			}
		case *ast.CaseClause:
			if v := local(d.info.Implicits[node]); v != nil {
				v.param, v.followed = true, true
			}
		case *ast.ValueSpec:
			for _, name := range node.Names {
				local(d.info.Defs[name])
			}
		}
		d.eachWrite(n, func(obj types.Object, value ast.Expr) {
			if v := local(obj); v != nil {
				v.writes = append(v.writes, value)
				v.shared = v.shared || v.owner != body
			}
		})
		return true
	})
}

// pointerMethod reports a method that takes its receiver by pointer.
func pointerMethod(info *types.Info, sel *ast.SelectorExpr) bool {
	method, ok := info.ObjectOf(sel.Sel).(*types.Func)
	if !ok || method.Signature().Recv() == nil {
		return false
	}
	_, ok = method.Signature().Recv().Type().(*types.Pointer)
	return ok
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

// reaching follows the paths of the function and of each closure, and returns
// the ratio each read of a followed variable may see.
func (d *decimalValues) reaching() map[*ast.Ident]*ast.CallExpr {
	if d.reads != nil {
		return d.reads
	}
	d.reads = map[*ast.Ident]*ast.CallExpr{}
	d.variable(nil)
	if d.ratios {
		for _, body := range d.bodies {
			walker := &patternkit.FlowWalker[ratioState, struct{}]{Rule: &ratioFlow{values: d, body: body}}
			walker.Walk(body, ratioState{}, struct{}{})
		}
	}
	return d.reads
}

// ratioState maps a variable to a ratio it may hold on the paths walked so
// far. A nil state is a path that ended.
type ratioState map[types.Object]*ast.CallExpr

type ratioFlow struct {
	values *decimalValues
	body   *ast.BlockStmt
}

func (r *ratioFlow) CloneState(state ratioState) ratioState { return maps.Clone(state) }

func (r *ratioFlow) JoinStates(left, right ratioState) ratioState {
	for obj, call := range right {
		if left[obj] == nil {
			left[obj] = call
		}
	}
	return left
}

func (r *ratioFlow) LiveState(state ratioState) bool { return state != nil }

func (r *ratioFlow) DeadState() ratioState { return nil }

func (r *ratioFlow) EnterScope(_ patternkit.FlowScopeKind, _ ast.Node, parent struct{}, state ratioState) (struct{}, ratioState) {
	return parent, state
}

func (r *ratioFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[ratioState]) {
}

func (r *ratioFlow) SimpleStmt(stmt ast.Stmt, state ratioState, _ struct{}) (ratioState, bool) {
	r.read(stmt, state)
	given := map[types.Object]*ast.CallExpr{}
	set := func(obj types.Object, value ast.Expr) {
		if v := r.values.variable(obj); v != nil && v.followed && !v.shared && v.owner == r.body {
			given[obj] = nil
			if value != nil {
				given[obj] = r.values.assigned(value, 0)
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
	for obj, call := range given {
		if call == nil {
			delete(state, obj)
		} else {
			state[obj] = call
		}
	}
	_, returns := stmt.(*ast.ReturnStmt)
	return state, returns || patternkit.StmtNoReturn(stmt, r.values.info, nil) != patternkit.CallReturns
}

// read records what the variables read in a node may hold. A closure runs
// later, and has a walk of its own.
func (r *ratioFlow) read(node ast.Node, state ratioState) {
	if len(state) == 0 {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.Ident:
			if call := state[r.values.info.ObjectOf(x)]; call != nil {
				r.values.reads[x] = call
			}
		}
		return true
	})
}

func (r *ratioFlow) IfCondition(stmt *ast.IfStmt, state ratioState, _ struct{}) (ratioState, ratioState) {
	r.read(stmt.Cond, state)
	return state, maps.Clone(state)
}

func (r *ratioFlow) FlowExpr(expr ast.Expr, state ratioState, _ struct{}) ratioState {
	r.read(expr, state)
	return state
}

func (r *ratioFlow) RangeVars(stmt *ast.RangeStmt, state ratioState, _ struct{}) ratioState {
	r.values.eachWrite(stmt, func(obj types.Object, _ ast.Expr) { delete(state, obj) })
	return state
}

func (r *ratioFlow) TypeSwitchGuard(stmt ast.Stmt, state ratioState, _ struct{}) ratioState {
	r.read(stmt, state)
	return state
}

func (r *ratioFlow) CaseClause(_ ast.Stmt, clause *ast.CaseClause, state ratioState, parent struct{}) (ratioState, struct{}) {
	for _, expr := range clause.List {
		r.read(expr, state)
	}
	return state, parent
}

func (r *ratioFlow) CommClause(_ *ast.CommClause, state ratioState, parent struct{}) (ratioState, struct{}) {
	return state, parent
}

// FlowBackwardGoto ends the path: like the next iteration of a loop, it is not
// followed.
func (r *ratioFlow) FlowBackwardGoto(*ast.BranchStmt, ratioState) ratioState { return nil }

func (r *ratioFlow) Normalize(*patternkit.FlowEdges[ratioState]) {}
