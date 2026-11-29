package gorules

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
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
// end of the defer, or the repeated part of the outermost loop around it that
// goes on after it, past the init of a for, which runs once. A return, a
// panic or a break right after the defer in its block leaves the loops it
// leaves.
func repeatFrom(info *types.Info, body *ast.BlockStmt, deferStmt *ast.DeferStmt) token.Pos {
	path := pathTo(body, deferStmt)
	repeated := len(path)
	if len(path) > 0 {
		for _, stmt := range stmtsAfter(path[len(path)-1], deferStmt) {
			repeated = min(repeated, loopsLeftBy(info, path, stmt))
		}
	}
	for _, n := range path[:repeated] {
		switch loop := n.(type) {
		case *ast.ForStmt:
			if loop.Init != nil {
				return loop.Init.End()
			}
			return loop.Pos()
		case *ast.RangeStmt:
			return loop.Pos()
		}
	}
	return deferStmt.End()
}

// stmtsAfter returns the statements that follow target in the statement list
// of parent.
func stmtsAfter(parent ast.Node, target ast.Stmt) []ast.Stmt {
	var list []ast.Stmt
	switch p := parent.(type) {
	case *ast.BlockStmt:
		list = p.List
	case *ast.CaseClause:
		list = p.Body
	case *ast.CommClause:
		list = p.Body
	}
	if at := slices.Index(list, target); at >= 0 {
		return list[at+1:]
	}
	return nil
}

// loopsLeftBy returns how many of the outer nodes of path keep running after
// stmt: none after a return or a panic, those outside its target after a
// break, all after anything else.
func loopsLeftBy(info *types.Info, path []ast.Node, stmt ast.Stmt) int {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		return 0
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok {
			if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
				if b, ok := info.Uses[id].(*types.Builtin); ok && b.Name() == "panic" {
					return 0
				}
			}
		}
	case *ast.BranchStmt:
		if s.Tok == token.BREAK {
			return breakTarget(path, s.Label)
		}
	}
	return len(path)
}

// breakTarget returns the index in path of the statement a break leaves: the
// one its label names, or the innermost for, range, switch or select.
func breakTarget(path []ast.Node, label *ast.Ident) int {
	for i := len(path) - 1; i >= 0; i-- {
		if label != nil {
			if l, ok := path[i].(*ast.LabeledStmt); ok && l.Label.Name == label.Name {
				return i + 1
			}
			continue
		}
		switch path[i].(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			return i
		}
	}
	return len(path)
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
