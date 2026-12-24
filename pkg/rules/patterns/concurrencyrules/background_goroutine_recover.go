package concurrencyrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewBackgroundGoroutineWithoutRecoverRule())
}

// NewBackgroundGoroutineWithoutRecoverRule creates
// background-goroutine-without-recover: a panic in a goroutine ends the
// process, and nothing recovers it outside the request the HTTP middleware
// guards. Two goroutines are left to themselves: a polling loop that lives
// as long as the server, and a goroutine a handler leaves running after it
// answered:
//
//	go func() {
//		for range s.ticker.C {
//			s.refreshItems()      // one malformed provider reply kills the server
//		}
//	}()
//
// A goroutine is guarded by a deferred recover in its body, directly or in a
// helper the defer calls, or by a call of a helper that recovers around the
// work it runs. A polling loop the starting function waits for lives no longer
// than the work it accompanies and is left out: see awaitedPolling.
func NewBackgroundGoroutineWithoutRecoverRule() *patternkit.TypedFuncRule {
	r := &patternkit.TypedFuncRule{
		BaseRule: rules.NewBaseRule(
			"background-goroutine-without-recover",
			"patterns",
			"Detects a long-lived polling goroutine, or one an HTTP handler leaves running, with no recover — a panic in it ends the whole server",
			core.SeverityMedium,
		),
		Suggestion: "Defer a recover that logs the panic at the top of the goroutine (and per iteration of a polling loop, so the schedule survives)",
	}
	r.Check = func(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
		if obj, ok := scope.Info.Defs[fn.Name].(*types.Func); !ok || obj.Pkg() == nil || obj.Pkg().Name() == "main" {
			return nil
		}
		handler := patternkit.HandlerRequestParam(patternkit.TypedFunc{Info: scope.Info, Decl: fn}) != nil
		var findings []patternkit.FuncFinding
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			stmt, ok := n.(*ast.GoStmt)
			if !ok {
				return true
			}
			body, info := goroutineBodyOf(scope, stmt.Call)
			if body == nil || guardsPanics(scope, info, body) {
				return true
			}
			switch {
			case hasPollingLoop(body) && !awaitedPolling(scope.Info, fn.Body, stmt):
				findings = append(findings, patternkit.FuncFinding{Node: stmt, Message: "A polling goroutine runs with no recover — a panic in one iteration ends the whole server"})
			case handler:
				findings = append(findings, patternkit.FuncFinding{Node: stmt, Message: "A goroutine the handler leaves running has no recover — outside the request the middleware guards, a panic in it ends the whole server"})
			}
			return true
		})
		return findings
	}
	return r
}

// awaitedPolling reports a goroutine whose end the function starting it waits
// for, itself or in a function literal (the stop it returns): a deferred close
// of a channel the function made and receives from, or a deferred Done of its
// own WaitGroup. Whether anyone calls the literal is not checked. A channel or a group kept in a field belongs to a service.
func awaitedPolling(info *types.Info, starter *ast.BlockStmt, stmt *ast.GoStmt) bool {
	lit, ok := ast.Unparen(stmt.Call.Fun).(*ast.FuncLit)
	if !ok {
		return false
	}
	for _, s := range lit.Body.List {
		if d, ok := s.(*ast.DeferStmt); ok {
			if signal := endSignal(info, d.Call); signal != nil && signal.Pos() >= starter.Pos() && signal.Pos() < stmt.Pos() && waitsFor(info, starter, stmt, signal) {
				return true
			}
		}
	}
	return false
}

// endSignal returns the variable a deferred close(ch) or wg.Done() signals
// through, nil for another call.
func endSignal(info *types.Info, call *ast.CallExpr) types.Object {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if _, builtin := info.Uses[fun].(*types.Builtin); builtin && fun.Name == "close" && len(call.Args) == 1 {
			return usedVar(info, call.Args[0])
		}
	case *ast.SelectorExpr:
		if fun.Sel.Name == "Done" && patternkit.IsNamedType(info.TypeOf(fun.X), "sync", "WaitGroup") {
			return usedVar(info, fun.X)
		}
	}
	return nil
}

// waitsFor reports a receive from the channel or a Wait of the group signal,
// anywhere in the function but the goroutine itself. A select with a default
// only checks its channels and goes on, unless an endless loop repeats it
// until the signal comes.
func waitsFor(info *types.Info, starter *ast.BlockStmt, stmt *ast.GoStmt, signal types.Object) bool {
	waits := false
	checks := make(map[ast.Node]bool)
	ast.Inspect(starter, func(n ast.Node) bool {
		if n == stmt || checks[n] {
			return false
		}
		switch node := n.(type) {
		case *ast.ForStmt:
			waits = waits || pollsUntil(info, node, signal)
		case *ast.RangeStmt:
			waits = waits || usedVar(info, node.X) == signal
		case *ast.SelectStmt:
			for _, check := range nonBlockingChecks(node) {
				checks[check] = true
			}
		case *ast.UnaryExpr:
			waits = waits || node.Op == token.ARROW && usedVar(info, node.X) == signal
		case *ast.CallExpr:
			if sel, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "Wait" {
				waits = waits || usedVar(info, sel.X) == signal
			}
		}
		return !waits
	})
	return waits
}

// pollsUntil reports an endless loop that only the signal ends: the one way
// out of it is a case of a select in its body.
func pollsUntil(info *types.Info, loop *ast.ForStmt, signal types.Object) bool {
	if loop.Cond != nil {
		return false
	}
	var out ast.Stmt
	for _, stmt := range loop.Body.List {
		if sel, ok := stmt.(*ast.SelectStmt); ok && out == nil {
			out = leavesOn(info, sel, signal)
		}
	}
	if out == nil {
		return false
	}
	only := true
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CommClause:
			return n != out
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			only = false
		case *ast.BranchStmt:
			only = only && n.Tok != token.BREAK && n.Tok != token.GOTO
		}
		return only
	})
	return only
}

// leavesOn returns the case of a select that leaves the loop around it once
// the signal comes, or nil. A plain break leaves only the select.
func leavesOn(info *types.Info, sel *ast.SelectStmt, signal types.Object) ast.Stmt {
	at := slices.IndexFunc(sel.Body.List, func(s ast.Stmt) bool {
		clause, ok := s.(*ast.CommClause)
		if !ok || clause.Comm == nil || len(clause.Body) == 0 {
			return false
		}
		switch last := clause.Body[len(clause.Body)-1].(type) {
		case *ast.ReturnStmt:
		case *ast.BranchStmt:
			if last.Label == nil || last.Tok == token.CONTINUE {
				return false
			}
		default:
			return false
		}
		return helpers.ContainsNode[*ast.UnaryExpr](clause.Comm, func(receive *ast.UnaryExpr) bool {
			return receive.Op == token.ARROW && usedVar(info, receive.X) == signal
		})
	})
	if at < 0 {
		return nil
	}
	return sel.Body.List[at]
}

// nonBlockingChecks returns the communications of a select with a default,
// none for a select that blocks.
func nonBlockingChecks(sel *ast.SelectStmt) []ast.Stmt {
	var checks []ast.Stmt
	blocks := true
	for _, s := range sel.Body.List {
		clause, ok := s.(*ast.CommClause)
		switch {
		case !ok:
		case clause.Comm == nil:
			blocks = false
		default:
			checks = append(checks, clause.Comm)
		}
	}
	if blocks {
		return nil
	}
	return checks
}

// usedVar returns the variable an identifier uses, nil for anything else.
func usedVar(info *types.Info, expr ast.Expr) types.Object {
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok {
		if v, ok := info.Uses[ident].(*types.Var); ok {
			return v
		}
	}
	return nil
}

// goroutineBodyOf returns the body a go statement runs and the types it is
// read with: the function literal, or the declaration of a static callee.
func goroutineBodyOf(scope patternkit.FuncScope, call *ast.CallExpr) (*ast.BlockStmt, *types.Info) {
	if lit, ok := ast.Unparen(call.Fun).(*ast.FuncLit); ok {
		return lit.Body, scope.Info
	}
	decl, ok := scope.Callee(call)
	if !ok {
		return nil, nil
	}
	return decl.Decl.Body, decl.Info
}

// guardsPanics reports a body that recovers: a deferred recover, directly or
// in a helper the defer calls, or a call of a helper that defers one around
// the work it runs (guard.Run("tick", s.refresh)). A helper of another
// module counts too: its body is read from the module's source. A function
// of the standard library does not, called or deferred: its recover sits in
// a literal around a call of its own (parser.ParseFile, slog.Value.Resolve,
// sync.OnceFunc), not around the work the goroutine goes on to do.
func guardsPanics(scope patternkit.FuncScope, info *types.Info, body *ast.BlockStmt) bool {
	guarded := false
	ast.Inspect(body, func(n ast.Node) bool {
		if guarded {
			return false
		}
		switch node := n.(type) {
		case *ast.DeferStmt:
			guarded = deferredRecover(scope, info, node.Call)
		case *ast.CallExpr:
			if decl, ok := scope.WithInfo(info).Callee(node); ok {
				guarded = defersRecover(scope, decl)
			} else if fn := patternkit.StaticFunc(info, node); fn != nil {
				guarded = dependencyDefersRecover(scope.Sources, fn)
			}
		}
		return !guarded
	})
	return guarded
}

// deferredRecover reports a deferred call that recovers: a literal calling
// recover, or a function whose body calls it.
func deferredRecover(scope patternkit.FuncScope, info *types.Info, call *ast.CallExpr) bool {
	if lit, ok := ast.Unparen(call.Fun).(*ast.FuncLit); ok {
		return callsRecover(info, lit.Body)
	}
	if decl, ok := scope.WithInfo(info).Callee(call); ok {
		return callsRecover(decl.Info, decl.Decl.Body)
	}
	return dependencyCallsRecover(scope.Sources, patternkit.StaticFunc(info, call))
}

// dependencyCallsRecover reports a library function whose body calls
// recover.
func dependencyCallsRecover(sources *patternkit.DependencySources, fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil || sources.Standard(fn.Pkg()) || fn.Pkg().Scope().Lookup("recover") != nil {
		// A package of its own recover: the name is not the builtin.
		return false
	}
	decl := sources.FuncDecl(fn)
	return decl != nil && decl.Body != nil && callsRecover(nil, decl.Body)
}

// dependencyDefersRecover reports a library function whose own body defers a
// recover: in a literal or in a function of the same package.
func dependencyDefersRecover(sources *patternkit.DependencySources, fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil || sources.Standard(fn.Pkg()) {
		return false
	}
	decl := sources.FuncDecl(fn)
	if decl == nil || decl.Body == nil {
		return false
	}
	for _, stmt := range decl.Body.List {
		d, ok := stmt.(*ast.DeferStmt)
		if !ok {
			continue
		}
		switch callee := ast.Unparen(d.Call.Fun).(type) {
		case *ast.FuncLit:
			if callsRecover(nil, callee.Body) {
				return true
			}
		case *ast.Ident:
			// A name the file resolves is a parameter or local, not the package function.
			if callee.Obj != nil && callee.Obj.Kind != ast.Fun { //nolint:staticcheck // the parser's resolution is all an untyped library body has
				continue
			}
			if helper, ok := fn.Pkg().Scope().Lookup(callee.Name).(*types.Func); ok && dependencyCallsRecover(sources, helper) {
				return true
			}
		}
	}
	return false
}

// defersRecover reports a function whose own body defers a recover.
func defersRecover(scope patternkit.FuncScope, decl patternkit.TypedFuncDecl) bool {
	for _, stmt := range decl.Decl.Body.List {
		if d, ok := stmt.(*ast.DeferStmt); ok && deferredRecover(scope, decl.Info, d.Call) {
			return true
		}
	}
	return false
}

// callsRecover reports a call of the builtin recover in a body. Without types
// (a body parsed from a library's source) recover is the builtin unless the
// file declares the name: the parser resolves only names the file declares.
func callsRecover(info *types.Info, body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if ident, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && ident.Name == "recover" {
				if info == nil {
					found = ident.Obj == nil //nolint:staticcheck // the parser's resolution is all an untyped library body has
				} else {
					_, found = info.Uses[ident].(*types.Builtin)
				}
			}
		}
		return !found
	})
	return found
}

// hasPollingLoop reports a loop that lives as long as the goroutine: a bare
// for, or a range over a ticker channel.
func hasPollingLoop(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch loop := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ForStmt:
			found = found || loop.Cond == nil
		case *ast.RangeStmt:
			found = found || tickerChannel(loop.X)
		}
		return !found
	})
	return found
}
