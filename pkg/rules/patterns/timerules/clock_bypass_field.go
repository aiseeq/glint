package timerules

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// fieldClockBypasses reports time.Now() in a method whose receiver keeps a
// clock in a field. The lines found already are left out, and so is package
// main: its type is the whole program, and a clock there serves one part of it.
func (r *ClockBypassRule) fieldClockBypasses(pkg *core.GoPackageContext, found []*core.Violation) []*core.Violation {
	if pkg == nil || pkg.Package == nil || pkg.Package.TypesInfo == nil {
		return nil
	}
	reported := make(map[string]bool)
	for _, violation := range found {
		reported[violation.File+":"+strconv.Itoa(violation.Line)] = true
	}
	info := pkg.Package.TypesInfo
	var violations []*core.Violation
	for _, file := range productionClockFiles(pkg, false) {
		for _, decl := range file.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Recv == nil {
				continue
			}
			clock := receiverClock(info, fn)
			if clock == nil || comparesWithNil(info, fn.Body, clock) {
				continue
			}
			real := realTimeReads(info, fn)
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || !isNamedStandardCall(info, call, "Now") || real[call] {
					return true
				}
				line := file.LineFor(call)
				place := file.RelPath + ":" + strconv.Itoa(line)
				if reported[place] {
					return true
				}
				reported[place] = true
				violation := r.CreateViolation(file.RelPath, line, "The receiver keeps its clock in the field "+clock.Name()+"; this standard clock read goes past it, and a test that sets the clock does not control this moment")
				violation.WithCode(file.GetLine(line))
				violation.WithSuggestion("Take the moment from the field " + clock.Name())
				violations = append(violations, violation)
				return true
			})
		}
	}
	return violations
}

// receiverClock returns the field of the method's receiver that holds a
// clock. A receiver that is a clock itself has none to be held to.
func receiverClock(info *types.Info, fn *ast.FuncDecl) *types.Var {
	method, ok := info.Defs[fn.Name].(*types.Func)
	if !ok {
		return nil
	}
	receiver := method.Signature().Recv().Type()
	if hasNowMethod(types.NewMethodSet(receiver)) {
		return nil
	}
	if pointer, ok := receiver.(*types.Pointer); ok {
		receiver = pointer.Elem()
	}
	holder, ok := receiver.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	for field := range holder.Fields() {
		if namesClock(field.Name()) && holdsClock(field.Type()) {
			return field
		}
	}
	return nil
}

// clockNameWords are the words a clock for the whole type is named with. Any
// other word narrows it: pollingNow, bootTime.
var clockNameWords = map[string]bool{"now": true, "clock": true, "time": true, "timer": true, "func": true, "fn": true, "get": true, "current": true, "utc": true, "source": true}

func namesClock(name string) bool {
	return !slices.ContainsFunc(helpers.IdentifierWords(name), func(word string) bool { return !clockNameWords[strings.ToLower(word)] })
}

// holdsClock reports a func() time.Time or a type with Now() time.Time.
func holdsClock(typ types.Type) bool {
	if signature, ok := typ.Underlying().(*types.Signature); ok {
		return signature.Params().Len() == 0 && returnsTime(signature)
	}
	return hasNowMethod(types.NewMethodSet(typ))
}

// comparesWithNil reports a method that asks whether the clock is set, the
// field or a variable that holds it: the standard clock is its answer for a
// clock that is not.
func comparesWithNil(info *types.Info, body ast.Node, clock *types.Var) bool {
	found := false
	held := make(map[types.Object]bool)
	isClock := func(expr ast.Expr) bool {
		switch side := ast.Unparen(expr).(type) {
		case *ast.SelectorExpr:
			return info.Uses[side.Sel] == clock
		case *ast.Ident:
			return held[info.Uses[side]]
		}
		return false
	}
	ast.Inspect(body, func(node ast.Node) bool {
		if assign, ok := node.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE && len(assign.Lhs) == len(assign.Rhs) {
			for i, left := range assign.Lhs {
				if id, ok := left.(*ast.Ident); ok && info.Defs[id] != nil && isClock(assign.Rhs[i]) {
					held[info.Defs[id]] = true
				}
			}
		}
		binary, ok := node.(*ast.BinaryExpr)
		if !ok || binary.Op != token.EQL && binary.Op != token.NEQ {
			return true
		}
		found = found || isClock(binary.X) || isClock(binary.Y)
		return true
	})
	return found
}

// realTimeReads returns the reads that need the real clock: the ends of a
// measured interval, also one a deferred call is given the start of, a moment the runtime or the kernel waits for (the deadline
// of a connection or a context) and the end of a wait the method itself keeps:
//
//	deadline := time.Now().Add(wait)
//	for time.Now().Before(deadline) {
func realTimeReads(info *types.Info, fn *ast.FuncDecl) map[*ast.CallExpr]bool {
	real := elapsedStartVariables(fn, info)
	mark := func(node ast.Node) {
		ast.Inspect(node, func(part ast.Node) bool {
			if read, ok := part.(*ast.CallExpr); ok && isNamedStandardCall(info, read, "Now") {
				real[read] = true
			}
			return true
		})
	}
	moments := localMoments(info, fn.Body)
	waits := waitsOnTimer(info, fn.Body)
	markArguments := func(call *ast.CallExpr) {
		for _, arg := range call.Args {
			mark(arg)
			if id, ok := ast.Unparen(arg).(*ast.Ident); ok && moments[info.Uses[id]] != nil {
				mark(moments[info.Uses[id]])
			}
		}
	}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if deferred, ok := node.(*ast.DeferStmt); ok {
			markArguments(deferred.Call)
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		called := patternkit.NamedObject(info, call.Fun)
		if called == nil {
			return true
		}
		switch called.Name() {
		case "SetDeadline", "SetReadDeadline", "SetWriteDeadline", "WithDeadline", "WithDeadlineCause":
			markArguments(call)
		case "Before", "After", "Compare", "Sub", "Until", "Since":
			if called.Pkg() == nil || called.Pkg().Path() != "time" || len(call.Args) != 1 {
				return true
			}
			operands := []ast.Expr{call.Args[0]}
			if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
				operands = append(operands, selector.X)
			}
			for _, operand := range operands {
				if id, ok := ast.Unparen(operand).(*ast.Ident); ok && moments[info.Uses[id]] != nil && readsRealClock(info, call) {
					mark(moments[info.Uses[id]])
					mark(call)
				}
			}
			if waits {
				mark(call)
			}
		}
		return true
	})
	return real
}

// readsRealClock reports an expression that reads the standard clock.
func readsRealClock(info *types.Info, expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if read, ok := node.(*ast.CallExpr); ok && isStandardClockCall(info, read) {
			found = true
		}
		return true
	})
	return found
}

// localMoments returns the local variables given a moment read from the
// standard clock, with the expression that gives it.
func localMoments(info *types.Info, body ast.Node) map[types.Object]ast.Expr {
	moments := make(map[types.Object]ast.Expr)
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, left := range assign.Lhs {
			if id, ok := left.(*ast.Ident); ok && info.Defs[id] != nil && readsRealClock(info, assign.Rhs[i]) {
				moments[info.Defs[id]] = assign.Rhs[i]
			}
		}
		return true
	})
	return moments
}

// waitsOnTimer reports a method that sleeps or handles a timer of the runtime.
func waitsOnTimer(info *types.Info, body ast.Node) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		called := patternkit.NamedObject(info, call.Fun)
		if called == nil || called.Pkg() == nil || called.Pkg().Path() != "time" {
			return true
		}
		switch called.Name() {
		case "Sleep", "NewTimer", "NewTicker", "AfterFunc", "Tick", "Reset", "Stop":
			found = true
		case "After": // time.After, not Time.After
			signature, ok := called.Type().(*types.Signature)
			found = found || ok && signature.Recv() == nil
		}
		return true
	})
	return found
}
