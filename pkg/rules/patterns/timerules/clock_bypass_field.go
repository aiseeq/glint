package timerules

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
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
// measured interval, also when the start of it is given to what records it, a
// moment the runtime or the kernel waits for (the deadline of a connection or a
// context) and the end of a wait the method itself keeps:
//
//	deadline := time.Now().Add(wait)
//	for time.Now().Before(deadline) {
func realTimeReads(info *types.Info, fn *ast.FuncDecl) map[*ast.CallExpr]bool {
	reads := &clockReads{info: info, moments: localMoments(info, fn.Body), real: elapsedStartVariables(fn, info)}
	waits := waitsOnTimer(info, fn.Body)
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if deferred, ok := node.(*ast.DeferStmt); ok {
			reads.markArguments(deferred.Call)
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		called := patternkit.NamedObject(info, call.Fun)
		if called == nil {
			return true
		}
		for i, arg := range call.Args { // metrics.Observe("load", start, err)
			if id, ok := ast.Unparen(arg).(*ast.Ident); ok && (startName.MatchString(id.Name) || startName.MatchString(parameterName(called, i))) {
				reads.markStarts(reads.momentOf(arg))
			}
		}
		switch called.Name() {
		case "SetDeadline", "SetReadDeadline", "SetWriteDeadline", "WithDeadline", "WithDeadlineCause":
			reads.markArguments(call)
		case "Before", "After", "Compare", "Sub", "Until", "Since":
			if called.Pkg() == nil || called.Pkg().Path() != "time" || len(call.Args) != 1 {
				return true
			}
			reads.markInterval(call)
			if waits {
				reads.mark(call)
			}
		}
		return true
	})
	return reads.real
}

// clockReads collects the reads of the standard clock a function has by right.
type clockReads struct {
	info    *types.Info
	moments map[types.Object][]ast.Expr
	real    map[*ast.CallExpr]bool
}

func (r *clockReads) mark(exprs ...ast.Expr) {
	for _, expr := range exprs {
		ast.Inspect(expr, func(part ast.Node) bool {
			if read, ok := part.(*ast.CallExpr); ok && isNamedStandardCall(r.info, read, "Now") {
				r.real[read] = true
			}
			return true
		})
	}
}

// momentOf returns what a local variable that holds a moment is given.
func (r *clockReads) momentOf(expr ast.Expr) []ast.Expr {
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
		return r.moments[r.info.Uses[id]]
	}
	return nil
}

// markStarts marks the moments that are the time of the read itself. A shifted
// one, since := time.Now().Add(-time.Hour), is the bound of a window, which the
// clock of the type has to move.
func (r *clockReads) markStarts(moments []ast.Expr) {
	for _, moment := range moments {
		call, ok := ast.Unparen(moment).(*ast.CallExpr)
		for ok && !isNamedStandardCall(r.info, call, "Now") {
			zone, isSelector := ast.Unparen(call.Fun).(*ast.SelectorExpr)
			if !isSelector || !slices.Contains([]string{"UTC", "Local", "In"}, zone.Sel.Name) {
				break
			}
			call, ok = ast.Unparen(zone.X).(*ast.CallExpr)
		}
		if ok && isNamedStandardCall(r.info, call, "Now") {
			r.real[call] = true
		}
	}
}

func (r *clockReads) markArguments(call *ast.CallExpr) {
	r.mark(call.Args...)
	for _, arg := range call.Args {
		r.mark(r.momentOf(arg)...)
	}
}

// markInterval marks the ends of an interval both of whose ends come from the
// standard clock: t1.Sub(t0), time.Until(deadline).
func (r *clockReads) markInterval(call *ast.CallExpr) {
	operands := []ast.Expr{call.Args[0]}
	if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && r.info.Selections[selector] != nil {
		operands = append(operands, selector.X)
	}
	if !readsRealClock(r.info, call) && slices.ContainsFunc(operands, func(operand ast.Expr) bool { return r.momentOf(operand) == nil }) {
		return
	}
	for _, operand := range operands {
		if moment := r.momentOf(operand); moment != nil {
			r.mark(moment...)
			r.mark(call)
		}
	}
}

// startName is a variable or a parameter that holds the start of a measured
// interval; startedAt is a moment to keep.
var startName = regexp.MustCompile(`^(?:start|started|begin|began|since|t0)$`)

// parameterName returns the name of the parameter a function takes an argument by.
func parameterName(called types.Object, index int) string {
	signature, ok := called.Type().Underlying().(*types.Signature)
	if !ok || index >= signature.Params().Len() {
		return ""
	}
	return signature.Params().At(index).Name()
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
// standard clock, with the expressions that give it: last = time.Now() in a loop
// too.
func localMoments(info *types.Info, body ast.Node) map[types.Object][]ast.Expr {
	moments := make(map[types.Object][]ast.Expr)
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, left := range assign.Lhs {
			id, ok := left.(*ast.Ident)
			if !ok {
				continue
			}
			object := info.ObjectOf(id)
			if object == nil || object.Pos() < body.Pos() || object.Pos() > body.End() {
				continue
			}
			if readsRealClock(info, assign.Rhs[i]) {
				moments[object] = append(moments[object], assign.Rhs[i])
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
