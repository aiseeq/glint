package errrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewErrorSuccessByStateRule())
}

// ErrorSuccessByStateRule detects an error branch that answers success when
// some state holds, without ever asking what the error was:
//
//	if err := repo.Create(ctx, wallet); err != nil {
//		existing, _ := repo.ByAddress(ctx, wallet.Address)
//		if existing.UserID == wallet.UserID {
//			return nil // "already exists"
//		}
//		return err
//	}
//
// The branch was written for one failure (a duplicate) and recognizes it by
// a side condition; every other failure that meets the condition — a lost
// connection, a constraint on another column — now passes as success.
// Classify the error itself: errors.Is(err, ErrDuplicate), the driver's code.
//
// Not reported: a condition that looks at the error, a cancelled context
// (ctx.Err()), a branch that logs the error at Warn or Error level — a
// failover put on record — and a return that tells the failure beside the nil
// error: a value computed from the error (return codeOf(err), nil) or an exit
// code that is not zero.
type ErrorSuccessByStateRule struct {
	*rules.BaseRule
}

// NewErrorSuccessByStateRule creates the rule
func NewErrorSuccessByStateRule() *ErrorSuccessByStateRule {
	return &ErrorSuccessByStateRule{BaseRule: rules.NewBaseRule(
		"error-success-by-state",
		"patterns",
		"Detects an error branch that returns success under a condition that never looks at the error — every failure meeting the condition passes",
		core.SeverityHigh,
	)}
}

// AnalyzeFile reports the success returns of error branches decided by state.
func (r *ErrorSuccessByStateRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.HasGoAST() || ctx.IsTestFile() {
		return nil
	}
	var violations []*core.Violation
	patternkit.ForEachFunction(ctx.GoAST, func(_ string, ftype *ast.FuncType, body *ast.BlockStmt) {
		if !lastResultIsErrorType(ftype.Results) {
			return
		}
		patternkit.ForEachOwnStatement(body, func(stmt ast.Stmt) {
			branch, ok := stmt.(*ast.IfStmt)
			if !ok {
				return
			}
			errName := patternkit.ErrNilCheckName(branch.Cond)
			if errName == "" {
				return
			}
			failed := errSourceExpr(body, branch, errName)
			derived := map[string]bool{errName: true}
			for _, own := range branch.Body.List {
				markErrDerived(own, derived)
				inner, ok := own.(*ast.IfStmt)
				if !ok || inner.Init != nil || !decidesByState(inner.Cond, derived) || confirmsWrite(inner.Cond, failed) || logsCause(inner.Body, errName) {
					continue
				}
				ret := successReturn(inner.Body)
				if ret == nil || tellsFailure(ftype.Results, inner.Body, ret, derived) {
					continue
				}
				line := ctx.PositionFor(ret).Line
				if ctx.IsSuppressed(line, r.Name()) {
					continue
				}
				v := r.CreateViolation(ctx.RelPath, line, "The error branch returns success when "+types.ExprString(inner.Cond)+" — the error itself is never examined, so any failure meeting the condition passes")
				v.WithCode(strings.TrimSpace(ctx.GetLine(line)))
				v.WithSuggestion("Recognize the expected failure by the error (errors.Is, errors.As, the driver's code) and return every other one")
				violations = append(violations, v)
			}
		})
	})
	return violations
}

// markErrDerived adds the names a statement sets from the error, such as
// kind := classify(err): a condition on them examines the error.
func markErrDerived(stmt ast.Stmt, derived map[string]bool) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return
	}
	readsErr := false
	for name := range derived {
		for _, rhs := range assign.Rhs {
			readsErr = readsErr || nodeReadsIdent(rhs, name)
		}
	}
	if !readsErr {
		return
	}
	for _, lhs := range assign.Lhs {
		if ident, ok := lhs.(*ast.Ident); ok && ident.Name != "_" {
			derived[ident.Name] = true
		}
	}
}

// confirmsWrite reports a condition that compares the re-read state with a
// value the failed call itself was writing: status == "cancelled" after
// Apply(id, "cancelling", "cancelled") finds the outcome asked for.
func confirmsWrite(cond ast.Expr, failed *ast.CallExpr) bool {
	if failed == nil {
		return false
	}
	args := map[string]bool{}
	for _, arg := range failed.Args {
		args[types.ExprString(arg)] = true
	}
	for _, operand := range patternkit.FlattenAnd(cond) {
		bin, ok := ast.Unparen(operand).(*ast.BinaryExpr)
		if ok && bin.Op == token.EQL && (args[types.ExprString(bin.X)] || args[types.ExprString(bin.Y)]) {
			return true
		}
	}
	return false
}

// decidesByState reports a condition that neither names the error (or a
// value derived from it) nor asks a context whether it is done.
func decidesByState(cond ast.Expr, derived map[string]bool) bool {
	state := true
	ast.Inspect(cond, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if derived[node.Name] {
				state = false
			}
		case *ast.SelectorExpr:
			if node.Sel.Name == "Err" || node.Sel.Name == "Done" {
				state = false
			}
		}
		return state
	})
	return state
}

// logsCause reports a block that logs the error at Error or Warn level.
func logsCause(body *ast.BlockStmt, errName string) bool {
	for _, stmt := range body.List {
		exprStmt, ok := stmt.(*ast.ExprStmt)
		if !ok {
			continue
		}
		if call, ok := exprStmt.X.(*ast.CallExpr); ok && patternkit.IsErrorLevelLogCall(call) && nodeReadsIdent(call, errName) {
			return true
		}
	}
	return false
}

// successReturn returns the block's own return with a nil error.
func successReturn(body *ast.BlockStmt) *ast.ReturnStmt {
	for _, stmt := range body.List {
		if ret, ok := stmt.(*ast.ReturnStmt); ok && len(ret.Results) > 0 && helpers.IsNilIdent(ret.Results[len(ret.Results)-1]) {
			return ret
		}
	}
	return nil
}

// tellsFailure reports a return whose results before the nil error carry the
// failure: one reads the error or a value derived from it, or is an exit code
// other than zero. A number is an exit code when its constant or the named
// result it is returned as says so; any other number may be a count.
func tellsFailure(results *ast.FieldList, body *ast.BlockStmt, ret *ast.ReturnStmt, derived map[string]bool) bool {
	derived = maps.Clone(derived)
	for _, stmt := range body.List {
		markErrDerived(stmt, derived)
	}
	var names []string
	for _, field := range results.List {
		if len(field.Names) == 0 {
			names = append(names, "")
		}
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	for i, result := range ret.Results[:len(ret.Results)-1] {
		for name := range derived {
			if nodeReadsIdent(result, name) {
				return true
			}
		}
		if lit, ok := ast.Unparen(result).(*ast.BasicLit); ok {
			if lit.Kind == token.INT && lit.Value != "0" && i < len(names) && namesExitCode(names[i]) {
				return true
			}
			continue
		}
		if name := helpers.ExprName(result); namesExitCode(name) && !namesSuccess(name) {
			return true
		}
	}
	return false
}

// namesExitCode reports a name of a process exit code: exitUsage, exitCode.
func namesExitCode(name string) bool {
	return slices.Contains(helpers.IdentifierWords(name), "exit")
}

// namesSuccess reports a name that says the exit code is zero: exitOK.
func namesSuccess(name string) bool {
	return slices.ContainsFunc(helpers.IdentifierWords(name), func(word string) bool {
		return slices.Contains([]string{"ok", "success", "zero", "clean", "none", "done"}, word)
	})
}
