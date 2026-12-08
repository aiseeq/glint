package qarules

import (
	"errors"
	"go/ast"
	"go/types"
	"path/filepath"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

func init() { rules.Register(NewTestWithoutParallelRule()) }

// TestWithoutParallelRule requires opted-in Go tests to start with t.Parallel.
type TestWithoutParallelRule struct {
	goTestFileFindingRule
	*rules.BaseRule
	require bool
}

// NewTestWithoutParallelRule creates the opt-in rule.
func NewTestWithoutParallelRule() *TestWithoutParallelRule {
	return &TestWithoutParallelRule{BaseRule: rules.NewBaseRule(
		"test-without-parallel", "patterns",
		"Detects Go tests that do not call t.Parallel() as their first statement",
		core.SeverityLow,
	)}
}

// Configure enables the rule only when require is explicitly true.
func (r *TestWithoutParallelRule) Configure(settings map[string]any) error {
	require, _, err := rules.BoolSetting(settings, r.Name(), "require")
	if err != nil {
		return err
	}
	if err := r.BaseRule.Configure(settings); err != nil {
		return err
	}
	r.require = require
	return nil
}

// AnalyzeFile reports tests whose first statement is not t.Parallel().
func (r *TestWithoutParallelRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if ctx == nil {
		return nil
	}
	return r.analyzeFile(ctx, ctx.GoAST, nil, globalWriters{})
}

// RequiresSSA reports that type information suffices.
func (r *TestWithoutParallelRule) RequiresSSA() bool { return false }

// AnalyzeGoProject shares the package-global writer index with the parallel test rule.
func (r *TestWithoutParallelRule) AnalyzeGoProject(project *core.GoProjectContext) ([]*core.Violation, error) {
	if !r.require {
		return nil, nil
	}
	writers, err := packageGlobalWriters(project)
	if err != nil {
		return nil, err
	}
	var parseErr error
	found, err := rules.AnalyzeGoRunFiles(project, r.Name(), func(file *core.FileContext, info *types.Info) []*core.Violation {
		tree := file.GoAST
		// Untyped test files resolve calls through local bindings only where
		// a package function writes package state.
		if info == nil && file.IsTestFile() && writers.packages[filepath.Dir(file.Path)] != nil {
			resolved, err := resolvedTestAST(file)
			if err != nil {
				parseErr = errors.Join(parseErr, err)
				return nil
			}
			tree = resolved
		}
		return r.analyzeFile(file, tree, info, writers)
	})
	return found, errors.Join(err, parseErr)
}

func (r *TestWithoutParallelRule) analyzeFile(ctx *core.FileContext, tree *ast.File, info *types.Info, writers globalWriters) []*core.Violation {
	if !r.require || !ctx.IsGoFile() || !ctx.IsTestFile() || tree == nil {
		return nil
	}
	testingPkgs := testingImportNames(tree)
	if len(testingPkgs) == 0 {
		return nil
	}
	osPkgs := helpers.PackageAliases(ctx.GoAST, `"os"`, "os")
	var violations []*core.Violation
	for _, decl := range tree.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || goTestFuncKind(fn, testingPkgs) != goTestCase ||
			len(fn.Type.Params.List[0].Names) != 1 {
			continue
		}
		param := fn.Type.Params.List[0].Names[0].Name
		if len(fn.Body.List) == 0 || firstStatementIsParallel(fn.Body.List[0], param) ||
			testChangesProcessState(fn.Body, param, osPkgs) || callsGlobalWriter(fn.Body, info, writers, ctx, tree) {
			continue
		}
		pos := ctx.PositionFor(fn)
		if ctx.LineSuppresses(pos.Line, r.Name()) {
			continue
		}
		v := r.CreateViolation(ctx.RelPath, pos.Line,
			"Test '"+fn.Name.Name+"' does not call t.Parallel() as its first statement")
		v.WithCode(strings.TrimSpace(ctx.GetLine(pos.Line)))
		v.WithSuggestion("Add t.Parallel() as the first statement, or add a glint exclusion with a reason")
		violations = append(violations, v)
	}
	return violations
}

func firstStatementIsParallel(stmt ast.Stmt, param string) bool {
	expr, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expr.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Parallel" {
		return false
	}
	receiver, ok := sel.X.(*ast.Ident)
	return ok && receiver.Name == param
}

func testChangesProcessState(body *ast.BlockStmt, param string, osPkgs map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if receiver, ok := sel.X.(*ast.Ident); ok && receiver.Name == param &&
			(sel.Sel.Name == "Setenv" || sel.Sel.Name == "Chdir") {
			found = true
			return false
		}
		if sel.Sel.Name == "Chdir" {
			if pkg, ok := sel.X.(*ast.Ident); ok && osPkgs[pkg.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
