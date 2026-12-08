package qarules

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

func init() { rules.Register(NewParallelTestMutatesPackageGlobalRule()) }

// ParallelTestMutatesPackageGlobalRule reports a parallel test (or a subtest
// of one) that calls a function of its package writing a package-level
// variable: neighbouring parallel tests of the package race on that state.
type ParallelTestMutatesPackageGlobalRule struct {
	goTestFileFindingRule
	*rules.BaseRule
}

// goTestFileFindingRule is embedded by project rules whose findings always
// name Go test files.
type goTestFileFindingRule struct{}

// ReportsOn reports whether the rule can name this file: Go test files only.
func (goTestFileFindingRule) ReportsOn(ctx *core.FileContext) bool {
	return ctx.IsGoFile() && ctx.IsTestFile()
}

// NewParallelTestMutatesPackageGlobalRule creates the rule.
func NewParallelTestMutatesPackageGlobalRule() *ParallelTestMutatesPackageGlobalRule {
	return &ParallelTestMutatesPackageGlobalRule{BaseRule: rules.NewBaseRule("parallel-test-mutates-package-global", "patterns", "Detects a parallel test calling a function that changes its package's global state", core.SeverityMedium)}
}

// AnalyzeFile is not called: the rule needs the package index of AnalyzeGoProject.
func (r *ParallelTestMutatesPackageGlobalRule) AnalyzeFile(_ *core.FileContext) []*core.Violation {
	return nil
}

// RequiresSSA reports that type information suffices.
func (r *ParallelTestMutatesPackageGlobalRule) RequiresSSA() bool { return false }

type globalWriterKey struct{}
type resolvedTestKey struct{}

type resolvedTest struct {
	file *ast.File
	err  error
}

// The project parser skips object resolution. A separate parsed tree gives
// test-local declarations their lexical bindings without changing that tree.
// It goes into the file's own file set, so its positions name the same lines.
func resolvedTestAST(file *core.FileContext) (*ast.File, error) {
	resolved := core.FileShared(file, resolvedTestKey{}, func() resolvedTest {
		parsed, err := parser.ParseFile(file.GoFileSet, file.Path, file.Content, 0)
		if err != nil {
			return resolvedTest{err: fmt.Errorf("resolve the declarations of %s: %w", file.RelPath, err)}
		}
		return resolvedTest{file: parsed}
	})
	return resolved.file, resolved.err
}

// globalWriters indexes the functions and methods that assign a variable of
// their own package scope.
type globalWriters struct {
	// positions holds the declarations of the writers. Declaration positions
	// identify the same function across packages.Load test variants.
	positions map[token.Pos]bool
	// packages maps a directory holding a writer to its typed non-test
	// package: untyped test files of the directory resolve names in its scope.
	packages map[string]*types.Package
}

func packageGlobalWriters(project *core.GoProjectContext) (globalWriters, error) {
	return core.Shared(project, globalWriterKey{}, func() (globalWriters, error) {
		writers := globalWriters{positions: make(map[token.Pos]bool), packages: make(map[string]*types.Package)}
		for _, pkg := range project.Packages {
			if pkg == nil || pkg.Package == nil || pkg.Package.TypesInfo == nil || pkg.Package.Types == nil {
				continue
			}
			for _, file := range pkg.Package.Syntax {
				if !indexGlobalWriters(file, pkg.Package.TypesInfo, pkg.Package.Types, writers.positions) {
					continue
				}
				dir := filepath.Dir(project.FileSet.Position(file.Pos()).Filename)
				// A test variant (P [P.test], P_test) does not replace the package itself.
				if _, seen := writers.packages[dir]; !seen || pkg.Package.ID == pkg.Package.PkgPath {
					writers.packages[dir] = pkg.Package.Types
				}
			}
		}
		return writers, nil
	})
}

// indexGlobalWriters records the functions of file that assign a variable of
// the package scope of pkg in their own body and reports whether it found one.
// Assignments inside function literals (sync.Once.Do, a deferred closure) are
// left out. A range clause assigns its key and value; with := they are new
// variables, which info.Uses does not hold.
func indexGlobalWriters(file *ast.File, info *types.Info, pkg *types.Package, positions map[token.Pos]bool) bool {
	found := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			var lhs []ast.Expr
			switch x := n.(type) {
			case *ast.AssignStmt:
				lhs = x.Lhs
			case *ast.IncDecStmt:
				lhs = []ast.Expr{x.X}
			case *ast.RangeStmt:
				lhs = []ast.Expr{x.Key, x.Value}
			}
			for _, x := range lhs {
				id, ok := ast.Unparen(x).(*ast.Ident)
				if !ok {
					continue
				}
				if v, ok := info.Uses[id].(*types.Var); ok && v.Pkg() == pkg && v.Parent() == pkg.Scope() {
					positions[fn.Name.Pos()] = true
					found = true
				}
			}
			return true
		})
	}
	return found
}

// calledFunc is the function expression of call without an explicit
// instantiation: SetT[int](1) and SetT[int, string](1) call SetT.
func calledFunc(call *ast.CallExpr) ast.Expr {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.IndexExpr:
		return ast.Unparen(fun.X)
	case *ast.IndexListExpr:
		return ast.Unparen(fun.X)
	default:
		return fun
	}
}

func writerCall(call *ast.CallExpr, info *types.Info, writers globalWriters, file *core.FileContext, tree *ast.File) bool {
	if info == nil {
		return untypedWriterCall(call, writers, file, tree)
	}
	var id *ast.Ident
	switch f := calledFunc(call).(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	}
	if id == nil {
		return false
	}
	fn, _ := info.Uses[id].(*types.Func)
	return ownWriter(fn, writers, file)
}

// ownWriter reports whether fn is a global writer declared in the directory
// of the test file. An external test may call its corresponding package;
// other packages are not its state, also when the test reaches their methods
// through a type of its own package (an embedded field, an alias, a result).
func ownWriter(fn *types.Func, writers globalWriters, file *core.FileContext) bool {
	if fn == nil || !writers.positions[fn.Pos()] {
		return false
	}
	return filepath.Dir(file.Path) == filepath.Dir(file.GoFileSet.Position(fn.Pos()).Filename)
}

// untypedTest resolves names of a test file the shared loader leaves without
// types against the typed scope of the package under test. tree is the file
// parsed with object resolution, so a test-local declaration has an Obj.
type untypedTest struct {
	pkg  *types.Package
	tree *ast.File
}

// untypedResolveDepth bounds the chain of local declarations followed to a type.
const untypedResolveDepth = 8

// Test files are parsed without types by the shared loader. Resolve only
// unshadowed package functions, qualified calls through imports of the
// package under test, and methods on receivers whose type the file spells.
func untypedWriterCall(call *ast.CallExpr, writers globalWriters, file *core.FileContext, tree *ast.File) bool {
	pkg := writers.packages[filepath.Dir(file.Path)]
	if pkg == nil {
		return false
	}
	test := untypedTest{pkg: pkg, tree: tree}
	var fn *types.Func
	switch fun := calledFunc(call).(type) {
	case *ast.Ident:
		fn, _ = test.packageObject(fun).(*types.Func)
	case *ast.SelectorExpr:
		if test.importsPackage(fun.X) {
			fn, _ = pkg.Scope().Lookup(fun.Sel.Name).(*types.Func)
			break
		}
		recv := test.exprType(fun.X, untypedResolveDepth)
		if recv == nil {
			return false
		}
		obj, _, _ := types.LookupFieldOrMethod(recv, true, pkg, fun.Sel.Name)
		fn, _ = obj.(*types.Func)
	}
	return ownWriter(fn, writers, file)
}

// packageObject is the package-scope object an unqualified identifier names:
// only in the package itself (not its _test package), and only when no
// declaration of the file binds the name.
func (u untypedTest) packageObject(id *ast.Ident) types.Object {
	if id.Obj != nil || u.tree.Name.Name != u.pkg.Name() {
		return nil
	}
	return u.pkg.Scope().Lookup(id.Name)
}

// importsPackage reports whether x is an unshadowed import name of the package under test.
func (u untypedTest) importsPackage(x ast.Expr) bool {
	id, ok := x.(*ast.Ident)
	if !ok || id.Obj != nil {
		return false
	}
	for _, imp := range u.tree.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != u.pkg.Path() {
			continue
		}
		name := u.pkg.Name()
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if id.Name == name {
			return true
		}
	}
	return false
}

// qualifiedObject is the object of the package under test that x names,
// unqualified in the package itself or qualified through its import.
func (u untypedTest) qualifiedObject(x ast.Expr) types.Object {
	switch x := x.(type) {
	case *ast.Ident:
		return u.packageObject(x)
	case *ast.SelectorExpr:
		if u.importsPackage(x.X) {
			return u.pkg.Scope().Lookup(x.Sel.Name)
		}
	}
	return nil
}

// typeOf is the type a type expression of the file spells, when it is a type
// of the package under test or a pointer to one.
func (u untypedTest) typeOf(x ast.Expr) types.Type {
	switch x := ast.Unparen(x).(type) {
	case *ast.StarExpr:
		if elem := u.typeOf(x.X); elem != nil {
			return types.NewPointer(elem)
		}
		return nil
	case *ast.Ident, *ast.SelectorExpr:
		if name, ok := u.qualifiedObject(x).(*types.TypeName); ok {
			return name.Type()
		}
	}
	return nil
}

// exprType is the type of a value expression of the file when it follows from
// the file's own declarations and the typed scope of the package under test;
// nil when it does not.
func (u untypedTest) exprType(x ast.Expr, depth int) types.Type {
	if depth == 0 {
		return nil
	}
	switch x := ast.Unparen(x).(type) {
	case *ast.CompositeLit:
		return u.typeOf(x.Type)
	case *ast.UnaryExpr:
		if elem := u.exprType(x.X, depth-1); x.Op == token.AND && elem != nil {
			return types.NewPointer(elem)
		}
	case *ast.StarExpr:
		if ptr, ok := u.exprType(x.X, depth-1).(*types.Pointer); ok {
			return ptr.Elem()
		}
	case *ast.CallExpr:
		return u.callType(x, 0)
	case *ast.SelectorExpr:
		if v, ok := u.qualifiedObject(x).(*types.Var); ok {
			return v.Type()
		}
	case *ast.Ident:
		if x.Obj == nil {
			if v, ok := u.packageObject(x).(*types.Var); ok {
				return v.Type()
			}
			return nil
		}
		return u.declaredType(x, depth-1)
	}
	return nil
}

// callType is the type of result index of a call: new(T), a conversion to a
// package type, or a function of the package under test, also instantiated
// explicitly (MakeG[int]()).
func (u untypedTest) callType(call *ast.CallExpr, index int) types.Type {
	if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "new" && id.Obj == nil && len(call.Args) == 1 && index == 0 {
		if elem := u.typeOf(call.Args[0]); elem != nil {
			return types.NewPointer(elem)
		}
		return nil
	}
	if conv := u.typeOf(call.Fun); conv != nil {
		if index == 0 {
			return conv
		}
		return nil
	}
	fn, ok := u.qualifiedObject(calledFunc(call)).(*types.Func)
	if !ok {
		return nil
	}
	results := fn.Signature().Results()
	if index >= results.Len() {
		return nil
	}
	return results.At(index).Type()
}

// declaredType follows a local identifier to its declaration in the file.
func (u untypedTest) declaredType(id *ast.Ident, depth int) types.Type {
	switch decl := id.Obj.Decl.(type) {
	case *ast.Field:
		return u.typeOf(decl.Type)
	case *ast.ValueSpec:
		if decl.Type != nil {
			return u.typeOf(decl.Type)
		}
		return u.boundType(identIndex(decl.Names, id.Name), decl.Values, depth)
	case *ast.AssignStmt:
		lhs := make([]*ast.Ident, 0, len(decl.Lhs))
		for _, x := range decl.Lhs {
			name, _ := x.(*ast.Ident)
			lhs = append(lhs, name)
		}
		return u.boundType(identIndex(lhs, id.Name), decl.Rhs, depth)
	}
	return nil
}

// boundType is the type of the value bound to position index of a
// declaration: its own value, or a result of the single call on the right.
func (u untypedTest) boundType(index int, values []ast.Expr, depth int) types.Type {
	switch {
	case index < 0 || index >= len(values) && len(values) != 1:
		return nil
	case len(values) == 1 && index > 0:
		if call, ok := ast.Unparen(values[0]).(*ast.CallExpr); ok {
			return u.callType(call, index)
		}
		return nil
	}
	return u.exprType(values[index], depth)
}

func identIndex(names []*ast.Ident, name string) int {
	for i, id := range names {
		if id != nil && id.Name == name {
			return i
		}
	}
	return -1
}

// callsGlobalWriter reports whether body, function literals included, calls
// a package-global writer.
func callsGlobalWriter(body *ast.BlockStmt, info *types.Info, writers globalWriters, file *core.FileContext, tree *ast.File) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && writerCall(call, info, writers, file, tree) {
			found = true
			return false
		}
		return true
	})
	return found
}

// subtestBody returns the function literal of param.Run(name, func(t *testing.T) {...}).
func subtestBody(call *ast.CallExpr, param string) (*ast.FuncLit, string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Run" || len(call.Args) != 2 {
		return nil, "", false
	}
	recv, ok := sel.X.(*ast.Ident)
	if !ok || recv.Name != param {
		return nil, "", false
	}
	lit, ok := call.Args[1].(*ast.FuncLit)
	if !ok || lit.Type.Params == nil || len(lit.Type.Params.List) != 1 || len(lit.Type.Params.List[0].Names) != 1 {
		return nil, "", false
	}
	return lit, lit.Type.Params.List[0].Names[0].Name, true
}

// AnalyzeGoProject reports calls of package-global writers from parallel tests.
func (r *ParallelTestMutatesPackageGlobalRule) AnalyzeGoProject(project *core.GoProjectContext) ([]*core.Violation, error) {
	writers, err := packageGlobalWriters(project)
	if err != nil {
		return nil, err
	}
	var parseErr error
	found, err := rules.AnalyzeGoRunFiles(project, r.Name(), func(file *core.FileContext, info *types.Info) []*core.Violation {
		if !file.IsTestFile() {
			return nil
		}
		tree := file.GoAST
		if info == nil {
			if writers.packages[filepath.Dir(file.Path)] == nil {
				return nil
			}
			resolved, err := resolvedTestAST(file)
			if err != nil {
				parseErr = errors.Join(parseErr, err)
				return nil
			}
			tree = resolved
		}
		var violations []*core.Violation
		// scan walks a test or subtest body. Function literals other than
		// subtests (t.Cleanup, go func, a local closure) run as part of the
		// body and share its parallelism; a subtest inherits it and may add
		// its own t.Parallel().
		var scan func(*ast.BlockStmt, string, bool)
		scan = func(body *ast.BlockStmt, param string, inherited bool) {
			parallel := inherited
			ast.Inspect(body, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				if s, ok := n.(*ast.ExprStmt); ok && firstStatementIsParallel(s, param) {
					parallel = true
				}
				return true
			})
			subtests := make(map[*ast.FuncLit]bool)
			ast.Inspect(body, func(n ast.Node) bool {
				if lit, ok := n.(*ast.FuncLit); ok && subtests[lit] {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if parallel && writerCall(call, info, writers, file, tree) {
					line := file.LineFor(call)
					if !file.IsSuppressed(line, r.Name()) {
						v := r.CreateViolation(file.RelPath, line, "Parallel test calls a function that changes package global state")
						v.WithCode(strings.TrimSpace(file.GetLine(line)))
						v.WithSuggestion("Run the test sequentially or give it isolated state")
						violations = append(violations, v)
					}
				}
				if lit, sub, ok := subtestBody(call, param); ok {
					subtests[lit] = true
					scan(lit.Body, sub, parallel)
				}
				return true
			})
		}
		imports := testingImportNames(tree)
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || goTestFuncKind(fn, imports) != goTestCase || len(fn.Type.Params.List[0].Names) != 1 {
				continue
			}
			scan(fn.Body, fn.Type.Params.List[0].Names[0].Name, false)
		}
		return violations
	})
	return found, errors.Join(err, parseErr)
}
