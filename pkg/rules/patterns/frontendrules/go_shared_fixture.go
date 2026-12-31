package frontendrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// sharedFixtureRule adds the Go tests to the TypeScript ones: there the shared
// value is a variable of the package.
type sharedFixtureRule struct{ *tsRule }

// AnalyzeFile checks one test file.
func (r sharedFixtureRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.IsGoFile() {
		return r.tsRule.AnalyzeFile(ctx)
	}
	if !strings.HasSuffix(ctx.RelPath, "_test.go") || !ctx.HasGoAST() {
		return nil
	}
	return r.goFixtures(ctx)
}

var (
	goMutator  = regexp.MustCompile(`^(?:Add|Set|Push|Pop|Append|Insert|Put|Store|Delete|Remove|Enqueue|Dequeue|Register)$`)
	goRestorer = regexp.MustCompile(`^(?:Reset|Clear|Truncate|Restore)`)
	goAsserter = regexp.MustCompile(`^(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)$`)
	// goSetsUp is a function that may put the variable back when its body is not
	// in this file.
	goSetsUp = regexp.MustCompile(`(?i)^(?:reset|clear|restore|setup|fresh|clean|init|prepare)`)
)

// goFixtures reports a package variable of a test file that one test changes
// and another asserts on. Subtests of one test are written to run in order.
func (r sharedFixtureRule) goFixtures(ctx *core.FileContext) []*core.Violation {
	var tests []*ast.FuncDecl
	functions := make(map[string]*ast.FuncDecl)
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Recv != nil {
			continue
		}
		if strings.HasPrefix(fn.Name.Name, "Test") && fn.Name.Name != "TestMain" {
			tests = append(tests, fn)
		} else {
			functions[fn.Name.Name] = fn
		}
	}
	if len(tests) < 2 {
		return nil
	}
	assertions := assertionPackages(ctx.GoAST)
	var out []*core.Violation
	for _, variable := range packageVariables(ctx.GoAST) {
		fixture := goFixture{name: variable.Name, functions: functions, assertions: assertions}
		changer, reader := fixture.changerAndReader(tests)
		if changer == nil || reader == nil {
			continue
		}
		out = patternkit.JsReport(out, r.BaseRule, ctx, ctx.LineFor(variable),
			fixture.name+" is created once for all tests: "+changer.Name.Name+" on line "+strconv.Itoa(ctx.LineFor(changer))+" changes it, and "+reader.Name.Name+" on line "+strconv.Itoa(ctx.LineFor(reader))+" asserts on it — the result depends on their order",
			"Create "+fixture.name+" inside each test")
	}
	return out
}

// assertionPackages returns the names under which the file imports packages
// named assert, require or must: testify and its kin.
func assertionPackages(file *ast.File) map[string]bool {
	names := make(map[string]bool)
	for _, spec := range file.Imports {
		imported, ok := helpers.StringLiteral(spec.Path)
		if !ok {
			continue
		}
		name := path.Base(imported)
		if name != "assert" && name != "require" && name != "must" {
			continue
		}
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = true
	}
	return names
}

func packageVariables(file *ast.File) []*ast.Ident {
	var names []*ast.Ident
	for _, decl := range file.Decls {
		general, ok := decl.(*ast.GenDecl)
		if !ok || general.Tok != token.VAR {
			continue
		}
		for _, spec := range general.Specs {
			if value, ok := spec.(*ast.ValueSpec); ok {
				names = append(names, value.Names...)
			}
		}
	}
	return names
}

// goFixture is a package variable of a test file.
type goFixture struct {
	name       string
	functions  map[string]*ast.FuncDecl // those of the file that are not tests
	assertions map[string]bool          // the names of the imported assertion packages
}

// goFixtureUse is what a test does with the variable. A part is a field or an
// element with a constant key; the empty one is the whole value.
type goFixtureUse struct {
	changed, read []string
	restored      bool
}

func (x goFixture) changerAndReader(tests []*ast.FuncDecl) (changer, reader *ast.FuncDecl) {
	uses := make([]goFixtureUse, len(tests))
	for i, test := range tests {
		if !namesIdent(test.Body, x.name) || declaresIdent(test, x.name) {
			continue
		}
		if uses[i] = x.use(test); uses[i].restored {
			return nil, nil
		}
	}
	for i, use := range uses {
		for _, part := range use.changed {
			if j := slices.IndexFunc(uses, func(other goFixtureUse) bool { return len(other.changed) == 0 && other.sees(part) }); j >= 0 {
				return tests[i], tests[j]
			}
		}
	}
	return nil, nil
}

// sees reports an assertion that depends on the part: on it, or on the value
// as a whole.
func (u goFixtureUse) sees(part string) bool {
	return slices.ContainsFunc(u.read, func(read string) bool { return read == "" || part == "" || read == part })
}

func (x goFixture) use(test *ast.FuncDecl) goFixtureUse {
	reader := goFixtureReader{goFixture: x, assigned: make(map[string]bool)}
	ast.Inspect(test.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.DeferStmt:
			reader.restored = reader.restored || namesIdent(node, x.name)
		case *ast.AssignStmt:
			reader.assignment(node)
		case *ast.IncDecStmt:
			reader.change(node.X)
		case *ast.ExprStmt:
			if call, ok := node.X.(*ast.CallExpr); ok && x.mutates(call) {
				reader.changed = append(reader.changed, "")
			}
		case *ast.IfStmt:
			reader.condition(node)
		case *ast.CallExpr:
			reader.restored = reader.restored || x.restores(node, reader.changed)
			if x.asserts(node) {
				for _, argument := range node.Args {
					reader.read = append(reader.read, x.parts(argument)...)
				}
			}
		}
		return true
	})
	return reader.goFixtureUse
}

// goFixtureReader collects what one test does with the variable.
type goFixtureReader struct {
	goFixture
	goFixtureUse
	assigned map[string]bool // the places given a value, as written
}

func (r *goFixtureReader) change(target ast.Expr) {
	part, ok := r.part(target)
	if !ok {
		return
	}
	written := types.ExprString(target)
	r.restored = r.restored || r.assigned[written] // cfg.Limit = 5; ...; cfg.Limit = old
	r.assigned[written] = true
	r.changed = append(r.changed, part)
}

func (r *goFixtureReader) assignment(assign *ast.AssignStmt) {
	for i, target := range assign.Lhs {
		switch {
		case !isIdent(target, r.name):
			r.change(target)
		case i < len(assign.Rhs) && appendsTo(assign.Rhs[i], r.name):
			r.changed = append(r.changed, "")
		default:
			r.restored = true
		}
	}
}

// condition reads if cart.Len() != 0 { t.Fatal(...) }.
func (r *goFixtureReader) condition(branch *ast.IfStmt) {
	if !helpers.ContainsNode(branch.Body, func(call *ast.CallExpr) bool { return goAsserter.MatchString(helpers.CalleeName(call)) }) {
		return
	}
	if branch.Init != nil {
		r.read = append(r.read, r.parts(branch.Init)...)
	}
	r.read = append(r.read, r.parts(branch.Cond)...)
}

// asserts reports a call of an assertion package: require.Equal(t, 1, got).
func (x goFixture) asserts(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	name, ok := selector.X.(*ast.Ident)
	return ok && x.assertions[name.Name]
}

// mutates reports cart.Add(item) as a statement of its own, and clear or
// delete of a map.
func (x goFixture) mutates(call *ast.CallExpr) bool {
	if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "delete" && len(call.Args) == 2 {
		return isIdent(call.Args[0], x.name)
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	return ok && goMutator.MatchString(selector.Sel.Name) && isIdent(selector.X, x.name)
}

// restores reports a call that puts the variable back: its own Reset, a cleanup
// that names it, delete after a change, a function of the file that assigns it
// or one of another file named as a set-up.
func (x goFixture) restores(call *ast.CallExpr, changed []string) bool {
	switch callee := call.Fun.(type) {
	case *ast.Ident:
		if fn, ok := x.functions[callee.Name]; ok {
			return helpers.ContainsNode(fn.Body, func(assign *ast.AssignStmt) bool {
				return assign.Tok == token.ASSIGN && slices.ContainsFunc(assign.Lhs, func(target ast.Expr) bool {
					_, ok := x.part(target)
					return ok || isIdent(target, x.name)
				})
			}) || helpers.ContainsNode(fn.Body, func(inner *ast.CallExpr) bool { return x.clears(inner) })
		}
		return goSetsUp.MatchString(callee.Name) || x.clears(call) ||
			callee.Name == "delete" && len(changed) > 0 && len(call.Args) == 2 && isIdent(call.Args[0], x.name)
	case *ast.SelectorExpr:
		return x.clears(call) || callee.Sel.Name == "Cleanup" && slices.ContainsFunc(call.Args, func(argument ast.Expr) bool { return namesIdent(argument, x.name) })
	}
	return false
}

func (x goFixture) clears(call *ast.CallExpr) bool {
	if isIdentCall(call, "clear") {
		return len(call.Args) == 1 && isIdent(call.Args[0], x.name)
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	return ok && goRestorer.MatchString(selector.Sel.Name) && isIdent(selector.X, x.name)
}

// part returns the first step from the variable to the place an expression
// names: .Limit of cfg.Limit.Max, ["a"] of prices["a"].
func (x goFixture) part(expr ast.Expr) (string, bool) {
	part := ""
	for {
		switch node := expr.(type) {
		case *ast.ParenExpr:
			expr = node.X
		case *ast.StarExpr:
			expr = node.X
		case *ast.SelectorExpr:
			part, expr = "."+node.Sel.Name, node.X
		case *ast.IndexExpr:
			part, expr = "[]", node.X
			if key, ok := node.Index.(*ast.BasicLit); ok {
				part = "[" + key.Value + "]"
			}
		case *ast.Ident:
			return part, node.Name == x.name && part != ""
		default:
			return "", false
		}
	}
}

// parts returns the parts of the variable an expression reads; a call of its
// method reads the whole.
func (x goFixture) parts(root ast.Node) []string {
	var parts []string
	ast.Inspect(root, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr:
			if selector, ok := node.Fun.(*ast.SelectorExpr); ok && isIdent(selector.X, x.name) {
				parts = append(parts, "")
			}
		case *ast.SelectorExpr:
			if part, ok := x.part(node); ok {
				parts = append(parts, part)
				return false
			}
		case *ast.IndexExpr:
			if part, ok := x.part(node); ok {
				parts = append(parts, part)
				return false
			}
		case *ast.Ident:
			if node.Name == x.name {
				parts = append(parts, "")
			}
		case *ast.KeyValueExpr:
			parts = append(parts, x.parts(node.Value)...)
			return false
		}
		return true
	})
	return parts
}

func isIdent(expr ast.Expr, name string) bool {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && id.Name == name
}

func isIdentCall(call *ast.CallExpr, name string) bool { return isIdent(call.Fun, name) }

func appendsTo(expr ast.Expr, name string) bool {
	call, ok := expr.(*ast.CallExpr)
	return ok && isIdentCall(call, "append") && len(call.Args) > 0 && isIdent(call.Args[0], name)
}

func namesIdent(root ast.Node, name string) bool {
	return helpers.ContainsNode(root, func(id *ast.Ident) bool { return id.Name == name })
}

// declaresIdent reports a function with a variable or a parameter of its own of
// that name.
func declaresIdent(fn *ast.FuncDecl, name string) bool {
	return helpers.ContainsNode(fn, func(assign *ast.AssignStmt) bool {
		return assign.Tok == token.DEFINE && slices.ContainsFunc(assign.Lhs, func(left ast.Expr) bool { return isIdent(left, name) })
	}) || helpers.ContainsNode(fn, func(field *ast.Field) bool {
		return slices.ContainsFunc(field.Names, func(id *ast.Ident) bool { return id.Name == name })
	}) || helpers.ContainsNode(fn, func(spec *ast.ValueSpec) bool {
		return slices.ContainsFunc(spec.Names, func(id *ast.Ident) bool { return id.Name == name })
	}) || helpers.ContainsNode(fn, func(loop *ast.RangeStmt) bool {
		return loop.Tok == token.DEFINE && (loop.Key != nil && isIdent(loop.Key, name) || loop.Value != nil && isIdent(loop.Value, name))
	})
}
