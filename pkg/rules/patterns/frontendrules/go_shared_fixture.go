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
func (r *sharedFixtureRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !ctx.IsGoFile() {
		return r.tsRule.AnalyzeFile(ctx)
	}
	if !strings.HasSuffix(ctx.RelPath, "_test.go") || !ctx.HasGoAST() {
		return nil
	}
	return r.goFixtures(ctx)
}

var (
	goMutator  = regexp.MustCompile(`^(?:Add|Set|Push|Pop|Append|Insert|Put|Store|Delete|Remove|Enqueue|Dequeue|Register)(?:[A-Z]\w*)?$`)
	goRestorer = regexp.MustCompile(`^(?:Reset|Clear|Truncate|Restore)`)
	goAsserter = regexp.MustCompile(`^(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)$`)
	// goSetsUp is a function or a method that puts things back by its name.
	goSetsUp = regexp.MustCompile(`(?i)^(?:reset|clear|restore|setup|fresh|clean|init|prepare|begin|start|truncate|wipe|flush)`)
	// goSetsUpMethod is the same for env.begin(): a method of a server that
	// starts, or t.Cleanup, says nothing of the variable.
	goSetsUpMethod = regexp.MustCompile(`^(?:(?i:reset|clear|restore|setup|fresh|clean|init|initialize|prepare|begin|truncate|wipe|flush))(?:[A-Z_]\w*)?$`)
	// goContents is a method without arguments that answers from what the value
	// holds: cart.Len(), srv.Routes(). srv.Ping() and srv.Version() do not.
	goContents = regexp.MustCompile(`^(?i:len|length|count|size|num|total|sum|empty|isempty|all|list|value|load|get|current|state|balance|first|last|front|back|peek|top|pop|next|snapshot|string|dump)(?:[A-Z_]\w*)?$|[^su]s$`)
)

// goFixtures reports a package variable of a test file that one test changes
// and another asserts on. Subtests of one test are written to run in order.
func (r *sharedFixtureRule) goFixtures(ctx *core.FileContext) []*core.Violation {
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
	assertions, packages := assertionPackages(ctx.GoAST), importedNames(ctx.GoAST)
	var out []*core.Violation
	for _, variable := range packageVariables(ctx.GoAST) {
		fixture := goFixture{name: variable.Name, functions: functions, assertions: assertions, packages: packages}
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

// importedNames returns the names of the packages the file imports.
func importedNames(file *ast.File) map[string]bool {
	names := make(map[string]bool)
	for _, spec := range file.Imports {
		if spec.Name != nil {
			names[spec.Name.Name] = true
		} else if imported, ok := helpers.StringLiteral(spec.Path); ok {
			names[path.Base(imported)] = true
		}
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
	packages   map[string]bool          // the names of all imported packages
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
	return slices.ContainsFunc(u.read, func(read string) bool { return read == "" || part == "" || read == part && read != "[]" })
}

func (x goFixture) use(test *ast.FuncDecl) goFixtureUse {
	reader := goFixtureReader{goFixture: x, test: test, assigned: make(map[string]bool), held: make(map[string][]string)}
	ast.Inspect(test.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.DeferStmt:
			reader.restored = reader.restored || namesIdent(node, x.name)
		case *ast.AssignStmt:
			reader.assignment(node)
		case *ast.IncDecStmt:
			reader.change(node.X)
		case *ast.ExprStmt:
			reader.mutation(node.X)
		case *ast.IfStmt:
			reader.condition(node)
		case *ast.CallExpr:
			reader.restored = reader.restored || reader.restores(node)
			reader.assertion(node)
		}
		return true
	})
	return reader.goFixtureUse
}

// goFixtureReader collects what one test does with the variable.
type goFixtureReader struct {
	goFixture
	goFixtureUse
	test     *ast.FuncDecl
	assigned map[string]bool     // the places given a value, as written
	held     map[string][]string // the parts a variable of the test was read from
}

// mutation reads cart.Add(item) whose result is dropped or is an error: the
// same method of a value, a time or a decimal, gives a new one.
func (r *goFixtureReader) mutation(expr ast.Expr) {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return
	}
	if part, ok := r.mutates(call); ok {
		r.changed = append(r.changed, part)
	}
}

// assertion reads the arguments of require.Equal(t, 1, cart.Len()).
func (r *goFixtureReader) assertion(call *ast.CallExpr) {
	name, ok := r.asserts(call)
	if !ok || strings.HasPrefix(name, "NotNil") {
		return
	}
	for _, argument := range call.Args {
		if strings.HasPrefix(name, "NoError") {
			r.mutation(argument)
		}
		r.read = append(r.read, r.readParts(argument)...)
	}
}

// readParts returns the parts an expression reads, also through the variables
// of the test.
func (r *goFixtureReader) readParts(root ast.Node) []string {
	parts := r.parts(root)
	ast.Inspect(root, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok {
			parts = append(parts, r.held[id.Name]...)
		}
		return true
	})
	return parts
}

func (r *goFixtureReader) change(target ast.Expr) {
	part, ok := r.part(target)
	if isIdent(target, r.name) { // calls++
		r.changed = append(r.changed, "")
	}
	if !ok {
		return
	}
	written := types.ExprString(target)
	r.restored = r.restored || r.assigned[written] // cfg.Limit = 5; ...; cfg.Limit = old
	r.assigned[written] = true
	r.changed = append(r.changed, part)
}

func (r *goFixtureReader) assignment(assign *ast.AssignStmt) {
	if len(assign.Lhs) == 1 && (isIdent(assign.Lhs[0], "err") || isIdent(assign.Lhs[0], "_")) {
		r.mutation(assign.Rhs[0])
	} else if assign.Tok == token.DEFINE {
		for i, target := range assign.Lhs {
			if id, ok := target.(*ast.Ident); ok && id.Name != "err" { // an error says how the call went
				r.held[id.Name] = r.parts(assign.Rhs[min(i, len(assign.Rhs)-1)])
			}
		}
	}
	for i, target := range assign.Lhs {
		if star, ok := target.(*ast.StarExpr); ok {
			target = star.X // *cart = Cart{}
		}
		switch {
		case !isIdent(target, r.name):
			r.change(target)
		case assign.Tok != token.ASSIGN || i < len(assign.Rhs) && appendsTo(assign.Rhs[i], r.name):
			r.changed = append(r.changed, "")
		default:
			r.restored = true
		}
	}
}

// condition reads if cart.Len() != 0 { t.Fatal(...) }.
func (r *goFixtureReader) condition(branch *ast.IfStmt) {
	if asksForNil(branch.Cond, r.name) || !helpers.ContainsNode(branch.Body, func(call *ast.CallExpr) bool { return goAsserter.MatchString(helpers.CalleeName(call)) }) {
		return
	}
	if branch.Init != nil {
		if assign, ok := branch.Init.(*ast.AssignStmt); ok {
			r.assignment(assign)
		}
	}
	r.read = append(r.read, r.readParts(branch.Cond)...)
}

// asksForNil reports if cart == nil: it says nothing of what cart holds.
func asksForNil(cond ast.Expr, name string) bool {
	binary, ok := cond.(*ast.BinaryExpr)
	return ok && (isIdent(binary.X, name) && isIdent(binary.Y, "nil") || isIdent(binary.Y, name) && isIdent(binary.X, "nil"))
}

// asserts returns the function of an assertion package that is called:
// require.Equal(t, 1, got).
func (x goFixture) asserts(call *ast.CallExpr) (string, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	name, ok := selector.X.(*ast.Ident)
	return selector.Sel.Name, ok && x.assertions[name.Name]
}

// mutates returns the part that cart.Add(item) or delete(prices, key) changes.
func (x goFixture) mutates(call *ast.CallExpr) (string, bool) {
	if isIdentCall(call, "delete") && len(call.Args) == 2 {
		return keyPart(call.Args[1]), isIdent(call.Args[0], x.name)
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !goMutator.MatchString(selector.Sel.Name) || !isIdent(selector.X, x.name) {
		return "", false
	}
	if len(call.Args) == 0 {
		return "", true
	}
	return keyPart(call.Args[0]), true
}

// keyPart is the element under a key: two constant keys that differ are two
// elements, and what a computed one names is not known.
func keyPart(key ast.Expr) string {
	if literal, ok := key.(*ast.BasicLit); ok {
		return "[" + literal.Value + "]"
	}
	return "[]"
}

// restores reports a call that puts the variable back: its own Reset, a cleanup
// that names it, delete after a change, a set-up by its name, a function of the
// file that gives it a value, itself or through another, or a function of another
// file that gets the test and may do the same.
func (r *goFixtureReader) restores(call *ast.CallExpr) bool {
	if r.clears(call) {
		return true
	}
	switch callee := call.Fun.(type) {
	case *ast.Ident:
		if goSetsUp.MatchString(callee.Name) || callee.Name == "delete" && len(r.changed) > 0 && len(call.Args) == 2 && isIdent(call.Args[0], r.name) {
			return true
		}
		if r.functions[callee.Name] != nil {
			return r.setsUp(call, make(map[string]bool))
		}
		return slices.ContainsFunc(call.Args, func(argument ast.Expr) bool { return isIdent(argument, "t") })
	case *ast.SelectorExpr:
		if callee.Sel.Name == "Cleanup" {
			return slices.ContainsFunc(call.Args, func(argument ast.Expr) bool { return namesIdent(argument, r.name) })
		}
		owner, ok := callee.X.(*ast.Ident) // a value of the package: a buffer of the test and strings.Clean are not
		return ok && goSetsUpMethod.MatchString(callee.Sel.Name) && !r.packages[owner.Name] && !declaresIdent(r.test, owner.Name)
	}
	return false
}

// setsUp reports a call of a function of the file that gives the variable a new
// value, under its own name or under that of the parameter it is passed as.
func (x goFixture) setsUp(call *ast.CallExpr, seen map[string]bool) bool {
	callee, ok := call.Fun.(*ast.Ident)
	if !ok || x.functions[callee.Name] == nil {
		return x.clears(call)
	}
	fn := x.functions[callee.Name]
	inside := x
	if i := slices.IndexFunc(call.Args, func(argument ast.Expr) bool { return isIdent(argument, x.name) }); i >= 0 {
		inside.name = goParameter(fn, i)
	}
	if key := callee.Name + " " + inside.name; seen[key] {
		return false
	} else {
		seen[key] = true
	}
	return helpers.ContainsNode(fn.Body, inside.givesValue) ||
		helpers.ContainsNode(fn.Body, func(next *ast.CallExpr) bool { return inside.setsUp(next, seen) })
}

// givesValue reports cart = NewCart() and cart.items = nil, not a value made of
// the one before: cart.items = append(cart.items, item).
func (x goFixture) givesValue(assign *ast.AssignStmt) bool {
	return assign.Tok == token.ASSIGN && slices.ContainsFunc(assign.Lhs, func(target ast.Expr) bool {
		if star, ok := target.(*ast.StarExpr); ok {
			target = star.X
		}
		_, ok := x.part(target)
		return ok || isIdent(target, x.name)
	}) && !slices.ContainsFunc(assign.Rhs, func(value ast.Expr) bool { return namesIdent(value, x.name) && !emptied(value) })
}

// emptied reports items[:0].
func emptied(value ast.Expr) bool {
	slice, ok := value.(*ast.SliceExpr)
	if !ok {
		return false
	}
	high, ok := slice.High.(*ast.BasicLit)
	return ok && high.Value == "0"
}

// goParameter returns the name of the i-th parameter; the last one of a
// variadic function stands for the rest.
func goParameter(fn *ast.FuncDecl, i int) string {
	name := ""
	for _, field := range fn.Type.Params.List {
		for _, id := range field.Names {
			if name = id.Name; i == 0 {
				return name
			}
			i--
		}
	}
	return name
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
			part, expr = keyPart(node.Index), node.X
		case *ast.Ident:
			return part, node.Name == x.name && part != ""
		default:
			return "", false
		}
	}
}

// parts returns the parts of the variable an expression reads. A method reads
// the whole, cart.Len(), or the element it is given the key of: cache.Get("a").
func (x goFixture) parts(root ast.Node) []string {
	var parts []string
	ast.Inspect(root, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.CallExpr:
			selector, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || !isIdent(selector.X, x.name) {
				return true
			}
			if len(node.Args) == 0 {
				if goContents.MatchString(selector.Sel.Name) {
					parts = append(parts, "")
				}
				return false
			}
			parts = append(parts, keyPart(node.Args[0]))
			for _, argument := range node.Args {
				parts = append(parts, x.parts(argument)...)
			}
			return false
		case *ast.SelectorExpr:
			if part, ok := x.part(node); ok {
				parts = append(parts, part)
			} else {
				parts = append(parts, x.parts(node.X)...) // got.cart is a field of another value
			}
			return false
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
