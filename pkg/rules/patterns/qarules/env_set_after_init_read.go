package qarules

import (
	"go/ast"
	"go/token"
	"iter"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

func init() {
	rules.Register(NewEnvSetAfterInitReadRule())
}

// EnvSetAfterInitReadRule detects a test that sets an environment variable the
// package read when it was initialized:
//
//	var bucket = os.Getenv("UPLOAD_BUCKET")
//
//	func TestUpload(t *testing.T) {
//		t.Setenv("UPLOAD_BUCKET", "test-bucket") // bucket holds the old value
//
// The value is captured before the first test runs, so the test works with
// whatever the machine has and passes or fails for a reason of its own. Not
// reported: a variable any production code also names in a function (it may be
// read again), a test that starts a process, itself or through a function of
// its directory, since the process inherits the variable, and one that assigns the package variable itself.
type EnvSetAfterInitReadRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
}

// NewEnvSetAfterInitReadRule creates the rule
func NewEnvSetAfterInitReadRule() *EnvSetAfterInitReadRule {
	return &EnvSetAfterInitReadRule{BaseRule: rules.NewBaseRule(
		"env-set-after-init-read",
		"patterns",
		"Detects a test that sets an environment variable its package has already read at initialization — the test runs with the old value",
		core.SeverityHigh,
	)}
}

// AnalyzeFile is a no-op: the read and the test are in different files.
func (r *EnvSetAfterInitReadRule) AnalyzeFile(_ *core.FileContext) []*core.Violation { return nil }

// RequiresSSA reports that syntax is enough for this rule.
func (r *EnvSetAfterInitReadRule) RequiresSSA() bool { return false }

// envInitRead is a read of an environment variable at initialization.
type envInitRead struct {
	place    string // file:line
	variable string // the package variable it fills; empty in init()
}

// AnalyzeGoProject reports the tests that set a variable after it was read.
func (r *EnvSetAfterInitReadRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	packages := make(map[string]*envPackage)
	var tests []*core.FileContext
	for _, file := range ctx.Files {
		if file == nil || !file.HasGoAST() {
			continue
		}
		dir := filepath.Dir(file.RelPath)
		if packages[dir] == nil {
			packages[dir] = &envPackage{constants: make(map[string]string), readers: make(map[string]int), functions: make(map[string][]*ast.FuncDecl), reads: make(map[string]envInitRead)}
		}
		packages[dir].declare(file)
		if strings.HasSuffix(file.RelPath, "_test.go") {
			tests = append(tests, file)
		}
	}
	named := make(map[string]bool) // variables production code names outside initialization
	for _, file := range ctx.Files {
		if file != nil && file.HasGoAST() && !strings.HasSuffix(file.RelPath, "_test.go") {
			packages[filepath.Dir(file.RelPath)].collect(file, named)
		}
	}
	for _, pkg := range packages {
		pkg.findStarters()
	}
	var violations []*core.Violation
	for _, file := range tests {
		violations = append(violations, r.testFile(file, packages[filepath.Dir(file.RelPath)], named)...)
	}
	return violations, nil
}

func (r *EnvSetAfterInitReadRule) testFile(file *core.FileContext, pkg *envPackage, named map[string]bool) []*core.Violation {
	if len(pkg.reads) == 0 {
		return nil
	}
	var violations []*core.Violation
	for _, decl := range file.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || pkg.startsProcess(fn) {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Setenv" {
				return true
			}
			key, ok := pkg.text(call.Args[0])
			if !ok {
				return true
			}
			read, ok := pkg.reads[key]
			if !ok || named[key] || read.variable != "" && assignsName(fn.Body, read.variable) {
				return true
			}
			line := file.LineFor(call)
			if file.IsSuppressed(line, r.Name()) {
				return true
			}
			violation := r.CreateViolation(file.RelPath, line, "The test sets "+key+", which "+read.place+" read when the package was initialized — the code under test keeps the old value")
			violation.WithCode(strings.TrimSpace(file.GetLine(line)))
			violation.WithSuggestion("Read the variable when it is needed, or pass the value to the code under test")
			violations = append(violations, violation)
			return true
		})
	}
	return violations
}

// envPackage is what the rule knows of the Go files of a directory.
type envPackage struct {
	constants map[string]string          // package-level string constants
	readers   map[string]int             // functions that read the variable their parameter names, with its index
	reads     map[string]envInitRead     // variables read at initialization
	functions map[string][]*ast.FuncDecl // functions and methods, by name
	starters  map[string]bool            // names of those that start a process
}

// findStarters names the functions that start a process, directly or through
// another one.
func (p *envPackage) findStarters() {
	p.starters = make(map[string]bool)
	for grown := true; grown; {
		grown = false
		for name, declared := range p.functions {
			if !p.starters[name] && slices.ContainsFunc(declared, p.startsProcess) {
				p.starters[name], grown = true, true
			}
		}
	}
}

// declare records the constants of a file and its functions that read the
// environment by a name they are given: envOr("KEY", "default").
func (p *envPackage) declare(file *core.FileContext) {
	for name, value := range packageValues(file, token.CONST) {
		if text, ok := helpers.StringLiteral(value); ok {
			p.constants[name] = text
		}
	}
	for _, decl := range file.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		p.functions[fn.Name.Name] = append(p.functions[fn.Name.Name], fn)
		if fn.Recv != nil {
			continue
		}
		index := 0
		for _, field := range fn.Type.Params.List {
			for _, name := range field.Names {
				if readsEnvNamed(fn.Body, name.Name) {
					p.readers[fn.Name.Name] = index
				}
				index++
			}
		}
	}
}

// packageValues yields the values of the const or var declarations of a file,
// each with its name; the name is empty where one call gives several.
func packageValues(file *core.FileContext, kind token.Token) iter.Seq2[string, ast.Expr] {
	return func(yield func(string, ast.Expr) bool) {
		for _, decl := range file.GoAST.Decls {
			general, ok := decl.(*ast.GenDecl)
			if !ok || general.Tok != kind {
				continue
			}
			for _, spec := range general.Specs {
				if value, ok := spec.(*ast.ValueSpec); ok && !yieldValues(value, yield) {
					return
				}
			}
		}
	}
}

func yieldValues(spec *ast.ValueSpec, yield func(string, ast.Expr) bool) bool {
	for i, value := range spec.Values {
		name := ""
		if len(spec.Names) == len(spec.Values) {
			name = spec.Names[i].Name
		}
		if !yield(name, value) {
			return false
		}
	}
	return true
}

// collect records what a production file reads at initialization, and names in
// named every string it has elsewhere: any of them may be read again.
func (p *envPackage) collect(file *core.FileContext, named map[string]bool) {
	atInit := make(map[ast.Node]bool)
	for name, value := range packageValues(file, token.VAR) {
		p.collectInit(file, value, name, atInit)
	}
	for _, decl := range file.GoAST.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "init" && fn.Recv == nil && fn.Body != nil {
			p.collectInit(file, fn.Body, "", atInit)
		}
	}
	for _, decl := range file.GoAST.Decls {
		if general, ok := decl.(*ast.GenDecl); ok && general.Tok == token.CONST {
			continue // counts where the constant is used
		}
		ast.Inspect(decl, func(node ast.Node) bool {
			expr, ok := node.(ast.Expr)
			if !ok || atInit[node] {
				return !atInit[node]
			}
			if literal, ok := expr.(*ast.BasicLit); ok && literal.Kind == token.STRING && strings.HasPrefix(literal.Value, "`") {
				nameWords(literal.Value, named) // a struct tag: env:"KEY"
				return true
			}
			if key, ok := p.text(expr); ok {
				named[key] = true
			}
			return true
		})
	}
}

// nameWords records the words of a text that are written as a variable is.
func nameWords(text string, named map[string]bool) {
	for word := range strings.FieldsFuncSeq(text, func(c rune) bool { return c != '_' && (c < '0' || c > '9') && (c < 'A' || c > 'Z') }) {
		named[word] = true
	}
}

// collectInit records what code that runs at initialization reads, and marks in
// atInit the arguments that name it.
func (p *envPackage) collectInit(file *core.FileContext, root ast.Node, variable string, atInit map[ast.Node]bool) {
	ast.Inspect(root, func(node ast.Node) bool {
		if _, ok := node.(*ast.FuncLit); ok {
			return false // runs when it is called
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		argument := p.envArgument(call)
		if argument == nil {
			return true
		}
		if key, ok := p.text(argument); ok {
			atInit[argument] = true
			if _, found := p.reads[key]; !found {
				p.reads[key] = envInitRead{place: file.RelPath + ":" + strconv.Itoa(file.LineFor(call)), variable: variable}
			}
		}
		return true
	})
}

// text returns the string an expression names: a literal or a constant of the package.
func (p *envPackage) text(expr ast.Expr) (string, bool) {
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
		value, ok := p.constants[id.Name]
		return value, ok
	}
	return helpers.StringLiteral(expr)
}

// envArgument returns the argument that names the variable a call reads.
func (p *envPackage) envArgument(call *ast.CallExpr) ast.Expr {
	if isEnvRead(call) {
		return call.Args[0]
	}
	if id, ok := call.Fun.(*ast.Ident); ok {
		if index, ok := p.readers[id.Name]; ok && index < len(call.Args) {
			return call.Args[index]
		}
	}
	return nil
}

func isEnvRead(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 1 || selector.Sel.Name != "Getenv" && selector.Sel.Name != "LookupEnv" {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && (pkg.Name == "os" || pkg.Name == "syscall")
}

func readsEnvNamed(body ast.Node, parameter string) bool {
	return helpers.ContainsNode(body, func(call *ast.CallExpr) bool {
		if !isEnvRead(call) {
			return false
		}
		id, ok := call.Args[0].(*ast.Ident)
		return ok && id.Name == parameter
	})
}

// startsProcess reports a function that uses os/exec or calls one that does:
// the process it starts reads the environment anew.
func (p *envPackage) startsProcess(fn *ast.FuncDecl) bool {
	body, tests := fn.Body, testingNames(fn)
	return helpers.ContainsNode(body, func(call *ast.CallExpr) bool {
		switch called := call.Fun.(type) {
		case *ast.Ident:
			return p.starters[called.Name]
		case *ast.SelectorExpr:
			receiver, _ := called.X.(*ast.Ident)
			return p.starters[called.Sel.Name] && (receiver == nil || !tests[receiver.Name])
		}
		return false
	}) || helpers.ContainsNode(body, func(selector *ast.SelectorExpr) bool {
		pkg, ok := selector.X.(*ast.Ident)
		return ok && (pkg.Name == "exec" || pkg.Name == "os" && (selector.Sel.Name == "Environ" || selector.Sel.Name == "StartProcess"))
	})
}

// testingNames returns the parameters of a function and of the closures in it
// that package testing gives: t.Run starts no process, though a wrapper of a
// process has a method named Run too.
func testingNames(fn *ast.FuncDecl) map[string]bool {
	names := make(map[string]bool)
	ast.Inspect(fn, func(node ast.Node) bool {
		field, ok := node.(*ast.Field)
		if !ok {
			return true
		}
		typ := field.Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		if selector, ok := typ.(*ast.SelectorExpr); ok {
			if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "testing" {
				for _, name := range field.Names {
					names[name.Name] = true
				}
			}
		}
		return true
	})
	return names
}

func assignsName(body ast.Node, name string) bool {
	return helpers.ContainsNode(body, func(assign *ast.AssignStmt) bool {
		if assign.Tok == token.DEFINE {
			return false
		}
		for _, left := range assign.Lhs {
			switch target := left.(type) {
			case *ast.Ident:
				if target.Name == name {
					return true
				}
			case *ast.SelectorExpr:
				if target.Sel.Name == name {
					return true
				}
			}
		}
		return false
	})
}
