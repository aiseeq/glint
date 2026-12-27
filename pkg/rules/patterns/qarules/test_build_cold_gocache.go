package qarules

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() { rules.Register(NewTestBuildColdGoCacheRule()) }

// TestBuildColdGoCacheRule reports a Go build a test starts after it, or the
// TestMain of its package, replaced HOME with a temporary directory: the build
// cache is under HOME unless GOCACHE or XDG_CACHE_HOME says otherwise, so such
// a build compiles the program and its dependencies from nothing on every run.
//
// Which command gets which environment is not followed. A test package that
// names a build cache anywhere, in its files or in the helpers they call, has
// its author aware of the cache and is left alone.
type TestBuildColdGoCacheRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
}

// NewTestBuildColdGoCacheRule creates the rule.
func NewTestBuildColdGoCacheRule() *TestBuildColdGoCacheRule {
	return &TestBuildColdGoCacheRule{BaseRule: rules.NewBaseRule("test-build-cold-gocache", "patterns", "Detects Go builds in tests with an isolated HOME and no persistent build cache", core.SeverityLow)}
}

// AnalyzeFile reports nothing: the rule follows the calls of a whole project.
func (*TestBuildColdGoCacheRule) AnalyzeFile(*core.FileContext) []*core.Violation { return nil }

// RequiresSSA reports that the rule reads syntax and types alone.
func (*TestBuildColdGoCacheRule) RequiresSSA() bool { return false }

// AnalyzeGoProject follows every test of a directory from its TestMain.
func (r *TestBuildColdGoCacheRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%s: nil Go project context", r.Name())
	}
	decls, err := patternkit.FuncDeclsByObject(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.Name(), err)
	}
	a := &coldAnalysis{calls: newSelfExecAnalysis(ctx, decls), after: map[coldVisit]coldState{}, literals: map[*ast.FuncDecl]map[string]*ast.FuncLit{}}
	index := a.calls.index
	reported := map[token.Pos]*ast.CallExpr{}
	for _, dir := range slices.Sorted(maps.Keys(index.rootsOf)) {
		a.found = map[token.Pos]*ast.CallExpr{}
		clear(a.after)
		a.tests = slices.DeleteFunc(slices.Clone(index.rootsOf[dir]), func(root *selfExecBody) bool { return index.kinds[root] == goTestMain })
		if main := index.mains[dir]; main != nil {
			a.walk(main, main.decl.Body, coldState{})
		} else {
			a.runTests(coldState{})
		}
		if len(a.found) > 0 && !a.namesCache(dir) {
			maps.Copy(reported, a.found)
		}
	}
	var out []*core.Violation
	for _, pos := range slices.Sorted(maps.Keys(reported)) {
		call := reported[pos]
		file, err := ctx.FileForPosition(call.Pos())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.Name(), err)
		}
		if !ctx.IsReportFile(file) {
			continue
		}
		line := file.LineFor(call)
		v := r.CreateViolation(file.RelPath, line, "The test starts a Go build after HOME was replaced and names no build cache — the program and its dependencies are compiled from nothing on every run")
		v.WithCode(file.GetLine(line))
		v.WithSuggestion("Start the test binary itself as the program (a mode in TestMain), or pass the build GOCACHE and GOMODCACHE of the real HOME")
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b *core.Violation) int {
		return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	return out, nil
}

// coldState is what the code before a point may have done, each field on any
// path to the point.
type coldState struct {
	// home holds with HOME replaced by a temporary directory.
	home bool
	// unknown holds after a call the analysis cannot read, which may have named
	// a build cache.
	unknown bool
	// ended holds where no path reaches the point.
	ended bool
}

// coldVisit is a walk of a body.
type coldVisit struct {
	body  *ast.BlockStmt
	state coldState
}

// coldAnalysis reads the tests of one directory at a time.
type coldAnalysis struct {
	calls *selfExecAnalysis
	tests []*selfExecBody
	found map[token.Pos]*ast.CallExpr
	// after holds the state each walked body leaves.
	after map[coldVisit]coldState
	// literals holds, by declaration, the function literals in its variables.
	literals map[*ast.FuncDecl]map[string]*ast.FuncLit
}

func (a *coldAnalysis) runTests(state coldState) {
	for _, test := range a.tests {
		a.walk(test, test.decl.Body, state)
	}
}

// walk reads block, the body of b or of a function literal in it, and returns
// the state it leaves. A recursive call leaves the state as it is.
func (a *coldAnalysis) walk(b *selfExecBody, block *ast.BlockStmt, state coldState) coldState {
	visit := coldVisit{body: block, state: state}
	if after, ok := a.after[visit]; ok {
		return after
	}
	a.after[visit] = state
	f := &coldFlow{a: a, body: b, returned: coldState{ended: true}}
	edges := (&patternkit.FlowWalker[coldState, struct{}]{Rule: f}).Walk(block, state, struct{}{})
	end := f.JoinStates(edges.Next, f.returned)
	a.after[visit] = end
	return end
}

// namesCache reports a build cache named in the test files of a directory or
// in a function they call or pass on, directly or through others.
func (a *coldAnalysis) namesCache(dir string) bool {
	var queue []*selfExecBody
	files := map[*ast.File]bool{}
	for _, b := range a.calls.bodies {
		if b.tests == nil || b.tests.dir != dir {
			continue
		}
		queue = append(queue, b)
		if !files[b.file] && coldNames(b, b.file) {
			return true
		}
		files[b.file] = true
	}
	seen := map[*selfExecBody]bool{}
	for len(queue) > 0 {
		b := queue[0]
		queue = queue[1:]
		if seen[b] {
			continue
		}
		seen[b] = true
		// Code that is not of a test names variables for other purposes too.
		if b.file == nil && coldSetsEnv(b.decl.Body) && coldNames(b, b.decl.Body) {
			return true
		}
		ast.Inspect(b.decl.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				queue = append(queue, a.calls.resolve(b, x)...)
			case *ast.Ident:
				queue = append(queue, a.reference(b, x)...)
			case *ast.SelectorExpr:
				queue = append(queue, a.reference(b, x)...)
			}
			return true
		})
	}
	return false
}

// reference returns the function a name stands for, called or not.
func (a *coldAnalysis) reference(b *selfExecBody, name ast.Expr) []*selfExecBody {
	if sel, ok := name.(*ast.SelectorExpr); ok && b.file != nil {
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return nil
		}
		if _, ok := a.calls.index.importPath(b.file, id.Name); !ok {
			return nil // a field or a method, known by its name alone
		}
	}
	return a.calls.resolve(b, &ast.CallExpr{Fun: name})
}

// coldSetsEnv reports a body that sets variables of the process or of a
// command.
func coldSetsEnv(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			found = found || x.Sel.Name == "Setenv" || x.Sel.Name == "Env" || x.Sel.Name == "Environ"
		case *ast.BasicLit:
			found = found || strings.HasPrefix(strings.Trim(x.Value, "\"`"), "GOCACHE=")
		}
		return !found
	})
	return found
}

// coldNames reports a string of the node that names a build cache: GOCACHE, or
// XDG_CACHE_HOME other than replaced by a temporary directory.
func coldNames(b *selfExecBody, node ast.Node) bool {
	found := false
	decl := b.decl
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			decl = x
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok || len(x.Args) == 0 {
				break
			}
			name, _ := patternkit.LiteralText(x.Args[0])
			if name != "XDG_CACHE_HOME" {
				break
			}
			if sel.Sel.Name == "Unsetenv" || sel.Sel.Name == "Setenv" && len(x.Args) == 2 && coldTemporary(decl, x.Args[1], 0) {
				return false
			}
		case *ast.BasicLit:
			text := strings.Trim(x.Value, "\"`")
			for _, name := range []string{"GOCACHE", "XDG_CACHE_HOME"} {
				found = found || text == name || strings.HasPrefix(text, name+"=")
			}
		}
		return !found
	})
	return found
}

// coldTemporary reports a path that is a temporary directory or is in one, as
// the function shows it: a literal, a result of TempDir or MkdirTemp, a path
// joined to one, or a variable every assignment of which is one.
func coldTemporary(decl *ast.FuncDecl, path ast.Expr, depth int) bool {
	if depth > 5 {
		return false
	}
	switch x := ast.Unparen(path).(type) {
	case *ast.BasicLit:
		text, ok := patternkit.LiteralText(x)
		return ok && text != ""
	case *ast.BinaryExpr:
		return coldTemporary(decl, x.X, depth+1)
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		switch sel.Sel.Name {
		case "TempDir", "MkdirTemp":
			return true
		case "Join":
			return len(x.Args) > 0 && coldTemporary(decl, x.Args[0], depth+1)
		}
	case *ast.Ident:
		values := coldAssigned(decl, x)
		return len(values) > 0 && !slices.ContainsFunc(values, func(value ast.Expr) bool { return !coldTemporary(decl, value, depth+1) })
	}
	return false
}

// coldAssigned returns what the function assigns to a variable; a variable of
// the same name whose scope the use is not in is another one.
func coldAssigned(decl *ast.FuncDecl, use *ast.Ident) []ast.Expr {
	var values []ast.Expr
	var stack []ast.Node
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		assign, ok := n.(*ast.AssignStmt)
		if !ok || assign.Tok == token.DEFINE && len(stack) > 1 && !patternkit.ContainsNode(stack[len(stack)-2], use) {
			return true
		}
		for i, lhs := range assign.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name == use.Name {
				values = append(values, assign.Rhs[min(i, len(assign.Rhs)-1)])
			}
		}
		return true
	})
	return values
}

// coldFlow reads one body.
type coldFlow struct {
	a        *coldAnalysis
	body     *selfExecBody
	returned coldState
}

// CloneState copies the state for a branch.
func (*coldFlow) CloneState(s coldState) coldState { return s }

// JoinStates joins two paths to a point.
func (*coldFlow) JoinStates(a, b coldState) coldState {
	if a.ended {
		return b
	}
	if b.ended {
		return a
	}
	return coldState{home: a.home || b.home, unknown: a.unknown || b.unknown}
}

// LiveState reports a point some path reaches.
func (*coldFlow) LiveState(s coldState) bool { return !s.ended }

// DeadState is the state after a branch that ended.
func (*coldFlow) DeadState() coldState { return coldState{ended: true} }

// EnterScope keeps the state: names are not told apart by scope.
func (*coldFlow) EnterScope(_ patternkit.FlowScopeKind, _ ast.Node, c struct{}, s coldState) (struct{}, coldState) {
	return c, s
}

// LeaveScope keeps the state.
func (*coldFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[coldState]) {}

// IfCondition reads the condition.
func (f *coldFlow) IfCondition(stmt *ast.IfStmt, s coldState, _ struct{}) (coldState, coldState) {
	s = f.read(stmt.Cond, s)
	return s, s
}

// FlowExpr reads an expression.
func (f *coldFlow) FlowExpr(e ast.Expr, s coldState, _ struct{}) coldState { return f.read(e, s) }

// RangeVars keeps the state.
func (*coldFlow) RangeVars(_ *ast.RangeStmt, s coldState, _ struct{}) coldState { return s }

// TypeSwitchGuard reads the guard.
func (f *coldFlow) TypeSwitchGuard(stmt ast.Stmt, s coldState, _ struct{}) coldState {
	return f.read(stmt, s)
}

// CaseClause keeps the state.
func (*coldFlow) CaseClause(_ ast.Stmt, _ *ast.CaseClause, s coldState, c struct{}) (coldState, struct{}) {
	return s, c
}

// CommClause keeps the state.
func (*coldFlow) CommClause(_ *ast.CommClause, s coldState, c struct{}) (coldState, struct{}) {
	return s, c
}

// Normalize keeps the edges: a state holds one value for all the paths.
func (*coldFlow) Normalize(*patternkit.FlowEdges[coldState]) {}

// SimpleStmt reads a statement.
func (f *coldFlow) SimpleStmt(stmt ast.Stmt, s coldState, _ struct{}) (coldState, bool) {
	switch x := stmt.(type) {
	case nil:
		return s, false
	case *ast.DeferStmt:
		// The deferred call is made at the end; what it is given, and the
		// function it calls when a call returns that, are read here.
		s = f.read(x.Call.Fun, s)
		for _, arg := range x.Call.Args {
			s = f.read(arg, s)
		}
		return s, false
	case *ast.ReturnStmt:
		f.returned = f.JoinStates(f.returned, f.read(stmt, s))
		return f.DeadState(), true
	case *ast.ExprStmt:
		s = f.read(stmt, s)
		if call, ok := x.X.(*ast.CallExpr); ok && f.ends(call) {
			return f.DeadState(), true
		}
		return s, false
	}
	return f.read(stmt, s), false
}

// ends reports a call that does not return: of os.Exit, panic, or a method that
// skips or fails the test at once.
func (f *coldFlow) ends(call *ast.CallExpr) bool {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name == "panic"
	case *ast.SelectorExpr:
		switch fun.Sel.Name {
		case "Exit":
			return selfExecPackageMember(f.body, fun, "os")
		case "Skip", "Skipf", "SkipNow", "Fatal", "Fatalf", "FailNow":
			return isTestingHandle(fun.X) || selfExecPackageMember(f.body, fun, "log")
		}
	}
	return false
}

// isBuild reports exec.Command("go", "build", …) and the like.
func (f *coldFlow) isBuild(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !strings.HasPrefix(sel.Sel.Name, "Command") || !selfExecPackageMember(f.body, sel, "os/exec") {
		return false
	}
	args := call.Args
	if sel.Sel.Name == "CommandContext" && len(args) > 0 {
		args = args[1:]
	}
	if len(args) < 2 {
		return false
	}
	name, _ := selfExecString(f.body, args[0])
	sub, _ := patternkit.LiteralText(args[1])
	return name == "go" && (sub == "build" || sub == "run" || sub == "test")
}

// read applies the calls of a node, each after its arguments. A function
// literal is read where it is called or passed to a call.
func (f *coldFlow) read(node ast.Node, s coldState) coldState {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if _, literal := x.Fun.(*ast.FuncLit); !literal {
				s = f.read(x.Fun, s)
			}
			for _, arg := range x.Args {
				s = f.read(arg, s)
			}
			s = f.call(x, s)
			return false
		}
		return true
	})
	return s
}

// call applies a call. A body that ends the process or the test leaves the
// state of the call: the walk of the caller goes on for its other paths.
func (f *coldFlow) call(call *ast.CallExpr, s coldState) coldState {
	if f.isBuild(call) {
		if s.home && !s.unknown && !f.givenHome(call) {
			f.a.found[call.Pos()] = call
		}
		return s
	}
	switch fun := call.Fun.(type) {
	case *ast.FuncLit:
		return f.enter(f.body, fun.Body, s)
	case *ast.Ident:
		if lit := f.literal(fun.Name); lit != nil {
			return f.enter(f.body, lit.Body, s)
		}
	case *ast.SelectorExpr:
		if after, ok := f.known(call, fun, s); ok {
			return after
		}
	}
	after := s
	callees := f.a.calls.resolve(f.body, call)
	for _, callee := range callees {
		end := f.enter(callee, callee.decl.Body, s)
		if len(callees) > 1 {
			end.home = s.home // one of several methods of the name
		}
		after = f.JoinStates(after, end)
	}
	if len(callees) == 0 {
		after.unknown = s.unknown || f.unread(call)
	}
	for _, arg := range call.Args {
		if lit := f.function(arg); lit != nil {
			after = f.JoinStates(after, f.enter(f.body, lit.Body, after))
		}
	}
	return after
}

func (f *coldFlow) enter(b *selfExecBody, block *ast.BlockStmt, s coldState) coldState {
	if end := f.a.walk(b, block, s); !end.ended {
		return end
	}
	return s
}

// literal returns the function literal the declaration around the body holds
// in a variable.
func (f *coldFlow) literal(name string) *ast.FuncLit {
	literals, ok := f.a.literals[f.body.decl]
	if !ok {
		literals = map[string]*ast.FuncLit{}
		ast.Inspect(f.body.decl.Body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) != len(assign.Rhs) {
				return true
			}
			for i, rhs := range assign.Rhs {
				id, isIdent := assign.Lhs[i].(*ast.Ident)
				lit, isLit := rhs.(*ast.FuncLit)
				if isIdent && isLit {
					literals[id.Name] = lit
				}
			}
			return true
		})
		f.a.literals[f.body.decl] = literals
	}
	return literals[name]
}

func (f *coldFlow) function(arg ast.Expr) *ast.FuncLit {
	switch x := arg.(type) {
	case *ast.FuncLit:
		return x
	case *ast.Ident:
		return f.literal(x.Name)
	}
	return nil
}

// known applies a call of a method or of a package function that the rule
// knows by name, and reports whether it was one.
func (f *coldFlow) known(call *ast.CallExpr, sel *ast.SelectorExpr, s coldState) (coldState, bool) {
	testing := isTestingHandle(sel.X)
	switch {
	case sel.Sel.Name == "Setenv" && len(call.Args) == 2 && (testing || selfExecPackageMember(f.body, sel, "os")):
		name, ok := selfExecString(f.body, call.Args[0])
		if !ok {
			s.unknown = true
		} else if name == "HOME" {
			s.home = coldTemporary(f.body.decl, call.Args[1], 0)
		}
		return s, true
	case sel.Sel.Name == "Run" && len(call.Args) == 0 && f.isSuite(sel.X):
		f.a.runTests(s)
		return s, true
	case sel.Sel.Name == "Run" && len(call.Args) == 2 && testing:
		// What a subtest does to the environment through its t ends with it.
		if lit := f.function(call.Args[1]); lit != nil {
			f.enter(f.body, lit.Body, s)
			return s, true
		}
		for _, callee := range f.a.reference(f.body, call.Args[1]) {
			f.enter(callee, callee.decl.Body, s)
		}
		return s, true
	}
	return s, false
}

// isSuite reports the *testing.M parameter of the function.
func (f *coldFlow) isSuite(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	if !ok || f.body.decl.Type.Params == nil {
		return false
	}
	return slices.ContainsFunc(f.body.decl.Type.Params.List, func(field *ast.Field) bool {
		star, ok := field.Type.(*ast.StarExpr)
		if !ok || !slices.ContainsFunc(field.Names, func(name *ast.Ident) bool { return name.Name == id.Name }) {
			return false
		}
		sel, ok := star.X.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "M"
	})
}

// givenHome reports a build whose environment is written with HOME=…, which may
// be the real one: where the function sets it, or in a function it passes the
// command to.
func (f *coldFlow) givenHome(build *ast.CallExpr) bool {
	command := ""
	isCommand := func(expr ast.Expr) bool {
		id, ok := expr.(*ast.Ident)
		return expr == build || ok && id.Name == command
	}
	given := false
	ast.Inspect(f.body.decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				value := x.Rhs[min(i, len(x.Rhs)-1)]
				switch target := lhs.(type) {
				case *ast.Ident:
					if value == build {
						command = target.Name
					}
				case *ast.SelectorExpr:
					given = given || target.Sel.Name == "Env" && isCommand(target.X) && f.writesHome(f.body, value, 0)
				}
			}
		case *ast.CallExpr:
			if slices.ContainsFunc(x.Args, isCommand) {
				given = given || f.writesHome(f.body, &ast.CallExpr{Fun: x.Fun}, 0)
			}
		}
		return !given
	})
	return given
}

// writesHome reports HOME=… in a node, in what the variables in it were
// assigned, or in a function it calls.
func (f *coldFlow) writesHome(b *selfExecBody, node ast.Node, depth int) bool {
	if depth > 3 {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			found = found || strings.HasPrefix(strings.Trim(x.Value, "\"`"), "HOME=")
		case *ast.Ident:
			if expr, ok := node.(ast.Expr); ok && !found {
				found = slices.ContainsFunc(coldAssigned(b.decl, x), func(value ast.Expr) bool {
					return value != expr && f.writesHome(b, value, depth+1)
				})
			}
		case *ast.CallExpr:
			for _, callee := range f.a.calls.resolve(b, x) {
				found = found || f.writesHome(callee, callee.decl.Body, depth+1)
			}
		}
		return !found
	})
	return found
}

// coldNeutral are the modules whose functions do not touch the environment.
var coldNeutral = []string{"github.com/stretchr/testify/", "github.com/google/go-cmp/", "golang.org/x/"}

// unread reports a call of a function the analysis has no body of and that may
// name a build cache: one of another module, called from a test file or made
// for tests by its path, or one a test package calls and does not declare.
func (f *coldFlow) unread(call *ast.CallExpr) bool {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return f.body.file != nil && types.Universe.Lookup(fun.Name) == nil && !f.body.tests.types[fun.Name] && !f.body.tests.vars[fun.Name] && !f.body.declaresAt(fun.Name, fun.Pos())
	case *ast.SelectorExpr:
		var path string
		if f.body.info != nil {
			if fn, ok := f.body.info.Uses[fun.Sel].(*types.Func); ok && fn.Pkg() != nil {
				path = fn.Pkg().Path()
			}
			if !strings.Contains(path, "test") {
				return false
			}
		} else if id, ok := fun.X.(*ast.Ident); ok && !f.body.declaresAt(id.Name, id.Pos()) {
			path, _ = f.a.calls.index.importPath(f.body.file, id.Name)
		}
		if host, _, _ := strings.Cut(path, "/"); !strings.Contains(host, ".") {
			return false
		}
		return !slices.ContainsFunc(coldNeutral, func(prefix string) bool { return strings.HasPrefix(path, prefix) })
	}
	return false
}
