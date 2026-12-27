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
// TestMain of its package, replaced HOME: the build cache is under HOME unless
// GOCACHE or XDG_CACHE_HOME says otherwise, so such a build compiles the
// program and its dependencies from nothing on every run.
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
	a := &coldAnalysis{calls: newSelfExecAnalysis(ctx, decls), found: map[token.Pos]*ast.CallExpr{}, after: map[coldVisit]coldEnv{}}
	index := a.calls.index
	for _, dir := range slices.Sorted(maps.Keys(index.rootsOf)) {
		roots := index.rootsOf[dir]
		a.dir = dir
		a.tests = slices.DeleteFunc(slices.Clone(roots), func(root *selfExecBody) bool { return index.kinds[root] == goTestMain })
		if main := index.mains[dir]; main != nil {
			a.walk(main, main.decl.Body, coldEnv{})
		} else {
			a.runTests(coldEnv{})
		}
	}
	var out []*core.Violation
	for _, pos := range slices.Sorted(maps.Keys(a.found)) {
		call := a.found[pos]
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
		v.WithSuggestion("Start the test binary itself as the program (a mode in TestMain), or pass the build GOCACHE of the real HOME")
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b *core.Violation) int {
		return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	return out, nil
}

// coldEnv is what the code before a point may have done to the environment of
// the process: each field holds if it does on any path to the point.
type coldEnv struct {
	home bool
	// cache holds with a build cache named, and with code the analysis cannot
	// read, which may have named one.
	cache bool
	// xdg holds with XDG_CACHE_HOME replaced.
	xdg bool
}

func (e coldEnv) cold() bool { return e.home && !e.cache }

func (e coldEnv) join(o coldEnv) coldEnv {
	return coldEnv{home: e.home || o.home, cache: e.cache || o.cache, xdg: e.xdg || o.xdg}
}

// coldCommand is a Go build held in a variable; cached holds with an
// environment that may name a build cache.
type coldCommand struct {
	call   *ast.CallExpr
	cached bool
}

// coldState is the state at a point of a body.
type coldState struct {
	live     bool
	env      coldEnv
	commands map[string]coldCommand
}

// coldVisit is a walk of a body. The directory tells apart the walks of a
// helper that runs the tests: they are of the directory.
type coldVisit struct {
	body *ast.BlockStmt
	dir  string
	env  coldEnv
}

type coldAnalysis struct {
	calls *selfExecAnalysis
	// dir and tests are the test package being read.
	dir   string
	tests []*selfExecBody
	found map[token.Pos]*ast.CallExpr
	// after holds the environment each walked body leaves.
	after map[coldVisit]coldEnv
}

func (a *coldAnalysis) runTests(env coldEnv) {
	for _, test := range a.tests {
		a.walk(test, test.decl.Body, env)
	}
}

// walk reads block, the body of b or of a function literal in it, and returns
// the environment it leaves. A recursive call leaves the environment as it is.
func (a *coldAnalysis) walk(b *selfExecBody, block *ast.BlockStmt, env coldEnv) coldEnv {
	visit := coldVisit{body: block, env: env}
	if coldSuiteParam(b.decl) != "" {
		visit.dir = a.dir
	}
	if after, ok := a.after[visit]; ok {
		return after
	}
	a.after[visit] = env
	f := &coldFlow{a: a, body: b, literals: coldLiterals(block)}
	edges := (&patternkit.FlowWalker[coldState, struct{}]{Rule: f}).Walk(block, coldState{live: true, env: env}, struct{}{})
	end := f.JoinStates(edges.Next, f.returned)
	// A command that is not run here is run by a function it was passed to.
	for _, name := range slices.Sorted(maps.Keys(end.commands)) {
		a.report(end.commands[name], end.env)
	}
	a.after[visit] = end.env
	return end.env
}

func (a *coldAnalysis) report(cmd coldCommand, env coldEnv) {
	if env.cold() && !cmd.cached {
		a.found[cmd.call.Pos()] = cmd.call
	}
}

// coldSuiteParam is the name of the *testing.M parameter of a function.
func coldSuiteParam(decl *ast.FuncDecl) string {
	if decl.Type.Params == nil {
		return ""
	}
	for _, field := range decl.Type.Params.List {
		star, ok := field.Type.(*ast.StarExpr)
		if !ok || len(field.Names) != 1 {
			continue
		}
		if sel, ok := star.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "M" {
			return field.Names[0].Name
		}
	}
	return ""
}

// coldLiterals are the function literals a body holds in variables.
func coldLiterals(block *ast.BlockStmt) map[string]*ast.FuncLit {
	literals := map[string]*ast.FuncLit{}
	ast.Inspect(block, func(n ast.Node) bool {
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
	return literals
}

// coldFlow reads one body.
type coldFlow struct {
	a        *coldAnalysis
	body     *selfExecBody
	literals map[string]*ast.FuncLit
	returned coldState
}

// CloneState copies the state for a branch.
func (*coldFlow) CloneState(s coldState) coldState {
	s.commands = maps.Clone(s.commands)
	return s
}

// JoinStates joins two paths to a point.
func (f *coldFlow) JoinStates(a, b coldState) coldState {
	if !a.live {
		return b
	}
	if !b.live {
		return a
	}
	joined := f.CloneState(a)
	joined.env = a.env.join(b.env)
	for name, cmd := range b.commands {
		if other, ok := joined.commands[name]; ok {
			cmd.cached = cmd.cached || other.cached
		}
		joined.hold(name, cmd)
	}
	return joined
}

func (s *coldState) hold(name string, cmd coldCommand) {
	if s.commands == nil {
		s.commands = map[string]coldCommand{}
	}
	s.commands[name] = cmd
}

// LiveState reports a point some path reaches.
func (*coldFlow) LiveState(s coldState) bool { return s.live }

// DeadState is the state after a branch that ended.
func (*coldFlow) DeadState() coldState { return coldState{} }

// EnterScope keeps the state: names are not told apart by scope.
func (*coldFlow) EnterScope(_ patternkit.FlowScopeKind, _ ast.Node, c struct{}, s coldState) (struct{}, coldState) {
	return c, s
}

// LeaveScope keeps the state.
func (*coldFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[coldState]) {}

// IfCondition reads the condition. One that asks about GOCACHE has a branch
// where the cache is named already.
func (f *coldFlow) IfCondition(stmt *ast.IfStmt, s coldState, _ struct{}) (coldState, coldState) {
	s = f.read(stmt.Cond, s)
	s.env.cache = s.env.cache || coldNamesCache(stmt.Cond)
	return f.CloneState(s), f.CloneState(s)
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
	case *ast.AssignStmt:
		return f.assign(x, s), false
	case *ast.ReturnStmt:
		for _, result := range x.Results {
			// The caller may still set the environment of a returned command.
			if call, ok := result.(*ast.CallExpr); ok && f.isBuild(call) {
				continue
			}
			if id, ok := result.(*ast.Ident); ok {
				delete(s.commands, id.Name)
			}
			s = f.read(result, s)
		}
		f.returned = f.JoinStates(f.returned, f.CloneState(s))
		return coldState{}, true
	}
	return f.read(stmt, s), false
}

func (f *coldFlow) assign(assign *ast.AssignStmt, s coldState) coldState {
	for i, rhs := range assign.Rhs {
		if len(assign.Lhs) == len(assign.Rhs) {
			switch lhs := assign.Lhs[i].(type) {
			case *ast.Ident:
				if call, ok := rhs.(*ast.CallExpr); ok && f.isBuild(call) {
					s.hold(lhs.Name, coldCommand{call: call})
					continue
				}
			case *ast.SelectorExpr:
				id, ok := lhs.X.(*ast.Ident)
				if !ok || lhs.Sel.Name != "Env" {
					break
				}
				if cmd, ok := s.commands[id.Name]; ok {
					cmd.cached = f.mayNameCache(rhs, id.Name, cmd.cached, s.env)
					s.commands[id.Name] = cmd
				}
			}
		}
		s = f.read(rhs, s)
	}
	return s
}

// mayNameCache reports an environment of the command cmd that may give the
// build a cache. One made of anything but the environment of the process and
// "NAME=value" strings may.
func (f *coldFlow) mayNameCache(env ast.Expr, cmd string, before bool, process coldEnv) bool {
	switch x := ast.Unparen(env).(type) {
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		return !ok || id.Name != cmd || x.Sel.Name != "Env" || before
	case *ast.CompositeLit:
		return f.entriesNameCache(x.Elts, false, process)
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" && len(x.Args) > 0 && x.Ellipsis == token.NoPos {
			return f.entriesNameCache(x.Args[1:], f.mayNameCache(x.Args[0], cmd, before, process), process)
		}
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Environ" {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		return !ok || id.Name != cmd && !selfExecPackageMember(f.body, sel, "os")
	}
	return true
}

// entriesNameCache applies "NAME=value" entries in order: the last one wins.
func (f *coldFlow) entriesNameCache(entries []ast.Expr, cached bool, process coldEnv) bool {
	for _, entry := range entries {
		text, literal := patternkit.LiteralText(entry)
		var value ast.Expr
		if !literal {
			sum, ok := entry.(*ast.BinaryExpr)
			if !ok {
				return true
			}
			for {
				left, ok := sum.X.(*ast.BinaryExpr)
				if !ok {
					break
				}
				sum = left
			}
			if text, ok = patternkit.LiteralText(sum.X); !ok {
				return true
			}
			value = sum.Y
		}
		name, rest, _ := strings.Cut(text, "=")
		switch name {
		case "GOCACHE":
			cached = !literal || rest != ""
		case "XDG_CACHE_HOME", "HOME":
			// A path from a variable may be the real one; the variable of the
			// process is not, once it was replaced.
			replaced := name == "HOME" || process.xdg
			if !literal && (!replaced || !f.readsVariable(value, name)) {
				cached = true
			}
		}
	}
	return cached
}

// readsVariable reports os.Getenv(name).
func (f *coldFlow) readsVariable(expr ast.Expr, name string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Getenv" || !selfExecPackageMember(f.body, sel, "os") {
		return false
	}
	arg, ok := patternkit.LiteralText(call.Args[0])
	return ok && arg == name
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
	name, _ := patternkit.LiteralText(args[0])
	sub, _ := patternkit.LiteralText(args[1])
	return name == "go" && (sub == "build" || sub == "run" || sub == "test")
}

// read applies the calls of a node, each after its arguments. A function
// literal is read where it is called.
func (f *coldFlow) read(node ast.Node, s coldState) coldState {
	if node == nil {
		return s
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if inner, ok := x.Fun.(*ast.SelectorExpr); ok {
				s = f.read(inner.X, s)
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

func (f *coldFlow) call(call *ast.CallExpr, s coldState) coldState {
	if f.isBuild(call) {
		f.a.report(coldCommand{call: call}, s.env)
		return s
	}
	switch fun := call.Fun.(type) {
	case *ast.FuncLit:
		s.env = f.a.walk(f.body, fun.Body, s.env)
		return s
	case *ast.Ident:
		if lit := f.literals[fun.Name]; lit != nil {
			s.env = f.a.walk(f.body, lit.Body, s.env)
			return s
		}
	case *ast.SelectorExpr:
		if f.method(call, fun, &s) {
			return s
		}
	}
	callees := f.a.calls.resolve(f.body, call)
	if len(callees) == 0 {
		s.env.cache = s.env.cache || f.unknownHelper(call)
		return s
	}
	after := s.env
	for _, callee := range callees {
		env := f.a.walk(callee, callee.decl.Body, s.env)
		if len(callees) > 1 {
			env.home = s.env.home // one of several methods of the name
		}
		after = after.join(env)
		for name, cmd := range s.commands {
			if coldPasses(call, name) && coldNamesCache(callee.decl.Body) {
				cmd.cached = true
				s.commands[name] = cmd
			}
		}
	}
	s.env = after
	return s
}

// method applies a call of a method or of a package function that the rule
// knows by name, and reports whether it was one.
func (f *coldFlow) method(call *ast.CallExpr, sel *ast.SelectorExpr, s *coldState) bool {
	receiver, _ := sel.X.(*ast.Ident)
	switch sel.Sel.Name {
	case "Setenv":
		if len(call.Args) != 2 || !selfExecPackageMember(f.body, sel, "os") && !isTestingHandle(sel.X) {
			return false
		}
		f.setenv(call, &s.env)
		return true
	case "Run":
		if receiver != nil && len(call.Args) == 0 && receiver.Name == coldSuiteParam(f.body.decl) {
			f.a.runTests(s.env)
			return true
		}
		if len(call.Args) == 2 && isTestingHandle(sel.X) {
			f.subtest(call.Args[1], s.env)
			return true
		}
	}
	if receiver == nil {
		return false
	}
	cmd, ok := s.commands[receiver.Name]
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Run", "Start", "Output", "CombinedOutput":
		f.a.report(cmd, s.env)
		delete(s.commands, receiver.Name)
	}
	return true
}

func (f *coldFlow) setenv(call *ast.CallExpr, env *coldEnv) {
	name, ok := selfExecString(f.body, call.Args[0])
	if !ok {
		env.cache = true
		return
	}
	switch name {
	case "HOME":
		env.home = true
	case "XDG_CACHE_HOME":
		env.xdg = true
	case "GOCACHE":
		value, literal := patternkit.LiteralText(call.Args[1])
		env.cache = !literal || value != ""
	}
}

// subtest reads the function of a t.Run; what it does to the environment
// through its own t ends with it.
func (f *coldFlow) subtest(fn ast.Expr, env coldEnv) {
	switch x := fn.(type) {
	case *ast.FuncLit:
		f.a.walk(f.body, x.Body, env)
	case *ast.Ident:
		if lit := f.literals[x.Name]; lit != nil {
			f.a.walk(f.body, lit.Body, env)
			return
		}
		for _, callee := range f.a.calls.resolve(f.body, &ast.CallExpr{Fun: x}) {
			f.a.walk(callee, callee.decl.Body, env)
		}
	}
}

// coldNeutral are the modules whose functions do not touch the environment.
var coldNeutral = []string{"github.com/stretchr/testify/", "github.com/google/go-cmp/", "golang.org/x/"}

// unknownHelper reports a call from a test file of a function the analysis
// has no body of and that may name a build cache: one of another module, or
// one the test package does not declare.
func (f *coldFlow) unknownHelper(call *ast.CallExpr) bool {
	if f.body.file == nil {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return types.Universe.Lookup(fun.Name) == nil && !f.body.tests.types[fun.Name] && !f.body.declaresAt(fun.Name, fun.Pos())
	case *ast.SelectorExpr:
		id, ok := fun.X.(*ast.Ident)
		if !ok || f.body.declaresAt(id.Name, id.Pos()) {
			return false
		}
		path, _ := f.a.calls.index.importPath(f.body.file, id.Name)
		if host, _, _ := strings.Cut(path, "/"); !strings.Contains(host, ".") {
			return false
		}
		return !slices.ContainsFunc(coldNeutral, func(prefix string) bool { return strings.HasPrefix(path, prefix) })
	}
	return false
}

// coldPasses reports a call that is given the variable name.
func coldPasses(call *ast.CallExpr, name string) bool {
	return slices.ContainsFunc(call.Args, func(arg ast.Expr) bool {
		id, ok := arg.(*ast.Ident)
		return ok && id.Name == name
	})
}

// coldNamesCache reports a node that mentions GOCACHE in a string.
func coldNamesCache(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && strings.Contains(lit.Value, "GOCACHE") {
			found = true
		}
		return !found
	})
	return found
}
