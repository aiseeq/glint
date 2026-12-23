package shellrules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

const goDeadlineFix = "Give the run a context without a deadline; when it takes long, report that and let it finish"

// contextDeadlines are the functions whose context ends by time.
var contextDeadlines = []string{"WithTimeout", "WithTimeoutCause", "WithDeadline", "WithDeadlineCause"}

// startsCommand matches the name of a function that may run the command its
// arguments spell.
var startsCommand = regexp.MustCompile(`(?i)command|cmd|exec|run|output|start`)

// deadlineCalls is how far from the deadline a run is looked for.
const deadlineCalls = 4

// goDeadlines reports the context deadlines of a function that end tests, a
// build, a deploy or a job it waits for: the context reaches the command in
// the function itself or through the calls it is passed to. A deadline set
// under a condition is one a caller asks for, or one of a branch the run may
// not share; it is not reported.
func goDeadlines(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
	if fn.Body == nil {
		return nil
	}
	var found []patternkit.FuncFinding
	here := patternkit.TypedFuncDecl{Decl: fn, Info: scope.Info}
	conditional := conditionalAssigns(fn.Body)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || conditional[assign] {
			return true
		}
		call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		if name, ok := patternkit.PackageFuncName(nil, scope.Info, call, "context"); !ok || !slices.Contains(contextDeadlines, name) {
			return true
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || scope.Info.ObjectOf(id) == nil {
			return true
		}
		search := deadlineSearch{scope: scope, seen: make(map[types.Object]bool)}
		if stopped := search.run(here, scope.Info.ObjectOf(id), assign.End(), 0); stopped.work != "" {
			found = append(found, patternkit.FuncFinding{Node: call,
				Message: "The deadline stops " + stopped.work + " in the middle, and the work done by then is lost"})
		}
		return true
	})
	return found
}

// conditionalAssigns returns the assignments to outer variables under an if.
func conditionalAssigns(body *ast.BlockStmt) map[*ast.AssignStmt]bool {
	found := make(map[*ast.AssignStmt]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		if branch, ok := n.(*ast.IfStmt); ok {
			ast.Inspect(branch, func(n ast.Node) bool {
				if assign, ok := n.(*ast.AssignStmt); ok && assign.Tok == token.ASSIGN {
					found[assign] = true
				}
				return true
			})
		}
		return true
	})
	return found
}

// deadlineSearch looks for the run one deadline stops.
type deadlineSearch struct {
	scope patternkit.FuncScope
	seen  map[types.Object]bool // context parameters already followed
}

// underDeadline is what a call does with a context that has a deadline: runs
// work, or waits for a job. The end of a wait loses work only when the
// program then stops the job; until that is found, work is empty.
type underDeadline struct {
	work    string
	program string // that waits
	job     map[types.Object]bool
}

// run returns what gets the context ctx, or one derived from it, after the
// given position of a function.
func (s deadlineSearch) run(in patternkit.TypedFuncDecl, ctx types.Object, after token.Pos, depth int) underDeadline {
	held := map[types.Object]bool{ctx: true}
	var found underDeadline
	ast.Inspect(in.Decl.Body, func(n ast.Node) bool {
		if found.work != "" {
			return false
		}
		if n == nil || n.End() <= after {
			return n != nil
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			s.assign(in, n, held)
		case *ast.CallExpr:
			for i, arg := range n.Args {
				if !s.bounded(in, arg, held) {
					continue
				}
				if got := s.started(in, n, i, depth); got.work != "" || got.program != "" && found.program == "" {
					found = got
				}
				return found.work == ""
			}
		}
		return true
	})
	return found
}

// assign follows the deadline through an assignment: a context derived from a
// held one is held, one that gets another value no longer is.
func (s deadlineSearch) assign(in patternkit.TypedFuncDecl, assign *ast.AssignStmt, held map[types.Object]bool) {
	bounded := make([]bool, len(assign.Rhs))
	for i, value := range assign.Rhs {
		bounded[i] = s.bounded(in, value, held)
	}
	for i, target := range assign.Lhs {
		id, ok := target.(*ast.Ident)
		if !ok {
			continue
		}
		if obj := in.Info.ObjectOf(id); obj != nil && helpers.IsContextType(obj.Type()) {
			held[obj] = bounded[min(i, len(bounded)-1)]
		}
	}
}

// bounded reports a context that ends with a held one: the same one, or what
// a call makes of it, unless the call cuts it off from its parent.
func (s deadlineSearch) bounded(in patternkit.TypedFuncDecl, e ast.Expr, held map[types.Object]bool) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		return held[in.Info.ObjectOf(e)]
	case *ast.CallExpr:
		if !returnsContext(in.Info, e) || s.detaches(in, e) {
			return false
		}
		return slices.ContainsFunc(e.Args, func(arg ast.Expr) bool { return s.bounded(in, arg, held) })
	}
	return false
}

func returnsContext(info *types.Info, call *ast.CallExpr) bool {
	t := info.TypeOf(call)
	if results, ok := t.(*types.Tuple); ok {
		for result := range results.Variables() {
			if helpers.IsContextType(result.Type()) { // errgroup.WithContext returns it second
				return true
			}
		}
		return false
	}
	return t != nil && helpers.IsContextType(t)
}

// detaches reports a call that returns a context with an end of its own:
// context.WithoutCancel, or a function that uses it or starts from Background.
func (s deadlineSearch) detaches(in patternkit.TypedFuncDecl, call *ast.CallExpr) bool {
	fresh := func(info *types.Info, call *ast.CallExpr) bool {
		name, ok := patternkit.PackageFuncName(nil, info, call, "context")
		return ok && slices.Contains([]string{"WithoutCancel", "Background", "TODO"}, name)
	}
	if fresh(in.Info, call) {
		return true
	}
	callee, ok := s.callee(in, call)
	return ok && helpers.ContainsNode[*ast.CallExpr](callee.Decl.Body, func(call *ast.CallExpr) bool { return fresh(callee.Info, call) })
}

// started returns what a call starts under its context argument, itself or in
// the function it calls.
func (s deadlineSearch) started(in patternkit.TypedFuncDecl, call *ast.CallExpr, ctxArg, depth int) underDeadline {
	if words := spelledCommand(in, call); len(words) > 0 && s.startsProcess(in, call, len(words), 0) {
		for _, c := range shellCalls(joinWords(words)) {
			if runsWork(&c) {
				return underDeadline{work: "`" + strings.TrimSpace(c.Name+" "+strings.Join(c.Args[:min(1, len(c.Args))], " ")) + "`"}
			}
		}
		if len(words) > 1 && words[1].text == "wait" {
			return s.waited(in, call, words[0].text, jobNames(in, wordSources(words[2:])))
		}
	}
	callee, ok := s.callee(in, call)
	if !ok || depth == deadlineCalls {
		return underDeadline{}
	}
	param := paramAt(callee, ctxArg)
	if param == nil || s.seen[param] || !helpers.IsContextType(param.Type()) {
		return underDeadline{}
	}
	s.seen[param] = true
	got := s.run(callee, param, token.NoPos, depth+1)
	if got.work != "" || got.program == "" {
		return got
	}
	// The callee only waits; the job it was told to wait for may be stopped here.
	var told []ast.Expr
	for i, arg := range call.Args {
		if got.job[paramAt(callee, i)] {
			told = append(told, arg)
		}
	}
	return s.waited(in, call, got.program, jobNames(in, told))
}

// waited returns the wait of a call for a job, as lost work when the function
// stops the job after it.
func (s deadlineSearch) waited(in patternkit.TypedFuncDecl, call *ast.CallExpr, program string, job map[types.Object]bool) underDeadline {
	found := underDeadline{program: program, job: job}
	from, to := afterFailure(in.Decl.Body, call)
	if len(job) > 0 && s.stops(in, program, job, from, to, 0) {
		found.work = "the job `" + program + " wait` waits for"
	}
	return found
}

// afterFailure returns the part of a function that runs once a call has
// failed: what follows the call, up to the end of an if err != nil around or
// right after it that returns.
func afterFailure(body *ast.BlockStmt, call *ast.CallExpr) (from, to token.Pos) {
	from, to = call.End(), body.End()
	holds := func(n ast.Node) bool { return n != nil && n.Pos() <= call.Pos() && call.End() <= n.End() }
	ast.Inspect(body, func(n ast.Node) bool {
		var list []ast.Stmt
		switch n := n.(type) {
		case *ast.BlockStmt:
			list = n.List
		case *ast.CaseClause:
			list = n.Body
		case *ast.CommClause:
			list = n.Body
		}
		for i, stmt := range list {
			guard, ok := stmt.(*ast.IfStmt)
			if !ok || !returnsOnFailure(guard) {
				continue
			}
			if guard.Init != nil && holds(guard.Init) || holds(guard.Cond) {
				to = guard.End()
			}
			if i > 0 {
				if assign, ok := list[i-1].(*ast.AssignStmt); ok && holds(assign) {
					to = guard.End()
				}
			}
		}
		return true
	})
	return from, to
}

// returnsOnFailure reports if err != nil { ...; return }.
func returnsOnFailure(guard *ast.IfStmt) bool {
	cond, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !helpers.IsNilIdent(cond.Y) || len(guard.Body.List) == 0 {
		return false
	}
	_, returns := guard.Body.List[len(guard.Body.List)-1].(*ast.ReturnStmt)
	return returns
}

func (s deadlineSearch) callee(in patternkit.TypedFuncDecl, call *ast.CallExpr) (patternkit.TypedFuncDecl, bool) {
	return s.scope.WithInfo(in.Info).Callee(call)
}

// startsProcess reports a call that starts a process: of os/exec, of a
// project function that gets there, or of a function whose body is unknown
// and that gets more than one word.
func (s deadlineSearch) startsProcess(in patternkit.TypedFuncDecl, call *ast.CallExpr, words, depth int) bool {
	if ofExec(in.Info, call) {
		return true
	}
	callee, ok := s.callee(in, call)
	if !ok {
		return depth == 0 && words > 1
	}
	return depth < 3 && helpers.ContainsNode[*ast.CallExpr](callee.Decl.Body, func(call *ast.CallExpr) bool {
		return s.startsProcess(callee, call, words, depth+1)
	})
}

func ofExec(info *types.Info, call *ast.CallExpr) bool {
	fn := patternkit.StaticFunc(info, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == "os/exec"
}

// namesIn returns the variables and fields expressions name, contexts aside:
// of r.ids the field ids.
func namesIn(info *types.Info, exprs []ast.Expr) map[types.Object]bool {
	names := make(map[types.Object]bool)
	var add func(n ast.Node) bool
	add = func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if field, ok := info.Uses[n.Sel].(*types.Var); ok {
				names[field] = true
				return false
			}
		case *ast.Ident:
			if v, ok := info.ObjectOf(n).(*types.Var); ok && !helpers.IsContextType(v.Type()) {
				names[v] = true
			}
		}
		return true
	}
	for _, e := range exprs {
		ast.Inspect(e, add)
	}
	return names
}

// jobNames returns the names of a job: those its arguments name and, for the
// variable of a loop, those of the list the loop goes over.
func jobNames(in patternkit.TypedFuncDecl, args []ast.Expr) map[types.Object]bool {
	names := namesIn(in.Info, args)
	ast.Inspect(in.Decl.Body, func(n ast.Node) bool {
		loop, ok := n.(*ast.RangeStmt)
		if !ok {
			return true
		}
		for _, variable := range []ast.Expr{loop.Key, loop.Value} {
			if id, ok := variable.(*ast.Ident); ok && names[in.Info.ObjectOf(id)] {
				for name := range namesIn(in.Info, []ast.Expr{loop.X}) {
					names[name] = true
				}
			}
		}
		return true
	})
	return names
}

func shareName(a, b map[types.Object]bool) bool {
	for name := range a {
		if b[name] {
			return true
		}
	}
	return false
}

// stops reports a part of a function that has the program stop the job,
// itself or in a function it hands the job to. A deferred call runs last,
// wherever it stands.
func (s deadlineSearch) stops(in patternkit.TypedFuncDecl, program string, job map[types.Object]bool, from, to token.Pos, depth int) bool {
	deferred := make(map[*ast.CallExpr]bool)
	return helpers.ContainsNode[ast.Node](in.Decl.Body, func(n ast.Node) bool {
		if d, ok := n.(*ast.DeferStmt); ok {
			ast.Inspect(d, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					deferred[call] = true
				}
				return true
			})
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || !deferred[call] && (call.Pos() < from || call.End() > to) {
			return false
		}
		if words := spelledCommand(in, call); len(words) > 1 && words[0].text == program {
			return slices.Contains([]string{"stop", "kill", "cancel"}, words[1].text) &&
				shareName(jobNames(in, wordSources(words[2:])), job)
		}
		callee, ok := s.callee(in, call)
		if !ok || depth == 2 {
			return false
		}
		told := make(map[types.Object]bool)
		for i, arg := range call.Args {
			if param := paramAt(callee, i); param != nil && shareName(jobNames(in, []ast.Expr{arg}), job) {
				told[param] = true
			}
		}
		return len(told) > 0 && s.stops(callee, program, told, callee.Decl.Pos(), callee.Decl.End(), depth+1)
	})
}

// paramAt returns the parameter an argument is passed in, nil for none.
func paramAt(fn patternkit.TypedFuncDecl, i int) types.Object {
	params := fn.Decl.Type.Params.List
	for n, field := range params {
		if _, variadic := field.Type.(*ast.Ellipsis); variadic && n == len(params)-1 && len(field.Names) == 1 {
			return fn.Info.Defs[field.Names[0]]
		}
		if i < len(field.Names) {
			return fn.Info.Defs[field.Names[i]]
		}
		i -= max(1, len(field.Names))
	}
	return nil
}

// spelledWord is one shell word of a command and the argument it comes from.
type spelledWord struct {
	text   string
	source ast.Expr
}

// unknownWord stands for what the code does not show.
const unknownWord = `"$x"`

func joinWords(words []spelledWord) string {
	texts := make([]string, len(words))
	for i, w := range words {
		texts[i] = w.text
	}
	return strings.Join(texts, " ")
}

func wordSources(words []spelledWord) []ast.Expr {
	sources := make([]ast.Expr, len(words))
	for i, w := range words {
		sources[i] = w.source
	}
	return sources
}

// spelledCommand returns the shell words of the command a call spells in its
// arguments: go test "$x" for exec.CommandContext(ctx, "go", "test", pkg). A
// call other than of os/exec may take something before the command (a
// directory, a limit): its words start with the first one known.
func spelledCommand(in patternkit.TypedFuncDecl, call *ast.CallExpr) []spelledWord {
	name := ""
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name = fun.Sel.Name
	}
	if !startsCommand.MatchString(name) {
		return nil
	}
	args := call.Args
	exact := ofExec(in.Info, call)
	if exact && name == "CommandContext" {
		args = args[min(1, len(args)):]
	}
	var words []spelledWord
	for _, arg := range args {
		spelled := argWords(in, arg, 0)
		if len(words) == 0 && !exact && (len(spelled) == 0 || spelled[0].text == unknownWord) {
			continue
		}
		words = append(words, spelled...)
	}
	return words
}

func constantWord(info *types.Info, e ast.Expr) string {
	if v := info.Types[e].Value; v != nil && v.Kind() == constant.String {
		return patternkit.QuoteShellWord(constant.StringVal(v))
	}
	return ""
}

// argWords returns the words of one argument: a string, or a slice built of
// literals, append and a variable by what it is declared with.
func argWords(in patternkit.TypedFuncDecl, e ast.Expr, depth int) []spelledWord {
	unknown := []spelledWord{{unknownWord, e}}
	if word := constantWord(in.Info, e); word != "" {
		return []spelledWord{{word, e}}
	}
	if depth > 3 {
		return unknown
	}
	var parts []ast.Expr
	switch e := ast.Unparen(e).(type) {
	case *ast.CompositeLit:
		if _, ok := in.Info.TypeOf(e).Underlying().(*types.Slice); !ok {
			return unknown
		}
		parts = e.Elts
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); !ok || in.Info.Uses[id] != types.Universe.Lookup("append") {
			return unknown
		}
		parts = e.Args
	case *ast.Ident:
		// A string keeps its own name: it may be the job.
		if obj := in.Info.ObjectOf(e); obj != nil {
			if _, ok := obj.Type().Underlying().(*types.Slice); ok {
				if value := firstValue(in, obj); value != nil {
					return argWords(in, value, depth+1)
				}
			}
		}
		return unknown
	default:
		return unknown
	}
	var words []spelledWord
	for _, part := range parts {
		words = append(words, argWords(in, part, depth+1)...)
	}
	return words
}

// firstValue returns what a local variable is declared with: a command's
// arguments start with it, whatever is appended later.
func firstValue(in patternkit.TypedFuncDecl, obj types.Object) ast.Expr {
	if obj == nil {
		return nil
	}
	var value ast.Expr
	ast.Inspect(in.Decl.Body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE && len(assign.Lhs) == len(assign.Rhs) {
			for i, target := range assign.Lhs {
				if id, ok := target.(*ast.Ident); ok && in.Info.Defs[id] == obj {
					value = assign.Rhs[i]
				}
			}
		}
		return value == nil
	})
	return value
}
