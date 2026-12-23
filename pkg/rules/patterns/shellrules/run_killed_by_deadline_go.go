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

// startsCommand is a function that runs the command its arguments spell.
var startsCommand = regexp.MustCompile(`(?i)command|cmd|exec|run|output|start`)

// deadlineCalls is how far from the deadline a run is looked for.
const deadlineCalls = 4

// goDeadlines reports the context deadlines of a function that end tests, a
// build, a deploy or a job it waits for: the context reaches the command in
// the function itself or through the calls it is passed to.
func goDeadlines(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
	if fn.Body == nil {
		return nil
	}
	var found []patternkit.FuncFinding
	here := patternkit.TypedFuncDecl{Decl: fn, Info: scope.Info}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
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
		search := deadlineSearch{scope: scope, origin: here, seen: make(map[*ast.FuncDecl]bool)}
		if command := search.run(here, scope.Info.ObjectOf(id), assign.End(), 0); command != "" {
			found = append(found, patternkit.FuncFinding{Node: call,
				Message: "The deadline stops " + command + " in the middle, and the work done by then is lost"})
		}
		return true
	})
	return found
}

// deadlineSearch looks for the run one deadline stops.
type deadlineSearch struct {
	scope  patternkit.FuncScope
	origin patternkit.TypedFuncDecl // the function that sets the deadline
	seen   map[*ast.FuncDecl]bool
}

// run returns the command that gets the context ctx, or one derived from it,
// after the given position of a function; "" for none.
func (s deadlineSearch) run(in patternkit.TypedFuncDecl, ctx types.Object, after token.Pos, depth int) string {
	held := map[types.Object]bool{ctx: true}
	found := ""
	ast.Inspect(in.Decl.Body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		if n == nil || n.End() <= after {
			return n != nil
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			holdDerived(in.Info, n, held)
		case *ast.CallExpr:
			for i, arg := range n.Args {
				if id, ok := ast.Unparen(arg).(*ast.Ident); ok && held[in.Info.ObjectOf(id)] {
					found = s.started(in, n, i, depth)
					return found == ""
				}
			}
		}
		return true
	})
	return found
}

// holdDerived adds the contexts an assignment derives from a held one.
func holdDerived(info *types.Info, assign *ast.AssignStmt, held map[types.Object]bool) {
	if len(assign.Rhs) != 1 {
		return
	}
	call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return
	}
	if name, ok := patternkit.PackageFuncName(nil, info, call, "context"); ok && name == "WithoutCancel" {
		return
	}
	if !slices.ContainsFunc(call.Args, func(arg ast.Expr) bool {
		id, ok := ast.Unparen(arg).(*ast.Ident)
		return ok && held[info.ObjectOf(id)]
	}) {
		return
	}
	for _, target := range assign.Lhs {
		if id, ok := target.(*ast.Ident); ok {
			if obj := info.ObjectOf(id); obj != nil && helpers.IsContextType(obj.Type()) {
				held[obj] = true
			}
		}
	}
}

// started returns the run a call starts under its context argument, itself
// or in the function it calls.
func (s deadlineSearch) started(in patternkit.TypedFuncDecl, call *ast.CallExpr, ctxArg, depth int) string {
	if words := spelledCommand(in, call); len(words) > 0 {
		for _, c := range shellCalls(strings.Join(words, " ")) {
			if runsWork(&c) {
				return "`" + strings.TrimSpace(c.Name+" "+strings.Join(c.Args[:min(1, len(c.Args))], " ")) + "`"
			}
		}
		if len(words) > 1 && words[1] == "wait" && (s.stops(in, words[0], 0) || s.stops(s.origin, words[0], 0)) {
			return "the job `" + words[0] + " wait` waits for"
		}
	}
	callee, ok := s.callee(in, call)
	if !ok || depth == deadlineCalls || s.seen[callee.Decl] {
		return ""
	}
	param := paramAt(callee, ctxArg)
	if param == nil || !helpers.IsContextType(param.Type()) {
		return ""
	}
	s.seen[callee.Decl] = true
	return s.run(callee, param, token.NoPos, depth+1)
}

func (s deadlineSearch) callee(in patternkit.TypedFuncDecl, call *ast.CallExpr) (patternkit.TypedFuncDecl, bool) {
	return patternkit.FuncScope{Info: in.Info, Decls: s.scope.Decls}.Callee(call)
}

// stops reports a function that ends a job of the program itself, in its own
// body or in one it calls.
func (s deadlineSearch) stops(in patternkit.TypedFuncDecl, program string, depth int) bool {
	return helpers.ContainsNode[*ast.CallExpr](in.Decl.Body, func(call *ast.CallExpr) bool {
		words := spelledCommand(in, call)
		if len(words) > 1 && words[0] == program && slices.Contains([]string{"stop", "kill", "cancel"}, words[1]) {
			return true
		}
		callee, ok := s.callee(in, call)
		return ok && depth < 2 && s.stops(callee, program, depth+1)
	})
}

// paramAt returns the parameter an argument is passed in.
func paramAt(fn patternkit.TypedFuncDecl, i int) types.Object {
	for _, field := range fn.Decl.Type.Params.List {
		if i < len(field.Names) {
			return fn.Info.Defs[field.Names[i]]
		}
		i -= max(1, len(field.Names))
	}
	return nil
}

// spelledCommand returns the shell words of the command a call spells in its
// arguments, from the first one known: go test "$x" for
// exec.CommandContext(ctx, "go", "test", pkg). A word the code does not show
// is "$x".
func spelledCommand(in patternkit.TypedFuncDecl, call *ast.CallExpr) []string {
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
	var words []string
	for _, arg := range call.Args {
		if t := in.Info.TypeOf(arg); t != nil && len(words) == 0 && constantWord(in.Info, arg) == "" {
			continue
		}
		words = append(words, argWords(in, arg, 0)...)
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
// literals, append and a variable assigned once.
func argWords(in patternkit.TypedFuncDecl, e ast.Expr, depth int) []string {
	unknown := []string{`"$x"`}
	if word := constantWord(in.Info, e); word != "" {
		return []string{word}
	}
	if depth > 3 {
		return unknown
	}
	switch e := ast.Unparen(e).(type) {
	case *ast.CompositeLit:
		if _, ok := in.Info.TypeOf(e).Underlying().(*types.Slice); !ok {
			return unknown
		}
		var words []string
		for _, element := range e.Elts {
			words = append(words, argWords(in, element, depth+1)...)
		}
		return words
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); !ok || id.Name != "append" || in.Info.Uses[id] != types.Universe.Lookup("append") {
			return unknown
		}
		var words []string
		for _, arg := range e.Args {
			words = append(words, argWords(in, arg, depth+1)...)
		}
		return words
	case *ast.Ident:
		if value := firstValue(in, in.Info.ObjectOf(e)); value != nil {
			return argWords(in, value, depth+1)
		}
	}
	return unknown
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
