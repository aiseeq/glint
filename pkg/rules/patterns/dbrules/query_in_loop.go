package dbrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewQueryInLoopRule())
}

func isStoragePackage(path string) bool {
	for _, root := range patternkit.StoragePackages {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

// storageReach answers, once per package, whether the package can reach a
// storage client through its imports.
type storageReach map[*types.Package]bool

func (reach storageReach) reaches(pkg *types.Package) bool {
	if known, ok := reach[pkg]; ok {
		return known
	}
	reach[pkg] = false // import graphs are acyclic; this only guards the walk
	result := isStoragePackage(pkg.Path())
	for _, imported := range pkg.Imports() {
		if result {
			break
		}
		result = reach.reaches(imported)
	}
	reach[pkg] = result
	return result
}

// QueryInLoopRule detects repository/DB method calls inside loops (N+1 query anti-pattern).
// Per-iteration SQL calls in a list endpoint turned one request into thousands of
// round-trips and seconds of latency.
//
// A receiver is a candidate by its name (repo, store, db, …). The name is not
// enough on its own: a git repository wrapper is a "repo" and an in-memory map is
// a "store". When the receiver's type is concrete, the call is reported only if
// the package that defines the type can reach a storage client (database/sql, a
// network client) through its imports. An interface keeps the name heuristic: its
// implementation is not known at the call site.
type QueryInLoopRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
}

// NewQueryInLoopRule creates the rule.
func NewQueryInLoopRule() *QueryInLoopRule {
	return &QueryInLoopRule{
		BaseRule: rules.NewBaseRule(
			"query-in-loop",
			"patterns",
			"Detects repository/DB method calls inside loops (N+1 query anti-pattern)",
			core.SeverityMedium,
		),
	}
}

// AnalyzeFile is a no-op: whether a "repo" talks to a database is a question
// about its type, answered in AnalyzeGoProject.
func (r *QueryInLoopRule) AnalyzeFile(_ *core.FileContext) []*core.Violation {
	return nil
}

// RequiresSSA reports that typed syntax is enough for this rule.
func (r *QueryInLoopRule) RequiresSSA() bool { return false }

// AnalyzeGoProject walks the loops of every loaded file.
func (r *QueryInLoopRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	reach := storageReach{}
	helpers := queryHelpers(ctx, reach)
	return rules.AnalyzeTypedRunFiles(ctx, r.Name(), func(file *core.FileContext, info *types.Info) []*core.Violation {
		return r.analyzeFile(file, info, reach, helpers)
	})
}

// queryHelpers maps the functions of the project that read through a
// data-access call themselves (outside a function literal) to that call,
// "repo.Get". A loop calling one of them from its own package queries on
// every iteration as much as a loop calling the repository. A helper that
// only writes is left out: storing each item's own result (a pipeline
// persisting what it fetched) is no read to batch.
func queryHelpers(ctx *core.GoProjectContext, reach storageReach) map[*types.Func]queryHelper {
	helpers := make(map[*types.Func]queryHelper)
	for _, pkg := range ctx.Packages {
		if pkg == nil || pkg.Package == nil || pkg.Package.TypesInfo == nil {
			continue
		}
		info := pkg.Package.TypesInfo
		for _, file := range pkg.Files {
			if file.GoAST == nil || file.IsTestFile() {
				continue
			}
			for _, decl := range file.GoAST.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				obj, ok := info.Defs[fn.Name].(*types.Func)
				if !ok {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if _, nested := n.(*ast.FuncLit); nested || helpers[obj].call != "" {
						return false
					}
					if call, ok := n.(*ast.CallExpr); ok {
						if recv, method, ok := dataAccessCall(call, info, reach); ok && patternkit.ReadMethod.MatchString(method) {
							helpers[obj] = queryHelper{call: recv + "." + method, dir: filepath.Dir(file.Path),
								sources: openParams(fn, openedFrom(call, fn.Body, info, reach), info)}
						}
					}
					return true
				})
			}
		}
	}
	return helpers
}

// queryHelper is a function making a data-access call: the call, the
// directory of the file declaring the function, and the parameters naming
// the database it opens for the call, when it opens one from them.
type queryHelper struct {
	call, dir string
	sources   []int
}

// openName names a function opening a database or a connection to it.
var openName = regexp.MustCompile(`^(?:Open|Connect|Dial|New)`)

// openedFrom returns the call opening the handle a data-access call goes
// through, when body assigns the handle from a function of a storage package
// such as sql.Open; nil for a handle that comes from elsewhere.
func openedFrom(call *ast.CallExpr, body *ast.BlockStmt, info *types.Info, reach storageReach) *ast.CallExpr {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || info == nil || body == nil {
		return nil
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil
	}
	handle := info.Uses[ident]
	if handle == nil {
		return nil
	}
	var open *ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || open != nil || len(assign.Rhs) != 1 {
			return open == nil
		}
		rhs, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		fn := helpers.CalledFunc(rhs, info)
		if fn == nil || fn.Pkg() == nil || fn.Signature().Recv() != nil || !openName.MatchString(fn.Name()) || !reach.reaches(fn.Pkg()) {
			return true
		}
		for _, lhs := range assign.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && info.ObjectOf(id) == handle {
				open = rhs
			}
		}
		return open == nil
	})
	return open
}

// openParams returns the indices of the parameters of fn that the open call
// takes its database from.
func openParams(fn *ast.FuncDecl, open *ast.CallExpr, info *types.Info) []int {
	if open == nil {
		return nil
	}
	var sources []int
	index := 0
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			obj := info.Defs[name]
			for _, arg := range open.Args {
				if obj != nil && patternkit.MentionsObject(info, arg, obj) {
					sources = append(sources, index)
					break
				}
			}
			index++
		}
		if len(field.Names) == 0 {
			index++
		}
	}
	return sources
}

// usesObjectMatching reports an expression of exprs using an object that
// match accepts.
func usesObjectMatching(info *types.Info, exprs []ast.Expr, match func(types.Object) bool) bool {
	found := false
	for _, expr := range exprs {
		ast.Inspect(expr, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && match(info.ObjectOf(id)) {
				found = true
			}
			return !found
		})
	}
	return found
}

// declaredIn reports an object declared inside a loop statement: a range
// variable, a counter, a local of the body. An expression using one differs
// from iteration to iteration.
func declaredIn(loop ast.Node) func(types.Object) bool {
	return func(obj types.Object) bool {
		return obj != nil && obj.Pos() >= loop.Pos() && obj.Pos() < loop.End()
	}
}

// calledFunc returns the function or method a call names, nil for a call
// through a value (a func variable, an interface).
func calledFunc(call *ast.CallExpr, info *types.Info) *types.Func {
	fn := helpers.CalledFunc(call, info)
	if fn == nil {
		return nil
	}
	if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil && types.IsInterface(sig.Recv().Type()) {
		return nil
	}
	return fn
}

// analyzeFile walks loops and flags data-access calls directly inside them.
func (r *QueryInLoopRule) analyzeFile(ctx *core.FileContext, info *types.Info, reach storageReach, helpers map[*types.Func]queryHelper) []*core.Violation {
	var violations []*core.Violation
	loopDepth := 0
	currentFunc := ""
	var currentBody *ast.BlockStmt
	var loops []ast.Node
	// perIteration reports a database opened from what the innermost loop
	// iterates over: each iteration queries another database.
	perIteration := func(args []ast.Expr) bool {
		return info != nil && len(loops) > 0 && usesObjectMatching(info, args, declaredIn(loops[len(loops)-1]))
	}

	var inspect func(n ast.Node) bool
	inspect = func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			prevFunc, prevBody := currentFunc, currentBody
			currentFunc, currentBody = node.Name.Name, node.Body
			if node.Body != nil {
				ast.Inspect(node.Body, func(child ast.Node) bool {
					return inspect(child)
				})
			}
			currentFunc, currentBody = prevFunc, prevBody
			return false

		case *ast.ForStmt:
			// Init runs once, before the first iteration; Cond, Post and
			// Body run on every iteration.
			visitLoopPart(node.Init, inspect)
			if node.Cond == nil || retryLoop(node.Init, node.Cond) || windowWalk(node, info, func(call *ast.CallExpr) bool {
				if _, _, ok := dataAccessCall(call, info, reach); ok {
					return true
				}
				fn := calledFunc(call, info)
				return fn != nil && helpers[fn].call != ""
			}) {
				// A worker's loop, a page walk, a walk over windows, the
				// attempts of one operation: not one query per item.
				visitNestedLoops(node.Body, inspect)
				return false
			}
			loopDepth++
			loops = append(loops, node)
			for _, part := range []ast.Node{node.Cond, node.Post, node.Body} {
				visitLoopPart(part, inspect)
			}
			loops = loops[:len(loops)-1]
			loopDepth--
			return false

		case *ast.RangeStmt:
			// The range operand is evaluated once; only the body repeats.
			visitLoopPart(node.X, inspect)
			if _, events := types.Unalias(patternkit.TypeUnder(info, node.X)).(*types.Chan); events {
				// A worker taking events or ticks: one query per event.
				visitNestedLoops(node.Body, inspect)
				return false
			}
			loopDepth++
			loops = append(loops, node)
			visitLoopPart(node.Body, inspect)
			loops = loops[:len(loops)-1]
			loopDepth--
			return false

		case *ast.CallExpr:
			if loopDepth > 0 {
				if recv, method, ok := dataAccessCall(node, info, reach); ok {
					if open := openedFrom(node, currentBody, info, reach); open != nil && perIteration(open.Args) {
						return true
					}
					line := patternkit.LineFromNode(ctx, node)
					v := r.CreateViolation(ctx.RelPath, line,
						"data-access call '"+recv+"."+method+"' inside loop — likely N+1 (one DB round-trip per iteration)")
					v.WithCode(ctx.GetLine(line))
					v.WithSuggestion("Load data in a single batch query before the loop (e.g. WHERE id IN (...) / one query + in-memory join), or cache per-request")
					v.WithContext("pattern", "query_in_loop")
					if currentFunc != "" {
						v.WithContext("function", currentFunc)
					}
					violations = append(violations, v)
				} else if fn := calledFunc(node, info); fn != nil && helpers[fn].dir == filepath.Dir(ctx.Path) && !perIteration(sourceArgs(node, helpers[fn].sources)) {
					line := patternkit.LineFromNode(ctx, node)
					v := r.CreateViolation(ctx.RelPath, line,
						"call to '"+fn.Name()+"' inside loop — it queries through '"+helpers[fn].call+"' on every iteration (N+1)")
					v.WithCode(ctx.GetLine(line))
					v.WithSuggestion("Load what the helper reads in one batch query before the loop and pass it in, or cache per-request")
					v.WithContext("pattern", "query_in_loop")
					if currentFunc != "" {
						v.WithContext("function", currentFunc)
					}
					violations = append(violations, v)
				}
			}

		case *ast.BlockStmt:
			if loopDepth > 0 && patternkit.EndsInReturn(node) {
				// A block that returns runs once per loop at most: the
				// calls in it are no query per iteration. A loop inside
				// it counts again.
				saved := loopDepth
				loopDepth = 0
				for _, stmt := range node.List {
					visitLoopPart(stmt, inspect)
				}
				loopDepth = saved
				return false
			}

		case *ast.FuncLit:
			return false
		}
		return true
	}

	ast.Inspect(ctx.GoAST, inspect)
	return violations
}

// sourceArgs returns the arguments of a call at the given indices.
func sourceArgs(call *ast.CallExpr, indices []int) []ast.Expr {
	var args []ast.Expr
	for _, i := range indices {
		if i < len(call.Args) {
			args = append(args, call.Args[i])
		}
	}
	return args
}

// visitNestedLoops runs inspect over the loops inside a body that is not
// itself a loop over items.
func visitNestedLoops(body ast.Node, inspect func(ast.Node) bool) {
	visitLoopPart(body, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			return inspect(n)
		}
		return true
	})
}

var retryCounter = regexp.MustCompile(`(?i)attempt|retr|tries`)

// retryLoop reports a loop counting attempts: its init or condition names
// a variable or a limit like attempt, retry, maxTries.
func retryLoop(init ast.Stmt, cond ast.Expr) bool {
	found := false
	for _, part := range []ast.Node{init, cond} {
		if part == nil {
			continue
		}
		ast.Inspect(part, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && retryCounter.MatchString(id.Name) {
				found = true
			}
			return !found
		})
	}
	return found
}

// windowWalk reports a loop that goes through a span window by window:
//
//	for next < end {
//		stop, err := fetch(ctx, next, span)
//		...
//		next = stop
//	}
//
// The condition compares a number with the end of the span, and the body moves
// that number by a step it computes: there is no list of items to query at
// once. A step of a constant and an element taken at the position (ids[next])
// are a walk over items, and a value a query answers with (the parent of a
// row) is a chain of queries.
func windowWalk(loop *ast.ForStmt, info *types.Info, queries func(*ast.CallExpr) bool) bool {
	if info == nil || loop.Post != nil {
		return false
	}
	cond, ok := ast.Unparen(loop.Cond).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	var position ast.Expr
	switch cond.Op {
	case token.LSS, token.LEQ:
		position = cond.X
	case token.GTR, token.GEQ:
		position = cond.Y
	default:
		return false
	}
	ident, ok := ast.Unparen(position).(*ast.Ident)
	if !ok {
		return false
	}
	cursor := info.Uses[ident]
	if _, isVar := cursor.(*types.Var); !isVar {
		return false
	}
	moved, counted := false, false
	eachAssignment(loop.Body, func(assign *ast.AssignStmt, target, value ast.Expr) {
		if id, ok := target.(*ast.Ident); !ok || info.Uses[id] != cursor {
			return
		}
		if stepsByWindow(loop.Body, info, assign.Tok, value, cursor, queries) {
			moved = true
		} else {
			counted = true
		}
	})
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IncDecStmt:
			if id, ok := node.X.(*ast.Ident); ok && info.Uses[id] == cursor {
				counted = true
			}
		case *ast.IndexExpr:
			if id, ok := ast.Unparen(node.Index).(*ast.Ident); ok && info.Uses[id] == cursor {
				counted = true
			}
		}
		return !counted
	})
	return moved && !counted
}

// stepsByWindow reports an assignment to cursor that moves it by a computed
// step: next += n, next = next + span, or next = stop, where stop was computed
// in the loop from next.
func stepsByWindow(body *ast.BlockStmt, info *types.Info, tok token.Token, value ast.Expr, cursor types.Object, queries func(*ast.CallExpr) bool) bool {
	computed := func(expr ast.Expr) bool {
		return !helpers.ContainsNode[*ast.CallExpr](expr, queries)
	}
	if tok == token.ADD_ASSIGN {
		return info.Types[value].Value == nil && computed(value)
	}
	if tok != token.ASSIGN {
		return false
	}
	if id, ok := ast.Unparen(value).(*ast.Ident); ok {
		stop, found := info.Uses[id], false
		eachAssignment(body, func(_ *ast.AssignStmt, target, from ast.Expr) {
			if id, ok := target.(*ast.Ident); ok && stop != nil && info.ObjectOf(id) == stop {
				found = found || fromCursor(info, from, cursor) && computed(from)
			}
		})
		return found
	}
	return fromCursor(info, value, cursor) && computed(value)
}

// fromCursor reports an expression computing the next position from cursor:
// a call given it, or its sum with a step that is no constant.
func fromCursor(info *types.Info, expr ast.Expr, cursor types.Object) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		for _, arg := range e.Args {
			if patternkit.MentionsObject(info, arg, cursor) {
				return true
			}
		}
	case *ast.BinaryExpr:
		return e.Op == token.ADD && info.Types[e.X].Value == nil && info.Types[e.Y].Value == nil && patternkit.MentionsObject(info, e, cursor)
	}
	return false
}

// eachAssignment calls visit with every target assigned in a loop body and the
// value it gets: the call itself for each target of a call with many results.
func eachAssignment(body *ast.BlockStmt, visit func(assign *ast.AssignStmt, target, value ast.Expr)) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		if assign, ok := n.(*ast.AssignStmt); ok {
			for i, target := range assign.Lhs {
				value := assign.Rhs[0]
				if len(assign.Rhs) == len(assign.Lhs) {
					value = assign.Rhs[i]
				}
				visit(assign, target, value)
			}
		}
		return true
	})
}

// visitLoopPart runs inspect over one part of a loop statement. A nested
// function literal has its own scope: calls there may run async or batched.
func visitLoopPart(part ast.Node, inspect func(ast.Node) bool) {
	if part == nil {
		return
	}
	ast.Inspect(part, func(child ast.Node) bool {
		if _, ok := child.(*ast.FuncLit); ok {
			return false
		}
		return inspect(child)
	})
}

// dataAccessCall returns (receiver, method, true) if call is recv.Method(...) where recv looks
// like a data-access object (field или переменная-репозиторий/БД). Извлекает имя ближайшего
// receiver'а: для s.repo.Get → "repo", для groupRepo.List → "groupRepo".
func dataAccessCall(call *ast.CallExpr, info *types.Info, reach storageReach) (string, string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	method := sel.Sel.Name
	recvName := ""
	switch x := sel.X.(type) {
	case *ast.Ident: // groupRepo.List(...)
		recvName = x.Name
	case *ast.SelectorExpr: // s.repo.Get(...) → ближайшее поле "repo"
		recvName = x.Sel.Name
	default:
		return "", "", false
	}
	if !patternkit.IsDataAccessReceiver(recvName) {
		return "", "", false
	}
	if pkg, ok := concreteReceiverPackage(sel.X, info); ok && !reach.reaches(pkg) {
		return "", "", false
	}
	if pureRepositoryFunc(sel, info) {
		return "", "", false
	}
	return recvName, method, true
}

// pureRepositoryFunc reports a package-level function of a repository
// package that takes neither a context nor a database handle - an error
// classifier, a key builder, a constructor: it has nothing to query with.
// One that queries through a package-level connection is taken for such.
func pureRepositoryFunc(sel *ast.SelectorExpr, info *types.Info) bool {
	if info == nil {
		return false
	}
	if _, isPkg := info.Uses[helpers.IdentOf(sel.X)].(*types.PkgName); !isPkg {
		return false
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return false
	}
	params := sig.Params()
	for v := range params.Variables() {
		switch t := types.Unalias(v.Type()).(type) {
		case *types.Named:
			if name := t.Obj().Name(); name == "Context" || strings.HasSuffix(name, "DB") || strings.HasSuffix(name, "Tx") || name == "Conn" || name == "Pool" {
				return false
			}
			if iface, ok := t.Underlying().(*types.Interface); ok && connectionInterface(iface) {
				return false
			}
		case *types.Pointer:
			if !plainData(t.Elem(), map[types.Type]bool{}) {
				return false
			}
		case *types.Interface:
			return false
		}
	}
	return true
}

// plainData reports a type that holds values only: no interface, function,
// channel or unsafe pointer anywhere inside it, so nothing to reach a database
// through. Every handle has one of them - sql.DB its connector, a client its
// transport.
func plainData(t types.Type, seen map[types.Type]bool) bool {
	if seen[t] {
		return true // judged where it was first met
	}
	seen[t] = true
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() != types.UnsafePointer
	case *types.Pointer:
		return plainData(u.Elem(), seen)
	case *types.Slice:
		return plainData(u.Elem(), seen)
	case *types.Array:
		return plainData(u.Elem(), seen)
	case *types.Map:
		return plainData(u.Key(), seen) && plainData(u.Elem(), seen)
	case *types.Struct:
		for field := range u.Fields() {
			if !plainData(field.Type(), seen) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// connectionInterface reports an interface with a method that can send a query:
// it takes a context, or takes arguments and answers in the types of a database
// client - ExecContext(ctx, ...), Exec(query, ...) (sql.Result, error). A
// method without arguments only hands out what the value holds: the rows of a
// query already made know their connection (pgx.Rows.Conn).
func connectionInterface(iface *types.Interface) bool {
	for method := range iface.Methods() {
		sig := method.Signature()
		for param := range sig.Params().Variables() {
			if helpers.IsContextType(param.Type()) {
				return true
			}
		}
		if sig.Params().Len() == 0 {
			continue
		}
		for result := range sig.Results().Variables() {
			if clientType(result.Type()) {
				return true
			}
		}
	}
	return false
}

// clientType reports a type of a database client that can do something, also
// behind a pointer. Plain data of such a package (http.Header) and its name for
// any value (driver.Value) are no client.
func clientType(t types.Type) bool {
	named, ok := types.Unalias(helpers.DerefType(t)).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || !isStoragePackage(named.Obj().Pkg().Path()) {
		return false
	}
	if iface, ok := named.Underlying().(*types.Interface); ok {
		return !iface.Empty()
	}
	return !plainData(named, map[types.Type]bool{})
}

// concreteReceiverPackage returns the package whose code runs for a call on
// expr: the package defining expr's concrete named type, or the imported
// package when expr names one. ok is false when that code is not known at the
// call site - an interface, a type parameter, or no type information.
func concreteReceiverPackage(expr ast.Expr, info *types.Info) (*types.Package, bool) {
	if info == nil {
		return nil, false
	}
	if ident, isIdent := expr.(*ast.Ident); isIdent {
		if pkgName, isPkg := info.Uses[ident].(*types.PkgName); isPkg {
			return pkgName.Imported(), true
		}
	}
	t := info.TypeOf(expr)
	for t != nil {
		switch v := types.Unalias(t).(type) {
		case *types.Pointer:
			t = v.Elem()
		case *types.Named:
			if types.IsInterface(v) || v.Obj().Pkg() == nil {
				return nil, false
			}
			return v.Obj().Pkg(), true
		default:
			return nil, false
		}
	}
	return nil, false
}
