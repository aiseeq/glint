package duplication

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
)

type inlineExprSite struct {
	expr ast.Expr
	best *inlineExprCandidate
	args []ast.Expr
	pkg  string
}

// inlineExprPendingSite is an expression of the project in a place of the
// grammar whose head matches the head of library expressions; lit is the
// innermost function literal around it.
type inlineExprPendingSite struct {
	expr    ast.Expr
	lit     *ast.FuncLit
	indices []int
	utcObj  types.Object
	utcRHS  ast.Expr
}

// inlineExprLocal is a local variable declared by x := rhs inside the
// function literal lit, nil for the function itself.
type inlineExprLocal struct {
	rhs ast.Expr
	lit *ast.FuncLit
	// part is the method of time.Time that returns the variable where the
	// declaration is year, month, day := t.Date(), and rhs its receiver.
	part string
}

// inlineExprFunctionScan is what the sites of a function are checked
// against: the variables something writes, the locals x := R; results are
// the named results of the function (nil) and of its function literals.
type inlineExprFunctionScan struct {
	writes    map[types.Object]bool
	results   map[*ast.FuncLit][]types.Object
	localDefs map[types.Object]inlineExprLocal
	pending   []inlineExprPendingSite
	// assigned are the values = gives to a local, and odd the variables
	// something else writes.
	assigned map[types.Object][]ast.Expr
	odd      map[types.Object]bool
}

func (r *DuplicateFuncOfLibraryRule) inlineExprDuplicates(ctx *core.GoProjectContext, file *core.FileContext, info *types.Info, fd *ast.FuncDecl, lib *moduleLibrary) []*core.Violation {
	if len(lib.inlineExpr) == 0 {
		return nil
	}
	// The scope of the function, from which the scope of every expression is
	// found; go/packages records it.
	scope := info.Scopes[fd.Type]
	if scope == nil {
		return nil
	}
	scan := inlineExprScanFunction(fd, info, lib)
	sites := make([]inlineExprSite, 0, len(scan.pending))
	// The locals available to an expression depend only on its function
	// literal.
	available := map[*ast.FuncLit]map[types.Object]inlineExprLocal{}
	for _, p := range scan.pending {
		locals, ok := available[p.lit]
		if !ok {
			locals = scan.availableLocals(info, p.lit)
			available[p.lit] = locals
		}
		m := inlineExprSiteMatcher{info: info, scan: scan, at: scope.Innermost(p.expr.Pos()), pos: p.expr.Pos(), lit: p.lit, locals: locals, utcObj: p.utcObj, utcRHS: p.utcRHS}
		if site, ok := m.site(p, file, lib); ok {
			sites = append(sites, site)
		}
	}
	return inlineExprReportSites(r, ctx, file, fd, sites)
}

func inlineExprScanFunction(fd *ast.FuncDecl, info *types.Info, lib *moduleLibrary) *inlineExprFunctionScan {
	scan := &inlineExprFunctionScan{writes: map[types.Object]bool{}, results: map[*ast.FuncLit][]types.Object{}, localDefs: map[types.Object]inlineExprLocal{}, assigned: map[types.Object][]ast.Expr{}, odd: map[types.Object]bool{}}
	w := writeScan{info: info, written: scan.writes}
	odd := writeScan{info: info, written: scan.odd}
	scan.namedResults(info, nil, fd.Type)
	inspectPath(fd.Body, func(path []ast.Node) bool {
		n := path[len(path)-1]
		w.visit(n)
		if !scan.assigns(info, n) {
			odd.visit(n)
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			scan.namedResults(info, x, x.Type)
		case *ast.ReturnStmt:
			// return with values writes the named results of its function.
			if len(x.Results) > 0 {
				for _, o := range scan.results[innermostFuncLit(path)] {
					scan.writes[o] = true
				}
			}
		case *ast.AssignStmt:
			// x := R, also one of a parallel :=; a variable := declares again
			// it writes (writeScan).
			if x.Tok == token.DEFINE && len(x.Lhs) == len(x.Rhs) {
				for k, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && info.Defs[id] != nil {
						scan.localDefs[info.Defs[id]] = inlineExprLocal{rhs: x.Rhs[k], lit: innermostFuncLit(path)}
					}
				}
			}
			scan.dateParts(info, x, innermostFuncLit(path))
		case ast.Expr:
			if indices := inlineExprCandidates(info, x, lib); len(indices) > 0 && inlineExprPlace(info, path) {
				obj, rhs := inlineExprPreviousUTC(fd, info, path)
				scan.pending = append(scan.pending, inlineExprPendingSite{expr: x, lit: innermostFuncLit(path), indices: indices, utcObj: obj, utcRHS: rhs})
			}
		}
		return true
	})
	return scan
}

// assigns records what x = R gives to a local, for one of the forms that give
// it a value and do nothing else to it.
func (s *inlineExprFunctionScan) assigns(info *types.Info, n ast.Node) bool {
	stmt, ok := n.(*ast.AssignStmt)
	if !ok || stmt.Tok != token.ASSIGN || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return false
	}
	id, ok := stmt.Lhs[0].(*ast.Ident)
	if !ok || info.Uses[id] == nil {
		return false
	}
	s.assigned[info.Uses[id]] = append(s.assigned[info.Uses[id]], stmt.Rhs[0])
	return true
}

// dateParts records the variables of year, month, day := t.Date().
func (s *inlineExprFunctionScan) dateParts(info *types.Info, stmt *ast.AssignStmt, lit *ast.FuncLit) {
	if stmt.Tok != token.DEFINE || len(stmt.Lhs) != 3 || len(stmt.Rhs) != 1 {
		return
	}
	recv, ok := inlineExprTimeCall(info, stmt.Rhs[0], "(time.Time).Date")
	if !ok {
		return
	}
	for i, part := range []string{"Year", "Month", "Day"} {
		if id, ok := stmt.Lhs[i].(*ast.Ident); ok && info.Defs[id] != nil {
			s.localDefs[info.Defs[id]] = inlineExprLocal{rhs: recv, lit: lit, part: "(time.Time)." + part}
		}
	}
}

// reassignedUTC reports a variable that several statements of its function
// give a value, and each gives it a time in UTC, whichever of them ran last. A
// function literal that does not declare it runs at another time.
func (s *inlineExprFunctionScan) reassignedUTC(info *types.Info, obj types.Object, lit *ast.FuncLit) bool {
	return len(s.assigned[obj]) > 0 && s.localDefs[obj].lit == lit && s.alwaysUTC(info, obj, map[types.Object]bool{})
}

// alwaysUTC reports a local that holds nothing but times in UTC.
func (s *inlineExprFunctionScan) alwaysUTC(info *types.Info, obj types.Object, seen map[types.Object]bool) bool {
	def, ok := s.localDefs[obj]
	if !ok || def.part != "" || s.odd[obj] || seen[obj] {
		return false
	}
	seen[obj] = true
	defer delete(seen, obj)
	for _, value := range append([]ast.Expr{def.rhs}, s.assigned[obj]...) {
		if recv, _ := inlineExprTimeCall(info, value, "(time.Time).UTC"); recv != nil {
			continue
		}
		id, ok := ast.Unparen(value).(*ast.Ident)
		if !ok || !s.alwaysUTC(info, info.Uses[id], seen) {
			return false
		}
	}
	return true
}

// inlineExprTimeCall returns the receiver of a call of the method of time.Time
// without arguments, and nil for another expression; value reports a receiver
// that is a time.Time, not a pointer to one.
func inlineExprTimeCall(info *types.Info, e ast.Expr, method string) (recv ast.Expr, value bool) {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil, false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	selection := info.Selections[sel]
	if selection == nil || objectText(selection.Obj()) != method {
		return nil, false
	}
	return sel.X, !selection.Indirect()
}

// A single assignment immediately before the whole RHS proves its value at
// the site. Reject every other write or address-taking in the function.
func inlineExprPreviousUTC(fd *ast.FuncDecl, info *types.Info, path []ast.Node) (types.Object, ast.Expr) {
	if len(path) < 3 {
		return nil, nil
	}
	stmt, ok := path[len(path)-2].(*ast.AssignStmt)
	if !ok || len(stmt.Rhs) != 1 || stmt.Rhs[0] != path[len(path)-1] || len(stmt.Lhs) != 1 {
		return nil, nil
	}
	block, ok := path[len(path)-3].(*ast.BlockStmt)
	if !ok {
		return nil, nil
	}
	i := slices.Index(block.List, ast.Stmt(stmt))
	if i <= 0 {
		return nil, nil
	}
	prev, ok := block.List[i-1].(*ast.AssignStmt)
	if !ok || prev.Tok != token.ASSIGN || len(prev.Lhs) != 1 || len(prev.Rhs) != 1 {
		return nil, nil
	}
	id, ok := prev.Lhs[0].(*ast.Ident)
	if !ok || info.Uses[id] == nil {
		return nil, nil
	}
	source, ok := inlineExprTimeCall(info, prev.Rhs[0], "(time.Time).UTC")
	if !ok {
		return nil, nil
	}
	recv, ok := ast.Unparen(source).(*ast.Ident)
	if !ok || info.Uses[recv] != info.Uses[id] {
		return nil, nil
	}
	writes := make(map[types.Object]bool)
	w := writeScan{info: info, written: writes}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if n != prev {
			w.visit(n)
		}
		return true
	})
	if writes[info.Uses[id]] {
		return nil, nil
	}
	return info.Uses[id], prev.Rhs[0]
}

func (s *inlineExprFunctionScan) namedResults(info *types.Info, lit *ast.FuncLit, ft *ast.FuncType) {
	if ft.Results == nil {
		return
	}
	for _, field := range ft.Results.List {
		for _, name := range field.Names {
			s.results[lit] = append(s.results[lit], info.Defs[name])
		}
	}
}

// availableLocals are the locals x := R an expression in the function
// literal lit may read through R: no function literal lies between the
// declaration and the expression (it runs later: after a return wrote a named
// result, as a deferred call, in a later pass of a loop whose variable is one
// for all passes before go 1.22) and nothing writes x. The variables of R are
// arguments of the call, checked as arguments; R reads only values
// (inlineExprReadsValues): what a slice, a map, a channel or a pointer refers
// to may change between x := R and the expression (slices.Reverse, delete)
// with no write of a variable, and the call would read the changed content.
func (s *inlineExprFunctionScan) availableLocals(info *types.Info, lit *ast.FuncLit) map[types.Object]inlineExprLocal {
	locals := map[types.Object]inlineExprLocal{}
	for obj, def := range s.localDefs {
		if def.lit == lit && !s.writes[obj] && inlineExprReadsValues(info, def.rhs) {
			locals[obj] = def
		}
	}
	return locals
}

// inlineExprReadsValues reports an expression whose variables and chains of
// fields hold values that share no part with another variable: no slice,
// map, channel, pointer, interface or function, in no struct or array.
// time.Time holds its zone by a pointer, but no function of the program
// changes a zone; time.UTC is the one package variable of the grammar.
func inlineExprReadsValues(info *types.Info, e ast.Expr) bool {
	values := true
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if selection := info.Selections[x]; selection != nil && selection.Kind() == types.FieldVal {
				values = values && inlineExprPlainValue(selection.Type())
				return false
			}
		case *ast.Ident:
			if v, ok := info.Uses[x].(*types.Var); ok && !inlineExprStableVar(v) {
				values = values && inlineExprPlainValue(v.Type())
			}
		}
		return values
	})
	return values
}

// inlineExprPlainValue reports a type whose value a copy holds whole.
func inlineExprPlainValue(t types.Type) bool {
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "time" && named.Obj().Name() == "Time" {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() != types.UnsafePointer
	case *types.Array:
		return inlineExprPlainValue(u.Elem())
	case *types.Struct:
		for field := range u.Fields() {
			if !inlineExprPlainValue(field.Type()) {
				return false
			}
		}
		return true
	}
	return false
}

func innermostFuncLit(path []ast.Node) *ast.FuncLit {
	for i := len(path) - 1; i >= 0; i-- {
		if lit, ok := path[i].(*ast.FuncLit); ok {
			return lit
		}
	}
	return nil
}

// inlineExprPlace reports an expression, the last node of path, in a place
// of the grammar: after the parentheses and the operands of &&, || and ! it
// stands in, the whole right side of := or of = to a local, a whole value of
// var, a whole result of return, a whole condition of if or for, a whole
// argument of a call, a value of a keyed literal, the base of a selector; and in no function literal of
// a defer statement, which runs when the function returns. The expression has one value, of no function type: it is no
// left side, no function of a call, no part of a statement of if or for.
func inlineExprPlace(info *types.Info, path []ast.Node) bool {
	deferred := false
	for _, n := range path {
		switch n.(type) {
		case *ast.DeferStmt:
			deferred = true
		case *ast.FuncLit:
			if deferred {
				return false
			}
		}
	}
	i := len(path) - 1
	for inlineExprTransparent(path[i-1]) {
		i--
	}
	switch parent := path[i-1].(type) {
	case *ast.AssignStmt:
		if parent.Tok == token.DEFINE {
			return true
		}
		// The expression is on the right: no left side is a call or an
		// operator of the grammar.
		k := slices.IndexFunc(parent.Rhs, func(rhs ast.Expr) bool { return rhs == path[i] })
		id, ok := parent.Lhs[k].(*ast.Ident)
		if parent.Tok != token.ASSIGN || !ok {
			return false
		}
		v, ok := info.Uses[id].(*types.Var)
		return ok && inlineExprLocalVar(v)
	case *ast.ValueSpec, *ast.ReturnStmt, *ast.IfStmt, *ast.ForStmt, *ast.SelectorExpr:
		return true
	case *ast.KeyValueExpr:
		return parent.Value == path[i]
	case *ast.CallExpr:
		return !info.Types[parent.Fun].IsType()
	}
	return false
}

// inlineExprTransparent reports a node an expression stands in without
// changing its place: parentheses, && and || and !.
func inlineExprTransparent(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.ParenExpr:
		return true
	case *ast.BinaryExpr:
		return x.Op == token.LAND || x.Op == token.LOR
	case *ast.UnaryExpr:
		return x.Op == token.NOT
	}
	return false
}

// inlineExprSiteMatcher matches an expression at pos, in scope at, against
// library expressions; locals are the locals it may read through their
// declarations.
type inlineExprSiteMatcher struct {
	info   *types.Info
	scan   *inlineExprFunctionScan
	at     *types.Scope
	pos    token.Pos
	locals map[types.Object]inlineExprLocal
	args   []ast.Expr
	// past reports a match that read a local through its declaration, where
	// a variable may have had another value.
	past   bool
	lit    *ast.FuncLit
	utcObj types.Object
	utcRHS ast.Expr
}

func (m *inlineExprSiteMatcher) site(p inlineExprPendingSite, file *core.FileContext, lib *moduleLibrary) (inlineExprSite, bool) {
	if m.at == nil {
		return inlineExprSite{}, false
	}
	var best inlineExprSite
	for _, idx := range p.indices {
		candidate := &lib.inlineExpr[idx]
		m.args, m.past = make([]ast.Expr, len(candidate.Params)), false
		if !m.match(&candidate.Body, p.expr) || !m.arguments() {
			continue
		}
		pkg, ok := inlineExprPackageName(file.GoAST, m.at, m.pos, candidate.match())
		if !ok {
			continue
		}
		if best.best == nil || libraryMatchLess(candidate.match(), best.best.match()) {
			best = inlineExprSite{expr: p.expr, best: candidate, args: m.args, pkg: pkg}
		}
	}
	return best, best.best != nil
}

// match matches e against the library expression pattern: a parameter takes
// the expression in its place, the same one at every place; a local of the
// project stands for its declaration where the pattern needs more than a
// variable.
func (m *inlineExprSiteMatcher) match(pattern *inlineExprNode, e ast.Expr) bool {
	e = ast.Unparen(e)
	if pattern.Kind == "param" {
		if inlineExprTypeOf(m.info, e) != pattern.Type {
			return false
		}
		if m.args[pattern.Param] == nil {
			m.args[pattern.Param] = e
			return true
		}
		return inlineExprSameArgument(m.info, m.args[pattern.Param], e)
	}
	if id, ok := e.(*ast.Ident); ok {
		if m.utcObj != nil && m.info.Uses[id] == m.utcObj {
			if _, ok := inlineExprSavedUTC(m.info, pattern, m.utcRHS); ok {
				return m.match(pattern.Args[0].Args[0], e)
			}
		}
		if local, ok := m.locals[m.info.Uses[id]]; ok {
			rhs := local.rhs
			m.past = true
			if local.part != "" {
				return pattern.Kind == "call" && len(pattern.Args) == 1 && pattern.Args[0].Kind == "selector" && pattern.Args[0].Text == local.part && m.match(pattern.Args[0].Args[0], rhs)
			}
			// A saved UTC value is already the result of UTC. Pass that
			// value to the library instead of re-reading its original source.
			if recv, ok := inlineExprSavedUTC(m.info, pattern, rhs); ok && !m.argument(recv) {
				return m.match(pattern.Args[0].Args[0], e)
			}
			return m.match(pattern, rhs)
		}
		if inlineExprUTCOfParam(pattern) && m.scan.reassignedUTC(m.info, m.info.Uses[id], m.lit) {
			return m.match(pattern.Args[0].Args[0], e)
		}
	}
	operands, ok := m.head(pattern, e)
	if !ok || len(operands) != len(pattern.Args) || inlineExprTypeOf(m.info, e) != pattern.Type {
		return false
	}
	for i, operand := range operands {
		if !m.match(pattern.Args[i], operand) {
			return false
		}
	}
	return true
}

func inlineExprSavedUTC(info *types.Info, pattern *inlineExprNode, rhs ast.Expr) (ast.Expr, bool) {
	if !inlineExprUTCOfParam(pattern) {
		return nil, false
	}
	return inlineExprTimeCall(info, rhs, "(time.Time).UTC")
}

// inlineExprUTCOfParam reports the pattern t.UTC() of a parameter t.
func inlineExprUTCOfParam(pattern *inlineExprNode) bool {
	if pattern.Kind != "call" || len(pattern.Args) != 1 {
		return false
	}
	head := pattern.Args[0]
	return head.Kind == "selector" && head.Text == "(time.Time).UTC" && len(head.Args) == 1 && head.Args[0].Kind == "param"
}

// head reports whether e has the head of the pattern node and lists its
// operands.
func (m *inlineExprSiteMatcher) head(pattern *inlineExprNode, e ast.Expr) ([]ast.Expr, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		return nil, pattern.Kind == "literal" && inlineExprLiteralText(m.info, x) == pattern.Text
	case *ast.Ident:
		return nil, m.objectHead(pattern, m.info.Uses[x])
	case *ast.SelectorExpr:
		// The receiver, a time.Time value in the pattern, is matched with
		// its type: through a pointer it has another one.
		if selection := m.info.Selections[x]; selection != nil {
			return []ast.Expr{x.X}, pattern.Kind == "selector" && objectText(selection.Obj()) == pattern.Text
		}
		return nil, m.objectHead(pattern, m.info.Uses[x.Sel])
	case *ast.BinaryExpr:
		return []ast.Expr{x.X, x.Y}, pattern.Kind == "binary" && x.Op.String() == pattern.Text
	case *ast.UnaryExpr:
		return []ast.Expr{x.X}, pattern.Kind == "unary" && x.Op.String() == pattern.Text
	case *ast.CallExpr:
		return append([]ast.Expr{x.Fun}, x.Args...), pattern.Kind == "call"
	}
	return nil, false
}

func (m *inlineExprSiteMatcher) objectHead(pattern *inlineExprNode, o types.Object) bool {
	switch pattern.Kind {
	case "builtin":
		builtin, ok := o.(*types.Builtin)
		return ok && builtin.Name() == pattern.Text
	case "object":
		switch obj := o.(type) {
		case *types.Const:
			return objectText(obj)+"="+exactValue(obj.Val())+":"+typeText(obj.Type()) == pattern.Text
		case *types.Var:
			return inlineExprStableVar(obj) && objectText(obj) == pattern.Text
		case *types.Func:
			return objectText(obj) == pattern.Text
		}
	}
	return false
}

// arguments reports arguments of the grammar: each a variable, or a chain of
// fields of its value with no pointer on the way, that is a parameter or a
// local of the function, written by nothing after its declaration, and whose
// name means the same variable at the expression. Every parameter of a
// library function is read, so every argument is found.
func (m *inlineExprSiteMatcher) arguments() bool {
	for _, arg := range m.args {
		if !m.argument(arg) {
			return false
		}
	}
	return true
}

func (m *inlineExprSiteMatcher) argument(e ast.Expr) bool {
	for {
		switch x := ast.Unparen(e).(type) {
		case *ast.Ident:
			v, ok := m.info.Uses[x].(*types.Var)
			if !ok || !inlineExprLocalVar(v) || m.scan.writes[v] && v != m.utcObj && (m.past || !m.scan.reassignedUTC(m.info, v, m.lit)) {
				return false
			}
			_, found := m.at.LookupParent(x.Name, m.pos)
			return found == v
		case *ast.SelectorExpr:
			// A method value has a function type no argument has.
			selection := m.info.Selections[x]
			if selection == nil || selection.Indirect() {
				return false
			}
			e = x.X
		default:
			return false
		}
	}
}

// inlineExprSameArgument reports one variable or one chain of fields of it.
func inlineExprSameArgument(info *types.Info, a, b ast.Expr) bool {
	switch x := ast.Unparen(a).(type) {
	case *ast.Ident:
		y, ok := ast.Unparen(b).(*ast.Ident)
		return ok && info.Uses[x] == info.Uses[y]
	case *ast.SelectorExpr:
		y, ok := ast.Unparen(b).(*ast.SelectorExpr)
		return ok && info.Selections[x] != nil && info.Selections[y] != nil && info.Selections[x].Obj() == info.Selections[y].Obj() && inlineExprSameArgument(info, x.X, y.X)
	}
	return false
}

// inlineExprPackageName is the name the call takes for the package of the
// library function at pos: the name of its import where that name means the
// import there, the name of the package where the file does not import it
// and that name means nothing at pos: no import of another package, no
// variable of the package, no local declared before pos.
func inlineExprPackageName(file *ast.File, at *types.Scope, pos token.Pos, match libraryMatch) (string, bool) {
	imported := false
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil || importPath != match.importPath {
			continue
		}
		name := match.packageName
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "_" {
			continue
		}
		imported = true
		// A file declares one package name once: the one found is this
		// import.
		if _, obj := at.LookupParent(name, pos); obj != nil {
			if _, ok := obj.(*types.PkgName); ok {
				return name, true
			}
		}
	}
	if imported {
		return "", false
	}
	_, obj := at.LookupParent(match.packageName, pos)
	return match.packageName, obj == nil
}

func inlineExprReportSites(r *DuplicateFuncOfLibraryRule, ctx *core.GoProjectContext, file *core.FileContext, fd *ast.FuncDecl, sites []inlineExprSite) []*core.Violation {
	// Keep the largest expression at each source location and remove matches
	// nested inside a larger match.
	slices.SortFunc(sites, func(a, b inlineExprSite) int {
		if a.expr.Pos() != b.expr.Pos() {
			return int(a.expr.Pos() - b.expr.Pos())
		}
		return int(b.expr.End() - a.expr.End())
	})
	var out []*core.Violation
	var enclosingEnd token.Pos
	for _, site := range sites {
		if site.expr.Pos() < enclosingEnd {
			continue
		}
		enclosingEnd = site.expr.End()
		line := ctx.FileSet.Position(site.expr.Pos()).Line
		if file.IsSuppressed(line, r.Name()) {
			continue
		}
		args, err := inlineExprArgs(site.args)
		if err != nil {
			r.warnLibraryInput(file.RelPath, "format inline expression arguments", err)
			continue
		}
		call := site.pkg + "." + site.best.Name + "(" + args + ")"
		v := r.CreateViolation(file.RelPath, line, "Expression in function "+funcDisplayName(fd)+" duplicates expression from library function "+site.best.Name+" — call "+call+" instead")
		v.WithCode(strings.TrimSpace(file.GetLine(line)))
		v.WithSuggestion("Call " + call + " instead of keeping this expression")
		out = append(out, v)
	}
	return out
}

// inlineExprKey is the head of an expression: its kind, its text and how many
// operands it has. The library expressions are found by it; their type is
// compared only for an expression of the project whose head they share, the
// text of a type being dear to build for every expression.
type inlineExprKey struct {
	kind, text string
	args       int
}

func inlineExprIndexKey(n *inlineExprNode) inlineExprKey {
	return inlineExprKey{kind: n.Kind, text: n.Text, args: len(n.Args)}
}

// inlineExprHead is the head of an expression of the project that may be the
// root of a library expression: a call, a binary or a unary operator.
func inlineExprHead(e ast.Expr) (inlineExprKey, bool) {
	switch x := e.(type) {
	case *ast.CallExpr:
		return inlineExprKey{kind: "call", args: len(x.Args) + 1}, true
	case *ast.BinaryExpr:
		return inlineExprKey{kind: "binary", text: x.Op.String(), args: 2}, true
	case *ast.UnaryExpr:
		return inlineExprKey{kind: "unary", text: x.Op.String(), args: 1}, true
	}
	return inlineExprKey{}, false
}

// inlineExprCandidates are the library expressions with the head and the
// type of e.
func inlineExprCandidates(info *types.Info, e ast.Expr, lib *moduleLibrary) []int {
	key, ok := inlineExprHead(e)
	if !ok {
		return nil
	}
	indices := lib.inlineExprByKey[key]
	if len(indices) == 0 {
		return nil
	}
	typ := inlineExprTypeOf(info, e)
	var typed []int
	for _, i := range indices {
		if lib.inlineExpr[i].Body.Type == typ {
			typed = append(typed, i)
		}
	}
	return typed
}

func (c *inlineExprCandidate) match() libraryMatch {
	return libraryMatch{name: c.Name, module: c.module, packageName: c.Package, importPath: c.ImportPath}
}

func inlineExprArgs(args []ast.Expr) (string, error) {
	out := make([]string, len(args))
	for i, arg := range args {
		var b bytes.Buffer
		if err := format.Node(&b, token.NewFileSet(), arg); err != nil {
			return "", fmt.Errorf("format inline expression argument %d: %w", i, err)
		}
		out[i] = b.String()
	}
	return strings.Join(out, ", "), nil
}
