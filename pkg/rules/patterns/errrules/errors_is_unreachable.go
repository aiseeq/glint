package errrules

import (
	"errors"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"golang.org/x/tools/go/ast/astutil"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/typeutil"
)

func init() {
	rules.Register(NewErrorsIsTargetUnreachableRule())
}

// ErrorsIsTargetUnreachableRule detects a check of an error against a sentinel
// that the error can never be:
//
//	_, err := s.repo.GetUser(ctx, id)      // the repository answers ErrNotFound
//	if errors.Is(err, sql.ErrNoRows) {     // never true
//	    return ErrUserNotFound
//	}
//
// The check is dead, and the case it was written for leaves through the
// generic branch — a missing record answered as a server error. It happens
// when one layer starts translating the driver's sentinel and its callers keep
// testing for the old one, or when a function reports "not found" as text.
//
// What a call can return is followed through the project's code: return
// statements, local variables, wrappers that pass a parameter on (%w), the
// implementations of an interface method, minus a sentinel a guard before the
// return already handled (if err == sql.ErrNoRows { return ... }). Anything
// the analysis cannot see — a function value, a callback handed to a library,
// a field, an error type with its own Unwrap or Is — makes it stay silent.
// Of the library sentinels only database/sql's ErrNoRows is judged: what
// database/sql returns it from is known (Row.Scan, sqlx Get), and a library
// that does not import database/sql cannot return it.
//
// A sentinel stands for what its own value wraps as well, for errors.Is only:
// == does not unwrap. The value of a sentinel made by code the analysis cannot
// see is taken for an error of its own, or most sentinels made by a project's
// constructor would silence the rule.
//
// A value whose static type is a concrete error type without Unwrap or Is is
// judged by its type alone: errors.Is compares it with the sentinel and
// nothing else, and a sentinel made by errors.New is never of that type.
type ErrorsIsTargetUnreachableRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
}

// NewErrorsIsTargetUnreachableRule creates the rule
func NewErrorsIsTargetUnreachableRule() *ErrorsIsTargetUnreachableRule {
	return &ErrorsIsTargetUnreachableRule{BaseRule: rules.NewBaseRule(
		"errors-is-target-unreachable",
		"patterns",
		"Detects errors.Is or == against a sentinel the checked error can never be — the call never returns it, so the branch is dead",
		core.SeverityHigh,
	)}
}

// AnalyzeFile is a no-op: what a call returns is found in other files.
func (r *ErrorsIsTargetUnreachableRule) AnalyzeFile(_ *core.FileContext) []*core.Violation {
	return nil
}

// RequiresSSA reports that typed syntax is enough for this rule.
func (r *ErrorsIsTargetUnreachableRule) RequiresSSA() bool { return false }

// AnalyzeGoProject reports the sentinel checks that can never match.
func (r *ErrorsIsTargetUnreachableRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	if ctx == nil {
		return nil, errors.New("errors is target unreachable: nil Go project context")
	}
	flow := newErrorFlow(ctx)
	var violations []*core.Violation
	for _, fn := range flow.order {
		for _, site := range sentinelChecks(fn) {
			reason, unreachable := flow.unreachable(fn, site)
			if !unreachable {
				continue
			}
			line := fn.File.LineFor(site.node)
			if fn.File.IsSuppressed(line, r.Name()) {
				continue
			}
			v := r.CreateViolation(fn.File.RelPath, line, "The check for "+site.sentinel.Name()+" never matches: "+reason+
				" — the branch is dead, and the case it was written for takes the generic error path")
			v.WithCode(strings.TrimSpace(fn.File.GetLine(line)))
			v.WithSuggestion("Check for the sentinel the call actually returns, or make the callee return (wrap with %w) the one its callers test")
			violations = append(violations, v)
		}
	}
	return violations, nil
}

// sentinelCheck is a comparison of an error with a package-level sentinel.
type sentinelCheck struct {
	node     ast.Node
	checked  ast.Expr
	sentinel *types.Var
}

// sentinelChecks returns the checks of a function: err == S, err != S,
// errors.Is(err, S), switch err { case S: }.
func sentinelChecks(fn patternkit.TypedFunc) []sentinelCheck {
	var checks []sentinelCheck
	add := func(node ast.Node, checked, target ast.Expr) {
		if helpers.IsNilIdent(ast.Unparen(checked)) {
			return
		}
		if sentinel := sentinelVar(fn.Info, target); sentinel != nil && patternkit.ImplementsError(fn.Info.TypeOf(checked)) {
			checks = append(checks, sentinelCheck{node: node, checked: ast.Unparen(checked), sentinel: sentinel})
		}
	}
	ast.Inspect(fn.Decl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if (node.Op == token.EQL || node.Op == token.NEQ) && (sentinelVar(fn.Info, node.X) == nil) != (sentinelVar(fn.Info, node.Y) == nil) {
				add(node, node.X, node.Y)
				add(node, node.Y, node.X)
			}
		case *ast.CallExpr:
			if len(node.Args) == 2 && patternkit.IsPackageFuncCall(fn.File.GoAST, fn.Info, node, "errors", "Is") {
				add(node, node.Args[0], node.Args[1])
			}
		case *ast.SwitchStmt:
			if node.Tag == nil {
				return true
			}
			for _, stmt := range node.Body.List {
				clause, ok := stmt.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, value := range clause.List {
					add(value, node.Tag, value)
				}
			}
		}
		return true
	})
	return checks
}

// sentinelVar returns the package-level error variable an expression names,
// named as a sentinel is (ErrNotFound): other error variables hold state.
func sentinelVar(info *types.Info, expr ast.Expr) *types.Var {
	var ident *ast.Ident
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		ident = e
	case *ast.SelectorExpr:
		ident = e.Sel
	default:
		return nil
	}
	v, ok := info.Uses[ident].(*types.Var)
	if !ok || v.IsField() || !helpers.IsPackageLevel(v) || !patternkit.ImplementsError(v.Type()) ||
		!patternkit.SentinelName(v.Name()) {
		return nil
	}
	return v
}

// errorSet is what an error expression may hold.
type errorSet struct {
	sentinels map[*types.Var]bool // package-level sentinels, canonical
	params    map[int]map[*types.Var]bool
	libraries map[*types.Package]bool // packages outside the project the error may come from
	unknown   bool
	opaque    bool // an error type with its own Unwrap or Is
	// concrete are the types without Unwrap or Is a value was made of: it may
	// equal a sentinel declared as a value of the same type. Keyed by typeKey.
	concrete map[string]bool
	// notFoundText marks an error made by errors.New or fmt.Errorf whose text
	// says "not found": a not-found no caller can tell apart.
	notFoundText bool
	// invalid are the errors made by errors.New or fmt.Errorf without %w
	// that reject an input ("name is required", "must be positive"): a
	// client's mistake no caller can tell apart.
	invalid []inputCheck
}

func newErrorSet() *errorSet {
	return &errorSet{sentinels: map[*types.Var]bool{}, params: map[int]map[*types.Var]bool{}, libraries: map[*types.Package]bool{}, concrete: map[string]bool{}}
}

func unknownErrors() *errorSet {
	set := newErrorSet()
	set.unknown = true
	return set
}

func (s *errorSet) add(other *errorSet, drop map[*types.Var]bool) {
	for v := range other.sentinels {
		if !drop[v] {
			s.sentinels[v] = true
		}
	}
	for index, handled := range other.params {
		merged := map[*types.Var]bool{}
		for v := range handled {
			merged[v] = true
		}
		for v := range drop {
			merged[v] = true
		}
		if existing, ok := s.params[index]; ok {
			// Two paths pass the parameter on: only what both handle is handled.
			for v := range existing {
				if !merged[v] {
					delete(existing, v)
				}
			}
			continue
		}
		s.params[index] = merged
	}
	for lib := range other.libraries {
		s.libraries[lib] = true
	}
	for t := range other.concrete {
		s.concrete[t] = true
	}
	s.unknown = s.unknown || other.unknown
	s.opaque = s.opaque || other.opaque
	s.notFoundText = s.notFoundText || other.notFoundText
	for _, check := range other.invalid {
		if !slices.Contains(s.invalid, check) {
			s.invalid = append(s.invalid, check)
		}
	}
}

// mayEqual reports a value that may be equal to a sentinel declared with a
// value of the type; nil or an interface type says nothing about the value.
func (s *errorSet) mayEqual(declared types.Type) bool {
	if declared == nil || types.IsInterface(declared) {
		return len(s.concrete) > 0
	}
	return s.concrete[typeKey(declared)]
}

// typeKey names a type by its declaration, the same in every module (see
// canonical), under any alias and for every instance of a generic type: the
// type arguments of a value made in a generic function are not known.
func typeKey(t types.Type) string {
	t = types.Unalias(t)
	if pointer, ok := t.(*types.Pointer); ok {
		return "*" + typeKey(pointer.Elem())
	}
	if named, ok := t.(*types.Named); ok {
		return namedKey(named)
	}
	return types.TypeString(t, nil)
}

// errorFlow follows what the project's functions return as errors.
type errorFlow struct {
	imports    map[string]map[string]bool // by package path, see importsByPath
	reachesSQL map[string]bool            // what importsSQL found
	ctx        *core.GoProjectContext
	funcs      map[*types.Func]patternkit.TypedFunc
	order      []patternkit.TypedFunc
	project    map[string]bool
	impls      map[*types.Func][]*types.Func
	summaries  map[*types.Func]*errorSet
	visiting   map[*types.Func]bool
	aliases    map[*types.Var]*types.Var
	noRows     *types.Var                   // sql.ErrNoRows, the first one met
	madeByNew  map[*types.Var]bool          // sentinels declared with errors.New or fmt.Errorf
	declared   map[*types.Var]declaredValue // what the project's sentinels are declared with
}

// declaredValue is the value a sentinel is declared with, and its file.
type declaredValue struct {
	expr ast.Expr
	file *core.FileContext
	info *types.Info
}

func newErrorFlow(ctx *core.GoProjectContext) *errorFlow {
	flow := &errorFlow{
		ctx:        ctx,
		imports:    importsByPath(ctx),
		reachesSQL: map[string]bool{},
		funcs:      map[*types.Func]patternkit.TypedFunc{},
		project:    map[string]bool{},
		impls:      map[*types.Func][]*types.Func{},
		summaries:  map[*types.Func]*errorSet{},
		visiting:   map[*types.Func]bool{},
		aliases:    map[*types.Var]*types.Var{},
		madeByNew:  map[*types.Var]bool{},
		declared:   map[*types.Var]declaredValue{},
	}
	for _, pkg := range ctx.Packages {
		if pkg != nil && pkg.Package != nil {
			flow.project[pkg.Package.PkgPath] = true
			for _, file := range pkg.Files {
				if file.GoAST != nil && pkg.Package.TypesInfo != nil && !file.IsTestFile() {
					flow.collectAliases(file, pkg.Package.TypesInfo)
				}
			}
		}
	}
	flow.order = patternkit.ProjectFuncDecls(ctx)
	for _, fn := range flow.order {
		obj, ok := fn.Info.Defs[fn.Decl.Name].(*types.Func)
		if !ok {
			continue
		}
		flow.funcs[obj] = fn
		if testDouble(obj) {
			continue
		}
		for _, method := range patternkit.ImplementedMethods(ctx, obj) {
			flow.impls[method] = append(flow.impls[method], obj)
		}
	}
	return flow
}

// testDouble reports a method of a package that only holds test doubles: a
// directory named mock, fake or stub, or a package named like xtest.
func testDouble(fn *types.Func) bool {
	if fn.Pkg() == nil {
		return false
	}
	parts := strings.Split(fn.Pkg().Path(), "/")
	for _, part := range parts {
		switch part {
		case "mock", "mocks", "fake", "fakes", "stub", "stubs", "testutil":
			return true
		}
	}
	return strings.HasSuffix(parts[len(parts)-1], "test")
}

// collectAliases records the sentinels declared as another sentinel
// (var ErrAbsent = ErrNotFound), those made by errors.New or fmt.Errorf, and
// the value each is declared with.
func (f *errorFlow) collectAliases(file *core.FileContext, info *types.Info) {
	for _, decl := range file.GoAST.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Values) != len(vs.Names) {
				continue
			}
			for i, name := range vs.Names {
				v, ok := info.Defs[name].(*types.Var)
				if !ok {
					continue
				}
				f.declared[v] = declaredValue{expr: vs.Values[i], file: file, info: info}
				if target := sentinelVar(info, vs.Values[i]); target != nil {
					f.aliases[v] = target
				}
				if call, ok := ast.Unparen(vs.Values[i]).(*ast.CallExpr); ok &&
					(patternkit.IsPackageFuncCall(file.GoAST, info, call, "errors", "New") || patternkit.IsPackageFuncCall(file.GoAST, info, call, "fmt", "Errorf")) {
					f.madeByNew[v] = true
				}
			}
		}
	}
}

// canonical follows sentinel aliases to the variable holding the value. Each
// module of a repository is typed apart and sees the variables of another as
// objects of its own: the declaration stands for all of them, and the first
// sql.ErrNoRows met for every other.
func (f *errorFlow) canonical(v *types.Var) *types.Var {
	for range 8 {
		v = core.SourceOf(f.ctx, v)
		target, ok := f.aliases[v]
		if !ok {
			break
		}
		v = target
	}
	if !isNoRows(v) {
		return v
	}
	if f.noRows == nil {
		f.noRows = v
	}
	return f.noRows
}

// unreachable reports a check whose checked error can never be the sentinel,
// with why.
func (f *errorFlow) unreachable(fn patternkit.TypedFunc, site sentinelCheck) (string, bool) {
	if reason, ok := f.concreteMismatch(fn.Info, site); ok {
		return reason, true
	}
	sentinel := f.canonical(site.sentinel)
	library := sentinel.Pkg() != nil && !f.project[sentinel.Pkg().Path()]
	if library && !isNoRows(sentinel) {
		return "", false
	}
	set := f.exprErrors(fn, site.checked, site.node, 0)
	if set.unknown || set.opaque || len(set.params) > 0 || set.sentinels[sentinel] {
		return "", false
	}
	if !library && !f.madeByNew[sentinel] && set.mayEqual(f.declaredType(sentinel)) {
		return "", false
	}
	if _, unwraps := site.node.(*ast.CallExpr); unwraps { // errors.Is, not ==
		for held := range set.sentinels {
			if f.mayWrap(held, sentinel, 0) {
				return "", false
			}
		}
	}
	if library {
		for lib := range set.libraries {
			if lib.Path() != patternkit.SqlxPath && f.importsSQL(lib.Path()) {
				return "", false
			}
		}
	}
	if call := f.originCall(fn, site.checked, site.node); call != nil {
		return types.ExprString(call.Fun) + " never returns it", true
	}
	return "the checked error never holds it", true
}

// declaredType returns the type of the value a sentinel is declared with, nil
// when it is declared without one.
func (f *errorFlow) declaredType(sentinel *types.Var) types.Type {
	value, ok := f.declared[sentinel]
	if !ok {
		return nil
	}
	return value.info.TypeOf(value.expr)
}

// mayWrap reports a sentinel whose own value holds another one:
// var ErrDeep = fmt.Errorf("deep: %w", ErrFull). One of the project declared
// without a value gets it in code that is not followed. Of a library's values
// nothing is seen but its imports: one that works through database/sql may
// wrap ErrNoRows, as pgx.ErrNoRows does. Any other value made by code the
// analysis cannot see is taken for an error of its own.
func (f *errorFlow) mayWrap(held, sentinel *types.Var, depth int) bool {
	if held.Pkg() == nil {
		return false
	}
	if path := held.Pkg().Path(); !f.project[path] {
		return isNoRows(sentinel) && f.importsSQL(path)
	}
	value, ok := f.declared[held]
	if !ok || depth > maxErrorTrace {
		return true
	}
	// The value stands outside any function: one without parameters or
	// statements takes its place.
	outside := patternkit.TypedFunc{File: value.file, Info: value.info, Decl: &ast.FuncDecl{
		Type: &ast.FuncType{Params: &ast.FieldList{}}, Body: &ast.BlockStmt{},
	}}
	set := f.exprErrors(outside, value.expr, value.expr, 0)
	if set.opaque || set.sentinels[sentinel] {
		return true
	}
	for inner := range set.sentinels {
		if f.mayWrap(inner, sentinel, depth+1) {
			return true
		}
	}
	return false
}

// importsSQL reports a library that reaches database/sql through its imports:
// it may return ErrNoRows from a path the analysis does not model. The imports
// are those of the loaded package: a compiled types.Package lists only the
// packages its declarations name.
func (f *errorFlow) importsSQL(path string) bool {
	reaches, seen := f.reachesSQL[path]
	if seen {
		return reaches
	}
	f.reachesSQL[path] = false // until known: Go packages import in no cycle
	for imported := range f.imports[path] {
		if imported == "database/sql" || f.importsSQL(imported) {
			f.reachesSQL[path] = true
			return true
		}
	}
	return false
}

// importsByPath maps every loaded package, libraries too, to the paths it
// imports.
func importsByPath(ctx *core.GoProjectContext) map[string]map[string]bool {
	var roots []*packages.Package
	for _, pkg := range ctx.Packages {
		if pkg != nil && pkg.Package != nil {
			roots = append(roots, pkg.Package)
		}
	}
	imports := map[string]map[string]bool{}
	packages.Visit(roots, func(pkg *packages.Package) bool {
		// Modules of one repository load a package each on their own.
		if imports[pkg.PkgPath] == nil {
			imports[pkg.PkgPath] = map[string]bool{}
		}
		for _, imported := range pkg.Imports {
			imports[pkg.PkgPath][imported.PkgPath] = true
		}
		return true
	}, nil)
	return imports
}

func isNoRows(v *types.Var) bool {
	return v.Pkg() != nil && v.Pkg().Path() == "database/sql" && v.Name() == "ErrNoRows"
}

// concreteMismatch reports a checked value of a concrete error type with
// neither Unwrap nor Is, compared with a sentinel made by errors.New or
// fmt.Errorf: errors.Is can only compare the two, and they differ in type.
func (f *errorFlow) concreteMismatch(info *types.Info, site sentinelCheck) (string, bool) {
	t := info.TypeOf(site.checked)
	if t == nil || types.IsInterface(t) || hasErrorChainMethod(t) {
		return "", false
	}
	sentinel := f.canonical(site.sentinel)
	if !patternkit.IsErrorType(sentinel.Type()) || (!isNoRows(sentinel) && !f.madeByNew[sentinel]) {
		return "", false
	}
	return "the checked value is a " + types.TypeString(t, types.RelativeTo(nil)) + " without Unwrap or Is, and the sentinel is not of that type", true
}

// hasErrorChainMethod reports a type whose value or pointer has Unwrap or Is.
func hasErrorChainMethod(t types.Type) bool {
	for _, name := range []string{"Unwrap", "Is", "As"} {
		if obj, _, _ := types.LookupFieldOrMethod(t, true, nil, name); obj != nil {
			return true
		}
	}
	return false
}

// originCall returns the call the checked error was last assigned from
// before the check.
func (f *errorFlow) originCall(fn patternkit.TypedFunc, checked ast.Expr, at ast.Node) *ast.CallExpr {
	switch expr := checked.(type) {
	case *ast.CallExpr:
		return expr
	case *ast.Ident:
		obj, ok := fn.Info.Uses[expr].(*types.Var)
		if !ok {
			return nil
		}
		var origin *ast.CallExpr
		ast.Inspect(fn.Decl.Body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || assign.End() > at.Pos() {
				return true
			}
			for i, lhs := range assign.Lhs {
				ident, ok := ast.Unparen(lhs).(*ast.Ident)
				if !ok || fn.Info.ObjectOf(ident) != obj {
					continue
				}
				origin = nil
				switch {
				case len(assign.Rhs) == len(assign.Lhs):
					origin, _ = ast.Unparen(assign.Rhs[i]).(*ast.CallExpr)
				case len(assign.Rhs) == 1:
					origin, _ = ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
				}
			}
			return true
		})
		return origin
	}
	return nil
}

// callErrors returns what a call may return as its error.
func (f *errorFlow) callErrors(fn patternkit.TypedFunc, call *ast.CallExpr, at ast.Node) *errorSet {
	if tv, ok := fn.Info.Types[call.Fun]; ok && tv.IsType() {
		if len(call.Args) == 1 {
			set := f.exprErrors(fn, call.Args[0], at, 0)
			if len(set.concrete) > 0 && !types.IsInterface(tv.Type) {
				// T(v): the value is of the type it is converted to.
				clear(set.concrete)
				set.concrete[typeKey(tv.Type)] = true
				set.opaque = set.opaque || hasErrorChainMethod(tv.Type)
			}
			return set
		}
		return unknownErrors()
	}
	callee, ok := typeutil.Callee(fn.Info, call).(*types.Func)
	if !ok {
		return unknownErrors()
	}
	if callee.Pkg() == nil || !f.project[callee.Pkg().Path()] {
		return f.libraryErrors(fn, callee, call, at)
	}
	sig, _ := callee.Type().(*types.Signature)
	targets := []*types.Func{callee.Origin()}
	if sig != nil && sig.Recv() != nil && types.IsInterface(sig.Recv().Type()) {
		targets = f.impls[callee]
		if len(targets) == 0 {
			return unknownErrors()
		}
	}
	set := newErrorSet()
	for _, target := range targets {
		summary := f.summary(target)
		set.add(f.substitute(fn, summary, call, at), nil)
	}
	return set
}

// substitute replaces the parameters a summary passes on with what the call
// hands them.
func (f *errorFlow) substitute(fn patternkit.TypedFunc, summary *errorSet, call *ast.CallExpr, at ast.Node) *errorSet {
	set := newErrorSet()
	plain := *summary
	plain.params = nil
	set.add(&plain, nil)
	for index, handled := range summary.params {
		if index < 0 || index >= len(call.Args) {
			set.unknown = true
			continue
		}
		set.add(f.exprErrors(fn, call.Args[index], at, 0), handled)
	}
	return set
}

// libraryErrors models a call outside the project. Of database/sql only the
// single-row reads return ErrNoRows; a library handed a function may return
// what the function returns.
func (f *errorFlow) libraryErrors(fn patternkit.TypedFunc, callee *types.Func, call *ast.CallExpr, at ast.Node) *errorSet {
	if callee.Pkg() == nil {
		return unknownErrors()
	}
	path := callee.Pkg().Path()
	switch {
	case path == "errors" && callee.Name() == "New":
		set := newErrorSet()
		set.notFoundText = len(call.Args) == 1 && saysNotFound(fn.Info, call.Args[0])
		if len(call.Args) == 1 {
			set.invalid = rejectedInput(fn, call, call.Args[0])
		}
		return set
	case path == "context" && callee.Name() == "Cause":
		// Whatever a CancelCauseFunc was given.
		return unknownErrors()
	case path == "fmt" && callee.Name() == "Errorf":
		return f.errorfErrors(fn, call, at)
	case path == "errors" && callee.Name() == "Join":
		set := newErrorSet()
		for _, arg := range call.Args {
			set.add(f.exprErrors(fn, arg, at, 0), nil)
		}
		return set
	}
	if sig, ok := callee.Type().(*types.Signature); ok && sig.Recv() != nil && types.IsInterface(sig.Recv().Type()) {
		// A project type may implement the interface, unless the value came
		// from the library itself: res.RowsAffected() on what ExecContext gave.
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !f.libraryValue(fn, sel.X) {
			return unknownErrors()
		}
	}
	set := newErrorSet()
	handed := call.Args
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && fn.Info.Selections[sel] != nil {
		handed = slices.Concat([]ast.Expr{sel.X}, handed)
	}
	for _, value := range handed {
		t := fn.Info.TypeOf(value)
		if t != nil && patternkit.IsErrorType(t) {
			set.add(f.exprErrors(fn, value, at, 0), nil)
		}
		switch {
		case t == nil:
		case types.IsInterface(t) && f.libraryValue(fn, value):
			// The library's own value behind its interface.
		default:
			set.add(f.callbackErrors(t), nil)
		}
	}
	set.libraries[callee.Pkg()] = true
	if noRows := noRowsSource(callee); noRows != nil {
		set.sentinels[f.canonical(noRows)] = true
	}
	return set
}

// libraryValue reports a local variable every assignment of which is a call
// into a library that was handed no code of the project: its dynamic type is
// the library's.
func (f *errorFlow) libraryValue(fn patternkit.TypedFunc, expr ast.Expr) bool {
	v, ok := patternkit.VariableOf(fn.Info, ast.Unparen(expr)).(*types.Var)
	if !ok || helpers.IsPackageLevel(v) {
		return false
	}
	if _, isParam := patternkit.ParamIndex(fn, v); isParam {
		return false
	}
	assigned, library := false, true
	ast.Inspect(fn.Decl.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || !patternkit.AssignsVar(fn.Info, assign, v) {
			return true
		}
		assigned = true
		call, ok := ast.Unparen(assign.Rhs[len(assign.Rhs)-1]).(*ast.CallExpr)
		if !ok || len(assign.Rhs) != 1 {
			library = false
			return false
		}
		callee, ok := typeutil.Callee(fn.Info, call).(*types.Func)
		if !ok || callee.Pkg() == nil || f.project[callee.Pkg().Path()] {
			library = false
		}
		for _, arg := range call.Args {
			// io.NopCloser gives back the reader it was handed.
			carried := f.callbackErrors(fn.Info.TypeOf(arg))
			library = library && !carried.unknown && len(carried.sentinels) == 0
		}
		return library
	})
	return assigned && library
}

// callbackErrors returns what a library handed a value may return from the
// project code it runs through it: a function's errors are unknown, and a
// project type's methods returning an error (an UnmarshalJSON, a Scan), its
// own or a field's, return what they return.
func (f *errorFlow) callbackErrors(t types.Type) *errorSet {
	set := newErrorSet()
	f.collectCallbacks(t, map[types.Type]bool{}, 0, set)
	return set
}

func (f *errorFlow) collectCallbacks(t types.Type, seen map[types.Type]bool, depth int, set *errorSet) {
	if t == nil || seen[t] || set.unknown {
		return
	}
	if depth > maxErrorTrace {
		set.unknown = true
		return
	}
	seen[t] = true
	if named, ok := t.(*types.Named); ok {
		if named.Obj().Pkg() == nil || !f.project[named.Obj().Pkg().Path()] {
			// A library value runs the project code set in its fields: a
			// command's Execute returns what its RunE returned. A function
			// or an interface under a name of the library's is one too.
			if hooksProjectCode(named) || runsProjectCode(named) {
				set.unknown = true
			}
			return
		}
		for _, method := range errorMethods(types.NewPointer(named)) {
			if method.Pkg() == nil {
				set.unknown = true
				return
			}
			if !f.project[method.Pkg().Path()] {
				// Promoted from an embedded library type.
				set.libraries[method.Pkg()] = true
				continue
			}
			summary := f.summary(method.Origin())
			if len(summary.params) > 0 {
				set.unknown = true
				return
			}
			set.add(summary, nil)
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		f.collectCallbacks(u.Elem(), seen, depth+1, set)
	case *types.Slice:
		f.collectCallbacks(u.Elem(), seen, depth+1, set)
	case *types.Array:
		f.collectCallbacks(u.Elem(), seen, depth+1, set)
	case *types.Map:
		f.collectCallbacks(u.Key(), seen, depth+1, set)
		f.collectCallbacks(u.Elem(), seen, depth+1, set)
	case *types.Signature, *types.Interface:
		set.unknown = runsProjectCode(t)
	case *types.Struct:
		for field := range u.Fields() {
			f.collectCallbacks(field.Type(), seen, depth+1, set)
		}
	}
}

// hooksProjectCode reports a library struct with an exported field holding a
// function or an interface whose methods return errors.
func hooksProjectCode(named *types.Named) bool {
	st, ok := named.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for field := range st.Fields() {
		if !field.Exported() {
			continue
		}
		if runsProjectCode(field.Type()) {
			return true
		}
	}
	return false
}

// runsProjectCode reports a function or an interface whose methods return
// errors: behind it may stand code of the project. A context is left out: its
// Err returns the errors of the package alone.
func runsProjectCode(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Signature:
		return true
	case *types.Interface:
		return !helpers.IsContextType(t) && len(errorMethods(u)) > 0
	}
	return false
}

// errorMethods returns the methods of a method set that return an error.
func errorMethods(t types.Type) []*types.Func {
	var methods []*types.Func
	set := types.NewMethodSet(t)
	for method := range set.Methods() {
		method, ok := method.Obj().(*types.Func)
		if !ok {
			continue
		}
		sig := method.Signature()
		for v := range sig.Results().Variables() {
			if patternkit.IsErrorType(v.Type()) {
				methods = append(methods, method)
				break
			}
		}
	}
	return methods
}

// noRowsSource returns database/sql's ErrNoRows for the calls that return
// it: Row.Scan and Row.Err, and sqlx's Get and the Scan methods of its Row.
func noRowsSource(callee *types.Func) *types.Var {
	path := callee.Pkg().Path()
	sig, _ := callee.Type().(*types.Signature)
	recv := ""
	if sig != nil && sig.Recv() != nil {
		t := sig.Recv().Type()
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if named, ok := t.(*types.Named); ok {
			recv = named.Obj().Name()
		}
	}
	returns := false
	switch path {
	case "database/sql":
		returns = recv == "Row" && (callee.Name() == "Scan" || callee.Name() == "Err")
	case patternkit.SqlxPath:
		returns = callee.Name() == "Get" || callee.Name() == "GetContext" ||
			(recv == "Row" && (strings.HasSuffix(callee.Name(), "Scan") || callee.Name() == "Err"))
	}
	if !returns {
		return nil
	}
	return lookupNoRows(callee.Pkg())
}

// lookupNoRows finds database/sql's ErrNoRows from a package that is it or
// imports it.
func lookupNoRows(pkg *types.Package) *types.Var {
	if pkg.Path() != "database/sql" {
		for _, imported := range pkg.Imports() {
			if imported.Path() == "database/sql" {
				pkg = imported
				break
			}
		}
	}
	if pkg.Path() != "database/sql" {
		return nil
	}
	v, _ := pkg.Scope().Lookup("ErrNoRows").(*types.Var)
	return v
}

// errorfErrors returns what fmt.Errorf wraps: the error arguments of its %w
// verbs, or every error argument when the format is not a constant.
func (f *errorFlow) errorfErrors(fn patternkit.TypedFunc, call *ast.CallExpr, at ast.Node) *errorSet {
	set := newErrorSet()
	if len(call.Args) == 0 {
		return set
	}
	set.notFoundText = saysNotFound(fn.Info, call.Args[0])
	format := ""
	if tv, ok := fn.Info.Types[call.Args[0]]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		format = constant.StringVal(tv.Value)
		if !strings.Contains(format, "%w") {
			set.invalid = rejectedInput(fn, call, call.Args[0])
			return set
		}
	}
	classified := false
	for _, arg := range call.Args[1:] {
		if patternkit.ImplementsError(fn.Info.TypeOf(arg)) {
			set.add(f.exprErrors(fn, arg, at, 0), nil)
			classified = classified || sentinelVar(fn.Info, ast.Unparen(arg)) != nil
		}
	}
	// An input check wrapped together with a sentinel (%w: %w, ErrInvalid,
	// err) is told apart by it.
	if classified {
		set.invalid = nil
	}
	return set
}

// saysNotFound reports a constant error text that says "not found".
func saysNotFound(info *types.Info, expr ast.Expr) bool {
	tv, ok := info.Types[expr]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return false
	}
	return strings.Contains(strings.ToLower(constant.StringVal(tv.Value)), "not found")
}

// inputRejection is an error text refusing an input value.
var inputRejection = regexp.MustCompile(`(?i)\b(?:is|are) required\b|\bmust (?:be|not|have|contain)\b|\b(?:cannot|can't|must not) be empty\b|\bis empty\b`)

// inputCheck is an error refusing an input value: its text, and the field
// of the parameter the check reads ("" for the parameter itself).
type inputCheck struct {
	text  string
	field string
}

// rejectedInput returns the error a call makes when it refuses an input
// value - a constant text, under an if testing a parameter of fn (name == "",
// req.Amount <= 0): a check of the caller's input, not of the server's own
// state (s.repo == nil); nil for any other error.
func rejectedInput(fn patternkit.TypedFunc, made *ast.CallExpr, text ast.Expr) []inputCheck {
	tv, ok := fn.Info.Types[text]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String || !inputRejection.MatchString(constant.StringVal(tv.Value)) {
		return nil
	}
	path, _ := astutil.PathEnclosingInterval(fn.File.GoAST, made.Pos(), made.End())
	for _, node := range path {
		check, ok := node.(*ast.IfStmt)
		if !ok || made.Pos() < check.Body.Pos() {
			continue
		}
		if field, ok := testedParameter(fn, check.Cond); ok {
			return []inputCheck{{text: constant.StringVal(tv.Value), field: field}}
		}
		return nil
	}
	return nil
}

// testedParameter reports a condition reading a parameter of fn other than
// by a nil comparison, and the field of it the condition reads.
func testedParameter(fn patternkit.TypedFunc, cond ast.Expr) (string, bool) {
	sig := funcSignature(fn)
	if sig == nil {
		return "", false
	}
	params := map[types.Object]bool{}
	for v := range sig.Params().Variables() {
		params[v] = true
	}
	found, field := false, ""
	ast.Inspect(cond, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if helpers.IsNilIdent(ast.Unparen(node.X)) || helpers.IsNilIdent(ast.Unparen(node.Y)) {
				return false
			}
		case *ast.SelectorExpr:
			if id, ok := ast.Unparen(node.X).(*ast.Ident); ok && params[fn.Info.Uses[id]] {
				found, field = true, node.Sel.Name
			}
		case *ast.Ident:
			found = found || params[fn.Info.Uses[node]]
		}
		return !found
	})
	return field, found
}

// maxErrorTrace bounds the local assignments followed back from one value.
const maxErrorTrace = 6

// exprErrors returns what an expression may hold as an error at a node.
func (f *errorFlow) exprErrors(fn patternkit.TypedFunc, expr ast.Expr, at ast.Node, depth int) *errorSet {
	if depth > maxErrorTrace {
		return unknownErrors()
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if e.Name == "nil" {
			if _, isNil := fn.Info.Uses[e].(*types.Nil); isNil {
				return newErrorSet()
			}
		}
		return f.identErrors(fn, e, at, depth)
	case *ast.SelectorExpr:
		if sentinel := sentinelVar(fn.Info, e); sentinel != nil {
			set := newErrorSet()
			set.sentinels[f.canonical(sentinel)] = true
			return set
		}
	case *ast.CallExpr:
		return f.callErrors(fn, e, at)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			set := f.exprErrors(fn, e.X, at, depth)
			// The pointer to a new value is not the one a sentinel holds; to
			// an empty struct it may be, the language leaves that open.
			clear(set.concrete)
			if t := fn.Info.TypeOf(e); t != nil && !set.opaque && pointsToEmptyStruct(t) {
				set.concrete[typeKey(t)] = true
			}
			return set
		}
	case *ast.CompositeLit:
		set := newErrorSet()
		if t := fn.Info.TypeOf(e); t == nil || hasErrorChainMethod(t) || hasErrorChainMethod(types.NewPointer(t)) {
			set.opaque = true
		} else {
			set.concrete[typeKey(t)] = true
		}
		return set
	}
	return unknownErrors()
}

// pointsToEmptyStruct reports a pointer to a struct without fields.
func pointsToEmptyStruct(t types.Type) bool {
	pointer, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	pointed, ok := pointer.Elem().Underlying().(*types.Struct)
	return ok && pointed.NumFields() == 0
}

// identErrors returns what a variable may hold at a node: a sentinel, a
// parameter, or the values assigned to a local before the node, minus the
// sentinels a guard before the node handled.
func (f *errorFlow) identErrors(fn patternkit.TypedFunc, ident *ast.Ident, at ast.Node, depth int) *errorSet {
	v, ok := fn.Info.Uses[ident].(*types.Var)
	if !ok {
		return unknownErrors()
	}
	return f.varErrors(fn, v, at, depth)
}

// varErrors is identErrors for a variable.
func (f *errorFlow) varErrors(fn patternkit.TypedFunc, v *types.Var, at ast.Node, depth int) *errorSet {
	set := newErrorSet()
	if helpers.IsPackageLevel(v) {
		// A package error variable not named as a sentinel holds state: its
		// value is whatever was last stored.
		if !patternkit.ImplementsError(v.Type()) || !patternkit.SentinelName(v.Name()) {
			return unknownErrors()
		}
		set.sentinels[f.canonical(v)] = true
		return set
	}
	written := writtenOutOfSight(fn, v, at)
	if types.IsInterface(v.Type()) {
		set.unknown = written
	} else if _, pointer := v.Type().Underlying().(*types.Pointer); written || !pointer {
		// Whatever is stored in it, or in its fields, is of its type.
		set.concrete[typeKey(v.Type())] = true
	}
	// An error type that wraps or compares: what it holds is set through its
	// fields, or by errors.As.
	set.opaque = hasErrorChainMethod(v.Type())
	handled := f.handledBefore(fn, v, at)
	if index, ok := patternkit.ParamIndex(fn, v); ok {
		set.params[index] = handled
		return set
	}
	if assignedAgainInLoop(fn, v, at) {
		return unknownErrors()
	}
	defs, complete := f.reachingDefs(fn, v, at)
	if !complete {
		return unknownErrors()
	}
	for _, def := range defs {
		set.add(f.defErrors(fn, def, depth), handled)
	}
	return set
}

// writtenOutOfSight reports a variable that a closure assigns, or whose
// address was handed on, before the node: when that code runs and what it
// stores is not followed. Left out is what does not reach the node: a deferred
// call, which runs when the function returns (summary reads those that write a
// named result), and code further down that no loop brings back. The calls that
// make the deferred function or its arguments run at once: defer track(&err)().
// The closure holding the node is read in order, like the function itself.
func writtenOutOfSight(fn patternkit.TypedFunc, v *types.Var, at ast.Node) bool {
	found := false
	until := at.Pos()
	ast.Inspect(fn.Decl.Body, func(n ast.Node) bool {
		if n == nil || found || n.Pos() >= until {
			return false
		}
		if n.Pos() <= at.Pos() && at.End() <= n.End() {
			switch n.(type) {
			case *ast.ForStmt, *ast.RangeStmt:
				if v.Pos() < n.Pos() {
					until = max(until, n.End())
				}
			}
			return true
		}
		switch node := n.(type) {
		case *ast.DeferStmt:
			for _, part := range append([]ast.Expr{node.Call.Fun}, node.Call.Args...) {
				found = found || writtenByCallIn(fn.Info, part, v)
			}
			return false
		case *ast.FuncLit:
			found = patternkit.MayMutateVar(fn.Info, node.Body, v)
			return false
		case *ast.UnaryExpr:
			found = patternkit.AddressTakenVar(fn.Info, node, v)
		}
		return !found
	})
	return found
}

// writtenByCallIn reports a call inside an expression, outside the closures it
// only makes, that may write the variable.
func writtenByCallIn(info *types.Info, expr ast.Expr, v *types.Var) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			found = found || patternkit.MayMutateVar(info, node, v) || patternkit.MutatedVarInClosure(info, node, v)
		}
		return !found
	})
	return found
}

// varDef is one assignment of a variable: the value at index of a statement.
type varDef struct {
	node   ast.Node // *ast.AssignStmt or *ast.ValueSpec
	lhs    []ast.Expr
	values []ast.Expr
	index  int
}

// defErrors returns what one assignment stores.
func (f *errorFlow) defErrors(fn patternkit.TypedFunc, def varDef, depth int) *errorSet {
	switch {
	case len(def.values) == 0:
		return newErrorSet() // var err error
	case len(def.values) == len(def.lhs):
		return f.exprErrors(fn, def.values[def.index], def.node, depth+1)
	case len(def.values) == 1:
		if call, ok := ast.Unparen(def.values[0]).(*ast.CallExpr); ok {
			return f.callErrors(fn, call, def.node)
		}
	}
	return unknownErrors()
}

// reachingDefs returns the assignments of a variable that reach the node:
// the nearest one every path passes, and those in branches between it and
// the node. complete is false when no assignment dominates the node.
func (f *errorFlow) reachingDefs(fn patternkit.TypedFunc, v *types.Var, at ast.Node) ([]varDef, bool) {
	var defs []varDef
	path, _ := astutil.PathEnclosingInterval(fn.File.GoAST, at.Pos(), at.Pos())
	for i := 1; i < len(path); i++ {
		child := path[i-1]
		var list []ast.Stmt
		var init ast.Stmt
		switch parent := path[i].(type) {
		case *ast.BlockStmt:
			list = parent.List
		case *ast.CaseClause:
			list = parent.Body
		case *ast.CommClause:
			list = parent.Body
		case *ast.IfStmt:
			init = parent.Init
		case *ast.SwitchStmt:
			init = parent.Init
		case *ast.TypeSwitchStmt:
			init = parent.Init
		case *ast.ForStmt:
			init = parent.Init
		case *ast.RangeStmt:
			if patternkit.RangeAssigns(fn.Info, parent, v) {
				return defs, false
			}
		case *ast.FuncDecl, *ast.FuncLit:
			return defs, false
		}
		if init != nil && init != child {
			if direct := directDefs(fn.Info, init, v); len(direct) > 0 {
				return append(defs, direct...), true
			}
		}
		for j := len(list) - 1; j >= 0; j-- {
			stmt := list[j]
			if stmt.End() > child.Pos() {
				continue
			}
			if direct := directDefs(fn.Info, stmt, v); len(direct) > 0 {
				return append(defs, direct...), true
			}
			if _, ok := stmt.(*ast.RangeStmt); ok && patternkit.AssignsVar(fn.Info, stmt, v) {
				return defs, false
			}
			if rangedIn(fn.Info, stmt, v) {
				return defs, false
			}
			defs = append(defs, nestedDefs(fn.Info, stmt, v)...)
		}
	}
	return defs, false
}

// rangedIn reports a range statement inside a statement, outside function
// literals, that stores its elements in the variable.
func rangedIn(info *types.Info, stmt ast.Stmt, v *types.Var) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.RangeStmt:
			found = found || patternkit.RangeAssigns(info, node, v)
		}
		return !found
	})
	return found
}

// directDefs returns the assignments of the variable a statement itself makes.
func directDefs(info *types.Info, stmt ast.Stmt, v *types.Var) []varDef {
	var defs []varDef
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		for i, lhs := range s.Lhs {
			if ident, ok := ast.Unparen(lhs).(*ast.Ident); ok && info.ObjectOf(ident) == v {
				defs = append(defs, varDef{node: s, lhs: s.Lhs, values: s.Rhs, index: i})
			}
		}
	case *ast.DeclStmt:
		gen, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return nil
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			lhs := make([]ast.Expr, len(vs.Names))
			for i, name := range vs.Names {
				lhs[i] = name
			}
			for i, name := range vs.Names {
				if info.Defs[name] == v {
					defs = append(defs, varDef{node: vs, lhs: lhs, values: vs.Values, index: i})
				}
			}
		}
	}
	return defs
}

// nestedDefs returns the assignments of the variable inside a compound
// statement, outside function literals.
func nestedDefs(info *types.Info, stmt ast.Stmt, v *types.Var) []varDef {
	var defs []varDef
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case ast.Stmt:
			defs = append(defs, directDefs(info, node, v)...)
		}
		return true
	})
	return defs
}

// assignedAgainInLoop reports a variable assigned after the node inside a
// loop that holds both: the next iteration brings that value to the node.
func assignedAgainInLoop(fn patternkit.TypedFunc, v *types.Var, at ast.Node) bool {
	found := false
	ast.Inspect(fn.Decl.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		var body *ast.BlockStmt
		switch loop := n.(type) {
		case *ast.ForStmt:
			body = loop.Body
		case *ast.RangeStmt:
			body = loop.Body
		default:
			return true
		}
		if body.Pos() > at.Pos() || body.End() < at.End() {
			return true
		}
		ast.Inspect(body, func(m ast.Node) bool {
			if stmt, ok := m.(ast.Stmt); ok && stmt.Pos() > at.Pos() && patternkit.AssignsVar(fn.Info, stmt, v) {
				found = true
			}
			return !found
		})
		return !found
	})
	return found
}

// summary returns what a project function may return as its error.
func (f *errorFlow) summary(callee *types.Func) *errorSet {
	if set, ok := f.summaries[callee]; ok {
		return set
	}
	fn, ok := f.funcs[callee]
	if !ok || f.visiting[callee] {
		return unknownErrors()
	}
	f.visiting[callee] = true
	defer delete(f.visiting, callee)

	sig, _ := callee.Type().(*types.Signature)
	var errIndexes []int
	if sig != nil {
		for i := range sig.Results().Len() {
			if patternkit.IsErrorType(sig.Results().At(i).Type()) {
				errIndexes = append(errIndexes, i)
			}
		}
	}
	set := newErrorSet()
	if len(errIndexes) == 0 {
		set.unknown = true
		f.summaries[callee] = set
		return set
	}
	ast.Inspect(fn.Decl.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.DeferStmt:
			// It runs after the return statement, and changes what the caller
			// gets when it reaches a named result: through its own closure, one
			// made before it (defer done()), or an address kept in a value
			// (defer tx.end()).
			for _, index := range errIndexes {
				named := sig.Results().At(index)
				if patternkit.MutatedVarInClosure(fn.Info, fn.Decl.Body, named) || patternkit.AddressTakenVar(fn.Info, fn.Decl.Body, named) {
					set.unknown = true
				}
			}
			return false
		case *ast.ReturnStmt:
			set.add(f.returnErrors(fn, sig, node, errIndexes), nil)
		}
		return true
	})
	f.summaries[callee] = set
	return set
}

// returnErrors returns what a return statement hands back as errors.
func (f *errorFlow) returnErrors(fn patternkit.TypedFunc, sig *types.Signature, ret *ast.ReturnStmt, errIndexes []int) *errorSet {
	set := newErrorSet()
	switch {
	case len(ret.Results) == 0:
		for _, index := range errIndexes {
			named := sig.Results().At(index)
			if named.Name() == "" {
				return unknownErrors()
			}
			set.add(f.varErrors(fn, named, ret, 0), nil)
		}
	case len(ret.Results) == sig.Results().Len():
		for _, index := range errIndexes {
			set.add(f.returnExprErrors(fn, ret.Results[index], ret), nil)
		}
	case len(ret.Results) == 1:
		call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
		if !ok {
			return unknownErrors()
		}
		set.add(f.callErrors(fn, call, ret), nil)
	default:
		return unknownErrors()
	}
	return set
}

// returnExprErrors returns the errors from a return expression after removing
// sentinels excluded by a negative conjunct in the enclosing if condition.
func (f *errorFlow) returnExprErrors(fn patternkit.TypedFunc, expr ast.Expr, ret *ast.ReturnStmt) *errorSet {
	set := f.exprErrors(fn, expr, ret, 0)
	ident, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return set
	}
	v, ok := fn.Info.Uses[ident].(*types.Var)
	if !ok {
		return set
	}
	path, _ := astutil.PathEnclosingInterval(fn.File.GoAST, ret.Pos(), ret.Pos())
	for i := 1; i < len(path); i++ {
		ifStmt, ok := path[i].(*ast.IfStmt)
		if !ok || path[i-1] != ifStmt.Body {
			continue
		}
		if patternkit.MayMutateVar(fn.Info, ifStmt.Body, v) ||
			patternkit.AddressTakenVar(fn.Info, fn.Decl.Body, v) ||
			patternkit.MutatedVarInClosure(fn.Info, fn.Decl.Body, v) {
			return set
		}
		for _, sentinel := range excludedGuardSentinels(fn, ifStmt.Cond, v, f) {
			delete(set.sentinels, sentinel)
		}
	}
	return set
}

// excludedGuardSentinels finds error sentinels excluded by a true && conjunct.
func excludedGuardSentinels(fn patternkit.TypedFunc, cond ast.Expr, value types.Object, flow *errorFlow) []*types.Var {
	switch node := ast.Unparen(cond).(type) {
	case *ast.BinaryExpr:
		if node.Op == token.LAND {
			return append(excludedGuardSentinels(fn, node.X, value, flow), excludedGuardSentinels(fn, node.Y, value, flow)...)
		}
		if node.Op == token.NEQ {
			if patternkit.VariableOf(fn.Info, ast.Unparen(node.X)) == value {
				if sentinel := sentinelVar(fn.Info, node.Y); sentinel != nil {
					return []*types.Var{flow.canonical(sentinel)}
				}
			}
			if patternkit.VariableOf(fn.Info, ast.Unparen(node.Y)) == value {
				if sentinel := sentinelVar(fn.Info, node.X); sentinel != nil {
					return []*types.Var{flow.canonical(sentinel)}
				}
			}
		}
	case *ast.UnaryExpr:
		if node.Op == token.NOT {
			call, ok := ast.Unparen(node.X).(*ast.CallExpr)
			if ok && len(call.Args) == 2 && patternkit.IsPackageFuncCall(fn.File.GoAST, fn.Info, call, "errors", "Is") &&
				patternkit.VariableOf(fn.Info, ast.Unparen(call.Args[0])) == value {
				if sentinel := sentinelVar(fn.Info, call.Args[1]); sentinel != nil {
					return []*types.Var{flow.canonical(sentinel)}
				}
			}
		}
	}
	return nil
}

// handledBefore returns the sentinels a guard before the node already took
// out of the variable: if v == S { return }, if errors.Is(v, S) { return },
// or the else branch of such a check.
func (f *errorFlow) handledBefore(fn patternkit.TypedFunc, v *types.Var, at ast.Node) map[*types.Var]bool {
	handled := map[*types.Var]bool{}
	path, _ := astutil.PathEnclosingInterval(fn.File.GoAST, at.Pos(), at.Pos())
	for i := 1; i < len(path); i++ {
		child := path[i-1]
		switch parent := path[i].(type) {
		case *ast.IfStmt:
			if parent.Else == child {
				for _, s := range f.guardSentinels(fn, v, parent.Cond) {
					handled[s] = true
				}
			}
		case *ast.BlockStmt:
			for j := len(parent.List) - 1; j >= 0; j-- {
				stmt := parent.List[j]
				if stmt.Pos() >= child.Pos() {
					continue
				}
				if patternkit.MayMutateVar(fn.Info, stmt, v) {
					break
				}
				guard, ok := stmt.(*ast.IfStmt)
				if !ok || guard.Else != nil || !patternkit.Terminates(guard.Body) {
					continue
				}
				for _, s := range f.guardSentinels(fn, v, guard.Cond) {
					handled[s] = true
				}
			}
		case *ast.FuncLit, *ast.FuncDecl:
			return handled
		}
	}
	return handled
}

// guardSentinels returns the sentinels a condition tests the variable for,
// alone or joined by ||.
func (f *errorFlow) guardSentinels(fn patternkit.TypedFunc, v *types.Var, cond ast.Expr) []*types.Var {
	switch c := ast.Unparen(cond).(type) {
	case *ast.BinaryExpr:
		switch c.Op {
		case token.LOR:
			return append(f.guardSentinels(fn, v, c.X), f.guardSentinels(fn, v, c.Y)...)
		case token.EQL:
			if patternkit.VariableOf(fn.Info, ast.Unparen(c.X)) == v {
				if s := sentinelVar(fn.Info, c.Y); s != nil {
					return []*types.Var{f.canonical(s)}
				}
			}
		}
	case *ast.CallExpr:
		if len(c.Args) == 2 && patternkit.IsPackageFuncCall(fn.File.GoAST, fn.Info, c, "errors", "Is") && patternkit.VariableOf(fn.Info, ast.Unparen(c.Args[0])) == v {
			if s := sentinelVar(fn.Info, c.Args[1]); s != nil {
				return []*types.Var{f.canonical(s)}
			}
		}
	}
	return nil
}
