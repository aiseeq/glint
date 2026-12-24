package security

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// serverErrorFilter is a function that takes a status and returns some of its
// parameters below 500 only:
//
//	func publicDetails(status int, details string) string {
//		if status >= 500 {
//			return ""
//		}
//		return details
//	}
type serverErrorFilter struct {
	status   int    // the position of the status parameter
	withheld []bool // the parameters no 5xx result holds
}

// appliesTo reports a call given the status the caller answers with: its own
// status parameter, or a 5xx constant.
func (f serverErrorFilter) appliesTo(call *ast.CallExpr, status string) bool {
	if f.status >= len(call.Args) {
		return false
	}
	arg := ast.Unparen(call.Args[f.status])
	if ident, ok := arg.(*ast.Ident); ok {
		return status != "" && ident.Name == status
	}
	code, ok := statusCode(arg)
	return ok && code >= 500 && code <= 599
}

// serverErrorFilters indexes the project's filters by name. Functions sharing
// a name withhold only what each of them does.
func serverErrorFilters(files []*core.FileContext) map[string]serverErrorFilter {
	filters := make(map[string]serverErrorFilter)
	for _, ctx := range files {
		if !ctx.HasGoAST() || ctx.IsTestFile() {
			continue
		}
		for _, decl := range ctx.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			filter := newServerErrorFilter(fn)
			if prev, seen := filters[fn.Name.Name]; seen {
				if prev.status != filter.status {
					filter.withheld = nil
				}
				filter.withheld = slices.Clone(filter.withheld[:min(len(filter.withheld), len(prev.withheld))])
				for i := range filter.withheld {
					filter.withheld[i] = filter.withheld[i] && prev.withheld[i]
				}
			}
			filters[fn.Name.Name] = filter
		}
	}
	return filters
}

func newServerErrorFilter(fn *ast.FuncDecl) serverErrorFilter {
	status := statusParameter(fn)
	if status == "" || fn.Type.Results.NumFields() == 0 {
		return serverErrorFilter{}
	}
	var filter serverErrorFilter
	holders, results := holdersOf(fn)
	receiver := ""
	if fn.Recv != nil && len(fn.Recv.List) == 1 && len(fn.Recv.List[0].Names) == 1 {
		receiver = fn.Recv.List[0].Names[0].Name
	}
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if name.Name == status {
				filter.status = len(filter.withheld)
			}
			flow := detailFlow{status: status, receiver: receiver, holders: holders, results: results, carriers: map[string]bool{name.Name: true}}
			returned, _ := flow.returned(fn.Body.List)
			filter.withheld = append(filter.withheld, !returned)
		}
	}
	return filter
}

// statusParameter returns the name of the only int parameter of a function
// that never assigns to it, or "".
func statusParameter(fn *ast.FuncDecl) string {
	status := ""
	for _, field := range fn.Type.Params.List {
		ident, ok := field.Type.(*ast.Ident)
		if !ok || ident.Name != "int" {
			continue
		}
		if status != "" || len(field.Names) != 1 {
			return ""
		}
		status = field.Names[0].Name
	}
	changed := helpers.ContainsNode[ast.Stmt](fn.Body, func(stmt ast.Stmt) bool {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			return slices.ContainsFunc(s.Lhs, func(lhs ast.Expr) bool { return helpers.IsIdentNamed(lhs, status) })
		case *ast.IncDecStmt:
			return helpers.IsIdentNamed(s.X, status)
		}
		return false
	})
	if changed {
		return ""
	}
	return status
}

// detailFlow follows one parameter through a function answering with a 5xx.
type detailFlow struct {
	status, receiver string
	// holders are the variables of the function a call can write into, each
	// with the ones it was made with (enc := json.NewEncoder(&buf)).
	holders map[string]map[string]bool
	// results are the named results.
	results []string
	// carriers hold the parameter: itself and the holders a call put it in.
	carriers map[string]bool
	// fieldHolds is set once a field of the receiver holds the parameter.
	fieldHolds bool
}

// handsReceiver reports a value made of the whole receiver or by a method of
// its own, which may read any field.
func (f *detailFlow) handsReceiver(value ast.Node) bool {
	fields := make(map[ast.Node]bool)
	whole := false
	ast.Inspect(value, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && helpers.IsIdentNamed(sel.X, f.receiver) {
				whole = true
			}
		case *ast.SelectorExpr:
			fields[n.X] = true
		case *ast.Ident:
			whole = whole || n.Name == f.receiver && !fields[n]
		}
		return !whole
	})
	return whole
}

// holdersOf returns the variables of a function besides the parameters whose
// type keeps what a call is given to itself: a string, a number, a request.
func holdersOf(fn *ast.FuncDecl) (holders map[string]map[string]bool, results []string) {
	holders = make(map[string]map[string]bool)
	kept := make(map[string]bool)
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			switch types.ExprString(field.Type) {
			case "string", "int", "bool", "context.Context", "*http.Request":
				kept[name.Name] = true
			default:
				holders[name.Name] = make(map[string]bool)
			}
		}
	}
	for _, field := range fn.Type.Results.List {
		for _, name := range field.Names {
			holders[name.Name] = make(map[string]bool)
			results = append(results, name.Name)
		}
	}
	madeOf := make(map[string][]ast.Expr)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				ident, ok := lhs.(*ast.Ident)
				if !ok || kept[ident.Name] || makesContext(n.Rhs) {
					continue
				}
				if n.Tok == token.DEFINE {
					holders[ident.Name] = make(map[string]bool)
				}
				if n.Tok == token.DEFINE || n.Tok == token.ASSIGN {
					madeOf[ident.Name] = append(madeOf[ident.Name], n.Rhs...)
				}
			}
		case *ast.ValueSpec:
			for _, name := range n.Names {
				holders[name.Name] = make(map[string]bool)
				madeOf[name.Name] = append(madeOf[name.Name], n.Values...)
			}
		}
		return true
	})
	for name, values := range madeOf {
		if holders[name] == nil {
			continue // a variable of the package
		}
		for _, value := range values {
			ast.Inspect(value, func(n ast.Node) bool {
				if source, ok := n.(*ast.Ident); ok && holders[source.Name] != nil {
					holders[name][source.Name], holders[source.Name][name] = true, true
				}
				return true
			})
		}
	}
	return holders, results
}

// makesContext reports r.Context() and the functions of package context.
func makesContext(values []ast.Expr) bool {
	call, ok := ast.Unparen(values[0]).(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "Context" || helpers.IsIdentNamed(sel.X, "context"))
}

// returned reports whether the statements may hand the parameter to the
// result while the status is 5xx, and whether every path through them
// returns. Any use besides a condition and a log counts as handing it over; a
// call on its own puts it into the variables it is made with
// (b.WriteString(details)).
func (f *detailFlow) returned(stmts []ast.Stmt) (returned, ends bool) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.ReturnStmt:
			bare := len(s.Results) == 0 && slices.ContainsFunc(f.results, func(name string) bool { return f.carriers[name] })
			return returned || bare || f.fieldHolds && f.handsReceiver(s) || helpers.MentionsAnyName(s, f.carriers), true
		case *ast.ExprStmt:
			f.passedOn(s.X)
		case *ast.BlockStmt:
			inner, end := f.returned(s.List)
			if returned = returned || inner; end {
				return returned, true
			}
		case *ast.IfStmt:
			if s.Init != nil && helpers.MentionsAnyName(s.Init, f.carriers) {
				return true, false
			}
			value, known := conditionAt5xx(s.Cond, f.status)
			thenReturned, thenEnds := false, false
			if !known || value {
				thenReturned, thenEnds = f.returned(s.Body.List)
			}
			elseReturned, elseEnds := false, false
			if s.Else != nil && (!known || !value) {
				elseReturned, elseEnds = f.returned([]ast.Stmt{s.Else})
			}
			returned = returned || thenReturned || elseReturned
			switch {
			case known && value:
				ends = thenEnds
			case known:
				ends = elseEnds
			default:
				ends = thenEnds && elseEnds
			}
			if ends {
				return returned, true
			}
		case *ast.AssignStmt:
			returned = returned || helpers.MentionsAnyName(s, f.carriers)
			f.readInto(s)
		default:
			returned = returned || helpers.MentionsAnyName(s, f.carriers)
		}
	}
	return returned, false
}

// passedOn makes carriers of the variables a call on its own is made with
// when it is given the parameter; a log keeps what it is given. Of the
// receiver it is the field the call uses (p.buf.WriteString(details)), or the
// whole of it for a method of its own.
func (f *detailFlow) passedOn(expr ast.Expr) {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || helpers.IsLoggerCall(call) || !helpers.MentionsAnyName(call, f.carriers) {
		return
	}
	ast.Inspect(call, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if f.receiver != "" && helpers.IsIdentNamed(n.X, f.receiver) {
				if n == call.Fun {
					f.carriers[f.receiver] = true
				} else {
					f.carriers[n.Sel.Name], f.fieldHolds = true, true
				}
			}
		case *ast.Ident:
			f.carry(n.Name)
		}
		return true
	})
}

// readInto makes carriers of the variables given what a method of the receiver
// makes of its fields: out := p.String().
func (f *detailFlow) readInto(assign *ast.AssignStmt) {
	if !f.fieldHolds || !slices.ContainsFunc(assign.Rhs, func(e ast.Expr) bool { return f.handsReceiver(e) }) {
		return
	}
	for _, lhs := range assign.Lhs {
		if ident, ok := lhs.(*ast.Ident); ok && ident.Name != "_" {
			f.carriers[ident.Name] = true
		}
	}
}

// carry marks a holder and the ones it shares its contents with.
func (f *detailFlow) carry(name string) {
	shared, ok := f.holders[name]
	if !ok || f.carriers[name] {
		return
	}
	f.carriers[name] = true
	for other := range shared {
		f.carry(other)
	}
}

// conditionAt5xx evaluates a condition knowing only that the status is 5xx.
func conditionAt5xx(cond ast.Expr, status string) (value, known bool) {
	switch e := ast.Unparen(cond).(type) {
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			value, known = conditionAt5xx(e.X, status)
			return !value, known
		}
	case *ast.BinaryExpr:
		if e.Op == token.LAND || e.Op == token.LOR {
			left, leftKnown := conditionAt5xx(e.X, status)
			right, rightKnown := conditionAt5xx(e.Y, status)
			// One operand settles && when false and || when true.
			settles := e.Op == token.LOR
			if leftKnown && left == settles || rightKnown && right == settles {
				return settles, true
			}
			return !settles, leftKnown && rightKnown
		}
		if !helpers.IsIdentNamed(e.X, status) {
			return false, false
		}
		code, ok := statusCode(ast.Unparen(e.Y))
		if !ok {
			return false, false
		}
		switch {
		case e.Op == token.GEQ && code <= 500, e.Op == token.GTR && code < 500, e.Op == token.NEQ && code < 500:
			return true, true
		case e.Op == token.LSS && code <= 500, e.Op == token.LEQ && code < 500, e.Op == token.EQL && code < 500:
			return false, true
		}
	}
	return false, false
}

// statusCode reads a literal status or a net/http constant.
func statusCode(expr ast.Expr) (int, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		code, err := strconv.Atoi(e.Value)
		return code, err == nil && e.Kind == token.INT
	case *ast.SelectorExpr:
		if !helpers.IsIdentNamed(e.X, "http") {
			return 0, false
		}
		switch e.Sel.Name {
		case "StatusBadRequest":
			return 400, true
		case "StatusInternalServerError":
			return 500, true
		}
	}
	return 0, false
}
