package errrules

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewErrorMaskedAsFalseBoolRule())
}

// ErrorMaskedAsFalseBoolRule detects `if err != nil { return false }` patterns
// inside non-predicate bool-returning functions.
//
// The existing `error-masking` rule requires the function to return `error`.
// That misses a class of security-sensitive bugs where a `(...) bool`
// function internally calls an error-returning API, then conflates "error"
// with "not allowed":
//
//	func ValidateUserPermission(user, perm string) bool {
//	    permissions, err := c.GetRolePermissions(user)
//	    if err != nil {
//	        return false  // ← user gets denied for reasons they can't debug;
//	                      //   ops can't see that lookup is broken
//	    }
//	    ...
//	}
//
// Pure predicates (IsEnabled, HasRole, CanWrite, ShouldRetry) are exempt —
// returning false on lookup miss is their whole contract.
//
// Detects:
//   - `if err != nil { ... return false ... }` without any logging call
//   - Function's return type contains `bool` (any position, not just last)
//   - Function name does NOT start with Is/Has/Can/Should
//
// Skips:
//   - Test files
//   - Pure predicate functions (Is/Has/Can/Should prefix)
//   - Blocks that log the error before returning false, a wrapper over the
//     logger included: a.warn("not sent", "err", err)
//   - Returns under a classification of the error (errors.Is(err, ErrNoRows))
//   - Branches that answer the client through the http.ResponseWriter
//   - Iterators in the manner of sql.Rows: the branch stores the error in a
//     field of the receiver that the type's Err() error method reads
type ErrorMaskedAsFalseBoolRule struct {
	*rules.BaseRule
	rules.GoFileFindingRule
}

var _ rules.GoProjectRule = (*ErrorMaskedAsFalseBoolRule)(nil)

// RequiresSSA reports that typed syntax is sufficient for this rule.
func (r *ErrorMaskedAsFalseBoolRule) RequiresSSA() bool { return false }

// NewErrorMaskedAsFalseBoolRule creates the rule
func NewErrorMaskedAsFalseBoolRule() *ErrorMaskedAsFalseBoolRule {
	return &ErrorMaskedAsFalseBoolRule{
		BaseRule: rules.NewBaseRule(
			"error-masked-as-false-bool",
			"patterns",
			"Detects error conflated with 'false' return in non-predicate bool functions",
			core.SeverityHigh,
		),
	}
}

// AnalyzeFile runs the rule.
func (r *ErrorMaskedAsFalseBoolRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	return r.analyze(ctx, ctx.GoTypesInfo)
}

// AnalyzeGoProject uses the type information for each selected Go file.
func (r *ErrorMaskedAsFalseBoolRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	return rules.AnalyzeGoRunFiles(ctx, r.Name(), r.analyze)
}

func (r *ErrorMaskedAsFalseBoolRule) analyze(ctx *core.FileContext, info *types.Info) []*core.Violation {
	if !ctx.IsGoFile() || ctx.IsTestFile() || !ctx.HasGoAST() {
		return nil
	}

	var violations []*core.Violation
	errFields := errMethodFields(ctx.GoAST)

	ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return true
		}

		if !r.returnsBool(fn) {
			return true
		}
		if isPredicateName(fn.Name.Name) {
			return true
		}

		violations = append(violations, r.findViolations(ctx, info, fn, errFields)...)
		return true
	})

	return violations
}

// errMethodFields maps a type name to the receiver fields its Err() error
// method reads: return r.err, if r.err != nil { return r.err },
// strings.Join(r.errs, "; ") — whatever the method makes its answer from.
func errMethodFields(file *ast.File) map[string]map[string]bool {
	fields := map[string]map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Err" || fn.Body == nil {
			continue
		}
		recvName, typeName := receiverNames(fn)
		if recvName == "" || fn.Type.Params.NumFields() != 0 || !returnsOnlyError(fn.Type) {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			expr, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			if field := patternkit.ReceiverField(expr, recvName); field != "" {
				if fields[typeName] == nil {
					fields[typeName] = map[string]bool{}
				}
				fields[typeName][field] = true
			}
			return true
		})
	}
	return fields
}

// receiverNames returns the receiver's variable and type names, or "" for a
// function or an unnamed receiver.
func receiverNames(fn *ast.FuncDecl) (recvName, typeName string) {
	if fn.Recv == nil {
		return "", ""
	}
	name, ok := patternkit.ReceiverName(fn)
	if !ok {
		return "", ""
	}
	return name, helpers.ReceiverTypeName(fn.Recv.List[0].Type)
}

func returnsOnlyError(ftype *ast.FuncType) bool {
	if ftype.Results == nil || ftype.Results.NumFields() != 1 {
		return false
	}
	return helpers.IsIdentNamed(ftype.Results.List[0].Type, "error")
}

// storesErrorForErrMethod reports whether the branch assigns the error (a
// wrap of it, its text appended to a list) to a receiver field the type's Err
// method reads: the failure stays observable, as with sql.Rows.Next and
// Rows.Err.
func storesErrorForErrMethod(fn *ast.FuncDecl, body *ast.BlockStmt, errName string, errFields map[string]map[string]bool) bool {
	recvName, typeName := receiverNames(fn)
	fields := errFields[typeName]
	if recvName == "" || len(fields) == 0 {
		return false
	}
	stored := false
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if stored || !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != len(assign.Rhs) {
			return !stored
		}
		for i, lhs := range assign.Lhs {
			if fields[patternkit.ReceiverField(lhs, recvName)] && patternkit.MentionsIdent(assign.Rhs[i], errName) {
				stored = true
			}
		}
		return !stored
	})
	return stored
}

// returnsBool checks if any of the function's return values is bool.
func (r *ErrorMaskedAsFalseBoolRule) returnsBool(fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil {
		return false
	}
	for _, field := range fn.Type.Results.List {
		if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "bool" {
			return true
		}
	}
	return false
}

// findViolations scans a function body for `if err != nil { return false }`
// patterns without logging.
func (r *ErrorMaskedAsFalseBoolRule) findViolations(ctx *core.FileContext, info *types.Info, fn *ast.FuncDecl, errFields map[string]map[string]bool) []*core.Violation {
	var violations []*core.Violation

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		errName := patternkit.ErrNilCheckName(ifStmt.Cond)
		if errName == "" {
			return true
		}

		ret := r.findReturnFalse(ifStmt.Body, errName)
		if ret == nil {
			return true
		}
		if r.hasLoggingCall(ifStmt.Body, info) || handsErrorToLogWrapper(ifStmt.Body, info, errName, ret) {
			return true
		}
		if answersClient(fn, ifStmt.Body) {
			return true
		}
		if storesErrorForErrMethod(fn, ifStmt.Body, errName, errFields) {
			return true
		}

		pos := ctx.PositionFor(ret)
		lineContent := ctx.GetLine(pos.Line)
		if ctx.LineSuppresses(pos.Line, "error-masked-as-false-bool") {
			return true
		}

		v := r.CreateViolation(ctx.RelPath, pos.Line,
			"Error from subcall masked as 'false' in "+fn.Name.Name+
				" — caller can't distinguish failure from denial")
		v.WithCode(strings.TrimSpace(lineContent))
		v.WithSuggestion("Either log the error before returning false, or change the signature to " +
			"(bool, error) so the caller can handle lookup failure explicitly. CLAUDE.md: " +
			"'Every error must be explicit, never hidden'.")
		v.WithContext("function", fn.Name.Name)
		violations = append(violations, v)
		return true
	})

	return violations
}

// findReturnFalse returns the first `return false` (or `return false, ...`)
// inside the body, or nil.
//
// A branch that has classified the error — `if errors.Is(err, sql.ErrNoRows)`,
// `case errors.Is(err, ErrNotFound):` — answers false for that one kind of
// failure: "not found" is the answer, not a failure hidden behind it. Such
// branches are skipped; an else next to them is still read.
func (r *ErrorMaskedAsFalseBoolRule) findReturnFalse(body *ast.BlockStmt, errName string) *ast.ReturnStmt {
	var found *ast.ReturnStmt
	classified := map[*ast.BlockStmt]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if found != nil {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			return false // its return answers the closure's caller, not ours
		case *ast.IfStmt:
			if classifiesError(node.Cond, errName) {
				classified[node.Body] = true
			}
		case *ast.BlockStmt:
			if classified[node] {
				return false
			}
		case *ast.CaseClause:
			for _, expr := range node.List {
				if classifiesError(expr, errName) {
					return false
				}
			}
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return true
		}
		// `return false, err` hands the error to the caller alongside the
		// bool — that is propagation, which is what this rule asks for, not
		// the masking it looks for.
		if returnCarriesError(ret) {
			return true
		}
		for _, res := range ret.Results {
			if ident, ok := res.(*ast.Ident); ok && ident.Name == "false" {
				found = ret
				return false
			}
		}
		return true
	})
	return found
}

// classifiesError reports whether the condition picks out one kind of the
// error: a call handed the error (errors.Is(err, X), errors.As(err, &t),
// os.IsNotExist(err)) or a comparison with a sentinel (err == io.EOF), alone
// or joined with ||. A negation selects everything but that kind, so it does
// not classify.
func classifiesError(cond ast.Expr, errName string) bool {
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return classifiesError(c.X, errName)
	case *ast.BinaryExpr:
		switch c.Op {
		case token.LOR:
			return classifiesError(c.X, errName) && classifiesError(c.Y, errName)
		case token.EQL:
			return (helpers.IsIdentNamed(c.X, errName) && !helpers.IsNilIdent(c.Y)) ||
				(helpers.IsIdentNamed(c.Y, errName) && !helpers.IsNilIdent(c.X))
		}
	case *ast.CallExpr:
		for _, arg := range c.Args {
			if helpers.IsIdentNamed(arg, errName) {
				return true
			}
		}
	}
	return false
}

// printsToHandedStderr reports a statement that prints the error to the error stream a
// tool takes from its caller for a test to read it: a field, a parameter or a
// variable named stderr, a cobra command's ErrOrStderr(). Only the name tells
// the stream, so the error itself has to go there, and a value known to be
// neither an interface nor a file is a buffer that keeps the text to itself.
func printsToHandedStderr(stmt ast.Stmt, info *types.Info, usesErr func(ast.Expr) bool) bool {
	var printed ast.Expr
	switch s := stmt.(type) {
	case *ast.ExprStmt:
		printed = s.X
	case *ast.AssignStmt: // _, _ = fmt.Fprintln(...)
		printed = s.Rhs[0]
	}
	call, ok := printed.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !helpers.IsIdentNamed(sel.X, "fmt") || !strings.HasPrefix(sel.Sel.Name, "Fprint") || len(call.Args) < 2 {
		return false
	}
	stream := ast.Unparen(call.Args[0])
	if source, ok := stream.(*ast.CallExpr); ok {
		if helpers.CalleeName(source) != "ErrOrStderr" {
			return false
		}
	} else if !strings.EqualFold(helpers.ExprName(stream), "stderr") {
		return false
	}
	if info != nil {
		if typ := info.TypeOf(stream); typ != nil && typ != types.Typ[types.Invalid] && !types.IsInterface(typ) && typ.String() != "*os.File" {
			return false
		}
	}
	return slices.ContainsFunc(call.Args[1:], usesErr)
}

// hasLoggingCall returns true if any statement in the block calls a logger
// (see helpers.IsLoggerCallTyped).
func (r *ErrorMaskedAsFalseBoolRule) hasLoggingCall(body *ast.BlockStmt, info *types.Info) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && helpers.IsLoggerCallTyped(call, info) {
			found = true
		}
		return !found
	})
	return found
}

// handsErrorToLogWrapper reports a branch that hands the error it checks to a
// wrapper over a logger: a.warn("not sent", "err", err). The wrapper's body is
// not read, so the evidence is its name, the error among its arguments and a
// result nobody uses, which tells a log from a constructor of the same name.
// Only the branch's own statements before the return count, in order: a call
// under a nested if or in a closure does not run on every path, and an err
// assigned anew is another error. A variable computed from the error does not
// count: retry := isRetryable(err) keeps none of its text.
func handsErrorToLogWrapper(body *ast.BlockStmt, info *types.Info, errName string, ret *ast.ReturnStmt) bool {
	usesErr := func(expr ast.Expr) bool { return handsVariable(expr, errName, info) }
	for _, stmt := range body.List {
		if stmt.Pos() > ret.Pos() || rebindsVariable(stmt, errName) {
			return false
		}
		if printsToHandedStderr(stmt, info, usesErr) {
			return true
		}
		exprStmt, ok := stmt.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := exprStmt.X.(*ast.CallExpr)
		if ok && info != nil {
			if sig, ok := info.TypeOf(call.Fun).(*types.Signature); ok && sig.Results().Len() != 0 {
				continue
			}
		}
		if ok && helpers.IsLogLevelName(helpers.CalleeName(call)) && slices.ContainsFunc(call.Args, usesErr) {
			return true
		}
	}
	return false
}

// rebindsVariable reports a statement that gives the name another value, at any
// depth outside a closure: err = cleanup(), if err := cleanup(); ..., var err = x.
// A wrap of the old value keeps the error: err = fmt.Errorf("load: %w", err).
func rebindsVariable(stmt ast.Stmt, name string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				keepsOld := len(node.Lhs) == len(node.Rhs) && usesVariable(node.Rhs[i], name)
				found = found || (helpers.IsIdentNamed(lhs, name) && !keepsOld)
			}
		case *ast.ValueSpec:
			found = found || slices.ContainsFunc(node.Names, func(ident *ast.Ident) bool { return ident.Name == name })
		}
		return !found
	})
	return found
}

// kindQuestion matches the names of functions that answer yes or no about an
// error: errors.Is, os.IsNotExist, isGone.
var kindQuestion = regexp.MustCompile(`^(?:Is|[Ii]s[A-Z].*)$`)

// handsVariable reports a use of the variable in expr past what only asks
// about it: err != nil and errors.Is(err, errGone) keep none of its text.
func handsVariable(expr ast.Expr, name string, info *types.Info) bool {
	return usesVariableOutside(expr, name, func(e ast.Expr) bool {
		if info != nil {
			if typ := info.TypeOf(e); typ != nil && typ != types.Typ[types.Invalid] {
				basic, ok := typ.Underlying().(*types.Basic)
				return ok && basic.Info()&types.IsBoolean != 0
			}
		}
		switch e := e.(type) {
		case *ast.BinaryExpr:
			return e.Op != token.ADD
		case *ast.CallExpr:
			sel, ok := e.Fun.(*ast.SelectorExpr)
			return kindQuestion.MatchString(helpers.CalleeName(e)) || ok && sel.Sel.Name == "As" && helpers.IsIdentNamed(sel.X, "errors")
		}
		return false
	})
}

// usesVariable reports a use of the variable in expr. The name after a dot and
// the key of a literal are fields, not the variable: res.err, attrs{err: "none"}.
func usesVariable(expr ast.Expr, name string) bool {
	return usesVariableOutside(expr, name, func(ast.Expr) bool { return false })
}

// usesVariableOutside is usesVariable without the parts of expr skip reports.
func usesVariableOutside(expr ast.Expr, name string, skip func(ast.Expr) bool) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && skip(e) {
			return false
		}
		switch node := n.(type) {
		case *ast.SelectorExpr:
			found = found || usesVariableOutside(node.X, name, skip)
			return false
		case *ast.KeyValueExpr:
			found = found || usesVariableOutside(node.Value, name, skip)
			return false
		case *ast.Ident:
			found = found || node.Name == name
		}
		return !found
	})
	return found
}

// answersClient reports whether the branch hands the function's own
// http.ResponseWriter to somebody. Ошибка, о которой клиенту ответили, не
// потеряна: вызывающий узнал о сбое из ответа, а куда при этом уехала строка
// лога, решает тот помощник, которому writer передали. По имени помощника это
// не определить, поэтому признак взят по самому writer.
func answersClient(fn *ast.FuncDecl, body *ast.BlockStmt) bool {
	writers := responseWriterParamNames(fn.Type)
	if len(writers) == 0 {
		return false
	}
	answered := false
	ast.Inspect(body, func(n ast.Node) bool {
		if answered {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && callWritesResponse(call, writers) {
			answered = true
		}
		return !answered
	})
	return answered
}

// callWritesResponse reports whether the call is given one of the writers:
// as an argument (a responder helper) or as the receiver (w.WriteHeader).
func callWritesResponse(call *ast.CallExpr, writers map[string]bool) bool {
	if len(writers) == 0 {
		return false
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if ident, ok := sel.X.(*ast.Ident); ok && writers[ident.Name] {
			return true
		}
	}
	for _, arg := range call.Args {
		if ident, ok := arg.(*ast.Ident); ok && writers[ident.Name] {
			return true
		}
	}
	return false
}

// responseWriterParamNames lists the parameters declared as http.ResponseWriter.
func responseWriterParamNames(ftype *ast.FuncType) map[string]bool {
	names := map[string]bool{}
	if ftype == nil || ftype.Params == nil {
		return names
	}
	for _, field := range ftype.Params.List {
		sel, ok := field.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "ResponseWriter" {
			continue
		}
		for _, name := range field.Names {
			names[name.Name] = true
		}
	}
	return names
}
