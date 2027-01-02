package errrules

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewFallbackReturnRule())
}

// FallbackReturnRule detects fallback patterns that silently degrade instead of failing explicitly
// This implements CLAUDE.md principle: "Fail explicitly, never degrade silently"
// Catches: return testProvider, return mockService on errors
// Excludes: functions with "OrDefault" in name, parse* functions, singleton getters, middleware defensive code
type FallbackReturnRule struct {
	*rules.BaseRule
}

// NewFallbackReturnRule creates the rule
func NewFallbackReturnRule() *FallbackReturnRule {
	r := &FallbackReturnRule{
		BaseRule: rules.NewBaseRule(
			"fallback-return",
			"patterns",
			"Detects fallback patterns that silently degrade instead of failing explicitly",
			core.SeverityCritical,
		),
	}
	return r
}

var _ rules.NonGoFilesRule = (*FallbackReturnRule)(nil)

// RequiresSSA reports that typed syntax is enough for this rule.
func (r *FallbackReturnRule) RequiresSSA() bool { return false }

// ReadsNonGoFiles lets the check flow give AnalyzeFile TypeScript and JavaScript.
func (r *FallbackReturnRule) ReadsNonGoFiles() {}

// ReportsOn reports whether FallbackReturnRule can report on this file: Go,
// TypeScript or JavaScript outside tests, mocks and generated code.
func (r *FallbackReturnRule) ReportsOn(ctx *core.FileContext) bool {
	return (ctx.IsGoFile() || ctx.IsTypeScriptFile() || ctx.IsJavaScriptFile()) && !r.shouldSkipFile(ctx)
}

// tsContextPatterns detect an error/failure context for TypeScript.
var tsContextPatterns = []*regexp.Regexp{
	// Error check context - TS style
	regexp.MustCompile(`if\s*\(\s*!\w+`),                   // if (!svc)
	regexp.MustCompile(`if\s*\(\s*\w+\s*===?\s*null`),      // if (x === null)
	regexp.MustCompile(`if\s*\(\s*\w+\s*===?\s*undefined`), // if (x === undefined)
	regexp.MustCompile(`if\s*\(\s*err`),                    // if (err...)

	// Error in comment
	regexp.MustCompile(`//.*(?i)(?:error|fail|unavailable|fallback)`),

	// Fallback comment
	regexp.MustCompile(`//.*(?i)(?:use|return|fall\s*back|degrad)`),
}

// tsFallbackPatterns detect fallback values in TypeScript. Fallback values are
// lowerCamel (testProvider) or UPPER_SNAKE (TEST_DEFAULT); PascalCase
// (TestEnvironmentSchemas) is a class/namespace of test infrastructure, not a
// fallback value.
var tsFallbackPatterns = []*regexp.Regexp{
	// Return mock/test/fake value
	regexp.MustCompile(`return\s+(?:mock|test|fake|stub|dummy|MOCK_|TEST_|FAKE_|STUB_|DUMMY_)\w+`),

	// Fallback in variable assignment
	regexp.MustCompile(`=\s+(?:mock|test|fake|fallback|MOCK_|TEST_|FAKE_|FALLBACK_)\w+`),

	// || fallback pattern (but not for common defaults)
	regexp.MustCompile(`\|\|\s*(?:mock|test|fake|MOCK_|TEST_|FAKE_)\w+`),

	// ?? fallback pattern
	regexp.MustCompile(`\?\?\s*(?:mock|test|fake|fallback|MOCK_|TEST_|FAKE_|FALLBACK_)\w+`),

	// Method/function calls named *Fallback*(...) invoked inside an
	// error-handling branch: the "primary check failed → call fallback
	// detector" pattern.
	regexp.MustCompile(`\.[A-Za-z_]\w*[Ff]allback\w*\s*\(`),
}

// tsSingletonReturn matches `return X.instance` — классический синглтон-геттер,
// не fallback.
var tsSingletonReturn = regexp.MustCompile(`return\s+\w+\.instance\b`)

// AnalyzeFile checks a TypeScript or JavaScript file; Go goes through
// AnalyzeGoProject.
func (r *FallbackReturnRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if ctx.IsGoFile() {
		return nil
	}
	return r.analyze(ctx, nil)
}

// AnalyzeGoProject checks the Go files of the run. What a failed call leaves
// in its results is read from the callee, wherever the project declares it.
func (r *FallbackReturnRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	decls, err := patternkit.FuncDeclsByObject(ctx)
	if err != nil {
		return nil, fmt.Errorf("index functions of the project: %w", err)
	}
	return rules.AnalyzeGoRunFiles(ctx, r.Name(), func(file *core.FileContext, _ *types.Info) []*core.Violation {
		return r.analyze(file, decls)
	})
}

func (r *FallbackReturnRule) analyze(ctx *core.FileContext, decls funcDecls) []*core.Violation {
	if r.shouldSkipFile(ctx) {
		return nil
	}
	analyzeGo := func(ctx *core.FileContext) []*core.Violation { return r.analyzeGoFile(ctx, decls) }
	return helpers.AnalyzeGoAndFrontend(ctx, analyzeGo, r.analyzeTSFile)
}

// shouldSkipFile checks if file should be excluded
func (r *FallbackReturnRule) shouldSkipFile(ctx *core.FileContext) bool {
	path := ctx.RelPath

	// Skip test files - they legitimately use mocks
	if ctx.IsTestFile() {
		return true
	}

	// Skip vendor, node_modules
	if strings.Contains(path, "vendor/") || strings.Contains(path, "node_modules/") {
		return true
	}

	// Skip generated files
	if strings.Contains(path, "generated") || strings.Contains(path, ".gen.") {
		return true
	}

	// Skip testing utilities - they create mocks/fakes
	if strings.Contains(path, "/testing/") || strings.Contains(path, "test_helper") ||
		strings.Contains(path, "_test") || strings.Contains(path, "testutil") {
		return true
	}

	// Skip mock/fake implementations themselves
	if strings.Contains(path, "/mock") || strings.Contains(path, "/fake") ||
		strings.Contains(path, "/stub") || strings.Contains(path, "/testdata") {
		return true
	}

	return false
}

// analyzeGoFile analyzes Go file for fallback patterns. Only the syntax tree
// tells an error branch apart from a lazy initializer or a comment that
// happens to say "use"; line patterns cannot.
func (r *FallbackReturnRule) analyzeGoFile(ctx *core.FileContext, decls funcDecls) []*core.Violation {
	if !ctx.HasGoAST() {
		return nil
	}
	return r.analyzeGoAST(ctx, decls)
}

// analyzeGoAST walks every function once, with the name that decides its
// exceptions.
func (r *FallbackReturnRule) analyzeGoAST(ctx *core.FileContext, decls funcDecls) []*core.Violation {
	var violations []*core.Violation

	// First pass: detect implicit else fallback patterns at function level
	violations = append(violations, r.detectImplicitElseFallback(ctx)...)
	violations = append(violations, patternkit.AnalyzeGoFunctions(ctx, func(fn *ast.FuncDecl) []*core.Violation {
		return r.checkIdentifierMapperMiss(ctx, fn)
	})...)

	patternkit.ForEachFunction(ctx.GoAST, func(name string, functionType *ast.FuncType, body *ast.BlockStmt) {
		if r.isFunctionException(name) {
			return
		}
		patternkit.ForEachOwnStatement(body, func(stmt ast.Stmt) {
			ifStmt, ok := stmt.(*ast.IfStmt)
			if !ok || !r.isErrorCondition(ifStmt.Cond) {
				return
			}
			violations = append(violations, r.checkErrorBranch(ctx, ifStmt)...)
		})
		// After the branch checks: where both see an assignment, their
		// finding stays.
		violations = append(violations, r.checkFailedCalls(ctx, body, functionType, decls)...)
	})

	return uniqueViolationLines(violations)
}

// uniqueViolationLines keeps the first finding of every line: an assignment
// both detectors see is reported once.
func uniqueViolationLines(violations []*core.Violation) []*core.Violation {
	seen := make(map[int]bool, len(violations))
	unique := violations[:0]
	for _, v := range violations {
		if !seen[v.Line] {
			seen[v.Line] = true
			unique = append(unique, v)
		}
	}
	return unique
}

// checkFailedCalls pairs every call with the check of its outcome that
// follows it — `v, err := f()` with `if err != nil`, `v, ok := f()` with
// `if !ok` — and reports what the rest of the function makes of a failure.
func (r *FallbackReturnRule) checkFailedCalls(ctx *core.FileContext, body *ast.BlockStmt, functionType *ast.FuncType, decls funcDecls) []*core.Violation {
	loopBodies := make(map[*ast.BlockStmt]bool)
	ifLoopBodies := make(map[*ast.IfStmt]*ast.BlockStmt)
	ast.Walk(failedCallLoopVisitor{loopBodies: loopBodies, ifLoopBodies: ifLoopBodies}, body)
	var violations []*core.Violation
	check := func(list []ast.Stmt, inLoop bool) {
		for i := 0; i+1 < len(list); i++ {
			ifStmt, ok := list[i+1].(*ast.IfStmt)
			if !ok || ifStmt.Init != nil {
				continue
			}
			violations = append(violations, r.checkFailedCallBranch(ctx, list, i, inLoop, ifStmt, list[i], ifLoopBodies[ifStmt], functionType, body, decls)...)
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BlockStmt:
			check(node.List, loopBodies[node])
		case *ast.CaseClause:
			check(node.Body, false)
		case *ast.CommClause:
			check(node.Body, false)
		case *ast.IfStmt:
			if node.Init != nil {
				violations = append(violations, r.checkFailedCallBranch(ctx, nil, -1, false, node, node.Init, ifLoopBodies[node], functionType, body, decls)...)
			}
		}
		return true
	})
	return violations
}

type failedCallLoopVisitor struct {
	loopBodies   map[*ast.BlockStmt]bool
	ifLoopBodies map[*ast.IfStmt]*ast.BlockStmt
	loopBody     *ast.BlockStmt
}

func (v failedCallLoopVisitor) Visit(node ast.Node) ast.Visitor {
	if node == nil {
		return nil
	}
	if _, ok := node.(*ast.FuncLit); ok {
		return nil
	}
	if ifStmt, ok := node.(*ast.IfStmt); ok && v.loopBody != nil {
		v.ifLoopBodies[ifStmt] = v.loopBody
	}
	loopBody := v.loopBody
	switch loop := node.(type) {
	case *ast.ForStmt:
		v.loopBodies[loop.Body] = true
		loopBody = loop.Body
	case *ast.RangeStmt:
		v.loopBodies[loop.Body] = true
		loopBody = loop.Body
	}
	return failedCallLoopVisitor{loopBodies: v.loopBodies, ifLoopBodies: v.ifLoopBodies, loopBody: loopBody}
}

// checkFailedCallBranch checks a guard immediately following a fallible call.
func (r *FallbackReturnRule) checkFailedCallBranch(ctx *core.FileContext, list []ast.Stmt, index int, inLoop bool, ifStmt *ast.IfStmt, callStmt ast.Stmt, loopBody *ast.BlockStmt, functionType *ast.FuncType, functionBody *ast.BlockStmt, decls funcDecls) []*core.Violation {
	if r.hasLegitimateComment(ctx.Lines, ctx.PositionFor(ifStmt).Line) {
		return nil
	}
	failed := failedCall{stmt: callStmt, list: list, index: index, inLoop: inLoop, decls: decls}
	if results, errName := failedCallResultsForContext(ctx, callStmt); errName != "" {
		if errorNilSuccessCheckName(ctx, ifStmt.Cond) == errName {
			if v := r.detectInvertedPartialSum(ctx, list, index, ifStmt, results, errName, loopBody, functionType, functionBody); v != nil {
				return []*core.Violation{v}
			}
			return nil
		}
		if errorNilCheckName(ctx, ifStmt.Cond) != errName {
			return nil
		}
		failed.results, failed.errName = results, errName
		violations := r.detectReplacedResult(ctx, ifStmt, results, errName)
		violations = append(violations, r.detectLiteralReturn(ctx, ifStmt, errName)...)
		if list != nil {
			if v := r.detectUsedFailedResult(ctx, ifStmt, failed); v != nil {
				violations = append(violations, v)
			}
		}
		return violations
	}
	if results, okName := okCallResults(callStmt); okName != "" && isNegatedIdent(ifStmt.Cond, okName) {
		failed.results = results
		if v := r.detectUsedFailedResult(ctx, ifStmt, failed); v != nil {
			return []*core.Violation{v}
		}
	}
	return nil
}

// detectInvertedPartialSum reports a loop that adds only successful call results.
func (r *FallbackReturnRule) detectInvertedPartialSum(ctx *core.FileContext, list []ast.Stmt, index int, ifStmt *ast.IfStmt, results map[string]bool, errName string, loopBody *ast.BlockStmt, functionType *ast.FuncType, functionBody *ast.BlockStmt) *core.Violation {
	if loopBody == nil || ifStmt.Else != nil || branchExit(ifStmt.Body) != exitNone || r.blockExplainsFallback(ctx, ifStmt.Body) {
		return nil
	}
	if ifStmt.Init == nil && errorReadAfterIf(list, index, errName) {
		return nil
	}
	name := accumulatedFrom(loopBody.List, ifStmt.Body.List, results)
	// An error declared in the if is out of scope at the return: a same-named
	// err there is another one.
	returnedErr := errName
	if assign, ok := ifStmt.Init.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
		returnedErr = ""
	}
	if name == "" || !sumReturnedAfterIf(functionBody, functionType, ifStmt, name, returnedErr) {
		return nil
	}
	pos := ctx.PositionFor(ifStmt)
	v := r.CreateViolation(ctx.RelPath, pos.Line, "Items whose call failed are skipped and the rest summed into "+name+" - the total comes out partial")
	v.WithCode(ctx.GetLine(pos.Line))
	v.WithSuggestion("Return the error, or leave the branch. A deliberate fallback is suppressed with the reason.")
	v.WithContext("pattern", "failed-result-used")
	return v
}

// errorReadAfterIf reports an error read in statements after a separate call
// and check in the same statement list.
func errorReadAfterIf(list []ast.Stmt, index int, errName string) bool {
	for _, stmt := range list[index+2:] {
		if nodeReadsIdent(stmt, errName) {
			return true
		}
	}
	return false
}

// sumReturnedAfterIf reports a later return that reads the sum. A bare return
// also returns a named result with that name.
func sumReturnedAfterIf(body *ast.BlockStmt, functionType *ast.FuncType, ifStmt *ast.IfStmt, sumName, errName string) bool {
	if body == nil {
		return false
	}
	namedSum, namedErr := namedFunctionResult(functionType, sumName), namedFunctionResult(functionType, errName)
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || ret.Pos() <= ifStmt.End() {
			return true
		}
		readsSum := len(ret.Results) == 0 && namedSum || expressionsReadIdent(ret.Results, sumName, true)
		if !readsSum {
			return true
		}
		readsErr := len(ret.Results) == 0 && namedErr || expressionsReadIdent(ret.Results, errName, false)
		found = !readsErr
		return true
	})
	return found
}

func namedFunctionResult(functionType *ast.FuncType, name string) bool {
	if functionType == nil || functionType.Results == nil {
		return false
	}
	for _, field := range functionType.Results.List {
		for _, result := range field.Names {
			if result.Name == name {
				return true
			}
		}
	}
	return false
}

// expressionsReadIdent ignores selector names and composite literal keys, and
// with skipErrorText what is quoted in an fmt.Errorf.
func expressionsReadIdent(exprs []ast.Expr, name string, skipErrorText bool) bool {
	ignored := make(map[*ast.Ident]bool)
	for _, expr := range exprs {
		ast.Inspect(expr, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			switch node := n.(type) {
			case *ast.SelectorExpr:
				ignored[node.Sel] = true
			case *ast.KeyValueExpr:
				if ident, ok := node.Key.(*ast.Ident); ok {
					ignored[ident] = true
				}
			}
			return true
		})
	}
	found := false
	for _, expr := range exprs {
		ast.Inspect(expr, func(n ast.Node) bool {
			if found {
				return false
			}
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			// The sum quoted in an error text is not the sum handed back.
			if call, ok := n.(*ast.CallExpr); ok && skipErrorText && patternkit.IsSelectorCall(call, "fmt", "Errorf") {
				return false
			}
			if ident, ok := n.(*ast.Ident); ok && ident.Name == name && !ignored[ident] {
				found = true
			}
			return true
		})
	}
	return found
}

// failedCall is a call whose outcome the next statement checks: the call is
// stmt, at list[index], its results and the error variable ("" for an ok
// flag). decls lead to the body of the called function.
type failedCall struct {
	stmt    ast.Stmt
	decls   funcDecls
	list    []ast.Stmt
	index   int
	inLoop  bool
	results map[string]bool
	errName string
}

// okCallResults returns the result variables of `v, ok := call()`.
func okCallResults(stmt ast.Stmt) (map[string]bool, string) {
	return callResults(stmt, func(name string) bool { return name == "ok" })
}

func callResults(stmt ast.Stmt, validResultName func(string) bool) (map[string]bool, string) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) < 2 {
		return nil, ""
	}
	if _, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr); !ok {
		return nil, ""
	}
	okIdent, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
	if !ok || !validResultName(okIdent.Name) {
		return nil, ""
	}
	results := make(map[string]bool)
	for _, lhs := range assign.Lhs[:len(assign.Lhs)-1] {
		if ident, ok := lhs.(*ast.Ident); ok && ident.Name != "_" {
			results[ident.Name] = true
		}
	}
	return results, okIdent.Name
}

// isNegatedIdent reports `!name`.
func isNegatedIdent(cond ast.Expr, name string) bool {
	unary, ok := ast.Unparen(cond).(*ast.UnaryExpr)
	if !ok || unary.Op != token.NOT {
		return false
	}
	ident, ok := ast.Unparen(unary.X).(*ast.Ident)
	return ok && ident.Name == name
}

// detectUsedFailedResult reports a failure the branch notes and moves past,
// while the code after it takes the call's result as good: the branch goes
// on and the result is read below; the result is taken only in the else
// branch and a default stands for it after a failure; in a loop, the failed
// item is skipped and the others are summed into a total.
func (r *FallbackReturnRule) detectUsedFailedResult(ctx *core.FileContext, ifStmt *ast.IfStmt, failed failedCall) *core.Violation {
	body := ifStmt.Body
	if failed.errName != "" && (readsIdentOutsideLoggers(body, failed.errName) || r.bodyReassignsErrFromCall(body, failed.errName)) {
		return nil
	}
	if assignsAnyOf(body, failed.results) || r.blockExplainsFallback(ctx, body) {
		return nil
	}
	var rest []ast.Stmt
	if failed.list != nil && failed.index >= 0 && failed.index+2 <= len(failed.list) {
		rest = failed.list[failed.index+2:]
	}
	var message string
	switch branchExit(body) {
	case exitNone:
		switch elseBlock := ifStmt.Else.(type) {
		case nil:
			results := failed.results
			if failed.errName != "" {
				results = resultsLostOnFailure(ctx, failed.stmt, results, failed.decls)
			}
			if name := firstReadBeforeAssign(rest, results); name != "" {
				message = "The call failed, the branch goes on and " + name + " is used below as if the call had succeeded"
			}
		case *ast.BlockStmt:
			if name := defaultKeptOnFailure(body, elseBlock, failed.results); name != "" {
				message = "The call failed and " + name + " keeps its default, which is used below as the call's result"
			}
		}
	case exitContinue:
		// A false ok says the item has no value, not that fetching it failed.
		if failed.inLoop && failed.errName != "" {
			if name := accumulatedFrom(failed.list, rest, failed.results); name != "" {
				message = "Items whose call failed are skipped and the rest summed into " + name + " - the total comes out partial"
			}
		}
	}
	if message == "" {
		return nil
	}
	pos := ctx.PositionFor(ifStmt)
	v := r.CreateViolation(ctx.RelPath, pos.Line, message)
	v.WithCode(ctx.GetLine(pos.Line))
	v.WithSuggestion("Return the error, or leave the branch. A deliberate fallback is suppressed with the reason.")
	v.WithContext("pattern", "failed-result-used")
	return v
}

// blockExplainsFallback reports a comment with a legitimate reason on any
// line of the block.
func (r *FallbackReturnRule) blockExplainsFallback(ctx *core.FileContext, block *ast.BlockStmt) bool {
	end := ctx.GoFileSet.Position(block.Rbrace).Line
	for l := ctx.PositionFor(block).Line; l <= end && l <= len(ctx.Lines); l++ {
		if r.hasLegitimateComment(ctx.Lines[l-1:l], 0) {
			return true
		}
	}
	return false
}

type branchExitKind int

const (
	exitNone branchExitKind = iota
	exitContinue
	exitOther
)

// branchExit tells how the branch leaves: not at all, by a continue at its
// end, or otherwise (return, break, goto, panic, a fatal log, exit).
func branchExit(body *ast.BlockStmt) branchExitKind {
	kind := exitNone
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			kind = exitOther
		case *ast.BranchStmt:
			if node.Tok == token.CONTINUE && kind == exitNone {
				kind = exitContinue
			} else if node.Tok != token.CONTINUE {
				kind = exitOther
			}
		case *ast.CallExpr:
			if leavesFlow(node) {
				kind = exitOther
			}
		}
		return kind != exitOther
	})
	return kind
}

// leavesFlow reports a call that does not return: panic, os.Exit, a Fatal or
// FailNow, a helper named fatal or die.
func leavesFlow(call *ast.CallExpr) bool {
	var name string
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name = fun.Sel.Name
	}
	lower := strings.ToLower(name)
	return name == "panic" || name == "Exit" || name == "Goexit" || name == "FailNow" || name == "SkipNow" ||
		strings.HasPrefix(lower, "fatal") || strings.HasPrefix(lower, "die") || name == "Skip" || name == "Skipf"
}

// firstReadBeforeAssign returns the first of the names the statements read
// before assigning it anew. A read inside a log line is not a use, and an if
// that tests one of the values for its zero value, or a bool result as its
// condition, checks the outcome: from there on the results are guarded.
func firstReadBeforeAssign(stmts []ast.Stmt, names map[string]bool) string {
	live := make(map[string]bool, len(names))
	for name := range names {
		live[name] = true
	}
	for _, stmt := range stmts {
		if ifStmt, ok := stmt.(*ast.IfStmt); ok && ifStmt.Init == nil {
			for name := range live {
				if checksOutcome(ifStmt.Cond, name) {
					// The if tests the outcome: what it reads under the
					// test is guarded.
					return ""
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(live)) {
			if assign, ok := stmt.(*ast.AssignStmt); ok {
				readsRight := false
				for _, rhs := range assign.Rhs {
					readsRight = readsRight || readsIdentOutsideLoggers(rhs, name)
				}
				if readsRight {
					return name
				}
				if assignmentReadsName(assign, name, live) {
					return name
				}
				continue
			}
			if readsIdentOutsideLoggers(stmt, name) {
				return name
			}
		}
		if len(live) == 0 {
			return ""
		}
	}
	return ""
}

func assignmentReadsName(assign *ast.AssignStmt, name string, live map[string]bool) bool {
	for _, lhs := range assign.Lhs {
		if ident, ok := lhs.(*ast.Ident); ok && ident.Name == name {
			delete(live, name)
			continue
		}
		if readsIdentOutsideLoggers(lhs, name) {
			return true
		}
	}
	return false
}

// checksOutcome reports a condition that tests the value for what a failed
// call leaves: v == "" / 0 / nil, len(v) == 0, v.IsZero(), or a bool v itself.
func checksOutcome(cond ast.Expr, name string) bool {
	isName := func(expr ast.Expr) bool {
		ident, ok := ast.Unparen(expr).(*ast.Ident)
		return ok && ident.Name == name
	}
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		switch e := n.(type) {
		case *ast.BinaryExpr:
			if e.Op == token.EQL || e.Op == token.NEQ {
				for _, pair := range [][2]ast.Expr{{e.X, e.Y}, {e.Y, e.X}} {
					if (isName(pair[0]) || isLenOf(pair[0], name)) && patternkit.IsZeroLiteral(pair[1]) {
						found = true
					}
				}
			}
			if e.Op == token.LAND || e.Op == token.LOR {
				found = found || isName(e.X) || isName(e.Y)
			}
		case *ast.UnaryExpr:
			found = found || (e.Op == token.NOT && isName(e.X))
		case *ast.CallExpr:
			if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "IsZero" && isName(sel.X) {
				found = true
			}
		}
		return !found
	})
	return found || isName(cond)
}

// isLenOf reports len(name).
func isLenOf(expr ast.Expr, name string) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	fun, ok := call.Fun.(*ast.Ident)
	arg, argOK := ast.Unparen(call.Args[0]).(*ast.Ident)
	return ok && argOK && fun.Name == "len" && arg.Name == name
}

// defaultKeptOnFailure returns the variable the else branch sets from the
// call's result while the failure branch leaves it alone: after a failure it
// holds whatever it held before.
func defaultKeptOnFailure(body, elseBlock *ast.BlockStmt, results map[string]bool) string {
	for _, stmt := range elseBlock.List {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN || len(assign.Lhs) != len(assign.Rhs) {
			continue
		}
		for i, lhs := range assign.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if !ok || results[ident.Name] || !readsAnyOf(assign.Rhs[i], results) {
				continue
			}
			if !assignsAnyOf(body, map[string]bool{ident.Name: true}) {
				return ident.Name
			}
		}
	}
	return ""
}

// accumulatedFrom returns a variable declared outside the loop body that the
// statements after the branch add a result to: total += v, total = total.Add(v).
func accumulatedFrom(loopBody, stmts []ast.Stmt, results map[string]bool) string {
	for _, stmt := range stmts {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			continue
		}
		ident, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || stmtsDeclare(loopBody, ident.Name) || !readsAnyOf(assign.Rhs[0], results) {
			continue
		}
		switch assign.Tok {
		case token.ADD_ASSIGN, token.SUB_ASSIGN:
			return ident.Name
		case token.ASSIGN:
			if isArithmeticOn(assign.Rhs[0], ident.Name) {
				return ident.Name
			}
		}
	}
	return ""
}

// isArithmeticOn reports name + x, name - x, name.Add(x), name.Sub(x).
func isArithmeticOn(expr ast.Expr, name string) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BinaryExpr:
		ident, ok := ast.Unparen(e.X).(*ast.Ident)
		return ok && ident.Name == name && (e.Op == token.ADD || e.Op == token.SUB)
	case *ast.CallExpr:
		sel, ok := e.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Add" && sel.Sel.Name != "Sub") {
			return false
		}
		ident, ok := ast.Unparen(sel.X).(*ast.Ident)
		return ok && ident.Name == name
	}
	return false
}

// stmtsDeclare reports a := or var declaration of the name among the
// statements, nested blocks included.
func stmtsDeclare(stmts []ast.Stmt, name string) bool {
	found := false
	for _, stmt := range stmts {
		patternkit.ForEachOwnStatement(stmt, func(inner ast.Stmt) {
			switch s := inner.(type) {
			case *ast.AssignStmt:
				if s.Tok != token.DEFINE {
					return
				}
				for _, lhs := range s.Lhs {
					if ident, ok := lhs.(*ast.Ident); ok && ident.Name == name {
						found = true
					}
				}
			case *ast.DeclStmt:
				ast.Inspect(s, func(n ast.Node) bool {
					if ident, ok := n.(*ast.Ident); ok && ident.Name == name {
						found = true
					}
					return !found
				})
			}
		})
	}
	return found
}

// readsAnyOf reports a read of one of the names in the expression.
func readsAnyOf(expr ast.Expr, names map[string]bool) bool {
	for name := range names {
		if nodeReadsIdent(expr, name) {
			return true
		}
	}
	return false
}

// failedCallResultsForContext finds call results and their trailing error using types when available.
func failedCallResultsForContext(ctx *core.FileContext, stmt ast.Stmt) (map[string]bool, string) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) == 0 {
		return nil, ""
	}
	call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return nil, ""
	}
	if ctx.GoTypesInfo != nil {
		callType := ctx.GoTypesInfo.TypeOf(call)
		if patternkit.IsErrorType(callType) && len(assign.Lhs) == 1 {
			if ident, ok := assign.Lhs[0].(*ast.Ident); ok && ident.Name != "_" {
				return nil, ident.Name
			}
		}
		if tuple, ok := callType.(*types.Tuple); ok && tuple.Len() == len(assign.Lhs) && patternkit.IsErrorType(tuple.At(tuple.Len()-1).Type()) {
			if ident, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident); ok && ident.Name != "_" {
				results := assignedNames(assign.Lhs[:len(assign.Lhs)-1])
				return results, ident.Name
			}
		}
		return nil, ""
	}
	ident, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
	if !ok || ident.Name == "_" || (!patternkit.IsErrorVarName(ident.Name) && ident.Name != "e") {
		return nil, ""
	}
	results := assignedNames(assign.Lhs[:len(assign.Lhs)-1])
	return results, ident.Name
}

func assignedNames(lhsList []ast.Expr) map[string]bool {
	results := make(map[string]bool, len(lhsList))
	for _, lhs := range lhsList {
		id, ok := lhs.(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		results[id.Name] = true
	}
	return results
}

// errorNilSuccessCheckName identifies the error variable tested equal to nil.
func errorNilSuccessCheckName(ctx *core.FileContext, cond ast.Expr) string {
	return errorNilComparisonName(ctx, cond, token.EQL)
}

// errorNilCheckName identifies the error variable tested against nil.
func errorNilCheckName(ctx *core.FileContext, cond ast.Expr) string {
	return errorNilComparisonName(ctx, cond, token.NEQ)
}

// errorNilComparisonName identifies the error variable compared with nil.
func errorNilComparisonName(ctx *core.FileContext, cond ast.Expr, op token.Token) string {
	if op == token.NEQ {
		if name := patternkit.ErrNilCheckName(cond); name != "" {
			return name
		}
	}
	bin, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok || bin.Op != op || !helpers.IsNilIdent(bin.Y) {
		return ""
	}
	ident, ok := ast.Unparen(bin.X).(*ast.Ident)
	if !ok {
		return ""
	}
	if ctx.GoTypesInfo == nil {
		if patternkit.IsErrorVarName(ident.Name) || ident.Name == "e" {
			return ident.Name
		}
		return ""
	}
	if patternkit.IsErrorType(ctx.GoTypesInfo.TypeOf(ident)) {
		return ident.Name
	}
	return ""
}

// detectLiteralReturn reports a constant nonzero return used after a failed call.
func (r *FallbackReturnRule) detectLiteralReturn(ctx *core.FileContext, ifStmt *ast.IfStmt, errName string) []*core.Violation {
	if ctx.GoTypesInfo == nil || functionHasErrorResult(ctx, ifStmt) || readsIdentOutsideLoggers(ifStmt.Body, errName) || r.hasLoggingStatement(ifStmt) || r.blockExplainsFallback(ctx, ifStmt.Body) {
		return nil
	}
	errorChannels := zeroResultPositionsOnSuccess(ctx, ifStmt)
	trueIsOrdinary := soleBoolAlsoTrueOnSuccess(ctx, ifStmt)
	produced := namesAssignedFromCalls(ifStmt.Body)
	var violations []*core.Violation
	patternkit.ForEachOwnStatement(ifStmt.Body, func(stmt ast.Stmt) {
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok {
			return
		}
		for i, result := range ret.Results {
			if !errorChannels[i] && !trueIsOrdinary && isNonZeroFallbackValue(ctx, result, produced) {
				pos := ctx.PositionFor(ret)
				v := r.CreateViolation(ctx.RelPath, pos.Line, "The call failed and returns a fallback value instead - callers go on as if it had succeeded")
				v.WithCode(ctx.GetLine(pos.Line))
				v.WithSuggestion("Return the error. A deliberate failover returns the result of another call; a deliberate fallback is suppressed with the reason.")
				v.WithContext("pattern", "replaced-failed-result")
				violations = append(violations, v)
				return
			}
		}
	})
	return violations
}

// zeroResultPositionsOnSuccess reports result positions that every return
// outside the failed-call branch sets to a zero value.
func zeroResultPositionsOnSuccess(ctx *core.FileContext, branch *ast.IfStmt) map[int]bool {
	body, resultTypes := enclosingBodyAndResults(ctx, branch)
	if body == nil || len(resultTypes) == 0 {
		return nil
	}
	seen, allZero, returns := successfulResultPositions(ctx, body, branch, len(resultTypes))
	if returns == 0 {
		return nil
	}
	positions := make(map[int]bool)
	for i := range allZero {
		if seen[i] && allZero[i] && isErrorChannelType(resultTypes[i]) {
			positions[i] = true
		}
	}
	return positions
}

// soleBoolAlsoTrueOnSuccess reports a function whose only result is a bool
// and that returns a constant true outside its `err != nil` branches too. A
// bool has no value set aside for failure, so such a true is one of the
// function's ordinary answers, not a stand-in for the failed result. Beside
// other results a bool says whether they are valid, and there a true after a
// failure is a false claim.
func soleBoolAlsoTrueOnSuccess(ctx *core.FileContext, branch *ast.IfStmt) bool {
	body, resultTypes := enclosingBodyAndResults(ctx, branch)
	if body == nil || len(resultTypes) != 1 || !types.Identical(resultTypes[0].Underlying(), types.Typ[types.Bool]) {
		return false
	}
	found := false
	forEachSuccessReturn(ctx, body, branch, func(ret *ast.ReturnStmt) {
		if len(ret.Results) != 1 {
			return
		}
		value := ctx.GoTypesInfo.Types[ast.Unparen(ret.Results[0])].Value
		if value != nil && value.Kind() == constant.Bool && constant.BoolVal(value) {
			found = true
		}
	})
	return found
}

// enclosingBodyAndResults returns the body and result types of the function
// around the branch; a nil body means none is known.
func enclosingBodyAndResults(ctx *core.FileContext, branch *ast.IfStmt) (*ast.BlockStmt, []types.Type) {
	var body *ast.BlockStmt
	var signature *types.Signature
	switch node := enclosingFunction(ctx, branch).(type) {
	case *ast.FuncDecl:
		body = node.Body
		if obj, ok := ctx.GoTypesInfo.Defs[node.Name].(*types.Func); ok {
			signature, _ = obj.Type().(*types.Signature)
		}
	case *ast.FuncLit:
		body = node.Body
		signature, _ = ctx.GoTypesInfo.TypeOf(node).(*types.Signature)
	}
	if signature == nil {
		return body, nil
	}
	resultTypes := make([]types.Type, signature.Results().Len())
	for i := range resultTypes {
		resultTypes[i] = signature.Results().At(i).Type()
	}
	return body, resultTypes
}

// forEachSuccessReturn visits the function's own returns outside the given
// branch and outside any other branch that checks an error.
func forEachSuccessReturn(ctx *core.FileContext, body *ast.BlockStmt, branch *ast.IfStmt, visit func(*ast.ReturnStmt)) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if ok && (ret.Pos() < branch.Body.Pos() || ret.End() > branch.Body.End()) && !inErrorReturnBranch(ctx, body, ret) {
			visit(ret)
		}
		return true
	})
}

// successfulResultPositions summarizes named return positions on successful paths.
func successfulResultPositions(ctx *core.FileContext, body *ast.BlockStmt, branch *ast.IfStmt, resultCount int) ([]bool, []bool, int) {
	seen := make([]bool, resultCount)
	allZero := make([]bool, resultCount)
	for i := range allZero {
		allZero[i] = true
	}
	returns := 0
	forEachSuccessReturn(ctx, body, branch, func(ret *ast.ReturnStmt) {
		if len(ret.Results) == 0 {
			returns++
			for i := range seen {
				seen[i] = true
			}
			return
		}
		if len(ret.Results) != resultCount {
			for i := range allZero {
				allZero[i] = false
			}
			return
		}
		returns++
		for i, result := range ret.Results {
			seen[i] = true
			if isDefinitelyNonZeroReturnValue(ctx, body, ret, result) {
				allZero[i] = false
			}
		}
	})
	return seen, allZero, returns
}

// isErrorChannelType limits return-position checks to scalar and nilable results.
func isErrorChannelType(typ types.Type) bool {
	if typ == nil {
		return false
	}
	switch typ.Underlying().(type) {
	case *types.Basic, *types.Pointer, *types.Interface:
		return true
	default:
		return false
	}
}

// inErrorReturnBranch reports returns nested in a branch that checks an error.
func inErrorReturnBranch(ctx *core.FileContext, functionBody *ast.BlockStmt, ret *ast.ReturnStmt) bool {
	found := false
	ast.Inspect(functionBody, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok || ifStmt.Body.Pos() > ret.Pos() || ifStmt.Body.End() < ret.End() {
			return true
		}
		found = errorNilCheckName(ctx, ifStmt.Cond) != ""
		return !found
	})
	return found
}

// isDefinitelyNonZeroReturnValue reports a known nonzero result; unknown
// values remain possible error channels.
func isDefinitelyNonZeroReturnValue(ctx *core.FileContext, body *ast.BlockStmt, ret *ast.ReturnStmt, expr ast.Expr) bool {
	if ctx.GoTypesInfo == nil {
		return false
	}
	if info, ok := ctx.GoTypesInfo.Types[ast.Unparen(expr)]; ok && info.Value != nil {
		return !isZeroConstantValue(info.Value)
	}
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok {
		return identifierProducedByCall(ctx, body, ret, ident)
	}
	return true
}

// identifierProducedByCall reports whether the latest prior assignment to an
// identifier gives it a call result.
func identifierProducedByCall(ctx *core.FileContext, body *ast.BlockStmt, ret *ast.ReturnStmt, target *ast.Ident) bool {
	if ctx.GoTypesInfo == nil {
		return false
	}
	targetObject := ctx.GoTypesInfo.ObjectOf(target)
	if targetObject == nil {
		return false
	}
	var latestPos token.Pos
	var latestCall bool
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil || node.Pos() >= ret.Pos() {
			return node != nil
		}
		if _, ok := node.(*ast.FuncLit); ok {
			return false
		}
		assign, ok := node.(*ast.AssignStmt)
		if !ok || assign.Pos() < latestPos {
			return true
		}
		for i, lhs := range assign.Lhs {
			ident, ok := ast.Unparen(lhs).(*ast.Ident)
			if !ok || ctx.GoTypesInfo.ObjectOf(ident) != targetObject {
				continue
			}
			latestPos = assign.Pos()
			_, singleCall := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
			indexedCall := false
			if i < len(assign.Rhs) {
				_, indexedCall = ast.Unparen(assign.Rhs[i]).(*ast.CallExpr)
			}
			latestCall = len(assign.Rhs) == 1 && singleCall || indexedCall
		}
		return true
	})
	return latestCall
}

// enclosingFunction finds the closest function declaration or literal
// containing the checked branch.
func enclosingFunction(ctx *core.FileContext, branch *ast.IfStmt) ast.Node {
	var nearest ast.Node
	ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch fn := n.(type) {
		case *ast.FuncDecl:
			body = fn.Body
		case *ast.FuncLit:
			body = fn.Body
		default:
			return true
		}
		if body != nil && body.Pos() <= branch.Pos() && body.End() >= branch.End() && (nearest == nil || body.End()-body.Pos() < nearest.End()-nearest.Pos()) {
			nearest = n
		}
		return true
	})
	return nearest
}

// functionHasErrorResult reports whether the enclosing function returns an error.
func functionHasErrorResult(ctx *core.FileContext, branch *ast.IfStmt) bool {
	nearest := enclosingFunction(ctx, branch)
	if nearest == nil {
		return false
	}
	if ctx.GoTypesInfo != nil {
		var sig *types.Signature
		switch fn := nearest.(type) {
		case *ast.FuncDecl:
			if obj, ok := ctx.GoTypesInfo.Defs[fn.Name].(*types.Func); ok {
				sig, _ = obj.Type().(*types.Signature)
			}
		case *ast.FuncLit:
			sig, _ = ctx.GoTypesInfo.TypeOf(fn).(*types.Signature)
		}
		if sig != nil {
			for result := range sig.Results().Variables() {
				if patternkit.IsErrorType(result.Type()) {
					return true
				}
			}
		}
		return false
	}
	var results *ast.FieldList
	switch fn := nearest.(type) {
	case *ast.FuncDecl:
		results = fn.Type.Results
	case *ast.FuncLit:
		results = fn.Type.Results
	}
	if results != nil {
		for _, field := range results.List {
			if id, ok := field.Type.(*ast.Ident); ok && id.Name == "error" {
				return true
			}
		}
	}
	return false
}

// isNonZeroFallbackValue accepts typed constants and nonempty composite literals, not call results.
func isNonZeroFallbackValue(ctx *core.FileContext, expr ast.Expr, produced map[string]bool) bool {
	if ctx.GoTypesInfo == nil || !isLiteralOrConstantExpr(ctx, expr, produced) {
		return false
	}
	if value, ok := ctx.GoTypesInfo.Types[expr]; ok && value.Value != nil {
		return !patternkit.IsZeroValueExprTyped(expr, ctx.GoTypesInfo) && !isZeroConstantValue(value.Value)
	}
	lit, ok := ast.Unparen(expr).(*ast.CompositeLit)
	if !ok || len(lit.Elts) == 0 {
		return false
	}
	for _, elt := range lit.Elts {
		value := elt
		if keyed, ok := elt.(*ast.KeyValueExpr); ok {
			value = keyed.Value
		}
		if isNonZeroFallbackValue(ctx, value, produced) {
			return true
		}
	}
	return false
}

// isZeroConstantValue reports whether a typed constant is a zero value.
func isZeroConstantValue(value constant.Value) bool {
	if value == nil {
		return true
	}
	switch value.Kind() {
	case constant.Bool:
		return !constant.BoolVal(value)
	case constant.String:
		return constant.StringVal(value) == ""
	case constant.Int, constant.Float:
		return constant.Sign(value) == 0
	case constant.Complex:
		return constant.Sign(constant.Real(value)) == 0 && constant.Sign(constant.Imag(value)) == 0
	default:
		return true
	}
}

// isLiteralOrConstantExpr reports typed constants and composite literals, excluding produced variables.
func isLiteralOrConstantExpr(ctx *core.FileContext, expr ast.Expr, produced map[string]bool) bool {
	if ctx.GoTypesInfo == nil {
		return false
	}
	expr = ast.Unparen(expr)
	if ident, ok := expr.(*ast.Ident); ok && produced[ident.Name] {
		return false
	}
	if value, ok := ctx.GoTypesInfo.Types[expr]; ok && value.Value != nil {
		return true
	}
	switch expr.(type) {
	case *ast.CompositeLit:
		return true
	}
	return false
}

// detectReplacedResult reports, in the `if err != nil` that follows a call,
// an assignment that gives the call's result a value no call produced: a
// zero, a literal, a field of another value, a zero or no-op constructor. The
// branch goes on, and so does the caller, with a plausible value. A log line
// in the branch does not change that; the result of another call (failover),
// an error recorded outside a log, or a retry does.
func (r *FallbackReturnRule) detectReplacedResult(ctx *core.FileContext, ifStmt *ast.IfStmt, results map[string]bool, errName string) []*core.Violation {
	body := ifStmt.Body
	for _, stmt := range body.List {
		if _, ok := stmt.(*ast.ReturnStmt); ok {
			return nil
		}
	}
	if readsIdentOutsideLoggers(body, errName) || r.bodyReassignsErrFromCall(body, errName) {
		return nil
	}
	produced := namesAssignedFromCalls(body)
	var violations []*core.Violation
	patternkit.ForEachOwnStatement(body, func(stmt ast.Stmt) {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok {
			return
		}
		for i, lhs := range assign.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if !ok || !results[ident.Name] || len(assign.Rhs) != len(assign.Lhs) {
				continue
			}
			if !isReplacementValue(assign.Rhs[i], produced) {
				continue
			}
			pos := ctx.PositionFor(assign)
			if r.branchExplainsFallback(ctx, ifStmt, assign) {
				continue
			}
			v := r.CreateViolation(ctx.RelPath, pos.Line, "The call failed and "+ident.Name+" gets a fallback value instead - callers go on as if it had succeeded")
			v.WithCode(ctx.GetLine(pos.Line))
			v.WithSuggestion("Return the error. A deliberate failover takes the result of another call; a deliberate fallback is suppressed with the reason.")
			v.WithContext("pattern", "replaced-failed-result")
			violations = append(violations, v)
		}
	})
	return violations
}

// branchExplainsFallback reports a comment with a legitimate reason where
// hasLegitimateComment looks, or in the innermost block around the
// assignment, from its brace down to the assignment: the reason is usually written at the top of the branch, above a
// log call of several lines. An enclosing block explains its own step of a
// fallback chain, not this one.
func (r *FallbackReturnRule) branchExplainsFallback(ctx *core.FileContext, ifStmt *ast.IfStmt, assign ast.Node) bool {
	block := ifStmt.Body
	ast.Inspect(ifStmt.Body, func(n ast.Node) bool {
		if n == nil || n.Pos() > assign.Pos() || n.End() < assign.End() {
			return false
		}
		if inner, ok := n.(*ast.BlockStmt); ok {
			block = inner
		}
		return true
	})
	line := ctx.PositionFor(assign).Line
	if r.hasLegitimateComment(ctx.Lines, line-1) {
		return true
	}
	for l := ctx.PositionFor(block).Line; l <= line && l <= len(ctx.Lines); l++ {
		// One line at a time: the lines above the block explain another step.
		if r.hasLegitimateComment(ctx.Lines[l-1:l], 0) {
			return true
		}
	}
	return false
}

// readsIdentOutsideLoggers is nodeReadsIdent that does not look into logging
// calls and fmt.Print*: a log or a printed line reports the error to an
// operator, not to the caller.
func readsIdentOutsideLoggers(node ast.Node, name string) bool {
	targets := make(map[*ast.Ident]bool)
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch current := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if isReportCall(current) {
				return false
			}
		case *ast.AssignStmt:
			for _, lhs := range current.Lhs {
				if ident, ok := lhs.(*ast.Ident); ok {
					targets[ident] = true
				}
			}
		case *ast.Ident:
			found = current.Name == name && !targets[current]
		}
		return !found
	})
	return found
}

// isReportCall reports a log line or a fmt.Print line: it tells an operator,
// not the caller.
func isReportCall(call *ast.CallExpr) bool {
	return helpers.IsLoggerCall(call) || patternkit.IsFmtPrint(call)
}

// namesAssignedFromCalls returns the variables the block assigns from a call:
// the results of another attempt.
func namesAssignedFromCalls(body *ast.BlockStmt) map[string]bool {
	names := make(map[string]bool)
	patternkit.ForEachOwnStatement(body, func(stmt ast.Stmt) {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return
		}
		call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok || isFallbackConstructor(call) {
			return
		}
		for _, lhs := range assign.Lhs {
			if ident, ok := lhs.(*ast.Ident); ok {
				names[ident.Name] = true
			}
		}
	})
	return names
}

// isReplacementValue reports a value no new call produced: a literal, a
// composite, a constant or another variable, a field, a zero or no-op
// constructor, a conversion of one of those.
func isReplacementValue(expr ast.Expr, produced map[string]bool) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit, *ast.CompositeLit:
		return true
	case *ast.Ident:
		return !produced[e.Name]
	case *ast.SelectorExpr:
		if root, ok := e.X.(*ast.Ident); ok && produced[root.Name] {
			return false
		}
		return true
	case *ast.UnaryExpr:
		return isReplacementValue(e.X, produced)
	case *ast.CallExpr:
		if isFallbackConstructor(e) {
			return true
		}
		// A conversion of a replacement: int64(0), Amount("0").
		return len(e.Args) == 1 && isConversionCallee(e.Fun) && isReplacementValue(e.Args[0], produced)
	}
	return false
}

// fallbackConstructorWords name constructors of stand-in values.
var fallbackConstructorWords = []string{"nop", "noop", "zero", "empty", "default", "fallback", "mock", "fake", "stub", "dummy", "placeholder"}

// isFallbackConstructor reports a call whose callee names a stand-in value:
// zap.NewNop(), decimal.Zero(), NewEmptyCache().
func isFallbackConstructor(call *ast.CallExpr) bool {
	var name string
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name = fun.Sel.Name
	default:
		return false
	}
	lower := strings.ToLower(name)
	for _, word := range fallbackConstructorWords {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

// isConversionCallee reports a callee that looks like a type: a basic type
// name, an exported type name, a slice or map type.
func isConversionCallee(fun ast.Expr) bool {
	switch f := fun.(type) {
	case *ast.ArrayType, *ast.MapType:
		return true
	case *ast.Ident:
		switch f.Name {
		case "string", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
			"float32", "float64", "bool", "byte", "rune":
			return true
		}
	}
	return false
}

// checkErrorBranch reports fallback values returned from an error branch and,
// for an `if err != nil` without a return, fallback values assigned instead.
func (r *FallbackReturnRule) checkErrorBranch(ctx *core.FileContext, ifStmt *ast.IfStmt) []*core.Violation {
	var violations []*core.Violation
	hasReturn := false
	for _, stmt := range ifStmt.Body.List {
		retStmt, ok := stmt.(*ast.ReturnStmt)
		if !ok {
			continue
		}
		hasReturn = true

		// Skip if error is returned explicitly
		if returnCarriesError(retStmt) {
			continue
		}
		if sibling := siblingSourceReturn(ifStmt, retStmt); sibling != "" {
			pos := ctx.PositionFor(retStmt)
			v := r.CreateViolation(ctx.RelPath, pos.Line,
				"A failed source is answered by "+sibling+" with the same arguments - the caller gets a degraded answer as the real one, and the failure is only in the log")
			v.WithCode(ctx.GetLine(pos.Line))
			v.WithSuggestion("Mark the result as degraded (a warning field built from the error) or return the first error joined with the second")
			violations = append(violations, v)
			continue
		}
		// Calls in an if initializer use the stricter failed-call checks,
		// which account for the function signature and the returned value.
		if ifStmt.Init != nil {
			continue
		}
		for _, result := range retStmt.Results {
			if !r.isFallbackReturn(result) {
				continue
			}
			pos := ctx.PositionFor(retStmt)
			v := r.CreateViolation(ctx.RelPath, pos.Line, "Fallback return on error - silently degrades instead of failing explicitly")
			v.WithCode(ctx.GetLine(pos.Line))
			v.WithSuggestion("Return the error instead of fallback value. Caller should decide recovery strategy.")
			violations = append(violations, v)
			break // one finding per return
		}
	}

	// Pattern: if err != nil { variable = fallbackValue } without return
	if errName := patternkit.ErrNilCheckName(ifStmt.Cond); !hasReturn && errName != "" {
		violations = append(violations, r.detectErrorIgnoringAssignment(ctx, ifStmt, errName)...)
	}
	return violations
}

// identifierWords end the name of a function whose result identifies
// something: tickerToCoinID, walletKey.
var identifierWords = map[string]bool{"id": true, "key": true}

// checkIdentifierMapperMiss reports a function producing an identifier that
// looks its input up in a map and, on a miss, returns the input itself:
//
//	if id, ok := coinIDs[lower]; ok {
//	    return id
//	}
//	return lower // a ticker passes for an id
func (r *FallbackReturnRule) checkIdentifierMapperMiss(ctx *core.FileContext, fn *ast.FuncDecl) []*core.Violation {
	words := helpers.IdentifierWords(fn.Name.Name)
	if len(words) == 0 || !identifierWords[strings.ToLower(words[len(words)-1])] ||
		fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || len(fn.Type.Results.List[0].Names) > 1 {
		return nil
	}
	list := fn.Body.List
	if len(list) < 2 {
		return nil
	}
	ret, ok := list[len(list)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || !derivedOnlyFrom(ret.Results[0], inputValues(fn)) {
		return nil
	}
	if !isCommaOkMapHit(list[len(list)-2]) {
		return nil
	}
	pos := ctx.PositionFor(ret)
	v := r.CreateViolation(ctx.RelPath, pos.Line,
		"An unknown key is answered with the key itself - the caller takes the input for the identifier it asked for")
	v.WithCode(ctx.GetLine(pos.Line))
	v.WithSuggestion("Return (string, error) or (string, bool) and let the caller decide what an unknown key means")
	return []*core.Violation{v}
}

// isCommaOkMapHit reports `if v, ok := m[k]; ok { return v }`.
func isCommaOkMapHit(stmt ast.Stmt) bool {
	ifStmt, ok := stmt.(*ast.IfStmt)
	if !ok || ifStmt.Else != nil || len(ifStmt.Body.List) != 1 {
		return false
	}
	assign, ok := ifStmt.Init.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 2 || len(assign.Rhs) != 1 {
		return false
	}
	if _, ok := assign.Rhs[0].(*ast.IndexExpr); !ok {
		return false
	}
	value, ok1 := assign.Lhs[0].(*ast.Ident)
	flag, ok2 := assign.Lhs[1].(*ast.Ident)
	cond, ok3 := ifStmt.Cond.(*ast.Ident)
	ret, ok4 := ifStmt.Body.List[0].(*ast.ReturnStmt)
	return ok1 && ok2 && ok3 && ok4 && cond.Name == flag.Name && len(ret.Results) == 1 && helpers.IsIdentNamed(ret.Results[0], value.Name)
}

// siblingSourceReturn returns the name of the call a return in the branch of
// `if err := s.fetchA(args); err != nil` hands back when it is another method
// of the same receiver with the same arguments (s.fetchB(args)), and the
// branch passes err to nothing but a logger; "" otherwise.
func siblingSourceReturn(ifStmt *ast.IfStmt, ret *ast.ReturnStmt) string {
	errName := patternkit.ErrNilCheckName(ifStmt.Cond)
	assign, ok := ifStmt.Init.(*ast.AssignStmt)
	if errName == "" || !ok || len(assign.Rhs) != 1 || len(ret.Results) != 1 {
		return ""
	}
	failed, ok1 := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	answer, ok2 := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
	if !ok1 || !ok2 {
		return ""
	}
	failedSel, ok1 := failed.Fun.(*ast.SelectorExpr)
	answerSel, ok2 := answer.Fun.(*ast.SelectorExpr)
	if !ok1 || !ok2 || failedSel.Sel.Name == answerSel.Sel.Name ||
		types.ExprString(failedSel.X) != types.ExprString(answerSel.X) || len(failed.Args) == 0 {
		return ""
	}
	if exprListText(failed.Args) != exprListText(answer.Args) || readsIdentOutsideLoggers(ifStmt.Body, errName) {
		return ""
	}
	return types.ExprString(answer.Fun)
}

// isFunctionException checks whether the function's name declares fallbacks
// as its contract.
func (r *FallbackReturnRule) isFunctionException(funcName string) bool {
	if funcName == "" {
		return false
	}

	funcLower := strings.ToLower(funcName)

	// Functions with "OrDefault", "Default" pattern - by design return defaults
	if strings.Contains(funcLower, "ordefault") || strings.HasSuffix(funcLower, "default") {
		return true
	}

	// Parse functions with default parameter - legitimate
	if strings.HasPrefix(funcLower, "parse") && strings.Contains(funcLower, "param") {
		return true
	}

	if !helpers.HasLeadingWord(funcName, "Get") {
		return false
	}

	// Singleton getters (Get*Manager, Get*EventManager) - not fallbacks
	if strings.HasSuffix(funcLower, "manager") || strings.HasSuffix(funcLower, "instance") {
		return true
	}

	// GetRealIP, GetClientKey - defensive programming for middleware that
	// derives a request key. Whole words only: GetRecipient merely contains
	// the letters "ip", and GetClient builds a client, it derives no key.
	return patternkit.HasCamelWord(funcName, "IP") || patternkit.HasCamelWord(funcName, "Key")
}

// isErrorCondition checks if condition is error-related
func (r *FallbackReturnRule) isErrorCondition(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		// err != nil or err == nil
		if ident, ok := e.X.(*ast.Ident); ok && patternkit.IsErrorVarName(ident.Name) {
			return true
		}
		// something == nil / nil == something (nil check). Сравнение с любым
		// другим идентификатором (mode == modeFake) — выбор режима, не ошибка.
		if ident, ok := e.Y.(*ast.Ident); ok && ident.Name == "nil" {
			return true
		}
		if ident, ok := e.X.(*ast.Ident); ok && ident.Name == "nil" {
			return true
		}
	case *ast.UnaryExpr:
		// !ok, !valid, etc.
		if e.Op.String() == "!" {
			return true
		}
	}
	return false
}

// isFallbackReturn checks if return value is a fallback
func (r *FallbackReturnRule) isFallbackReturn(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		name := e.Name
		nameLower := strings.ToLower(name)

		// Skip status constants (testStatusPassed, statusOK, etc.)
		if strings.Contains(nameLower, "status") {
			return false
		}

		// Skip "unknown" constant - it's a label, not a fallback value
		if nameLower == "unknown" || strings.HasSuffix(nameLower, "unknown") {
			return false
		}

		// Check for fallback naming patterns
		fallbackPrefixes := []string{"test", "mock", "fake", "stub", "dummy", "fallback"}
		for _, prefix := range fallbackPrefixes {
			if strings.HasPrefix(nameLower, prefix) {
				return true
			}
		}

	case *ast.CallExpr:
		// Check for NewMock*, NewTest*, NewFake* calls
		if fun, ok := e.Fun.(*ast.Ident); ok {
			nameLower := strings.ToLower(fun.Name)
			if strings.HasPrefix(nameLower, "newmock") ||
				strings.HasPrefix(nameLower, "newtest") ||
				strings.HasPrefix(nameLower, "newfake") ||
				strings.HasPrefix(nameLower, "newstub") ||
				strings.HasPrefix(nameLower, "newdummy") {
				return true
			}
		}
	}

	return false
}

// analyzeTSFile analyzes TypeScript/JavaScript file for fallback patterns
func (r *FallbackReturnRule) analyzeTSFile(ctx *core.FileContext) []*core.Violation {
	var violations []*core.Violation

	for lineNum, line := range ctx.Lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if tsSingletonReturn.MatchString(line) {
			continue
		}

		for _, pattern := range tsFallbackPatterns {
			if pattern.MatchString(line) {
				if r.isInTSContext(ctx.Lines, lineNum) && !r.isTSException(ctx.RelPath) {
					v := r.createTSViolation(ctx, lineNum+1, line)
					violations = append(violations, v)
					break
				}
			}
		}
	}

	return violations
}

// isInTSContext checks if line is within error handling context for TypeScript
func (r *FallbackReturnRule) isInTSContext(lines []string, lineNum int) bool {
	// Check previous 5 lines for error context
	start := max(lineNum-5, 0)

	for i := start; i <= lineNum; i++ {
		for _, pattern := range tsContextPatterns {
			if pattern.MatchString(lines[i]) {
				return true
			}
		}
	}

	return false
}

// isTSException checks if this is a valid exception for TS
func (r *FallbackReturnRule) isTSException(path string) bool {
	// Test files and test infrastructure (Playwright e2e dir)
	if strings.Contains(path, ".test.") || strings.Contains(path, ".spec.") ||
		strings.Contains(path, "__tests__") || strings.Contains(path, "__mocks__") ||
		strings.Contains(path, "/e2e/") || strings.HasPrefix(path, "e2e/") {
		return true
	}

	// Mock definitions
	if strings.Contains(path, "/mock") || strings.Contains(path, "/fake") {
		return true
	}

	// Storybook
	if strings.Contains(path, ".stories.") {
		return true
	}

	return false
}

// createTSViolation creates a violation for TypeScript fallback
func (r *FallbackReturnRule) createTSViolation(ctx *core.FileContext, lineNum int, line string) *core.Violation {
	v := r.CreateViolation(ctx.RelPath, lineNum, "Fallback return detected - silently degrades instead of failing explicitly")
	v.WithCode(strings.TrimSpace(line))
	v.WithSuggestion("Throw error instead of fallback. Principle: 'Fail explicitly, never degrade silently'")
	v.WithContext("pattern", "fallback-return")
	v.WithContext("language", "typescript")
	return v
}

// detectErrorIgnoringAssignment detects pattern where error is caught but ignored with assignment
// Example violation: if err != nil { secretKeyBytes = []byte(h.secretKey) }
func (r *FallbackReturnRule) detectErrorIgnoringAssignment(ctx *core.FileContext, ifStmt *ast.IfStmt, errName string) []*core.Violation {
	var violations []*core.Violation

	// Skip if body is empty
	if len(ifStmt.Body.List) == 0 {
		return nil
	}

	// A branch that reads the error (res.Message = err.Error(), a log line,
	// a collector) records the failure; the values assigned beside it are
	// the report, not a replacement for it.
	if nodeReadsIdent(ifStmt.Body, errName) {
		return nil
	}

	// Переприсваивание err результатом нового вызова — retry: судьбу ошибки
	// решает следующая проверка err, а сопутствующие присваивания (настройка
	// повторной команды) не являются fallback-значениями
	if r.bodyReassignsErrFromCall(ifStmt.Body, errName) {
		return nil
	}

	// Check each statement in body
	for _, stmt := range ifStmt.Body.List {
		assignStmt, ok := stmt.(*ast.AssignStmt)
		if !ok {
			continue
		}

		// Skip if this is err = ... (error reassignment)
		if patternkit.AssignsName(assignStmt, errName) {
			continue
		}

		// Check if RHS looks like a fallback value
		for _, rhs := range assignStmt.Rhs {
			if r.looksLikeFallbackAssignment(rhs) {
				pos := ctx.PositionFor(assignStmt)
				lineContent := ctx.GetLine(pos.Line)

				// Skip if there's a comment explaining legitimate reason
				if r.hasLegitimateComment(ctx.Lines, pos.Line-1) || r.hasLoggingStatement(ifStmt) {
					continue
				}

				v := r.CreateViolation(ctx.RelPath, pos.Line, "Error caught but ignored with fallback assignment - CLAUDE.md violation")
				v.WithCode(lineContent)
				v.WithSuggestion("Return the error instead of assigning fallback. Function should fail explicitly on error.")
				v.WithContext("pattern", "error-ignoring-assignment")
				violations = append(violations, v)
			}
		}
	}

	return violations
}

// bodyReassignsErrFromCall reports whether the block reassigns err with the
// result of a new call (retry pattern). A literal like `err = nil` does not
// count — silencing an error is not a retry.
func (r *FallbackReturnRule) bodyReassignsErrFromCall(body *ast.BlockStmt, errName string) bool {
	for _, stmt := range body.List {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || !patternkit.AssignsName(assign, errName) {
			continue
		}
		for _, rhs := range assign.Rhs {
			if _, ok := rhs.(*ast.CallExpr); ok {
				return true
			}
		}
	}
	return false
}

// looksLikeFallbackAssignment checks if RHS is a fallback pattern
func (r *FallbackReturnRule) looksLikeFallbackAssignment(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		name := strings.ToLower(e.Name)
		// Variables with fallback-indicating names
		if strings.Contains(name, "test") || strings.Contains(name, "mock") ||
			strings.Contains(name, "fake") || strings.Contains(name, "fallback") {
			return true
		}

	case *ast.CallExpr:
		// Type conversions like []byte(h.secretKey) - converting original value
		if len(e.Args) > 0 {
			// Check if it's a type conversion (function is a type)
			if _, ok := e.Fun.(*ast.ArrayType); ok {
				return true // []byte(...) conversion as fallback
			}
			if ident, ok := e.Fun.(*ast.Ident); ok {
				// string(...), []byte(...), int(...) etc - type casts as fallbacks
				typeCasts := []string{"string", "int", "int32", "int64", "float32", "float64", "bool"}
				if slices.Contains(typeCasts, ident.Name) {
					return true
				}
			}
		}

		// Function calls with fallback patterns
		if fun, ok := e.Fun.(*ast.Ident); ok {
			nameLower := strings.ToLower(fun.Name)
			if strings.HasPrefix(nameLower, "newmock") ||
				strings.HasPrefix(nameLower, "newtest") ||
				strings.HasPrefix(nameLower, "newfake") {
				return true
			}
		}

	case *ast.BasicLit:
		// Literal values like "", 0, nil as fallback
		return true

	case *ast.CompositeLit:
		// Empty struct/slice/map as fallback: Foo{}, []string{}, etc.
		return true

	case *ast.UnaryExpr:
		// Pointer to empty struct as fallback: &Foo{}, &Config{}
		if e.Op.String() == "&" {
			if _, ok := e.X.(*ast.CompositeLit); ok {
				return true
			}
		}
	}

	return false
}

// hasLegitimateComment checks if lines have comments explaining legitimate use
// Checks inline comments on current line and standalone comments on previous lines
func (r *FallbackReturnRule) hasLegitimateComment(lines []string, lineIdx int) bool {
	if lineIdx < 0 || lineIdx >= len(lines) {
		return false
	}

	legitimatePatterns := []string{
		"optional", "non-critical", "best effort", "graceful",
		"using 0", "using zero", "baseline", "explicit",
		"intentional", "acceptable", "allow", "permit", "failover", "fall back",
		"still", "anyway", "disabled", "degrad", "partial", "skip",
		"разрешаем", "устанавливаем", "базовые", "явный", "всё равно", "все равно",
		"без ", "деград", "частичн", "пропуск", "как раньше",
	}

	// Check current line for inline comment
	if helpers.ContainsAny(patternkit.ExplanationComment(lines[lineIdx]), legitimatePatterns) {
		return true
	}

	// Check up to 3 lines before for standalone comments
	for i := lineIdx - 1; i >= 0 && i > lineIdx-4; i-- {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "//") && helpers.ContainsAny(patternkit.ExplanationComment(lines[i]), legitimatePatterns) {
			return true
		}
	}
	return false
}

// hasLoggingStatement checks if the if block logs (see helpers.IsLoggerCall).
func (r *FallbackReturnRule) hasLoggingStatement(ifStmt *ast.IfStmt) bool {
	found := false
	ast.Inspect(ifStmt.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if helpers.IsLoggerCall(node) {
				found = true
			}
		}
		return !found
	})
	return found
}

// detectImplicitElseFallback detects pattern: if good { return good } return fallback
// This catches CreateValidationService-like patterns where fallback is returned after positive check
func (r *FallbackReturnRule) detectImplicitElseFallback(ctx *core.FileContext) []*core.Violation {
	var violations []*core.Violation

	ast.Inspect(ctx.GoAST, func(n ast.Node) bool {
		funcDecl, ok := n.(*ast.FuncDecl)
		if !ok || funcDecl.Body == nil {
			return true
		}

		// Skip exception functions
		if r.isFunctionNameException(funcDecl.Name.Name) {
			return true
		}

		// Check if function returns (T, error) pattern
		if !r.returnsValueAndError(funcDecl) {
			return true
		}

		// Look for pattern: if x != nil { return x, nil } return fallback, nil
		violations = append(violations, r.checkForImplicitFallback(ctx, funcDecl)...)

		return true
	})

	return violations
}

// isFunctionNameException checks if function name indicates its OK to have fallbacks
func (r *FallbackReturnRule) isFunctionNameException(name string) bool {
	nameLower := strings.ToLower(name)

	// OrX patterns are by design
	if strings.Contains(nameLower, "ordefault") || strings.Contains(nameLower, "orempty") ||
		strings.Contains(nameLower, "ornew") || strings.Contains(nameLower, "ornull") {
		return true
	}

	// Get*Manager, Get*Instance - singleton patterns
	if strings.HasPrefix(nameLower, "get") && (strings.HasSuffix(nameLower, "manager") ||
		strings.HasSuffix(nameLower, "instance") || strings.HasSuffix(nameLower, "singleton")) {
		return true
	}

	// Parse* functions often have legitimate fallbacks
	if strings.HasPrefix(nameLower, "parse") {
		return true
	}

	return false
}

// returnsValueAndError checks if function signature is (T, error)
func (r *FallbackReturnRule) returnsValueAndError(funcDecl *ast.FuncDecl) bool {
	if funcDecl.Type.Results == nil || len(funcDecl.Type.Results.List) < 2 {
		return false
	}

	// Check last return type is error
	lastResult := funcDecl.Type.Results.List[len(funcDecl.Type.Results.List)-1]
	if ident, ok := lastResult.Type.(*ast.Ident); ok {
		return ident.Name == "error"
	}
	return false
}

// checkForImplicitFallback looks for if-return-good then return-fallback patterns
func (r *FallbackReturnRule) checkForImplicitFallback(ctx *core.FileContext, funcDecl *ast.FuncDecl) []*core.Violation {
	var violations []*core.Violation
	stmts := funcDecl.Body.List

	for i := 0; i < len(stmts)-1; i++ {
		ifStmt, ok := stmts[i].(*ast.IfStmt)
		if !ok {
			continue
		}

		// Check if the if body returns (positive path)
		if !r.bodyReturnsWithoutError(ifStmt.Body) {
			continue
		}

		// Check next statement is a return (the fallback)
		nextReturn, ok := stmts[i+1].(*ast.ReturnStmt)
		if !ok {
			continue
		}

		// Skip if the return includes an error
		if returnCarriesError(nextReturn) {
			continue
		}

		// Check if theres a fallback comment nearby
		pos := ctx.PositionFor(nextReturn)
		if r.hasFallbackCommentNearby(ctx.Lines, pos.Line-1) {
			v := r.CreateViolation(ctx.RelPath, pos.Line,
				"Implicit else fallback - returns non-error value when precondition fails")
			v.WithCode(ctx.GetLine(pos.Line))
			v.WithSuggestion("Return an error instead of fallback. Caller should handle missing precondition.")
			v.WithContext("pattern", "implicit-else-fallback")
			violations = append(violations, v)
		}
	}

	return violations
}

// bodyReturnsWithoutError checks if block has a return without error
func (r *FallbackReturnRule) bodyReturnsWithoutError(body *ast.BlockStmt) bool {
	for _, stmt := range body.List {
		if retStmt, ok := stmt.(*ast.ReturnStmt); ok {
			return !returnCarriesError(retStmt)
		}
	}
	return false
}

// hasFallbackCommentNearby checks if theres a comment with fallback nearby.
// Only the comment part of a line counts: code that names a fallbackX value is
// not a comment announcing a fallback.
func (r *FallbackReturnRule) hasFallbackCommentNearby(lines []string, lineIdx int) bool {
	// Check 3 lines before
	for i := lineIdx; i >= 0 && i > lineIdx-4; i-- {
		commentIdx := strings.Index(lines[i], "//")
		if commentIdx < 0 {
			continue
		}
		lineLower := strings.ToLower(lines[i][commentIdx:])
		if strings.Contains(lineLower, "fallback") || strings.Contains(lineLower, "fall back") ||
			strings.Contains(lineLower, "fall-back") {
			return true
		}
	}
	return false
}
