package httprules

import (
	"errors"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"sort"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"golang.org/x/tools/go/types/typeutil"
)

func init() {
	rules.Register(NewServerErrorHidesClientCancelRule())
}

// ServerErrorHidesClientCancelRule detects the shared helper that answers 5xx and
// structurally cannot tell a server failure from a client that walked away.
//
// Клиент закрывает вкладку — вместе с соединением снимается контекст запроса, запрос
// к базе отменяется, и обработчик получает ошибку отмены. Она неотличима от настоящего
// сбоя ровно в одном случае: когда отвечает общий помощник, которому не передали ни
// запрос, ни контекст. Спросить `r.Context().Err()` ему нечего, поэтому уход со
// страницы он объявляет отказом сервера: пятисотка в ответ, строка уровня ERROR в лог
// и запись в мониторинге. На живом трафике таких записей набегает больше, чем
// настоящих сбоев, и за ними перестают следить.
//
// Признаков нужно четыре сразу:
//  1. функция принимает http.ResponseWriter и пишет статус 5xx — через WriteHeader, http.Error
//     или помощник, чей int-параметр доходит до них; 5xx, который она пишет только при сбое
//     собственного json.Marshal/Encode, — это её сбой, а не ответ об ошибке вызывающего;
//  2. среди параметров есть error — ошибка, которую она классифицирует;
//  3. среди параметров нет ни *http.Request, ни context.Context — отмену ей взять негде;
//  4. её зовут из нескольких мест — то есть это общая точка отказа, а не разовый ответ.
//
// Четвёртый признак и делает правило точным: единственный вызов чинится на месте, а общий
// помощник переписывают один раз и лечат им весь слой. Правило молчит, если пакет уже
// знает про context.Canceled: значит отмену там разбирают, и где именно — решать автору.
//
// Вторая форма — помощник, которому запрос передали, а он в контекст не смотрит: статус
// приходит int-параметром и доходит до WriteHeader, пятисотку передают из нескольких
// функций, а ни сам помощник, ни то, что он зовёт, не спрашивает ctx.Err(), ctx.Done()
// и context.Canceled. Знание пакета об отмене здесь не оправдание: разбор, который ловит
// только обёрнутый %w context.Canceled, пропускает отмену, потерянную по дороге, а запрос
// под рукой у помощника. Вызов из функции, которая сама разбирает отмену, не считается.
//
// Третья форма — та же слепота на исходящей стороне: наблюдатель отказов
// клиента внешнего API сообщает об отказе провайдера на статусе 0 (ответа
// нет), а собственная отмена вызывающего тоже приходит без статуса. Функция
// получает ошибку и не спрашивает её про context.Canceled и истёкший срок.
type ServerErrorHidesClientCancelRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
	minCallSites int
}

// NewServerErrorHidesClientCancelRule creates the rule.
func NewServerErrorHidesClientCancelRule() *ServerErrorHidesClientCancelRule {
	return &ServerErrorHidesClientCancelRule{
		BaseRule: rules.NewBaseRule(
			"server-error-hides-client-cancel",
			"patterns",
			"Detects a shared 5xx responder that takes neither the request nor a context, or takes the request and never looks at its context — a client that walked away is answered as a server failure; and an outbound failure observer that reports the caller's own cancellation as a provider failure",
			core.SeverityMedium,
		).DeclareSettings(rules.NewSettingSpec("min_call_sites", "int", 3, "Minimum call sites required before reporting.", 4)),
		minCallSites: 3,
	}
}

// Configure allows setting rule options.
func (r *ServerErrorHidesClientCancelRule) Configure(settings map[string]any) error {
	if err := r.BaseRule.Configure(settings); err != nil {
		return err
	}
	r.minCallSites = r.GetIntSetting("min_call_sites", 3)
	return nil
}

// RequiresSSA reports that typed packages are enough — no SSA program needed.
func (r *ServerErrorHidesClientCancelRule) RequiresSSA() bool { return false }

// AnalyzeFile does nothing: the rule needs the whole project to count call sites.
func (r *ServerErrorHidesClientCancelRule) AnalyzeFile(_ *core.FileContext) []*core.Violation {
	return nil
}

// declaredFunc is one function declaration of the project with the type
// information of its package.
type declaredFunc struct {
	decl *ast.FuncDecl
	info *types.Info
}

// statusForward is a call inside a function that hands one of its int
// parameters to a status argument of the callee.
type statusForward struct {
	call       *ast.CallExpr
	argIndex   int
	paramIndex int
}

// blindResponder is a 5xx helper that cannot see the request.
type blindResponder struct {
	decl     *ast.FuncDecl
	callers  map[string]bool
	statuses map[int64]bool
}

// AnalyzeGoProject collects blind responders and the functions that call them.
func (r *ServerErrorHidesClientCancelRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	if ctx == nil {
		return nil, errors.New("server error hides client cancel: nil Go project context")
	}

	funcs := map[types.Object]*declaredFunc{}
	cancelAware := map[*types.Info]bool{}
	_, err := rules.AnalyzeTypedFiles(ctx, r.Name(), func(fileCtx *core.FileContext, info *types.Info) []*core.Violation {
		if referencesCancellation(info, fileCtx.GoAST) {
			cancelAware[info] = true
		}
		for _, decl := range fileCtx.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if obj := info.Defs[fn.Name]; obj != nil {
				funcs[obj] = &declaredFunc{decl: fn, info: info}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	statusParams := statusParameters(funcs)
	responders := map[types.Object]*blindResponder{}
	for obj, fn := range funcs {
		if cancelAware[fn.info] || !takesWriterAndErrorBlind(fn.info, fn.decl) {
			continue
		}
		statuses := serverErrorStatuses(fn.info, fn.decl.Body, statusParams)
		if len(statuses) == 0 {
			continue
		}
		responders[obj] = &blindResponder{decl: fn.decl, callers: map[string]bool{}, statuses: statuses}
	}
	// Вызовы стоит считать, только когда есть чьи.
	for obj, fn := range funcs {
		if len(responders) == 0 {
			break
		}
		collectResponderCalls(obj, fn, responders)
	}

	sighted := sightedResponders(funcs, statusParams, responders)

	return rules.AnalyzeTypedRunFiles(ctx, r.Name(), func(fileCtx *core.FileContext, info *types.Info) []*core.Violation {
		var violations []*core.Violation
		for _, decl := range fileCtx.GoAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if outageErrorClassifier(info, fn) && !classifierCallsGuardCancellation(info, fn, funcs) {
				line := fileCtx.LineFor(fn)
				if !fileCtx.IsSuppressed(line, r.Name()) {
					v := r.CreateViolation(fileCtx.RelPath, line,
						fn.Name.Name+" classifies transport or database errors as failures without excluding context.Canceled — a caller's cancellation can be reported as an outage")
					v.WithSuggestion("Return false when errors.Is(err, context.Canceled) before classifying transport or database failures")
					v.WithContext("pattern", "server_error_hides_client_cancel")
					v.WithContext("classifier", fn.Name.Name)
					violations = append(violations, v)
				}
			}
			if notify := outboundCancelAsFailure(info, fn); notify != nil {
				line := fileCtx.LineFor(notify)
				if !fileCtx.IsSuppressed(line, r.Name()) {
					v := r.CreateViolation(fileCtx.RelPath, line,
						"A request without a response status is reported as a provider failure, and the caller's own cancellation has no status either - a shutdown or an abandoned request raises a provider outage")
					v.WithCode(strings.TrimSpace(fileCtx.GetLine(line)))
					v.WithSuggestion("Leave out errors.Is(err, context.Canceled) (and the caller's deadline) before reporting the provider")
					violations = append(violations, v)
				}
			}
			if resp, tracked := sighted[info.Defs[fn.Name]]; tracked && len(resp.callers) >= r.minCallSites {
				violations = append(violations, r.sightedViolationFor(fileCtx, resp))
				continue
			}
			resp, tracked := responders[info.Defs[fn.Name]]
			if !tracked || len(resp.callers) < r.minCallSites {
				continue
			}
			violations = append(violations, r.violationFor(fileCtx, resp))
		}
		return violations
	})
}

// sightedResponders returns the responders that take the request or a context
// and a status parameter, never consult the cancellation, and are handed a 5xx
// constant by callers that do not consult it either.
func sightedResponders(funcs map[types.Object]*declaredFunc, statusParams map[types.Object]map[int]bool,
	blind map[types.Object]*blindResponder) map[types.Object]*blindResponder {
	consults := map[types.Object]bool{}
	visiting := map[types.Object]bool{}
	candidates := map[types.Object]*blindResponder{}
	for obj, fn := range funcs {
		if _, isBlind := blind[obj]; isBlind || len(statusParams[obj]) == 0 || !takesWriterAndRequest(fn.info, fn.decl) {
			continue
		}
		if consultsCancellation(obj, funcs, consults, visiting) {
			continue
		}
		candidates[obj] = &blindResponder{decl: fn.decl, callers: map[string]bool{}, statuses: map[int64]bool{}}
	}
	if len(candidates) == 0 {
		return candidates
	}
	for caller, fn := range funcs {
		if consultsCancellation(caller, funcs, consults, visiting) {
			continue
		}
		callerName := caller.Pkg().Path() + "." + fn.decl.Name.Name
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee, ok := typeutil.Callee(fn.info, call).(*types.Func)
			if !ok || callee.Origin() == caller {
				return true
			}
			resp, tracked := candidates[callee.Origin()]
			if !tracked {
				return true
			}
			for index := range statusParams[callee.Origin()] {
				if index >= len(call.Args) {
					continue
				}
				if code, ok := patternkit.ConstantInt(fn.info, call.Args[index]); ok && code >= 500 && code <= 599 {
					resp.callers[callerName] = true
					resp.statuses[code] = true
				}
			}
			return true
		})
	}
	return candidates
}

// takesWriterAndRequest reports whether the function takes an
// http.ResponseWriter and the request or a context.
func takesWriterAndRequest(info *types.Info, fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil {
		return false
	}
	writer, request := false, false
	for _, field := range fn.Type.Params.List {
		t := info.TypeOf(field.Type)
		switch {
		case patternkit.IsNamedType(t, "net/http", "ResponseWriter"):
			writer = true
		case patternkit.IsPointerToNamedType(t, "net/http", "Request"), patternkit.IsNamedType(t, "context", "Context"):
			request = true
		}
	}
	return writer && request
}

// consultsCancellation reports whether the function, or a project function it
// calls, asks a context whether it ended (Err, Done) or names
// context.Canceled or context.DeadlineExceeded.
func consultsCancellation(obj types.Object, funcs map[types.Object]*declaredFunc, memo, visiting map[types.Object]bool) bool {
	if done, ok := memo[obj]; ok {
		return done
	}
	fn, ok := funcs[obj]
	if !ok || visiting[obj] {
		return false
	}
	visiting[obj] = true
	defer delete(visiting, obj)
	found := false
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if node.Sel.Name != "Canceled" && node.Sel.Name != "DeadlineExceeded" {
				return true
			}
			if used := fn.info.Uses[node.Sel]; used != nil && used.Pkg() != nil && used.Pkg().Path() == "context" {
				found = true
			}
		case *ast.CallExpr:
			callee, ok := typeutil.Callee(fn.info, node).(*types.Func)
			if !ok {
				return true
			}
			if sig, isFunc := callee.Type().(*types.Signature); isFunc && sig.Recv() != nil &&
				(callee.Name() == "Err" || callee.Name() == "Done") && patternkit.IsNamedType(sig.Recv().Type(), "context", "Context") {
				found = true
				return false
			}
			found = consultsCancellation(callee.Origin(), funcs, memo, visiting)
		}
		return !found
	})
	memo[obj] = found
	return found
}

// takesWriterAndErrorBlind reports whether the function takes an
// http.ResponseWriter and an error, and is blind: no *http.Request and no
// context.Context among the parameters. Without an error it has no failure to
// misclassify — it answers what it was told to.
func takesWriterAndErrorBlind(info *types.Info, fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil {
		return false
	}
	writer, withError := false, false
	for _, field := range fn.Type.Params.List {
		t := info.TypeOf(field.Type)
		switch {
		case patternkit.IsNamedType(t, "net/http", "ResponseWriter"):
			writer = true
		case patternkit.IsPointerToNamedType(t, "net/http", "Request"), patternkit.IsNamedType(t, "context", "Context"):
			return false
		case patternkit.IsErrorType(t):
			withError = true
		}
	}
	return writer && withError
}

// statusArgIndexes returns the indexes of the arguments that carries the HTTP
// status in call: w.WriteHeader(code), http.Error(w, msg, code), or a project
// function whose parameter reaches one of them.
func statusArgIndexes(info *types.Info, call *ast.CallExpr, statusParams map[types.Object]map[int]bool) []int {
	callee := typeutil.Callee(info, call)
	fn, ok := callee.(*types.Func)
	if !ok {
		return nil
	}
	if fn.Pkg() != nil && fn.Pkg().Path() == "net/http" && fn.Name() == "Error" && len(call.Args) == 3 {
		return []int{2}
	}
	if sig, isFunc := fn.Type().(*types.Signature); isFunc && sig.Recv() != nil &&
		fn.Name() == "WriteHeader" && len(call.Args) == 1 && helpers.IsIntegerType(info.TypeOf(call.Args[0])) {
		// http.ResponseWriter.WriteHeader, or a wrapper's own WriteHeader(code int).
		return []int{0}
	}
	var indexes []int
	for index := range statusParams[fn.Origin()] {
		if index < len(call.Args) {
			indexes = append(indexes, index)
		}
	}
	sort.Ints(indexes)
	return indexes
}

func markStatusForward(info *types.Info, statusParams map[types.Object]map[int]bool, obj types.Object, forward statusForward) bool {
	if statusParams[obj][forward.paramIndex] {
		return false
	}
	for _, index := range statusArgIndexes(info, forward.call, statusParams) {
		if index != forward.argIndex {
			continue
		}
		if statusParams[obj] == nil {
			statusParams[obj] = map[int]bool{}
		}
		statusParams[obj][forward.paramIndex] = true
		return true
	}
	return false
}

// statusParameters returns, for every project function, the indexes of the
// int parameters its body passes on as an HTTP status — directly to
// WriteHeader/http.Error or through another such function.
func statusParameters(funcs map[types.Object]*declaredFunc) map[types.Object]map[int]bool {
	candidates := map[types.Object][]statusForward{}
	for obj, fn := range funcs {
		params := intParamIndexes(fn.info, fn.decl)
		if len(params) == 0 {
			continue
		}
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for argIndex, arg := range call.Args {
				variable := patternkit.VariableOf(fn.info, ast.Unparen(arg))
				if paramIndex, isParam := params[variable]; isParam {
					candidates[obj] = append(candidates[obj], statusForward{call: call, argIndex: argIndex, paramIndex: paramIndex})
				}
			}
			return true
		})
	}

	statusParams := map[types.Object]map[int]bool{}
	for changed := true; changed; {
		changed = false
		for obj, forwards := range candidates {
			info := funcs[obj].info
			for _, forward := range forwards {
				if markStatusForward(info, statusParams, obj, forward) {
					changed = true
				}
			}
		}
	}
	return statusParams
}

// intParamIndexes maps the int parameters of the function to their positions.
func intParamIndexes(info *types.Info, fn *ast.FuncDecl) map[types.Object]int {
	params := map[types.Object]int{}
	if fn.Type.Params == nil {
		return params
	}
	position := 0
	for _, field := range fn.Type.Params.List {
		if len(field.Names) == 0 {
			position++
			continue
		}
		for _, name := range field.Names {
			if obj := info.Defs[name]; obj != nil && helpers.IsIntegerType(obj.Type()) {
				params[obj] = position
			}
			position++
		}
	}
	return params
}

// serverErrorStatuses collects the 5xx codes the body writes as a status. A
// 5xx the body writes only when its own JSON encoding failed is the writer's
// failure, not an answer about the caller's error, and is left out.
func serverErrorStatuses(info *types.Info, body *ast.BlockStmt, statusParams map[types.Object]map[int]bool) map[int64]bool {
	encodeErrors := jsonEncodeErrors(info, body)
	found := map[int64]bool{}
	var stack []ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		for _, index := range statusArgIndexes(info, call, statusParams) {
			code, ok := patternkit.ConstantInt(info, call.Args[index])
			if !ok || code < 500 || code > 599 || guardedByEncodeFailure(info, stack, encodeErrors) {
				continue
			}
			found[code] = true
		}
		return true
	})
	return found
}

// jsonEncodeErrors returns the error variables assigned from json.Marshal,
// json.MarshalIndent or (*json.Encoder).Encode in the body.
func jsonEncodeErrors(info *types.Info, body *ast.BlockStmt) map[types.Object]bool {
	errs := map[types.Object]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}
		call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		fn, ok := typeutil.Callee(info, call).(*types.Func)
		if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "encoding/json" {
			return true
		}
		if name := fn.Name(); name != "Marshal" && name != "MarshalIndent" && name != "Encode" {
			return true
		}
		for _, lhs := range assign.Lhs {
			if variable := patternkit.VariableOf(info, lhs); variable != nil && patternkit.IsErrorType(variable.Type()) {
				errs[variable] = true
			}
		}
		return true
	})
	return errs
}

// guardedByEncodeFailure reports whether the innermost node of stack sits in
// the body of an `if err != nil` on a JSON encoding error.
func guardedByEncodeFailure(info *types.Info, stack []ast.Node, encodeErrors map[types.Object]bool) bool {
	if len(encodeErrors) == 0 {
		return false
	}
	for i := len(stack) - 2; i >= 0; i-- {
		branch, ok := stack[i].(*ast.IfStmt)
		if !ok || stack[i+1] != branch.Body {
			continue
		}
		cond, ok := branch.Cond.(*ast.BinaryExpr)
		if ok && cond.Op == token.NEQ && helpers.IsNilIdent(cond.Y) && encodeErrors[patternkit.VariableOf(info, cond.X)] {
			return true
		}
	}
	return false
}

// referencesCancellation reports whether the file mentions context.Canceled — the package
// already distinguishes a cancelled client somewhere, and where exactly is the author's call.
func referencesCancellation(info *types.Info, file *ast.File) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Canceled" {
			return true
		}
		if obj := info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "context" {
			found = true
		}
		return true
	})
	return found
}

// outageErrorClassifier reports a bool classifier that accepts an error,
// treats net.Error or pgconn timeout/retry errors as outages, and does not
// exclude the caller's cancellation.
func outageErrorClassifier(info *types.Info, fn *ast.FuncDecl) bool {
	if fn.Body == nil || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 ||
		!patternkit.IsBoolType(info.TypeOf(fn.Type.Results.List[0].Type)) || asksAboutCancellation(info, fn.Body) {
		return false
	}
	params := errorParameters(info, fn)
	if len(params) == 0 {
		return false
	}
	return hasPositiveOutageClassification(info, fn.Body, params)
}

func classifierCallsGuardCancellation(info *types.Info, classifier *ast.FuncDecl, funcs map[types.Object]*declaredFunc) bool {
	obj := info.Defs[classifier.Name]
	classifierObj, ok := obj.(*types.Func)
	if !ok || classifier.Name.IsExported() {
		return false
	}
	callCount := 0
	cancellationMemo, visiting := map[types.Object]bool{}, map[types.Object]bool{}
	for callerObj, caller := range funcs {
		if callerObj.Pkg() == nil || obj.Pkg() == nil || callerObj.Pkg().Path() != obj.Pkg().Path() {
			continue
		}
		guarded := true
		ast.Inspect(caller.decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee, isFunc := typeutil.Callee(caller.info, call).(*types.Func)
			if !isFunc || !sameFunction(callee.Origin(), classifierObj) {
				return true
			}
			callCount++
			if !cancellationGuardBeforeCall(caller, call, funcs, cancellationMemo, visiting) {
				guarded = false
				return false
			}
			return true
		})
		if !guarded {
			return false
		}
	}
	return callCount > 0
}

func sameFunction(left, right *types.Func) bool {
	if left == nil || right == nil || left.Name() != right.Name() || left.Pos() != right.Pos() ||
		left.Pkg() == nil || right.Pkg() == nil {
		return false
	}
	return left.Pkg().Path() == right.Pkg().Path()
}

func cancellationGuardBeforeCall(caller *declaredFunc, call *ast.CallExpr, funcs map[types.Object]*declaredFunc,
	memo, visiting map[types.Object]bool) bool {
	guarded := false
	ast.Inspect(caller.decl.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok || block.Pos() >= call.Pos() || call.End() >= block.End() {
			return true
		}
		for _, stmt := range block.List {
			if stmt.End() >= call.Pos() {
				break
			}
			if guard, ok := stmt.(*ast.IfStmt); ok && blockEndsWithReturn(guard.Body) &&
				cancellationGuardCondition(caller.info, guard.Cond, funcs, memo, visiting) {
				guarded = true
				return false
			}
		}
		return !guarded
	})
	return guarded
}

func blockEndsWithReturn(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	_, ok := body.List[len(body.List)-1].(*ast.ReturnStmt)
	return ok
}

func cancellationGuardCondition(info *types.Info, cond ast.Expr, funcs map[types.Object]*declaredFunc,
	memo, visiting map[types.Object]bool) bool {
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			found = found || contextErrComparedWithNil(info, node)
		case *ast.CallExpr:
			found = found || cancellationCheckCall(info, node, funcs, memo, visiting)
		}
		return !found
	})
	return found
}

func contextErrComparedWithNil(info *types.Info, expr *ast.BinaryExpr) bool {
	if expr.Op != token.NEQ {
		return false
	}
	call, nilExpr := expr.X, expr.Y
	if !helpers.IsNilValue(nilExpr, info) && helpers.IsNilValue(call, info) {
		call, nilExpr = expr.Y, expr.X
	}
	if !helpers.IsNilValue(nilExpr, info) {
		return false
	}
	callExpr, ok := call.(*ast.CallExpr)
	if !ok {
		return false
	}
	selector, ok := callExpr.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	typ := info.TypeOf(selector.X)
	return selector.Sel.Name == "Err" && len(callExpr.Args) == 0 && helpers.IsContextType(typ)
}

func cancellationCheckCall(info *types.Info, call *ast.CallExpr, funcs map[types.Object]*declaredFunc,
	memo, visiting map[types.Object]bool) bool {
	callee, ok := typeutil.Callee(info, call).(*types.Func)
	if !ok {
		return false
	}
	if callee.Pkg() != nil && callee.Pkg().Path() == "errors" && callee.Name() == "Is" && len(call.Args) == 2 {
		if selector, ok := call.Args[1].(*ast.SelectorExpr); ok {
			if obj := info.Uses[selector.Sel]; obj != nil && obj.Pkg() != nil &&
				obj.Pkg().Path() == "context" && selector.Sel.Name == "Canceled" {
				return true
			}
		}
	}
	return consultsCancellation(callee.Origin(), funcs, memo, visiting)
}

func errorParameters(info *types.Info, fn *ast.FuncDecl) map[types.Object]bool {
	params := map[types.Object]bool{}
	for _, field := range fn.Type.Params.List {
		if !patternkit.IsErrorType(info.TypeOf(field.Type)) {
			continue
		}
		for _, name := range field.Names {
			if obj := info.Defs[name]; obj != nil {
				params[obj] = true
			}
		}
	}
	return params
}

func hasPositiveOutageClassification(info *types.Info, body *ast.BlockStmt, params map[types.Object]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ReturnStmt:
			found = found || returnsOutageCheck(info, node, params)
		case *ast.IfStmt:
			found = found || ifClassifiesOutage(info, node, params)
		}
		return !found
	})
	return found
}

func returnsOutageCheck(info *types.Info, stmt *ast.ReturnStmt, params map[types.Object]bool) bool {
	for _, result := range stmt.Results {
		call, ok := result.(*ast.CallExpr)
		if ok && isOutageErrorCheck(info, call, params) {
			return true
		}
	}
	return false
}

func ifClassifiesOutage(info *types.Info, stmt *ast.IfStmt, params map[types.Object]bool) bool {
	checksOutage := false
	ast.Inspect(stmt.Cond, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		checksOutage = checksOutage || (ok && isOutageErrorCheck(info, call, params))
		return !checksOutage
	})
	return checksOutage && blockReturnsTrue(info, stmt.Body)
}

func blockReturnsTrue(info *types.Info, body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		stmt, ok := n.(*ast.ReturnStmt)
		found = found || (ok && returnIsTrue(info, stmt))
		return !found
	})
	return found
}

func returnIsTrue(info *types.Info, stmt *ast.ReturnStmt) bool {
	for _, result := range stmt.Results {
		tv, ok := info.Types[result]
		if ok && tv.Value != nil && tv.Value.Kind() == constant.Bool && constant.BoolVal(tv.Value) {
			return true
		}
	}
	return false
}

func isOutageErrorCheck(info *types.Info, call *ast.CallExpr, params map[types.Object]bool) bool {
	callee, ok := typeutil.Callee(info, call).(*types.Func)
	if !ok || len(call.Args) == 0 || !isErrorParameter(info, call.Args[0], params) {
		return false
	}
	if callee.Pkg() == nil {
		return false
	}
	if callee.Pkg().Name() == "pgconn" && (callee.Name() == "Timeout" || callee.Name() == "SafeToRetry") {
		return true
	}
	return callee.Pkg().Path() == "errors" && callee.Name() == "As" && len(call.Args) == 2 &&
		isNetErrorTarget(info, call.Args[1])
}

func isErrorParameter(info *types.Info, expr ast.Expr, params map[types.Object]bool) bool {
	id, ok := expr.(*ast.Ident)
	return ok && params[info.Uses[id]]
}

func isNetErrorTarget(info *types.Info, expr ast.Expr) bool {
	unary, ok := expr.(*ast.UnaryExpr)
	if !ok || unary.Op != token.AND {
		return false
	}
	return patternkit.IsNamedType(info.TypeOf(unary.X), "net", "Error")
}

// outboundCancelAsFailure returns the call reporting a provider failure in
// a branch taken for a status of 0 - no response, which a cancelled request
// also has - in a function given the error that never asks it about
// cancellation.
func outboundCancelAsFailure(info *types.Info, fn *ast.FuncDecl) *ast.CallExpr {
	if fn.Body == nil || !hasErrorParam(info, fn) || asksAboutCancellation(info, fn.Body) {
		return nil
	}
	var found *ast.CallExpr
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok || found != nil || !testsZeroStatus(ifStmt.Cond) {
			return found == nil
		}
		ast.Inspect(ifStmt.Body, func(inner ast.Node) bool {
			call, ok := inner.(*ast.CallExpr)
			if ok && found == nil && reportsProviderFailure(call) {
				found = call
			}
			return found == nil
		})
		return found == nil
	})
	return found
}

func hasErrorParam(info *types.Info, fn *ast.FuncDecl) bool {
	for _, field := range fn.Type.Params.List {
		if t := info.TypeOf(field.Type); t != nil && patternkit.IsErrorType(t) {
			return true
		}
	}
	return false
}

// asksAboutCancellation reports a body that names context.Canceled or
// DeadlineExceeded, or asks a context for Err().
func asksAboutCancellation(info *types.Info, body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || found {
			return !found
		}
		if obj := info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "context" &&
			(sel.Sel.Name == "Canceled" || sel.Sel.Name == "DeadlineExceeded") {
			found = true
		}
		if sel.Sel.Name == "Err" {
			if t := info.TypeOf(sel.X); t != nil && strings.HasSuffix(t.String(), "context.Context") {
				found = true
			}
		}
		return !found
	})
	return found
}

// testsZeroStatus reports a condition with status == 0 (code == 0) in it.
func testsZeroStatus(cond ast.Expr) bool {
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || bin.Op != token.EQL || found {
			return !found
		}
		id, ok := bin.X.(*ast.Ident)
		lit, isLit := bin.Y.(*ast.BasicLit)
		if ok && isLit && lit.Value == "0" {
			name := strings.ToLower(id.Name)
			found = strings.Contains(name, "status") || strings.HasSuffix(name, "code")
		}
		return !found
	})
	return found
}

// reportsProviderFailure reports a call named for a failure or an outage
// report: notifyRemoteFailure, reportOutage.
func reportsProviderFailure(call *ast.CallExpr) bool {
	name := ""
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name = fun.Sel.Name
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "failure") || strings.Contains(lower, "outage") || strings.Contains(lower, "unavailable")
}

// collectResponderCalls records the distinct functions that call each responder.
func collectResponderCalls(caller types.Object, fn *declaredFunc, responders map[types.Object]*blindResponder) {
	callerName := caller.Pkg().Path() + "." + fn.decl.Name.Name
	ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee, ok := typeutil.Callee(fn.info, call).(*types.Func)
		if !ok {
			return true
		}
		resp, tracked := responders[callee.Origin()]
		// Рекурсивный вызов вызовом со стороны не считается.
		if tracked && callee.Origin() != caller {
			resp.callers[callerName] = true
		}
		return true
	})
}

// sightedViolationFor renders the finding at a responder that has the request
// and does not look at its context.
func (r *ServerErrorHidesClientCancelRule) sightedViolationFor(ctx *core.FileContext, resp *blindResponder) *core.Violation {
	v := r.CreateViolation(ctx.RelPath, ctx.LineFor(resp.decl),
		resp.decl.Name.Name+"() answers "+statusText(resp.statuses)+" for "+
			strconv.Itoa(len(resp.callers))+" call sites and takes the request, but never looks at its context — "+
			"a client that closed the connection is reported as a server failure")
	v.WithSuggestion("Before answering 5xx, check the request's own context " +
		"(errors.Is(r.Context().Err(), context.Canceled)): log a cancelled request below error level and reply 499; " +
		"a cancellation lost on the way (an error rebuilt from text) is still visible there")
	v.WithContext("pattern", "server_error_hides_client_cancel")
	v.WithContext("responder", resp.decl.Name.Name)
	v.WithContext("call_sites", strconv.Itoa(len(resp.callers)))
	return v
}

// statusText lists the status codes in order: 500/503.
func statusText(statuses map[int64]bool) string {
	codes := make([]int, 0, len(statuses))
	for code := range statuses {
		codes = append(codes, int(code))
	}
	sort.Ints(codes)
	codeText := make([]string, 0, len(codes))
	for _, code := range codes {
		codeText = append(codeText, strconv.Itoa(code))
	}
	return strings.Join(codeText, "/")
}

// violationFor renders the finding at the responder declaration.
func (r *ServerErrorHidesClientCancelRule) violationFor(ctx *core.FileContext, resp *blindResponder) *core.Violation {
	v := r.CreateViolation(ctx.RelPath, ctx.LineFor(resp.decl),
		resp.decl.Name.Name+"() answers "+statusText(resp.statuses)+" for "+
			strconv.Itoa(len(resp.callers))+" call sites but takes neither the request nor a context — "+
			"a client that closed the connection is reported as a server failure")
	v.WithSuggestion("Pass *http.Request to the responder and answer a cancelled request separately " +
		"(errors.Is(r.Context().Err(), context.Canceled)): log it below error level and reply 499, " +
		"so that leaving the page stops looking like an outage")
	v.WithContext("pattern", "server_error_hides_client_cancel")
	v.WithContext("responder", resp.decl.Name.Name)
	v.WithContext("call_sites", strconv.Itoa(len(resp.callers)))
	return v
}
