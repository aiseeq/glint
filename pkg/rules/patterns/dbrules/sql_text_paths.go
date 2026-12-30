package dbrules

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

// maxReturnedTexts bounds the texts one return gives: each choice before it may
// double them.
const maxReturnedTexts = 32

// returnedSQLString is a text a return gives on some path.
type returnedSQLString struct {
	node            ast.Node
	expression      string
	predicateSource bool
	// variant tells apart the texts of one return.
	variant int
}

// sqlTextFunc is a function whose text is read, in its file.
type sqlTextFunc struct {
	file *core.FileContext
	decl *ast.FuncDecl
}

// sqlStringContext lets the reader follow calls to the functions of the project
// and take a string parameter nobody gave for "".
type sqlStringContext struct {
	functions map[string]sqlTextFunc
	seen      map[string]bool
}

// sqlTextPath holds the text of each local variable on one path through a
// function. A variable missing from it holds a text the code does not tell.
type sqlTextPath map[types.Object]string

func (p sqlTextPath) key() string {
	parts := make([]string, 0, len(p))
	for obj, text := range p {
		parts = append(parts, patternkit.FlowPosKey(obj.Pos())+"="+text)
	}
	slices.Sort(parts)
	return patternkit.FlowPathKey(parts...)
}

// sqlTextFlow walks a function along its paths and gathers the texts it returns.
type sqlTextFlow struct {
	info    *types.Info
	values  map[string]string // the constants and variables of the packages
	context *sqlStringContext
	// hidden holds the variables a closure writes or whose address is taken:
	// when they change is not known.
	hidden  map[types.Object]bool
	results []returnedSQLString
}

func returnedSQLStrings(fn sqlTextFunc, values map[string]string) []returnedSQLString {
	return returnedSQLStringsWithContext(fn, values, nil, nil)
}

// returnedSQLStringsWithContext returns the texts a function returns, with args
// holding the text of its parameters by name.
func returnedSQLStringsWithContext(fn sqlTextFunc, values, args map[string]string, context *sqlStringContext) []returnedSQLString {
	flow := &sqlTextFlow{info: helpers.VarInfo(fn.file), values: values, context: context, hidden: map[types.Object]bool{}}
	flow.findHidden(fn.decl.Body)
	start := sqlTextPath{}
	for _, field := range fn.decl.Type.Params.List {
		for _, name := range field.Names {
			text, given := args[name.Name]
			if given || context != nil && helpers.IsIdentNamed(field.Type, "string") {
				flow.store(start, name, text)
			}
		}
	}
	walker := &patternkit.FlowWalker[[]sqlTextPath, struct{}]{Rule: flow}
	walker.Walk(fn.decl.Body, []sqlTextPath{start}, struct{}{})
	return flow.results
}

func (f *sqlTextFlow) findHidden(body *ast.BlockStmt) {
	hide := func(expr ast.Expr) {
		if obj := f.variable(expr); obj != nil {
			f.hidden[obj] = true
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				hide(node.X)
			}
		case *ast.FuncLit:
			ast.Inspect(node.Body, func(inner ast.Node) bool {
				if assign, ok := inner.(*ast.AssignStmt); ok && assign.Tok != token.DEFINE {
					for _, lhs := range assign.Lhs {
						hide(lhs)
					}
				}
				return true
			})
		}
		return true
	})
}

// store writes the text a variable gets on a path.
func (f *sqlTextFlow) store(path sqlTextPath, target ast.Expr, text string) {
	if obj := f.variable(target); obj != nil && !f.hidden[obj] {
		path[obj] = text
	}
}

// forget leaves the text of a variable untold.
func (f *sqlTextFlow) forget(path sqlTextPath, target ast.Expr) {
	delete(path, f.variable(target))
}

func (f *sqlTextFlow) variable(expr ast.Expr) types.Object {
	ident := helpers.IdentOf(expr)
	if ident == nil {
		return nil
	}
	return f.info.ObjectOf(ident)
}

// text returns the text of an expression on a path.
func (f *sqlTextFlow) text(expr ast.Expr, path sqlTextPath) (string, bool) {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		if obj := f.info.ObjectOf(x); obj != nil && obj.Pkg() != nil && obj.Parent() != obj.Pkg().Scope() {
			text, ok := path[obj]
			return text, ok
		}
		return constString(x, f.values)
	case *ast.SelectorExpr, *ast.BasicLit:
		return constString(x, f.values)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		left, ok := f.text(x.X, path)
		if !ok {
			return "", false
		}
		right, ok := f.text(x.Y, path)
		return left + right, ok
	case *ast.CallExpr:
		if isSprintf(x) && len(x.Args) > 0 {
			return f.formatted(x, path)
		}
		if f.context != nil {
			return f.called(x, path)
		}
	}
	return "", false
}

// formatted returns the text of a Sprintf whose arguments are all known.
func (f *sqlTextFlow) formatted(call *ast.CallExpr, path sqlTextPath) (string, bool) {
	format, ok := f.text(call.Args[0], path)
	if !ok {
		return "", false
	}
	args := make([]any, 0, len(call.Args)-1)
	verbs := formatVerb.FindAllString(format, -1)
	for i, arg := range call.Args[1:] {
		value, ok := f.text(arg, path)
		if !ok {
			return "", false
		}
		if i < len(verbs) && strings.HasSuffix(verbs[i], "d") {
			format = strings.Replace(format, verbs[i], value, 1)
			continue
		}
		args = append(args, value)
	}
	return fmt.Sprintf(format, args...), true
}

// called returns the first text a function of the project returns for the
// arguments of a call.
func (f *sqlTextFlow) called(call *ast.CallExpr, path sqlTextPath) (string, bool) {
	callee := helpers.IdentOf(call.Fun)
	if callee == nil || f.context.functions[callee.Name].decl == nil || f.context.seen[callee.Name] {
		return "", false
	}
	fn := f.context.functions[callee.Name]
	args := make(map[string]string)
	index := 0
	for _, field := range fn.decl.Type.Params.List {
		for _, name := range field.Names {
			if index >= len(call.Args) {
				return "", false
			}
			value, ok := f.text(call.Args[index], path)
			if !ok {
				return "", false
			}
			args[name.Name] = value
			index++
		}
	}
	if index != len(call.Args) {
		return "", false
	}
	f.context.seen[callee.Name] = true
	defer delete(f.context.seen, callee.Name)
	for _, returned := range returnedSQLStringsWithContext(fn, f.values, args, f.context) {
		if returned.expression != "" {
			return returned.expression, true
		}
	}
	return "", false
}

// returns gathers the texts a return gives on each path.
func (f *sqlTextFlow) returns(ret *ast.ReturnStmt, paths []sqlTextPath) {
	if len(ret.Results) == 0 || !returnHasNilError(ret) {
		return
	}
	expr := ret.Results[0]
	call, _ := ast.Unparen(expr).(*ast.CallExpr)
	built := call != nil && isSprintf(call) && len(call.Args) > 0
	seen := map[string]bool{}
	for _, path := range paths {
		text, ok := f.text(expr, path)
		if !ok && built {
			if text, ok = f.text(call.Args[0], path); ok {
				text = formatVerb.ReplaceAllLiteralString(text, "$9")
			}
		}
		if !ok || seen[text] || len(seen) >= maxReturnedTexts {
			continue
		}
		f.results = append(f.results, returnedSQLString{node: ast.Unparen(expr), expression: text, predicateSource: built, variant: len(seen)})
		seen[text] = true
	}
}

// assign writes the values of an assignment or a declaration, all of them read
// before the first is written.
func (f *sqlTextFlow) assign(tok token.Token, targets, values []ast.Expr, path sqlTextPath) {
	texts := make([]string, len(targets))
	known := make([]bool, len(targets))
	for i, target := range targets {
		if len(values) != len(targets) {
			continue
		}
		texts[i], known[i] = f.text(values[i], path)
		switch tok {
		case token.ADD_ASSIGN:
			before, ok := f.text(target, path)
			texts[i], known[i] = before+texts[i], ok && known[i]
		case token.ASSIGN, token.DEFINE:
		default:
			known[i] = false
		}
	}
	for i, target := range targets {
		if known[i] {
			f.store(path, target, texts[i])
		} else {
			f.forget(path, target)
		}
	}
}

func (f *sqlTextFlow) declare(decl ast.Decl, path sqlTextPath) {
	gen, ok := decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, raw := range gen.Specs {
		spec, ok := raw.(*ast.ValueSpec)
		if !ok {
			continue
		}
		names := make([]ast.Expr, len(spec.Names))
		for i, name := range spec.Names {
			names[i] = name
		}
		if len(spec.Values) > 0 {
			f.assign(token.DEFINE, names, spec.Values, path)
			continue
		}
		if helpers.IsIdentNamed(spec.Type, "string") {
			for _, name := range names {
				f.store(path, name, "")
			}
		}
	}
}

// SimpleStmt follows the writes and gathers the returned texts.
func (f *sqlTextFlow) SimpleStmt(stmt ast.Stmt, paths []sqlTextPath, _ struct{}) ([]sqlTextPath, bool) {
	switch node := stmt.(type) {
	case *ast.ReturnStmt:
		f.returns(node, paths)
		return nil, true
	case *ast.AssignStmt:
		for _, path := range paths {
			f.assign(node.Tok, node.Lhs, node.Rhs, path)
		}
	case *ast.DeclStmt:
		for _, path := range paths {
			f.declare(node.Decl, path)
		}
	}
	return paths, patternkit.StmtNoReturn(stmt, f.info, nil) != helpers.CallReturns
}

func (f *sqlTextFlow) CloneState(paths []sqlTextPath) []sqlTextPath {
	cloned := make([]sqlTextPath, len(paths))
	for i, path := range paths {
		cloned[i] = maps.Clone(path)
	}
	return cloned
}

func (f *sqlTextFlow) JoinStates(left, right []sqlTextPath) []sqlTextPath {
	return patternkit.JoinFlowPaths(left, right, sqlTextPath.key)
}

func (f *sqlTextFlow) LiveState(paths []sqlTextPath) bool { return len(paths) > 0 }

func (f *sqlTextFlow) DeadState() []sqlTextPath { return nil }

func (f *sqlTextFlow) EnterScope(_ patternkit.FlowScopeKind, _ ast.Node, parent struct{}, paths []sqlTextPath) (struct{}, []sqlTextPath) {
	return parent, paths
}

func (f *sqlTextFlow) LeaveScope(patternkit.FlowScopeKind, struct{}, *patternkit.FlowEdges[[]sqlTextPath]) {
}

func (f *sqlTextFlow) IfCondition(_ *ast.IfStmt, paths []sqlTextPath, _ struct{}) ([]sqlTextPath, []sqlTextPath) {
	return paths, f.CloneState(paths)
}

func (f *sqlTextFlow) FlowExpr(_ ast.Expr, paths []sqlTextPath, _ struct{}) []sqlTextPath {
	return paths
}

// RangeVars forgets the variables a range writes.
func (f *sqlTextFlow) RangeVars(stmt *ast.RangeStmt, paths []sqlTextPath, _ struct{}) []sqlTextPath {
	for _, path := range paths {
		f.forget(path, stmt.Key)
		f.forget(path, stmt.Value)
	}
	return paths
}

func (f *sqlTextFlow) TypeSwitchGuard(_ ast.Stmt, paths []sqlTextPath, _ struct{}) []sqlTextPath {
	return paths
}

func (f *sqlTextFlow) CaseClause(_ ast.Stmt, _ *ast.CaseClause, paths []sqlTextPath, parent struct{}) ([]sqlTextPath, struct{}) {
	return paths, parent
}

// CommClause runs the receive of a case; what it reads is not told.
func (f *sqlTextFlow) CommClause(clause *ast.CommClause, paths []sqlTextPath, parent struct{}) ([]sqlTextPath, struct{}) {
	if clause.Comm != nil {
		paths, _ = f.SimpleStmt(clause.Comm, paths, parent)
	}
	return paths, parent
}

func (f *sqlTextFlow) Normalize(*patternkit.FlowEdges[[]sqlTextPath]) {}
