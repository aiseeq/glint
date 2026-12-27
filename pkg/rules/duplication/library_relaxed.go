package duplication

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"golang.org/x/tools/go/packages"
)

// relaxedText stands for the text of an error a function makes and returns.
const relaxedText = `"error text"`

// minHiddenCopyTokens is the size from which a copy of a function the library
// does not export is worth an exported one: shorter bodies, such as a wait that
// a context ends or a comparison of two slices, are written alike by chance.
const minHiddenCopyTokens = 2 * minGoNearCopyTokens

// addRelaxedFunctions adds the forms of a library function that a copy which
// lost a part of it has: without the checks the function starts with, and with
// plain text where it returns an error of its package. The text of an error a
// function makes says nothing of what the function does.
func addRelaxedFunctions(entry *libraryCacheEntry, pkg *packages.Package, fd *ast.FuncDecl, found libraryFunction) {
	for skipped := range leadingChecks(pkg.TypesInfo, fd.Body.List) + 1 {
		for _, plain := range []bool{false, true} {
			body, changed := relaxedBody(pkg.TypesInfo, fd.Body.List[skipped:], plain)
			if plain && !changed {
				continue
			}
			if form := goNearBody(pkg.TypesInfo, withBody(fd, body), true); len(form.Tokens) >= minGoNearCopyTokens {
				entry.Relaxed = append(entry.Relaxed, libraryNearFunction{libraryFunction: found, Lang: "go", Body: form, Lost: lostPart(skipped > 0, plain)})
			}
		}
	}
}

// lostPart says what a copy of a relaxed form does otherwise than the library
// function: calling the function instead changes that.
func lostPart(check, plain bool) string {
	switch {
	case check && plain:
		return "without the check it starts with and the error it returns"
	case check:
		return "without the check it starts with"
	case plain:
		return "without the error it returns"
	}
	return "with other texts of its errors"
}

// addHiddenFunction adds a function or method the library does not export.
func addHiddenFunction(entry *libraryCacheEntry, pkg *packages.Package, fd *ast.FuncDecl) {
	if form := goNearBody(pkg.TypesInfo, fd, true); len(form.Tokens) >= minHiddenCopyTokens {
		found := libraryFunction{Name: funcDisplayName(fd), Package: pkg.Name, ImportPath: pkg.PkgPath}
		entry.Hidden = append(entry.Hidden, libraryNearFunction{libraryFunction: found, Lang: "go", Body: form})
	}
}

func withBody(fd *ast.FuncDecl, body *ast.BlockStmt) *ast.FuncDecl {
	out := *fd
	out.Body = body
	return &out
}

// leadingChecks counts the statements a body starts with that refuse an
// argument: they return an error made there and do nothing else. A check that
// returns an answer decides what the function does, so a function without it is
// another one.
func leadingChecks(info *types.Info, list []ast.Stmt) int {
	count := 0
	for _, stmt := range list {
		check, ok := stmt.(*ast.IfStmt)
		if !ok || check.Init != nil || check.Else != nil || len(check.Body.List) != 1 {
			break
		}
		ret, ok := check.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 || !makesError(info, ret.Results[len(ret.Results)-1]) {
			break
		}
		count++
	}
	return count
}

// makesError reports an error made of a text or of an error of a package, not
// one a call returned.
func makesError(info *types.Info, expr ast.Expr) bool {
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if fn, ok := info.Uses[sel.Sel].(*types.Func); ok && fn.FullName() == "errors.New" {
				return true
			}
		}
	}
	text, _ := relaxedError(info, expr, true)
	return text != expr
}

// relaxedBody returns the statements with the text of every error they make
// and return replaced by relaxedText; plain takes the errors of the package
// out of them as well, and changed reports that there was one. The statements
// are shared with other rules, so those on the way to an error are copied.
func relaxedBody(info *types.Info, list []ast.Stmt, plain bool) (body *ast.BlockStmt, changed bool) {
	var block func(*ast.BlockStmt) *ast.BlockStmt
	var relax func(ast.Stmt) ast.Stmt
	relax = func(stmt ast.Stmt) ast.Stmt {
		switch x := stmt.(type) {
		case *ast.BlockStmt:
			return block(x)
		case *ast.IfStmt:
			out := *x
			out.Body = block(x.Body)
			if x.Else != nil {
				out.Else = relax(x.Else)
			}
			return &out
		case *ast.ForStmt:
			out := *x
			out.Body = block(x.Body)
			return &out
		case *ast.RangeStmt:
			out := *x
			out.Body = block(x.Body)
			return &out
		case *ast.ReturnStmt:
			out := *x
			out.Results = make([]ast.Expr, len(x.Results))
			for i, result := range x.Results {
				text, took := relaxedError(info, result, plain)
				out.Results[i] = text
				changed = changed || took
			}
			return &out
		}
		return stmt
	}
	block = func(x *ast.BlockStmt) *ast.BlockStmt {
		out := *x
		out.List = make([]ast.Stmt, len(x.List))
		for i, stmt := range x.List {
			out.List[i] = relax(stmt)
		}
		return &out
	}
	return block(&ast.BlockStmt{List: list}), changed
}

// relaxedError returns fmt.Errorf with its text replaced, when it wraps no
// error or, for plain, only one of the package; took reports the latter.
func relaxedError(info *types.Info, expr ast.Expr, plain bool) (text ast.Expr, took bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 {
		return expr, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return expr, false
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok || fn.FullName() != "fmt.Errorf" {
		return expr, false
	}
	format := info.Types[call.Args[0]].Value
	if format == nil || format.Kind() != constant.String {
		return expr, false
	}
	args := call.Args[1:]
	switch wrapped := strings.Count(constant.StringVal(format), "%w"); {
	case wrapped == 0:
	case wrapped == 1 && plain && strings.HasPrefix(constant.StringVal(format), "%w") && packageError(info, args):
		args, took = args[1:], true
	default:
		return expr, false
	}
	out := *call
	out.Args = append([]ast.Expr{&ast.BasicLit{ValuePos: call.Args[0].Pos(), Kind: token.STRING, Value: relaxedText}}, args...)
	return &out, took
}

// packageError reports arguments that start with an error a package declares.
func packageError(info *types.Info, args []ast.Expr) bool {
	if len(args) == 0 {
		return false
	}
	var id *ast.Ident
	switch x := args[0].(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	default:
		return false
	}
	_, ok := info.ObjectOf(id).(*types.Var)
	return ok && helpers.IsPackageLevel(info.ObjectOf(id))
}

// lostPartDuplicate reports a function that does the work of a library
// function without a part of it, or of one the library does not export.
func (r *DuplicateFuncOfLibraryRule) lostPartDuplicate(file *core.FileContext, info *types.Info, fd *ast.FuncDecl, lib *moduleLibrary) (*core.Violation, bool) {
	if !lib.goRelaxed.empty() {
		relaxed, _ := relaxedBody(info, fd.Body.List, false)
		if match, score := lib.goRelaxed.nearest(info, withBody(fd, relaxed)); match != nil {
			return r.libraryViolation(file, fd, file.LineFor(fd), match.fn, score, false), true
		}
	}
	match, score := lib.goHidden.nearest(info, fd)
	if match == nil {
		return nil, false
	}
	line := file.LineFor(fd)
	v := r.CreateViolation(file.RelPath, line, fmt.Sprintf("Function %s is a near copy (%d%% alike) of %s of library %s, which it does not export — export one function there and call it from both", funcDisplayName(fd), int(score*100), match.fn.name, match.fn.module))
	v.WithCode(strings.TrimSpace(file.GetLine(line)))
	v.WithSuggestion(fmt.Sprintf("Call what package %s exports over %s, or export the common part there, instead of keeping a copy", match.fn.packageName, match.fn.name))
	return v, true
}

func (idx *nearIndex) nearest(info *types.Info, fd *ast.FuncDecl) (*nearCandidate, float64) {
	if idx.empty() {
		return nil, 0
	}
	match, score, _ := idx.best(goNearBody(info, fd, false), func() nearBody { return goNearBody(info, fd, true) })
	return match, score
}
