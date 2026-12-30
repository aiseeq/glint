package dbrules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"golang.org/x/tools/go/types/typeutil"
)

func init() { rules.Register(NewSQLXInBindvarCountRule()) }

// SQLXInBindvarCountRule detects sqlx.In calls whose query has a different
// number of question mark bind variables than arguments.
type SQLXInBindvarCountRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
}

// NewSQLXInBindvarCountRule creates the rule.
func NewSQLXInBindvarCountRule() *SQLXInBindvarCountRule {
	return &SQLXInBindvarCountRule{BaseRule: rules.NewBaseRule(
		"sqlx-in-bindvar-count",
		"patterns",
		"Detects sqlx.In calls with a different number of question mark bind variables than arguments — sqlx.In refuses every call",
		core.SeverityHigh,
	)}
}

// AnalyzeFile is a no-op: identifying sqlx.In requires type information.
func (r *SQLXInBindvarCountRule) AnalyzeFile(_ *core.FileContext) []*core.Violation { return nil }

// RequiresSSA reports that typed syntax is enough for this rule.
func (r *SQLXInBindvarCountRule) RequiresSSA() bool { return false }

// AnalyzeGoProject checks sqlx.In calls with static query strings.
func (r *SQLXInBindvarCountRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	return rules.AnalyzeTypedRunFiles(ctx, r.Name(), func(file *core.FileContext, info *types.Info) []*core.Violation {
		var violations []*core.Violation
		query := staticQuery{info: info, file: file.GoAST, known: map[*ast.Ident]staticText{}}
		ast.Inspect(file.GoAST, func(node ast.Node) bool {
			if decl, ok := node.(ast.Decl); ok && (query.decl == nil || decl.Pos() >= query.decl.End()) {
				query.decl = decl
			}
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 || call.Ellipsis.IsValid() {
				return true
			}
			fn, ok := typeutil.Callee(info, call).(*types.Func)
			if !ok || fn.Name() != "In" || fn.Pkg() == nil || fn.Pkg().Path() != patternkit.SqlxPath {
				return true
			}
			text, ok := query.text(call.Args[0])
			if !ok {
				return true
			}
			bindvars, args := strings.Count(text, "?"), len(call.Args)-1
			if bindvars == args {
				return true
			}
			line := file.LineFor(call)
			if file.IsSuppressed(line, r.Name()) {
				return true
			}
			v := r.CreateViolation(file.RelPath, line,
				"sqlx.In query has "+itoa(bindvars)+" ? bind variables and "+itoa(args)+" arguments — In refuses every call with a bind variable count mismatch")
			v.WithCode(strings.TrimSpace(file.GetLine(line)))
			v.WithSuggestion("Pass all values to sqlx.In; appending arguments after In returns is too late")
			violations = append(violations, v)
			return true
		})
		return violations
	})
}

// maxStaticQuery bounds the text a query is put together to: q += q in a row
// doubles it each time.
const maxStaticQuery = 1 << 16

// staticQuery reads the text of a query out of the code.
type staticQuery struct {
	info *types.Info
	file *ast.File
	decl ast.Decl // the declaration the query is read in
	// known holds the answer for each place a variable is read, none for the ones
	// being worked out.
	known map[*ast.Ident]staticText
}

type staticText struct {
	text  string
	known bool
}

// text returns the text of a string made of literals, constants and variables
// that can hold only one such string where they are read.
func (q staticQuery) text(expr ast.Expr) (string, bool) {
	expr = ast.Unparen(expr)
	if tv, ok := q.info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		return constant.StringVal(tv.Value), true
	}
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			left, lok := q.text(e.X)
			if !lok || len(left) > maxStaticQuery {
				return "", false
			}
			right, rok := q.text(e.Y)
			return left + right, rok
		}
	case *ast.Ident:
		v, ok := q.info.Uses[e].(*types.Var)
		if !ok || !isStringType(v.Type()) {
			return "", false
		}
		if found, ok := q.known[e]; ok {
			return found.text, found.known
		}
		q.known[e] = staticText{}
		value := helpers.ReachingDefinitionsOf(q.info, q.decl, e).Sole()
		if helpers.IsPackageLevel(v) {
			value = q.packageValue(v)
		}
		if value != nil {
			text, ok := q.text(value)
			q.known[e] = staticText{text, ok}
			return text, ok
		}
	}
	return "", false
}

// packageValue returns what a package variable is declared with, nil when the
// file assigns it again.
func (q staticQuery) packageValue(v *types.Var) ast.Expr {
	var value ast.Expr
	written := helpers.ContainsNode[ast.Node](q.file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if q.info.Defs[name] == v && len(node.Names) == len(node.Values) {
					value = node.Values[i]
				}
			}
		case *ast.AssignStmt:
			return patternkit.AssignsVar(q.info, node, v)
		}
		return false
	})
	if written {
		return nil
	}
	return value
}

func isStringType(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Kind() == types.String
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
