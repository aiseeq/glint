package qarules

import (
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewSourceTextAssertionRule())
}

// SourceTextAssertionRule detects a test that reads a source file of the
// project and looks for a string in it:
//
//	src, _ := os.ReadFile("../handler.go")
//	if !strings.Contains(string(src), "ctx.Done()") {
//
// The test passes while the text is there, whatever the code does with it, and
// fails on a rename that changes nothing. Only a source in the language of the
// test counts, since that code the test can call: a Go test that looks for a key in a
// script holds the two sides of a contract together. So does a string the test
// computes. Files that are the data of the test are left out too: testdata,
// fixtures, generated code, and a source the test parses.
type SourceTextAssertionRule struct {
	*rules.BaseRule
}

// NewSourceTextAssertionRule creates the rule
func NewSourceTextAssertionRule() *SourceTextAssertionRule {
	return &SourceTextAssertionRule{BaseRule: rules.NewBaseRule(
		"source-text-assertion",
		"patterns",
		"Detects a test that looks for a string in a source file of the project — it holds whatever the code does",
		core.SeverityMedium,
	)}
}

var (
	goSourceName   = regexp.MustCompile(`\.go$`)
	jsSourceName   = regexp.MustCompile(`\.(?:tsx?|jsx?|mjs|cjs)$`)
	jsLiteral      = regexp.MustCompile("^\\s*(?:'[^'\n]*'|\"[^\"\n]*\"|`[^`$]*`|/[^\n]+/[a-z]*)\\s*$")
	notSubjectPath = regexp.MustCompile(`(?i)(?:^|/)(?:testdata|__?fixtures?__?|fixtures?|snapshots?|dist|build|generated|gen)(?:/|$)|generated|\.gen\.|_gen\.|\.pb\.|\.d\.ts$|\.config\.`)
	jsSourceRead   = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:fs\s*\.\s*(?:promises\s*\.\s*)?)?readFile(?:Sync)?\s*(\()`)
	jsStringText   = regexp.MustCompile(`['"` + "`" + `]([^'"` + "`" + `\n]+)['"` + "`" + `]`)
)

// AnalyzeFile reports the assertions of a test file on the text of a source.
func (r *SourceTextAssertionRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !patternkit.TestSourceFile(ctx) {
		return nil
	}
	if ctx.HasGoAST() {
		return r.goTest(ctx)
	}
	f := patternkit.NewJSFlat(ctx)
	var violations []*core.Violation
	for _, m := range jsSourceRead.FindAllStringSubmatchIndex(f.Code, -1) {
		args := f.CallArgs(m[4])
		if len(args) == 0 {
			continue
		}
		var parts []string
		for _, part := range jsStringText.FindAllStringSubmatch(f.Text[args[0].Start:args[0].End], -1) {
			parts = append(parts, part[1])
		}
		source, ok := projectSource(parts, jsSourceName)
		if !ok {
			continue
		}
		name := regexp.QuoteMeta(f.Code[m[2]:m[3]])
		end := len(f.Code)
		if fn, ok := f.EnclosingFunction(m[0]); ok {
			if closing, ok := f.Closing(fn.Brace); ok {
				end = closing
			}
		}
		check := regexp.MustCompile(`\bexpect\s*\(\s*` + name + `\s*\)\s*\.\s*(?:not\s*\.\s*)?(?:toContain|toMatch)\s*\(|\bexpect\s*\(\s*` + name + `\s*\.\s*(?:includes|match|indexOf)\s*\(|\bassert(?:\s*\.\s*\w+)?\s*\(\s*` + name + `\s*\.\s*(?:includes|match)\s*\(|\bassert\s*\.\s*match\s*\(\s*` + name + `\b`)
		for _, found := range check.FindAllStringIndex(f.Code[m[1]:end], -1) {
			open := m[1] + found[0] + strings.LastIndexByte(f.Code[m[1]+found[0]:m[1]+found[1]], '(')
			needle := f.CallArgs(open)
			if len(needle) > 0 && jsLiteral.MatchString(f.Text[needle[len(needle)-1].Start:needle[len(needle)-1].End]) {
				violations = r.report(violations, ctx, f.Line(m[1]+found[0]), source)
				break
			}
		}
	}
	return violations
}

func (r *SourceTextAssertionRule) report(violations []*core.Violation, ctx *core.FileContext, line int, source string) []*core.Violation {
	return patternkit.JsReport(violations, r.BaseRule, ctx, line,
		"The test looks for a string in the source file "+source+" — it passes whatever the code does, and a rename breaks it",
		"Call the code and check what it does; a ban on a construct belongs to a linter")
}

// projectSource joins the literal parts of a path and reports a source file
// that is the subject of the project, not the data of a test.
func projectSource(parts []string, language *regexp.Regexp) (string, bool) {
	if len(parts) == 0 {
		return "", false
	}
	name := parts[len(parts)-1]
	if name == "utf8" || name == "utf-8" {
		return "", false
	}
	joined := path.Join(parts...)
	return path.Base(name), language.MatchString(name) && !notSubjectPath.MatchString(joined)
}

func (r *SourceTextAssertionRule) goTest(ctx *core.FileContext) []*core.Violation {
	if patternkit.ImportsPackage(ctx.GoAST, "go/parser") || patternkit.ImportsPackage(ctx.GoAST, "go/ast") {
		return nil // the source is what the test parses
	}
	var violations []*core.Violation
	for _, decl := range ctx.GoAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
			continue
		}
		sources := make(map[string]string) // variable holding a text -> file name
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.AssignStmt:
				if len(n.Rhs) != 1 || len(n.Lhs) == 0 {
					return true
				}
				id, ok := n.Lhs[0].(*ast.Ident)
				if !ok {
					return true
				}
				if source, ok := goSourceRead(n.Rhs[0]); ok {
					sources[id.Name] = source
				} else if source, ok := goTextOf(n.Rhs[0], sources); ok {
					sources[id.Name] = source
				} else if n.Tok == token.ASSIGN {
					delete(sources, id.Name)
				}
			case *ast.CallExpr:
				if source, ok := goSearchedSource(n, sources); ok {
					violations = r.report(violations, ctx, ctx.LineFor(n), source)
					return false
				}
			}
			return true
		})
	}
	return violations
}

// goSourceRead reads os.ReadFile("../handler.go") and a path joined of literals.
func goSourceRead(expr ast.Expr) (string, bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !isPackageCall(call, "os", "ReadFile") && !isPackageCall(call, "ioutil", "ReadFile") {
		return "", false
	}
	var parts []string
	ast.Inspect(call.Args[0], func(node ast.Node) bool {
		if literal, ok := node.(*ast.BasicLit); ok {
			if text, ok := helpers.StringLiteral(literal); ok {
				parts = append(parts, text)
			}
		}
		return true
	})
	return projectSource(parts, goSourceName)
}

// goTextOf reports string(src) and src itself.
func goTextOf(expr ast.Expr, sources map[string]string) (string, bool) {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		source, ok := sources[x.Name]
		return source, ok
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" && len(x.Args) == 1 {
			return goTextOf(x.Args[0], sources)
		}
	}
	return "", false
}

// goSearchedSource reports a search for a literal string in the text of a source.
func goSearchedSource(call *ast.CallExpr, sources map[string]string) (string, bool) {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	step := 1 // Contains(text, "a")
	switch selector.Sel.Name {
	case "Contains", "NotContains":
	case "Regexp", "NotRegexp", "MatchString":
		step = -1 // Regexp(t, "a", text)
	default:
		return "", false
	}
	for i, arg := range call.Args {
		source, ok := goTextOf(arg, sources)
		if !ok || i+step < 0 || i+step >= len(call.Args) {
			continue
		}
		if literal, ok := call.Args[i+step].(*ast.BasicLit); ok && literal.Kind == token.STRING {
			return source, true
		}
	}
	return "", false
}

func isPackageCall(call *ast.CallExpr, pkg, name string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != name {
		return false
	}
	id, ok := selector.X.(*ast.Ident)
	return ok && id.Name == pkg
}
