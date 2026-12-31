package qarules

import (
	"go/ast"
	"go/token"
	"path"
	"regexp"
	"slices"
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
// test counts, since that code the test can call: a Go test that looks for a
// key in a script holds the two sides of a contract together. So does a string
// the test computes. Files that are the data of the test are left out too:
// testdata, fixtures, generated code, a source the test parses, and a file
// under a directory the test file does not spell, such as t.TempDir().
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
	jsChangesDir   = regexp.MustCompile(`\bprocess\s*\.\s*chdir\s*\(`)
	jsTestCall     = regexp.MustCompile(`\b(?:it|test)(?:\s*\.\s*\w+)*\s*\([^()\n]*$`)
	jsIdentifier   = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	jsStringText   = regexp.MustCompile(`['"` + "`" + `]([^'"` + "`" + `\n]+)['"` + "`" + `]`)
)

// jsPathWords are the names a path to a file of the project is built with.
var jsPathWords = map[string]bool{
	"path": true, "posix": true, "join": true, "resolve": true, "normalize": true, "dirname": true,
	"__dirname": true, "__filename": true, "process": true, "cwd": true,
	"new": true, "URL": true, "url": true, "fileURLToPath": true, "import": true, "meta": true,
}

// AnalyzeFile reports the assertions of a test file on the text of a source.
func (r *SourceTextAssertionRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !patternkit.TestSourceFile(ctx) {
		return nil
	}
	if ctx.HasGoAST() {
		return r.goTest(ctx)
	}
	f := patternkit.NewJSFlat(ctx)
	moved := jsMovedSpans(f)
	var violations []*core.Violation
	for _, m := range jsSourceRead.FindAllStringSubmatchIndex(f.Code, -1) {
		if slices.ContainsFunc(moved, func(span patternkit.JsSpanRange) bool { return span.Start <= m[0] && m[0] < span.End }) {
			continue
		}
		args := f.CallArgs(m[4])
		if len(args) == 0 {
			continue
		}
		parts, ok := jsPath(f, args[0].Start, args[0].End, 0)
		if !ok {
			continue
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

// jsMovedSpans returns the places where a path is not counted from the project:
// the test that calls process.chdir, or the whole file when a hook or a helper does.
func jsMovedSpans(f patternkit.JsFlat) []patternkit.JsSpanRange {
	var spans []patternkit.JsSpanRange
	for _, m := range jsChangesDir.FindAllStringIndex(f.Code, -1) {
		span := patternkit.JsSpanRange{Start: 0, End: len(f.Code)}
		if fn, ok := f.EnclosingFunction(m[0]); ok && jsTestCall.MatchString(f.Code[:fn.Start]) {
			if closing, ok := f.Closing(fn.Brace); ok {
				span = patternkit.JsSpanRange{Start: fn.Brace, End: closing}
			}
		}
		spans = append(spans, span)
	}
	return spans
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
		if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") || changesDirectory(fn.Body) {
			continue
		}
		sources := make(map[string]string) // variable holding a text -> file name
		values := goValues(ctx.GoAST, fn)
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
				if source, ok := goSourceRead(n.Rhs[0], values); ok {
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

// changesDirectory reports t.Chdir, os.Chdir or a helper named after them: a
// path is counted from there, often from a directory where the test has a
// generator write its files.
func changesDirectory(body ast.Node) bool {
	return helpers.ContainsNode(body, func(call *ast.CallExpr) bool {
		return slices.Contains(helpers.IdentifierWords(patternkit.CalledName(call)), "chdir")
	})
}

// goSourceRead returns the source of the project a call reads.
func goSourceRead(expr ast.Expr, values map[string]ast.Expr) (string, bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !isPackageCall(call, "os", "ReadFile") && !isPackageCall(call, "ioutil", "ReadFile") {
		return "", false
	}
	parts, ok := goPath(call.Args[0], values, 0)
	if !ok {
		return "", false
	}
	return projectSource(parts, goSourceName)
}

// pathDepth bounds the variables followed through one another.
const pathDepth = 5

// goValues returns what the variables of a test and the constants and
// variables of its file are given, nil for one that is given a value twice.
func goValues(file *ast.File, fn *ast.FuncDecl) map[string]ast.Expr {
	values := make(map[string]ast.Expr)
	give := func(name string, value ast.Expr) {
		if _, given := values[name]; given {
			value = nil
		}
		values[name] = value
	}
	visit := func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if len(n.Values) == len(n.Names) {
					give(name.Name, n.Values[i])
				} else {
					give(name.Name, nil)
				}
			}
		case *ast.AssignStmt:
			for i, left := range n.Lhs {
				if id, ok := left.(*ast.Ident); ok {
					give(id.Name, n.Rhs[min(i, len(n.Rhs)-1)])
				}
			}
		}
		return true
	}
	for _, decl := range file.Decls {
		if general, ok := decl.(*ast.GenDecl); ok {
			ast.Inspect(general, visit)
		}
	}
	ast.Inspect(fn.Body, visit)
	return values
}

// goPath returns the literals a path is joined of; false when a part of it is
// not known from the file.
func goPath(expr ast.Expr, values map[string]ast.Expr, depth int) ([]string, bool) {
	if depth > pathDepth {
		return nil, false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		text, ok := helpers.StringLiteral(e)
		return []string{text}, ok
	case *ast.Ident:
		if values[e.Name] == nil {
			return nil, false
		}
		return goPath(values[e.Name], values, depth+1)
	case *ast.BinaryExpr:
		return goPaths([]ast.Expr{e.X, e.Y}, values, depth)
	case *ast.CallExpr:
		if isPackageCall(e, "runtime", "Caller") || isPackageCall(e, "os", "Getwd") {
			return nil, true // the directory of the test
		}
		for _, name := range []string{"Join", "Dir", "Abs", "Clean", "FromSlash"} {
			if isPackageCall(e, "filepath", name) || isPackageCall(e, "path", name) {
				return goPaths(e.Args, values, depth)
			}
		}
	}
	return nil, false
}

func goPaths(exprs []ast.Expr, values map[string]ast.Expr, depth int) ([]string, bool) {
	var parts []string
	for _, expr := range exprs {
		more, ok := goPath(expr, values, depth)
		if !ok {
			return nil, false
		}
		parts = append(parts, more...)
	}
	return parts, true
}

// jsPath returns the literals a path is joined of; false when a part of it is
// not known from the file.
func jsPath(f patternkit.JsFlat, start, end, depth int) ([]string, bool) {
	if depth > pathDepth {
		return nil, false
	}
	var parts []string
	code := strings.ReplaceAll(f.Code[start:end], "${", "  ") // `${__dirname}/app.ts`
	for _, id := range jsIdentifier.FindAllString(code, -1) {
		if jsPathWords[id] {
			continue
		}
		given := regexp.MustCompile(`\b(?:const|let|var)\s+`+regexp.QuoteMeta(id)+`\s*=([^;\n]+)`).FindAllStringSubmatchIndex(f.Code, -1)
		if len(given) != 1 {
			return nil, false
		}
		more, ok := jsPath(f, given[0][2], given[0][3], depth+1)
		if !ok {
			return nil, false
		}
		parts = append(parts, more...)
	}
	for _, part := range jsStringText.FindAllStringSubmatch(f.Text[start:end], -1) {
		parts = append(parts, part[1])
	}
	return parts, true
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
	return pkgSelector(call.Fun, map[string]bool{pkg: true}, name)
}
