package gorules

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewTemplateTokenInCommentRule())
}

// TemplateTokenInCommentRule detects an HTML comment in a text/template that
// names a value of the page with its delimiters:
//
//	<!-- {{ .DataJSON }} is injected below -->
//	<script id="data" type="application/json">{{ .DataJSON }}</script>
//
// text/template does not know the comment: it writes the value there too, the
// page carries it twice, and a value with --> in it ends the comment. A token
// that stands only in the comment is meant to be there (a version, a date), and
// what <!--[if mso]> holds is markup that Outlook shows.
// html/template drops HTML comments, and {{/* */}} is a comment of its own.
// A template is a string literal of a Go file, or a file that Go code beside or
// above it gives to text/template. Other engines are not read: the file does not
// say which one it is for.
type TemplateTokenInCommentRule struct {
	*rules.BaseRule
}

// NewTemplateTokenInCommentRule creates the rule
func NewTemplateTokenInCommentRule() *TemplateTokenInCommentRule {
	return &TemplateTokenInCommentRule{BaseRule: rules.NewBaseRule(
		"template-token-in-comment",
		"patterns",
		"Detects an HTML comment of a text/template that spells a value of the page with its delimiters — the engine writes the value into the comment",
		core.SeverityLow,
	)}
}

var (
	htmlComment   = regexp.MustCompile(`(?s)<!--.*?-->`)
	markupComment = regexp.MustCompile(`(?i)^<!--\s*\[if\b`)
	templateValue = regexp.MustCompile(`\{\{-?\s*(\.[\w.]+)[^{}]*\}\}`)
)

// AnalyzeFile reports the comments of a file's templates that hold a value.
func (r *TemplateTokenInCommentRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if ctx.IsTemplate() {
		return r.templateFile(ctx)
	}
	if !patternkit.ProductionGoFile(ctx) || !patternkit.ImportsPackage(ctx.GoAST, "text/template") || patternkit.ImportsPackage(ctx.GoAST, "html/template") {
		return nil
	}
	var violations []*core.Violation
	ast.Inspect(ctx.GoAST, func(node ast.Node) bool {
		literal, ok := node.(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING || !strings.Contains(literal.Value, "<!--") {
			return true
		}
		violations = append(violations, r.comments(ctx, literal.Value, ctx.LineFor(literal))...)
		return true
	})
	return violations
}

// comments reports the values of a template that its comments spell; the
// template starts on the line.
func (r *TemplateTokenInCommentRule) comments(ctx *core.FileContext, page string, line int) []*core.Violation {
	outside := make(map[string]bool)
	for _, m := range templateValue.FindAllStringSubmatch(htmlComment.ReplaceAllStringFunc(page, withoutComment), -1) {
		outside[m[1]] = true
	}
	var violations []*core.Violation
	for _, comment := range htmlComment.FindAllStringIndex(page, -1) {
		if markupComment.MatchString(page[comment[0]:comment[1]]) {
			continue
		}
		for _, m := range templateValue.FindAllStringSubmatchIndex(page[comment[0]:comment[1]], -1) {
			name := page[comment[0]+m[2] : comment[0]+m[3]]
			if !outside[name] {
				continue
			}
			violations = patternkit.JsReport(violations, r.BaseRule, ctx, line+strings.Count(page[:comment[0]+m[0]], "\n"),
				"The comment spells "+name+" with its delimiters, and text/template writes the value there as well",
				"Name the value in words, or make it a comment of the template: {{/* ... */}}")
		}
	}
	return violations
}

// ReadsOtherFiles reports that the engine of a template file is named in Go code.
func (r *TemplateTokenInCommentRule) ReadsOtherFiles() bool { return true }

func (r *TemplateTokenInCommentRule) templateFile(ctx *core.FileContext) []*core.Violation {
	if ctx.IsTestFile() {
		return nil
	}
	violations := r.comments(ctx, string(ctx.Content), 1)
	if len(violations) == 0 || !parsedAsText(ctx.Path) {
		return nil
	}
	return violations
}

// parsedAsText reports a template file that a Go file of its directory or of one
// above it, up to the module, embeds or parses with text/template alone. Another
// file that takes it with html/template leaves the question open.
func parsedAsText(page string) bool {
	module, ok, err := core.NearestGoModule(filepath.Dir(page))
	if err != nil {
		slog.Warn("the Go module of a template is not found", "file", page, "error", err)
	}
	if !ok {
		return false
	}
	found := false
	for dir := filepath.Dir(page); ; dir = filepath.Dir(dir) {
		sources, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			slog.Warn("the Go files beside a template are not listed", "file", page, "error", err)
			return false
		}
		for _, source := range sources {
			if strings.HasSuffix(source, "_test.go") {
				continue
			}
			text, html := templateEngine(source, page)
			if html {
				return false
			}
			found = found || text
		}
		if dir == module || dir == filepath.Dir(dir) {
			return found
		}
	}
}

// templateEngine reports a Go file that takes the page, and with which engine.
func templateEngine(source, page string) (text, html bool) {
	content, err := os.ReadFile(source)
	if err != nil {
		slog.Warn("a Go file beside a template is not read", "file", source, "error", err)
		return false, false
	}
	if !bytes.Contains(content, []byte("/template\"")) {
		return false, false
	}
	file, err := parser.ParseFile(token.NewFileSet(), source, content, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		slog.Warn("a Go file beside a template is not parsed", "file", source, "error", err)
		return false, false
	}
	if !takesTemplate(file, filepath.Dir(source), page) {
		return false, false
	}
	html = patternkit.ImportsPackage(file, "html/template")
	return !html && patternkit.ImportsPackage(file, "text/template"), html
}

// takesTemplate reports a Go file that embeds the page or names it in a Parse
// call.
func takesTemplate(file *ast.File, dir, page string) bool {
	for _, group := range file.Comments {
		for _, comment := range group.List {
			patterns, ok := strings.CutPrefix(comment.Text, "//go:embed ")
			if !ok {
				continue
			}
			for pattern := range strings.FieldsSeq(patterns) {
				pattern = strings.TrimPrefix(strings.Trim(pattern, "\"`"), "all:")
				if embeds(filepath.Join(dir, pattern), page) {
					return true
				}
			}
		}
	}
	for _, call := range templateParseCalls(file) {
		first := parseCalls[helpers.CalleeName(call)]
		if len(call.Args) <= first {
			continue
		}
		files, err := matchedTemplateFiles(dir, dir, call.Args[first:])
		if err == nil && slices.Contains(files, page) {
			return true
		}
	}
	return false
}

// embeds reports a path that a go:embed pattern takes, itself or with the
// directory it is in.
func embeds(pattern, page string) bool {
	for name := page; name != filepath.Dir(name); name = filepath.Dir(name) {
		if matched, err := filepath.Match(pattern, name); err == nil && matched {
			return true
		}
	}
	return false
}

// withoutComment drops a comment and keeps the markup of a conditional one.
func withoutComment(comment string) string {
	if markupComment.MatchString(comment) {
		return comment
	}
	return ""
}
