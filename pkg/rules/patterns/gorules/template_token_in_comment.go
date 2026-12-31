package gorules

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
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
	if !patternkit.ProductionGoFile(ctx) || !patternkit.ImportsPackage(ctx.GoAST, "text/template") || patternkit.ImportsPackage(ctx.GoAST, "html/template") {
		return nil
	}
	var violations []*core.Violation
	ast.Inspect(ctx.GoAST, func(node ast.Node) bool {
		literal, ok := node.(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING || !strings.Contains(literal.Value, "<!--") {
			return true
		}
		outside := make(map[string]bool)
		for _, m := range templateValue.FindAllStringSubmatch(htmlComment.ReplaceAllStringFunc(literal.Value, withoutComment), -1) {
			outside[m[1]] = true
		}
		for _, comment := range htmlComment.FindAllStringIndex(literal.Value, -1) {
			if markupComment.MatchString(literal.Value[comment[0]:comment[1]]) {
				continue
			}
			for _, m := range templateValue.FindAllStringSubmatchIndex(literal.Value[comment[0]:comment[1]], -1) {
				name := literal.Value[comment[0]+m[2] : comment[0]+m[3]]
				if !outside[name] {
					continue
				}
				line := ctx.LineFor(literal) + strings.Count(literal.Value[:comment[0]+m[0]], "\n")
				violations = patternkit.JsReport(violations, r.BaseRule, ctx, line,
					"The comment spells "+name+" with its delimiters, and text/template writes the value there as well",
					"Name the value in words, or make it a comment of the template: {{/* ... */}}")
			}
		}
		return true
	})
	return violations
}

// withoutComment drops a comment and keeps the markup of a conditional one.
func withoutComment(comment string) string {
	if markupComment.MatchString(comment) {
		return comment
	}
	return ""
}
