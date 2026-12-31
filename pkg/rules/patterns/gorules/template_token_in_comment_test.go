package gorules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func templateFindings(t *testing.T, engine, page string) []string {
	t.Helper()
	return patterntest.FoundLines(NewTemplateTokenInCommentRule().AnalyzeFile(rulestest.GoFile(t, "web/page.go",
		"package web\n\nimport \""+engine+"\"\n\nconst page = `"+page+"`\n\nvar parsed = template.Must(template.New(\"\").Parse(page))\n")))
}

// The payload lands in the comment too, and a --> in it ends the comment.
func TestTemplateTokenInComment(t *testing.T) {
	body := "\n<script>{{ .DataJSON }}</script>"
	assert.Equal(t, []string{"web/page.go:5"}, templateFindings(t, "text/template", "<!-- {{ .DataJSON }} is injected below -->"+body))
	assert.Equal(t, []string{"web/page.go:6"}, templateFindings(t, "text/template", "<!-- data:\n{{- .DataJSON | js -}} -->"+body))
	for _, page := range []string{
		"<!-- the data_json payload is injected below -->" + body,
		"<!-- {{/* .DataJSON */}} -->" + body,
		"<!-- built from {{ .Version }} -->" + body,
		body + "<!-- end -->",
		"<!--[if mso]>{{ .DataJSON }}<![endif]-->" + body,
		"<!--[if mso]>{{ .DataJSON }}<![endif]--><!-- [IF IE]>{{ .DataJSON }}<![endif]-->" + body,
	} {
		assert.Empty(t, templateFindings(t, "text/template", page), page)
	}
	assert.Empty(t, templateFindings(t, "html/template\"\nimport plain \"text/template", "<!-- {{ .DataJSON }} is injected below -->"+body))
	assert.Empty(t, templateFindings(t, "html/template", "<!-- {{ .DataJSON }} is injected below -->"+body))
}
