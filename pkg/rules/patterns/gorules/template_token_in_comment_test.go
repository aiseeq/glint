package gorules

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func templateFileFindings(t *testing.T, source, page string) []string {
	t.Helper()
	root := t.TempDir()
	patterntest.WriteFiles(t, root, map[string]string{
		"go.mod":                  "module example.test/web\n\ngo 1.24\n",
		"mail/render.go":          "package mail\n\n" + source,
		"mail/pages/letter.tmpl":  page,
		"mail/pages/another.tmpl": "",
	})
	ctx, err := core.NewFileContextChecked(filepath.Join(root, "mail/pages/letter.tmpl"), root, []byte(page), core.DefaultConfig())
	require.NoError(t, err)
	return patterntest.FoundLines(NewTemplateTokenInCommentRule().AnalyzeFile(ctx))
}

func TestTemplateTokenInComment_TemplateFile(t *testing.T) {
	page := "<p>\n<!-- {{ .DataJSON }} is injected below -->\n<script>{{ .DataJSON }}</script>\n"
	embedded := "import (\n\t\"embed\"\n\t\"%\"\n)\n\n//go:embed pages/*.tmpl\nvar pages embed.FS\n\nvar parsed = template.Must(template.ParseFS(pages, \"pages/*.tmpl\"))\n"
	text := "import (\n\t_ \"embed\"\n\t\"text/template\"\n)\n\n//go:embed pages/letter.tmpl\nvar letter string\n\nvar parsed = template.Must(template.New(\"\").Parse(letter))\n"
	for _, source := range []string{
		strings.Replace(embedded, "%", "text/template", 1),
		text,
		"import \"text/template\"\n\nfunc load() (*template.Template, error) { return template.ParseFiles(\"pages/letter.tmpl\") }\n",
	} {
		assert.Equal(t, []string{"mail/pages/letter.tmpl:2"}, templateFileFindings(t, source, page), source)
		assert.Empty(t, templateFileFindings(t, source, "<!-- the payload is injected below -->\n{{ .DataJSON }}\n"), source)
	}
	for _, source := range []string{
		strings.Replace(embedded, "%", "html/template", 1),
		strings.Replace(text, "letter.tmpl", "another.tmpl", 1),
		"import \"text/template\"\n\nvar parsed = template.New(\"\")\n",
		strings.Replace(text, "\t\"text/template\"\n", "\thtml \"html/template\"\n\t\"text/template\"\n", 1),
	} {
		assert.Empty(t, templateFileFindings(t, source, page), source)
	}
}
