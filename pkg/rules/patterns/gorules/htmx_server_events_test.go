package gorules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"

	"os"
	"path/filepath"
)

// The server tells the page that the list has come, and the total follows.
func TestHtmxSwapTargetServerEvent(t *testing.T) {
	const page = `<div id="items" hx-get="/items" hx-trigger="every 5s, items-changed from:body" hx-target="#items">{{range .Rows}}{{end}}</div>
<b hx-get="/total" hx-trigger="items-changed from:body, items-listed from:body">{{.Total}}</b>`
	found := func(page, handler, file string) []string {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "web", "templates"), 0o700))
		path := filepath.Join(root, "web", "templates", "items.html")
		require.NoError(t, os.WriteFile(path, []byte(page), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "web", file), []byte("package web\n\nconst listed = \"items-listed\"\n\nfunc list(w http.ResponseWriter, rows []row) {\n"+handler+"\n}\n"), 0o600))
		return patterntest.FoundLines(NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(core.NewFileContext(path, root, []byte(page), nil)))
	}
	for _, handler := range []string{
		`w.Header().Set("HX-Trigger", listed)`,
		`w.Header().Set("HX-Trigger", "notice, items-listed")`,
		"w.Header().Add(\"HX-Trigger-After-Swap\", `{\"items-listed\": {\"rows\": 3}}`)",
		`send(func() { w.Header().Set("HX-Trigger", listed) })`,
	} {
		assert.Empty(t, found(page, handler, "items.go"), handler)
	}
	stale := []string{"web/templates/items.html:1"}
	for _, handler := range []string{
		``,
		`if len(rows) > 0 { w.Header().Set("HX-Trigger", listed) }`,
		`w.Header().Set("HX-Trigger", "items-changed")`,
		`w.Header().Set("HX-Trigger", other)`,
		`w.Header().Set("HX-Retarget", listed)`,
		`w.Header().Get("HX-Trigger")`,
	} {
		assert.Equal(t, stale, found(page, handler, "items.go"), handler)
	}
	assert.Equal(t, stale, found(page, `w.Header().Set("HX-Trigger", listed)`, "items_test.go"))
	// Another handler raises an event that reloads the list too.
	for _, reload := range []string{
		`{{define "list"}}` + page[:strings.Index(page, "\n")] + `{{end}}<main id="all">{{template "list" .}}</main><i hx-get="/" hx-trigger="items-listed from:body" hx-target="#all"></i>`,
		`{{define "list"}}` + page[:strings.Index(page, "\n")] + `{{end}}{{with blockAt "list" "items-listed from:body"}}<main hx-get="{{.URL}}" hx-trigger="{{.Trigger}}"></main>{{end}}`,
	} {
		assert.Equal(t, stale, found(reload+page[strings.Index(page, "\n"):], `w.Header().Set("HX-Trigger", listed)`, "items.go"), reload)
	}
	assert.Equal(t, stale, found(page, `w.Header().Set("HX-Trigger", listed) }}`, "items.go"), "code that does not parse")
	assert.Equal(t, stale, found(strings.Replace(page, "items-listed from:body", "items-listed", 1), `w.Header().Set("HX-Trigger", listed)`, "items.go"))
}
