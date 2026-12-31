package gorules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// A counter outside the list is of that list only when both are rendered
// together from the same data, and the response does not bring it.
func TestHtmxSwapTargetCounterOfTheList(t *testing.T) {
	const filter = `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}<p>{{.ID}}</p>{{end}}</div>
`
	fresh := map[string]string{
		"a number of a row":                   filter + `{{range .People}}{{.Name}}: {{.Pages}}{{end}}`,
		"a number of a row variable":          filter + `{{range $i, $p := .People}}{{$p.Pages}}{{end}}`,
		"a number of a part of a row":         filter + `{{range .People}}{{with .Visits}}{{.Pages}}{{end}}{{end}}`,
		"a fragment of a row":                 filter + `{{range .People}}{{template "person" .}}{{end}}{{define "person"}}{{template "visits" .}}{{end}}{{define "visits"}}{{.Pages}}{{end}}`,
		"a fragment inside the list":          `<select hx-get="/items" hx-target="#items"></select><div id="items">{{template "rows" .}}</div>{{define "rows"}}{{range .Rows}}{{end}}{{.Total}}{{end}}`,
		"the list in its other state":         `{{define "rows"}}<div id="items"><a hx-get="/items" hx-target="#items"></a>{{range .Rows}}{{end}}</div>{{end}}{{template "rows" .}}{{if .Weeks}}<div id="items">{{.Total}}</div>{{end}}`,
		"a page of its own":                   `{{define "page"}}` + filter + `{{end}}{{define "report"}}<b>{{.Total}}</b>{{end}}`,
		"other data":                          `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}</div>{{.Clients.Total}}`,
		"a pager of other data":               `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}</div>{{.Clients.Pager.Total}}`,
		"other data, tags of a row":           `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range $row := .Items.Rows}}{{range $row.Tags}}{{end}}{{end}}</div>{{.Clients.Total}}`,
		"other data, rows of another file":    `<select hx-get="/items" hx-target="#items"></select><div id="items">{{template "rows" .Items}}</div>{{.Clients.Total}}`,
		"other data, an icon of another file": `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}{{template "icon" .}}</div>{{.Clients.Total}}`,
		"all uploaded, the next rows":         `<button hx-get="/items?after=9" hx-target="#items" hx-swap="beforeend">More</button><ul id="items">{{range .Rows}}{{end}}</ul>{{.UploadedCount}}`,
		"other data, constant columns":        `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range columns "a" "b"}}{{end}}{{range .Items.Rows}}{{end}}</div>{{.Clients.Total}}`,
		"other data, a pager of another file": `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}{{template "pager" .Items}}</div>{{.Clients.Total}}`,
		"other data in with":                  `<select hx-get="/items" hx-target="#items"></select>{{with .Items}}<div id="items">{{range .Rows}}{{end}}</div>{{end}}{{with .Clients}}{{.Total}}{{end}}`,
		"other data of a fragment":            `{{template "items" .Items}}{{.Clients.Total}}{{define "items"}}<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}</div>{{end}}`,
		"other data through a function":       `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}</div>{{with index .Clients.Rows 0}}{{.Count}}{{end}}`,
		"an icon in the target":               `<p id="job" hx-get="/job" hx-trigger="every 2s" hx-target="#job">{{template "spinner"}}{{.State}}</p>{{.Total}}`,
		"a known fragment without a list":     `<p id="job" hx-get="/job" hx-trigger="every 2s" hx-target="#job">{{template "state" .}}</p>{{.Total}}{{define "state"}}{{.State}}{{end}}`,
		"the first load":                      `<section id="items" hx-get="/items" hx-trigger="{{if .Rows}}none{{else}}load{{end}}" hx-target="#items">{{range .Rows}}{{end}}</section>{{.Total}}`,
		"the next rows":                       `<button hx-get="/items?after=9" hx-target="#items" hx-swap="beforeend">More</button><ul id="items">{{range .Rows}}{{end}}</ul>{{.Total}}`,
		"out of band":                         filter + `<b id="total">{{.Total}}</b>{{define "answer"}}<b id="total" hx-swap-oob="true">{{.Total}}</b>{{end}}`,
		"out of band by a condition":          filter + `<b id="total"{{if .Swap}} hx-swap-oob="outerHTML"{{end}}>{{.Total}}</b>`,
		"out of band by a selector":           filter + `<b id="total">{{.Total}}</b>{{define "answer"}}<div hx-swap-oob="innerHTML:#total">{{.Total}}</div>{{end}}`,
		"the response loads the total":        `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}<i hx-get="/total" hx-trigger="load" hx-target="#total"></i></div><b id="total">{{.Total}}</b>`,
		"a fragment of it loads the total":    `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}{{template "after" .}}</div><b id="total">{{.Total}}</b>{{define "after"}}<i hx-get="/total" hx-trigger="load" hx-target="#total"></i>{{end}}`,
		"the counter is in a comment":         filter + `{{/* {{.Total}} */}}<!-- {{.Total}} -->`,
		"a block of the file without a list":  `<p id="job" hx-get="/job" hx-trigger="every 2s" hx-target="#job">{{block "state" .}}{{.State}}{{end}}</p>{{.Total}}`,
		"the empty state of a list of people": filter + `{{range .People}}{{else}}no one{{end}}`,
	}
	for name, text := range fresh {
		t.Run("fresh/"+name, func(t *testing.T) {
			assert.Empty(t, patterntest.FoundLines(NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(rulestest.TextFile(t, "web/templates/items.html", text))))
		})
	}

	stale := map[string]string{
		"the total of the page in a range":       filter + `{{range .People}}{{.Name}} of {{$.Total}}{{end}}`,
		"a variable of the page in a range":      `{{$v := .Data}}` + filter + `{{range .People}}{{$v.Total}}{{end}}`,
		"with of the page in a range":            filter + `{{range .People}}{{with $.Pager}}{{.Total}}{{end}}{{end}}`,
		"the empty state of a range":             filter + `{{range .People}}{{else}}{{.Total}}{{end}}`,
		"after the range":                        filter + `{{range .People}}{{end}}{{.Total}}`,
		"a fragment of a row and of the page":    filter + `{{range .People}}{{template "sum" .}}{{end}}{{template "sum" .}}{{define "sum"}}{{.Total}}{{end}}`,
		"a fragment of the page in a range":      filter + `{{range .People}}{{template "sum" $}}{{end}}{{define "sum"}}{{.Total}}{{end}}`,
		"a fragment beside the list":             `{{define "page"}}` + filter + `{{template "sum" .}}{{end}}{{define "sum"}}{{.Total}}{{end}}`,
		"a fragment inside and outside":          `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}{{template "sum" .}}</div>{{template "sum" .}}{{define "sum"}}{{.Total}}{{end}}`,
		"a list in a fragment":                   `<select hx-get="/items" hx-target="#items"></select><div id="items">{{template "rows" .}}</div>{{.Total}}{{define "rows"}}{{template "row" .}}{{end}}{{define "row"}}{{range .Rows}}{{end}}{{end}}`,
		"a fragment of another file":             `<select hx-get="/items" hx-target="#items"></select><div id="items">{{template "rows" .}}</div>{{.Total}}`,
		"a pager of the same data":               `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}</div>{{.Items.Pager.Total}}`,
		"the same data of a fragment":            `{{template "items" .Items}}{{.Items.Total}}{{define "items"}}<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}</div>{{end}}`,
		"a poll and a page of its own":           `{{define "items"}}<div id="items" hx-get="/items" hx-trigger="every 5s" hx-target="#items">{{range .Rows}}{{end}}</div>{{end}}{{define "stats"}}{{.Total}}{{end}}`,
		"a poll through load":                    `<div id="items" hx-get="/items" hx-trigger="load delay:5s" hx-target="#items">{{range .Rows}}{{end}}</div>{{.Total}}`,
		"the next page of the next rows":         `<button hx-get="/items?page={{.NextPage}}" hx-target="#items" hx-swap="beforeend">More</button><ul id="items">{{range .Rows}}{{end}}</ul>`,
		"rows added by a poll":                   `<i hx-get="/items" hx-trigger="every 5s" hx-target="#items" hx-swap="afterbegin"></i><ul id="items">{{range .Rows}}{{end}}</ul>{{.Total}}`,
		"out of band adds to it":                 filter + `<b id="total">{{.Total}}</b>{{define "answer"}}<b id="total" hx-swap-oob="beforeend">{{.Total}}</b>{{end}}`,
		"another element out of band":            filter + `<b id="total">{{.Total}}</b>{{define "answer"}}<b id="notice" hx-swap-oob="true"></b>{{end}}`,
		"the response loads another element":     `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}<i hx-get="/total" hx-trigger="load" hx-target="#sum"></i></div><b id="total">{{.Total}}</b><b id="sum"></b>`,
		"the response loads it after a failure":  `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}{{if .Failed}}<i hx-get="/total" hx-trigger="load" hx-target="#total"></i>{{end}}</div><b id="total">{{.Total}}</b>`,
		"rows after the columns":                 `<select hx-get="/items" hx-target="#items"></select><table id="items">{{range .Table.Columns}}{{end}}{{range .Items.Rows}}{{end}}</table>{{.Items.Total}}`,
		"rows of a fragment after the columns":   `<select hx-get="/items" hx-target="#items"></select><table id="items">{{range .Table.Columns}}{{end}}{{template "rows" .Items}}</table>{{.Items.Total}}{{define "rows"}}{{range .Rows}}{{end}}{{end}}`,
		"rows of another file after the columns": `<select hx-get="/items" hx-target="#items"></select><table id="items">{{range .Table.Columns}}{{end}}{{template "rows" .Items}}</table>{{.Items.Total}}`,
		"another file without data, then with":   `<select hx-get="/items" hx-target="#items"></select><div id="items">{{template "rows"}}{{template "rows" .}}</div>{{.Total}}`,
		"the shown rows of the next rows":        `<button hx-get="/items?after=9" hx-target="#items" hx-swap="beforeend">More</button><ul id="items">{{range .Rows}}{{end}}</ul>{{.ShownCount}} of {{.Total}}`,
		"a pager beside the data":                `<select hx-get="/items" hx-target="#items"></select><div id="items">{{range .Items.Rows}}{{end}}</div>{{.Pager.TotalPages}}`,
		"two fragments of other files":           `<select hx-get="/items" hx-target="#items"></select><div id="items">{{template "badge" .Filter.State}}{{template "rows" .}}</div>{{.Items.Total}}`,
		"the page loads it once":                 filter + `<i hx-get="/total" hx-trigger="load" hx-target="#total"></i><b id="total">{{.Total}}</b>`,
	}
	for name, text := range stale {
		t.Run("stale/"+name, func(t *testing.T) {
			assert.Len(t, patterntest.FoundLines(NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(rulestest.TextFile(t, "web/templates/items.html", text))), 1)
		})
	}

	// A comment of several lines does not move the finding.
	assert.Equal(t, []string{"web/templates/items.html:3"}, patterntest.FoundLines(NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(
		rulestest.TextFile(t, "web/templates/items.html", "{{/* the list\n and its total */}}\n"+filter+"{{.Total}}"))))
}

// Fragments that call the next one several times have a path for every
// combination of calls: the rule reads each fragment once.
func TestHtmxSwapTargetNestedFragments(t *testing.T) {
	const levels = 60
	page := func(first, call, last string) string {
		var text strings.Builder
		text.WriteString(first)
		for level := range levels {
			next := fmt.Sprintf(call, level+1)
			fmt.Fprintf(&text, `{{define "f%d"}}%s%s{{end}}`, level, next, next)
		}
		return text.String() + fmt.Sprintf(`{{define "f%d"}}%s{{end}}`, levels, last)
	}
	const request = `<select hx-get="/items" hx-target="#items"></select>`
	for name, text := range map[string]string{
		"no list":    page(request+`<div id="items">{{template "f0" .}}</div>{{.Total}}`, `{{template "f%d" .}}`, `{{.State}}`),
		"a list":     page(request+`<div id="items">{{template "f0" .}}</div>{{.Total}}`, `{{template "f%d" .}}`, `{{range .Rows}}{{end}}`),
		"a counter":  page(request+`<div id="items">{{range .Rows}}{{end}}</div>{{template "f0" .}}`, `{{template "f%d" .}}`, `{{.Total}}`),
		"of a row":   page(request+`<div id="items">{{range .Rows}}{{end}}</div>{{range .People}}{{template "f0" .}}{{end}}`, `{{template "f%d" .}}`, `{{.Total}}`),
		"a response": page(request+`<div id="items">{{range .Rows}}{{end}}</div>{{template "f0" .}}<b id="total">{{.Total}}</b>`, `{{template "f%d" .}}`, `<i hx-get="/total" hx-trigger="load" hx-target="#total"></i>`),
	} {
		t.Run(name, func(t *testing.T) {
			found := patterntest.FoundLines(NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(rulestest.TextFile(t, "web/templates/items.html", text)))
			assert.Len(t, found, map[string]int{"a list": 1, "a counter": 1, "a response": 1}[name])
		})
	}
}
