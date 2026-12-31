package gorules

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// The total outside the swapped list is fresh when a request of its own
// reloads it on the same events; any other total stays stale.
func TestHtmxSwapTargetTotalReloadsItself(t *testing.T) {
	const list = `<section id="items"><div hx-get="/stock/items" hx-trigger="stock-changed from:body" hx-target="#items" hx-swap="outerHTML"></div>{{range .Rows}}<p>{{.ID}}</p>{{end}}</section>
`
	const listByFunc = `{{define "journal"}}<section id="items"><div hx-get="/stock/items" hx-trigger="block-retry, {{events}}" hx-target="#items"></div>{{range .Rows}}<p>{{.ID}}</p>{{end}}</section>{{end}}
`
	const place = `{{define "place"}}<section id="{{.ID}}" hx-get="{{.URL}}" hx-trigger="{{.Trigger}}"></section>{{end}}
`
	const summary = `{{define "summary"}}{{if .Shown}}<p>{{.TotalOnHand}}</p>{{end}}{{end}}
`
	fresh := map[string]string{
		"same event":                            list + `<div id="summary" hx-get="/stock/summary" hx-trigger="stock-changed from:body" hx-swap="outerHTML">{{.TotalOnHand}}</div>`,
		"more events, a delay":                  list + `<div hx-get="/stock/summary" hx-trigger="load, every 60s, stock-changed from:body delay:200ms"><b>{{.TotalOnHand}}</b></div>`,
		"reloads a part of itself":              list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body" hx-target="#sum"><b id="sum">{{.TotalOnHand}}</b></div>`,
		"events of a template function":         listByFunc + `<div hx-get="/stock/summary" hx-trigger="load, {{ events }}">{{.TotalOnHand}}</div>`,
		"the loader stands after the total":     list + `<section id="summary"><b>{{.TotalOnHand}}</b><div hx-get="/stock/summary" hx-trigger="stock-changed from:body" hx-target="#summary"></div></section>`,
		"a fragment rendered inside the loader": list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{template "summary" .}}</div>` + summary,
		"a place with spaces in its trigger":    `{{template "place" (blockAt "summary" events)}}` + listByFunc + summary + `{{define "place"}}<section hx-get="{{.URL}}" hx-trigger="{{- .Trigger -}}"></section>{{end}}`,
		"a place with its own events":           `{{template "place" (blockAt "summary")}}` + list + summary + `{{define "place"}}<section hx-get="{{.URL}}" hx-trigger="load, stock-changed from:body"></section>{{end}}`,
		"the list loads itself first":           `<section id="items"><div hx-get="/stock/items" hx-trigger="load, stock-changed from:body" hx-target="#items"></div>{{range .Rows}}{{end}}</section><div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div>`,
		"a fragment loaded into a place": `{{template "place" (blockAt "summary" events)}}
` + listByFunc + place + summary,
		"a place in with": `{{with blockAt "summary" "load, stock-changed from:body"}}<section hx-get="{{.URL}}" hx-trigger="{{.Trigger}}"></section>{{end}}` + list + summary,
		"a fragment, events as text": `{{template "place" (blockAt "summary" "load, stock-changed from:body")}}
` + list + place + summary,
	}
	for name, text := range fresh {
		t.Run("fresh/"+name, func(t *testing.T) {
			assert.Empty(t, NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(rulestest.TextFile(t, "web/templates/stock.html", text)))
		})
	}

	stale := map[string]string{
		"no trigger":                               list + `<div hx-get="/stock/summary">{{.TotalOnHand}}</div>`,
		"no request":                               list + `<div hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div>`,
		"another event":                            list + `<div hx-get="/stock/summary" hx-trigger="price-changed from:body">{{.TotalOnHand}}</div>`,
		"the event of another element":             list + `<div hx-get="/stock/summary" hx-trigger="stock-changed">{{.TotalOnHand}}</div>`,
		"only the first time":                      list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body once">{{.TotalOnHand}}</div>`,
		"reloads another element":                  list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body" hx-target="#sum">{{.TotalOnHand}}<b id="sum"></b></div>`,
		"inherits another target":                  list + `<div hx-target="#sum"><div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div><b id="sum"></b></div>`,
		"swaps nothing":                            list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body" hx-swap="none">{{.TotalOnHand}}</div>`,
		"an element without content":               list + `<input hx-get="/stock/summary" hx-trigger="stock-changed from:body"><p>{{.TotalOnHand}}</p>`,
		"the total is an attribute of the element": list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body" data-total="{{.TotalOnHand}}">x</div>`,
		"the element ends in another branch":       list + `<main>{{if .Live}}<div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{else}}<div>{{end}}x</div><p>{{.TotalOnHand}}</p></main>`,
		"an element inside opens in two branches":  `<div>` + list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{if .Bad}}<div class="bad">{{else}}<div class="good">{{end}}state</div></div><p>{{.TotalOnHand}}</p></div>`,
		"the element is in a comment":              list + `<!-- <div hx-get="/stock/summary" hx-trigger="stock-changed from:body"> --><p>{{.TotalOnHand}}</p></div>`,
		"the element is in a template comment":     list + `{{/* <div hx-get="/stock/summary" hx-trigger="stock-changed from:body"> */}}<p>{{.TotalOnHand}}</p></div>`,
		"the element has no closing tag":           list + `<ul><li hx-get="/stock/summary" hx-trigger="stock-changed from:body">a<li>{{.TotalOnHand}}</ul>`,
		"a throttled reload":                       list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body throttle:60s">{{.TotalOnHand}}</div>`,
		"a reload that drops queued events":        list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body queue:none">{{.TotalOnHand}}</div>`,
		"the target is not inherited":              list + `<div hx-target="this" hx-disinherit="hx-target"><i hx-get="/stock/summary" hx-trigger="stock-changed from:body"></i>{{.TotalOnHand}}</div>`,
		"a place that swaps nothing":               `{{template "place" (blockAt "summary" events)}}` + listByFunc + summary + `{{define "place"}}<section hx-get="{{.URL}}" hx-trigger="{{.Trigger}}" hx-swap="none"></section>{{end}}`,
		"one of two places without events":         `{{template "place" (blockAt "summary" events)}}{{template "place" (blockAt "summary" "")}}` + listByFunc + place + summary,
		"a place for another fragment":             `{{template "place" (blockAt "chart" "summary" events)}}` + listByFunc + place + summary,
		"the list polls through load":              `<section id="items"><div hx-get="/stock/items" hx-trigger="load delay:5s, stock-changed from:body" hx-target="#items"></div>{{range .Rows}}{{end}}</section><div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div>`,
		"a click on a retry button":                `<section id="items"><div hx-get="/stock/items" hx-trigger="click from:#retry, stock-changed from:body" hx-target="#items"></div>{{range .Rows}}{{end}}</section><div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div>`,
		"the closest form of each":                 `<section id="items"><div hx-get="/stock/items" hx-trigger="change from:(closest form)" hx-target="#items"></div>{{range .Rows}}{{end}}</section><div hx-get="/stock/summary" hx-trigger="change from:(closest form)">{{.TotalOnHand}}</div>`,
		"another dot":                              `{{with .A}}<section id="items"><div hx-get="/stock/items" hx-trigger="{{.Event}} from:body" hx-target="#items"></div>{{range .Rows}}{{end}}</section>{{end}}{{with .B}}<div hx-get="/stock/summary" hx-trigger="{{.Event}} from:body">{{.TotalOnHand}}</div>{{end}}`,
		"a second total":                           list + `<div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div><p>{{.TotalPages}}</p>`,
		"one of two events": `<section id="items"><div hx-get="/stock/items" hx-trigger="stock-changed from:body, search from:#filter" hx-target="#items"></div>{{range .Rows}}{{end}}</section>
<div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div>`,
		"own events of the same name": `<section><select hx-get="/stock/items" hx-trigger="change" hx-target="#items"></select><div id="items">{{range .Rows}}{{end}}</div></section>
<div hx-get="/stock/summary" hx-trigger="change">{{.TotalOnHand}}</div>`,
		"a fragment rendered in place": `{{template "place" (blockAt "summary" events)}}{{template "summary" .}}
` + listByFunc + place + summary,
		"a place in with on other events": `{{with blockAt "summary" "price-changed from:body"}}<section hx-get="{{.URL}}" hx-trigger="{{.Trigger}}"></section>{{end}}` + list + summary,
		"a place after with":              `{{with blockAt "summary" "stock-changed from:body"}}{{end}}<section hx-get="{{.URL}}" hx-trigger="stock-changed from:body"></section>` + list + summary,
		"a fragment on other events": `{{template "place" (blockAt "summary" "price-changed from:body")}}
` + listByFunc + place + summary,
		"a fragment nobody loads": listByFunc + place + summary,
		"a place that reloads on its own": `{{template "place" (blockAt "summary" events)}}
` + listByFunc + summary + `{{define "place"}}<section hx-get="{{.URL}}" hx-trigger="load"></section>{{end}}`,
	}
	for name, text := range stale {
		t.Run("stale/"+name, func(t *testing.T) {
			assert.Len(t, patterntest.FoundLines(NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(rulestest.TextFile(t, "web/templates/stock.html", text))), 1)
		})
	}
}

// Each of many totals looks for its own request: the elements are read once.
func TestHtmxSwapTargetManySelfReloadingTotals(t *testing.T) {
	text := `<section id="items"><div hx-get="/stock/items" hx-trigger="stock-changed from:body" hx-target="#items"></div>{{range .Rows}}{{end}}</section>` +
		strings.Repeat(`<div hx-get="/stock/summary" hx-trigger="stock-changed from:body">{{.TotalOnHand}}</div>
`, 2000)
	start := time.Now()
	assert.Empty(t, NewHtmxSwapTargetExcludesDependentFragmentRule().AnalyzeFile(rulestest.TextFile(t, "web/templates/stock.html", text)))
	assert.Less(t, time.Since(start), 5*time.Second)
}
