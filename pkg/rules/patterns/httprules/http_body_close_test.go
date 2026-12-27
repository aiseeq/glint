package httprules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPBodyCloseRule_Metadata(t *testing.T) {
	rule := NewHTTPBodyCloseRule()

	assert.Equal(t, "http-body-close", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityHigh, rule.DefaultSeverity())
}

func TestHTTPBodyCloseRule_Detection(t *testing.T) {
	rule := NewHTTPBodyCloseRule()

	tests := []struct {
		name        string
		code        string
		expectMatch bool
	}{
		{
			name: "http.Get without close",
			code: `package main

import "net/http"

func example() {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return
	}
	_ = resp
}
`,
			expectMatch: true,
		},
		{
			name: "http.Get with defer close",
			code: `package main

import "net/http"

func example() {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return
	}
	defer resp.Body.Close()
}
`,
			expectMatch: false,
		},
		{
			name: "aliased http.Get without close",
			code: `package main

import nethttp "net/http"

func example() {
	resp, err := nethttp.Get("http://example.com")
	if err != nil {
		return
	}
	_ = resp
}
`,
			expectMatch: true,
		},
		{
			name: "http.Get with close",
			code: `package main

import "net/http"

func example() {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return
	}
	resp.Body.Close()
}
`,
			expectMatch: false,
		},
		{
			name: "client.Do without close",
			code: `package main

import "net/http"

func example(client *http.Client, req *http.Request) {
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_ = resp
}
`,
			expectMatch: true,
		},
		{
			name: "aliased http client Do without close",
			code: `package main

import nethttp "net/http"

func example(client *nethttp.Client, req *nethttp.Request) {
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_ = resp
}
`,
			expectMatch: true,
		},
		{
			name: "arbitrary Do without close is not HTTP",
			code: `package main

import "net/http"

type executor struct{}
type result struct{}

func (executor) Do() (*result, error) { return nil, nil }

func example(worker executor) {
	_ = http.MethodGet
	resp, err := worker.Do()
	if err != nil {
		return
	}
	_ = resp
}
`,
			expectMatch: false,
		},
		{
			name: "custom Do with HTTP request is not HTTP client",
			code: `package main

import (
	"io"
	"net/http"
)

type customResult struct { Body io.Reader }
type worker struct{}

func (worker) Do(req *http.Request) (*customResult, error) { return nil, nil }

func example(w worker, req *http.Request) {
	resp, err := w.Do(req)
	if err != nil {
		return
	}
	_ = resp
}
`,
			expectMatch: false,
		},
		{
			name: "break skips unreachable response assignment",
			code: `package main

import "net/http"

func example() {
	for {
		break
		resp, _ := http.Get("http://example.com")
		_ = resp
	}
}
`,
			expectMatch: false,
		},
		{
			name: "break skips unreachable close",
			code: `package main

import "net/http"

func example() {
	for {
		resp, _ := http.Get("http://example.com")
		break
		resp.Body.Close()
	}
}
`,
			expectMatch: true,
		},
		{
			name: "continue skips unreachable response assignment",
			code: `package main

import "net/http"

func example() {
	for i := 0; i < 1; i++ {
		continue
		resp, _ := http.Get("http://example.com")
		_ = resp
	}
}
`,
			expectMatch: false,
		},
		{
			name: "continue skips unreachable close",
			code: `package main

import "net/http"

func example() {
	for i := 0; i < 1; i++ {
		resp, _ := http.Get("http://example.com")
		continue
		resp.Body.Close()
	}
}
`,
			expectMatch: true,
		},
		{
			name: "panic skips unreachable response assignment",
			code: `package main

import "net/http"

func example() {
	panic("stop")
	resp, _ := http.Get("http://example.com")
	_ = resp
}
`,
			expectMatch: false,
		},
		{
			name: "panic skips unreachable close",
			code: `package main

import "net/http"

func example() {
	resp, _ := http.Get("http://example.com")
	panic("stop")
	resp.Body.Close()
}
`,
			expectMatch: true,
		},
		{
			name: "response returned to caller",
			code: `package main

import "net/http"

func example() (*http.Response, error) {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return nil, err
	}
	return resp, nil
}
`,
			expectMatch: false, // ответственность за Close переходит вызывающему
		},
		{
			name: "close delegated to helper",
			code: `package main

import "net/http"

func drainAndClose(resp *http.Response) {
	resp.Body.Close()
}

func example() {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return
	}
	defer drainAndClose(resp)
}
`,
			expectMatch: false, // resp передан в вызов — закрытие в хелпере
		},
		{
			name: "response ignored",
			code: `package main

import "net/http"

func example() {
	_, err := http.Get("http://example.com")
	if err != nil {
		return
	}
}
`,
			expectMatch: false, // Ignored with _
		},
	}

	sources := map[string]map[string]string{}
	for _, tt := range tests {
		sources[tt.name] = map[string]string{"service.go": tt.code}
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := rulestest.RunRuleOnCases(t, rule, nil, sources)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations := found[tt.name]
			if tt.expectMatch {
				require.NotEmpty(t, violations, "Expected violation for: %s", tt.name)
				assert.Equal(t, "http_body_leak", violations[0].Context["pattern"])
			} else {
				assert.Empty(t, violations, "Expected no violations for: %s", tt.name)
			}
		})
	}
}

func TestHTTPBodyCloseRule_ClientsKnownByType(t *testing.T) {
	code := `package main

import (
	nethttp "net/http"
)

type worker struct{}
type result struct{}

func (worker) Do() (*result, error) { return nil, nil }

func (w worker) example(client *nethttp.Client, req *nethttp.Request) {
	httpResp, httpErr := client.Do(req)
	if httpErr != nil {
		return
	}
	_ = httpResp

	var declaredClient *nethttp.Client = nethttp.DefaultClient
	declaredResp, declaredErr := declaredClient.Get("http://example.com")
	if declaredErr != nil {
		return
	}
	_ = declaredResp

	assignedClient := &nethttp.Client{}
	assignedResp, assignedErr := assignedClient.Do(req)
	if assignedErr != nil {
		return
	}
	_ = assignedResp

	workerResp, workerErr := w.Do()
	if workerErr != nil {
		return
	}
	_ = workerResp
}
`
	violations := rulestest.RunRuleOnFiles(t, NewHTTPBodyCloseRule(), map[string]string{"service.go": code})
	require.Len(t, violations, 3)
	variables := make([]string, 0, len(violations))
	for _, violation := range violations {
		variable, ok := violation.Context["variable"].(string)
		require.True(t, ok)
		variables = append(variables, variable)
	}
	assert.ElementsMatch(t, []string{"httpResp", "declaredResp", "assignedResp"}, variables)
}

// Repro: a client kept in a struct field and a response taken inside a handler
// closure were both invisible — only function declarations were walked, and a
// field was not recognized as an *http.Client.
func TestHTTPBodyCloseRule_FieldClientAndClosures(t *testing.T) {
	code := `package payprov

import (
	"database/sql"
	"io"
	"net/http"
)

type API struct {
	client *http.Client
	db     *sql.DB
}

func (a *API) Fetch(u string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	fieldResp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(fieldResp.Body)
	return b, err
}

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		closureResp, err := http.Get("http://example.com")
		if err != nil {
			return
		}
		_, _ = io.ReadAll(closureResp.Body)
	})
}

func (a *API) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		closedResp, err := a.client.Get("http://example.com")
		if err != nil {
			return
		}
		defer closedResp.Body.Close()
	}
}
`
	violations := rulestest.RunRuleOnFiles(t, NewHTTPBodyCloseRule(), map[string]string{"api.go": code})
	variables := make([]string, 0, len(violations))
	for _, violation := range violations {
		variable, ok := violation.Context["variable"].(string)
		require.True(t, ok)
		variables = append(variables, variable)
	}
	assert.ElementsMatch(t, []string{"fieldResp", "closureResp"}, variables)
}

// A response handed to a helper of the same file is released only when the
// helper closes it: the leak is one call away otherwise. The same rule as for
// SQL rows.
func TestHTTPBodyCloseRule_SameFileHelperMustClose(t *testing.T) {
	code := `package payprov

import (
	"io"
	"net/http"
)

func consume(resp *http.Response) ([]byte, error) {
	return io.ReadAll(resp.Body)
}

func closeBody(body io.Closer) { _ = body.Close() }

func leaks() ([]byte, error) {
	leakedResp, err := http.Get("http://example.com")
	if err != nil {
		return nil, err
	}
	b, err := consume(leakedResp)
	return b, err
}

func closes() error {
	resp, err := http.Get("http://example.com")
	if err != nil {
		return err
	}
	defer closeBody(resp.Body)
	return nil
}
`
	violations := rulestest.RunRuleOnFiles(t, NewHTTPBodyCloseRule(), map[string]string{"api.go": code})
	require.Len(t, violations, 1)
	assert.Equal(t, "leakedResp", violations[0].Context["variable"])
}

// A client helper that reads the body, closes it and hands back the response
// for its status and headers leaves nothing for the caller to close. A helper
// that returns the response unread still does.
func TestHTTPBodyCloseRule_HelperThatClosesTheBody(t *testing.T) {
	files := map[string]string{
		"client.go": `package payprov

import (
	"io"
	"net/http"
)

type Client struct{ http *http.Client }

func (c *Client) do(req *http.Request) (*http.Response, []byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	return resp, raw, nil
}

func (c *Client) send(req *http.Request) (*http.Response, error) {
	return c.http.Do(req)
}
`,
		"status.go": `package payprov

import "net/http"

func (c *Client) Status(req *http.Request) (string, error) {
	resp, raw, err := c.do(req)
	if err != nil {
		return "", err
	}
	return resp.Header.Get("X-Request-Id") + string(raw), nil
}

func (c *Client) Ping(req *http.Request) (int, error) {
	openResp, err := c.send(req)
	if err != nil {
		return 0, err
	}
	return openResp.StatusCode, nil
}
`,
	}
	violations := rulestest.RunRuleOnFiles(t, NewHTTPBodyCloseRule(), files)
	require.Len(t, violations, 1)
	assert.Equal(t, "openResp", violations[0].Context["variable"])
}

// A resource put into a field belongs to the owner of the field when Close of
// the owner closes it.
func TestHTTPBodyCloseRule_OwnerStruct(t *testing.T) {
	const head = `package sample

import (
	"io"
	"net/http"
)

var _ io.Closer

`
	handed := map[string]string{
		"returned owner that closes it": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"owner without field names": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{resp.Body}, nil
}
`,
		"owner in a variable": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	r := &reader{f: resp.Body}
	return r, nil
}
`,
		"owner in a declared variable": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	var r = &reader{f: resp.Body}
	return r, nil
}
`,
		"owner in a named result": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (r *reader, err error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	r = &reader{f: resp.Body}
	return
}
`,
		"owner closed here": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	r := &reader{f: resp.Body}
	defer r.Close()
	return nil, nil
}
`,
		"owner passed to a function that closes it": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func finish(c io.Closer) { _ = c.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	finish(&reader{f: resp.Body})
	return nil, nil
}
`,
		"owner of an owner": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
type outer struct { in *reader }
func (o outer) Close() error { return o.in.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return outer{in: &reader{f: resp.Body}}, nil
}
`,
		"closed through a variable": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { f := r.f; r.f = nil; return f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"closed by another method": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.stop() }
func (r *reader) stop() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"closed by a function": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { finish(r.f); return nil }
func finish(f io.ReadCloser) { _ = f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"generic owner": `type reader[T any] struct { last T; f io.ReadCloser }
func (r *reader[T]) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader[int]{f: resp.Body}, nil
}
`,
		"body closed through a variable": `func open() error {
	resp, err := http.Get("http://example.com")
	if err != nil { return err }
	body := resp.Body
	return body.Close()
}
`,
		"response by another name": `func open() error {
	resp, err := http.Get("http://example.com")
	if err != nil { return err }
	same := resp
	return same.Body.Close()
}
`,
		"owners one in another": `type reader struct{ io.ReadCloser }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	a := &reader{resp.Body}
	b := &reader{a}
	c := &reader{b}
	d := &reader{c}
	return d, nil
}
`,
		"response in a field": `type reader struct { resp *http.Response }
func (r *reader) Close() error { return r.resp.Body.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{resp: resp}, nil
}
`,
		"embedded body": `type reader struct { io.Reader; io.Closer }
func open() (io.ReadCloser, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{io.LimitReader(resp.Body, 9), resp.Body}, nil
}
`,
		"closed after a type assertion": `type reader struct { f io.Reader }
func (r *reader) Close() error { if c, ok := r.f.(io.Closer); ok { return c.Close() }; return nil }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
	}
	leaked := map[string]string{
		"owner without Close": `type reader struct { f io.ReadCloser }
func open() (*reader, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"Close that leaves the field open": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return nil }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"Close of another field": `type reader struct { f, g io.ReadCloser }
func (r *reader) Close() error { return r.g.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"methods that call each other": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.stop() }
func (r *reader) stop() error { return r.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"owner that goes nowhere": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	_ = &reader{f: resp.Body}
	return nil, nil
}
`,
		"owner in a variable that goes nowhere": `type reader struct { f io.ReadCloser }
func (r *reader) Close() error { return r.f.Close() }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	r := &reader{f: resp.Body}
	_ = r
	return nil, nil
}
`,
		"list of what nobody closes": `type reader struct { f io.ReadCloser }
func open() ([]any, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return []any{resp.Body}, nil
}
`,
		"generic owner that leaves the field open": `type reader[T any] struct { last T; f io.ReadCloser }
func (r *reader[T]) Close() error { return nil }
func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader[int]{f: resp.Body}, nil
}
`,
		"embedded beside the closer": `type reader struct { io.Reader; io.Closer }
func open() (io.ReadCloser, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{resp.Body, io.NopCloser(nil)}, nil
}
`,
	}
	cases := make(map[string]map[string]string)
	for _, group := range []map[string]string{handed, leaked} {
		for name, code := range group {
			cases[name] = map[string]string{"sample.go": head + code}
		}
	}
	cases["owner declared in another file"] = map[string]string{
		"sample.go": head + `func open() (io.Closer, error) {
	resp, err := http.Get("http://example.com")
	if err != nil { return nil, err }
	return &reader{f: resp.Body}, nil
}
`,
		"reader.go": `package sample

import "io"

type reader struct{ f io.ReadCloser }

func (r *reader) Close() error { return r.f.Close() }
`,
	}
	found := rulestest.RunRuleOnCases(t, NewHTTPBodyCloseRule(), nil, cases)
	for name := range cases {
		_, leaks := leaked[name]
		assert.Len(t, found[name], map[bool]int{true: 1}[leaks], name)
	}
}

// The fields that lead to the resource are followed from the value that is
// handed on, through its Close, to the call that closes it.
func TestHTTPBodyCloseRule_OwnerFields(t *testing.T) {
	const head = `package sample

import (
	"compress/gzip"
	"io"
	"net/http"
	"os"
	"sync"
)

var _ = gzip.NewReader
var _ sync.Once
var _ *os.File

type reader struct{ f io.ReadCloser }

func (r *reader) Close() error { return r.f.Close() }

func (r *reader) Read(p []byte) (int, error) { return r.f.Read(p) }

`
	get := func(rest string) string {
		return "\tresp, err := http.Get(\"http://example.com\")\n\tif err != nil {\n\t\treturn nil, err\n\t}\n" + rest + "}\n"
	}
	// open returns a type of its own over the body; decl is the type and Close.
	open := func(literal, decl string) string {
		return decl + "\nfunc open() (io.Closer, error) {\n" + get("\treturn "+literal+", nil\n")
	}
	// body is what a function does with the response.
	body := func(rest string) string {
		return "func open() (io.Closer, error) {\n" + get(rest)
	}
	handed := map[string]string{
		"address of a variable":       body("\tr := reader{f: resp.Body}\n\treturn &r, nil\n"),
		"pointer to a variable":       body("\tr := reader{f: resp.Body}\n\tp := &r\n\treturn p, nil\n"),
		"converted owner":             body("\treturn io.Closer(&reader{f: resp.Body}), nil\n"),
		"field set later":             body("\tr := &reader{}\n\tr.f = resp.Body\n\treturn r, nil\n"),
		"body in a variable":          body("\tb := resp.Body\n\tdefer b.Close()\n\treturn nil, nil\n"),
		"wrapped in its own variable": body("\tvar b io.ReadCloser = resp.Body\n\tif resp.Uncompressed {\n\t\tb = &reader{f: b}\n\t}\n\treturn b, nil\n"),
		"wrapped by a function": "func wrap(c io.ReadCloser) io.ReadCloser { return &both{c} }\ntype both struct{ io.ReadCloser }\n" +
			body("\tb := resp.Body\n\tb = other(b)\n\treturn b, nil\n") + "var other = wrap\n",
		"variable cleared after":        body("\tb := resp.Body\n\tb.Close()\n\tb = nil\n\treturn b, nil\n"),
		"owner in either arm":           body("\tvar c io.Closer\n\tif resp.Uncompressed {\n\t\tc = &reader{f: resp.Body}\n\t} else {\n\t\tc = resp.Body\n\t}\n\treturn c, nil\n"),
		"owner in a case":               body("\tvar c io.Closer\n\tswitch resp.StatusCode {\n\tcase 200:\n\t\tc = &reader{f: resp.Body}\n\tdefault:\n\t\tc = resp.Body\n\t}\n\treturn c, nil\n"),
		"field of an inner struct":      open("&outer{in: inner{f: resp.Body}}", "type inner struct{ f io.Closer }\ntype outer struct{ in inner }\nfunc (o *outer) Close() error { return o.in.f.Close() }\n"),
		"method of an embedded struct":  open("&outer{base: base{f: resp.Body}}", "type base struct{ n int; f io.Closer }\nfunc (b *base) stop() error { return b.f.Close() }\ntype outer struct{ base }\nfunc (o *outer) Close() error { return o.stop() }\n"),
		"Close of an embedded struct":   open("&outer{base: base{f: resp.Body}}", "type base struct{ f io.Closer }\nfunc (b *base) Close() error { return b.f.Close() }\ntype outer struct{ name string; base }\n"),
		"embedded body":                 open("&outer{ReadCloser: resp.Body}", "type outer struct{ name string; io.ReadCloser }\n"),
		"whole response":                open("&outer{resp: resp}", "type outer struct{ resp *http.Response }\nfunc (o *outer) Close() error { return o.resp.Body.Close() }\n"),
		"method handed on":              open("&outer{f: resp.Body}", "type outer struct{ once sync.Once; f io.Closer }\nfunc (o *outer) Close() error { o.once.Do(o.stop); return nil }\nfunc (o *outer) stop() { _ = o.f.Close() }\n"),
		"every field in a loop":         open("&outer{g: resp.Body}", "type outer struct{ f, g io.Closer }\nfunc (o *outer) Close() error {\n\tfor _, c := range []io.Closer{o.f, o.g} {\n\t\t_ = c.Close()\n\t}\n\treturn nil\n}\n"),
		"list of closers":               open("&outer{all: []io.Closer{resp.Body}}", "type outer struct{ all []io.Closer }\nfunc (o *outer) Close() error {\n\tfor _, c := range o.all {\n\t\t_ = c.Close()\n\t}\n\treturn nil\n}\n"),
		"closed in a type switch":       open("&outer{f: resp.Body}", "type outer struct{ f any }\nfunc (o *outer) Close() error {\n\tswitch c := o.f.(type) {\n\tcase io.Closer:\n\t\treturn c.Close()\n\t}\n\treturn nil\n}\n"),
		"closed when it can be":         open("&outer{f: resp.Body}", "type outer struct{ f io.Reader }\nfunc (o *outer) Close() error {\n\tif c, ok := o.f.(io.Closer); ok {\n\t\treturn c.Close()\n\t}\n\treturn nil\n}\n"),
		"copy of the receiver":          open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (o *outer) Close() error { x := o; return x.f.Close() }\n"),
		"pointer to the field":          open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (o *outer) Close() error { var f = &o.f; return (*f).Close() }\n"),
		"owner handed to a function":    open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (o *outer) Close() error { return stop(o) }\nfunc stop(o *outer) error { return o.f.Close() }\n"),
		"handed over twice":             open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (o *outer) Close() error { return stop(o.f) }\nfunc stop(f io.Closer) error { return end(f) }\nfunc end(f io.Closer) error { return f.Close() }\n"),
		"generic method":                open("&outer[int]{f: resp.Body}", "type outer[T any] struct{ last T; f io.Closer }\nfunc (o *outer[T]) Close() error { return o.stop() }\nfunc (o *outer[T]) stop() error { return o.f.Close() }\n"),
		"field of the type's argument":  open("&outer[io.Closer]{f: resp.Body}", "type outer[T io.Closer] struct{ f T }\nfunc (o *outer[T]) Close() error { return o.f.Close() }\n"),
		"body handed to a function":     open("&outer{resp: resp}", "type outer struct{ resp *http.Response }\nfunc (o *outer) Close() error { return stop(o.resp.Body) }\nfunc stop(f io.Closer) error { return f.Close() }\n"),
		"every owner of a chain":        open("&outer{next: &outer{f: resp.Body}}", "type outer struct{ f io.Closer; next *outer }\nfunc (o *outer) Close() error {\n\t_ = o.f.Close()\n\to = o.next\n\treturn o.f.Close()\n}\n"),
		"put where a pointer leads":     "func open(last **http.Response) (io.Closer, error) {\n" + get("\t*last = resp\n\treturn nil, nil\n"),
		"field behind a pointer":        "type client struct{ last *http.Response }\nfunc (c *client) next() { _ = c.last.Body.Close() }\nfunc (c *client) open() (io.Closer, error) {\n" + get("\t(*c).last = resp\n\treturn nil, nil\n"),
		"beside a count set":            "func open(n *int) (io.Closer, error) {\n" + get("\tdefer resp.Body.Close()\n\tm := 1\n\t*n = m\n\treturn nil, nil\n"),
		"owner in place of a default":   body("\tvar c io.Closer = io.NopCloser(nil)\n\tif resp.Uncompressed {\n\t\tdefer resp.Body.Close()\n\t} else {\n\t\tc = &reader{f: resp.Body}\n\t}\n\treturn c, nil\n"),
		"owner in place of the body":    "type unpacked struct{ io.Reader; f io.Closer }\nfunc (u *unpacked) Close() error { return u.f.Close() }\n" + body("\tb := resp.Body\n\tif resp.Uncompressed {\n\t\tb = &unpacked{io.LimitReader(resp.Body, 9), resp.Body}\n\t}\n\treturn b, nil\n"),
		"alias set anew in Close":       open("&outer{f: resp.Body}", "type outer struct{ f, g io.Closer }\nfunc (o *outer) Close() error { c := o.g; c = o.f; return c.Close() }\n"),
		"field of a list element":       open("&outer{all: []reader{{f: resp.Body}}}", "type outer struct{ all []reader }\nfunc (o *outer) Close() error {\n\tfor _, r := range o.all {\n\t\t_ = r.f.Close()\n\t}\n\treturn nil\n}\n"),
		"chain that closes itself":      open("&outer{head: node{next: &node{f: resp.Body}}}", "type node struct{ f io.Closer; next *node }\ntype outer struct{ head node }\nfunc (o *outer) Close() error { return o.head.stop() }\nfunc (n *node) stop() error {\n\tif n.next != nil {\n\t\t_ = n.next.stop()\n\t}\n\treturn n.f.Close()\n}\n"),
		"field of the receiver":         "type client struct{ cur *reader }\nfunc (c *client) Close() error { return c.cur.Close() }\nfunc (c *client) open() (io.Closer, error) {\n" + get("\tc.cur = &reader{f: resp.Body}\n\treturn nil, nil\n"),
		"field another function closes": "type client struct{ last *http.Response }\nfunc (c *client) next() { _ = c.last.Body.Close() }\nfunc (c *client) open() (io.Closer, error) {\n" + get("\tc.last = resp\n\treturn nil, nil\n"),
		"field of the package's value":  "var shared reader\n" + body("\tshared.f = resp.Body\n\treturn nil, nil\n"),
		"variable of the package":       body("\tlast = resp\n\treturn nil, nil\n") + "var last *http.Response\n",
		"closed by the function around": "func open() (io.Closer, error) {\n\tvar last *http.Response\n\tread := func() (io.Closer, error) {\n" + get("\t\tlast = resp\n\t\treturn nil, nil\n\t") + "\t_, err := read()\n\tdefer last.Body.Close()\n\treturn nil, err\n}\n",
		"result set in a literal":       "func open() (r *reader, err error) {\n\tread := func() (io.Closer, error) {\n" + get("\t\tr = &reader{f: resp.Body}\n\t\treturn nil, nil\n\t") + "\t_, err = read()\n\treturn\n}\n",
	}
	leaked := map[string]string{
		"embedded struct closes another": open("&outer{f: resp.Body}", "type base struct{ n int; g io.Closer }\nfunc (b *base) stop() error { return b.g.Close() }\ntype outer struct{ base; f io.Closer }\nfunc (o *outer) Close() error { return o.stop() }\n"),
		"read, not closed":               open("&outer{f: resp.Body}", "type outer struct{ f io.ReadCloser }\nfunc (o *outer) Close() error { _, err := o.f.Read(nil); return err }\n"),
		"handed to a reader":             open("&outer{f: resp.Body}", "type outer struct{ f io.ReadCloser }\nfunc (o *outer) Close() error { _, err := io.ReadAll(o.f); return err }\n"),
		"field of another value":         open("&outer{f: resp.Body}", "type outer struct{ f io.Closer; next *outer }\nfunc (o *outer) Close() error { return o.next.f.Close() }\n"),
		"body only read":                 open("&outer{resp: resp}", "type outer struct{ resp *http.Response }\nfunc (o *outer) Close() error { _, err := o.resp.Body.Read(nil); return err }\n"),
		"body handed to a reader":        open("&outer{resp: resp}", "type outer struct{ resp *http.Response }\nfunc (o *outer) Close() error { _, err := io.ReadAll(o.resp.Body); return err }\n"),
		"beside what is closed":          "type box struct{ f, log io.Closer }\ntype client struct{ last box }\nfunc (c *client) next() { _ = c.last.log.Close() }\nfunc (c *client) open() (io.Closer, error) {\n" + get("\tc.last = box{f: resp.Body}\n\treturn nil, nil\n"),
		"body of the request":            open("&outer{resp: resp}", "type outer struct{ resp *http.Response }\nfunc (o *outer) Close() error { return o.resp.Request.Body.Close() }\n"),
		"closed after return":            open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (o *outer) Close() error {\n\treturn nil\n\t_ = o.f.Close()\n\treturn nil\n}\n"),
		"owner replaced after":           body("\tvar c io.Closer = &reader{f: resp.Body}\n\tc = io.NopCloser(nil)\n\treturn c, nil\n"),
		"variable of Close replaced":     open("&outer{f: resp.Body}", "type outer struct{ f, g io.Closer }\nfunc (o *outer) Close() error { c := o.f; c = o.g; return c.Close() }\n"),
		"list nobody closes":             open("&outer{all: []io.Closer{resp.Body}}", "type outer struct{ all []io.Closer }\nfunc (o *outer) Close() error { return nil }\n"),
		"Close without a receiver name":  open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (*outer) Close() error { return nil }\n"),
		"replaced by a reader over it":   body("\tb := resp.Body\n\tif resp.Uncompressed {\n\t\tb, err = gzip.NewReader(resp.Body)\n\t}\n\tdefer b.Close()\n\treturn nil, err\n"),
		"replaced by another file":       body("\tb := resp.Body\n\tb, _ = os.Open(\"a\")\n\treturn b, nil\n"),
		"wrapped by what closes nothing": body("\tb := resp.Body\n\tb = io.NopCloser(b)\n\treturn b, nil\n"),
		"replaced by another owner":      body("\tb := resp.Body\n\tb = own(os.Stdin)\n\treturn b, nil\n") + "var own func(io.ReadCloser) io.ReadCloser\n",
		"parameter":                      "func keep(last *http.Response) (io.Closer, error) {\n" + get("\tlast = resp\n\treturn nil, nil\n"),
		"field of a parameter's copy":    "func keep(last reader) (io.Closer, error) {\n" + get("\tlast.f = resp.Body\n\treturn nil, nil\n"),
		"field nobody closes":            "type client struct{ last *http.Response }\nfunc (c *client) open() (io.Closer, error) {\n" + get("\tc.last = resp\n\treturn nil, nil\n"),
		"field of a value that stays":    body("\tvar r reader\n\tr.f = resp.Body\n\treturn nil, nil\n"),
		"not closed by the one around":   "func open() (io.Closer, error) {\n\tvar last *http.Response\n\tread := func() (io.Closer, error) {\n" + get("\t\tlast = resp\n\t\treturn nil, nil\n\t") + "\t_, err := read()\n\t_ = last.StatusCode\n\treturn nil, err\n}\n",
	}
	cases := make(map[string]map[string]string)
	for _, group := range []map[string]string{handed, leaked} {
		for name, code := range group {
			cases[name] = map[string]string{"sample.go": head + code}
		}
	}
	cases["owner handed to another file"] = map[string]string{
		"sample.go": head + open("&outer{f: resp.Body}", "type outer struct{ f io.Closer }\nfunc (o *outer) Close() error { return stop(o) }\n"),
		"stop.go":   "package sample\n\nfunc stop(o *outer) error { return o.f.Close() }\n",
	}
	found := rulestest.RunRuleOnCases(t, NewHTTPBodyCloseRule(), nil, cases)
	for name := range cases {
		_, leaks := leaked[name]
		assert.Len(t, found[name], map[bool]int{true: 1}[leaks], name)
	}
}

// A close that ran, or whose defer took its argument, before the variable got
// a second response closes the first one only.
func TestHTTPBodyCloseRule_SecondResponse(t *testing.T) {
	const head = `package sample

import (
	"io"
	"net/http"
)

func fin(c *io.Closer) { _ = (*c).Close() }

func keep(*body) {}

type body struct{ rc io.ReadCloser }

func (b *body) Close() error { return b.rc.Close() }

func fetch(limit int) (*http.Response, error) {
	resp, err := http.Get("a")
	if err != nil {
		return nil, err
	}
`
	const second = "\tresp, err = http.Get(\"b\") // second\n\tif err != nil {\n\t\treturn nil, err\n\t}\n"
	const again = "\tagain, err := http.Get(\"b\") // second\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tresp = again\n"
	const status = "\tprintln(resp.StatusCode)\n\treturn nil, nil\n}\n"
	const first = "resp, err := http.Get(\"a\")"
	lost := map[string]string{
		"name closed before it":             "\tb := io.NopCloser(nil)\n\t_ = b.Close()\n\tb = resp.Body\n\tb = http.NoBody\n\tprintln(b)\n" + status,
		"name replaced, then closed":        "\tb := resp.Body\n\tb = http.NoBody\n\t_ = b.Close()\n" + status,
		"name replaced before a defer runs": "\tb := resp.Body\n\tdefer func() { _ = b.Close() }()\n\tb = http.NoBody\n" + status,
	}
	leaked := map[string]string{
		"deferred before":             "\tdefer resp.Body.Close()\n" + second + status,
		"deferred before, by name":    "\tdefer resp.Body.Close()\n" + again + status,
		"closed before":               "\t_ = resp.Body.Close()\n" + second + status,
		"closed before, by name":      "\t_ = resp.Body.Close()\n" + again + status,
		"in a branch":                 "\tdefer resp.Body.Close()\n\tif resp.StatusCode == 401 {\n" + second + "\t}\n" + status,
		"address handed before":       "\tvar c io.Closer = resp.Body\n\tfin(&c)\n" + second + "\tc = resp.Body\n" + status,
		"returned before in a branch": "\tif limit == 0 {\n\t\treturn resp, nil\n\t}\n\t_ = resp.Body.Close()\n" + second + status,
	}
	closed := map[string]string{
		"name closed, then reused":    "\tb := resp.Body\n\t_ = b.Close()\n\tb = http.NoBody\n\treturn &http.Response{Body: b}, nil\n}\n",
		"name closed in the branch":   "\tb := resp.Body\n\tif limit > 0 {\n\t\t_ = b.Close()\n\t\tb = http.NoBody\n\t}\n\treturn &http.Response{Body: b}, nil\n}\n",
		"both closed":                 "\t_ = resp.Body.Close()\n" + second + "\tdefer resp.Body.Close()\n" + status,
		"both closed, by name":        "\t_ = resp.Body.Close()\n" + again + "\tdefer resp.Body.Close()\n" + status,
		"second returned":             "\t_ = resp.Body.Close()\n" + second + "\treturn resp, nil\n}\n",
		"deferred literal":            "\tdefer func() { _ = resp.Body.Close() }()\n\t_ = resp.Body.Close()\n" + second + status,
		"closed at the loop's top":    "\tfor limit > 0 {\n\t\t_ = resp.Body.Close()\n" + second + "\t}\n\treturn resp, nil\n}\n",
		"closed on the next turn":     "\tfor i := range limit {\n\t\tif i > 0 {\n\t\t\t_ = resp.Body.Close()\n\t\t}\n" + second + "\t}\n" + status,
		"deferred by address":         "\tvar c io.Closer\n\tdefer fin(&c)\n\tc = resp.Body\n" + status,
		"by name, body in an owner":   "\t_ = resp.Body.Close()\n" + again + "\tstream := &body{rc: resp.Body}\n\tkeep(stream)\n\treturn nil, stream.Close()\n}\n",
		"by name, body by name":       "\t_ = resp.Body.Close()\n" + again + "\tb := resp.Body\n\tdefer b.Close()\n" + status,
		"by name, through names":      "\t_ = resp.Body.Close()\n" + again + "\tlast := resp\n\tb := last.Body\n\tdefer b.Close()\n" + status,
		"owner deferred, then filled": "\tstream := &body{}\n\tdefer stream.Close()\n\tstream.rc = resp.Body\n" + status,
		"replaced after the close":    "\t_ = resp.Body.Close()\n\tresp = nil\n\treturn resp, nil\n}\n",
	}
	cases := make(map[string]map[string]string)
	for _, group := range []map[string]string{lost, leaked, closed} {
		for name, code := range group {
			cases[name] = map[string]string{"sample.go": head + code}
		}
	}
	found := rulestest.RunRuleOnCases(t, NewHTTPBodyCloseRule(), nil, cases)
	for name, files := range cases {
		opening := ""
		if _, leaks := leaked[name]; leaks {
			opening = "// second"
		} else if _, leaks := lost[name]; leaks {
			opening = first
		}
		if opening == "" {
			assert.Empty(t, found[name], name)
			continue
		}
		if assert.Len(t, found[name], 1, name) {
			assert.Contains(t, strings.Split(files["sample.go"], "\n")[found[name][0].Line-1], opening, name)
		}
	}
}
