package concurrencyrules

import (
	"go/ast"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnboundedResponseReadRule_Metadata(t *testing.T) {
	rule := NewUnboundedResponseReadRule()

	assert.Equal(t, "unbounded-response-read", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityHigh, rule.DefaultSeverity())
}

func TestUnboundedResponseReadRule_Detection(t *testing.T) {
	rule := NewUnboundedResponseReadRule()

	tests := []struct {
		name      string
		path      string
		code      string
		wantCount int
	}{
		{
			name: "ProjectC client Do response body",
			path: "client.go",
			code: `package payment

import (
	"io"
	"net/http"
)

func send(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return body, nil
}`,
			wantCount: 1,
		},
		{
			name: "package http Get response body",
			path: "fetch.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "aliased package Get response body",
			path: "aliased_fetch.go",
			code: `package fetch

import (
	"io"
	nethttp "net/http"
)

func fetch() {
	resp, _ := nethttp.Get("https://example.com")
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "client Post response body",
			path: "post.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func post(client *http.Client) {
	resp, _ := client.Post("https://example.com", "text/plain", nil)
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			// Repro: a client kept in a struct field was not recognized as an
			// *http.Client, so the unbounded read of its response went unseen.
			name: "client in a struct field",
			path: "field_client.go",
			code: `package payprov

import (
	"io"
	"net/http"
)

type API struct{ client *http.Client }

func (a *API) fetch(req *http.Request) ([]byte, error) {
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "response inside a handler closure",
			path: "closure_handler.go",
			code: `package payprov

import (
	"io"
	"net/http"
)

func register(mux *http.ServeMux) {
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get("http://example.com")
		if err != nil {
			return
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
	})
}`,
			wantCount: 1,
		},
		{
			name: "incoming request body",
			path: "handler.go",
			code: `package handler

import (
	"io"
	"net/http"
)

func handle(r *http.Request) {
	_, _ = io.ReadAll(r.Body)
}`,
			wantCount: 0,
		},
		{
			name: "arbitrary Do method is not HTTP",
			path: "executor.go",
			code: `package execute

import (
	"io"
	"net/http"
)

type result struct { Body io.Reader }
type executor struct{}

func (executor) Do() (*result, error) { return nil, nil }

func run(worker executor) {
	_ = http.MethodGet
	resp, _ := worker.Do()
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "custom Do with HTTP request is not HTTP client",
			path: "custom_worker.go",
			code: `package execute

import (
	"io"
	"net/http"
)

type customResult struct { Body io.Reader }
type worker struct{}

func (worker) Do(req *http.Request) (*customResult, error) { return nil, nil }

func run(w worker, req *http.Request) {
	resp, _ := w.Do(req)
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "aliased typed HTTP client Do response body",
			path: "aliased_client.go",
			code: `package fetch

import (
	"io"
	nethttp "net/http"
)

func fetch(customClient *nethttp.Client, req *nethttp.Request) {
	resp, _ := customClient.Do(req)
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "file read",
			path: "file.go",
			code: `package files

import (
	"io"
	"os"
)

func read(file *os.File) {
	_, _ = io.ReadAll(file)
}`,
			wantCount: 0,
		},
		{
			name: "bounded response body",
			path: "bounded.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}`,
			wantCount: 0,
		},
		{
			name: "non HTTP Body field",
			path: "message.go",
			code: `package message

import "io"

type message struct { Body io.Reader }

func read(msg message) {
	_, _ = io.ReadAll(msg.Body)
}`,
			wantCount: 0,
		},
		{
			name: "response assigned in another function",
			path: "scope.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

var resp *http.Response

func assign() {
	resp, _ = http.Get("https://example.com")
}

func read() {
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "read before response assignment",
			path: "order.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(resp *http.Response) {
	_, _ = io.ReadAll(resp.Body)
	resp, _ = http.Get("https://example.com")
}`,
			wantCount: 0,
		},
		{
			name: "nested function is separate scope",
			path: "nested.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	func() {
		_, _ = io.ReadAll(resp.Body)
	}()
}`,
			wantCount: 0,
		},
		{
			name: "shadowed response name is not HTTP response",
			path: "shadowed.go",
			code: `package fetch

import (
	"io"
	"net/http"
	"strings"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	_ = resp
	{
		resp := struct{ Body io.Reader }{Body: strings.NewReader("safe")}
		_, _ = io.ReadAll(resp.Body)
	}
}`,
			wantCount: 0,
		},
		{
			name: "response variable reassigned before read",
			path: "reassigned.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	resp = &http.Response{Body: http.NoBody}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "conditional non-response reassignment preserves possible response",
			path: "conditional_reassignment.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(reset bool) {
	resp, _ := http.Get("https://example.com")
	if reset {
		resp = &http.Response{Body: http.NoBody}
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "returning branch response does not reach later read",
			path: "returning_branch.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(resp *http.Response, stop bool) {
	if stop {
		resp, _ = http.Get("https://example.com")
		return
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "read after unconditional return is unreachable",
			path: "unreachable.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	return
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "break skips response assignment",
			path: "break_assignment.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(resp *http.Response) {
	for {
		break
		resp, _ = http.Get("https://example.com")
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "break preserves response and skips unreachable read",
			path: "break_read.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	var resp *http.Response
	for {
		resp, _ = http.Get("https://example.com")
		break
		_, _ = io.ReadAll(resp.Body)
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "continue skips response assignment",
			path: "continue_assignment.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(resp *http.Response) {
	for i := 0; i < 1; i++ {
		continue
		resp, _ = http.Get("https://example.com")
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "continue preserves response and skips unreachable read",
			path: "continue_read.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	var resp *http.Response
	for i := 0; i < 1; i++ {
		resp, _ = http.Get("https://example.com")
		continue
		_, _ = io.ReadAll(resp.Body)
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 1,
		},
		{
			name: "panic skips unreachable assignment and read",
			path: "panic.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(resp *http.Response) {
	panic("stop")
	resp, _ = http.Get("https://example.com")
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "if init response does not escape its scope",
			path: "if_init_scope.go",
			code: `package fetch

import (
	"io"
	"net/http"
	"strings"
)

func fetch(client *http.Client, req *http.Request) {
	resp := struct{ Body io.Reader }{Body: strings.NewReader("safe")}
	if resp, err := client.Do(req); err == nil {
		_ = resp
	}
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "self-contained closure response body",
			path: "closure.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	func() {
		resp, _ := http.Get("https://example.com")
		_, _ = io.ReadAll(resp.Body)
	}()
}`,
			wantCount: 1,
		},
		{
			name: "standard suppression",
			path: "suppressed.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	//nolint:unbounded-response-read -- endpoint has a documented hard limit
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
		{
			name: "test file excluded",
			path: "client_test.go",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch() {
	resp, _ := http.Get("https://example.com")
	_, _ = io.ReadAll(resp.Body)
}`,
			wantCount: 0,
		},
	}

	sources := map[string]map[string]string{}
	for _, tt := range tests {
		sources[tt.name] = map[string]string{tt.path: tt.code}
	}
	require.Len(t, sources, len(tests), "every case has a name of its own")
	found := rulestest.RunRuleOnCases(t, rule, nil, sources)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations := found[tt.name]
			require.Len(t, violations, tt.wantCount)
			if tt.wantCount == 0 {
				return
			}

			require.NotEmpty(t, violations[0].Suggestion)
			assert.Equal(t, "unbounded_response_read", violations[0].Context["pattern"])
			assert.Equal(t, "resp", violations[0].Context["variable"])
			assert.Contains(t, violations[0].Code, "io.ReadAll(resp.Body)")
		})
	}
}

func TestUnboundedResponseReadFallthroughShadowedResponse(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"fallthrough_shadow.go": `package fetch

import (
	"io"
	"net/http"
)

type fake struct{ Body io.Reader }

func fetch(k int) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return nil, err
	}
	switch k {
	case 1:
		resp := fake{}
		_ = resp
		fallthrough
	case 2:
		return io.ReadAll(resp.Body)
	}
	return nil, nil
}`})
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Code, "io.ReadAll(resp.Body)")
}

func TestUnboundedResponseReadFallthroughDefinedResponse(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"fallthrough_defined.go": `package fetch

import (
	"io"
	"net/http"
)

type fake struct{ Body io.Reader }

func fetch(k int) ([]byte, error) {
	resp := fake{}
	switch k {
	case 1:
		resp, err := http.Get("https://example.com")
		_, _ = resp, err
		fallthrough
	case 2:
		return io.ReadAll(resp.Body)
	}
	return nil, nil
}`})
	require.Empty(t, violations)
}

func TestUnboundedResponseReadFallthroughDepth(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"fallthrough_depth.go": `package fetch

import (
	"io"
	"net/http"
)

type fake struct{ Body io.Reader }

func d1(k int) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
	switch k {
	case 1:
		fallthrough
	case 2:
	}
	return io.ReadAll(resp.Body)
}

func d2(k, j int) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
	if k > 0 {
		switch k {
		case 1:
			fallthrough
		case 2:
			switch j {
			case 1:
				fallthrough
			default:
			}
		}
	}
	return io.ReadAll(resp.Body)
}

func d3(k int) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
	switch k {
	case 1:
		fallthrough
	case 2:
		resp := fake{}
		_ = resp
	}
	return io.ReadAll(resp.Body)
}

func d4(k int) ([]byte, error) {
	resp := fake{}
	switch k {
	case 1:
		fallthrough
	case 2:
		resp, err := http.Get("https://example.com")
		_, _ = resp, err
	}
	return io.ReadAll(resp.Body)
}`})
	require.Len(t, violations, 3)
	assert.Equal(t, []int{18, 36, 49}, []int{violations[0].Line, violations[1].Line, violations[2].Line})
}

// ioutil.ReadAll is io.ReadAll under its old name: the same unbounded read.
func TestUnboundedResponseReadRule_DeprecatedIoutil(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"legacy.go": `package fetch

import (
	"io"
	"io/ioutil"
	"net/http"
)

func fetch(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return ioutil.ReadAll(resp.Body)
}

func bounded(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return ioutil.ReadAll(io.LimitReader(resp.Body, 1<<20))
}
`})
	require.Len(t, violations, 1)
	assert.Equal(t, 15, violations[0].Line)
	assert.Equal(t, "resp", violations[0].Context["variable"])
}

func TestUnboundedResponseAnalyzer_UnexpectedClausesDoNotPanic(t *testing.T) {
	analyzer := &unboundedResponseAnalyzer{}
	walker := &patternkit.FlowWalker[*responseState, struct{}]{Rule: analyzer}

	require.NotPanics(t, func() {
		switchStmt := &ast.SwitchStmt{Body: &ast.BlockStmt{List: []ast.Stmt{&ast.EmptyStmt{}}}}
		walker.Stmt(switchStmt, newResponseState(), struct{}{})
		walker.Stmt(&ast.SelectStmt{
			Body: &ast.BlockStmt{List: []ast.Stmt{&ast.EmptyStmt{}}},
		}, newResponseState(), struct{}{})
	})
}

// A decompressing reader turns a small bounded input into an unbounded
// output: reading it whole without a limit is a decompression bomb, wherever
// the compressed bytes came from.
func TestUnboundedResponseReadRule_DecompressedStream(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"inflate.go": `package fetch

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
)

func gunzip(body []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func inflate(src io.Reader) ([]byte, error) {
	zr, err := zlib.NewReader(src)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

func raw(src io.Reader) ([]byte, error) {
	return io.ReadAll(flate.NewReader(src))
}

func bounded(body []byte, max int64) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, max))
}

func replaced(src io.Reader, max int64) ([]byte, error) {
	var r io.Reader = flate.NewReader(src)
	r = io.LimitReader(r, max)
	return io.ReadAll(r)
}

func plain(src io.Reader) ([]byte, error) {
	return io.ReadAll(src)
}
`})
	require.Len(t, violations, 3)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, 25, violations[1].Line)
	assert.Equal(t, 29, violations[2].Line)
	assert.Contains(t, violations[0].Message, "Decompressed stream")
}

// Gotos reach their label from blocks of different depth: the states that
// meet there carry different numbers of scopes, and the read after the label
// still sees the response opened in the function scope.
func TestUnboundedResponseReadRule_GotosFromDifferentDepths(t *testing.T) {
	for name, code := range map[string]string{
		"deeper first": `package fetch

import (
	"io"
	"net/http"
)

func fetch(a, b bool) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return nil, err
	}
	if a {
		if b {
			goto done
		}
	}
	if b {
		goto done
	}
	return nil, nil
done:
	return io.ReadAll(resp.Body)
}
`,
		"shallower first": `package fetch

import (
	"io"
	"net/http"
)

func fetch(a, b bool) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return nil, err
	}
	if b {
		goto done
	}
	if a {
		if b {
			goto done
		}
	}
done:
	return io.ReadAll(resp.Body)
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"fetch.go": code})
			require.Len(t, violations, 1)
			assert.Equal(t, "resp", violations[0].Context["variable"])
		})
	}
}

func TestUnboundedResponseReadRule_GotoShadowedNames(t *testing.T) {
	tests := []struct {
		name      string
		code      string
		wantCount int
	}{
		{
			name: "goto leaves shadow and preserves outer response",
			code: `package fetch

import (
	"io"
	"net/http"
)

type fake struct { Body io.Reader }

func fetch(flag bool) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
	if flag {
		resp := fake{}
		_ = resp
		if flag {
			goto done
		}
		goto done
	}
	return nil, nil
done:
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 1,
		},
		{
			name: "goto leaves shadowed response over outer fake",
			code: `package fetch

import (
	"io"
	"net/http"
)

type fake struct { Body io.Reader }

func fetch(flag bool, resp fake) ([]byte, error) {
	if flag {
		resp, err := http.Get("https://example.com")
		_ = err
		_ = resp
		if flag {
			goto done
		}
		goto done
	}
	return nil, nil
done:
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 0,
		},
		{
			name: "backward goto from shadowed block",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(flag bool) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
again:
	if flag {
		resp := 1
		_ = resp
		goto again
	}
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 1,
		},
		{
			name: "label inside nested block with shadow",
			code: `package fetch

import (
	"io"
	"net/http"
)

func fetch(flag bool) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
	if flag {
		resp := 1
		_ = resp
		goto done
	done:
		return nil, nil
	}
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 1,
		},
		{
			name: "labeled break leaves shadow and preserves outer response",
			code: `package fetch

import (
	"io"
	"net/http"
)

type fake struct { Body io.Reader }

func fetch(flag bool) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
done:
	for {
		if flag {
			resp := fake{}
			_ = resp
			break done
		}
		break done
	}
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 1,
		},
		{
			name: "labeled break leaves shadowed response over outer fake",
			code: `package fetch

import (
	"io"
	"net/http"
)

type fake struct { Body io.Reader }

func fetch(flag bool, resp fake) ([]byte, error) {
done:
	for {
		if flag {
			resp, err := http.Get("https://example.com")
			_ = err
			_ = resp
			break done
		}
		break done
	}
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 0,
		},
		{
			name: "labeled continue leaves shadow and preserves outer response",
			code: `package fetch

import (
	"io"
	"net/http"
)

type fake struct { Body io.Reader }

func fetch(flag bool, values []int) ([]byte, error) {
	resp, err := http.Get("https://example.com")
	if err != nil { return nil, err }
outer:
	for range values {
		if flag {
			resp := fake{}
			_ = resp
			continue outer
		}
	}
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 1,
		},
		{
			name: "labeled continue leaves shadowed response over outer fake",
			code: `package fetch

import (
	"io"
	"net/http"
)

type fake struct { Body io.Reader }

func fetch(flag bool, values []int, resp fake) ([]byte, error) {
outer:
	for range values {
		if flag {
			resp, err := http.Get("https://example.com")
			_ = err
			_ = resp
			continue outer
		}
	}
	return io.ReadAll(resp.Body)
}
`,
			wantCount: 0,
		},
	}

	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		cases[tt.name] = map[string]string{"fetch.go": tt.code}
	}
	found := rulestest.RunRuleOnCases(t, NewUnboundedResponseReadRule(), nil, cases)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Len(t, found[tt.name], tt.wantCount)
		})
	}
}

// The reader read whole is the one the variable holds there.
func TestUnboundedResponseReadRule_DecompressorAssignedAgain(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewUnboundedResponseReadRule(), map[string]string{"inflate.go": `package fetch

import (
	"compress/flate"
	"io"
)

func inflated(src io.Reader) ([]byte, error) {
	r := src
	r = flate.NewReader(r)
	return io.ReadAll(r)
}

func maybeInflated(src io.Reader, packed bool) ([]byte, error) {
	r := src
	if packed {
		r = flate.NewReader(r)
	}
	return io.ReadAll(r)
}
`})
	assert.Equal(t, []int{11}, rulestest.ViolationLines(violations))
}
