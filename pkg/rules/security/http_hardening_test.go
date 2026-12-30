package security

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func textRuleLines(t *testing.T, rule fileRule, path, content string) []int {
	t.Helper()
	var lines []int
	for _, v := range rule.AnalyzeFile(rulestest.TextFile(t, path, content)) {
		lines = append(lines, v.Line)
	}
	slices.Sort(lines)
	return lines
}

// A skip list matched by prefix that holds "/" skips everything; the same
// list matched exactly, or a prefix list without the root, does not.
func TestPathPrefixAllowlistMatchesAll(t *testing.T) {
	code := `package middleware

import (
	"net/http"
	"strings"
)

var publicPrefixes = []string{"/static/", "/"}

func limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		skip := []string{"/health", "/", "/assets/"}
		for _, p := range skip {
			if r.URL.Path == p || strings.HasPrefix(r.URL.Path, p) {
				next.ServeHTTP(w, r)
				return
			}
		}
		for _, p := range publicPrefixes {
			if strings.HasPrefix(r.URL.Path, p) {
				return
			}
		}
		exact := []string{"/", "/health"}
		for _, p := range exact {
			if r.URL.Path == p {
				return
			}
		}
		prefixes := []string{"/assets/", "/static/"}
		for _, p := range prefixes {
			if strings.HasPrefix(r.URL.Path, p) {
				return
			}
		}
	})
}
`
	assert.Equal(t, []int{14, 20}, ruleLines(t, NewPathPrefixAllowlistRule(), code))
}

// The text of an internal error goes to the client in a 5xx response; the
// same text in a 4xx validation answer, or a 5xx with a fixed message, is fine.
func TestErrorDetailIn5xxResponse(t *testing.T) {
	code := `package api

import (
	"fmt"
	"net/http"
)

func SendError(w http.ResponseWriter, status int, msg, code, details string) {}
func SendInternalServerError(w http.ResponseWriter, msg, details string) {}
func writeJSON(w http.ResponseWriter, status int, v any) {}

func handle(w http.ResponseWriter, err error, upstreamErr error) {
	SendError(w, http.StatusInternalServerError, "Failed to get balance", "BALANCE_FAILED", err.Error())
	http.Error(w, err.Error(), http.StatusInternalServerError)
	SendInternalServerError(w, "failed", err.Error())
	writeJSON(w, 502, map[string]string{"error": fmt.Sprintf("upstream: %v", upstreamErr)})
	SendError(w, http.StatusBadRequest, "invalid", "VALIDATION", err.Error())
	SendError(w, http.StatusInternalServerError, "Failed to get balance", "BALANCE_FAILED", "")
	writeJSON(w, 500, map[string]string{"error": "internal"})
}
`
	assert.Equal(t, []int{13, 14, 15, 16}, ruleLines(t, NewErrorDetailIn5xxResponseRule(), code))
}

// The text of an error that rejected a request goes to the unauthenticated
// caller in a 401 or 403 answer: a token parser's or a signature check's
// message names the expected key, the claims and the upstream. A fixed text,
// and a 4xx validation answer, are fine.
func TestErrorDetailInAuthFailureResponse(t *testing.T) {
	code := `package api

import (
	"fmt"
	"net/http"
)

func SendError(w http.ResponseWriter, status int, msg, code, details string) {}
func SendUnauthorized(w http.ResponseWriter, msg string) {}

func handle(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusUnauthorized)
	SendError(w, http.StatusUnauthorized, "Invalid cookie", "UNAUTHORIZED", err.Error())
	SendError(w, 403, "forbidden", "FORBIDDEN", fmt.Sprintf("denied: %v", err))
	SendUnauthorized(w, err.Error())
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	SendError(w, http.StatusBadRequest, "invalid", "VALIDATION", err.Error())
	SendError(w, http.StatusUnauthorized, "Invalid cookie", "UNAUTHORIZED", "")
}
`
	assert.Equal(t, []int{12, 13, 14, 15}, ruleLines(t, NewErrorDetailInAuthFailureResponseRule(), code))
}

// An access check that returns only fixed texts written for the caller
// ("access denied: project not assigned") is the designed answer; the error
// of a token parser passed through is not.
func TestErrorDetailInAuthFailureResponseFixedTexts(t *testing.T) {
	found := projectFileLines(t, NewErrorDetailInAuthFailureResponseRule(), map[string]string{
		"admin/access.go": `package admin

import (
	"errors"
	"fmt"
	"net/http"
)

var errNotFound = errors.New("transaction not found")

func checkAccess(r *http.Request, allowed bool, missing bool) error {
	if missing {
		return errNotFound
	}
	if !allowed {
		return fmt.Errorf("access denied: project not assigned")
	}
	return nil
}

func parseToken(raw string) error {
	if err := verify(raw); err != nil {
		return fmt.Errorf("token rejected: %w", err)
	}
	return nil
}

func verify(raw string) error { return nil }

func handle(w http.ResponseWriter, r *http.Request) {
	if err := checkAccess(r, false, false); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	err := parseToken(r.Header.Get("Authorization"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
	}
}
`,
	})
	assert.Equal(t, []string{"admin/access.go:37"}, found)
}

// A project helper that logs or reports the details and sends a fixed text,
// or puts them in the body only under a condition (outside production, below
// 500), does not leak them; one that encodes them into the body does, also
// through a chain of helpers.
func TestErrorDetailIn5xxResponseFollowsHelpers(t *testing.T) {
	found := projectFileLines(t, NewErrorDetailIn5xxResponseRule(), map[string]string{
		"httpx/helpers.go": `package httpx

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

type envelope struct{ Message, Code, Details string }

func SendError(w http.ResponseWriter, status int, msg, code, details string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(envelope{msg, code, details})
}

func SendInternalErrorWithContext(w http.ResponseWriter, r *http.Request, msg, details string) {
	slog.Error("internal server error", "message", msg, "details", details)
	SendError(w, http.StatusInternalServerError, msg, "INTERNAL_ERROR", "")
}

func SendInternalDev(w http.ResponseWriter, msg, details string, production bool) {
	shown := ""
	if !production {
		shown = details
	}
	SendError(w, http.StatusInternalServerError, msg, "INTERNAL_ERROR", shown)
}

func notifyServiceError(r *http.Request, status int, msg, details string) {}

func SendErrorWithContext(w http.ResponseWriter, r *http.Request, status int, msg, details string) {
	body := envelope{Message: msg}
	if details != "" && status < 500 {
		body.Details = details
	}
	notifyServiceError(r, status, msg, details)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func sendInternal(w http.ResponseWriter, msg, details string) {
	sendResponse(w, http.StatusInternalServerError, msg, details)
}

func sendResponse(w http.ResponseWriter, status int, msg, details string) {
	body := envelope{Message: msg}
	if details != "" {
		body.Details = details
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func SendItemServerError(w http.ResponseWriter, msg, details string) {
	sendInternal(w, msg, details)
}
`,
		"export/csv.go": `package export

func Encode(header []string, rows [][]string) ([]byte, error) { return nil, nil }
`,
		"api/handler.go": `package api

import (
	"net/http"

	"example.com/app/httpx"
)

func handle(w http.ResponseWriter, r *http.Request, err error) {
	httpx.SendError(w, http.StatusInternalServerError, "failed", "X", err.Error())
	httpx.SendInternalErrorWithContext(w, r, "failed", err.Error())
	httpx.SendInternalDev(w, "failed", err.Error(), true)
	httpx.SendErrorWithContext(w, r, http.StatusInternalServerError, "failed", err.Error())
	httpx.SendItemServerError(w, "failed", err.Error())
}
`,
	})
	assert.Equal(t, []string{"api/handler.go:10", "api/handler.go:14"}, found)
}

// A helper that puts the text through a function returning it below 500 only
// keeps a 5xx response clean; the same helper answers 403 with the text.
func TestErrorDetailResponseFilteredByStatus(t *testing.T) {
	files := map[string]string{
		"httpx/helpers.go": `package httpx

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

type body struct{ Message, Details string }

func publicDetails(status int, details string) string {
	if status >= 500 {
		return ""
	}
	return details
}

func belowServerError(status int, details string) *body {
	if status < http.StatusInternalServerError && details != "" {
		return &body{Details: details}
	}
	return nil
}

func emptyOr5xx(status int, details string) *body {
	if status > 499 || details == "" {
		return nil
	}
	return &body{Details: details}
}

func onlyBadGateway(status int, details string) string {
	if status == 502 {
		return ""
	}
	return details
}

func writeDetails(w http.ResponseWriter, status int, details string) string {
	w.Write([]byte(details))
	return ""
}

func SendFiltered(w http.ResponseWriter, r *http.Request, status int, message, details string) {
	if status >= 500 {
		slog.ErrorContext(r.Context(), message, slog.String("details", details))
	}
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body{Message: message, Details: publicDetails(status, details)})
}

func SendField(w http.ResponseWriter, status int, details string) {
	var response struct{ Data *body }
	response.Data = belowServerError(status, details)
	json.NewEncoder(w).Encode(response)
}

func SendEmpty(w http.ResponseWriter, status int, details string) {
	json.NewEncoder(w).Encode(emptyOr5xx(status, details))
}

func SendOneStatus(w http.ResponseWriter, status int, details string) {
	json.NewEncoder(w).Encode(onlyBadGateway(status, details))
}

func SendBoth(w http.ResponseWriter, status int, details string) {
	json.NewEncoder(w).Encode(body{Message: details, Details: publicDetails(status, details)})
}

func SendAsBadRequest(w http.ResponseWriter, status int, details string) {
	json.NewEncoder(w).Encode(publicDetails(400, details))
}

func SendLowered(w http.ResponseWriter, status int, details string) {
	if status == 503 {
		status = 429
	}
	json.NewEncoder(w).Encode(publicDetails(status, details))
}

func SendWritten(w http.ResponseWriter, status int, details string) {
	json.NewEncoder(w).Encode(writeDetails(w, status, details))
}

func SendUpstream(w http.ResponseWriter, status, upstream int, details string) {
	json.NewEncoder(w).Encode(publicDetails(upstream, details))
}
`,
		"api/server.go": `package api

import (
	"net/http"

	"example.com/app/httpx"
)

func serve(w http.ResponseWriter, r *http.Request, err error) {
	httpx.SendFiltered(w, r, http.StatusBadGateway, "source unavailable", err.Error())
	httpx.SendField(w, http.StatusBadGateway, err.Error())
	httpx.SendEmpty(w, 500, err.Error())
	httpx.SendOneStatus(w, 500, err.Error())
	httpx.SendBoth(w, 500, err.Error())
	httpx.SendAsBadRequest(w, 500, err.Error())
	httpx.SendLowered(w, 503, err.Error())
	httpx.SendUpstream(w, 502, 404, err.Error())
	httpx.SendWritten(w, 500, err.Error())
	httpx.SendFiltered(w, r, http.StatusForbidden, "denied", err.Error())
}
`,
	}
	assert.Equal(t, []string{"api/server.go:13", "api/server.go:14", "api/server.go:15", "api/server.go:16", "api/server.go:17", "api/server.go:18"},
		projectFileLines(t, NewErrorDetailIn5xxResponseRule(), files))
	assert.Equal(t, []string{"api/server.go:19"}, projectFileLines(t, NewErrorDetailInAuthFailureResponseRule(), files))
}

// A helper that builds its text with calls of their own hands the details
// over as much as one that returns them; a log keeps them.
func TestErrorDetailResponseBuiltByCalls(t *testing.T) {
	const helpersHead = `package httpx

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
)

func audit(target any, details string)  {}
func requestID(r *http.Request) string { return r.Header.Get("X-Request-ID") }

type page struct {
	title string
	buf   strings.Builder
	seen  map[string]int
}

func (p *page) add(text string) { p.buf.WriteString(text) }
func (p *page) String() string  { return p.buf.String() }

var _ = tabwriter.NewWriter
var _ io.Writer

func (p *page) render(r *http.Request, status int, message, details string) string {
	`
	const helpersTail = `
}

func Send(w http.ResponseWriter, r *http.Request, status int, message, details string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(new(page).render(r, status, message, details))
}
`
	const server = `package api

import (
	"net/http"

	"example.com/app/httpx"
)

func serve(w http.ResponseWriter, r *http.Request, err error) {
	httpx.Send(w, r, http.StatusBadGateway, "source unavailable", err.Error())
}
`
	found := []string{"api/server.go:10"}
	for name, tt := range map[string]struct {
		body string
		want []string
	}{
		"returned":                  {"return details", found},
		"builder":                   {"var b strings.Builder\n\tb.WriteString(details)\n\treturn b.String()", found},
		"print to a builder":        {"var b strings.Builder\n\tfmt.Fprintf(&b, \"%s (%d)\", details, status)\n\treturn b.String()", found},
		"values":                    {"v := url.Values{}\n\tv.Set(\"details\", details)\n\treturn v.Encode()", found},
		"two builders":              {"var a, b strings.Builder\n\ta.WriteString(details)\n\tb.WriteString(a.String())\n\treturn b.String()", found},
		"text of a builder":         {"var b strings.Builder\n\tb.WriteString(details)\n\ttext := b.String()\n\treturn text", found},
		"builder in a branch":       {"var b strings.Builder\n\tif message != \"\" {\n\t\tb.WriteString(details)\n\t}\n\treturn b.String()", found},
		"print, then the message":   {"var b strings.Builder\n\tfmt.Fprint(&b, details)\n\treturn fmt.Sprint(message)", nil},
		"builder below 500":         {"var b strings.Builder\n\tb.WriteString(message)\n\tif status < 500 {\n\t\tb.WriteString(details)\n\t}\n\treturn b.String()", nil},
		"log":                       {"slog.Error(message, \"details\", details)\n\treturn message", nil},
		"encoder over a builder":    {"var b strings.Builder\n\tenc := json.NewEncoder(&b)\n\tenc.Encode(map[string]string{\"d\": details})\n\treturn b.String()", found},
		"writer over a builder":     {"var b strings.Builder\n\ttw := tabwriter.NewWriter(&b, 0, 8, 1, ' ', 0)\n\tfmt.Fprint(tw, details)\n\ttw.Flush()\n\treturn b.String()", found},
		"function over a builder":   {"var b strings.Builder\n\tline := func(s string) { b.WriteString(s) }\n\tline(details)\n\treturn b.String()", found},
		"field of the receiver":     {"p.buf.WriteString(details)\n\treturn p.buf.String()", found},
		"method of the receiver":    {"p.add(details)\n\treturn p.buf.String()", found},
		"method that reads it":      {"p.buf.WriteString(details)\n\treturn p.String()", found},
		"method read ahead":         {"p.buf.WriteString(details)\n\tout := p.String()\n\tp.buf.Reset()\n\treturn out", found},
		"method read for the audit": {"p.buf.WriteString(details)\n\tout := p.String()\n\taudit(r, out)\n\treturn message + requestID(r)", nil},
		"writer put in a variable":  {"var b strings.Builder\n\tvar out io.Writer\n\tout = &b\n\tfmt.Fprint(out, details)\n\treturn b.String()", found},
		"another field":             {"p.seen[message]++\n\taudit(p.seen, details)\n\treturn p.title + message", nil},
		"audit of the request":      {"audit(r, details)\n\treturn message + requestID(r)", nil},
		"audit in a branch":         {"if status >= 500 {\n\t\taudit(r, details)\n\t}\n\treturn message + requestID(r)", nil},
		"audit of the context":      {"ctx := r.Context()\n\taudit(ctx, details)\n\treturn message + fmt.Sprint(ctx.Value(\"id\"))", nil},
		"log of its own":            {"logger := slog.With(\"status\", status)\n\tlogger.Error(message, \"details\", details)\n\treturn message", nil},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"httpx/helpers.go": helpersHead + tt.body + helpersTail, "api/server.go": server}
			assert.ElementsMatch(t, tt.want, projectFileLines(t, NewErrorDetailIn5xxResponseRule(), files))
		})
	}
}

// A response type, named so or declared in a handler, carrying a debug
// section; a debug switch of a config and a response without one are fine.
func TestDebugFieldInResponse(t *testing.T) {
	code := `package api

import (
	"fmt"
	"net/http"
)

type ListResponse struct {
	Items []string ` + "`json:\"items\"`" + `
	Debug any      ` + "`json:\"_debug,omitempty\"`" + `
}

type Config struct {
	Debug   bool   ` + "`json:\"debug\"`" + `
	Details string ` + "`json:\"debug\"`" + `
}

type Strategy struct{ ID string }

func strategies(w http.ResponseWriter, r *http.Request, svc any) {
	type DebugInfo struct {
		ConfigType string ` + "`json:\"configType\"`" + `
	}
	type ServiceResponse struct {
		Strategies []Strategy ` + "`json:\"strategies\"`" + `
		Debug      DebugInfo  ` + "`json:\"debug\"`" + `
	}
	_ = ServiceResponse{Debug: DebugInfo{ConfigType: fmt.Sprintf("%T", svc)}}
}
`
	assert.Equal(t, []int{10, 26}, ruleLines(t, NewDebugFieldInResponseRule(), code))
}

// script-src with 'unsafe-inline' or 'unsafe-eval' in a production policy;
// a development policy and style-src are left alone.
func TestCSPUnsafeScript(t *testing.T) {
	code := `package middleware

type CSPDirectives struct {
	DefaultSrc, ScriptSrc, StyleSrc []string
}

func GetProductionPolicy() *CSPDirectives {
	return &CSPDirectives{
		DefaultSrc: []string{"'self'"},
		ScriptSrc: []string{
			"'self'",
			"'unsafe-inline'",
			"https://www.example-analytics.com",
		},
		StyleSrc: []string{"'self'", "'unsafe-inline'"},
	}
}

func GetDevelopmentPolicy() *CSPDirectives {
	return &CSPDirectives{ScriptSrc: []string{"'self'", "'unsafe-eval'"}}
}

const staticPolicy = "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'unsafe-inline'"

const strictPolicy = "default-src 'self'; script-src 'self' 'strict-dynamic'; style-src 'self' 'unsafe-inline'"
`
	assert.Equal(t, []int{12, 23}, ruleLines(t, NewCSPUnsafeScriptRule(), code))

	conf := `server {
    # add_header Content-Security-Policy "script-src 'unsafe-inline'";
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.net" always;
    add_header Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline'" always;
}
`
	assert.Equal(t, []int{3}, textRuleLines(t, NewCSPUnsafeScriptRule(), "nginx/site.conf", conf))
}

// One accepted format is the check; every further accepting comparison is a
// format a sender can choose instead.
func TestSignatureAcceptsAlternateFormats(t *testing.T) {
	code := `package webhook

import (
	"crypto/hmac"
	"crypto/subtle"
	"errors"
)

func mac(data []byte) []byte { return data }

func verifyAny(body, got []byte, ts string) error {
	if sig := mac(body); hmac.Equal(sig, got) {
		return nil
	}
	if sig := mac(append([]byte(ts), body...)); hmac.Equal(sig, got) {
		return nil
	}
	if subtle.ConstantTimeCompare(mac([]byte(ts)), got) == 1 {
		return nil
	}
	return errors.New("signature mismatch")
}

func verifyOne(body, got []byte) error {
	if sig := mac(body); hmac.Equal(sig, got) {
		return nil
	}
	return errors.New("signature mismatch")
}

func rotateKeys(body, got, oldKey, newKey []byte) bool {
	if !hmac.Equal(mac(append(newKey, body...)), got) {
		return false
	}
	return true
}
`
	assert.Equal(t, []int{15, 18}, ruleLines(t, NewSignatureAlternateFormatsRule(), code))
}

// Verification turned off in Go and in a Node test configuration; a config
// that keeps it on is fine.
func TestTLSVerificationDisabled(t *testing.T) {
	code := `package client

import (
	"crypto/tls"
	"net/http"
)

func insecure() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

func secure() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}
}
`
	assert.Equal(t, []int{9}, ruleLines(t, NewTLSVerificationDisabledRule(), code))

	script := `import { defineConfig } from '@playwright/test'

process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0'
// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
const agent = new https.Agent({ rejectUnauthorized: false })
const strict = new https.Agent({ rejectUnauthorized: true })
export default defineConfig({ use: { baseURL: process.env.BASE_URL, ignoreHTTPSErrors: true } })
const local = defineConfig({ use: { ignoreHTTPSErrors: false } })
`
	assert.Equal(t, []int{3, 5, 7}, textRuleLines(t, NewTLSVerificationDisabledRule(), "e2e/playwright.deploy-test.config.ts", script))

	spec := `test('money flow', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport })
})
`
	assert.Equal(t, []int{2}, textRuleLines(t, NewTLSVerificationDisabledRule(), "e2e/tests/deploy/flow.spec.ts", spec))
}

// The error answered with is any of those that may reach the response, not
// only the one assigned last above it.
func TestErrorDetailInAuthFailureResponseErrorAssignedAgain(t *testing.T) {
	found := projectFileLines(t, NewErrorDetailInAuthFailureResponseRule(), map[string]string{
		"admin/access.go": `package admin

import (
	"errors"
	"fmt"
	"net/http"
)

func checkAccess(r *http.Request) error { return errors.New("access denied") }

func parseToken(raw string) error {
	if err := verify(raw); err != nil {
		return fmt.Errorf("token rejected: %w", err)
	}
	return nil
}

func verify(raw string) error { return nil }

func either(w http.ResponseWriter, r *http.Request) {
	err := parseToken(r.Header.Get("Authorization"))
	if err == nil {
		err = checkAccess(r)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
	}
}

func inTurn(w http.ResponseWriter, r *http.Request) {
	var err error
	if err = parseToken(r.Header.Get("Authorization")); err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if err = checkAccess(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
	}
}
`,
	})
	assert.Equal(t, []string{"admin/access.go:26"}, found)
}
