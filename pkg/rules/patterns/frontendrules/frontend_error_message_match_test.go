package frontendrules

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// The wording of a caught error decides the branch: directly, through a
// variable, or in a helper the message is handed to.
func TestFrontendErrorMessageMatch_BranchesOnWording(t *testing.T) {
	const source = `export async function refresh(api: Api) {
  try {
    await api.refresh()
  } catch (err) {
    const errorMessage = err instanceof Error ? err.message : String(err)
    if (errorMessage.includes('token expired')) {
      return logout()
    }
    if (err.message === 'Network Error') {
      return retry()
    }
    throw err
  }
}

function friendlyError(msg: string): string {
  const clean = msg.replace(/\[trace:[^\]]*\]\s*/g, '').trim()
  if (clean.includes('expired')) return 'Code expired'
  if (/not available/i.test(clean)) return 'Code used'
  return clean
}

export function Claim() {
  const onError = (e: unknown) => setMessage(friendlyError(e instanceof Error ? e.message : ''))
  return onError
}

function label(status: string): string {
  if (status.includes('pending')) return 'Pending'
  return status
}

function show(err: Error) {
  const text = err.message
  console.error(text)
  setMessage(text)
  const trim = (s: unknown) => typeof s === 'string' ? s.slice(0, 200) : ''
  track(trim(err.message))
}
`
	assert.Equal(t, []int{6, 9, 18, 19}, rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "frontend/src/refresh.ts", source))
}

// Test files and a message that is only shown or logged stay out.
func TestFrontendErrorMessageMatch_SkipsTestsAndDisplay(t *testing.T) {
	const source = `it('fails', async () => {
  try { await run() } catch (err) {
    expect(err.message.includes('boom')).toBe(true)
  }
})
`
	assert.Empty(t, rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "frontend/src/run.test.ts", source))
}

// isErrorName keeps the names the former ^(?:e|err|error|\w*Err|\w*Error)$
// expression accepted.
func TestFrontendErrorMessageMatchErrorName(t *testing.T) {
	for name, want := range map[string]bool{
		"e": true, "err": true, "error": true, "Err": true, "fetchErr": true, "apiError": true,
		"errors": false, "ErrorBoundary": false, "$error": false, "x$Error": false, "er": false,
	} {
		if got := isErrorName(name); got != want {
			t.Errorf("isErrorName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestFrontendErrorMessageMatch_SubjectForms(t *testing.T) {
	errors := map[string]bool{"err": true}
	texts := map[string]bool{"messageText": true}
	for _, line := range []string{
		"if (err.message?.includes('expired')) retry()",
		"if ('expired' === messageText) retry()",
		"if (/expired/i.test(messageText)) retry()",
		"if (messageText != `expired`) retry()",
	} {
		assert.True(t, lineTestsText(line, errors, texts), line)
	}
	assert.False(t, lineTestsText("if (messageText.length === 0) retry()", errors, texts))
	assert.True(t, containsErrorMessage("(err as Error).message", errors))
}

func TestFrontendErrorMessageMatch_RegexTestUsesWholeSubject(t *testing.T) {
	errors := map[string]bool{"err": true}
	texts := map[string]bool{"messageText": true}
	assert.True(t, lineTestsText("if (/expired/i.test(err.message)) retry()", errors, texts))
	assert.False(t, lineTestsText("if (/expired/i.test(messageText + suffix)) retry()", errors, texts))
}

func TestFrontendErrorMessageMatch_PreservesWordBoundaryAliases(t *testing.T) {
	const source = `function inspect($value: string) {
  if ($value.includes('expired')) retry()
}
function show(err: Error) {
  const id = err.message
  const $id = 'unrelated'
  inspect($id)
}`
	assert.Empty(t, rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "frontend/src/aliases.ts", source))
}

func TestFrontendErrorMessageMatch_StrictInequalityBeforeTextProperty(t *testing.T) {
	texts := map[string]bool{"error": true}
	assert.True(t, lineTestsText(`"expired" !== error.stack`, map[string]bool{}, texts))
}

// A helper's first parameter holds a message only when the first argument
// carries one: a message passed further along the argument list does not make
// the first argument, and what is read from it, an error message.
func TestFrontendErrorMessageMatch_MessageInLaterArgument(t *testing.T) {
	const source = `function bodyError(response: Response, text: string, reason: string): Error {
  return new Error(response.status + text + reason)
}

export async function readBody(response: Response) {
  const text = await response.text()
  try {
    return JSON.parse(text)
  } catch (parseError) {
    throw bodyError(response, text, parseError instanceof Error ? parseError.message : String(parseError))
  }
}

export function appendCode(text: string, code: string): string {
  if (text.endsWith(code)) return text
  return text + ' ' + code
}

function describe(msg: string): string {
  if (msg.includes('expired')) return 'Code expired'
  return msg
}

export function show(err: Error, code: string) {
  return describe(err.message) + appendCode('x', code)
}
`
	assert.Equal(t, []int{20}, rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "web/src/lib/body.ts", source))
}

func TestFrontendErrorMessageMatch_LongMinifiedLine(t *testing.T) {
	var source strings.Builder
	source.WriteString("try{throw 0}catch(err){")
	for i := range 240 {
		fmt.Fprintf(&source, "function helper%d(message%d){return message%d}", i, i, i)
	}
	for i := range 240 {
		fmt.Fprintf(&source, "helper%d(err.message);", i)
	}
	source.WriteString("if(err.message.includes('failed')){run()}/*")
	source.WriteString(strings.Repeat("x", 320*1024))
	source.WriteString("*/}")
	assert.GreaterOrEqual(t, source.Len(), 300*1024)

	started := time.Now()
	lines := rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "frontend/src/bundle.js", source.String())
	elapsed := time.Since(started)
	assert.Equal(t, []int{1}, lines)
	assert.Less(t, elapsed, 500*time.Millisecond, "long single-line source took %s", elapsed)
}

func TestFrontendErrorMessageMatch_Dd74028Compatibility(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []int
	}{
		{"first_helper_call", `function show(msg) { if (msg.includes("timeout")) retry() }
function load() { try { run() } catch (err) { show("x"); show(err.message) } }`, nil},
		{"dollar_error_suffix", `function load() { try { run() } catch (e) {} if (x$e.message.includes("boom")) retry() }`, []int{1}},
		{"dollar_alias", `function load() { try { run() } catch (err) { const $m = err.message; if ($m.includes("boom")) retry() } }`, nil},
		{"dollar_segment", `function load() { try { run() } catch (err) { const id = err.message; if (x$id.includes("boom")) retry() } }`, []int{1}},
		{"cast_space", `function load() { try { run() } catch (err) { const m = ( err as Error).message; if (m.includes("boom")) retry() } }`, []int{1}},
		{"generic_comma", `function load() { try { run() } catch (err) { const m = (err as Box<A, B>).message; if (m.includes("boom")) retry() } }`, nil},
		{"nested_generic", `function load() { try { run() } catch (err) { const m = (err as Box<Inner<Value>>).message; if (m.includes("boom")) retry() } }`, []int{1}},
		{"semicolon_in_argument", `function show(msg) { if (msg.includes("timeout")) retry() }
function load() { try { run() } catch (err) { show(ok ? () => { go(); } : err.message) } }`, nil},
		{"dollar_catch_keyword", `function load() { $catch(problem); if (problem.message.includes("boom")) retry() }`, []int{1}},
		{"dollar_after_message", `function load() { try { run() } catch (err) { const m = err.message$x; if (m.includes("boom")) retry() } }`, []int{1}},
		{"nested_function_expression", `const wrap = (function inner(msg) { if (msg.includes("timeout")) retry() })
function load() { try { run() } catch (err) { inner(err.message) } }`, nil},
		{"dollar_helper_call", `function show(msg) { if (msg.includes("timeout")) retry() }
function load() { try { run() } catch (err) { $show(err.message) } }`, []int{1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "src/synthetic.ts", tc.src))
		})
	}
}

func TestFrontendErrorMessageMatch_NestedHelpersLinear(t *testing.T) {
	const depth = 8000
	source := "function inspect(msg) { if (msg.includes('x')) retry() }\nfunction load() { try { run() } catch (err) { inspect("
	source += strings.Repeat("inspect(", depth-1) + "err.message" + strings.Repeat(")", depth-1) + ") } }"
	started := time.Now()
	lines := rulestest.TextFileRuleLines(t, NewFrontendErrorMessageMatchRule(), "src/synthetic.js", source)
	assert.Equal(t, []int{1}, lines)
	assert.Less(t, time.Since(started), time.Second)
}
