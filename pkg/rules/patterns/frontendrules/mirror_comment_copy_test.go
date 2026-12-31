package frontendrules

import (
	"go/ast"
	"go/types"

	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/duplication"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func TestMirrorCommentCopy(t *testing.T) {
	source := `// Mirror of a backend source list.
export const SOURCE_NAMES = ['alpha', 'beta']

// Keep in sync with the server value.
export function sourceName() { return 'alpha' }

// Режимы — зеркало Go models.PayoutGuardMode.
export const PROTECTION_MODES = []`
	assert.Equal(t, []string{"src/names.ts:2", "src/names.ts:5", "src/names.ts:8"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/names.ts", source))
}

func TestMirrorCommentCopyLiteralPrefilterKeepsCaseFoldedAlternatives(t *testing.T) {
	code := `// PORTED from projectA.values.
export const values = []
// This comment describes a mirrored interface without a source.
export const label = 'value'
`
	assert.Equal(t, []string{"src/values.ts:2"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/values.ts", code))
}
func TestMirrorCommentCopyVerbInBlock(t *testing.T) {
	source := `/* This helper follows the routing policy.
 * Зеркалит backend models.IsInTransitRoute.
 */
export function isTransferInTransit(route) { return route.active }`
	assert.Equal(t, []string{"src/routes.ts:4"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/routes.ts", source))
}

func TestMirrorCommentCopyValueFromSource(t *testing.T) {
	source := `// Keep in sync with constants.SystemIDs.
var excludeSQL = constants.ClientClause("")`
	assert.Empty(t, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/query.go", source))
}

func TestMirrorCommentCopyRuntimeCopy(t *testing.T) {
	source := `// Arrive — прогноз (копия Clone): keeps forecast values.
func (a *Arrival) Arrive() {}`
	assert.Empty(t, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/arrival.go", source))
}

func TestMirrorCommentCopyNegatives(t *testing.T) {
	source := `function render() {
 // UI mirrors the image for the preview.
 return mirroredImage
}
// A mirror image is useful in this explanation.
export const preview = true`
	assert.Empty(t, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/view.ts", source))
	descriptive := `// Recalculates the mirror reference field after a transfer.
func updateMirror() {}
// Returns a copy of a TypeScript source line.
func sourceLine() {}
// The backup mirror of the currency endpoint.
const endpoint = '/rates'`
	assert.Empty(t, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/description.ts", descriptive))
	test := `// Copy of a server list.
export const VALUES = []`
	assert.Empty(t, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/view.test.ts", test))
}

// A copy of a data file made at run time names the file, not a declaration
// whose source of truth lives elsewhere.
func TestMirrorCommentCopyDataFileCopy(t *testing.T) {
	source := `// workerEnv builds the environment: the agent signs in by a copy of its key,
// the other one — по копии auth.json в своём каталоге данных.
func workerEnv() {}

// Pick — копия auth.json без refresh_token.
func Pick(b []byte) []byte { return b }`
	assert.Empty(t, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/worker.go", source))
	code := `// Limit — копия limits.Value из бэкенда.
const Limit = 5`
	assert.Equal(t, []string{"src/limits.go:2"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/limits.go", code))
}

// A staged or working copy of a file is the file's version in the git index
// or the work tree, not a copy of another source of truth.
func TestMirrorCommentCopyGitCopyOfFile(t *testing.T) {
	source := `package stage

// stagedDiffers explains a staged copy of m.out that differs from its fragments, naming the tree it was read from.
func (s *stagedPaths) stagedDiffers(dir string, m manifest) string { return dir }

// readWorking reads the working copy of cfg.path and the worktree copy of cfg.dst.
func readWorking(cfg config) string { return cfg.path }

// indexed reads the index copy of e.name.
func indexed(e entry) string { return e.name }`
	assert.Empty(t, rulestest.GoFileRuleLines(t, NewMirrorCommentCopyRule(), "src/stage.go", source))
	// The git copy is cut out of the comment, not the whole comment: a value
	// copy beside it is still reported.
	both := `package stage

// syncStaged writes the staged copy of m.out. Its quota is a copy of limits.Quota.
func (s *stagedPaths) syncStaged() int { return 5 }

// readWorking reads the working copy of cfg.path; the value mirrors retry.Count.
func (s *stagedPaths) readWorking() int { return 3 }`
	assert.Equal(t, []int{4, 7}, rulestest.GoFileRuleLines(t, NewMirrorCommentCopyRule(), "src/stage.go", both))
	code := `package stage

// limitOf is a local copy of limits.Value.
func (s *stagedPaths) limitOf() int { return 5 }

// isAdmin mirrors httpx.IsAdmin.
func (s *stagedPaths) isAdmin() bool { return false }`
	assert.Equal(t, []int{4, 7}, rulestest.GoFileRuleLines(t, NewMirrorCommentCopyRule(), "src/stage.go", code))
}

// A method is not considered by the body rule, so its comment remains reportable.
func TestMirrorCommentCopyGoMethodReported(t *testing.T) {
	source := `package stream

// isAdmin — копия httpx.IsAdmin.
func (u *User) isAdmin() bool { return u.Role == "admin" }`
	assert.Equal(t, []int{4}, rulestest.GoFileRuleLines(t, NewMirrorCommentCopyRule(), "src/stream.go", source))
	ts := `// Mirrors httpx.IsStreamRequest.
export function isStreamRequest(r) { return r.stream }`
	assert.Equal(t, []string{"src/stream.ts:2"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/stream.ts", ts))
}

func TestMirrorCommentCopyGoMethodNotConsideredByBodyRule(t *testing.T) {
	source := `package middleware

// Guard handles requests.
type Guard struct{}

// isStream mirrors httpx.IsStreamRequest.
func (Guard) isStream(r *http.Request) bool {
	if r == nil {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/event-stream") {
		return true
	}
	return r.URL.Query().Get("stream") == "1" && r.Method == http.MethodGet
}`
	assert.Equal(t, []int{7}, rulestest.GoFileRuleLines(t, NewMirrorCommentCopyRule(), "src/stream.go", source))
}

func TestMirrorCommentCopyGoParameterlessFunctionNotConsideredByBodyRule(t *testing.T) {
	source := `package api

// defaultHeaders mirrors defaults.Headers.
func defaultHeaders() map[string]string {
	h := map[string]string{"Accept": "application/json", "X-Client": "probe"}
	if len(h) > 1 {
		h["X-Count"] = "2"
	}
	for k, v := range h {
		h[k] = v + ";"
	}
	return h
}`
	ctx := typedGoFile(t, "src/defaults.go", source)
	assert.False(t, duplication.IsDuplicateFuncBodyCandidate(ctx.GoAST.Decls[0].(*ast.FuncDecl), ctx.GoTypesInfo))
	violations := NewMirrorCommentCopyRule().AnalyzeFile(ctx)
	if assert.Len(t, violations, 1) {
		assert.Equal(t, 4, violations[0].Line)
	}
}

// typedGoFile is a file of one package with its types.
func typedGoFile(t *testing.T, path, source string) *core.FileContext {
	t.Helper()
	ctx := rulestest.GoFile(t, path, source)
	ctx.GoTypesInfo = &types.Info{
		Defs: make(map[*ast.Ident]types.Object),
		Uses: make(map[*ast.Ident]types.Object),
	}
	_, err := (&types.Config{}).Check("example.com/api", ctx.GoFileSet, []*ast.File{ctx.GoAST}, ctx.GoTypesInfo)
	assert.NoError(t, err)
	return ctx
}

func TestMirrorCommentCopyGoBodyCandidateRemainsWithBodyRule(t *testing.T) {
	source := `package api


// derive mirrors defaults.Derive.
func derive(n int) bool {
	if n == 0 {
		return false
	}
	value := n
	if value > 2 {
		value--
	}
	for i := 0; i < 3; i++ {
		value += i
	}
	return value > 0
}`
	ctx := typedGoFile(t, "src/stream.go", source)
	assert.True(t, duplication.IsDuplicateFuncBodyCandidate(ctx.GoAST.Decls[0].(*ast.FuncDecl), ctx.GoTypesInfo))
	assert.Empty(t, NewMirrorCommentCopyRule().AnalyzeFile(ctx))
}

// A Go function that only calls the function its note names holds no copy:
// the honest note stays without a finding, whatever words it uses.
func TestMirrorCommentCopyGoWrapperCallingOriginalNotReported(t *testing.T) {
	files := map[string]string{
		"lib/score.go": `package lib

// Score sums the values capped at ceiling.
func Score(xs []int, ceiling int) int {
	total := 0
	for _, x := range xs {
		total += min(x, ceiling)
	}
	return total
}
`,
		"app/weigh.go": `package app

import "example.com/rulestest/lib"

// weigh mirrors lib.Score.
func weigh(xs []int, ceiling int) int { return lib.Score(xs, ceiling) }

// clamp must match lib.Score, so it calls it.
func clamp(xs []int) int { return lib.Score(xs, 10) }
`,
	}
	assert.Empty(t, rulestest.RunRuleOnFiles(t, NewMirrorCommentCopyRule(), files))
}

// Saying which part of the source the copy needs does not make it less of a copy.
func TestMirrorCommentCopyPartialCopyStillReported(t *testing.T) {
	ts := `// Mirrors backend.MaxUploadBytes; only the upload cap is needed in the form.
export const MAX_UPLOAD_BYTES = 10485760;`
	assert.Equal(t, []string{"src/limits.ts:2"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/limits.ts", ts))
}

func TestMirrorCommentCopyAdditionalSourcePhrases(t *testing.T) {
	source := `// copied from httpx.IsAdmin
export const isAdmin = true

// Copy from backend.Limits.
export const LIMITS = []

// Mirrors the table in tables.Roles.
export const ROLES = []

// Ported from server.Validate.
export function validate() { return true }

// Duplicated from billing.Fees.
export const FEES = []

// Body copied from the request before parsing.
export const rawBody = ''

// The panel mirrors the request it shows.
export const panel = ''

// Ported from the old design of this page.
export const layout = ''

// Copied from the clipboard buffer when the user pastes.
export const paste = ''`
	assert.Equal(t, []string{
		"src/copy.ts:11", "src/copy.ts:14", "src/copy.ts:2", "src/copy.ts:5", "src/copy.ts:8",
	}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/copy.ts", source))
}

// A single call of something other than the named source is no wrapper: the
// copied logic sits in its arguments, and no other rule sees it. A call given a
// function literal (isAdmin) holds its logic in the literal: the body rule
// takes that function, as it takes the same copy without the comment.
func TestMirrorCommentCopyCallOfOtherThanNamedSourceReported(t *testing.T) {
	files := map[string]string{
		"auth/auth.go": `package auth

import "regexp"

var emailPattern = regexp.MustCompile(` + "`^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$`" + `)

// IsEmail reports whether s looks like a mail address.
func IsEmail(s string) bool { return emailPattern.MatchString(s) }
`,
		"app/a.go": `package app

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// isEmail mirrors auth.IsEmail.
func isEmail(s string) bool { return regexp.MustCompile(` + "`^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$`" + `).MatchString(s) }

// isAdmin mirrors auth.IsAdmin.
func isAdmin(roles []string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return strings.EqualFold(r, "admin") || r == "root" })
}

// orderRef mirrors ids.Ref.
func orderRef(shop string, n int) string { return fmt.Sprintf("ORD-%s-%06d", shop, n) }
`,
	}
	assert.Equal(t, []int{11, 19}, rulestest.ViolationLines(rulestest.RunRuleOnFiles(t, NewMirrorCommentCopyRule(), files)))
}

// A method that only calls the method its note names, through a field of
// another package's type, holds no copy either.
func TestMirrorCommentCopyGoMethodCallingNamedMethodNotReported(t *testing.T) {
	files := map[string]string{
		"lib/score.go": `package lib

// Scorer sums capped values.
type Scorer struct{ Ceiling int }

// Score sums the values capped at the ceiling.
func (s Scorer) Score(xs []int) int {
	total := 0
	for _, x := range xs {
		total += min(x, s.Ceiling)
	}
	return total
}
`,
		"app/weigh.go": `package app

import "example.com/rulestest/lib"

// Weigher wraps a scorer.
type Weigher struct{ s lib.Scorer }

// weigh mirrors Scorer.Score.
func (w Weigher) weigh(xs []int) int { return w.s.Score(xs) }
`,
	}
	assert.Empty(t, rulestest.RunRuleOnFiles(t, NewMirrorCommentCopyRule(), files))
}

// The note may name the source by the import alias or call it with explicit
// type arguments: the function still only calls it.
func TestMirrorCommentCopyGoWrapperByAliasOrInstantiationNotReported(t *testing.T) {
	files := map[string]string{
		"lib/score.go": `package lib

// Score sums the values capped at ceiling.
func Score(xs []int, ceiling int) int {
	total := 0
	for _, x := range xs {
		total += min(x, ceiling)
	}
	return total
}

// Sum adds the values.
func Sum[T int | float64](xs []T) T {
	var total T
	for _, x := range xs {
		total += x
	}
	return total
}
`,
		"app/weigh.go": `package app

import scoring "example.com/rulestest/lib"

// weigh mirrors scoring.Score.
func weigh(xs []int, ceiling int) int { return scoring.Score(xs, ceiling) }

// total mirrors scoring.Sum.
func total(xs []int) int { return scoring.Sum[int](xs) }
`,
	}
	assert.Empty(t, rulestest.RunRuleOnFiles(t, NewMirrorCommentCopyRule(), files))
}

// A wrapper that calls its named source with a function literal of its own
// keeps its own logic in the literal, not a copy of the source.
func TestMirrorCommentCopyGoWrapperPassingLiteralToNamedSourceNotReported(t *testing.T) {
	files := map[string]string{
		"retry/retry.go": `package retry

import "context"

// Do runs f until it succeeds or ctx ends.
func Do(ctx context.Context, f func() error) error {
	for {
		if err := f(); err == nil || ctx.Err() != nil {
			return err
		}
	}
}
`,
		"app/a.go": `package app

import (
	"context"

	"example.com/rulestest/retry"
)

func fetch(url string) error { return nil }

// retryFetch mirrors retry.Do for one URL.
func retryFetch(ctx context.Context, url string) error {
	return retry.Do(ctx, func() error { return fetch(url) })
}
`,
	}
	assert.Empty(t, rulestest.RunRuleOnFiles(t, NewMirrorCommentCopyRule(), files))
}

// (?i) folds ſ with s and the round Cyrillic letters (ᲁ U+1C81 with д) that
// strings.ToLower leaves as they are: the literal prefilter must not drop them.
func TestMirrorCommentCopyLiteralPrefilterKeepsUnicodeFolds(t *testing.T) {
	code := "// Muſt match the backend list.\nexport const B = ['alpha']\n// ᲁублирует backend список.\nexport const C = ['alpha']\n"
	assert.Equal(t, []string{"src/folds.ts:2", "src/folds.ts:4"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/folds.ts", code))
}

// These hand cases pin the legacy replacement-then-phrase/source behavior.
func TestMirrorCommentCopyHandDifferentialCases(t *testing.T) {
	cases := []struct {
		name string
		path string
		src  string
		want []string
	}{
		{"h1 digit data file creates phrase", "src/h1.ts", "// copy of 1config.json.ts\nexport function a() {}", []string{"src/h1.ts:2"}},
		{"h2 long s in data file", "src/h2.ts", "// copy of auth.jſon\nexport function b() {}", nil},
		{"h3 kelvin in data file", "src/h3.ts", "// copy of id.Key\nexport function c() {}", nil},
		{"h4 ASCII code source boundary", "src/h4.ts", "// копия serverless config.yaml\nexport function d() {}", nil},
		{"h5 control positive", "src/h5.ts", "// copy from models.User\nexport function e() {}", []string{"src/h5.ts:2"}},
		{"h6 control negative", "src/h6.ts", "// copy from config.yaml\nexport function f() {}", nil},
		{"h7 Russian source with data file", "src/h7.ts", "// копия бэкенд, формат как в config.yaml\nexport const LIMITS = [1, 2];", nil},
		{"h8 dash data file", "src/h8.ts", "// Mirror the list in app-settings.json.ts\nexport function g() {}", []string{"src/h8.ts:2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), tc.path, tc.src))
		})
	}
	goSource := "package hand\n\n// копия сервер, см. limits.yaml\nconst Limit = 3\n\n// copy of 2fa.json.go\nfunc F() {}\n"
	assert.Equal(t, []int{7}, rulestest.GoFileRuleLines(t, NewMirrorCommentCopyRule(), "src/h9.go", goSource))
}

// The Kelvin sign K (U+212A) folds with k, and \b of the phrase sees a word
// boundary between an ASCII letter and it: "xKeep" is "x" and "keep".
func TestMirrorCommentCopyLiteralPrefilterKeepsKelvinSign(t *testing.T) {
	code := "// xKeep in sync with backend\nexport const A = 1;\n"
	assert.Equal(t, []string{"src/kelvin.ts:2"}, patterntest.LinesOf(t, NewMirrorCommentCopyRule(), "src/kelvin.ts", code))
}
