package gorules

import (
	"fmt"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A slice variable of a nested module seen through a dot import is judged by
// its declaration, as when the package is in the same module: Items is
// declared a slice and reported. Unset is set to a part of another slice only
// in its own package, which the check of the importing package does not see,
// so it is reported in both layouts alike.
func TestNilSliceRule_TrimpathImportedDotVariableUsesMatchedDeclaration(t *testing.T) {
	const slices = "package shared\n\nvar Items []string\n\nvar Unset []string\n\nfunc Fill(src []string) { Unset = src[1:] }\n"
	const app = "package app\n\nimport . \"%s\"\n\nfunc Check() { if Items == nil {} }\n\nfunc CheckUnset() { if Unset == nil {} }\n"
	for name, files := range map[string]map[string]string{
		"nested module": {
			"go.mod":           "module example.com/app\n\ngo 1.24\n\nrequire example.com/shared v0.0.0\nreplace example.com/shared => ./shared\n",
			"shared/go.mod":    "module example.com/shared\n\ngo 1.24\n",
			"shared/slices.go": slices,
			"app.go":           fmt.Sprintf(app, "example.com/shared"),
		},
		"one module": {
			"go.mod":           "module example.com/app\n\ngo 1.24\n",
			"shared/slices.go": slices,
			"app.go":           fmt.Sprintf(app, "example.com/app/shared"),
		},
	} {
		root, contexts := rulestest.Module(t, files)
		project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{})
		require.NoError(t, err, name)
		violations, err := NewNilSliceRule().AnalyzeGoProject(project)
		require.NoError(t, err, name)
		assert.Equal(t, []string{"app.go:5", "app.go:7"}, patterntest.FoundLines(violations), name)
	}
}

func TestNilSliceRule_Metadata(t *testing.T) {
	rule := NewNilSliceRule()

	assert.Equal(t, "nil-slice", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityLow, rule.DefaultSeverity())
}

func TestNilSliceRule_Detection(t *testing.T) {
	rule := NewNilSliceRule()

	tests := []struct {
		name        string
		code        string
		expectMatch bool
		// typedDiffers flips the expectation when the type checker knows
		// what the file-level inference cannot.
		typedDiffers bool
	}{
		{
			name: "slice == nil",
			code: `package main

func example() {
	var items []string
	if items == nil {
		println("empty")
	}
}
`,
			expectMatch: true,
		},
		{
			name: "slice != nil",
			code: `package main

func example() {
	var results []int
	if results != nil {
		println("has results")
	}
}
`,
			expectMatch: true,
		},
		{
			name: "nil == slice",
			code: `package main

func example() {
	var items []string
	if nil == items {
		println("empty")
	}
}
`,
			expectMatch: true,
		},
		{
			name: "len check instead",
			code: `package main

func example() {
	var items []string
	if len(items) == 0 {
		println("empty")
	}
}
`,
			expectMatch: false,
		},
		{
			name: "non-slice nil check",
			code: `package main

func example() {
	var ptr *int
	if ptr == nil {
		println("nil pointer")
	}
}
`,
			expectMatch: false,
		},
		{
			name: "plural pointer parameter is not a slice",
			code: `package main

import "math/big"

func amount(tokens *big.Int) {
	if tokens == nil {
		return
	}
}
`,
			expectMatch: false,
		},
		{
			name: "err nil check",
			code: `package main

func example() {
	var err error
	if err == nil {
		println("no error")
	}
}
`,
			expectMatch: false,
		},
		{
			name: "field access slice keeps nil semantics",
			code: `package main

type Data struct {
	Items []string
}

func example() {
	var d Data
	if d.Items == nil {
		println("no items")
	}
}
`,
			expectMatch: false,
		},
		{
			name: "slice with List suffix - detected by type inference",
			code: `package main

func example() {
	var userList []string
	if userList == nil {
		println("empty")
	}
}
`,
			expectMatch: true, // Type inference detects it's a slice
		},
		{
			name: "make slice",
			code: `package main

func example() {
	data := make([]byte, 0)
	if data == nil {
		println("empty")
	}
}
`,
			// Without types the name "data" reads as an any and is left
			// alone; the type checker knows it is a []byte from make, which
			// is never nil, so the comparison is a real finding.
			expectMatch:  false,
			typedDiffers: true,
		},
		{
			name: "function param slice",
			code: `package main

func example(myData []string) {
	if myData == nil {
		println("empty")
	}
}
`,
			expectMatch: true, // Type inference from function parameter
		},
		{
			name: "composite literal slice",
			code: `package main

func example() {
	nums := []int{1, 2, 3}
	if nums == nil {
		println("empty")
	}
}
`,
			expectMatch: true, // Type inference from composite literal
		},
	}

	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		cases[tt.name] = map[string]string{"svc/service.go": tt.code}
	}
	typed := rulestest.RunRuleOnCases(t, rule, nil, cases)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			untyped := rule.AnalyzeFile(createNilSliceContext(t, "service.go", tt.code))
			for mode, violations := range map[string][]*core.Violation{"untyped": untyped, "typed": typed[tt.name]} {
				expectMatch := tt.expectMatch
				if mode == "typed" {
					expectMatch = expectMatch != tt.typedDiffers
				}
				if expectMatch {
					require.NotEmpty(t, violations, "%s: expected violation for: %s", mode, tt.name)
					assert.Equal(t, "nil_slice_compare", violations[0].Context["pattern"])
				} else {
					assert.Empty(t, violations, "%s: expected no violations for: %s", mode, tt.name)
				}
			}
		})
	}
}

// Helper function
func createNilSliceContext(t *testing.T, path, code string) *core.FileContext {
	t.Helper()
	ctx := &core.FileContext{
		Path:    "/" + path,
		RelPath: path,
		Lines:   rulestest.SplitLines(code),
		Content: []byte(code),
	}

	if len(path) > 3 && path[len(path)-3:] == ".go" {
		parser := core.NewParser()
		fset, ast, err := parser.ParseGoFile(path, []byte(code))
		if err != nil {
			t.Fatalf("Failed to parse Go code: %v", err)
		}
		ctx.SetGoAST(fset, ast)
	}

	return ctx
}

// Real repros from glint's own sources: a name from the "looks like a slice"
// list can just as well be a pointer or an unknown type. Guessing by name when
// the file actually declares the variable produced false positives.
func TestNilSliceIgnoresDeclaredVariablesOfUnknownType(t *testing.T) {
	cases := []struct {
		name string
		code string
	}{
		{
			name: "pointer field named results",
			code: `package svc

import "go/ast"

func hasSingleResult(fn *ast.FuncDecl) bool {
	results := fn.Type.Results
	if results == nil {
		return false
	}
	return len(results.List) == 1
}
`,
		},
		{
			name: "pointer parameter named fields",
			code: `package svc

import "go/ast"

func declare(fields *ast.FieldList) {
	if fields == nil {
		return
	}
	_ = fields.List
}
`,
		},
		{
			name: "regexp submatch keeps its documented nil contract",
			code: `package svc

import "regexp"

func find(pattern *regexp.Regexp, content string) string {
	matches := pattern.FindStringSubmatch(content)
	if matches == nil {
		return ""
	}
	return matches[0]
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := createNilSliceContext(t, "svc.go", tc.code)
			violations := NewNilSliceRule().AnalyzeFile(ctx)
			if len(violations) != 0 {
				t.Fatalf("expected no findings, got %d: %s", len(violations), violations[0].Suggestion)
			}
			// With types the pointers are pointers, and the submatch slice
			// comes from a call whose nil contract the rule respects.
			typed := rulestest.RunRuleOnFiles(t, NewNilSliceRule(), map[string]string{"svc/svc.go": tc.code})
			require.Empty(t, typed)
		})
	}
}

// A genuine nil-slice comparison must still be reported.
func TestNilSliceStillReportsDeclaredSlice(t *testing.T) {
	ctx := createNilSliceContext(t, "svc.go", `package svc

func process() int {
	items := []string{}
	if items == nil {
		return 0
	}
	return len(items)
}
`)

	violations := NewNilSliceRule().AnalyzeFile(ctx)
	if len(violations) != 1 {
		t.Fatalf("got %d findings, want 1", len(violations))
	}
	typed := rulestest.RunRuleOnFiles(t, NewNilSliceRule(), map[string]string{"svc/svc.go": string(ctx.Content)})
	require.Len(t, typed, 1)
}

// A variable declared in a sibling file is judged by its declared type. The
// name fallback took the pointer `results` for a slice and suggested len(),
// which does not compile on a pointer.
func TestNilSliceUsesDeclaredTypeFromSiblingFile(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewNilSliceRule(), map[string]string{
		"search/state.go": `package search

type Result struct{}

var results *Result
`,
		"search/check.go": `package search

func missing() bool {
	return results == nil
}
`,
	})
	require.Empty(t, violations)
}

// A slice declared in a sibling file is reported whatever its name.
func TestNilSliceReportsSliceFromSiblingFile(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewNilSliceRule(), map[string]string{
		"search/state.go": `package search

var queue []int
`,
		"search/check.go": `package search

func idle() bool {
	return queue == nil
}
`,
	})
	require.Len(t, violations, 1)
	assert.Equal(t, "search/check.go", violations[0].File)
}

// Without type information a name the file does not declare is unknown: the
// rule stays silent rather than guess a slice from the name.
func TestNilSliceUntypedUndeclaredNameIsSilent(t *testing.T) {
	violations := patterntest.RunRuleOnBrokenFiles(t, NewNilSliceRule(), map[string]string{
		"search/state.go": "package search\n\ntype Result struct{}\n\nvar results *Result\n",
		"search/check.go": `package search

func missing() bool {
	return results == nil
}

func broken() int { return "not an int" }
`,
	})
	require.Empty(t, violations)
}
