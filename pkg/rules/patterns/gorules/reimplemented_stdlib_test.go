package gorules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// analyzeStdlibCopies runs the rule on source with and without type
// information; a self-contained file must get the same verdict both ways.
func analyzeStdlibCopies(t *testing.T, source string) []*core.Violation {
	t.Helper()
	untyped := NewReimplementedStdlibRule().AnalyzeFile(rulestest.GoFile(t, "helpers.go", source))
	typed := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{"helpers/helpers.go": source})
	require.Len(t, typed, len(untyped), "typed %v, untyped %v", typed, untyped)
	for i := range typed {
		require.Equal(t, untyped[i].Line, typed[i].Line)
		require.Equal(t, untyped[i].Message, typed[i].Message)
	}
	return untyped
}

// Repro from glint itself: four copies of this helper lived in the tree, and
// each returned an empty string for a negative number.
func TestReimplementedStdlibReportsHandWrittenItoa(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 3, violations[0].Line)
	assert.Contains(t, violations[0].Message, "strconv.Itoa")
}

func TestReimplementedStdlibReportsHandWrittenAtoi(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "strconv.Atoi")
}

func TestReimplementedStdlibReportsLinearSearch(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "slices.Contains")
}

func TestReimplementedStdlibReportsSortedMapKeys(t *testing.T) {
	source := `package helpers

import "sort"

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
`
	variants := []string{`package helpers

import "sort"

func sortedKeys(m map[int]string) []int {
	keys := make([]int, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Ints(keys)
	return keys
}
`, `package helpers

import "slices"

func sortedKeys(m map[string]int) []string {
	var keys []string
	for k := range m { keys = append(keys, k) }
	slices.Sort(keys)
	return keys
}
`, `package helpers

import "sort"

func sortedKeys(m map[string]int) []string {
	keys := []string{}
	for k := range m { keys = append(keys, k) }
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
`}
	cases := map[string]map[string]string{"base": {"helpers.go": source}}
	for i, variant := range variants {
		cases[fmt.Sprintf("variant %d", i)] = map[string]string{"helpers.go": variant}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.23\n"}, cases)
	violations := found["base"]
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "slices.Sorted(maps.Keys(m))")
	assert.Contains(t, violations[0].Suggestion, "returns nil")
	for i := range variants {
		require.Len(t, found[fmt.Sprintf("variant %d", i)], 1, cases[fmt.Sprintf("variant %d", i)]["helpers.go"])
	}
}

func TestReimplementedStdlibIgnoresNonSortedMapKeyCopies(t *testing.T) {
	source := `package helpers

import "sort"

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != "" { keys = append(keys, k) }
	}
	sort.Strings(keys)
	return keys
}
`
	unfiltered := strings.Replace(source, "if k != \"\" { keys = append(keys, k) }", "keys = append(keys, k)", 1)
	variants := []struct{ version, body string }{
		{"1.22", unfiltered},
		{"1.23", source},
		{"1.23", strings.Replace(strings.Replace(unfiltered, "map[string]int", "map[string]string", 1), "keys = append(keys, k)", "keys = append(keys, m[k])", 1)},
		{"1.23", strings.Replace(unfiltered, "sort.Strings(keys)", "sort.Slice(keys, func(i, j int) bool { return keys[i] > keys[j] })", 1)},
		{"1.23", strings.Replace(unfiltered, "sort.Strings(keys)", "sort.Strings(keys)\n\tkeys = append(keys, \"total\")", 1)},
	}
	byVersion := map[string]map[string]map[string]string{"1.22": {}, "1.23": {}}
	for i, tc := range variants {
		byVersion[tc.version][fmt.Sprintf("variant %d", i)] = map[string]string{"helpers.go": tc.body}
	}
	for version, cases := range byVersion {
		found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo " + version + "\n"}, cases)
		for name := range cases {
			if name == "variant 4" {
				if assert.Len(t, found[name], 1, "append after the sort") {
					assert.Contains(t, found[name][0].Message, "keys collects and sorts the keys of m by hand")
				}
				continue
			}
			assert.Empty(t, found[name], "go %s", version)
		}
	}
}

// A loop by index compares the element through a local bound to it, the
// form a slice of large values takes.
func TestReimplementedStdlibReportsLinearSearchByIndex(t *testing.T) {
	for _, source := range []string{`package helpers

type Key struct{ A, B, C, D string }

func contains(items []Key, target Key) bool {
	for i := range items {
		item := &items[i]
		if *item == target {
			return true
		}
	}
	return false
}
`, `package helpers

type Key struct{ A, B, C, D string }

func contains(items []Key, target Key) bool {
	for i := range items {
		item := items[i]
		if target == item {
			return true
		}
	}
	return false
}
`} {
		violations := analyzeStdlibCopies(t, source)
		require.Len(t, violations, 1, source)
		assert.Contains(t, violations[0].Message, "slices.Contains")
	}

	// Over a slice of pointers *item is the pointee, not the element:
	// slices.Contains would compare the pointers.
	assert.Empty(t, analyzeStdlibCopies(t, `package helpers

type Key struct{ A, B, C, D string }

func contains(items []*Key, target Key) bool {
	for i := range items {
		item := items[i]
		if *item == target {
			return true
		}
	}
	return false
}
`))
}

// Go has no built-in abs: for ints the advice is one shared helper instead of
// copies, and the message must not claim a built-in that does not exist.
func TestReimplementedStdlibReportsIntAbs(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "shared abs helper")
	assert.NotContains(t, violations[0].Message, "the built-in abs")
}

func TestReimplementedStdlibReportsFloatAbs(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func absFloat(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "math.Abs")
	assert.NotContains(t, violations[0].Message, "built-in")
}

func TestReimplementedStdlibReportsMin(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func smallest(a int, b int) int {
	if a < b {
		return a
	}
	return b
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "min/max")
}

func TestReimplementedStdlibReportsReverse(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func reverse(items []string) {
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "slices.Reverse")
}

// Ranging over a map is indistinguishable in shape from ranging over a slice,
// but slices.Contains cannot search a map — the advice would be unactionable.
// Repro: linear search over map values must stay silent.
func TestReimplementedStdlibIgnoresMapValueSearch(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func hasValue(m map[string]string, target string) bool {
	for _, v := range m {
		if v == target {
			return true
		}
	}
	return false
}
`)

	assert.Empty(t, violations, "slices.Contains is no replacement for a map scan: %v", violations)
}

// The `i = i / 10` spelling of the division must count the same as `i /= 10`.
func TestReimplementedStdlibReportsItoaWithPlainDivision(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func itoa(i int) string {
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i = i / 10
	}
	return s
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "strconv.Itoa")
}

// A search that returns the position rather than a yes/no answer is a different
// function, and slices.Contains does not replace it.
func TestReimplementedStdlibIgnoresIndexSearch(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

func indexOf(items []string, target string) int {
	for i, item := range items {
		if item == target {
			return i
		}
	}
	return -1
}
`)

	assert.Empty(t, violations)
}

// A search with a condition of its own is not a plain membership test.
func TestReimplementedStdlibIgnoresPredicateSearch(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

import "strings"

func hasPrefixed(items []string, prefix string) bool {
	for _, item := range items {
		if strings.HasPrefix(item, prefix) {
			return true
		}
	}
	return false
}
`)

	assert.Empty(t, violations)
}

// Formatting that already goes through strconv is doing something else.
func TestReimplementedStdlibIgnoresStrconvUser(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

import "strconv"

func padded(i int) string {
	s := strconv.Itoa(i % 10)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}
`)

	assert.Empty(t, violations)
}

// Comparison by a field is domain logic, not min/max.
func TestReimplementedStdlibIgnoresFieldComparison(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

type Item struct{ Weight int }

func heavier(a Item, b Item) Item {
	if a.Weight < b.Weight {
		return b
	}
	return a
}
`)

	assert.Empty(t, violations)
}

// Repro from glint itself: a loop that unpacks the element before comparing a
// field of it asks something slices.Contains cannot answer.
func TestReimplementedStdlibIgnoresFieldMatchSearch(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

type Violation struct{ Severity string }

func hasCritical(items []Violation) bool {
	for _, v := range items {
		if v.Severity == "critical" {
			return true
		}
	}
	return false
}
`)

	assert.Empty(t, violations)
}

// A loop doing more than the comparison is not a membership test either.
func TestReimplementedStdlibIgnoresLoopWithExtraWork(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

import "go/ast"

func returnsErr(results []ast.Expr) bool {
	for _, result := range results {
		if ident, ok := result.(*ast.Ident); ok {
			if ident.Name == "err" {
				return true
			}
		}
	}
	return false
}
`)

	assert.Empty(t, violations)
}

func TestReimplementedStdlibMetadata(t *testing.T) {
	rule := NewReimplementedStdlibRule()
	assert.Equal(t, "reimplemented-stdlib", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityMedium, rule.DefaultSeverity())
}

// Числа словами делят на 10 и 100 ровно как ручной Itoa, но цифра идёт индексом
// в таблицу слов, а не превращается в символ. Репро из projectC (mutator/numwords.go).
func TestReimplementedStdlibKeepsQuietOnNumberToWords(t *testing.T) {
	violations := analyzeStdlibCopies(t, `package helpers

var smallNumbers = []string{"Zero", "One", "Two"}
var tensNames = []string{"", "Ten", "Twenty"}

func spellGroups(n uint64) string {
	var parts []string
	if n >= 100 {
		parts = append(parts, smallNumbers[n/100], "Hundred")
		n %= 100
	}
	switch {
	case n >= 20:
		t := tensNames[n/10]
		if n%10 != 0 {
			t += " " + smallNumbers[n%10]
		}
		parts = append(parts, t)
	case n > 0:
		parts = append(parts, smallNumbers[n])
	}
	return join(parts)
}

func join(parts []string) string {
	out := ""
	for _, p := range parts {
		out += p
	}
	return out
}
`)

	assert.Empty(t, violations, "цифра здесь индекс в таблицу слов, а не символ: %v", violations)
}

// A named map type declared in a sibling file is still a map: ranging over it
// is no linear search slices.Contains could replace. Neither is ranging over
// a package-level map or over a string.
func TestReimplementedStdlibResolvesRangeTargetFromSiblingFile(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"acl/types.go": `package acl

type Roles map[string]string

var allowed = map[string]string{"admin": "admin"}
`,
		"acl/check.go": `package acl

func hasRole(roles Roles, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func isAllowed(role string) bool {
	for _, r := range allowed {
		if r == role {
			return true
		}
	}
	return false
}

func hasRune(s string, want rune) bool {
	for _, c := range s {
		if c == want {
			return true
		}
	}
	return false
}
`,
	})
	require.Empty(t, violations)
}

// A named slice type and a package-level slice declared in a sibling file
// are still linear searches.
func TestReimplementedStdlibReportsSliceSearchAcrossFiles(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"acl/types.go": `package acl

type Names []string

var known = []string{"admin"}
`,
		"acl/check.go": `package acl

func hasName(names Names, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

func isKnown(name string) bool {
	for _, n := range known {
		if n == name {
			return true
		}
	}
	return false
}
`,
	})
	require.Len(t, violations, 2)
	for _, v := range violations {
		assert.Equal(t, "slices.Contains", v.Context["replacement"])
	}
}

// Without type information a range target the file cannot resolve is
// unknown: the rule stays silent rather than assume a slice.
func TestReimplementedStdlibUntypedUnresolvedRangeTargetIsSilent(t *testing.T) {
	violations := patterntest.RunRuleOnBrokenFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"acl/types.go": "package acl\n\ntype Roles map[string]string\n",
		"acl/check.go": `package acl

func hasRole(roles Roles, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func broken() int { return "not an int" }
`,
	})
	require.Empty(t, violations)
}

// A float named in a sibling file is still a float: its abs is math.Abs, not
// the integer helper Go lacks.
func TestReimplementedStdlibResolvesFloatResultFromSiblingFile(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"money/amount.go": "package money\n\ntype Amount float64\n",
		"money/abs.go": `package money

func absAmount(a Amount) Amount {
	if a < 0 {
		return -a
	}
	return a
}
`,
	})
	require.Len(t, violations, 1)
	assert.Equal(t, "math.Abs", violations[0].Context["replacement"])
}

func TestReimplementedStdlibSortedMapKeysOrderAndForms(t *testing.T) {
	bodies := map[string]string{
		"sorting before collection": `func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	sort.Strings(keys)
	for k := range m { keys = append(keys, k) }
	return keys
}
`,
		"different returned slice": `func sortedKeys(m map[string]int, other []string) []string {
	var keys []string
	for k := range m { other = append(other, k) }
	sort.Strings(keys)
	return keys
}
`,
		"make with zero length": `func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0)
	for k := range m { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`,
		"map in a field": `func (s *store) sortedKeys() []string {
	keys := make([]string, 0, len(s.items))
	for k := range s.items { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`,
	}
	cases := make(map[string]map[string]string, len(bodies))
	for name, body := range bodies {
		cases[name] = map[string]string{"helpers.go": "package helpers\n\nimport \"sort\"\n\ntype store struct{ items map[string]int }\n\n" + body}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.23\n"}, cases)
	// Sorting before the keys are collected returns them unsorted.
	assert.Empty(t, found["sorting before collection"])
	// Keys appended to another slice never reach the returned one.
	assert.Empty(t, found["different returned slice"])
	assert.Len(t, found["make with zero length"], 1, "make with zero length")
	assert.Len(t, found["map in a field"], 1, "map in a field")
}

// `keys = nil` starts the collection only when keys is the named result: a
// package-level slice reset and refilled is state the copy keeps for others.
func TestReimplementedStdlibSortedMapKeysResetOfOuterSlice(t *testing.T) {
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod": "module example.com/helpers\n\ngo 1.23\n",
		"helpers.go": `package helpers

import "sort"

var keys []string

func sortedKeys(m map[string]int) []string {
	keys = nil
	for k := range m { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`,
	})
	assert.Empty(t, violations)
}
