package concurrencyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func analyzeQuadraticLoop(t *testing.T, source string) []*core.Violation {
	t.Helper()
	ctx := rulestest.GoFile(t, "scan.go", source)
	return NewQuadraticLoopRule().AnalyzeFile(ctx)
}

// Repro from glint itself: findDuplicateWindows compared every window with every
// other one, which made a 900-file project take minutes instead of seconds.
func TestQuadraticLoopReportsNestedScanOverSameSlice(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

func FindPairs(windows []string) []string {
	var pairs []string
	for i := 0; i < len(windows); i++ {
		for j := i + 1; j < len(windows); j++ {
			if windows[i] == windows[j] {
				pairs = append(pairs, windows[i])
			}
		}
	}
	return pairs
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 6, violations[0].Line)
	assert.Contains(t, violations[0].Message, "windows")
}

// The same shape written with range.
func TestQuadraticLoopReportsNestedRangeOverSameCollection(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

type Item struct {
	ID   string
	Name string
}

func Duplicates(items []Item) []Item {
	var found []Item
	for _, a := range items {
		for _, b := range items {
			if a.ID == b.ID && a.Name != b.Name {
				found = append(found, a)
			}
		}
	}
	return found
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 11, violations[0].Line)
	assert.Contains(t, violations[0].Message, "items")
}

// Two different collections give O(n*m), which is what the code is asking for.
func TestQuadraticLoopIgnoresDifferentCollections(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

func Match(users []string, roles []string) int {
	count := 0
	for _, u := range users {
		for _, r := range roles {
			if u == r {
				count++
			}
		}
	}
	return count
}
`)

	assert.Empty(t, violations)
}

// The inner loop walks the element of the outer one, so it is linear overall.
func TestQuadraticLoopIgnoresNestedDataStructure(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

type Group struct {
	Members []string
}

func Count(groups []Group) int {
	total := 0
	for _, g := range groups {
		for range g.Members {
			total++
		}
	}
	return total
}
`)

	assert.Empty(t, violations)
}

// Repro from glint itself: normalizeLine collapsed spaces by rescanning the
// whole string on every replacement.
func TestQuadraticLoopReportsRescanningReplace(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

import "strings"

func Normalize(line string) string {
	for strings.Contains(line, "  ") {
		line = strings.ReplaceAll(line, "  ", " ")
	}
	return line
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 6, violations[0].Line)
	assert.Contains(t, violations[0].Message, "line")
}

// A loop that shrinks the string by other means is not the rescan pattern.
func TestQuadraticLoopIgnoresPlainReplace(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

import "strings"

func Normalize(line string) string {
	line = strings.ReplaceAll(line, "  ", " ")
	return line
}
`)

	assert.Empty(t, violations)
}

// A nested loop whose body does nothing expensive is cheap enough to leave be.
func TestQuadraticLoopIgnoresTrivialBody(t *testing.T) {
	violations := analyzeQuadraticLoop(t, `package scan

func Count(items []int) int {
	total := 0
	for range items {
		for range items {
			total++
		}
	}
	return total
}
`)

	assert.Empty(t, violations)
}

func TestQuadraticLoopIgnoresTestFiles(t *testing.T) {
	ctx := rulestest.GoFile(t, "scan_test.go", `package scan

func check(items []string) {
	for _, a := range items {
		for _, b := range items {
			if a == b {
				panic("dup")
			}
		}
	}
}
`)

	assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx))
}

// The same shape in TypeScript: for…of over the same array inside itself.
func TestQuadraticLoopReportsNestedFrontendLoop(t *testing.T) {
	ctx := rulestest.TextFile(t, "scan.ts", `export function pairs(items: Item[]) {
  const found: string[] = []
  for (const a of items) {
    for (const b of items) {
      if (a.id !== b.id && a.name === b.name) {
        found.push(a.id)
      }
    }
  }
  return found
}
`)

	violations := NewQuadraticLoopRule().AnalyzeFile(ctx)
	require.Len(t, violations, 1)
	assert.Equal(t, 3, violations[0].Line)
	assert.Contains(t, violations[0].Message, "items")
}

// A brace inside a string does not close the outer loop early.
func TestQuadraticLoopFrontendBraceInString(t *testing.T) {
	ctx := rulestest.TextFile(t, "scan.ts", `export function pairs(items: Item[]) {
  const found: string[] = []
  for (const a of items) {
    const label = '}'
    for (const b of items) {
      if (a.name === b.name) found.push(label)
    }
  }
  return found
}
`)

	violations := NewQuadraticLoopRule().AnalyzeFile(ctx)
	require.Len(t, violations, 1)
	assert.Equal(t, 3, violations[0].Line)
}

// Array methods walk the collection just as a loop does.
func TestQuadraticLoopReportsNestedArrayMethods(t *testing.T) {
	ctx := rulestest.TextFile(t, "scan.ts", `export function duplicates(items: Item[]) {
  return items.filter((a) => {
    return items.some((b) => b.id !== a.id && b.name === a.name)
  })
}
`)

	violations := NewQuadraticLoopRule().AnalyzeFile(ctx)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "items")
}

// Two different collections give O(n*m), which is what the code asks for.
func TestQuadraticLoopIgnoresFrontendCrossJoin(t *testing.T) {
	ctx := rulestest.TextFile(t, "scan.ts", `export function crossJoin(users: string[], roles: string[]) {
  return users.map((user) => roles.filter((role) => role === user))
}
`)

	assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx))
}

// Rescanning a string after each replacement is quadratic in JavaScript too.
func TestQuadraticLoopReportsFrontendRescan(t *testing.T) {
	ctx := rulestest.TextFile(t, "scan.ts", `export function collapse(text: string) {
  let value = text
  while (value.includes("  ")) {
    value = value.replace("  ", " ")
  }
  return value
}
`)

	violations := NewQuadraticLoopRule().AnalyzeFile(ctx)
	require.Len(t, violations, 1)
	assert.Equal(t, 3, violations[0].Line)
	assert.Contains(t, violations[0].Message, "value")
}

// A single replaceAll is the fixed form and must stay silent.
func TestQuadraticLoopIgnoresSingleFrontendReplace(t *testing.T) {
	ctx := rulestest.TextFile(t, "scan.ts", `export function collapse(text: string) {
  return text.replace(/\s+/g, " ")
}
`)

	assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx))
}

// Repro from projectA: a chain of array methods walks the result of the previous
// step, so each pass is linear and the whole chain is not quadratic.
func TestQuadraticLoopIgnoresMethodChain(t *testing.T) {
	ctx := rulestest.TextFile(t, "chart.tsx", `export function series(chartData: Point[]) {
  const values = chartData.map((d) => d.apy).filter((v) => v > 0)
  return values
}
`)

	assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx))
}

// Repro from projectA: narrowing a list step by step is a sequence of passes, not a
// scan inside a scan.
func TestQuadraticLoopIgnoresSequentialFilters(t *testing.T) {
	ctx := rulestest.TextFile(t, "registry.tsx", `export function narrow(operations: Op[], kind: string) {
  let filtered = operations
  filtered = filtered.filter((op) => op.type === 'yield')
  filtered = filtered.filter((op) => op.kind === kind)
  return filtered
}
`)

	assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx))
}

// Repro from projectA: the scan in a condition is over before the block opens,
// so the scan inside the block follows it and is not nested in it.
func TestQuadraticLoopFrontendScanBeforeBlock(t *testing.T) {
	ctx := rulestest.TextFile(t, "overview.tsx", `export function names(items: Item[] | null) {
  if (items && items.some((s) => !s.ok)) {
    return items.map((s) => s.name)
  }
  const label = items.every((s) => s.ok === ')(') ? {
    all: items.filter((s) => s.ok),
  } : null
  if (items.filter((s) => s.ok).length > 1) show({
    all: items.map((s) => s.name),
  })
  return items.filter((s) => s.ok).length > 1 && show({
    all: items.map((s) => s.name),
  })
}
test("names", () => {
  expect(items.map((s) => s.name)).toEqual(expect.objectContaining({
    all: items.map((s) => s.name),
  }))
})
`)

	assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx))
}

// The outer scan names its collection as the inner one does, whatever comes
// before the name.
func TestQuadraticLoopFrontendScanNamesItsCollection(t *testing.T) {
	for name, pair := range map[string][2]string{
		"after a call":      {"return store().items.map((a) => {", "store().items"},
		"group":             {"return this.group(x).rows.map((a) => {", "this.group(x).rows"},
		"field like method": {"this.map.forEach((a) => {", "this.map"},
		"inside such field": {"return cfg.filter.rows.map((a) => {", "cfg.filter.rows"},
		"tight condition":   {"if(ok)items.forEach((a) => {", "items"},
		"after a close":     {"}).sort(byName); items.map((a) => {", "items"},
		"stray close":       {"})); items.map((a) => {", "items"},
		"sorted":            {"return items.filter((s) => s.ok).sort((x, y) => x.n - y.n).map((a) => {", "items"},
		"sorted copy":       {"return items.toSorted(byName).map((a) => {", "items"},
		"reversed":          {"return items.reverse().map((a) => {", "items"},
		"reversed copy":     {"return items.toReversed().map((a) => {", "items"},
		"joined":            {"return items.concat(rest).map((a) => {", "items"},
		"part":              {"return items.slice(1).map((a) => {", "items"},
		"flat map":          {"return items.flatMap((a) => {", "items"},
		"after flat map":    {"return items.flatMap(f).map((a) => {", "items"},
		"long chain":        {"return items.filter((s) => s.ok).map(f).map((a) => {", "items"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := rulestest.TextFile(t, "pairs.ts", pair[0]+"\n  pair("+pair[1]+".find((b) => b.id === a.twin))\n})\n")
			assert.Equal(t, []int{1}, rulestest.ViolationLines(NewQuadraticLoopRule().AnalyzeFile(ctx)))
		})
	}
}

// flatMap walks the collection again as the inner scan too.
func TestQuadraticLoopReportsInnerFlatMap(t *testing.T) {
	ctx := rulestest.TextFile(t, "pairs.ts", "items.forEach((a) => {\n  pair(items.flatMap((b) => b.id === a.twin ? [b] : []))\n})\n")
	assert.Equal(t, []int{1}, rulestest.ViolationLines(NewQuadraticLoopRule().AnalyzeFile(ctx)))
}

// What a call picks out of the collection is another collection.
func TestQuadraticLoopFrontendIgnoresPickedElement(t *testing.T) {
	for _, header := range []string{
		"return items.find((s) => s.ok)!.children.map((a) => {",
		"return items.find((s) => s.ok)?.children.map((a) => {",
		"return items.filter((s) => s.ok)[0].children.map((a) => {",
		"return items.reduce(longest).map((a) => {",
		"items.filter((s) => s.ok).sort(compare((a) => {",
		"return items.slice(0, 3).map((a) => {",
	} {
		ctx := rulestest.TextFile(t, "pairs.ts", header+"\n  pair(items.find((b) => b.id === a.twin))\n})\n")
		assert.Empty(t, NewQuadraticLoopRule().AnalyzeFile(ctx), header)
	}
}

// The scan that opens the block is not always the first one on its line.
func TestQuadraticLoopFrontendScanHoldsBlock(t *testing.T) {
	for name, header := range map[string]string{
		"chain":       "const out = items.filter((s) => s.ok).map((s) => {",
		"after guard": "const out = items.some((s) => s.ok) && items.map((s) => {",
		"optional":    "const out = items.filter((s) => s.ok)?.map((s) => {",
		"non-null":    "const out = items.filter((s) => s.ok)!.map((s) => {",
		"generic":     "const out = items.map<string>((s) => {",
		"flat map":    "const out = items.filter((s) => s.ok).flatMap((s) => {",
		"parenthesis": "const out = items.filter((s) => s.id === ')').map((s) => {",
		"loop head":   "for (const s of items.filter((x) => x.ok)) {",
		"while head":  "while (items.some((x) => x.open)) {",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := rulestest.TextFile(t, "pairs.ts", "if (items.some((x) => x.ok)) {\n"+header+"\n  pair(items.find((x) => x.id === s.twin))\n}\n}\n")
			violations := NewQuadraticLoopRule().AnalyzeFile(ctx)
			require.Len(t, violations, 1)
			assert.Equal(t, 2, violations[0].Line)
		})
	}
}

func TestQuadraticLoopMetadata(t *testing.T) {
	rule := NewQuadraticLoopRule()
	assert.Equal(t, "quadratic-loop", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityMedium, rule.DefaultSeverity())
}
