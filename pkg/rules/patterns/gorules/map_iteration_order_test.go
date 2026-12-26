package gorules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mapOrderProject(t *testing.T, source string) *core.GoProjectContext {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/order\n\ngo 1.24\n"), 0o644))
	path := filepath.Join(root, "order.go")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o644))

	ctx, err := core.NewFileContextChecked(path, root, []byte(source), core.DefaultConfig())
	require.NoError(t, err)

	project, err := core.LoadGoProject(root, []*core.FileContext{ctx}, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	return project
}

func analyzeMapOrder(t *testing.T, source string) []*core.Violation {
	t.Helper()
	violations, err := NewMapIterationOrderRule().AnalyzeGoProject(mapOrderProject(t, source))
	require.NoError(t, err)
	return violations
}

func analyzeMapOrderCases(t *testing.T, sources map[string]string) map[string][]*core.Violation {
	t.Helper()
	cases := make(map[string]map[string]string, len(sources))
	for name, source := range sources {
		cases[name] = map[string]string{"order.go": source}
	}
	return rulestest.RunRuleOnCases(t, NewMapIterationOrderRule(), nil, cases)
}

// Repro from glint itself: the responsibility areas of a struct were collected
// by ranging over a map and then printed in the finding's message, so the same
// code produced different text on every run.
func TestMapIterationOrderReportsUnsortedCollect(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Areas(detected map[string]bool) []string {
	var areas []string
	for area := range detected {
		areas = append(areas, area)
	}
	return areas
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 5, violations[0].Line)
	assert.Contains(t, violations[0].Message, "areas")
}

// Sorting before the value leaves the function makes the order deterministic.
func TestMapIterationOrderAcceptsSortedCollect(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Areas(detected map[string]bool) []string {
	areas := make([]string, 0, len(detected))
	for area := range detected {
		areas = append(areas, area)
	}
	sort.Strings(areas)
	return areas
}
`)

	assert.Empty(t, violations)
}

func TestMapIterationOrderAcceptsSlicesSort(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Areas(detected map[string]int) []string {
	var areas []string
	for area := range detected {
		areas = append(areas, area)
	}
	slices.Sort(areas)
	return areas
}
`)

	assert.Empty(t, violations)
}

// A slice that never leaves the function cannot leak the order to a caller.
func TestMapIterationOrderIgnoresLocalOnlySlice(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Count(detected map[string]bool) int {
	var areas []string
	for area := range detected {
		areas = append(areas, area)
	}
	return len(areas)
}
`)

	assert.Empty(t, violations)
}

// Ranging over a slice keeps its order; only maps are unordered.
func TestMapIterationOrderIgnoresSliceRange(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Copy(items []string) []string {
	var out []string
	for _, item := range items {
		out = append(out, item)
	}
	return out
}
`)

	assert.Empty(t, violations)
}

// Building a message by concatenating map entries has the same problem.
func TestMapIterationOrderReportsStringAccumulation(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Describe(detected map[string]bool) string {
	message := ""
	for area := range detected {
		message += area + ", "
	}
	return message
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "message")
}

// Aggregation does not depend on the order the map is walked in.
func TestMapIterationOrderIgnoresOrderIndependentAggregation(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Total(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}
`)

	assert.Empty(t, violations)
}

// Collecting into a map keeps no order to leak.
func TestMapIterationOrderIgnoresMapToMap(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Invert(source map[string]string) map[string]string {
	result := make(map[string]string)
	for key, value := range source {
		result[value] = key
	}
	return result
}
`)

	assert.Empty(t, violations)
}

func TestMapIterationOrderMetadata(t *testing.T) {
	rule := NewMapIterationOrderRule()
	assert.Equal(t, "map-iteration-order", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.False(t, rule.RequiresSSA())
}

// Сортировка через собственный хелпер — та же гарантия порядка, что и sort.Strings.
// Репро из projectC: scheduler/xe_refresher.go собирает пары и зовёт sortOrderPairs.
func TestMapIterationOrderAcceptsSortHelper(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func sortPairs(pairs [][2]string) {
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0] < pairs[j][0] })
}

func Pairs(unique map[[2]string]bool) [][2]string {
	pairs := make([][2]string, 0, len(unique))
	for pair := range unique {
		pairs = append(pairs, pair)
	}
	sortPairs(pairs)
	return pairs
}
`)
	assert.Empty(t, violations, "срез отсортирован перед возвратом: %v", violations)
}

// Repro from a real project: the configuration was chosen by walking a map and
// returning the first entry whose key matched loosely, so the same binary got a
// different configuration from run to run.
func TestMapIterationOrderReportsFirstMatchReturn(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "strings"

func Config(profiles map[string]int, binary string) int {
	for name, profile := range profiles {
		if strings.Contains(binary, name) {
			return profile
		}
	}
	return 0
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 6, violations[0].Line)
	assert.Contains(t, violations[0].Message, "picks")
}

// The same choice made through an outer variable and a break.
func TestMapIterationOrderReportsFirstMatchBreak(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Pick(profiles map[string]int, limit int) int {
	chosen := 0
	for _, profile := range profiles {
		if profile < limit {
			chosen = profile
			break
		}
	}
	return chosen
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 5, violations[0].Line)
}

// A lookup by key equality picks the one entry that can match: map keys are
// unique, so the walk order changes nothing.
func TestMapIterationOrderAcceptsKeyEqualityLookup(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Lookup(profiles map[string]int, want string) int {
	for name, profile := range profiles {
		if name == want {
			return profile
		}
	}
	return 0
}
`)

	assert.Empty(t, violations)
}

// An existence check returns the same answer whatever the order.
func TestMapIterationOrderAcceptsExistenceCheck(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func AnyOver(profiles map[string]int, limit int) bool {
	for _, profile := range profiles {
		if profile > limit {
			return true
		}
	}
	return false
}
`)

	assert.Empty(t, violations)
}

// Picking the maximum is order-independent: the comparison, not the walk,
// decides the winner.
func TestMapIterationOrderAcceptsMaximumSearch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Best(profiles map[string]int) int {
	best := 0
	for _, profile := range profiles {
		if profile > best {
			best = profile
		}
	}
	return best
}
`)

	assert.Empty(t, violations)
}

// False positive from a real project: a duplicate is found by comparing an
// identity field of the value. Such a field is treated as unique, the way a map
// key is, so the walk order does not decide the answer.
func TestMapIterationOrderAcceptsValueIdentityLookup(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Article struct {
	URL string
}

func Find(seen map[string]*Article, want *Article) *Article {
	for _, existing := range seen {
		if existing.URL == want.URL {
			return existing
		}
	}
	return nil
}
`)

	assert.Empty(t, violations)
}

// False positive from a real project: the function has already refused every
// case but one, so the loop takes the single entry left — there is nothing to
// choose between.
func TestMapIterationOrderAcceptsSingleEntryTake(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "errors"

func Only(matches map[string]int) (int, error) {
	if len(matches) > 1 {
		return 0, errors.New("ambiguous")
	}
	for _, match := range matches {
		return match, nil
	}
	return 0, errors.New("empty")
}
`)

	assert.Empty(t, violations)
}

// Passing the collected keys to a call hands their order on as surely as
// returning them does.
func TestMapIterationOrderReportsCollectPassedToCall(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"fmt"
	"strings"
)

func Print(m map[string]int) {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	fmt.Println(strings.Join(keys, ","))
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "keys")
}

// Printing inside the loop writes the entries in walk order.
func TestMapIterationOrderReportsPrintInsideLoop(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"fmt"
	"io"
)

func Dump(w io.Writer, m map[string]int) {
	for k, v := range m {
		fmt.Fprintf(w, "%s=%d\n", k, v)
	}
}

func Show(m map[string]int) {
	for k := range m {
		fmt.Println(k)
	}
}
`)

	require.Len(t, violations, 2)
	assert.Equal(t, "map_iteration_output", violations[0].Context["pattern"])
	assert.Equal(t, "map_iteration_output", violations[1].Context["pattern"])
}

// A builder filled in walk order and returned carries the order out.
func TestMapIterationOrderReportsBuilderThatLeaves(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "strings"

func Render(m map[string]int) string {
	var sb strings.Builder
	for k := range m {
		sb.WriteString(k)
	}
	return sb.String()
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, "map_iteration_output", violations[0].Context["pattern"])
}

// A builder whose content never leaves the function keeps the order inside.
func TestMapIterationOrderIgnoresBuilderThatStays(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "strings"

func Width(m map[string]int) int {
	var sb strings.Builder
	for k := range m {
		sb.WriteString(k)
	}
	return sb.Len()
}

func Quiet(m map[string]int) {
	for range m {
		println()
	}
}
`)

	assert.Empty(t, violations)
}

// Concatenating string variables is text as much as concatenating literals.
func TestMapIterationOrderReportsConcatenationOfKeys(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Join(m map[string]int) string {
	out := ""
	for k := range m {
		out += k
	}
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "out")
}

func sortableKeys(t *testing.T, gomod, source string) []any {
	t.Helper()
	project := rulestest.Project(t, map[string]string{"go.mod": gomod, "order/order.go": source})
	violations, err := NewMapIterationOrderRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	marks := make([]any, 0, len(violations))
	for _, v := range violations {
		marks = append(marks, v.Context["sortable_keys"])
	}
	return marks
}

const orderGoMod = "module example.com/order\n\ngo 1.24\n"

// The fixer sorts the keys with slices.Sorted(maps.Keys(m)); the rule marks the
// loops where that compiles and keeps the meaning.
func TestMapIterationOrderMarksSortableKeys(t *testing.T) {
	collect := func(keyType, body string) string {
		return `package order

type point struct{ X, Y int }

type accountID int64

func Keys(m map[` + keyType + `]int) []` + keyType + ` {
	var out []` + keyType + `
	for k, v := range m {
		out = append(out, k)
		_ = v
` + body + `	}
	return out
}
`
	}

	cases := map[string]map[string]string{
		"string":     {"order.go": collect("string", "")},
		"named key":  {"order.go": collect("accountID", "")},
		"struct key": {"order.go": collect("point", "")},
		"edited map": {"order.go": collect("string", "\t\tdelete(m, k)\n")},
		"body value": {"order.go": collect("string", "\t\tv := 1\n\t\t_ = v\n")},
		"shadowed slices": {"order.go": `package order

var slices = 1

func Keys(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
`},
	}
	marks := func(violations []*core.Violation) []any {
		result := make([]any, 0, len(violations))
		for _, v := range violations {
			result = append(result, v.Context["sortable_keys"])
		}
		return result
	}
	found := rulestest.RunRuleOnCases(t, NewMapIterationOrderRule(), map[string]string{"go.mod": orderGoMod}, cases)
	assert.Equal(t, []any{true}, marks(found["string"]))
	assert.Equal(t, []any{true}, marks(found["named key"]))
	assert.Equal(t, []any{nil}, marks(found["struct key"]), "a struct key is not cmp.Ordered")
	assert.Equal(t, []any{nil}, marks(found["edited map"]), "a loop that edits the map sees the edits")
	assert.Equal(t, []any{nil}, marks(found["body value"]), "the value lookup would clash with the body's own v")
	oldGo := rulestest.RunRuleOnCases(t, NewMapIterationOrderRule(), map[string]string{"go.mod": "module example.com/order\n\ngo 1.22\n"}, map[string]map[string]string{"old Go": {"order.go": collect("string", "")}})
	assert.Equal(t, []any{nil}, marks(oldGo["old Go"]), "slices.Sorted needs Go 1.23")
	assert.Equal(t, []any{nil}, marks(found["shadowed slices"]), "slices must name the package")
}

// The column pins the loop for the fixer.
func TestMapIterationOrderReportsColumn(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Keys(m map[string]int) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
`)
	require.Len(t, violations, 1)
	assert.Equal(t, 2, violations[0].Column)
}

// A predicate over the collected values answers yes or no; the walk order
// cannot come out of it.
func TestMapIterationOrderIgnoresCollectPassedToPredicate(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func anyLong(names []string) bool {
	for _, name := range names {
		if len(name) > 10 {
			return true
		}
	}
	return false
}

func HasLong(m map[string]int) bool {
	var names []string
	for k := range m {
		names = append(names, k)
	}
	return anyLong(names)
}
`)

	assert.Empty(t, violations)
}

// Keys collected to fetch or update a batch go to a callee that treats them as
// a set: a lookup keyed by id or a query with `= ANY($1)` answers the same
// whatever order the ids come in. Only a call that writes the values out
// carries their order to the outside.
func TestMapIterationOrderIgnoresCollectPassedToBatchCall(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "context"

type priceClient interface {
	Prices(ctx context.Context, ids []string) (map[string]float64, error)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (int64, error)
}

func Refresh(ctx context.Context, client priceClient, wanted map[string]bool) (map[string]float64, error) {
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	return client.Prices(ctx, ids)
}

func Relabel(ctx context.Context, db execer, labels map[string]string) error {
	addresses := make([]string, 0, len(labels))
	names := make([]string, 0, len(labels))
	for address, label := range labels {
		addresses = append(addresses, address)
		names = append(names, label)
	}
	_, err := db.ExecContext(ctx, "UPDATE t SET label = v.label FROM unnest($1, $2) AS v(address, label)", addresses, names)
	return err
}
`)

	assert.Empty(t, violations)
}

// Handing the collected keys to a writer that leaves the function prints them
// in walk order.
func TestMapIterationOrderReportsCollectWrittenOut(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"fmt"
	"io"
	"strings"
)

func Dump(w io.Writer, m map[string]int) {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	fmt.Fprintln(w, strings.Join(keys, ","))
}

func Local(m map[string]int) int {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	var sb strings.Builder
	fmt.Fprint(&sb, keys)
	return sb.Len()
}
`)

	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "keys")
	assert.Equal(t, 11, violations[0].Line)
}

// A loop over the keys reads the entry through a local bound to it: the
// choice and the output still follow the walk.
func TestMapIterationOrderFollowsEntryBoundByKey(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"fmt"
	"io"
)

func Pick(profiles map[string]int, limit int) int {
	chosen := 0
	for k := range profiles {
		p := profiles[k]
		if p < limit {
			chosen = p
			break
		}
	}
	return chosen
}

func Dump(w io.Writer, counts map[string]int) {
	for k := range counts {
		v := counts[k]
		fmt.Fprintln(w, v)
	}
}
`)

	var lines []int
	for _, v := range violations {
		lines = append(lines, v.Line)
	}
	assert.Equal(t, []int{10, 21}, lines)
}

// A slice declared inside the map loop lives one iteration: it holds the
// entries of one map value, which the walk order does not touch. Repro from an
// inventory that joined the commands of each hook event, sorted in the loop
// body.
func TestMapIterationOrderIgnoresSliceOfOneIteration(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"sort"
	"strings"
)

type entry struct{ Extra string }

type group struct{ Commands []string }

func Describe(hooks map[string][]group, out map[string]*entry) {
	for event, groups := range hooks {
		var cmds []string
		for _, g := range groups {
			cmds = append(cmds, g.Commands...)
		}
		sort.Strings(cmds)
		out[event].Extra = strings.Join(cmds, "; ")
	}
	for event, groups := range hooks {
		var first []string
		for _, g := range groups {
			first = append(first, g.Commands[0])
		}
		out[event].Extra = strings.Join(first, "; ")
	}
}
`)

	assert.Empty(t, violations)
}

// The same slice filled by an inner walk over a map still takes that walk's
// order.
func TestMapIterationOrderReportsSliceOfOneIterationFilledFromInnerMap(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "strings"

type entry struct{ Extra string }

func Describe(hooks map[string]map[string]bool, out map[string]*entry) {
	for event, commands := range hooks {
		var cmds []string
		for cmd := range commands {
			cmds = append(cmds, cmd)
		}
		out[event].Extra = strings.Join(cmds, "; ")
	}
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 10, violations[0].Line)
	assert.Contains(t, violations[0].Message, "cmds")
}

// Repro of a real finding: a closure keeps the first report for each line and
// the loop over a map of owners feeds it messages naming the owner. Two owners
// sharing a line race for it, and the walk decides whose name the report
// carries - the order of the reports is sorted, their text is not stable.
func TestMapIterationOrderReportsDedupWinnerInClosure(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"cmp"
	"slices"
)

type Report struct {
	Line int
	Text string
}

func Collect(owners map[string][]int) []Report {
	taken := make(map[int]bool)
	var out []Report
	add := func(line int, text string) {
		if taken[line] {
			return
		}
		taken[line] = true
		out = append(out, Report{Line: line, Text: text})
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, "line is written by "+owner)
		}
	}
	slices.SortFunc(out, func(a, b Report) int { return cmp.Compare(a.Line, b.Line) })
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 25, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
	assert.Equal(t, "add", violations[0].Context["variable"])
}

// The same race through a method: the first owner noted at a position keeps it.
func TestMapIterationOrderReportsDedupWinnerInMethod(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type collector struct {
	byPos map[string]string
}

func (c *collector) note(pos, owner string) {
	if _, ok := c.byPos[pos]; ok {
		return
	}
	c.byPos[pos] = owner
}

func Owners(files map[string]string) map[string]string {
	c := &collector{byPos: map[string]string{}}
	for name, pos := range files {
		c.note(pos, name)
	}
	return c.byPos
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A guard that only lets the first value in, written into a map the caller
// passed: the caller sees the winner.
func TestMapIterationOrderReportsDedupWinnerInFunctionOnParameter(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func remember(seen map[int]string, pos int, who string) {
	if seen[pos] == "" {
		seen[pos] = who
	}
}

func Claim(claims map[string]int, seen map[int]string) {
	for who, pos := range claims {
		remember(seen, pos, who)
	}
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 11, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// Deduplicating on the map key itself: a map holds a key once, so no two
// entries race for the same slot.
func TestMapIterationOrderAcceptsDedupOnMapKey(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Report struct {
	Owner string
	Text  string
}

func Collect(owners map[string]string) []Report {
	taken := make(map[string]bool)
	var out []Report
	add := func(owner, text string) {
		if taken[owner] {
			return
		}
		taken[owner] = true
		out = append(out, Report{Owner: owner, Text: text})
	}
	for owner, text := range owners {
		add(owner, text)
	}
	return out
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// Walking the keys in a defined order makes the first one the same every run.
func TestMapIterationOrderAcceptsDedupOverSortedKeys(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"maps"
	"slices"
)

type Report struct {
	Line int
	Text string
}

func Collect(owners map[string][]int) []Report {
	taken := make(map[int]bool)
	var out []Report
	add := func(line int, text string) {
		if taken[line] {
			return
		}
		taken[line] = true
		out = append(out, Report{Line: line, Text: text})
	}
	for _, owner := range slices.Sorted(maps.Keys(owners)) {
		for _, line := range owners[owner] {
			add(line, "line is written by "+owner)
		}
	}
	return out
}
`)

	assert.Empty(t, violations)
}

// The kept value carries nothing of the entry beyond the deduplication key:
// whichever entry wins, the report reads the same.
func TestMapIterationOrderAcceptsDedupWithoutEntryInValue(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"cmp"
	"slices"
)

type Report struct {
	Line int
	Text string
}

type Site struct{ Line int }

func Collect(sites map[string]Site) []Report {
	taken := make(map[int]bool)
	var out []Report
	add := func(line int, text string) {
		if taken[line] {
			return
		}
		taken[line] = true
		out = append(out, Report{Line: line, Text: text})
	}
	for _, site := range sites {
		add(site.Line, "line is written twice")
	}
	slices.SortFunc(out, func(a, b Report) int { return cmp.Compare(a.Line, b.Line) })
	return out
}
`)

	assert.Empty(t, violations)
}

// Without a deduplication every entry lands in the result, and a sort on the
// whole value leaves nothing to the walk.
func TestMapIterationOrderAcceptsSortedCollectWithoutDedup(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"cmp"
	"slices"
)

type Report struct {
	Line int
	Text string
}

func Collect(owners map[string][]int) []Report {
	var out []Report
	add := func(line int, text string) {
		out = append(out, Report{Line: line, Text: text})
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, "line is written by "+owner)
		}
	}
	slices.SortFunc(out, func(a, b Report) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Text, b.Text))
	})
	return out
}
`)

	assert.Empty(t, violations)
}

// A winner nobody reads after the loop is not output.
func TestMapIterationOrderAcceptsDedupThatStaysLocal(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Count(owners map[string][]int) int {
	taken := make(map[int]string)
	n := 0
	add := func(line int, text string) {
		if _, ok := taken[line]; ok {
			return
		}
		taken[line] = text
		n++
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	return n
}
`)

	assert.Empty(t, violations)
}

// A lookup in a map the callee never fills is a filter, not a claim: every
// entry that passes it is kept.
func TestMapIterationOrderAcceptsLookupWithoutClaim(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int, allowed map[int]bool) []string {
	var out []string
	add := func(line int, text string) {
		if allowed[line] {
			out = append(out, text)
		}
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.Sort(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// A seen map the callee makes itself starts empty on every call: no entry
// claims a slot another one could want.
func TestMapIterationOrderAcceptsSeenMapOfOneCall(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type pair struct {
	line  int
	owner string
}

type book struct {
	pairs map[pair]bool
}

func (b *book) record(lines []int, owner string) {
	seen := map[int]bool{}
	for _, line := range lines {
		if seen[line] {
			continue
		}
		seen[line] = true
		b.pairs[pair{line, owner}] = true
	}
}

func Record(owners map[string][]int) map[pair]bool {
	b := &book{pairs: map[pair]bool{}}
	for owner, lines := range owners {
		b.record(lines, owner)
	}
	return b.pairs
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// A seen map of one iteration only deduplicates the entry's own values: the
// entries of the map never meet in it.
func TestMapIterationOrderAcceptsDedupWithinOneIteration(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "fmt"

func remember(seen map[int]string, pos int, who string) {
	if seen[pos] == "" {
		seen[pos] = who
	}
}

func Claim(claims map[string][]int) {
	for who, positions := range claims {
		seen := map[int]string{}
		for _, pos := range positions {
			remember(seen, pos, who)
		}
		fmt.Println(who, seen)
	}
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// The winner kept in package state outlives the call that chose it.
func TestMapIterationOrderReportsDedupWinnerInPackageState(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

var claimed = map[int]string{}

func Load(claims map[string]int) {
	for who, pos := range claims {
		claim(pos, who)
	}
}

func claim(pos int, who string) {
	if _, ok := claimed[pos]; ok {
		return
	}
	claimed[pos] = who
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 7, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A slot claimed by a counter: the first call raises it, the later ones
// return.
func TestMapIterationOrderReportsDedupWinnerOnCounterClaim(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) []string {
	counts := map[int]int{}
	var out []string
	add := func(line int, text string) {
		if counts[line] > 0 {
			return
		}
		counts[line]++
		out = append(out, text)
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.Sort(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The slot is computed inside the callee from what the call passes, and the
// value is built in a local first.
func TestMapIterationOrderReportsDedupWinnerThroughDerivedSlot(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Site struct{ Line int }

type Report struct {
	Line int
	Text string
}

func Collect(owners map[string][]Site) []Report {
	taken := map[int]bool{}
	var out []Report
	add := func(at Site, text string) {
		line := at.Line
		if taken[line] {
			return
		}
		taken[line] = true
		report := Report{Line: line, Text: text}
		out = append(out, report)
	}
	for owner, sites := range owners {
		for _, site := range sites {
			add(site, "written by "+owner)
		}
	}
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 24, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// Keeping the largest value of a slot is a comparison, not a claim: the
// result is the same in any order.
func TestMapIterationOrderAcceptsBestPerSlot(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type File struct{ Line, Size int }

func keep(best map[int]int, line, size int) {
	if best[line] < size {
		best[line] = size
	}
}

func Largest(files map[string]File) map[int]int {
	best := map[int]int{}
	for _, f := range files {
		keep(best, f.Line, f.Size)
	}
	return best
}
`)

	assert.Empty(t, violations)
}

// A test of the slot that does not stop the write - here it counts the
// repeats - keeps every entry.
func TestMapIterationOrderAcceptsCountedDuplicates(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"cmp"
	"slices"
)

type Report struct {
	Line int
	Text string
}

func Collect(owners map[string][]int) ([]Report, int) {
	seen := map[int]bool{}
	dups := 0
	var out []Report
	add := func(line int, text string) {
		if seen[line] {
			dups++
		}
		seen[line] = true
		out = append(out, Report{Line: line, Text: text})
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.SortFunc(out, func(a, b Report) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Text, b.Text))
	})
	return out, dups
}
`)

	assert.Empty(t, violations)
}

// A callee's own variable that happens to share a name with an escaping one
// of the caller is not the caller's.
func TestMapIterationOrderAcceptsCalleeLocalTarget(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func note(seen map[int]bool, line int, who string) {
	if seen[line] {
		return
	}
	seen[line] = true
	var out string
	out = who
	_ = out
}

func Collect(claims map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	for who, line := range claims {
		note(seen, line, who)
	}
	return out
}
`)

	assert.Empty(t, violations)
}

// The entry reaches the kept value through a variadic parameter.
func TestMapIterationOrderReportsDedupWinnerThroughVariadic(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "strings"

func Collect(owners map[string][]int) map[int]string {
	taken := map[int]string{}
	add := func(line int, parts ...string) {
		if _, ok := taken[line]; ok {
			return
		}
		taken[line] = strings.Join(parts, "")
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, "written by ", owner)
		}
	}
	return taken
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 15, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The winner is kept as a key: which owners make it into the set is the walk.
func TestMapIterationOrderReportsDedupWinnerKeptAsIndex(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func Winners(owners map[string][]int) map[string]bool {
	claimed := map[int]bool{}
	winners := map[string]bool{}
	claim := func(line int, owner string) {
		if claimed[line] {
			return
		}
		claimed[line] = true
		winners[owner] = true
	}
	for owner, lines := range owners {
		for _, line := range lines {
			claim(line, owner)
		}
	}
	return winners
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 15, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The callee walks what it is given and skips a claimed slot with continue;
// the entry reaches the kept value only through that walk.
func TestMapIterationOrderReportsDedupWinnerInCalleeLoop(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Site struct {
	Line  int
	Owner string
}

type book struct {
	seen   map[int]bool
	owners map[int]string
}

func (b *book) claim(sites []Site) {
	for _, s := range sites {
		if b.seen[s.Line] {
			continue
		}
		b.seen[s.Line] = true
		b.owners[s.Line] = s.Owner
	}
}

func Claim(bySource map[string][]Site) map[int]string {
	b := &book{seen: map[int]bool{}, owners: map[int]string{}}
	for _, sites := range bySource {
		b.claim(sites)
	}
	return b.owners
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 26, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A method of the entry claims a slot in shared state: the slot is one field
// of the entry, the kept value another.
func TestMapIterationOrderReportsDedupWinnerInEntryMethod(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type File struct {
	Line int
	Name string
}

func (f *File) claim(owners map[int]string) {
	if _, ok := owners[f.Line]; ok {
		return
	}
	owners[f.Line] = f.Name
}

func Owners(files map[string]*File) map[int]string {
	owners := map[int]string{}
	for _, f := range files {
		f.claim(owners)
	}
	return owners
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 18, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// State of the entry itself is claimed only by that entry: the entries of the
// map never meet in it.
func TestMapIterationOrderAcceptsPerEntryState(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "fmt"

type File struct {
	firsts map[int]string
}

func (f *File) note(line int, who string) {
	if _, ok := f.firsts[line]; ok {
		return
	}
	f.firsts[line] = who
}

func Note(files map[string]*File, hits map[string][]int) {
	for name, f := range files {
		for _, line := range hits[name] {
			f.note(line, name)
		}
		fmt.Println(f.firsts)
	}
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// A write before the test of the slot runs on every call.
func TestMapIterationOrderAcceptsWriteBeforeGuard(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) ([]string, int) {
	seen := map[int]bool{}
	unique := 0
	var all []string
	add := func(line int, text string) {
		all = append(all, text)
		if seen[line] {
			return
		}
		seen[line] = true
		unique++
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.Sort(all)
	return all, unique
}
`)

	assert.Empty(t, violations)
}

// The kept value is the field the slot is built from: whoever wins, the same
// value is kept.
func TestMapIterationOrderAcceptsValueOfTheSlotField(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

type Site struct {
	Line  int
	Owner string
}

func Lines(bySource map[string][]Site) []int {
	taken := map[int]bool{}
	var out []int
	add := func(site Site) {
		if taken[site.Line] {
			return
		}
		taken[site.Line] = true
		out = append(out, site.Line)
	}
	for _, sites := range bySource {
		for _, site := range sites {
			add(site)
		}
	}
	slices.Sort(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// The seen map is the entry's group, shared by every entry of that group: the
// comma-ok test reads the group's slot, and the entries of one group race.
func TestMapIterationOrderReportsDedupWinnerInSharedGroupMap(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Hit struct {
	Group string
	Line  int
}

func claim(seen map[int]string, line int, who string) {
	if _, ok := seen[line]; ok {
		return
	}
	seen[line] = who
}

func Claim(hits map[string]Hit, index map[string]map[int]string) {
	for who, h := range hits {
		claim(index[h.Group], h.Line, who)
	}
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The seen map is picked by the loop key: each entry fills a map of its own,
// and no two entries meet in one.
func TestMapIterationOrderAcceptsSeenMapOfTheKey(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type pkgState struct {
	firsts map[string]string
}

func resolve(firsts map[string]string, byName map[string][]string) {
	for name, callees := range byName {
		if _, done := firsts[name]; done {
			continue
		}
		firsts[name] = callees[0]
	}
}

func Resolve(dirs map[string]*pkgState, decls map[string]map[string][]string) {
	for dir, byName := range decls {
		resolve(dirs[dir].firsts, byName)
	}
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// The entry is written only in the branch where the slot is already taken:
// every later entry overwrites it, so the last one wins - an overwrite, not a
// first-wins claim.
func TestMapIterationOrderAcceptsWriteInTakenBranch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type queue struct {
	pending map[int]bool
	again   map[int]string
}

func (q *queue) Queue(src map[string]int) {
	for name, slot := range src {
		q.push(slot, name)
	}
}

func (q *queue) push(slot int, name string) {
	if q.pending[slot] {
		q.again[slot] = name
		return
	}
	q.pending[slot] = true
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// A test that leaves an else branch: the else branch is where the slot is
// free, and the entry kept there is the first one.
func TestMapIterationOrderReportsDedupWinnerInElseBranch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) ([]string, int) {
	seen := map[int]bool{}
	dups := 0
	var out []string
	add := func(line int, text string) {
		if seen[line] {
			dups++
		} else {
			seen[line] = true
			out = append(out, text)
		}
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.Sort(out)
	return out, dups
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 19, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The kept value is built from the slot alone, through a local: whoever wins,
// the same value is kept.
func TestMapIterationOrderAcceptsValueOfTheSlotThroughLocal(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type File struct{ Path string }

type Entry struct{ Path string }

type tree struct{ entries map[string]*Entry }

func (t *tree) Load(files map[string]File) {
	for _, f := range files {
		t.adopt(f.Path)
	}
}

func (t *tree) adopt(p string) {
	if t.entries[p] != nil {
		return
	}
	e := &Entry{Path: p}
	t.entries[p] = e
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// The slot is built from the map key in a local of the loop: unique per entry.
func TestMapIterationOrderAcceptsSlotFromKeyThroughCallerLocal(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Entry struct {
	Path string
	Name string
}

type tree struct{ entries map[string]*Entry }

func (t *tree) Load(names map[string]string) {
	for dir, n := range names {
		p := dir + "/" + n
		t.adopt(p, n)
	}
}

func (t *tree) adopt(p, name string) {
	if t.entries[p] != nil {
		return
	}
	t.entries[p] = &Entry{Path: p, Name: name}
}
`)

	for _, v := range violations {
		assert.NotEqual(t, "map_iteration_dedup_winner", v.Context["pattern"])
	}
}

// The entry reaches the call through an element of the map value's slice.
func TestMapIterationOrderReportsDedupWinnerFromNestedElement(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

type Hit struct {
	Line int
	Who  string
}

func Owners(bySource map[string][]Hit) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, who string) {
		if seen[line] {
			return
		}
		seen[line] = true
		out = append(out, who)
	}
	for _, hits := range bySource {
		for _, h := range hits {
			add(h.Line, h.Who)
		}
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 22, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A generic callee is found through its origin.
func TestMapIterationOrderReportsDedupWinnerInGenericFunction(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func keep[K comparable, V any](dst map[K]V, k K, v V) {
	if _, ok := dst[k]; ok {
		return
	}
	dst[k] = v
}

func Owners(src map[string]int) map[int]string {
	out := map[int]string{}
	for name, slot := range src {
		keep(out, slot, name)
	}
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 13, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A closure bound with var x = func(...) is the same callee.
func TestMapIterationOrderReportsDedupWinnerInVarClosure(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Pick(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	var add = func(slot int, name string) {
		if seen[slot] {
			return
		}
		seen[slot] = true
		out = append(out, name)
	}
	for name, slot := range src {
		add(slot, name)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 16, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A value looked up by the key is not the key: two entries can hold the same
// line, so the slot is shared.
func TestMapIterationOrderReportsDedupWinnerOnValueLookedUpByKey(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

type Site struct{ Line int }

func Owners(sites map[string]Site) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, who string) {
		if seen[line] {
			return
		}
		seen[line] = true
		out = append(out, who)
	}
	for owner := range sites {
		site := sites[owner]
		add(site.Line, owner)
	}
	slices.Sort(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 19, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A local built up from itself is followed once: the entry still reaches the
// kept value through it.
func TestMapIterationOrderReportsDedupWinnerThroughReassignedLocal(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Owners(owners map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, who string) {
		if seen[line] {
			return
		}
		seen[line] = true
		label := "by "
		label = label + who
		out = append(out, label)
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.Sort(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 19, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The entry reaches the call through a local the loop declares from it.
func TestMapIterationOrderReportsDedupWinnerThroughLoopLocal(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Owners(claims map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, label string) {
		if seen[line] {
			return
		}
		seen[line] = true
		out = append(out, label)
	}
	for owner, line := range claims {
		label := "by " + owner
		add(line, label)
	}
	slices.Sort(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The write after a guard that marks the slot in its branch and goes on runs
// for every entry: every value is kept, none wins.
func TestMapIterationOrderAcceptsWriteAfterGuardBranch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) ([]string, int) {
	seen := map[int]bool{}
	unique := 0
	var all []string
	add := func(line int, text string) {
		if !seen[line] {
			seen[line] = true
			unique++
		}
		all = append(all, text)
	}
	for owner, lines := range owners {
		for _, line := range lines {
			add(line, owner)
		}
	}
	slices.Sort(all)
	return all, unique
}
`)

	assert.Empty(t, violations)
}

// The claim reads the target through comma-ok in the guard's init: the value
// written while the slot is free is the first entry's.
func TestMapIterationOrderReportsDedupWinnerOnCommaOkClaim(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func first(dst map[int]string, slot int, val string) {
	if _, ok := dst[slot]; !ok {
		dst[slot] = val
	}
}

func Fill(dst map[int]string, src map[string]int) {
	for name, slot := range src {
		first(dst, slot, name)
	}
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 11, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The caller passes the slot's own value as the kept value (p := n; adopt(p,
// n)): whoever wins, the same value is kept.
func TestMapIterationOrderAcceptsValueThatIsTheSlotArgument(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Entry struct {
	Path string
	Name string
}

type Tree struct{ entries map[string]*Entry }

func (t *Tree) Reconcile(listing map[string][]string) {
	for dir, names := range listing {
		for _, n := range names {
			p := n
			_ = dir
			t.adopt(p, n)
		}
	}
}

func (t *Tree) adopt(p, name string) {
	if t.entries[p] != nil {
		return
	}
	t.entries[p] = &Entry{Path: p, Name: name}
}
`)

	assert.Empty(t, violations)
}

// A value filled from the same argument as a field of the slot is more than
// the slot: adopt(e, e) keyed by e.ID keeps e.Name of the first entry.
func TestMapIterationOrderReportsDedupWinnerOnFieldOfSlotArgument(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Item struct {
	ID   int
	Name string
}

type Index struct{ names map[int]string }

func (x *Index) Fill(groups map[string]Item) {
	for _, it := range groups {
		x.adopt(it, it)
	}
}

func (x *Index) adopt(key, item Item) {
	if _, ok := x.names[key.ID]; ok {
		return
	}
	x.names[key.ID] = item.Name
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 12, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A copy of the slot's value written again (p = strings.ToLower(p)) is no
// longer that value: "A" and "a" share the slot and keep different names.
func TestMapIterationOrderReportsDedupWinnerOnRewrittenSlotCopy(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "strings"

type Tree struct{ names map[string]string }

func (t *Tree) Reconcile(listing map[string][]string) {
	for _, names := range listing {
		for _, n := range names {
			p := n
			p = strings.ToLower(p)
			t.adopt(p, n)
		}
	}
}

func (t *Tree) adopt(p, name string) {
	if _, ok := t.names[p]; ok {
		return
	}
	t.names[p] = name
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 12, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A variadic value filled from the slot and from more of the entry keeps the
// rest: adopt(n, dir, n) keeps the dir of the first entry with that n.
func TestMapIterationOrderReportsDedupWinnerOnVariadicBesideSlotArgument(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Tree struct{ parts map[string][]string }

func (t *Tree) Reconcile(listing map[string][]string) {
	for dir, names := range listing {
		for _, n := range names {
			t.adopt(n, dir, n)
		}
	}
}

func (t *Tree) adopt(p string, parts ...string) {
	if t.parts[p] != nil {
		return
	}
	t.parts[p] = parts
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 8, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The slot is the name the previous entry left (last = n after the call):
// a copy assigned after the call is not the value it is called with.
func TestMapIterationOrderReportsDedupWinnerOnSlotOfPreviousEntry(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Tree struct {
	next    map[string]string
	ignored map[string]bool
}

func (t *Tree) Reconcile(listing map[string][]string) {
	var last string
	for _, names := range listing {
		for _, n := range names {
			if _, skip := t.ignored[n]; skip {
				continue
			}
			t.adopt(last, n)
			last = n
		}
	}
}

func (t *Tree) adopt(p, name string) {
	if _, ok := t.next[p]; ok {
		return
	}
	t.next[p] = name
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 15, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A counter that counts the repeats in the taken branch and leaves: the
// first owner is kept after the guard, where the counter starts.
func TestMapIterationOrderReportsDedupWinnerAfterCountedRepeat(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type book struct {
	count map[int]int
	first map[int]string
}

func (b *book) note(line int, who string) {
	if b.count[line] > 0 {
		b.count[line]++
		return
	}
	b.count[line] = 1
	b.first[line] = who
}

func Owners(owners map[string][]int) *book {
	b := &book{count: map[int]int{}, first: map[int]string{}}
	for who, lines := range owners {
		for _, l := range lines {
			b.note(l, who)
		}
	}
	return b
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 21, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The branch that claims the slot keeps the value and leaves; nothing after
// the guard fills the slot, so the branch is the free one.
func TestMapIterationOrderReportsDedupWinnerInFreeBranchThatLeaves(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, who string) {
		if !seen[line] {
			seen[line] = true
			out = append(out, who)
			return
		}
		out = append(out[:0:0], out...)
	}
	for who, lines := range owners {
		for _, line := range lines {
			add(line, who)
		}
	}
	slices.Sort(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 18, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// continue leaves only the callee's own loop: the append after the loop runs
// on every call.
func TestMapIterationOrderAcceptsWriteAfterCalleeLoopContinue(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

type Site struct{ Line int }

type book struct {
	seen   map[int]bool
	owners []string
}

func (b *book) claim(sites []Site, who string) {
	for _, s := range sites {
		if b.seen[s.Line] {
			continue
		}
		b.seen[s.Line] = true
	}
	b.owners = append(b.owners, who)
}

func Claim(bySource map[string][]Site) []string {
	b := &book{seen: map[int]bool{}}
	for who, sites := range bySource {
		b.claim(sites, who)
	}
	return b.owners
}
`)

	assert.Empty(t, violations)
}

// break leaves only the closure's own loop: the write after the loop runs on
// every call.
func TestMapIterationOrderAcceptsWriteAfterCalleeLoopBreak(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Collect(src map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(lines []int, who string) {
		for _, l := range lines {
			if seen[l] {
				break
			}
			seen[l] = true
		}
		out = append(out, who)
	}
	for who, lines := range src {
		add(lines, who)
	}
	sort.Strings(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// break stops the callee's loop at a claimed slot; the write after the guard
// in the same loop runs only while the slot is free.
func TestMapIterationOrderReportsDedupWinnerInCalleeLoopAfterBreak(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Collect(src map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(lines []int, who string) {
		for _, l := range lines {
			if seen[l] {
				break
			}
			seen[l] = true
			out = append(out, who)
		}
	}
	for who, lines := range src {
		add(lines, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 18, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// break in a switch leaves the switch, not the loop: the write after the
// switch runs for every line.
func TestMapIterationOrderAcceptsWriteAfterSwitchBreak(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Collect(src map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(lines []int, who string) {
		for _, l := range lines {
			switch {
			case l > 0:
				if seen[l] {
					break
				}
				seen[l] = true
			}
			out = append(out, who)
		}
	}
	for who, lines := range src {
		add(lines, who)
	}
	sort.Strings(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// A slot looked up by the key (owner[f]) is a value of the key, which keys
// may share: the first file of each owner wins.
func TestMapIterationOrderReportsDedupWinnerOnSlotLookedUpByKey(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(owner map[string]string, files map[string]int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(slot, who string) {
		if seen[slot] {
			return
		}
		seen[slot] = true
		out = append(out, who)
	}
	for f := range files {
		add(owner[f], f)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 16, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The seen map handed in is the entry's own (perOwner[who]): no two entries
// meet in it.
func TestMapIterationOrderAcceptsSeenMapParameterOfTheEntry(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func remember(seen map[int]bool, firsts map[int]string, pos int, who string) {
	if seen[pos] {
		return
	}
	seen[pos] = true
	firsts[pos] = who
}

func Claim(claims map[string][]int, perOwner map[string]map[int]bool, firsts map[int]string) {
	for who, lines := range claims {
		for _, pos := range lines {
			remember(perOwner[who], firsts, pos, who)
		}
	}
}
`)

	assert.Empty(t, violations)
}

// Seen maps handed in as a variadic list hold more than the entry's own map:
// the shared one decides the winner.
func TestMapIterationOrderReportsDedupWinnerOnVariadicSeenMaps(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

func remember(firsts map[int]string, pos int, who string, seen ...map[int]bool) {
	if seen[0][pos] {
		return
	}
	seen[0][pos] = true
	firsts[pos] = who
}

func Claim(claims map[string][]int, perOwner map[string]map[int]bool, shared map[int]bool, firsts map[int]string) {
	for who, lines := range claims {
		for _, pos := range lines {
			remember(firsts, pos, who, perOwner[who], shared)
		}
	}
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 14, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A guard with an empty branch stops nothing: every entry is kept.
func TestMapIterationOrderAcceptsGuardWithEmptyBranch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, who string) {
		if seen[line] {
		}
		seen[line] = true
		out = append(out, who)
	}
	for who, lines := range owners {
		for _, line := range lines {
			add(line, who)
		}
	}
	slices.Sort(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// A return in a function literal inside the callee leaves only that literal:
// the write after its call runs on every call.
func TestMapIterationOrderAcceptsWriteAfterNestedFuncReturn(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "slices"

func Collect(owners map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(lines []int, who string) {
		claim := func(line int) {
			if seen[line] {
				return
			}
			seen[line] = true
		}
		for _, line := range lines {
			claim(line)
		}
		out = append(out, who)
	}
	for who, lines := range owners {
		add(lines, who)
	}
	slices.Sort(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// continue in a switch leaves the loop body, not the case: the write after
// the switch runs only for a free slot.
func TestMapIterationOrderReportsDedupWinnerAfterContinueInSwitch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Collect(src map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(lines []int, who string) {
		for _, l := range lines {
			switch {
			case l > 0:
				if seen[l] {
					continue
				}
				seen[l] = true
			}
			out = append(out, who)
		}
	}
	for who, lines := range src {
		add(lines, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 21, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// continue Outer from the inner loop skips the rest of the outer body: the
// write after the inner loop runs only when every slot was free.
func TestMapIterationOrderReportsDedupWinnerAfterLabeledContinue(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Collect(src map[string][][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(groups [][]int, who string) {
	Outer:
		for i := 0; i < len(groups); i++ {
		Inner:
			for _, l := range groups[i] {
				if l < 0 {
					break Inner
				}
				if seen[l] {
					continue Outer
				}
				seen[l] = true
			}
			out = append(out, who)
		}
	}
	for who, groups := range src {
		add(groups, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 25, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A function literal before the guard does not hold it: the return leaves
// the callee, and the write after the guard runs only for a free slot.
func TestMapIterationOrderReportsDedupWinnerAfterSiblingFuncLiteral(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"slices"
	"strings"
)

func Collect(owners map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(line int, who string) {
		clean := func(s string) string { return strings.TrimSpace(s) }
		if seen[line] {
			return
		}
		seen[line] = true
		out = append(out, clean(who))
	}
	for who, lines := range owners {
		for _, line := range lines {
			add(line, who)
		}
	}
	slices.Sort(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 21, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The write sits in the branch where the slot is free and the slot is marked
// after the if: the polarity of the test, not where the mark sits, tells the
// free branch.
func TestMapIterationOrderReportsDedupWinnerWrittenBeforeMark(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 15, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The then branch marks a free slot and the else branch leaves on a taken
// one: the write after the if runs only for the first entry of a slot.
func TestMapIterationOrderReportsDedupWinnerAfterElseThatLeaves(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			seen[slot] = true
		} else {
			return
		}
		out = append(out, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A goto forward past the write skips it for a taken slot, as a return would.
func TestMapIterationOrderReportsDedupWinnerAfterForwardGoto(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if seen[slot] {
			goto done
		}
		seen[slot] = true
		out = append(out, who)
	done:
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 17, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// break in a case skips the rest of the case: the write after the guard in the
// same case runs only for a free slot.
func TestMapIterationOrderReportsDedupWinnerAfterBreakInCase(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string, kind int) {
		switch kind {
		case 1:
			if seen[slot] {
				break
			}
			seen[slot] = true
			out = append(out, who)
		}
	}
	for who, slot := range src {
		add(slot, who, 1)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 19, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// break in a select clause skips the rest of the clause: the write after the
// guard in the same clause runs only for a free slot.
func TestMapIterationOrderReportsDedupWinnerAfterBreakInSelect(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int, ch chan int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		select {
		case <-ch:
			if seen[slot] {
				break
			}
			seen[slot] = true
			out = append(out, who)
		default:
		}
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 20, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// break leaves only the select: the write after the select runs on every call.
func TestMapIterationOrderAcceptsWriteAfterSelectBreak(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func All(src map[string]int, ch chan int) []string {
	seen := map[int]bool{}
	var all []string
	add := func(slot int, who string) {
		select {
		case <-ch:
			if seen[slot] {
				break
			}
			seen[slot] = true
		default:
		}
		all = append(all, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(all)
	return all
}
`)

	assert.Empty(t, violations)
}

// The write in the free branch is never followed by a mark on its path: the
// slot stays free, and every entry is written.
func TestMapIterationOrderAcceptsFreeWriteNeverMarked(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func All(src map[string]int) []string {
	seen := map[int]bool{}
	var all []string
	add := func(slot int, who string) {
		if !seen[slot] {
			all = append(all, who)
		} else {
			seen[slot] = true
		}
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(all)
	return all
}
`)

	assert.Empty(t, violations)
}

// A comma-ok test that the slot is absent: the then branch is the free one,
// whatever follows the if.
func TestMapIterationOrderReportsDedupWinnerInAbsentBranch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if _, ok := seen[slot]; !ok {
			out = append(out, who)
		}
		seen[slot] = true
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 15, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A test that the slot is taken and the run is strict keeps the first entry
// of a slot on a strict run: a condition that reads nothing of the slot or the
// entry does not hide the claim.
func TestMapIterationOrderReportsDedupWinnerBehindUnrelatedCondition(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int, strict bool) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if seen[slot] && strict {
			return
		}
		seen[slot] = true
		out = append(out, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 16, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The if init copies the slot's value, and the test reads the copy.
func TestMapIterationOrderReportsDedupWinnerOnCopiedLookup(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	owner := map[int]string{}
	var out []string
	add := func(slot int, who string) {
		if prev := owner[slot]; prev != "" {
			return
		}
		owner[slot] = who
		out = append(out, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 16, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// Both sides of && say the slot is taken: the test says so too.
func TestMapIterationOrderReportsDedupWinnerOnTwoTestsOfTheSlot(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int) []string {
	owner := map[int]string{}
	var out []string
	add := func(slot int, who string) {
		if prev, ok := owner[slot]; ok && prev != "" {
			return
		}
		owner[slot] = who
		out = append(out, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 16, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A condition beside the slot, left of && or right of ||, leaves the decision
// to the slot on a run where it holds.
func TestMapIterationOrderReportsDedupWinnerBesideConditionOnEitherSide(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int, strict, quiet bool) ([]string, []string) {
	seen := map[int]bool{}
	heard := map[int]bool{}
	var out, said []string
	add := func(slot int, who string) {
		if strict && seen[slot] {
			return
		}
		seen[slot] = true
		out = append(out, who)
	}
	say := func(slot int, who string) {
		if heard[slot] || quiet {
			return
		}
		heard[slot] = true
		said = append(said, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	for who, slot := range src {
		say(slot, who)
	}
	sort.Strings(out)
	sort.Strings(said)
	return out, said
}
`)

	require.Len(t, violations, 2)
	assert.Equal(t, 24, violations[0].Line)
	assert.Equal(t, 27, violations[1].Line)
}

// The test reads the slot's value in a way that does not tell a free slot
// from a taken one, so the free span of the guard decides: the entries kept
// for a slot are those up to the first heavy one, which the order picks.
func TestMapIterationOrderReportsDedupWinnerOnGuardOnValueOfTakenSlot(t *testing.T) {
	source := `package order

import "sort"

type mark struct{ weight int }

func All(src map[string]int, limit int) []string {
	seen := map[int]mark{}
	var all []string
	add := func(slot int, who string) {
		if prev, ok := seen[slot]; ok && prev.weight > limit {
			return
		}
		seen[slot] = mark{weight: len(who)}
		all = append(all, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(all)
	return all
}
`
	violations := analyzeMapOrder(t, source)

	require.Len(t, violations, 1)
	assert.Equal(t, dedupCallLine(source), violations[0].Line)
}

// The slot is filled in one branch only: the run that fills it keeps the
// first entry.
func TestMapIterationOrderReportsDedupWinnerMarkedInElseBranch(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int, dryRun bool) ([]string, int) {
	seen := map[int]bool{}
	skipped := 0
	var out []string
	add := func(slot int, who string) {
		if seen[slot] {
			return
		}
		if dryRun {
			skipped++
		} else {
			seen[slot] = true
		}
		out = append(out, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out, skipped
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 21, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The write in the free branch sits in an else; the slot is filled after the
// if.
func TestMapIterationOrderReportsDedupWinnerWrittenInNestedElse(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string]int, muted bool) ([]string, int) {
	seen := map[int]bool{}
	skipped := 0
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			if muted {
				skipped++
			} else {
				out = append(out, who)
			}
		}
		seen[slot] = true
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out, skipped
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 20, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// The guard sits in a function literal inside the callee: its return leaves
// that literal, past the write.
func TestMapIterationOrderReportsDedupWinnerInNestedLiteral(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func Firsts(src map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(lines []int, who string) {
		put := func(line int) {
			if seen[line] {
				return
			}
			seen[line] = true
			out = append(out, who)
		}
		for _, line := range lines {
			put(line)
		}
	}
	for who, lines := range src {
		add(lines, who)
	}
	sort.Strings(out)
	return out
}
`)

	require.Len(t, violations, 1)
	assert.Equal(t, 21, violations[0].Line)
	assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
}

// A repeat stops the program: no entry wins a slot.
func TestMapIterationOrderAcceptsRepeatThatExits(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import (
	"os"
	"sort"
)

func All(src map[string]int) []string {
	seen := map[int]bool{}
	var all []string
	add := func(slot int, who string) {
		if seen[slot] {
			os.Exit(1)
		}
		seen[slot] = true
		all = append(all, who)
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(all)
	return all
}
`)

	assert.Empty(t, violations)
}

// One branch fills the slot and the other keeps the entry: a run that keeps
// entries never fills a slot, and every entry is kept.
func TestMapIterationOrderAcceptsMarkAndWriteOnSeparateBranches(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

func All(src map[string]int, dryRun bool) []string {
	seen := map[int]bool{}
	var all []string
	add := func(slot int, who string) {
		if seen[slot] {
			return
		}
		if dryRun {
			seen[slot] = true
		} else {
			all = append(all, who)
		}
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(all)
	return all
}
`)

	assert.Empty(t, violations)
}

// dedupGuardSource is a callee add that returns at the test when it says the
// slot is taken, or keeps the entry in the then branch when it says the slot
// is free; the call add(slot, who) sits on line 22.
func dedupGuardSource(test string, takenThen bool) string {
	branch := `			return
		}
		seen[slot] = true
		count[slot]++
		at[slot] = &who
		out = append(out, who)
`
	if !takenThen {
		branch = `			seen[slot] = true
			count[slot]++
			at[slot] = &who
			out = append(out, who)
		}

`
	}
	return `package order

import "sort"

var strict bool

func Firsts(src map[string]int) ([]string, map[int]*string) {
	seen := map[int]bool{}
	count := map[int]int{}
	at := map[int]*string{}
	var out []string
	add := func(slot int, who string) {
		if ` + test + ` {
` + branch + `	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out, at
}
`
}

// Each spelling of a test that the slot is taken or free - a comparison with
// true or false, with 0 or 1, the constant on either side, a negated one -
// tells the free branch as plainly as seen[slot] does.
func TestMapIterationOrderReportsDedupWinnerOnGuardForms(t *testing.T) {
	forms := []struct {
		test      string
		takenThen bool
	}{
		{"seen[slot] == true", true},
		{"seen[slot] != false", true},
		{"true == seen[slot]", true},
		{"count[slot] >= 1", true},
		{"0 < count[slot]", true},
		{"1 <= count[slot]", true},
		{"0 != count[slot]", true},
		{"!(at[slot] == nil)", true},
		{"nil != at[slot]", true},
		{"_, ok := seen[slot]; ok == true", true},
		{"seen[slot] == false", false},
		{"seen[slot] != true", false},
		{"false == seen[slot]", false},
		{"count[slot] < 1", false},
		{"count[slot] <= 0", false},
		{"1 > count[slot]", false},
		{"0 >= count[slot]", false},
		{"0 == count[slot]", false},
		{"!(at[slot] != nil)", false},
		{"_, ok := seen[slot]; ok == false", false},
		{"_, ok := seen[slot]; !(ok != false)", false},
	}
	sources := make(map[string]string, len(forms))
	for _, form := range forms {
		sources[form.test] = dedupGuardSource(form.test, form.takenThen)
	}
	found := analyzeMapOrderCases(t, sources)
	for _, form := range forms {
		t.Run(form.test, func(t *testing.T) {
			violations := found[form.test]
			require.Len(t, violations, 1)
			assert.Equal(t, 22, violations[0].Line)
			assert.Equal(t, "map_iteration_dedup_winner", violations[0].Context["pattern"])
		})
	}
}

// A comparison of the count with another constant than 0 or 1 (count[slot] >
// 2) does not say free or taken: the guard is read as it was before the paths
// were followed - the span its branch leaves or fills.
func TestMapIterationOrderReportsDedupWinnerOnGuardOnCountAboveOne(t *testing.T) {
	forms := []struct {
		test      string
		takenThen bool
	}{
		{"count[slot] > 2", true},
		{"count[slot] >= 2", true},
		{"count[slot] < 2", false},
	}
	for _, form := range forms {
		t.Run(form.test, func(t *testing.T) {
			violations := analyzeMapOrder(t, dedupGuardSource(form.test, form.takenThen))

			require.Len(t, violations, 1)
			assert.Equal(t, 22, violations[0].Line)
		})
	}
}

// A comparison of something else than the slot with 0 sits beside the slot:
// the slot still decides.
func TestMapIterationOrderReportsDedupWinnerBesideComparisonOfAnotherValue(t *testing.T) {
	violations := analyzeMapOrder(t, dedupGuardSource("!seen[slot] && len(src) > 0", false))

	require.Len(t, violations, 1)
	assert.Equal(t, 22, violations[0].Line)
}

// Presence compared with a flag of the run reads like a condition beside the
// slot: on a run where the flag is set, the test beside it keeps the first
// entry.
func TestMapIterationOrderReportsDedupWinnerBesidePresenceComparedWithFlag(t *testing.T) {
	violations := analyzeMapOrder(t, dedupGuardSource("prev, ok := at[slot]; prev != nil || ok == strict", true))

	require.Len(t, violations, 1)
	assert.Equal(t, 22, violations[0].Line)
}

// dedupCalleeSource puts body into a callee add(slot, who) that the loop over
// src calls; seen, count and idx are maps the entries share, out the result.
func dedupCalleeSource(body string) string {
	return `package order

import (
	"errors"
	"math"
	"sort"
)

var strict bool

var errRepeat = errors.New("repeat")

func withLock(f func()) { f() }

func advance(p *int) { *p++ }

type cursor struct {
	n, m int
	at   *cursor
}

func (c *cursor) bump() { c.n++ }

const base = 1

func Firsts(src map[string]int) []string {
	seen := map[int]bool{}
	count := map[int]int{}
	idx := map[int]int{}
	owners := map[*int]bool{}
	shift := len(src)
	var out []string
	_, _, _, _, _ = seen, count, idx, owners, shift
	add := func(slot int, who string) {
` + body + `
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}

var late = math.MaxInt8
`
}

// dedupCallLine returns the line of the call add(..., who) in the source.
func dedupCallLine(source string) int {
	for i, line := range strings.Split(source, "\n") {
		if call := strings.TrimSpace(line); strings.HasPrefix(call, "add(") && strings.HasSuffix(call, ", who)") {
			return i + 1
		}
	}
	return 0
}

// Where the paths do not tell - the slot variable moves on after the test, the
// slot is cleared again, a write or a mark sits in a function literal, the test
// does not say free or taken - the guard is read as it was before the paths
// were followed. A probe for a free slot (for !seen[slot] fails, slot++) keeps
// every entry; so does a slot filled and cleared again.
func TestMapIterationOrderAcceptsDedupWhereThePathsDoNotTell(t *testing.T) {
	bodies := map[string]string{
		"probe": `		for {
			if !seen[slot] {
				break
			}
			slot++
		}
		seen[slot] = true
		out = append(out, who)`,
		"probe past select": `		for {
			select {
			default:
			}
			if !seen[slot] {
				break
			}
			slot++
		}
		seen[slot] = true
		out = append(out, who)`,
		"probe past switch": `	loop:
		for {
			switch {
			case !seen[slot]:
				break loop
			}
			if !seen[slot] {
				break loop
			}
			slot++
		}
		seen[slot] = true
		out = append(out, who)`,
		"count cleared": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot]++
		count[slot]--`,
		"flag cleared": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		seen[slot] = false`,
		"probe by addition": `		for {
			if !seen[slot] {
				break
			}
			slot += 1
		}
		seen[slot] = true
		out = append(out, who)`,
		"count taken down": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot]++
		count[slot] -= 1`,
		"count reset": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot]++
		count[slot] = 0`,
		"flag deleted": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		delete(seen, slot)`,
		"probe stepped in for post": `		for ; ; slot++ {
			if !seen[slot] {
				break
			}
		}
		seen[slot] = true
		out = append(out, who)`,
		"probe stepped before test": `		slot--
		for {
			slot++
			if !seen[slot] {
				break
			}
		}
		seen[slot] = true
		out = append(out, who)`,
		"probe stepped through pointer": `		for {
			if !seen[slot] {
				break
			}
			advance(&slot)
		}
		seen[slot] = true
		out = append(out, who)`,
		"probe by offset": `		i := 0
		for ; ; i++ {
			if !seen[slot+i] {
				break
			}
		}
		seen[slot+i] = true
		out = append(out, who)`,
		"count taken down by subtraction": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot]++
		count[slot] = count[slot] - 1`,
		"map cleared": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		clear(seen)`,
		"map replaced": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		seen = map[int]bool{}`,
		"flag cleared from variable": `		off := false
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		seen[slot] = off`,
		"flag flipped after else that leaves": `		if !seen[slot] {
			seen[slot] = true
		} else {
			return
		}
		out = append(out, who)
		seen[slot] = !seen[slot]`,
		"count never below zero": `		if count[slot] >= 0 {
			out = append(out, who)
		}
		count[slot]++`,
		"count never negative": `		if !(count[slot] < 0) {
			out = append(out, who)
		}
		count[slot]++`,
		"count below two before fill": `		if count[slot] < 2 {
			out = append(out, who)
		}
		count[slot]++`,
		"count at two jumps": `		if count[slot] >= 2 {
			goto done
		}
		count[slot]++
		out = append(out, who)
	done:`,
	}
	sources := make(map[string]string, len(bodies))
	for name, body := range bodies {
		sources[name] = dedupCalleeSource(body)
	}
	found := analyzeMapOrderCases(t, sources)
	for name := range bodies {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, found[name])
		})
	}
}

// A method that probes for a free port from the one asked for starts every
// service: the port it fills is not the one it tested first.
func TestMapIterationOrderAcceptsProbeForFreePortInMethod(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

type Pool struct {
	used  map[int]bool
	names []string
}

func (p *Pool) place(pos int, name string) {
	for {
		if !p.used[pos] {
			break
		}
		pos++
	}
	p.used[pos] = true
	p.names = append(p.names, name)
}

func (p *Pool) PlaceAll(want map[string]int) []string {
	for name, pos := range want {
		p.place(pos, name)
	}
	sort.Strings(p.names)
	return p.names
}
`)

	assert.Empty(t, violations)
}

// The same cases the paths do not tell, where the guard read as before keeps
// the first entry of a slot: a write or a mark in a function literal - a defer,
// a literal called at once, a callback - a test of presence against a flag, a
// test of the value beside presence, a guard inside a literal of the if init.
func TestMapIterationOrderReportsDedupWinnerWhereThePathsDoNotTell(t *testing.T) {
	bodies := map[string]string{
		"write deferred": `		if seen[slot] {
			return
		}
		seen[slot] = true
		defer func() { out = append(out, who) }()`,
		"write in literal called at once": `		if seen[slot] {
			return
		}
		seen[slot] = true
		func() { out = append(out, who) }()`,
		"write in callback": `		if seen[slot] {
			return
		}
		seen[slot] = true
		withLock(func() { out = append(out, who) })`,
		"mark deferred": `		if seen[slot] {
			return
		}
		defer func() { seen[slot] = true }()
		out = append(out, who)`,
		"presence against flag": `		if _, ok := seen[slot]; ok == strict {
			return
		}
		seen[slot] = true
		out = append(out, who)`,
		"value beside presence": `		if n, ok := idx[slot]; ok && n >= 0 {
			return
		}
		idx[slot] = len(out)
		out = append(out, who)`,
		"guard in literal of init": `		if err := func() error {
			if seen[slot] {
				return errRepeat
			}
			return nil
		}(); err != nil {
			return
		}
		seen[slot] = true
		out = append(out, who)`,
	}
	sources := make(map[string]string, len(bodies))
	for name, body := range bodies {
		sources[name] = dedupCalleeSource(body)
	}
	found := analyzeMapOrderCases(t, sources)
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			violations := found[name]
			require.Len(t, violations, 1)
			assert.Equal(t, dedupCallLine(source), violations[0].Line)
		})
	}
}

// A local set once before the test is the slot tested and filled; a write
// every entry makes between the free branch and the mark leaves the write of
// the branch the first entry's alone.
func TestMapIterationOrderReportsDedupWinnerAroundPathsThatTell(t *testing.T) {
	bodies := map[string]string{
		"slot set before test": `		at := slot % 8
		if !seen[at] {
			out = append(out, who)
		}
		seen[at] = true`,
		"write of every entry before mark": `		if !seen[slot] {
			out = append(out, who)
		}
		out = append(out, who+"/")
		seen[slot] = true`,
		"count filled after write": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot]++`,
		"filled with a zero beside": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot], idx[slot] = true, 0`,
		"other map deleted": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		delete(count, slot)`,
		"seen map read": `		if !seen[slot] && seen != nil {
			out = append(out, who)
		}
		for range seen {
		}
		idx[slot] = len(seen)
		seen[slot] = true`,
	}
	sources := make(map[string]string, len(bodies))
	for name, body := range bodies {
		sources[name] = dedupCalleeSource(body)
	}
	found := analyzeMapOrderCases(t, sources)
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			violations := found[name]
			require.Len(t, violations, 1)
			assert.Equal(t, dedupCallLine(source), violations[0].Line)
		})
	}
}

// A probe for a free slot through a field of a cursor keeps every entry.
func TestMapIterationOrderAcceptsProbeThroughFieldOfCursor(t *testing.T) {
	violations := analyzeMapOrder(t, `package order

import "sort"

type cursor struct{ n int }

func All(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(c cursor, who string) {
		for {
			if !seen[c.n] {
				break
			}
			c.n++
		}
		seen[c.n] = true
		out = append(out, who)
	}
	for who, slot := range src {
		add(cursor{slot}, who)
	}
	sort.Strings(out)
	return out
}
`)

	assert.Empty(t, violations)
}

// A goto back to the label of the loop over a queue works as a continue: the
// first owner of a slot wins, as the free span of the guard says.
func TestMapIterationOrderReportsDedupWinnerBehindGotoBack(t *testing.T) {
	source := `package order

import "sort"

func Firsts(src map[string][]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slots []int, who string) {
		queue := append([]int(nil), slots...)
	next:
		for len(queue) > 0 {
			s := queue[0]
			queue = queue[1:]
			if seen[s] {
				goto next
			}
			seen[s] = true
			out = append(out, who)
		}
	}
	for who, slots := range src {
		add(slots, who)
	}
	sort.Strings(out)
	return out
}
`
	violations := analyzeMapOrder(t, source)

	require.Len(t, violations, 1)
	assert.Equal(t, dedupCallLine(source), violations[0].Line)
}

// The paths decide a free branch that only fills the slot afterwards when
// the slot is spelled with constants and with values of the callee nothing
// writes, the seen map is only filled with a mark of that slot, and labels
// are left only forward or by break and continue.
func TestMapIterationOrderReportsDedupWinnerWhereThePathsAreSure(t *testing.T) {
	bodies := map[string]string{
		"slot with literal": `		if !seen[slot+1] {
			out = append(out, who)
		}
		seen[slot+1] = true`,
		"slot with constant": `		if !seen[slot+base] {
			out = append(out, who)
		}
		seen[slot+base] = true`,
		"slot negated": `		if !seen[-slot] {
			out = append(out, who)
		}
		seen[-slot] = true`,
		"slot in field of local": `		c := cursor{n: slot}
		if !seen[c.n] {
			out = append(out, who)
		}
		seen[c.n] = true`,
		"repeat continues labeled loop": `	outer:
		for i := 0; i < 1; i++ {
			if !seen[slot] {
				seen[slot] = true
			} else {
				continue outer
			}
			out = append(out, who)
		}`,
	}
	sources := make(map[string]string, len(bodies))
	for name, body := range bodies {
		sources[name] = dedupCalleeSource(body)
	}
	found := analyzeMapOrderCases(t, sources)
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			violations := found[name]
			require.Len(t, violations, 1)
			assert.Equal(t, dedupCallLine(source), violations[0].Line)
		})
	}
}

// Anything else leaves the guard to its free span, which says nothing of a
// free branch that only fills the slot afterwards: a slot spelled with a call,
// with a variable or a constant from outside the callee, a pointer, a field
// behind a pointer, a variable ranged into or bumped by a method; a seen map
// counted or filled at another slot, or added to.
func TestMapIterationOrderAcceptsDedupWhereThePathsAreNotSure(t *testing.T) {
	bodies := map[string]string{
		"slot through conversion": `		if !seen[int(slot)] {
			out = append(out, who)
		}
		seen[int(slot)] = true`,
		"slot shifted from outside": `		if !seen[slot+shift] {
			out = append(out, who)
		}
		seen[slot+shift] = true`,
		"slot by pointer": `		p := &slot
		if !owners[p] {
			out = append(out, who)
		}
		owners[p] = true`,
		"slot behind pointer field": `		c := cursor{at: &cursor{n: slot}}
		if !seen[c.at.n] {
			out = append(out, who)
		}
		seen[c.at.n] = true`,
		"slot bumped by method": `		c := cursor{n: slot}
		for {
			if !seen[c.n] {
				break
			}
			c.bump()
		}
		seen[c.n] = true
		out = append(out, who)`,
		"slot ranged into": `		for _, slot = range []int{slot + 1} {
		}
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true`,
		"slot keyed by range": `		for slot = range []int{slot} {
		}
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true`,
		"slot shifted by package variable": `		if !seen[slot+late] {
			out = append(out, who)
		}
		seen[slot+late] = true`,
		"slot shifted by imported constant": `		if !seen[slot+math.MaxInt8] {
			out = append(out, who)
		}
		seen[slot+math.MaxInt8] = true`,
		"neighbour counted": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot]++
		count[slot+1]++`,
		"neighbour filled": `		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		seen[slot+1] = true`,
		"other field filled": `		c := cursor{n: slot, m: slot + 1}
		if !seen[c.n] {
			out = append(out, who)
		}
		seen[c.n] = true
		seen[c.m] = true`,
		"field of other cursor filled": `		c, d := cursor{n: slot}, cursor{n: slot + 1}
		if !seen[c.n] {
			out = append(out, who)
		}
		seen[c.n] = true
		seen[d.n] = true`,
		"slot below filled": `		if !seen[slot+1] {
			out = append(out, who)
		}
		seen[slot+1] = true
		seen[slot-1] = true`,
		"slot two above filled": `		if !seen[slot+1] {
			out = append(out, who)
		}
		seen[slot+1] = true
		seen[slot+2] = true`,
		"complement filled": `		if !seen[-slot] {
			out = append(out, who)
		}
		seen[-slot] = true
		seen[^slot] = true`,
		"count added to": `		if count[slot] == 0 {
			out = append(out, who)
		}
		count[slot] += 1`,
	}
	sources := make(map[string]string, len(bodies))
	for name, body := range bodies {
		sources[name] = dedupCalleeSource(body)
	}
	found := analyzeMapOrderCases(t, sources)
	for name := range bodies {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, found[name])
		})
	}
}

// The seen map is emptied, or the slot taken back, outside the callee - by
// the loop that calls it, by a helper the callee calls, by a method of the
// map's holder - or the mark fills a slot of a variable that shadows the
// tested one: every entry is kept, and the guard is left to its free span.
func TestMapIterationOrderAcceptsDedupWhoseMapIsEmptiedOutside(t *testing.T) {
	sources := map[string]string{
		"loop clears map": `package order

import "sort"

type pair struct {
	slot int
	who  string
}

func Pairs(src map[string][]int) []pair {
	seen := map[int]bool{}
	var out []pair
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, pair{slot, who})
		}
		seen[slot] = true
	}
	for who, slots := range src {
		clear(seen)
		for _, s := range slots {
			add(s, who)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].slot != out[j].slot {
			return out[i].slot < out[j].slot
		}
		return out[i].who < out[j].who
	})
	return out
}
`,
		"loop takes slot back": `package order

import "sort"

func All(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
	}
	for who, slot := range src {
		add(slot, who)
		delete(seen, slot)
	}
	sort.Strings(out)
	return out
}
`,
		"helper resets package map": `package order

import "sort"

func All(src map[string]int) []string {
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
		reset()
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}

var seen = map[int]bool{}

func reset() { clear(seen) }
`,
		"map handed in by caller": `package order

import "sort"

func All(src map[string]int, seen map[int]bool) []string {
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
	}
	for who, slot := range src {
		add(slot, who)
	}
	sort.Strings(out)
	return out
}
`,
		"map ranged over": `package order

import "sort"

func All(src map[string]int, given map[int]bool) []string {
	var out []string
	for _, seen := range []map[int]bool{given} {
		add := func(slot int, who string) {
			if !seen[slot] {
				out = append(out, who)
			}
			seen[slot] = true
		}
		for who, slot := range src {
			add(slot, who)
			clear(given)
		}
	}
	sort.Strings(out)
	return out
}
`,
		"mark of shadowing slot": `package order

import "sort"

func All(src map[string]int) []string {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		if slot := -slot - 1; slot < 0 {
			seen[slot] = true
		}
	}
	for who, slot := range src {
		if slot >= 0 {
			add(slot, who)
		}
	}
	sort.Strings(out)
	return out
}
`,
		"holder reset by caller": `package order

import "sort"

type batch struct {
	taken map[int]bool
	out   []string
}

func (b *batch) add(slot int, who string) {
	if !b.taken[slot] {
		b.out = append(b.out, who)
	}
	b.taken[slot] = true
}

func (b *batch) reset() { clear(b.taken) }

func (b *batch) All(src map[string]int) []string {
	for who, slot := range src {
		b.add(slot, who)
		b.reset()
	}
	sort.Strings(b.out)
	return b.out
}
`,
	}
	found := analyzeMapOrderCases(t, sources)
	for name := range sources {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, found[name])
		})
	}
}

// The loop that calls the callee may read the seen map - its len, a lookup, a
// range - and leave the first owner of a slot the winner.
func TestMapIterationOrderReportsDedupWinnerWhoseMapTheLoopReads(t *testing.T) {
	source := `package order

import "sort"

func All(src map[string]int) ([]string, int) {
	seen := map[int]bool{}
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
	}
	taken := 0
	for who, slot := range src {
		add(slot, who)
		if seen[slot] && len(seen) > 0 {
			taken++
		}
	}
	for range seen {
		taken--
	}
	sort.Strings(out)
	return out, taken
}
`
	violations := analyzeMapOrder(t, source)

	require.Len(t, violations, 1)
	assert.Equal(t, dedupCallLine(source), violations[0].Line)
}

// dedupMapSource builds a loop over src whose callee dedups by seen in the
// r2 form - writes while the slot is free, marks it after; decl declares seen,
// tail ends each iteration, extra goes at the top of the file.
func dedupMapSource(extra, decl, tail string) string {
	return `package order

import "sort"

type holder struct{ m map[int]bool }
` + extra + `
func All(src map[string]int, given map[int]bool) ([]string, any) {
	var kept any
	h := &holder{m: map[int]bool{}}
	` + decl + `
	var out []string
	add := func(slot int, who string) {
		if !seen[slot] {
			out = append(out, who)
		}
		seen[slot] = true
	}
	for who, slot := range src {
		add(slot, who)
		` + tail + `
	}
	sort.Strings(out)
	return out, []any{kept, h}
}
`
}

// A seen map that is another map under a local name - a field of a holder, a
// map of the package, a parameter, what a getter returns - or that leaves the
// function - returned by a literal, put in a composite literal, assigned to
// another variable, sent on a channel, its address taken - may be emptied by
// that other name: the guard is left to its free span.
func TestMapIterationOrderAcceptsDedupWhoseMapIsNotItsOwn(t *testing.T) {
	cases := map[string][3]string{
		"alias of field":                {"", "seen := h.m", "clear(h.m)"},
		"alias of package map":          {"var shared = map[int]bool{}\n", "seen := shared", "clear(shared)"},
		"alias of parameter":            {"", "seen := given", "clear(given)"},
		"map from getter":               {"var shared = map[int]bool{}\n\nfunc seenMap() map[int]bool { return shared }\n", "var seen = seenMap()", "clear(shared)"},
		"returned by literal":           {"", "seen := map[int]bool{}\n\tkept = func() map[int]bool { return seen }", ""},
		"in composite literal":          {"", "seen := map[int]bool{}", "kept = holder{m: seen}"},
		"declared as other var":         {"", "seen := map[int]bool{}", "var m = seen\n\t\tkept = m"},
		"sent on channel":               {"", "seen := map[int]bool{}\n\tch := make(chan map[int]bool, len(src))\n\tkept = ch", "ch <- seen"},
		"address taken":                 {"", "seen := map[int]bool{}", "kept = &seen"},
		"alias beside discarded read":   {"", "seen := map[int]bool{}\n\tvar m map[int]bool", "m, _ = seen, seen\n\t\tclear(m)"},
		"defined beside discarded read": {"", "seen := map[int]bool{}", "m, _ := seen, seen\n\t\tclear(m)"},
		"alias defined":                 {"", "seen := map[int]bool{}", "m := seen\n\t\tclear(m)"},
		"alias assigned":                {"", "seen := map[int]bool{}\n\tvar m map[int]bool", "m = seen\n\t\tclear(m)"},
		"ranged into":                   {"", "seen := map[int]bool{}\n\tmaps := []map[int]bool{given}", "for _, seen = range maps {\n\t\t}\n\t\tclear(given)"},
		"second of pair from call":      {"var shared = map[int]bool{}\n\nfunc pair() (int, map[int]bool) { return 0, shared }\n", "n, seen := pair()\n\tkept = n", "clear(shared)"},
	}
	sources := make(map[string]string, len(cases))
	for name, parts := range cases {
		sources[name] = dedupMapSource(parts[0], parts[1], parts[2])
	}
	found := analyzeMapOrderCases(t, sources)
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, found[name])
		})
	}
}

// A seen map the function makes itself - make, a composite literal, a
// declaration with no value - is its own: the first owner of a slot wins.
func TestMapIterationOrderReportsDedupWinnerOnFreshMap(t *testing.T) {
	decls := map[string]string{
		"made":                "seen := make(map[int]bool, len(src))",
		"literal":             "seen := map[int]bool{}",
		"declared literal":    "var seen = map[int]bool{}",
		"made beside other":   "n, seen := 0, make(map[int]bool)\n\tkept = n",
		"made in parentheses": "seen := (make(map[int]bool))",
		"declared nil":        "var seen map[int]bool",
	}
	sources := make(map[string]string, len(decls))
	for name, decl := range decls {
		sources[name] = dedupMapSource("", decl, "")
	}
	found := analyzeMapOrderCases(t, sources)
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			violations := found[name]
			require.Len(t, violations, 1)
			assert.Equal(t, dedupCallLine(source), violations[0].Line)
		})
	}
}
