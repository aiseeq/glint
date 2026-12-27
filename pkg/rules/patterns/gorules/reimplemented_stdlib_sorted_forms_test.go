package gorules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Collecting the keys of any map whose key type is ordered and sorting them is
// slices.Sorted(maps.Keys(m)), whatever the key type, the range form, the
// result form or the sort call; the advice names the map the code ranges over.
func TestReimplementedStdlibSortedMapKeysAnyOrderedKey(t *testing.T) {
	run := func(body string) []*core.Violation {
		source := "package helpers\n\nimport (\"slices\"; \"sort\")\n\nvar _ = slices.Sort[[]int]\nvar _ = sort.Ints\n\ntype ID int\ntype pair struct{ a, b int }\ntype store struct{ items map[string]int }\n\n" + body
		return rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
			"go.mod":     "module example.com/helpers\n\ngo 1.23\n",
			"helpers.go": source,
		})
	}
	bodies := map[string]string{
		"blank value": `func sortedKeys(m map[string]int) []string {
	var keys []string
	for k, _ := range m { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`,
		"named key type": `func sortedIDs(m map[ID]string) []ID {
	ids := make([]ID, 0, len(m))
	for id := range m { ids = append(ids, id) }
	slices.Sort(ids)
	return ids
}
`,
		"int64 key": `func sortedIDs(m map[int64]bool) []int64 {
	ids := make([]int64, 0, len(m))
	for id := range m { ids = append(ids, id) }
	slices.Sort(ids)
	return ids
}
`,
		"named result": `func sortedKeys(m map[string]int) (keys []string) {
	keys = nil
	for k := range m { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`,
		"sort.Sort of a StringSlice": `func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Sort(sort.StringSlice(keys))
	return keys
}
`,
	}
	sources := make(map[string]string, len(bodies))
	for name, body := range bodies {
		sources[name] = "package helpers\n\nimport (\"slices\"; \"sort\")\n\nvar _ = slices.Sort[[]int]\nvar _ = sort.Ints\n\ntype ID int\ntype pair struct{ a, b int }\ntype store struct{ items map[string]int }\n\n" + body
	}
	cases := make(map[string]map[string]string, len(sources))
	for name, source := range sources {
		cases[name] = map[string]string{"helpers.go": source}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.23\n"}, cases)
	for name := range bodies {
		assert.Len(t, found[name], 1, name)
	}

	// A struct key has no order: sorting by a field is not slices.Sorted.
	assert.Empty(t, run(`func sortedPairs(m map[pair]bool) []pair {
	keys := make([]pair, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Slice(keys, func(i, j int) bool { return keys[i].a < keys[j].a })
	return keys
}
`), "struct key")

	violations := run(`func (s *store) sortedKeys() []string {
	keys := make([]string, 0, len(s.items))
	for k := range s.items { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`)
	if assert.Len(t, violations, 1, "map in a field") {
		assert.Contains(t, violations[0].Message, "slices.Sorted(maps.Keys(s.items))")
	}
}

// The same three statements - an empty keys slice, a range appending every
// key, an ascending sort - inside a longer function or a nested block are
// slices.Sorted(maps.Keys(m)) too; the finding is on the declaration.
func TestReimplementedStdlibSortedMapKeysInsideLongerFunction(t *testing.T) {
	cases := map[string]string{
		"inside a longer function": `func report(m map[string]int) {
	fmt.Println("report")
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Println(k, m[k])
	}
}
`,
		"inside a nested block": `func report(m map[int]bool, verbose bool) {
	if verbose {
		var ids []int
		for id := range m { ids = append(ids, id) }
		slices.Sort(ids)
		fmt.Println(ids)
	}
}
`,
		"the whole function is one finding, not two": `func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Strings(keys)
	return keys
}
`,
		"a statement between the loop and the sort": `func report(m map[string]int) {
	keys := make([]string, 0, len(m))
	for k := range m { keys = append(keys, k) }
	keys = append(keys, "total")
	sort.Strings(keys)
	fmt.Println(keys)
}
`,
		"a filtered loop": `func report(m map[string]int) {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v > 0 { keys = append(keys, k) }
	}
	sort.Strings(keys)
	fmt.Println(keys)
}
`,
		"a struct key": `func report(m map[pair]bool) {
	keys := make([]pair, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Slice(keys, func(i, j int) bool { return keys[i].a < keys[j].a })
	fmt.Println(keys)
}
`,
		"a descending sort": `func report(m map[string]int) {
	keys := make([]string, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	fmt.Println(keys)
}
`,
	}
	files := make(map[string]map[string]string, len(cases))
	for name, body := range cases {
		files[name] = map[string]string{"helpers.go": "package helpers\n\nimport (\"fmt\"; \"slices\"; \"sort\")\n\nvar _ = slices.Sort[[]int]\nvar _ = sort.Ints\nvar _ = fmt.Println\n\ntype pair struct{ a, b int }\n\n" + body}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.23\n"}, files)
	for _, name := range []string{"inside a longer function", "inside a nested block", "the whole function is one finding, not two"} {
		require.Len(t, found[name], 1, name)
	}
	assert.Contains(t, found["inside a longer function"][0].Message, "slices.Sorted(maps.Keys(m))")
	assert.Equal(t, 13, found["inside a longer function"][0].Line)
	for _, name := range []string{"a statement between the loop and the sort", "a filtered loop", "a struct key", "a descending sort"} {
		assert.Empty(t, found[name], name)
	}
	oldGoSource := "package helpers\n\nimport (\"fmt\"; \"slices\"; \"sort\")\n\nvar _ = slices.Sort[[]int]\nvar _ = sort.Ints\nvar _ = fmt.Println\n\ntype pair struct{ a, b int }\n\n" + `func report(m map[string]int) {
	keys := make([]string, 0, len(m))
	for k := range m { keys = append(keys, k) }
	sort.Strings(keys)
	fmt.Println(keys)
}
`
	oldGo := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.22\n"}, map[string]map[string]string{"before go 1.23 there is no maps.Keys": {"helpers.go": oldGoSource}})
	assert.Empty(t, oldGo["before go 1.23 there is no maps.Keys"])
}

// The fixer gets the keys name only where slices.Sorted's nil for an empty map
// reads as the empty slice the block built: var keys []T, or keys only ranged
// over and measured afterwards.
func TestReimplementedStdlibMarksSortedKeysBlockForFix(t *testing.T) {
	type markCase struct {
		start, use string
		want       any
	}
	cases := []markCase{
		{"keys := make([]string, 0, len(m))", "for _, k := range keys { fmt.Println(k, len(keys)) }", "keys"},
		{"var keys []string", "_, _ = json.Marshal(keys)", "keys"},
		{"keys := []string{}", "_, _ = json.Marshal(keys)", nil},
		{"keys := []string{}", "fmt.Println(keys[0], len(keys))", "keys"},
		{"keys := make([]string, 0)", "fmt.Println(keys == nil)", nil},
		{"keys := []string{}", "_, _ = json.Marshal(keys[1:])", nil},
		{"keys := []string{}", "", nil},
		{"var keys []string", "", nil},
		{"var keys []string", "keys = nil", nil},
		{"var keys []string", "(keys) = nil", nil},
		{"var keys []string", "for _, keys = range [][]string{} {}", nil},
	}
	files := make(map[string]map[string]string, len(cases))
	for _, tc := range cases {
		source := "package helpers\n\nimport (\"encoding/json\"; \"fmt\"; \"sort\")\n\nvar _ = json.Marshal\n\nfunc report(m map[string]int) {\n\tfmt.Println()\n\t" + tc.start + "\n\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\t" + tc.use + "\n}\n"
		files[tc.start+" / "+tc.use] = map[string]string{"helpers.go": source}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.23\n"}, files)
	for _, tc := range cases {
		violations := found[tc.start+" / "+tc.use]
		require.Len(t, violations, 1, tc.start+" / "+tc.use)
		assert.Equal(t, tc.want, violations[0].Context["fix_sorted_keys"])
	}
}

func TestReimplementedStdlibSortedKeysNeedBuiltinLenAndNil(t *testing.T) {
	run := func(source string) []*core.Violation {
		return rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
			"go.mod":     "module example.com/helpers\n\ngo 1.23\n",
			"helpers.go": source,
		})
	}
	// A local len in the capacity runs for its effect; the rewrite would drop the call.
	assert.Empty(t, run("package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc report(m map[string]int) {\n\tlen := func(map[string]int) int { fmt.Println(); return 0 }\n"+
		"\tkeys := make([]string, 0, len(m))\n\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\tfmt.Println(keys)\n}\n"))
	// A package nil that is no empty slice starts keys with elements.
	assert.Empty(t, run("package helpers\n\nimport \"sort\"\n\nvar nil = []string{\"x\"}\n\nfunc keysOf(m map[string]int) (keys []string) {\n\tkeys = nil\n"+
		"\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\treturn keys\n}\n"))
}

func TestReimplementedStdlibSortedKeysNeedBuiltinAppend(t *testing.T) {
	// A local append collects whatever it likes.
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod": "module example.com/helpers\n\ngo 1.23\n",
		"helpers.go": "package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc report(m map[string]int) {\n\tappend := func(s []string, _ string) []string { return s }\n\tvar keys []string\n" +
			"\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\tfmt.Println(keys)\n}\n",
	})
	assert.Empty(t, violations)
}

func TestReimplementedStdlibSortedKeysBlockFixKeepsImportsUsed(t *testing.T) {
	// slices imported as s: the rewrite would leave the import s unused.
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod": "module example.com/helpers\n\ngo 1.23\n",
		"helpers.go": "package helpers\n\nimport (\"fmt\"; s \"slices\")\n\nfunc report(m map[string]int) {\n\tfmt.Println()\n\tvar keys []string\n" +
			"\tfor k := range m { keys = append(keys, k) }\n\ts.Sort(keys)\n\tfmt.Println(keys)\n}\n",
	})
	require.Len(t, violations, 1)
	assert.Nil(t, violations[0].Context["fix_sorted_keys"])
}

func TestReimplementedStdlibSortedKeysBlockFixNeedsBuiltinLen(t *testing.T) {
	// A local len may tell nil from empty.
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod": "module example.com/helpers\n\ngo 1.23\n",
		"helpers.go": "package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc report(m map[string]int) {\n\tlen := func(s []string) bool { return s == nil }\n\tkeys := []string{}\n" +
			"\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\tfmt.Println(len(keys))\n}\n",
	})
	require.Len(t, violations, 1)
	assert.Nil(t, violations[0].Context["fix_sorted_keys"])
}

func TestReimplementedStdlibSortSliceOfFloatKeysIsNotSorted(t *testing.T) {
	// sort.Slice by < leaves NaN keys anywhere; slices.Sorted puts them first.
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod": "module example.com/helpers\n\ngo 1.23\n",
		"helpers.go": "package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc report(m map[float64]int) {\n\tfmt.Println()\n\tvar keys []float64\n" +
			"\tfor k := range m { keys = append(keys, k) }\n\tsort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })\n\tfmt.Println(keys)\n}\n",
	})
	assert.Empty(t, violations)
}

func TestReimplementedStdlibSortedKeysBlockFixNeedsPlainNames(t *testing.T) {
	run := func(files map[string]string) []*core.Violation {
		files["go.mod"] = "module example.com/helpers\n\ngo 1.23\n"
		return rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), files)
	}
	body := func(rangeOver string) string {
		return "\tfmt.Println()\n\tvar keys []string\n\tfor k := range " + rangeOver + " { keys = append(keys, k) }\n\tsort.Strings(keys)\n\tfmt.Println(keys)\n"
	}

	// maps declared by another file of the package: an added import "maps" collides with it.
	violations := run(map[string]string{
		"helpers.go": "package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc report(m map[string]int) {\n" + body("m") + "}\n",
		"other.go":   "package helpers\n\nvar maps = 1\n",
	})
	require.Len(t, violations, 1)
	assert.Nil(t, violations[0].Context["fix_sorted_keys"], "maps names a package variable")

	// The replacement must be the map's source: a literal prints as {…}.
	violations = run(map[string]string{
		"helpers.go": "package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc report() {\n" + body(`map[string]int{"a": 1}`) + "}\n",
	})
	require.Len(t, violations, 1)
	assert.Nil(t, violations[0].Context["fix_sorted_keys"], "a map literal")

	// The map is computed from keys itself: the rewrite would hand it the outer keys.
	violations = run(map[string]string{
		"helpers.go": "package helpers\n\nimport (\"fmt\"; \"sort\")\n\nfunc pick(s []string) map[string]int { return nil }\n\nfunc report() {\n" + body("pick(keys)") + "}\n",
	})
	require.Len(t, violations, 1)
	assert.Nil(t, violations[0].Context["fix_sorted_keys"], "a map computed from keys")
}

func TestReimplementedStdlibSortedKeysBlockSortsWithPackageSort(t *testing.T) {
	// sort here is a value whose Strings sorts in descending order, not package sort.
	violations := rulestest.RunRuleOnFiles(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod": "module example.com/helpers\n\ngo 1.23\n",
		"helpers.go": "package helpers\n\nimport \"fmt\"\n\ntype descending struct{}\n\nfunc (descending) Strings([]string) {}\n\n" +
			"func report(m map[string]int) {\n\tsort := descending{}\n\tfmt.Println()\n\tkeys := []string{}\n\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\tfmt.Println(keys[0])\n}\n",
	})
	assert.Empty(t, violations)
}

// strings.Join reads nil as it reads an empty slice: both join to "".
func TestReimplementedStdlibSortedKeysBlockFixJoinsKeys(t *testing.T) {
	variants := map[string][2]string{
		"standard join":   {`"strings"`, `strings.Join(keys, ",")`},
		"another read":    {`strs "strings"`, `strs.Join(keys, ",") + fmt.Sprint(keys == nil)`},
		"another package": {`"example.com/helpers/strings"`, `strings.Join(keys, ",")`},
		"subslice":        {`"strings"`, `strings.Join(keys[1:], ",")`},
	}
	cases := make(map[string]map[string]string, len(variants))
	for name, variant := range variants {
		source := "package helpers\n\nimport (\"fmt\"; \"sort\"; " + variant[0] + ")\n\nfunc report(m map[string]int) string {\n\tfmt.Println()\n\tkeys := make([]string, 0, len(m))\n\tfor k := range m { keys = append(keys, k) }\n\tsort.Strings(keys)\n\treturn " + variant[1] + "\n}\n"
		cases[name] = map[string]string{"helpers.go": source}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{
		"go.mod":             "module example.com/helpers\n\ngo 1.23\n",
		"strings/strings.go": "package strings\n\nimport \"fmt\"\n\nfunc Join(s []string, sep string) string { return fmt.Sprint(s == nil) }\n",
	}, cases)
	for name := range variants {
		require.Len(t, found[name], 1, cases[name]["helpers.go"])
	}
	assert.Equal(t, "keys", found["standard join"][0].Context["fix_sorted_keys"])
	assert.Nil(t, found["another read"][0].Context["fix_sorted_keys"], "another read tells nil apart")
	assert.Nil(t, found["another package"][0].Context["fix_sorted_keys"], "a Join of another package")
	assert.Nil(t, found["subslice"][0].Context["fix_sorted_keys"], "a subslice carries nil out")
}

// The keys of a map held in another map or a field's map are the same
// expression read once: slices.Sorted(maps.Keys(g[name])).
func TestReimplementedStdlibSortedKeysBlockFixOfIndexedMap(t *testing.T) {
	over := map[string]string{"named index": "g.other[n]", "literal index": `g.other["a"]`, "slice index": "byID[id]", "call index": "g.other[name()]", "nested call": "g.other[fmt.Sprint(id)]", "declared slice index": "g.other[keys[0]]"}
	cases := make(map[string]map[string]string, len(over))
	for name, index := range over {
		source := "package helpers\n\nimport (\"fmt\"; \"sort\")\n\ntype groups struct{ other map[string]map[string]int }\n\nfunc name() string { return \"\" }\n\n" +
			"func report(g groups, byID []map[string]int, id int, n string) {\n\tfmt.Println()\n\tvar keys []string\n\tfor k := range " + index + " { keys = append(keys, k) }\n\tsort.Strings(keys)\n\tfmt.Println(keys)\n}\n"
		cases[name] = map[string]string{"helpers.go": source}
	}
	found := rulestest.RunRuleOnCases(t, NewReimplementedStdlibRule(), map[string]string{"go.mod": "module example.com/helpers\n\ngo 1.23\n"}, cases)
	for name := range over {
		require.Len(t, found[name], 1, over[name])
	}
	assert.Equal(t, "keys", found["named index"][0].Context["fix_sorted_keys"])
	assert.Equal(t, "slices.Sorted(maps.Keys(g.other[n]))", found["named index"][0].Context["replacement"])
	assert.Equal(t, "keys", found["literal index"][0].Context["fix_sorted_keys"])
	assert.Equal(t, "keys", found["slice index"][0].Context["fix_sorted_keys"])
	assert.Nil(t, found["call index"][0].Context["fix_sorted_keys"], "a call in the index runs once instead of twice")
	assert.Nil(t, found["nested call"][0].Context["fix_sorted_keys"], "a call in the index")
	assert.Nil(t, found["declared slice index"][0].Context["fix_sorted_keys"], "the map read through the slice the block declares")
}
