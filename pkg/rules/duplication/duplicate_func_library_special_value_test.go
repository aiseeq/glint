package duplication

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// specialProjectCalls returns the calls the rule names for a project of files.
func specialProjectCalls(t *testing.T, lib string, files map[string]string) []string {
	t.Helper()
	rulestest.IsolateUserCache(t, t.TempDir())
	root := t.TempDir()
	app := filepath.Join(root, "app")
	writeLibraryTestModule(t, filepath.Join(root, "lib"), "example.com/owner/lib", map[string]string{"lib.go": lib})
	writeLibraryTestModule(t, app, "example.com/owner/app", files)
	mod := "module example.com/owner/app\n\ngo 1.24\n\nrequire example.com/owner/lib v1.0.0\n\nreplace example.com/owner/lib => ../lib\n"
	require.NoError(t, os.WriteFile(filepath.Join(app, "go.mod"), []byte(mod), 0o644))
	var contexts []*core.FileContext
	for name, source := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := core.NewFileContextChecked(filepath.Join(app, name), app, []byte(source), core.DefaultConfig())
		require.NoError(t, err)
		contexts = append(contexts, file)
	}
	ctx, err := core.LoadGoProject(app, contexts, core.GoProjectOptions{ListPackages: rulestest.ListPackages})
	require.NoError(t, err)
	violations, err := newInProcessLibraryRule().AnalyzeGoProject(ctx)
	require.NoError(t, err)
	var calls []string
	for _, v := range violations {
		_, call, ok := strings.Cut(v.Message, " — call lib.")
		require.True(t, ok, v.Message)
		calls = append(calls, strings.TrimSuffix(call, " instead"))
	}
	return calls
}

// A variable of the library is one variable of the function of the same role:
// a local a local, a named result the named result of its place.
func TestDuplicateFuncOfLibrarySpecialCaseRoles(t *testing.T) {
	const sum = `func Sum(values []int, low int) (total int) {
	for _, v := range values {
		if v > low && v < 1000 {
			total += v * 2
		}
	}
	return total
}`
	const open = `func Open(r io.Reader, n int) (s string, err error) {
	b, err := io.ReadAll(r)
	defer func() {
		if err != nil {
			err = fmt.Errorf("open: %w", err)
		}
	}()
	if len(b) > n {
		return "", io.EOF
	}
	return string(b), err
}`
	openCopy := strings.NewReplacer("Open(r io.Reader, n int)", "payprovOpen(r io.Reader)", "> n", "> 10")
	checkSpecialPairs(t, map[string]specialPair{
		"parameter for a named result": {sum, `func payprovSum(values []int, total int) int {
	for _, v := range values {
		if v > 10 && v < 1000 {
			total += v * 2
		}
	}
	return total
}`, ""},
		"local for a named result": {open, strings.Replace(openCopy.Replace(open), "(s string, err error)", "(string, error)", 1), ""},
		"named result for a local": {strings.Replace(open, "(s string, err error)", "(string, error)", 1), openCopy.Replace(open), ""},
		"named results nothing reads": {
			`func Bounds(values []int, start int) (low, high int) {
	if len(values) > start && values[0] > start {
		return values[0] - start, values[1] + start
	}
	return start, start
}`,
			`func payprovBounds(values []int) (int, int) {
	if len(values) > 5 && values[0] > 5 {
		return values[0] - 5, values[1] + 5
	}
	return 5, 5
}`, "Bounds(values, 5)"},
		"parameter for the variable of a type switch": {
			`func Show(value any, other string, mark string) string {
	switch v := value.(type) {
	case string:
		return v + mark + strings.ToUpper(v)
	case error:
		return v.Error() + mark
	}
	return mark + other
}`,
			`func payprovShow(value any, other string) string {
	switch v := value.(type) {
	case string:
		return other + "#" + strings.ToUpper(other)
	case error:
		return v.Error() + "#"
	}
	return "#" + other
}`, ""},
		"one variable for two": {
			`func Pair(m map[string]string, first, second, mark string) string {
	a, ok := m[first]
	if !ok {
		return mark
	}
	b, found := m[second]
	if !found {
		return mark
	}
	return a + mark + b
}`,
			`func payprovPair(m map[string]string, first, second string) string {
	a, ok := m[first]
	if !ok {
		return "#"
	}
	a, found := m[second]
	if !found {
		return "#"
	}
	return a + "#" + a
}`, ""},
		"parameter for a local and a written parameter": {
			`func Both(p string, n int) string {
	s, ok := strings.CutPrefix(p, "x")
	if !ok {
		return p
	}
	p = p + "x"
	if len(s) > n {
		return s + p
	}
	return p + s + p
}`,
			`func payprovBoth(p string) string {
	p, ok := strings.CutPrefix(p, "x")
	if !ok {
		return p
	}
	p = p + "x"
	if len(p) > 4 {
		return p + p
	}
	return p + p + p
}`, ""},
	})
	named := openCopy.Replace(open)
	named = strings.ReplaceAll(strings.ReplaceAll(named, "err ", "e "), "err)", "e)")
	named = strings.ReplaceAll(strings.ReplaceAll(named, "err\n", "e\n"), "s string", "out string")
	specialPair{open, named, "Open(r, 10)"}.check(t)
}

// The room of a slice is not compared when nothing sees it.
func TestDuplicateFuncOfLibrarySpecialCaseRoom(t *testing.T) {
	const gather = `func Gather(values []int, low int) int {
	out := make([]int, 0, ROOM)
	for _, v := range values {
		if v > low && v < 100 {
			out = append(out, v)
		}
	}
	USE
	return len(out)
}`
	pair := func(libRoom, appRoom, use, call string) specialPair {
		lib := strings.NewReplacer("ROOM", libRoom, "USE", use).Replace(gather)
		app := strings.NewReplacer("ROOM", appRoom, "USE", use, "Gather(values []int, low int)", "payprovGather(values []int)", "v > low", "v > 7").Replace(gather)
		return specialPair{lib, app, call}
	}
	const call = "Gather(values, 7)"
	const boxesCall = "Boxes(values, 7)"
	boxes := func(use, call string) specialPair {
		const body = `(values []int, low int) int {
	out := make([]Box, 0, 4)
	for _, v := range values {
		if v > low {
			out = append(out, Box{Low: [2]int{v, v}})
		}
	}
	USE
	return len(out)
}`
		lib := strings.Replace(body, "USE", use, 1)
		types := "type Box struct {\n\tLow  [2]int\n\tName string\n}\n\nfunc (b *Box) Add() { b.Low[0]++ }\n\nfunc (b Box) Sum() int { return b.Low[0] + b.Low[1] }\n\n"
		app := strings.NewReplacer(", low int", "", "> low", "> 7", "Box", "lib.Box", "4)", "64)").Replace(lib)
		return specialPair{types + "func Boxes" + lib, "func payprovBoxes" + app, call}
	}
	checkSpecialPairs(t, map[string]specialPair{
		"nothing sees it":                 pair("4", "64", "", call),
		"no room":                         {strings.Replace(pair("4", "64", "", "").lib, ", 4)", ")", 1), pair("4", "64", "", "").app, call},
		"room of one only":                pair("4", "len(values)", "println(out[0])", call),
		"cap":                             pair("4", "64", "println(cap(out))", ""),
		"cap of no room":                  {strings.Replace(pair("4", "64", "println(cap(out))", "").lib, ", 4)", ")", 1), pair("4", "64", "println(cap(out))", "").app, ""},
		"cap of the same room":            pair("4", "4", "println(cap(out))", call),
		"cap of the same room by a value": pair("len(values)", "len(values)", "println(cap(out))", call),
		"cut":                             pair("4", "64", "out = out[:0]", ""),
		"shared tail":                     pair("4", "64", "more := append(out, 1)\n\tprintln(more[0])", ""),
		"address of an element":           pair("4", "64", "p := &out[0]\n\tout = append(out, 1)\n\t*p = 5", ""),
		"address of a part of an element": boxes("p := &(out[0].Low[1])\n\tprintln(*p)", ""),
		"cut part of an element":          boxes("p := out[0].Low[:]\n\tprintln(p[0])", ""),
		"method that changes an element":  boxes("out[0].Add()", ""),
		"method that reads an element":    boxes("println(out[0].Sum())", boxesCall),
		"part of an element":              boxes("println(out[0].Low[1])", boxesCall),
		"cut string of an element":        boxes("println(out[0].Name[1:])", boxesCall),
		"returned": {
			`func Keep(values []int, low int) []int {
	out := make([]int, 0, 4)
	for _, v := range values {
		if v > low && v < 100 {
			out = append(out, v)
		}
	}
	return out
}`,
			`func PayprovKeep(values []int) []int {
	out := make([]int, 0, 64)
	for _, v := range values {
		if v > 7 && v < 100 {
			out = append(out, v)
		}
	}
	return out
}`, ""},
		"room of one parameter or of another": {
			`func Names(values, names []string, skip string) int {
	out := make([]string, 0, len(names))
	for i, v := range values {
		if v != skip && names[i] != skip {
			out = append(out, v)
		}
	}
	return len(out) + len(names)
}`,
			`func payprovNames(values, list []string) int {
	out := make([]string, 0, len(values))
	for i, v := range values {
		if v != "" && list[i] != "" {
			out = append(out, v)
		}
	}
	return len(out) + len(list)
}`, `Names(values, list, "")`},
		"room computed with an effect": {
			`func Wait(ch chan string, values []string, skip string) int {
	var out []string
	for _, v := range values {
		if v != skip && len(v) < 100 {
			out = append(out, v)
		}
	}
	return len(out) + len(ch)
}`,
			`func payprovWait(ch chan string, values []string) int {
	out := make([]string, 0, len(<-ch))
	for _, v := range values {
		if v != "" && len(v) < 100 {
			out = append(out, v)
		}
	}
	return len(out) + len(ch)
}`, ""},
	})
}

const visitLib = `type Top struct{ Low int }

func (t *Top) Add() { t.Low++ }

type Run func(string) error

func Visit(values []string, visit func(string) error, limit int) error {
	for i, v := range values {
		if i*2 >= limit {
			return errors.New("too many")
		}
		if err := visit(v); err != nil {
			return err
		}
	}
	return nil
}

func VisitTop(values []string, visit func(string) error, top Top) error {
	for i, v := range values {
		if i*3 >= top.Low {
			return errors.New("too many")
		}
		if err := visit(v); err != nil {
			return err
		}
	}
	return nil
}

func VisitTwo(values []string, visit func(string) error, two [2]int) error {
	for i, v := range values {
		if i*4 >= two[1] {
			return errors.New("too many")
		}
		if err := visit(v); err != nil {
			return err
		}
	}
	return nil
}

func Until(values []string, visit func(string) error, stop error) error {
	for _, v := range values {
		if err := visit(v); err != nil && err != stop {
			return err
		}
		if len(v) > 100 {
			return stop
		}
	}
	return nil
}

func Later(values []string, limit int) func(string) string {
	first := values[0]
	return func(v string) string {
		if len(v) > limit {
			return v[:limit] + first
		}
		return v + first + first
	}
}

func Deferred(values []string, f func(string), name string) int {
	n := 0
	defer f(name)
	for _, v := range values {
		if v != "" {
			f(v)
			n += len(v)
		}
	}
	return n
}

func Spawned(values []string, f func(string), name string) int {
	n := 0
	go f(name)
	for _, v := range values {
		if v != "" {
			f(v)
			n += len(v)
		}
	}
	return n
}

func Sorted(values []string, f func(string) bool, name string) []string {
	out := slices.DeleteFunc(values, func(v string) bool { return f(v) })
	if len(out) > 5 && out[0] == name {
		return append(out, name)
	}
	return append(out, name, name)
}

var Level = 1

var ErrStop = errors.New("stop")
`

// A value of the package is an argument when it has one value during the
// body: a constant, or a variable of the package nothing writes.
func TestDuplicateFuncOfLibrarySpecialCasePackageValue(t *testing.T) {
	visit := func(value string) string {
		return "func payprovVisit(values []string, visit func(string) error) error {\n\tfor i, v := range values {\n\t\tif i*2 >= " + value +
			" {\n\t\t\treturn errors.New(\"too many\")\n\t\t}\n\t\tif err := visit(v); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n\n"
	}
	top := strings.Replace(visit("payprovTop.Low"), "i*2", "i*3", 1) + "var payprovTop lib.Top\n\n"
	two := strings.Replace(visit("payprovTwo[1]"), "i*2", "i*4", 1) + "var payprovTwo [2]int\n\n"
	const most = "var payprovMost = 10\n\n"
	until := func(value string) string {
		return "func payprovUntil(values []string, visit func(string) error) error {\n\tfor _, v := range values {\n\t\tif err := visit(v); err != nil && err != " + value +
			" {\n\t\t\treturn err\n\t\t}\n\t\tif len(v) > 100 {\n\t\t\treturn " + value + "\n\t\t}\n\t}\n\treturn nil\n}\n\n"
	}
	const call = "Visit(values, visit, payprovMost)"
	checkSpecialPairs(t, map[string]specialPair{
		"variable nothing writes":          {visitLib, most + visit("payprovMost"), call},
		"constant":                         {visitLib, "const payprovMost = 10\n\n" + visit("payprovMost"), call},
		"constant of the library":          {visitLib + "\nconst Most = 5\n", visit("lib.Most"), "Visit(values, visit, lib.Most)"},
		"variable of the library":          {visitLib, visit("lib.Level"), ""},
		"assigned":                         {visitLib, most + visit("payprovMost") + "func payprovSet() { payprovMost = 1 }", ""},
		"another variable written":         {visitLib, most + visit("payprovMost") + "var payprovLeast = 1\n\nfunc payprovSet() { payprovLeast = 2 }", call},
		"counted":                          {visitLib, most + visit("payprovMost") + "func payprovSet() { payprovMost-- }", ""},
		"declared again":                   {visitLib, most + visit("payprovMost") + "func payprovSet() int { payprovMost := 1; payprovMost++; return payprovMost }", call},
		"variable of a range":              {visitLib, most + visit("payprovMost") + "func payprovSet() { for payprovMost = range 5 { } }", ""},
		"address taken":                    {visitLib, most + visit("payprovMost") + "var payprovAt = &payprovMost", ""},
		"struct nothing writes":            {visitLib, top, "VisitTop(values, visit, payprovTop)"},
		"field written":                    {visitLib, top + "func payprovSet() { payprovTop.Low = 1 }", ""},
		"pointer method":                   {visitLib, top + "func payprovSet() { payprovTop.Add() }", ""},
		"array nothing writes":             {visitLib, two, "VisitTwo(values, visit, payprovTwo)"},
		"element written":                  {visitLib, two + "func payprovSet() { payprovTwo[1]++ }", ""},
		"array cut":                        {visitLib, two + "func payprovSet() []int { return payprovTwo[:] }", ""},
		"error of the package":             {visitLib, "var errPayprov = errors.New(\"stop\")\n\n" + until("errPayprov"), "Until(values, visit, errPayprov)"},
		"error of another package":         {visitLib, until("io.EOF"), "Until(values, visit, io.EOF)"},
		"error of the package written":     {visitLib, "var errPayprov = errors.New(\"stop\")\n\n" + until("errPayprov") + "func payprovSet() { errPayprov = nil }", ""},
		"error of another package written": {visitLib, until("lib.ErrStop") + "func payprovSet() { lib.ErrStop = nil }", ""},
		"read by a function literal": {visitLib, most + `func payprovLater(values []string) func(string) string {
	first := values[0]
	return func(v string) string {
		if len(v) > payprovMost {
			return v[:payprovMost] + first
		}
		return v + first + first
	}
}`, ""},
		"constant read by a function literal": {visitLib, `func payprovLater(values []string) func(string) string {
	first := values[0]
	return func(v string) string {
		if len(v) > 5 {
			return v[:5] + first
		}
		return v + first + first
	}
}`, "Later(values, 5)"},
		"parameter read by a function literal": {visitLib, `type payprovBox struct{ low int }

func (b payprovBox) later(values []string) func(string) string {
	first := values[0]
	return func(v string) string {
		if len(v) > b.low+1 {
			return v[:b.low+1] + first
		}
		return v + first + first
	}
}`, "Later(values, b.low + 1)"},
		"read in a deferred call and after it": {
			strings.Replace(visitLib, "func Later", `func DeferredTwice(values []string, f func(string), name string) int {
	defer f(name)
	for _, v := range values {
		if v != name {
			f(v)
		}
	}
	return len(values) + len(name)
}

func Later`, 1), `var payprovName = "a"

func payprovDeferred(values []string, f func(string)) int {
	defer f(payprovName)
	for _, v := range values {
		if v != payprovName {
			f(v)
		}
	}
	return len(values) + len(payprovName)
}`, ""},
		"read in a deferred call": {visitLib, `var payprovName = "a"

func payprovDeferred(values []string, f func(string)) int {
	n := 0
	defer f(payprovName)
	for _, v := range values {
		if v != "" {
			f(v)
			n += len(v)
		}
	}
	return n
}`, ""},
		"read in a goroutine": {visitLib, `var payprovName = "a"

func payprovSpawned(values []string, f func(string)) int {
	n := 0
	go f(payprovName)
	for _, v := range values {
		if v != "" {
			f(v)
			n += len(v)
		}
	}
	return n
}`, ""},
		"read after a function literal": {visitLib, `var payprovName = "a"

func payprovSorted(values []string, f func(string) bool) []string {
	out := slices.DeleteFunc(values, func(v string) bool { return f(v) })
	if len(out) > 5 && out[0] == payprovName {
		return append(out, payprovName)
	}
	return append(out, payprovName, payprovName)
}`, "Sorted(values, f, payprovName)"},
	})

	lib := pairSource(t, "lib", visitLib)
	exported := strings.ReplaceAll(most+visit("payprovMost"), "payprovMost", "PayprovMost")
	files := func(more map[string]string) map[string]string {
		out := map[string]string{"app.go": pairSource(t, "app", exported)}
		maps.Copy(out, more)
		return out
	}
	found := []string{"Visit(values, visit, PayprovMost)"}
	other := func(body string) map[string]string {
		return files(map[string]string{"other/other.go": "package other\n\nimport app \"example.com/owner/app\"\n\n" + body})
	}
	assert.Equal(t, found, specialProjectCalls(t, lib, other("func Most() int { return app.PayprovMost }\n")))
	assert.Empty(t, specialProjectCalls(t, lib, other("func Most() { app.PayprovMost = 1 }\n")))
	assert.Equal(t, found, specialProjectCalls(t, lib, other("var PayprovMost = 1\n\nfunc Most() { PayprovMost = app.PayprovMost }\n")))
	for body, calls := range map[string][]string{
		"func least() int { return 1 }\n":        found,
		"func most() int { return PayprovMost }": nil,
		"func most( {":                           nil,
	} {
		assert.Equal(t, calls, specialProjectCalls(t, lib, files(map[string]string{"app_test.go": "package app\n\n" + body})), body)
	}
	assert.Equal(t, found, specialProjectCalls(t, lib, files(map[string]string{"_old_test.go": "package app\n\nfunc most( {"})))
	assert.Equal(t, found, specialProjectCalls(t, lib, files(map[string]string{".old_test.go": "package app\n\nfunc most( {"})))
	sentinel := pairSource(t, "app", "var errPayprov = errors.New(\"stop\")\n\n"+until("errPayprov"))
	assert.Equal(t, []string{"Until(values, visit, errPayprov)"}, specialProjectCalls(t, lib, map[string]string{
		"app.go": sentinel, "app_test.go": "package app\n\nvar stop = errPayprov\n",
	}), "a test compares an error with its sentinel")

	lib = pairSource(t, "lib", `func Keep(values []int, low int) []int {
	var out []int
	for _, v := range values {
		if v > low && v < 1000 {
			out = append(out, v*2)
		}
	}
	return out
}`)
	keep := pairSource(t, "app", `func payprovKeep(values []int) []int {
	out := make([]int, 0)
	for _, v := range values {
		if v > 7 && v < 1000 {
			out = append(out, v*2)
		}
	}
	return out
}

func PayprovCount(values []int) int { return len(payprovKeep(values)) }`)
	for body, calls := range map[string][]string{
		"func kept() int { return PayprovCount(nil) }":        {"Keep(values, 7)"},
		"func kept() bool { return payprovKeep(nil) == nil }": nil,
	} {
		assert.Equal(t, calls, specialProjectCalls(t, lib, map[string]string{"app.go": keep, "app_test.go": "package app\n\n" + body}), body)
	}
}

// The text of an error is not compared only when the function returns the
// error and reads no text of it.
func TestDuplicateFuncOfLibrarySpecialCaseErrorResult(t *testing.T) {
	pair := func(result, setup, first, second, last, call string) specialPair {
		const body = `func Check(value, limit int, seen map[string]int, subject string) RESULT {
	SETUP
	if value < limit {
		FIRST
	}
	if value-100 > limit {
		SECOND
	}
	LAST
}`
		libText := strings.NewReplacer("TEXT2", `errors.New(subject)`, "TEXT", `errors.New(subject)`, "WRAP", `fmt.Errorf("%s: %w", subject, err)`)
		appText := strings.NewReplacer("TEXT2", `errors.New("payprov high")`, "TEXT", `errors.New("payprov low")`, "WRAP", `fmt.Errorf("payprov high: %w", err)`)
		fill := strings.NewReplacer("RESULT", result, "SETUP", setup, "FIRST", first, "SECOND", second, "LAST", last).Replace(body)
		app := strings.NewReplacer("Check(value, limit int, seen map[string]int, subject string)", "payprovCheck(value int, seen map[string]int)", "limit", "3").Replace(fill)
		if call != "" {
			call = "Check(value, 3, seen, <subject>)"
		}
		return specialPair{libText.Replace(fill), appText.Replace(app), call}
	}
	const found = "found"
	checkSpecialPairs(t, map[string]specialPair{
		"returned":                            pair("error", "seen[\"\"]++", "return TEXT", "return TEXT2", "return nil", found),
		"returned with a value":               pair("(int, error)", "seen[\"\"]++", "return 1, TEXT", "return 2, (TEXT2)", "return 0, nil", found),
		"text returned":                       pair("string", "seen[\"\"]++", "return TEXT.Error()", "return TEXT2.Error()", "return \"\"", ""),
		"text returned with a value":          pair("(int, string)", "seen[\"\"]++", "return 1, TEXT.Error()", "return 2, TEXT2.Error()", "return 0, \"\"", ""),
		"returned as any":                     pair("any", "seen[\"\"]++", "return TEXT", "return TEXT2", "return nil", ""),
		"error and any":                       pair("(error, any)", "seen[\"\"]++", "return nil, TEXT", "return nil, TEXT2", "return nil, nil", ""),
		"key":                                 pair("int", "seen[\"\"]++", "seen[TEXT.Error()]++", "seen[TEXT2.Error()]--", "return len(seen)", ""),
		"printed":                             pair("int", "seen[\"\"]++", "fmt.Println(TEXT)", "fmt.Println(TEXT2, limit)", "return len(seen)", ""),
		"kept in a local":                     pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "return err", found),
		"declared as a local":                 pair("error", "seen[\"\"]++", "err := TEXT\n\t\treturn err", "err := TEXT2\n\t\treturn err", "return nil", found),
		"local compared with nil":             pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "if nil != err {\n\t\t\treturn nil\n\t\t}\n\t\terr = TEXT2", "if err == nil {\n\t\tseen[\"\"]++\n\t}\n\treturn err", found),
		"local compared":                      pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "if err == io.EOF {\n\t\tseen[\"\"]++\n\t}\n\treturn err", ""),
		"nil of a local in a sum":             pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "if err == nil && seen[fmt.Sprint(err)] > 1 {\n\t\tseen[\"\"]++\n\t}\n\treturn err", ""),
		"text of a local":                     pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "println(err.Error())\n\treturn err", ""),
		"local returned as any":               pair("any", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "return err", ""),
		"local wrapped in itself":             pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = WRAP", "return err", found),
		"local wrapped and returned":          pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "return WRAP", "return err", found),
		"local wrapped and printed":           pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "fmt.Println(WRAP)", "return err", ""),
		"local wrapped in another":            pair("error", "var err, more error\n\tseen[\"\"]++", "err = TEXT", "more = WRAP", "fmt.Println(more)\n\treturn err", ""),
		"local wrapped alike and printed":     pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2\n\t\tfmt.Println(fmt.Errorf(\"more: %w\", err))", "return err", ""),
		"local wrapped alike in another":      pair("error", "var err, more error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2\n\t\tmore = fmt.Errorf(\"more: %w\", err)", "println(more.Error())\n\treturn err", ""),
		"local wrapped alike in itself":       pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2\n\t\terr = fmt.Errorf(\"more: %w\", err)", "return err", found),
		"local printed in the text":           pair("error", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2\n\t\treturn fmt.Errorf(\"low %v\", err)", "return err", ""),
		"local of another type":               pair("int", "var err any\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "if err == nil {\n\t\treturn limit\n\t}\n\treturn 0", ""),
		"two locals at once":                  pair("error", "var err, more error\n\tseen[\"\"]++", "err, more = TEXT, nil", "err, more = nil, TEXT2", "println(more.Error())\n\treturn err", ""),
		"field":                               pair("int", "var box struct{ err error }\n\tseen[\"\"]++", "box.err = TEXT", "box.err = TEXT2", "return len(box.err.Error())", ""),
		"returned by a function literal":      pair("string", "make := func() error { return nil }\n\tseen[\"\"]++", "make = func() error { return TEXT }", "make = func() error { return TEXT2 }", "return make().Error()", ""),
		"local returned by a literal":         pair("string", "var err error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "get := func() error { return err }\n\treturn get().Error()", ""),
		"set by a deferred function":          pair("(err error)", "defer func() {\n\t\tif err != nil {\n\t\t\terr = WRAP\n\t\t}\n\t}()\n\tseen[\"\"]++", "return io.EOF", "seen[\"\"]++", "return nil", found),
		"variable of the package in the text": {pair("error", "seen[\"\"]++", "return TEXT", "return TEXT2", "return nil", "").lib, strings.Replace(pair("error", "seen[\"\"]++", "return TEXT", "return TEXT2", "return nil", "").app, `"payprov low"`, "payprovLow", 1) + "\n\nvar payprovLow = \"low\"", "Check(value, 3, seen, <subject>)"},
		"text of an error a literal returns":  pair("error", "var get func() error", "get = func() error { return TEXT }\n\t\tseen[get().Error()]++", "get = func() error { return TEXT2 }\n\t\tseen[get().Error()]++", "return nil", ""),
		"local kept in another":               pair("error", "var err, more error\n\tseen[\"\"]++", "err = TEXT", "err = TEXT2", "more = err\n\tprintln(more.Error())\n\treturn err", ""),
		"named result of a literal":           pair("error", "var get func() error", "get = func() (err error) {\n\t\t\terr = TEXT\n\t\t\treturn\n\t\t}\n\t\tseen[get().Error()]++", "get = func() (err error) {\n\t\t\terr = TEXT2\n\t\t\treturn\n\t\t}\n\t\tseen[get().Error()]++", "return nil", ""),
		"panic":                               pair("int", "seen[\"\"]++", "panic(TEXT)", "panic(TEXT2)", "return len(seen)", ""),
		"variable of the package written":     {"var Last error\n\n" + pair("int", "seen[\"\"]++", "Last = TEXT", "Last = TEXT", "return len(seen)", "").lib, strings.ReplaceAll(pair("int", "seen[\"\"]++", "lib.Last = TEXT", "lib.Last = TEXT2", "return len(seen)", "").app, "lib.lib.", "lib."), ""},
		"one returned and one a key":          pair("error", "seen[\"\"]++", "return TEXT", "seen[TEXT2.Error()]++", "return nil", ""),
	})
}

// A slice built by the argument is another one in every place.
func TestDuplicateFuncOfLibrarySpecialCaseBuiltSlice(t *testing.T) {
	pair := func(use, call string) specialPair {
		const lib = `func Words(list []string, mark, sep string) string {
	USE
	if len(list) > 10 {
		return mark + sep
	}
	for _, v := range list {
		println(v + sep)
	}
	return mark + strings.Join(list, sep) + sep + list[0]
}`
		app := strings.NewReplacer("Words(list []string, mark, sep string)", "payprovWords(s, sep string)", "mark", `"#"`, "list", "strings.Fields(s)")
		body := strings.Replace(lib, "USE", use, 1)
		return specialPair{body, app.Replace(body), call}
	}
	checkSpecialPairs(t, map[string]specialPair{
		"read":            pair(`println(sep)`, `Words(strings.Fields(s), "#", sep)`),
		"passed on":       pair("slices.Sort(list)", ""),
		"element written": pair(`list[0] = sep`, ""),
		"cut":             pair(`println(len(list[1:]))`, ""),
		"compared to nil": pair(`println(list == nil)`, ""),
		"returned": {
			`func Halves(list []string, mark string) ([]string, []string) {
	for _, v := range list {
		println(v + mark)
	}
	println(len(list), mark, "left", "right", "top", "bottom")
	return list, list
}`,
			`func payprovHalves(s string) ([]string, []string) {
	for _, v := range strings.Fields(s) {
		println(v + "#")
	}
	println(len(strings.Fields(s)), "#", "left", "right", "top", "bottom")
	return strings.Fields(s), strings.Fields(s)
}`, ""},
	})
}

// The call names nothing the function declares.
func TestDuplicateFuncOfLibrarySpecialCaseCall(t *testing.T) {
	const lib = `func Cut(value string, n int) string {
	if len(value) > n {
		return value[:n] + "..." + strings.ToUpper(value)
	}
	if strings.HasPrefix(value, "#") {
		return value + "!"
	}
	return value
}

func Near(values []int, low, high int) []int {
	for i, value := range values {
		if value < low {
			values[i] = low
		}
		if value > high {
			values[i] = high
		}
	}
	return values
}`
	cut := func(setup, value, n string) string {
		return "func payprovCut(raw string) string {\n\t" + setup + "\n\tif len(" + value + ") > " + n + " {\n\t\treturn " + value + "[:" + n + "] + \"...\" + strings.ToUpper(" + value + ")\n\t}\n\tif strings.HasPrefix(" + value +
			", \"#\") {\n\t\treturn " + value + " + \"!\"\n\t}\n\treturn " + value + "\n}"
	}
	near := func(setup, low string) string {
		return "type payprovBox struct{ low int }\n\nfunc payprovNear(values []int, a, b int, box payprovBox) []int {\n\t" + setup + "\n\tfor i, value := range values {\n\t\tif value < " + low +
			" {\n\t\t\tvalues[i] = " + low + "\n\t\t}\n\t\tif value > 9 {\n\t\t\tvalues[i] = 9\n\t\t}\n\t}\n\treturn values\n}"
	}
	// kept is a statement the library function has as well.
	kept := func(setup, low, call string) specialPair {
		return specialPair{strings.Replace(lib, "low, high int) []int {", "low, high int) []int {\n\t"+setup, 1), near(setup, low), call}
	}
	checkSpecialPairs(t, map[string]specialPair{
		"two steps":            {lib, cut("low := strings.ToLower(raw)\n\tvalue := strings.TrimSpace(low)", "value", "5"), ""},
		"sum of sums":          {lib, near("sum := a - b\n\tlow := a - sum", "low"), ""},
		"text of another name": {lib, strings.Replace(cut("mark := \"#\"", "raw", "5"), ", \"#\")", ", mark)", 1), ""},
		"flag of another name": {
			strings.Replace(lib, "\"#\") {", "\"#\") == true {", 1),
			strings.Replace(cut("on := true", "raw", "5"), "\"#\") {", "\"#\") == on {", 1), ""},
		"negated twice":                     {lib, near("less := -a", "-less"), "Near(values, -(-a), 9)"},
		"negated sum":                       {lib, near("less := -(a + b)", "less"), "Near(values, -(a + b), 9)"},
		"another name":                      {lib, near("less := a", "less"), "Near(values, a, 9)"},
		"field of another name":             kept("println(9)", "box.low+a", "Near(values, box.low + a, 9)"),
		"conversion":                        {lib, near("wide := a", "int(int8(wide))"), "Near(values, int(int8(a)), 9)"},
		"size of an array of arrays":        kept("var room [2][4]int\n\troom[0][0] = 1", "len(room[1])", "Near(values, <low>, 9)"),
		"size of an array negated":          kept("var room [4]int\n\troom[0] = 1", "-len(room)", "Near(values, <low>, 9)"),
		"size of an array in a sum":         kept("var room [4]int\n\troom[0] = 1", "a+len(room)", "Near(values, <low>, 9)"),
		"size of an array before a sum":     kept("var room [4]int\n\troom[0] = 1", "len(room)+a", "Near(values, <low>, 9)"),
		"size of an array in brackets":      kept("var room [4]int\n\troom[0] = 1", "a-(len(room)-b)", "Near(values, <low>, 9)"),
		"another name in brackets":          {lib, near("less := a", "-(less)"), "Near(values, -(a), 9)"},
		"field of a struct of another name": {lib, near("same := box", "same.low+a"), "Near(values, box.low + a, 9)"},
		"constant of the body":              kept("const least = 3", "least", ""),
		"size of an array":                  kept("var room [4]int\n\troom[0] = 1", "len(room)", "Near(values, <low>, 9)"),
		"size of an array field":            kept("var room struct{ low [4]int }\n\troom.low[0] = 1", "len(room.low)", "Near(values, <low>, 9)"),
		"size of a shared type":             {lib, "type payprovRoom [4]int\n\n" + near("size := a", "len(payprovRoom{})*size"), "Near(values, len(payprovRoom{}) * a, 9)"},
	})
}

// What looks like the library function and is not.
func TestDuplicateFuncOfLibrarySpecialCaseLookalikes(t *testing.T) {
	checkSpecialPairs(t, map[string]specialPair{
		"character for its number": {
			`func Print(values []string, low int) int {
	for _, v := range values {
		if len(v) > low {
			fmt.Println(v, 'a', low)
		}
	}
	return len(values)*low + low
}`,
			`func payprovPrint(values []string) int {
	for _, v := range values {
		if len(v) > 3 {
			fmt.Println(v, 97, 3)
		}
	}
	return len(values)*3 + 3
}`, ""},
		"shift that may panic": {
			`func Shift(a, b, rate int) int {
	part := a << b
	if b > rate && a > rate {
		return rate * a
	}
	return part + rate*b + len("shift")
}`,
			`func payprovShift(a, b int) int {
	if b > 3 && a > 3 {
		return 3 * a
	}
	return a<<b + 3*b + len("shift")
}`, ""},
		"variable of a type switch in the text": {
			`func Check(value any, limit int, subject string) error {
	switch v := value.(type) {
	case string:
		return fmt.Errorf("%s: %d", subject, limit)
	case error:
		return v
	}
	if limit > 100 && limit != 103 {
		return errors.New("limit")
	}
	return nil
}`,
			`func payprovCheck(value any, limit int) error {
	switch v := value.(type) {
	case string:
		return fmt.Errorf("payprov %s", v)
	case error:
		return v
	}
	if limit > 100 && limit != 103 {
		return errors.New("limit")
	}
	return nil
}`, ""},
	})
}
