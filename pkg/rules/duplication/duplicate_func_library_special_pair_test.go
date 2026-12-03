package duplication

import (
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// specialPair is a library function and a function of a project. Call is the
// call the finding names; empty when the function is no special case.
type specialPair struct{ lib, app, call string }

// pairSource is a file of the package with the imports its body names.
func pairSource(t *testing.T, pkg, body string) string {
	t.Helper()
	var imports strings.Builder
	for name, path := range map[string]string{
		"errors.": "errors", "fmt.": "fmt", "io.": "io", "os.": "os", "slices.": "slices", "strconv.": "strconv",
		"strings.": "strings", "utf8.": "unicode/utf8", "lib.": "example.com/owner/lib",
	} {
		if strings.Contains(body, name) {
			imports.WriteString("import \"" + path + "\"\n")
		}
	}
	out, err := format.Source([]byte("package " + pkg + "\n\n" + imports.String() + body))
	require.NoError(t, err)
	return string(out)
}

func (p specialPair) check(t *testing.T) {
	t.Helper()
	violations := nearLibraryFindings(t, pairSource(t, "lib", p.lib), pairSource(t, "app", p.app))
	if p.call == "" {
		for _, v := range violations {
			assert.NotContains(t, v.Message, "special case")
		}
		return
	}
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "is a special case of function")
	assert.Contains(t, violations[0].Message, "call lib."+p.call+" instead")
	assert.Contains(t, violations[0].Suggestion, "Call lib."+p.call+" instead")
}

func checkSpecialPairs(t *testing.T, pairs map[string]specialPair) {
	t.Helper()
	for title, pair := range pairs {
		t.Run(title, func(t *testing.T) { pair.check(t) })
	}
}

// stepPair is a library function that keeps its parameter n in a variable it
// changes with the statements write, X being the variable, and a function
// that changes the parameter itself and passes 9 for top.
func stepPair(typ, write string) specialPair {
	lib := `func Step(values []int, n TYPE, top int) int {
	width := n
	WRITE
	if len(values) > top {
		return READ(width)*READ(n) + top
	}
	return READ(width) + READ(n)*7 - top*len(values)
}
`
	app := `func payprovStep(values []int, n TYPE) int {
	WRITE
	if len(values) > 9 {
		return READ(n)*READ(n) + 9
	}
	return READ(n) + READ(n)*7 - 9*len(values)
}
`
	read := map[string]string{"int": "int(X)", "[2]int": "X[0]", "Box": "X.Low", "Counter": "int(X)"}[typ]
	build := func(source, variable, qualifier string) string {
		for _, name := range []string{"width", "n"} {
			source = strings.ReplaceAll(source, "READ("+name+")", strings.ReplaceAll(read, "X", name))
		}
		if typ == "Box" || typ == "Counter" {
			source = strings.ReplaceAll(source, "TYPE", qualifier+typ)
		}
		source = strings.ReplaceAll(source, "TYPE", typ)
		return strings.ReplaceAll(source, "WRITE", strings.ReplaceAll(write, "X", variable))
	}
	types := "type Box struct{ Low int }\n\ntype Counter int\n\nfunc (c *Counter) Add() { *c++ }\n\n"
	return specialPair{lib: types + build(lib, "width", ""), app: build(app, "n", "lib.")}
}

// A variable the library function changes is another value than the
// parameter it starts from.
func TestDuplicateFuncOfLibrarySpecialCaseChangedVariable(t *testing.T) {
	checkSpecialPairs(t, map[string]specialPair{
		"increment":      stepPair("int", "X++"),
		"assignment":     stepPair("int", "X = len(values)"),
		"declared again": stepPair("int", "X, extra := 5, 6\n\t_ = extra"),
		"range":          stepPair("int", "for X = range values {\n\t}"),
		"address":        stepPair("int", "p := &X\n\t*p = 5"),
		"pointer method": stepPair("Counter", "X.Add()"),
		"array slice":    stepPair("[2]int", "s := X[:]\n\ts[0] = 5"),
		"array element":  stepPair("[2]int", "X[0] = 5"),
		"field":          stepPair("Box", "X.Low = 5"),
		"in parentheses": stepPair("Box", "(X).Low = 5"),
	})
	control := stepPair("int", "println(X)")
	control.call = "Step(values, n, 9)"
	control.check(t)
}

const pairLabelTail = `
	if len(values) > 100 || len(values) == 13 {
		return nil
	}
	return values
}
`

// The forms the language and the standard library make alike, and forms that
// only look like them.
func TestDuplicateFuncOfLibrarySpecialCaseForms(t *testing.T) {
	checkSpecialPairs(t, map[string]specialPair{
		"variable of another name for a value": {
			`func Keep(values []string, limit int, mark string) []string {
	if len(values) > limit {
		values[0] = mark
	}
	if values[0] == mark && limit > 3 {
		return values
	}
	return append(values, mark, mark)
}`,
			`func payprovKeep(values []string, limit int) []string {
	list := values
	if len(list) > limit {
		list[0] = "#"
	}
	if list[0] == "#" && limit > 3 {
		return list
	}
	return append(list, "#", "#")
}`, ``},
		"slice of another name": {
			`func Join(values []string, limit int, mark string) []string {
	if len(values) > limit {
		return append(values, mark)
	}
	if values[0] == mark && limit > 3 {
		return values
	}
	return append(values, mark, mark)
}`,
			`func payprovJoin(values []string, limit int) []string {
	list := values
	if len(list) > limit {
		return append(list, "#")
	}
	if list[0] == "#" && limit > 3 {
		return list
	}
	return append(list, "#", "#")
}`, `Join(values, limit, "#")`},
		"value kept in a variable": {
			`func Fold(left, right, rate int) int {
	if left*rate > right {
		return left*rate - right
	}
	return right - left*rate + len("fold")
}`,
			`func payprovFold(left, right int) int {
	scaled := left * 3
	if scaled > right {
		return scaled - right
	}
	return right - scaled + len("fold")
}`, `Fold(left, right, 3)`},
		"value declared in an if and in a switch": {
			`func Word(value, skip string) string {
	if v := strings.TrimSpace(value); v != skip {
		return v + ":" + v
	}
	switch v := strings.ToLower(value); v {
	case "a", "b", "c":
		return v
	}
	return "none"
}`,
			`func payprovWord(value string) string {
	v := strings.TrimSpace(value)
	if v != "" {
		return v + ":" + v
	}
	low := strings.ToLower(value)
	switch low {
	case "a", "b", "c":
		return low
	}
	return "none"
}`, `Word(value, "")`},
		"parts as bytes, not runes": {
			`func Cut(value string, n int) string {
	if len([]rune(value)) <= n {
		return value + "/" + strings.ToUpper(value)
	}
	return value + "..." + strings.ToLower(value)
}`,
			`func payprovCut(value string) string {
	if len([]byte(value)) <= 5 {
		return value + "/" + strings.ToUpper(value)
	}
	return value + "..." + strings.ToLower(value)
}`, ``},
		"parts of another split": {
			`func Split(s, sep string) int {
	n := 0
	for part := range strings.SplitSeq(s, sep) {
		if strings.TrimSpace(part) != "" {
			n += len(part)
		}
	}
	return n
}`,
			`func payprovSplit(s string) int {
	n := 0
	for part := range strings.SplitAfterSeq(s, ",") {
		if strings.TrimSpace(part) != "" {
			n += len(part)
		}
	}
	return n
}`, ``},
		"numbers of the parts": {
			`func Split(s, sep string) int {
	n := 0
	for part := range strings.SplitSeq(s, sep) {
		if strings.TrimSpace(part) != "" {
			n += len(part)
		}
	}
	return n
}`,
			`func payprovSplit(s string) int {
	n := 0
	for i, part := range strings.Split(s, ",") {
		if strings.TrimSpace(part) != "" {
			n += len(part)
		}
		_ = i
	}
	return n
}`, ``},
		"number of a part used for it": {
			`func Split(s, sep string) int {
	n := 0
	for i, part := range strings.Split(s, sep) {
		if strings.TrimSpace(part) != "" {
			n += i
		}
	}
	return n
}`,
			`func payprovSplit(s string) int {
	n := 0
	for _, part := range strings.Split(s, ",") {
		if strings.TrimSpace(part) != "" {
			n += n
		}
	}
	return n
}`, ``},
		"second variable of the declaration": {
			`func Gather(values []string, skip string) []string {
	var (
		out   []string
		limit = 3
	)
	for _, value := range values {
		if value != skip && len(out) < limit {
			out = append(out, value)
		}
	}
	return out
}`,
			`func payprovGather(values []string) []string {
	var (
		out   []string
		limit = 4
	)
	for _, value := range values {
		if value != "" && len(out) < limit {
			out = append(out, value)
		}
	}
	return out
}`, ``},
		"slice declared with a value": {
			`func Gather(values []string, skip string) []string {
	var out []string = values[:1]
	for _, value := range values {
		if value != skip && len(out) < 3 {
			out = append(out, value)
		}
	}
	return out
}`,
			`func payprovGather(values []string) []string {
	var out []string = values[:0]
	for _, value := range values {
		if value != "" && len(out) < 3 {
			out = append(out, value)
		}
	}
	return out
}`, ``},
		"room that may be negative": {
			`func Gather(values []string, skip string) int {
	var out []string
	for _, value := range values {
		if value != skip && len(out) < 3 {
			out = append(out, value)
		}
	}
	return len(out)
}`,
			`func payprovGather(values []string, n int) int {
	out := make([]string, 0, n)
	for _, value := range values {
		if value != "" && len(out) < 3 {
			out = append(out, value)
		}
	}
	return len(out)
}`, ``},
		"map made for a slice": {
			`func Gather(values []string, skip string) int {
	out := make(map[string]int, 0)
	for _, value := range values {
		if value != skip && len(out) < 3 {
			out[value]++
		}
	}
	return len(out)
}`,
			`func payprovGather(values []string) int {
	var out map[string]int
	for _, value := range values {
		if value != "" && len(out) < 3 {
			out[value]++
		}
	}
	return len(out)
}`, ``},
		"first and last part of a loop": {
			`func Spin(n, low, high int) int {
	for n = low; ; {
		if n > high {
			return n - low
		}
		n += len("spin") * n
		n -= len("spin") + n*n
	}
}`,
			`func payprovSpin(n int) int {
	for ; ; n = 1 {
		if n > 9 {
			return n - 1
		}
		n += len("spin") * n
		n -= len("spin") + n*n
	}
}`, ``},
		"wait and no wait": {
			`func Wait(ch chan int, stop chan int, n, low int) int {
	select {
	case <-ch:
		return low
	case <-stop:
		return low * n * n
	}
	return low + len(ch)*len(stop) + cap(ch)*cap(stop)
}`,
			`func payprovWait(ch chan int, stop chan int, n int) int {
	select {
	default:
		<-ch
		return 7
	case <-stop:
		return 7 * n * n
	}
	return 7 + len(ch)*len(stop) + cap(ch)*cap(stop)
}`, ``},
		"order of the parameters of a function literal": {
			`func Sort(values []int, limit int) []int {
	slices.SortFunc(values, func(a, b int) int {
		if a > limit || b > limit {
			return 0
		}
		return a - b
	})` + pairLabelTail,
			`func payprovSort(values []int) []int {
	slices.SortFunc(values, func(b, a int) int {
		if a > 8 || b > 8 {
			return 0
		}
		return a - b
	})` + pairLabelTail, ``},
		"type of a function literal": {
			`func Wrap(value string, top int) int {
	twice := func(n int8) int8 { return n + n }
	if len(value) > top {
		return int(twice(100))
	}
	return int(twice(90)) + top*len(value)
}`,
			`func payprovWrap(value string) int {
	twice := func(n int16) int16 { return n + n }
	if len(value) > 4 {
		return int(twice(100))
	}
	return int(twice(90)) + 4*len(value)
}`, ``},
		"type of a composite literal": {
			`func Weigh(value string, top int) int {
	weights := []int8{100, 90}
	if len(value) > top {
		return int(weights[0] + weights[1])
	}
	return int(weights[1]+weights[1]) + top*len(value)
}`,
			`func payprovWeigh(value string) int {
	weights := []int16{100, 90}
	if len(value) > 4 {
		return int(weights[0] + weights[1])
	}
	return int(weights[1]+weights[1]) + 4*len(value)
}`, ``},
		"number in a composite literal": {
			`func Boxed(n, top int) int {
	box := struct{ Low int8 }{Low: 100}
	if n > top && box.Low > 3 {
		return int(box.Low+box.Low) + top
	}
	return top * int(box.Low)
}`,
			`func payprovBoxed(n int) int {
	box := struct{ Low int8 }{Low: 101}
	if n > 7 && box.Low > 3 {
		return int(box.Low+box.Low) + 7
	}
	return 7 * int(box.Low)
}`, ``},
		"function value of a parameter called": {
			`func Try(values []string, visit func(string) bool, limit int) bool {
	for _, value := range values {
		if len(value) > limit && visit(value) {
			return true
		}
	}
	return visit("none")
}`,
			`func payprovTry(values []string, see func(text string) (ok bool)) bool {
	for _, value := range values {
		if len(value) > 3 && see(value) {
			return true
		}
	}
	return see("none")
}`, `Try(values, see, 3)`},
		"rest of the parameters": {
			`func Total(limit int, values ...int) int {
	total := 0
	for _, value := range values {
		if value > limit {
			total += value * limit
		}
	}
	return total - limit
}`,
			`func payprovTotal(values []int) int {
	total := 0
	for _, value := range values {
		if value > 3 {
			total += value * 3
		}
	}
	return total - 3
}`, `Total(3, values...)`},
		"nil, whose type nothing tells": {
			`func First(values []string, limit int, missing error) (string, error) {
	for _, value := range values {
		if len(value) > limit {
			return value, missing
		}
	}
	return strings.Join(values, ","), missing
}`,
			`func payprovFirst(values []string, limit int) (string, error) {
	for _, value := range values {
		if len(value) > limit {
			return value, nil
		}
	}
	return strings.Join(values, ","), nil
}`, ``},
		"first of two functions by name": {
			`func Zero(left, right, rate int) int {
	if left*rate > right {
		return left*rate - right
	}
	return right - left*rate + len("fold")
}

func Alpha(left, right, rate int) int {
	if left*rate > right {
		return left*rate - right
	}
	return right - left*rate + len("fold")
}`,
			`func payprovFold(left, right int) int {
	if left*3 > right {
		return left*3 - right
	}
	return right - left*3 + len("fold")
}`, `Alpha(left, right, 3)`},
		"names of the results changed over": {
			`func Bounds(values []int, start int) (low, high int) {
	low, high = start, start
	for _, value := range values {
		low = min(low, value)
		high = max(high, value)
	}
	return
}`,
			`func payprovBounds(values []int) (high, low int) {
	low, high = 5, 5
	for _, value := range values {
		low = min(low, value)
		high = max(high, value)
	}
	return
}`, ``},
		"generic function of the project": {
			`func Lower[T ~int | ~int64](values []T, limit T) []T {
	for i, value := range values {
		if value > limit {
			values[i] = limit
		}
		if value < 0 {
			values[i] = 0
		}
	}
	return values
}`,
			`func payprovLower[T ~float64](values []T) []T {
	for i, value := range values {
		if value > 9 {
			values[i] = 9
		}
		if value < 0 {
			values[i] = 0
		}
	}
	return values
}`, ``},
		"short body": {
			`func Near(value, low, high int) bool {
	if value < low || value > high {
		return false
	}
	return value != low && value != high
}`,
			`func payprovNear(value int) bool {
	if value < 1 || value > 9 {
		return false
	}
	return value != 1 && value != 9
}`, ``},
		"short method": {
			`func Cut(value string, n int) string {
	runes := []rune(value)
	if len(runes) <= n {
		return value
	}
	return string(runes[:n])
}`,
			`type payprovCutter struct{}

func (payprovCutter) cut(value string) string {
	if utf8.RuneCountInString(value) <= 5 {
		return value
	}
	return string([]rune(value)[:5])
}`, ``},
		"package value of the same name": {
			`var Level = 1

func Near(value, low int) int {
	if value < low || value > Level {
		return Level * low
	}
	return value*Level - low + len("near")
}`,
			`var Level = 2

func payprovNear(value int) int {
	if value < 3 || value > Level {
		return Level * 3
	}
	return value*Level - 3 + len("near")
}`, ``},
		"function of the same name": {
			`func twice(n int) int { return n + n }

func Near(value, low int) int {
	if value < low || value > twice(value) {
		return twice(value) * low
	}
	return value*twice(value) - low + len("near")
}`,
			`func twice(n int) int { return n * 2 }

func payprovNear(value int) int {
	if value < 3 || value > twice(value) {
		return twice(value) * 3
	}
	return value*twice(value) - 3 + len("near")
}`, ``},
		"parameters of another type": {
			`func Fold(left, right, rate int64) bool {
	if left*rate > right {
		return left > right
	}
	return right == left*rate && len("fold") > 3
}`,
			`func payprovFold(left, right, rate int) bool {
	if left*3 > right {
		return left > right
	}
	return right == left*3 && len("fold") > 3
}`, ``},
		"number of a value no variable holds": {
			`func Places(values []int, limit int) int {
	total := 0
	for i, value := range values {
		if value > limit {
			total += i + value*limit
		}
	}
	return total - limit
}`,
			`func payprovPlaces(values []int) int {
	total := 0
	for _, value := range values {
		if value > 3 {
			total += 7 + value*3
		}
	}
	return total - 3
}`, ``},
		"function that is the library function": {
			`func Fold(left, right, rate int) int {
	if left*rate > right {
		return left*rate - right
	}
	return right - left*rate + len("fold")
}`,
			`func payprovFold(left, right, rate int) int {
	scaled := left * rate
	if scaled > right {
		return scaled - right
	}
	return right - scaled + len("fold")
}`, ``},
	})
}

// A variable is replaced by its expression only when the expression has the
// same value and no effect wherever the variable is read.
func TestDuplicateFuncOfLibrarySpecialCaseEffects(t *testing.T) {
	checkSpecialPairs(t, map[string]specialPair{
		"variable read by a function literal": {
			`func Later(values []string, mark string) []func() string {
	var out []func() string
	for _, value := range values {
		v := strings.TrimSpace(value)
		out = append(out, func() string { return v + mark })
	}
	return out
}`,
			`func payprovLater(values []string) []func() string {
	var out []func() string
	for _, value := range values {
		out = append(out, func() string { return strings.TrimSpace(value) + "#" })
	}
	return out
}`, ``},
		"slice passed on": {
			`func Order(value, mark string) string {
	runes := []rune(value)
	slices.Sort(runes)
	if len(runes) > 3 {
		return string(runes) + mark
	}
	return mark + value
}`,
			`func payprovOrder(value string) string {
	slices.Sort([]rune(value))
	if len([]rune(value)) > 3 {
		return string([]rune(value)) + "#"
	}
	return "#" + value
}`, ``},
		"part of a slice passed on": {
			`func Order(value, mark string) string {
	runes := []rune(value)
	slices.Sort(runes[:2])
	if len(runes) > 3 {
		return string(runes) + mark
	}
	return mark + value
}`,
			`func payprovOrder(value string) string {
	slices.Sort([]rune(value)[:2])
	if len([]rune(value)) > 3 {
		return string([]rune(value)) + "#"
	}
	return "#" + value
}`, ``},
		"slice passed to a function of a value": {
			`type Runes []rune

func Mix(r []rune) string { r[0] = 'x'; return string(r) }

func Order(value, mark string) string {
	runes := []rune(value)
	head := Mix(runes)
	if value == mark || len(value) > 5 {
		return mark + value
	}
	return head + string(runes) + mark
}`,
			`func payprovOrder(value string) string {
	head := lib.Mix([]rune(value))
	if value == "#" || len(value) > 5 {
		return "#" + value
	}
	return head + string([]rune(value)) + "#"
}`, ``},
		"slice of another type passed on": {
			`type Runes []rune

func Mix(r Runes) string { r[0] = 'x'; return string(r) }

func Order(value, mark string) string {
	runes := []rune(value)
	head := Mix(Runes(runes))
	if value == mark || len(value) > 5 {
		return mark + value
	}
	return head + string(runes) + mark
}`,
			`func payprovOrder(value string) string {
	head := lib.Mix(lib.Runes([]rune(value)))
	if value == "#" || len(value) > 5 {
		return "#" + value
	}
	return head + string([]rune(value)) + "#"
}`, ``},
		"value received": {
			`func Delta(ch chan int, rate int) int {
	first := <-ch
	second := <-ch
	if second > rate {
		return second*rate - first
	}
	return first - rate*second
}`,
			`func payprovDelta(ch chan int) int {
	if <-ch > 3 {
		return <-ch*3 - <-ch
	}
	return <-ch - 3*<-ch
}`, ``},
		"package value that may change": {
			`var Level = 1

func Bump() { Level++ }

func Change(value, rate int) int {
	before := Level
	Bump()
	if before > value*rate {
		return before - rate
	}
	return before + Level*rate
}`,
			`func payprovChange(value int) int {
	lib.Bump()
	if lib.Level > value*3 {
		return lib.Level - 3
	}
	return lib.Level + lib.Level*3
}`, ``},
		"value received and changed": {
			`func Delta(ch chan int, n, rate int) int {
	first := <-ch + 2
	if n > rate || n*rate > 9 {
		return rate
	}
	return first*rate + len("delta")
}`,
			`func payprovDelta(ch chan int, n int) int {
	if n > 3 || n*3 > 9 {
		return 3
	}
	return (<-ch+2)*3 + len("delta")
}`, ``},
		"variable kept from a changed one": {
			`func Fold(left, right, rate int) int {
	before := left
	left++
	if before*rate > right {
		return before*rate - left
	}
	return right - left*rate + len("fold")
}`,
			`func payprovFold(left, right int) int {
	left++
	if left*3 > right {
		return left*3 - left
	}
	return right - left*3 + len("fold")
}`, ``},
		"one variable changed and one kept": {
			`func Step(values []int, top int) int {
	high := top
	low := top
	high++
	if len(values) > high {
		return high * low
	}
	return low*7 - top*len(values)
}`,
			`func payprovStep(values []int) int {
	high := 9
	high++
	if len(values) > high {
		return high * high
	}
	return high*7 - 9*len(values)
}`, ``},
		"quotient that may panic": {
			`func Share(a, b, rate int) int {
	part := a / b
	if b > rate && a > rate {
		return rate * a
	}
	return part + rate*b + len("share")
}`,
			`func payprovShare(a, b int) int {
	if b > 3 && a > 3 {
		return 3 * a
	}
	return a/b + 3*b + len("share")
}`, ``},
		"comparison that may panic": {
			`func Same(a, b any, n, rate int) bool {
	same := a == b
	if n > rate && n < rate*n {
		return n > 9
	}
	return same || rate*n > 7
}`,
			`func payprovSame(a, b any, n int) bool {
	if n > 3 && n < 3*n {
		return n > 9
	}
	return a == b || 3*n > 7
}`, ``},
		"comparison with a value that may panic": {
			`func Same(a any, key string, n, rate int) bool {
	same := a == key
	if n > rate && n < rate*n {
		return n > 9
	}
	return same || rate*n > 7
}`,
			`func payprovSame(a any, key string, n int) bool {
	if n > 3 && n < 3*n {
		return n > 9
	}
	return a == key || 3*n > 7
}`, ``},
		"comparison of a value that may panic": {
			`func Same(a any, key string, n, rate int) bool {
	same := key == a
	if n > rate && n < rate*n {
		return n > 9
	}
	return same || rate*n > 7
}`,
			`func payprovSame(a any, key string, n int) bool {
	if n > 3 && n < 3*n {
		return n > 9
	}
	return key == a || 3*n > 7
}`, ``},
		"effect on the left of an operator": {
			`func Delta(ch chan int, n, rate int) int {
	first := <-ch + rate
	if n > rate || n*rate > 9 {
		return rate
	}
	return first*rate + len("delta")
}`,
			`func payprovDelta(ch chan int, n int) int {
	if n > 3 || n*3 > 9 {
		return 3
	}
	return (<-ch+3)*3 + len("delta")
}`, ``},
		"effect on the right of an operator": {
			`func Delta(ch chan int, n, rate int) int {
	first := rate + <-ch
	if n > rate || n*rate > 9 {
		return rate
	}
	return first*rate + len("delta")
}`,
			`func payprovDelta(ch chan int, n int) int {
	if n > 3 || n*3 > 9 {
		return 3
	}
	return (3+<-ch)*3 + len("delta")
}`, ``},
		"effect in an argument": {
			`func Next(ch chan string, n, rate int) string {
	first := strings.TrimSpace(<-ch)
	if n > rate || n*rate > 9 {
		return "none"
	}
	return first + "/" + strconv.Itoa(rate)
}`,
			`func payprovNext(ch chan string, n int) string {
	if n > 3 || n*3 > 9 {
		return "none"
	}
	return strings.TrimSpace(<-ch) + "/" + strconv.Itoa(3)
}`, ``},
		"repeat that may panic": {
			`func Pad(value string, n int, mark string) string {
	fill := strings.Repeat("-", n)
	if n < 0 || value == mark {
		return value + mark
	}
	return fill + value + mark + strings.ToUpper(value)
}`,
			`func payprovPad(value string, n int) string {
	if n < 0 || value == "#" {
		return value + "#"
	}
	return strings.Repeat("-", n) + value + "#" + strings.ToUpper(value)
}`, ``},
		"environment that may change": {
			`func Home(key, mark string) string {
	home := os.Getenv(key)
	os.Clearenv()
	if home == mark || key == mark {
		return mark
	}
	return home + mark + os.Getenv(key)
}`,
			`func payprovHome(key string) string {
	os.Clearenv()
	if os.Getenv(key) == "#" || key == "#" {
		return "#"
	}
	return os.Getenv(key) + "#" + os.Getenv(key)
}`, ``},
		"elements that may change": {
			`func Glue(values, other []string, mark string) string {
	all := strings.Join(values, mark)
	copy(values, other)
	if all == mark || len(values) > 3 {
		return all
	}
	return all + mark + strings.Join(values, mark)
}`,
			`func payprovGlue(values, other []string) string {
	copy(values, other)
	if strings.Join(values, "#") == "#" || len(values) > 3 {
		return strings.Join(values, "#")
	}
	return strings.Join(values, "#") + "#" + strings.Join(values, "#")
}`, ``},
		"runes that may change": {
			`func Glue(values, other []rune, mark string) string {
	all := string(values)
	copy(values, other)
	if all == mark || len(values) > 3 {
		return all + all
	}
	return all + mark + string(values)
}`,
			`func payprovGlue(values, other []rune) string {
	copy(values, other)
	if string(values) == "#" || len(values) > 3 {
		return string(values) + string(values)
	}
	return string(values) + "#" + string(values)
}`, ``},
		"size of a map that may change": {
			`func Drop(seen map[string]int, key string, rate int) int {
	before := len(seen)
	delete(seen, key)
	if before > rate {
		return before * rate
	}
	return before - len(seen)*rate
}`,
			`func payprovDrop(seen map[string]int, key string) int {
	delete(seen, key)
	if len(seen) > 3 {
		return len(seen) * 3
	}
	return len(seen) - len(seen)*3
}`, ``},
		"search in another package of functions": {
			`func Wide(value, mark string) string {
	low := strings.Map(func(r rune) rune { println(r); return r + 1 }, value)
	if value == mark || len(value) > 5 {
		return mark
	}
	return low + mark + value
}`,
			`func payprovWide(value string) string {
	if value == "#" || len(value) > 5 {
		return "#"
	}
	return strings.Map(func(r rune) rune { println(r); return r + 1 }, value) + "#" + value
}`, ``},
	})
}

// A parameter stands for one value the function can pass.
func TestDuplicateFuncOfLibrarySpecialCaseArguments(t *testing.T) {
	const bound = `func Bound(values []int, low, high int) []int {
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
	app := func(params, low, lowAgain string) string {
		return "func payprovBound(values []int" + params + ") []int {\n\tfor i, value := range values {\n\t\tif value < " + low +
			" {\n\t\t\tvalues[i] = " + lowAgain + "\n\t\t}\n\t\tif value > 9 {\n\t\t\tvalues[i] = 9\n\t\t}\n\t}\n\treturn values\n}"
	}
	checkSpecialPairs(t, map[string]specialPair{
		"two parameters for one":    {bound, app(", a, b int", "a", "b"), ""},
		"two expressions for one":   {bound, app(", a int", "a-1", "a-2"), ""},
		"the same expression":       {bound, app(", a int", "a-1", "(a - 1)"), "Bound(values, a - 1, 9)"},
		"negated parameter":         {bound, app(", a int", "-a", "-a"), "Bound(values, -a, 9)"},
		"size of a parameter":       {bound, app(", names []string", "len(names)", "len(names)"), "Bound(values, len(names), 9)"},
		"received value":            {bound, app(", ch chan int", "<-ch", "<-ch"), ""},
		"received value in a sum":   {bound, app(", ch chan int", "1+<-ch", "1+<-ch"), ""},
		"received value in a sum 2": {bound, app(", ch chan int", "<-ch+1", "<-ch+1"), ""},
		"quotient":                  {bound, app(", a, b int", "a/b", "a/b"), ""},
		"element":                   {bound, app(", ends []int", "ends[0]", "ends[0]"), ""},
		"field of a value":          {bound, "type payprovBox struct{ low int }\n\n" + app(", box payprovBox", "box.low", "box.low"), "Bound(values, box.low, 9)"},
		"field behind a pointer":    {bound, "type payprovBox struct{ low int }\n\n" + app(", box *payprovBox", "box.low", "box.low"), ""},
		"method called":             {bound, "type payprovBox struct{ low int }\n\nfunc (b payprovBox) get() int { return b.low }\n\n" + app(", box payprovBox", "box.get()", "box.get()"), ""},
		"value of the loop":         {bound, app("", "i", "i"), ""},
		"value of the package":      {bound, "var payprovLow = 3\n\n" + app("", "payprovLow", "payprovLow"), "Bound(values, payprovLow, 9)"},
		"field of the receiver": {bound, "type payprovBox struct{ low int }\n\n" + strings.Replace(app("", "b.low", "b.low"), "func payprovBound", "func (b payprovBox) bound", 1),
			"Bound(values, b.low, 9)"},
		"package value the body writes": {
			`var Limit = 5

func Raise(values []int, top int) int {
	total := top
	for _, value := range values {
		Limit = Limit + value
		total += value*top + Limit
	}
	return total - top
}`,
			`func payprovRaise(values []int) int {
	total := lib.Limit
	for _, value := range values {
		lib.Limit = lib.Limit + value
		total += value*lib.Limit + lib.Limit
	}
	return total - lib.Limit
}`, ``},
		"parameter nothing reads": {
			strings.Replace(bound, "low, high int", "unused string, low, high int", 1), app("", "1", "1"), ``},
		"method for a function": {
			`func Try(values []string, visit func(string) bool, limit int) bool {
	for _, value := range values {
		if len(value) > limit && visit(value) {
			return true
		}
	}
	return visit("none")
}`,
			`type payprovBox struct{}

func (payprovBox) see(value string) bool { return value == "" }

func (b payprovBox) try(values []string) bool {
	for _, value := range values {
		if len(value) > 3 && b.see(value) {
			return true
		}
	}
	return b.see("none")
}`, ``},
		"written parameter": {
			`func Down(value string, n, rate int) int {
	for n > rate {
		n -= rate
	}
	if n == 0 || len(value) == rate {
		return rate
	}
	return n * rate
}`,
			`func payprovDown(value string, left int) int {
	for left > 3 {
		left -= 3
	}
	if left == 0 || len(value) == 3 {
		return 3
	}
	return left * 3
}`, `Down(value, left, 3)`},
		"package value for a written parameter": {
			`func Down(value string, n, rate int) int {
	for n > rate {
		n -= rate
	}
	if n == 0 || len(value) == rate {
		return rate
	}
	return n * rate
}`,
			`var payprovLeft = 5

func payprovDown(value string) int {
	for payprovLeft > 3 {
		payprovLeft -= 3
	}
	if payprovLeft == 0 || len(value) == 3 {
		return 3
	}
	return payprovLeft * 3
}`, ``},
		"variable for a written parameter": {
			`func Down(value string, n, rate int) int {
	size := len(value) * rate
	for size > rate {
		n -= rate
		size--
	}
	return n*rate + size
}`,
			`func payprovDown(value string) int {
	size := len(value) * 3
	for size > 3 {
		size -= 3
		size--
	}
	return size*3 + size
}`, ``},
		"one parameter for two written": {
			`func Down(value string, n, m, rate int) int {
	for n > rate {
		n -= rate
		m += rate
	}
	if n == m || len(value) == rate {
		return rate
	}
	return n * rate
}`,
			`func payprovDown(value string, left int) int {
	for left > 3 {
		left -= 3
		left += 3
	}
	if left == left || len(value) == 3 {
		return 3
	}
	return left * 3
}`, ``},
		"written parameter for one the library keeps": {
			`func Down(value string, n, m, rate int) int {
	for n > rate {
		n -= rate
	}
	if n == m || len(value) == rate {
		return m * rate
	}
	return n * rate
}`,
			`func payprovDown(value string, left int) int {
	for left > 3 {
		left -= 3
	}
	if left == left || len(value) == 3 {
		return left * 3
	}
	return left * 3
}`, ``},
	})
}

// The text of a message is not compared when the library lets its caller name
// it, and only then.
func TestDuplicateFuncOfLibrarySpecialCaseMessages(t *testing.T) {
	const check = `func Check(value, limit int, subject string) error {
	if value < limit {
		return fmt.Errorf("%s: %d is low", subject, limit)
	}
	if value == limit*value {
		return errors.New("it must be no square")
	}
	if value-100 > limit {
		return errors.New(subject)
	}
	return nil
}`
	app := func(first, second, third string) string {
		return "type payprovGoal struct{ name string }\n\nvar errPayprov = errors.New(\"gone\")\n\nfunc payprovCheck(value int, id string, goal *payprovGoal, parts []any) error {\n\tif value < 3 {\n\t\treturn " + first +
			"\n\t}\n\tif value == 3*value {\n\t\treturn " + second + "\n\t}\n\tif value-100 > 3 {\n\t\treturn " + third + "\n\t}\n\treturn nil\n}"
	}
	const low, square, high, call = `fmt.Errorf("payprov %s", id)`, `errors.New("it must be no square")`, `errors.New("payprov high")`, "Check(value, 3, <subject>)"
	checkSpecialPairs(t, map[string]specialPair{
		"own text and no other value": {check,
			strings.NewReplacer("Check(value, limit int, subject string)", "payprovCheck(value, limit int, id string)", `fmt.Errorf("%s: %d is low", subject, limit)`, low, "errors.New(subject)", high).Replace(check),
			"Check(value, limit, <subject>)"},
		"own text":                        {check, app(low, square, high), call},
		"text behind a pointer":           {check, app(`fmt.Errorf("payprov %s", goal.name)`, square, high), call},
		"percent sign, flags and a width": {check, app(`fmt.Errorf("payprov 100%% of %+5d %s", value, id)`, square, high), call},
		"other text the library fixes":    {check, app(low, `errors.New("it is a square")`, high), ""},
		"wrapped error":                   {check, app(`fmt.Errorf("payprov: %w", errPayprov)`, square, high), ""},
		"wrapped error by its number":     {check, app(`fmt.Errorf("payprov: %[1]w", errPayprov)`, square, high), ""},
		"spread arguments":                {check, app(`fmt.Errorf("payprov %v", parts...)`, square, high), ""},
		"argument without a verb":         {check, app(`fmt.Errorf("payprov", id)`, square, high), ""},
		"verb without an argument":        {check, app(`fmt.Errorf("payprov %s %s", id)`, square, high), ""},
		"format in a variable":            {check, app(`fmt.Errorf(id)`, square, high), ""},
		"other function":                  {check, app(`fmt.Errorf("payprov %s", id)`, square, `fmt.Errorf("payprov high")`), ""},
		"function that is no message":     {check, app(low, square, `errors.Join(errPayprov)`), ""},
		"called in the text":              {check, app(`fmt.Errorf("payprov %s", strings.Repeat(id, value))`, square, high), ""},
		"error printed and wrapped": {strings.Replace(check, `errors.New(subject)`, `fmt.Errorf("%s: %w", subject, errors.ErrUnsupported)`, 1),
			app(low, square, `fmt.Errorf("payprov %s: %+w", id, errors.ErrUnsupported)`), call},
		"library text that calls": {strings.Replace(check, `subject, limit)`, `subject+strings.Repeat("!", value), limit)`, 1), app(low, square, high), ""},
		"library text that is no string": {strings.NewReplacer("subject string", "subject int", "%s: %d is low", "%d: %d is low", "errors.New(subject)", `fmt.Errorf("high %d", subject)`).Replace(check),
			app(`fmt.Errorf("payprov %s", id)`, square, `fmt.Errorf("payprov high")`), ""},
		"library text the body reads too": {strings.Replace(check, "value == limit*value", "value == limit*len(subject)", 1),
			strings.Replace(app(low, square, high), "value == 3*value", `value == 3*len("x")`, 1), ""},
		"library text of a variable": {
			`func Check(values []string, limit int) error {
	all := strings.Join(values, "")
	if len(values) > limit {
		return fmt.Errorf("bad %s", all)
	}
	if len(values)*limit > 100 {
		return errors.New("too many values")
	}
	return nil
}`,
			`func payprovCheck(values []string) error {
	all := strings.Join(values, "")
	if len(values) > 3 {
		return fmt.Errorf("payprov has %s", all)
	}
	if len(values)*3 > 100 {
		return errors.New("too many values")
	}
	return nil
}`, ""},
		"text of the same variable": {
			`func Check(values []string, limit int, subject string) error {
	all := strings.Join(values, "")
	if len(all) > limit {
		return fmt.Errorf("%s: bad %s", subject, all)
	}
	return check(all)
}

func check(string) error { return nil }

func Check2(values []string, limit int, subject string) error {
	all := strings.Join(values, "")
	if len(all) > limit {
		return fmt.Errorf("%s: bad %s", subject, all)
	}
	if len(all)*limit > 100 || len(all) == 13 {
		return errors.New("too many values")
	}
	return nil
}`,
			`func payprovCheck(values []string) error {
	all := strings.Join(values, "")
	if len(all) > 3 {
		return fmt.Errorf("payprov has %s", all)
	}
	if len(all)*3 > 100 || len(all) == 13 {
		return errors.New("too many values")
	}
	return nil
}`, "Check2(values, 3, <subject>)"},
		"body that is mostly text": {
			`func Note(value, limit int, subject string) error {
	if value > limit {
		return fmt.Errorf("%s: %s: %s: %s: %s", subject, subject, subject, subject, subject)
	}
	return errors.New(subject + subject + subject)
}`,
			`func payprovNote(value int, id string) error {
	if value > 3 {
		return fmt.Errorf("payprov %s: %s: %s: %s: %s", id, id, id, id, id)
	}
	return errors.New(id + id + id + "payprov")
}`, ""},
	})
}

// An empty slice for nil is told apart by whoever sees more than elements.
func TestDuplicateFuncOfLibrarySpecialCaseNilSliceUses(t *testing.T) {
	const gather = `func Gather(values []any, skip string, limit int) int {
	var out []any
	for _, value := range values {
		if value != skip && len(out) < limit {
			out = append(out, value)
		}
	}
	USE
	return len(out)
}`
	pair := func(use, call string) specialPair {
		app := strings.NewReplacer("Gather(", "payprovGather(", ", skip string, limit int", "", "var out []any", "out := make([]any, 0)", "skip", `""`, "limit", "3").Replace(gather)
		return specialPair{strings.Replace(gather, "USE", use, 1), strings.Replace(app, "USE", use, 1), call}
	}
	checkSpecialPairs(t, map[string]specialPair{
		"elements":          pair("for i := range out {\n\t\tprintln(i, out[i])\n\t}", `Gather(values, "", 3)`),
		"element of itself": pair("out = append(out, out)", ""),
		"for another":       pair("values = append(out, 1)", ""),
		"another function":  pair("out = slices.Clone(out)", ""),
		"kept":              pair("values = out", ""),
		"cleared":           pair("out = nil", ""),
		"another method":    pair("println(fmt.Sprint(out))", ""),
	})
	const start = `func Parts(value, mark string) []string {
	var out []string
	for part := range strings.SplitSeq(value, mark) {
		if part != mark && len(out) < 9 {
			out = append(out, part)
		}
	}
	return out
}`
	app := strings.NewReplacer("Parts(value, mark string)", "payprovParts(value string)", "var out []string", "out := make([]string, 0)", "mark", `"#"`).Replace(start)
	checkSpecialPairs(t, map[string]specialPair{
		"function passed on":    {start, app + "\n\nfunc apply(f func(string) []string) []string { return f(\"\") }\n\nfunc use() int { return len(apply(payprovParts)) }", ""},
		"result of a method":    {start, "type payprovBox struct{}\n\n" + strings.Replace(app, "func payprovParts", "func (payprovBox) parts", 1), ""},
		"joined by its caller":  {start, app + "\n\nfunc use() string { return strings.Join(payprovParts(\"\"), \"\") }", `Parts(value, "#")`},
		"blank for its caller":  {start, app + "\n\nfunc use() { _ = payprovParts(\"\") }", ""},
		"second of two results": {start, app + "\n\nfunc use() []string {\n\tfirst, second := payprovParts(\"a\"), payprovParts(\"b\")\n\tprintln(len(first))\n\treturn second\n}", ""},
		"field of its caller":   {start, app + "\n\nfunc use(b *struct{ list []string }) { b.list = payprovParts(\"\") }", ""},
		"nil of the same start": {start, strings.Replace(app, "out := make([]string, 0)", "var out []string", 1) + "\n\nfunc use() []string { return payprovParts(\"\") }", `Parts(value, "#")`},
	})
}

// A function of a package the project cannot import is no function to call.
func TestDuplicateFuncOfLibrarySpecialCaseInternal(t *testing.T) {
	source := pairSource(t, "fold", `func Fold(left, right, rate int) int {
	if left*rate > right {
		return left*rate - right
	}
	return right - left*rate + len("fold")
}`)
	app := pairSource(t, "app", `func payprovFold(left, right int) int {
	if left*3 > right {
		return left*3 - right
	}
	return right - left*3 + len("fold")
}`)
	other := "package lib\n\nfunc Other(a, b int) int { return a * b }\n"
	assert.Empty(t, nearLibraryFilesFindings(t, map[string]string{"lib.go": other, "internal/fold/fold.go": source}, app))
	assert.Len(t, nearLibraryFilesFindings(t, map[string]string{"lib.go": other, "fold/fold.go": source}, app), 1)
}

// A blank import names no package to call.
func TestDuplicateFuncOfLibrarySpecialCaseBlankImport(t *testing.T) {
	messages := nearLibraryFindings(t, librarySpecialSource, strings.Replace(specialPreamble, "import (", "import (\n\t_ \"example.com/owner/lib\"", 1)+payprovValuesBody)
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0].Message, "call lib.SplitClean(")
}

// A module read for functions its peers copy takes part in no special case.
func TestDuplicateFuncOfLibrarySpecialCasePeer(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/owner/lib\n\ngo 1.26\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "lib.go"), []byte(librarySpecialSource), 0o644))
	for peer, want := range map[bool]bool{false: true, true: false} {
		entry, err := loadFunctionKeys(dir, peer)
		require.NoError(t, err)
		assert.NotEmpty(t, entry.Keys)
		assert.Equal(t, want, len(entry.Special) > 0)
	}
}
