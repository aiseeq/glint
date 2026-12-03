package duplication

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Pairs alike in form that do not do the same, and forms left out on purpose.
func TestDuplicateFuncOfLibrarySpecialCaseRefused(t *testing.T) {
	checkSpecialPairs(t, map[string]specialPair{
		"variables of type switches swapped": {`func Order(left, right any, none int) int {
	switch l := left.(type) {
	case int:
		switch r := right.(type) {
		case int:
			return l*2 - r*2
		}
	}
	return none
}`, `func payprovOrder(left, right any) int {
	switch l := left.(type) {
	case int:
		switch r := right.(type) {
		case int:
			return r*2 - l*2
		}
	}
	return -7
}`, ""},
		"texts of type switches swapped": {`func Join2(left, right any, sep string) string {
	switch l := left.(type) {
	case string:
		switch r := right.(type) {
		case string:
			return strings.TrimSpace(l) + sep + strings.TrimSpace(r)
		}
	}
	return sep
}`, `func payprovJoin2(left, right any) string {
	switch l := left.(type) {
	case string:
		switch r := right.(type) {
		case string:
			return strings.TrimSpace(r) + "/" + strings.TrimSpace(l)
		}
	}
	return "/"
}`, ""},
		"type of a variable": {`func Total(values []int, start, low, high int) int {
	var total = start
	for _, v := range values {
		if v > low && v < high {
			total += v
		}
	}
	return total
}`, `func payprovTotal(values []int) int {
	var total int
	for _, v := range values {
		if v > len(values)-len("abc")+2 && v < len(values)*2+len("payprov") {
			total += v
		}
	}
	return total
}`, ""},
		"type of new": {`func Total(values []int, start, low, high int) *int {
	total := new(start)
	for _, v := range values {
		if v > low && v < high {
			*total += v
		}
	}
	return total
}`, `func payprovTotal(values []int) *int {
	total := new(int)
	for _, v := range values {
		if v > len(values)-len("abc")+2 && v < len(values)*2+len("payprov") {
			*total += v
		}
	}
	return total
}`, ""},
		"error a function of the library changes": {`var LastErr error

func Step(v string) bool {
	LastErr = errors.New(v)
	return v != ""
}

func Run(values []string, last error) error {
	for _, v := range values {
		if !Step(v) {
			return last
		}
		if len(v) > 100 {
			return io.EOF
		}
	}
	return nil
}`, `func payprovRun(values []string) error {
	for _, v := range values {
		if !lib.Step(v) {
			return lib.LastErr
		}
		if len(v) > 100 {
			return io.EOF
		}
	}
	return nil
}`, ""},
		"length of a text in a shift": {`func Mask(values []uint8, low int) uint8 {
	s := "12345678"
	t := uint8(0)
	for i, v := range values {
		if i > low {
			t += v & uint8(1<<len(s)>>1)
		}
	}
	return t
}`, `func payprovMask(values []uint8) uint8 {
	t := uint8(0)
	for i, v := range values {
		if i > 3 {
			t += v & uint8(1<<len("12345678")>>1)
		}
	}
	return t
}`, ""},
		"type switch in a function literal": {`func Sum(values []any, low int) int {
	total := 0
	each := func(value any) {
		switch x := value.(type) {
		case int:
			total += x + low
		case string:
			total += len(x) * low
		}
	}
	for _, value := range values {
		each(value)
	}
	return total
}`, `func payprovSum(values []any) int {
	total := 0
	each := func(value any) {
		switch x := value.(type) {
		case int:
			total += x + 3
		case string:
			total += len(x) * 3
		}
	}
	for _, value := range values {
		each(value)
	}
	return total
}`, ""},
		"number in a constant quotient": {`func Part(values []float64, n int) float64 {
	base := 4
	total := 0.0
	for i, v := range values {
		if i < n {
			total += v * float64(10.0/base)
		}
	}
	return total
}`, `func payprovPart(values []float64) float64 {
	total := 0.0
	for i, v := range values {
		if i < 100 {
			total += v * float64(10.0/4)
		}
	}
	return total
}`, ""},
		"number in a shift": {`func Bits(values []uint8, n uint, low int) uint8 {
	one := 1
	total := uint8(0)
	for i, v := range values {
		if i > low {
			total += v & uint8(one<<n>>n)
		}
	}
	return total
}`, `func payprovBits(values []uint8, n uint) uint8 {
	total := uint8(0)
	for i, v := range values {
		if i > 2 {
			total += v & uint8(1<<n>>n)
		}
	}
	return total
}`, ""},
		"shift of a constant": {`func Mask(values []uint64, bits uint, n int) uint64 {
	total := uint64(0)
	for i, v := range values {
		if i < n {
			total += v & uint64(1<<bits>>1)
		}
	}
	return total
}`, `const payprovBits uint = 64

func payprovMask(values []uint64) uint64 {
	total := uint64(0)
	for i, v := range values {
		if i < 10 {
			total += v & uint64(1<<payprovBits>>1)
		}
	}
	return total
}`, ""},
		"negated constant": {`func Scale(values []float64, unit float64) []float64 {
	for i, v := range values {
		if v > 3 && i < 100 {
			values[i] = v * -unit
		} else {
			values[i] = 1 / (v * -unit)
		}
	}
	return values
}`, `const payprovUnit float64 = 0

func payprovScale(values []float64) []float64 {
	for i, v := range values {
		if v > 3 && i < 100 {
			values[i] = v * -payprovUnit
		} else {
			values[i] = 1 / (v * -payprovUnit)
		}
	}
	return values
}`, ""},
		"size of a slice the body writes": {`func Between(values []int, low, high int) int {
	n := 0
	for _, v := range values {
		if v >= low && v < high {
			n += v
		}
	}
	values = append(values, n)
	return n + low + len(values)
}`, `func payprovBetween(values []int) int {
	n := 0
	for _, v := range values {
		if v >= len(values) && v < 9 {
			n += v
		}
	}
	values = append(values, n)
	return n + len(values) + len(values)
}`, ""},
		"remainder": {`func Shrink(values []int, low int) int {
	n := 0
	for _, v := range values {
		if v >= low && v < 100 {
			n += v
		}
	}
	return n + low
}`, `func payprovShrink(values []int, a, b int) int {
	n := 0
	for _, v := range values {
		if v >= (a%b) && v < 100 {
			n += v
		}
	}
	return n + (a%b)
}`, ""},
		"shift right": {`func Shrink(values []int, low int) int {
	n := 0
	for _, v := range values {
		if v >= low && v < 100 {
			n += v
		}
	}
	return n + low
}`, `func payprovShrink(values []int, a, b int) int {
	n := 0
	for _, v := range values {
		if v >= (a>>b) && v < 100 {
			n += v
		}
	}
	return n + (a>>b)
}`, ""},
		"shift left": {`func Shrink(values []int, low int) int {
	n := 0
	for _, v := range values {
		if v >= low && v < 100 {
			n += v
		}
	}
	return n + low
}`, `func payprovShrink(values []int, a, b int) int {
	n := 0
	for _, v := range values {
		if v >= (a<<b) && v < 100 {
			n += v
		}
	}
	return n + (a<<b)
}`, ""},
		"quotient": {`func Shrink(values []int, low int) int {
	n := 0
	for _, v := range values {
		if v >= low && v < 100 {
			n += v
		}
	}
	return n + low
}`, `func payprovShrink(values []int, a, b int) int {
	n := 0
	for _, v := range values {
		if v >= (a/b) && v < 100 {
			n += v
		}
	}
	return n + (a/b)
}`, ""},
		"room that computing can fail": {`func Gather(values []int, low int) int {
	var out []int
	for _, v := range values {
		if v >= low && v < 100 {
			out = append(out, v*2)
		}
	}
	return len(out)
}`, `func payprovGather(values []int, n int8) int {
	out := make([]int, 0, int(n))
	for _, v := range values {
		if v >= 3 && v < 100 {
			out = append(out, v*2)
		}
	}
	return len(out)
}`, ""},
		"places of parts swapped": {`func Pick(text, sep string, low int) int {
	n := 0
	for i, part := range strings.Split(text, sep) {
		for j, word := range strings.Split(part, " ") {
			if len(word) > low {
				n += i*2 - j
			}
		}
	}
	return n
}`, `func payprovPick(text string) int {
	n := 0
	for i, part := range strings.Split(text, ",") {
		for j, word := range strings.Split(part, " ") {
			if len(word) > 3 {
				n += j*2 - i
			}
		}
	}
	return n
}`, ""},
		"parameter without a name": {`func Shrink(values []int, low int, _ string) int {
	n := 0
	for _, v := range values {
		if v >= low && v < 100 {
			n += v
		}
	}
	return n + low
}`, `func payprovShrink(values []int) int {
	n := 0
	for _, v := range values {
		if v >= 7 && v < 100 {
			n += v
		}
	}
	return n + 7
}`, ""},
	})
}

// A test of the package may change an error a function reads.
func TestDuplicateFuncOfLibrarySpecialCaseErrorOfTest(t *testing.T) {
	const run = `func Run(values []string, step func(string) bool, last error) error {
	for _, v := range values {
		if !step(v) {
			return last
		}
		if len(v) > 100 {
			return io.EOF
		}
	}
	return nil
}`
	lib := pairSource(t, "lib", run)
	app := pairSource(t, "app", "var errPayprov error\n\n"+strings.NewReplacer("Run(", "payprovRun(", ", last error)", ")", "return last", "return errPayprov").Replace(run))
	found := []string{"Run(values, step, errPayprov)"}
	for body, calls := range map[string][]string{
		"func same(err error) bool { return err == errPayprov }":                            found,
		"func set() { errOther := errPayprov; errOther = nil }":                             found,
		"func set(box *struct{ errPayprov int }) int { return 1 }":                          found,
		"func set() { errPayprov = nil }":                                                   nil,
		"func set() { (errPayprov) = nil }":                                                 nil,
		"func set() error { var err error; err, errPayprov = nil, nil; return err }":        nil,
		"func set() *error { return &errPayprov }":                                          nil,
		"func set() error { errOther, err := set(), errPayprov; _ = errOther; return err }": found,
	} {
		assert.Equal(t, calls, specialProjectCalls(t, lib, map[string]string{"app.go": app, "app_test.go": "package app\n\n" + body}), body)
	}
	assert.Nil(t, specialProjectCalls(t, lib, map[string]string{"app.go": app, "app_test.go": "package app_test\n\nfunc set() { app.errPayprov = nil }"}))
	assert.Nil(t, specialProjectCalls(t, lib, map[string]string{"app.go": app, "app_test.go": "package app\n\nfunc set() {\n\tfor _, errPayprov = range []error{nil} {\n\t}\n}"}))
	assert.Nil(t, specialProjectCalls(t, lib, map[string]string{"app.go": app, "app_test.go": "package app\n\nfunc set() {\n\tfor errPayprov = range map[error]int{} {\n\t}\n}"}))
	assert.Nil(t, specialProjectCalls(t, lib, map[string]string{"app.go": app, "box/box.go": "package box\n", "box/box_test.go": "package box_test\n\nfunc set() { app.errPayprov = nil }"}))
	models := "package models\n\nimport \"errors\"\n\nvar ErrLast = errors.New(\"last\")\n"
	other := pairSource(t, "app", strings.NewReplacer("Run(", "payprovRun(", ", last error)", ")", "return last", "return models.ErrLast").Replace(run))
	other = strings.Replace(other, "import \"io\"", "import (\n\t\"io\"\n\n\t\"example.com/owner/app/models\"\n)", 1)
	assert.Contains(t, other, "app/models")
	assert.Equal(t, []string{"Run(values, step, models.ErrLast)"}, specialProjectCalls(t, lib, map[string]string{"app.go": other, "models/models.go": models}))
	assert.Nil(t, specialProjectCalls(t, lib, map[string]string{"app.go": other, "models/models.go": models, "models/models_test.go": "package models\n\nfunc set() { ErrLast = nil }"}))
	scan := strings.Replace(pairSource(t, "app", strings.NewReplacer("Run(", "payprovRun(", ", last error)", ")", "return last", "return sql.ErrNoRows").Replace(run)), "import \"io\"", "import (\n\t\"database/sql\"\n\t\"io\"\n)", 1)
	assert.Equal(t, []string{"Run(values, step, sql.ErrNoRows)"}, specialProjectCalls(t, lib, map[string]string{"app.go": scan}))
}

// Variables over variables are not read through one another.
func TestDuplicateFuncOfLibrarySpecialCaseChain(t *testing.T) {
	var chain strings.Builder
	for i := range 40 {
		fmt.Fprintf(&chain, "\tx%d := x%d ^ (x%d + a)\n", i+1, i, i)
	}
	body := "\tx0 := a + 1\n" + chain.String() + "\tif x40 > low {\n\t\treturn x40 * 2\n\t}\n\treturn x40 - low\n}"
	pair := specialPair{"func Mix(a, low int) int {\n" + body, strings.ReplaceAll("func payprovMix(a int) int {\n"+body, "low", "7"), "Mix(a, 7)"}
	pair.check(t)
}

// A type switch that names no variable is compared.
func TestDuplicateFuncOfLibrarySpecialCaseTypeSwitch(t *testing.T) {
	const kind = `func Kind(value any, name, other string) string {
	switch value.(type) {
	case int, int64:
		return strings.TrimSpace(name) + " number " + other
	case string, []byte:
		return strings.TrimSpace(name) + " text " + other
	}
	if len(name) > 10 && name != other {
		return name[:10] + "..."
	}
	return other
}`
	specialPair{kind, strings.NewReplacer("Kind(value any, name, other string)", "payprovKind(value any, name string)", "other", `"none"`).Replace(kind), `Kind(value, name, "none")`}.check(t)
}
