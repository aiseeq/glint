package duplication

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inlineExprLawLibrary = `package lib

import (
	"strings"
	"time"
)

func StartDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}
func StartDayIn(t time.Time, loc *time.Location) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
}
func Wide(ok bool, value string) bool { return ok && len(value) > 3 && strings.HasPrefix(value, "#") }
func Dated(ok bool, t time.Time) bool { return ok && t.Year() > 2000 && t.Month() > 1 }
func Filled(ok bool, s string) bool { return ok && s != "" && s != "0" }
func Positive(ok bool, n int) bool { return ok && n > 0 && n < 10 && n != 5 }
func Twice(a, b string) bool { return a == "x" || b == "y" || a == b }
func Pair(s string) bool { return s == "x" || s == "y" }
func Century(y int) bool { return y > 2000 && y < 3000 }
func Window(n int) bool { return n > 0 && n < 10 && n != 5 }
`

// inlineExprLawMessages are the findings of a project against
// inlineExprLawLibrary, by the function they name and the call they offer.
func inlineExprLawMessages(t *testing.T, source string) []string {
	t.Helper()
	return inlineExprCalls(nearLibraryFindings(t, inlineExprLawLibrary, source))
}

func inlineExprCalls(violations []*core.Violation) []string {
	out := make([]string, 0, len(violations))
	for _, v := range violations {
		_, call, _ := strings.Cut(v.Message, " — call ")
		function, _, _ := strings.Cut(strings.TrimPrefix(v.Message, "Expression in function "), " ")
		out = append(out, function+": "+strings.TrimSuffix(call, " instead"))
	}
	sort.Strings(out)
	return out
}

// A call evaluates its arguments always, the expression evaluates the right
// operand of && and || only when the left one lets it. An argument is only a
// variable or a field of its value: a call there, even a pure one, is
// refused, and one that panics on part of its input (strconv.FormatInt with
// base 1, strconv.FormatFloat with bit size 16, time.Date with a nil
// location) would panic in the call where the expression never reaches it.
func TestDuplicateFuncOfLibraryInlineExprGuardedArguments(t *testing.T) {
	calls := inlineExprLawMessages(t, `package app

import (
	"strconv"
	"strings"
	"time"
)

type payprovEntry struct{ Name string }

func payprovFormatInt(ok bool, n int64, base int) bool {
	return ok && len(strconv.FormatInt(n, base)) > 3 && strings.HasPrefix(strconv.FormatInt(n, base), "#")
}

func payprovNilZone(ok bool, y int, loc *time.Location) bool {
	return ok && time.Date(y, 1, 1, 0, 0, 0, 0, loc).Year() > 2000 && time.Date(y, 1, 1, 0, 0, 0, 0, loc).Month() > 1
}

func payprovFormatFloat(ok bool, f float64, bits int) bool {
	return ok && strconv.FormatFloat(f, 'f', -1, bits) != "" && strconv.FormatFloat(f, 'f', -1, bits) != "0"
}

func payprovLength(ok bool, n int64, base int) bool {
	return ok && len(strconv.FormatInt(n, base)) > 0 && len(strconv.FormatInt(n, base)) < 10 && len(strconv.FormatInt(n, base)) != 5
}

func payprovTrimmed(ok bool, s string) bool {
	return ok && len(strings.TrimSpace(s)) > 3 && strings.HasPrefix(strings.TrimSpace(s), "#")
}

func payprovTwiceCalls(p, q string) bool {
	return strings.TrimSpace(p) == "x" || strings.ToLower(q) == "y" || strings.TrimSpace(p) == strings.ToLower(q)
}

func payprovEntryName(ok bool, e payprovEntry) bool {
	return ok && len(e.Name) > 3 && strings.HasPrefix(e.Name, "#")
}

func payprovTrimmedFirst(s string) bool {
	return strings.TrimSpace(s) == "x" || strings.TrimSpace(s) == "y"
}
`)
	assert.Equal(t, []string{"payprovEntryName: lib.Wide(ok, e.Name)"}, calls)
}

// A local variable is read through its declaration only where its name means
// it and where the expression runs together with the declaration: a name
// declared again by a function literal, a range, a case or a type switch in
// between means another variable, and a function literal (a deferred one
// after a return wrote the named result, one kept by a loop) runs later.
func TestDuplicateFuncOfLibraryInlineExprLocalExpansionScope(t *testing.T) {
	calls := inlineExprLawMessages(t, `package app

import "time"

func payprovClosureInIf(t time.Time, on bool) func(time.Time) time.Time {
	u := t.UTC()
	if on {
		return func(t time.Time) time.Time {
			_ = t
			return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		}
	}
	return nil
}

func payprovRangeInIf(t time.Time, ts []time.Time, on bool) []time.Time {
	u := t.UTC()
	var out []time.Time
	if on {
		for _, t := range ts {
			_ = t
			out = append(out, time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC))
		}
	}
	return out
}

func payprovCaseInIf(t, other time.Time, n int, on bool) time.Time {
	u := t.UTC()
	if on {
		switch n {
		case 1:
			t := other
			_ = t
			return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		}
	}
	return t
}

func payprovTypeSwitch(t time.Time, v any) time.Time {
	u := t.UTC()
	switch t := v.(type) {
	case time.Time:
		_ = t
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
	return t
}

func payprovNamedResult(t time.Time, out *time.Time) (r time.Time) {
	u := r.UTC()
	defer func() {
		*out = time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}()
	return t
}

func payprovPlainLocal(t time.Time, label string) string {
	u := t.UTC()
	return label + time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).String()
}

func payprovInsideClosure(ts []time.Time) []time.Time {
	var out []time.Time
	add := func(t time.Time) {
		u := t.UTC()
		out = append(out, time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC))
	}
	for _, t := range ts {
		add(t)
	}
	return out
}
`)
	assert.Equal(t, []string{
		"payprovCaseInIf: lib.StartDay(u)",
		"payprovInsideClosure: lib.StartDay(t)",
		"payprovPlainLocal: lib.StartDay(t)",
		"payprovRangeInIf: lib.StartDay(u)",
		"payprovTypeSwitch: lib.StartDay(u)",
	}, calls)
}

// Before go 1.22 a range variable is one for the whole loop: a function
// literal kept by the loop reads its last value, the local declared in the
// pass the value of that pass. Within one pass the local is the same.
func TestDuplicateFuncOfLibraryInlineExprLoopVariableBeforeGo122(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := t.TempDir()
	writeLibraryTestModule(t, filepath.Join(root, "library"), "example.com/owner/lib", map[string]string{"lib.go": inlineExprLawLibrary})
	consumer := filepath.Join(root, "consumer")
	source := `package app

import "time"

func payprovKept(ts []time.Time) []func() time.Time {
	var out []func() time.Time
	for _, t := range ts {
		u := t.UTC()
		out = append(out, func() time.Time {
			return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		})
	}
	return out
}

func payprovPass(ts []time.Time) []time.Time {
	var out []time.Time
	for _, t := range ts {
		u := t.UTC()
		out = append(out, time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC))
	}
	return out
}
`
	require.NoError(t, os.MkdirAll(consumer, 0o755))
	goMod := "module example.com/owner/app\n\ngo 1.21\n\nrequire example.com/owner/lib v1.0.0\nreplace example.com/owner/lib => ../library\n"
	require.NoError(t, os.WriteFile(filepath.Join(consumer, "go.mod"), []byte(goMod), 0o644))
	goFile := filepath.Join(consumer, "amount.go")
	require.NoError(t, os.WriteFile(goFile, []byte(source), 0o644))
	fileCtx, err := core.NewFileContextChecked(goFile, consumer, []byte(source), core.DefaultConfig())
	require.NoError(t, err)
	ctx, err := core.LoadGoProject(consumer, []*core.FileContext{fileCtx}, core.GoProjectOptions{})
	require.NoError(t, err)
	violations, err := NewDuplicateFuncOfLibraryRule().AnalyzeGoProject(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"payprovPass: lib.StartDay(t)"}, inlineExprCalls(violations))
}

// time.Date takes only time.UTC: a location of a parameter may be nil, and
// time.Date panics on it.
func TestDuplicateFuncOfLibraryInlineExprPointerArgument(t *testing.T) {
	calls := inlineExprLawMessages(t, `package app

import "time"

type payprovClock struct{ Zone *time.Location }

func payprovFieldZone(t time.Time, c payprovClock) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, c.Zone)
}

func payprovZone(t time.Time, loc *time.Location) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
}
`)
	assert.Empty(t, calls)
}

// Seven nodes are the smallest library expression worth a call: n > 0 && !ok
// has six, n > 0 && m > 0 seven; both are in the grammar.
func TestDuplicateFuncOfLibraryInlineExprSixNodes(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, `package lib

func Six(n int, ok bool) bool { return n > 0 && !ok }

func Seven(n, m int) bool { return n > 0 && m > 0 }
`, `package app

import "fmt"

func payprovSix(n int, ok bool) { fmt.Println(n > 0 && !ok) }

func payprovSeven(n, m int) { fmt.Println(n > 0 && m > 0) }
`))
	assert.Equal(t, []string{"payprovSeven: lib.Seven(n, m)"}, calls)
}

// A call of a parameter is out of the grammar: the library function only
// calls what it is given.
func TestDuplicateFuncOfLibraryInlineExprParameterCall(t *testing.T) {
	violations := nearLibraryFindings(t, `package lib
func Apply(f func(int, int, int, int, int) int) int { return f(1, 2, 3, 4, 5) }
`, `package app
func payprovApply(f func(int, int, int, int, int) int, label string) string {
	n := f(1, 2, 3, 4, 5)
	if n > 0 {
		return label
	}
	return ""
}
`)
	assert.Empty(t, violations)
}

// time.UTC is the one package variable an expression may read: time.Local
// may be set by the program.
func TestDuplicateFuncOfLibraryInlineExprLocalZoneVariable(t *testing.T) {
	violations := nearLibraryFindings(t, `package lib
import "time"
func StartLocal(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local) }
`, `package app
import "time"
func payprovLocal(t time.Time, label string) string {
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
	return label + d.String()
}
`)
	assert.Empty(t, violations)
}

// A function that inlines a run of library statements is told about the run
// only, not also about an expression in it.
func TestDuplicateFuncOfLibraryInlineExprAfterStatementRun(t *testing.T) {
	lib := strings.Replace(libraryInlineRunSource, `import "strings"`, "import (\n\t\"strings\"\n\t\"time\"\n)", 1) + `
func StartDay(t time.Time) time.Time { return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
`
	violations := nearLibraryFindings(t, lib, `package app

import (
	"fmt"
	"strings"
	"time"
)

func payprovLabel(amount, currency string, t time.Time) string {
	v := strings.TrimSpace(amount)
	v = strings.ReplaceAll(v, ",", "")
	v = strings.ReplaceAll(v, " ", "")
	if v == "" {
		return "0"
	}
	if strings.HasPrefix(v, ".") {
		v = "0" + v
	}
	if strings.HasSuffix(v, ".") {
		v = v + "0"
	}
	day := time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC)
	return fmt.Sprintf("%s %s %s", v, strings.ToUpper(currency), day)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "NormalizeAmount")
	assert.Less(t, violations[0].Line, 22)
}

// A local whose value is no pure expression is not read through its
// declaration: time.Now() read again at the expression is another time.
func TestDuplicateFuncOfLibraryInlineExprImpureLocalStays(t *testing.T) {
	violations := nearLibraryFindings(t, `package lib
import "time"
func Later(t time.Time) bool { return time.Now().Year() > t.Year() && time.Now().Month() > t.Month() }
`, `package app
import "time"
func payprovLater(t time.Time, wait func()) bool {
	now := time.Now()
	wait()
	return now.Year() > t.Year() && now.Month() > t.Month()
}
`)
	assert.Empty(t, violations)
}

// An argument read several times by the expression and once by the call is
// a variable or a field of its value: a call, pure or not, and len of a
// string or of a channel are no argument.
func TestDuplicateFuncOfLibraryInlineExprRepeatedArgumentIsPure(t *testing.T) {
	calls := inlineExprLawMessages(t, `package app

import "time"

type payprovEntry struct{ Name string }

func payprovNext() payprovEntry { return payprovEntry{Name: time.Now().String()} }

func payprovNextName() bool {
	return payprovNext().Name == "x" || payprovNext().Name == "y"
}

func payprovNowYear() bool {
	return time.Now().Year() > 2000 && time.Now().Year() < 3000
}

func payprovYear(t time.Time) bool {
	return t.Year() > 2000 && t.Year() < 3000
}

func payprovChannel(ch chan int) bool {
	return len(ch) > 0 && len(ch) < 10 && len(ch) != 5
}

func payprovLength(s string) bool {
	return len(s) > 0 && len(s) < 10 && len(s) != 5
}
`)
	assert.Empty(t, calls)
}

// A field is read through its variable: the field of a variable something
// writes, here a goroutine, may change between the reads of the expression.
func TestDuplicateFuncOfLibraryInlineExprFieldOfWrittenVariable(t *testing.T) {
	calls := inlineExprLawMessages(t, `package app

type payprovEntry struct{ Name string }

func payprovRacingName(e payprovEntry, n int) bool {
	go func() { e.Name = "z" }()
	return n > 0 && (e.Name == "x" || e.Name == "y")
}

func payprovStillName(e payprovEntry, n int) bool {
	return n > 0 && (e.Name == "x" || e.Name == "y")
}
`)
	assert.Equal(t, []string{"payprovStillName: lib.Pair(e.Name)"}, calls)
}

// A local variable of the library stands for its declaration only when
// nothing writes it: here the expression takes its address.
func TestDuplicateFuncOfLibraryInlineExprWrittenLibraryLocal(t *testing.T) {
	fd, info := inlineExprTypecheckFunction(t, `package lib
func Written(s string) bool { u := s; return *(&u) == "a" && u != "b" && u != "c" }
`)
	_, ok := inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.False(t, ok)
}
