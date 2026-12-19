package duplication

import (
	"go/importer"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inlineExprGrammarLibrary holds the library forms of the grammar tests: the
// two live ones (two comparisons of a parameter, a local and one expression)
// and the ones whose project copies the grammar refuses.
const inlineExprGrammarLibrary = `package lib

import (
	"fmt"
	"strings"
	"time"
)

func TaskClosed(status string) bool { return status == "done" || status == "rejected" }

func DayStartUTC(t time.Time) time.Time {
	utc := t.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
}

func MappedXY(f func(rune) rune, s string) bool {
	return strings.Map(f, s) == "x" || strings.Map(f, s) == "y"
}

func MappedOnce(f func(rune) rune, s string) bool {
	x := strings.Map(f, s)
	return x == "p" || x == "q"
}

func Wide(ok bool, value string) bool { return ok && len(value) > 3 && strings.HasPrefix(value, "#") }

func Century(y int) bool { return y > 2000 && y < 3000 && y != 2500 }

func Last(s []byte) byte { return s[len(s)-1] }

func Slot(m map[string]int, a, b string) int { return m[a+"/"+b] }

func Panicked(code int) bool { return fmt.Sprint(recover()) != "<nil>" || code > 99 }

func LastOf(p *[]byte) byte { return (*p)[len(*p)-1] }

func Score(n int) int { return n*3 + n*5 + 7 }

type Pair struct{ A, B int }

func MakePair(x int) Pair { return Pair{x + 1, x * 2} }
`

func inlineExprGrammarCalls(t *testing.T, source string) []string {
	t.Helper()
	return inlineExprCalls(nearLibraryFindings(t, inlineExprGrammarLibrary, source))
}

// Every live form the rule found on the projects stands in a place of the
// grammar and passes a variable or a field of its value: an operand of || in
// a return, an operand of && in an if condition, a whole if condition, a
// whole return, the right side of :=, the receiver of a method after a local
// of the project, an argument of append.
func TestDuplicateFuncOfLibraryInlineExprGrammarLiveForms(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import (
	"time"

	"example.com/owner/lib"
)

var _ = lib.TaskClosed

const payprovTransferred = "transferred"

func payprovClosed(s string) bool {
	return s == "done" || s == "rejected" || s == payprovTransferred
}

type payprovTicket struct{ status, path string }

func payprovBacklog(statuses map[string]payprovTicket, key string) bool {
	if ticket, ok := statuses[key]; ok && (ticket.status == "done" || ticket.status == "rejected") {
		return ticket.path != ""
	}
	return false
}

type payprovRow struct{ Status string }

func payprovOutcome(rows map[string]payprovRow, key string) string {
	t, ok := rows[key]
	if !ok {
		return ""
	}
	if t.Status == "done" || t.Status == "rejected" {
		return "closed"
	}
	return "open"
}

func payprovStuck(status string) bool { return status == "done" || status == "rejected" }

func payprovCount(rows []map[string]any) int {
	open := 0
	for _, row := range rows {
		status, ok := row["status"].(string)
		if !ok {
			continue
		}
		if status == "done" || status == "rejected" {
			continue
		}
		open++
	}
	return open
}

func payprovDay(asOf time.Time) time.Time {
	dayStart := time.Date(asOf.UTC().Year(), asOf.UTC().Month(), asOf.UTC().Day(), 0, 0, 0, 0, time.UTC)
	return dayStart.Add(time.Hour)
}

type payprovSchedule struct{ CreatedAt time.Time }

func payprovFee(fs payprovSchedule) time.Time {
	start := time.Date(fs.CreatedAt.UTC().Year(), fs.CreatedAt.UTC().Month(), fs.CreatedAt.UTC().Day(), 0, 0, 0, 0, time.UTC)
	return start.Add(time.Hour)
}

func payprovWindow(now time.Time, days int) (from, until time.Time) {
	utcNow := now.UTC()
	until = time.Date(utcNow.Year(), utcNow.Month(), utcNow.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	from = until.AddDate(0, 0, -days)
	return from, until
}

func payprovEntries(stamps []time.Time) []time.Time {
	out := make([]time.Time, 0, len(stamps))
	for _, s := range stamps {
		entry := s.UTC()
		entryDate := time.Date(entry.Year(), entry.Month(), entry.Day(), 0, 0, 0, 0, time.UTC)
		out = append(out, entryDate)
	}
	return out
}
`)
	assert.Equal(t, []string{
		"payprovBacklog: lib.TaskClosed(ticket.status)",
		"payprovClosed: lib.TaskClosed(s)",
		"payprovCount: lib.TaskClosed(status)",
		"payprovDay: lib.DayStartUTC(asOf)",
		"payprovEntries: lib.DayStartUTC(s)",
		"payprovFee: lib.DayStartUTC(fs.CreatedAt)",
		"payprovOutcome: lib.TaskClosed(t.Status)",
		"payprovStuck: lib.TaskClosed(status)",
		"payprovWindow: lib.DayStartUTC(now)",
	}, calls)
}

// The places of the grammar: the whole right side of := and of = to a
// local, of var, a whole result of return, a whole if or for condition, a
// whole argument of a call, the base of a selector; an operand of &&, || and
// ! in them at any depth. Anything else is no place: an operand of ==, = to
// a blank or to memory, op=, a conversion, a switch tag, an element of a
// composite literal, a send, = to a package variable, a function literal
// of a defer statement; an argument of a deferred call is evaluated by the
// defer statement itself.
func TestDuplicateFuncOfLibraryInlineExprGrammarPlaces(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import "fmt"

type payprovBox struct{ Closed bool }

func payprovDefine(s string) bool { r := s == "done" || s == "rejected"; return !r }

func payprovAssign(s string) bool { var r bool; r = s == "done" || s == "rejected"; return !r }

func payprovVar(s string) bool { var r = s == "done" || s == "rejected"; return !r }

func payprovFor(s string) int {
	n := 0
	for s == "done" || s == "rejected" {
		n++
		if n > 3 {
			break
		}
	}
	return n
}

func payprovArgument(s string) { fmt.Println(s == "done" || s == "rejected") }

func payprovNot(s string, ok bool) bool { return ok || !(s == "done" || s == "rejected") }

func payprovCompared(s string, ok bool) bool { return ok == (s == "done" || s == "rejected") }

func payprovBlank(s string) { _ = s == "done" || s == "rejected" }

func payprovMemory(s string, out *bool) { *out = s == "done" || s == "rejected" }

func payprovScore(n int) int {
	total := 0
	total = n*3 + n*5 + 7
	return total
}

func payprovOpAssign(n int) int {
	total := 1
	total += n*3 + n*5 + 7
	return total
}

func payprovConversion(s string) bool { return bool(s == "done" || s == "rejected") }

func payprovSwitch(s string) int {
	switch s == "done" || s == "rejected" {
	case true:
		return 1
	}
	return 0
}

func payprovComposite(s string) payprovBox { return payprovBox{Closed: s == "done" || s == "rejected"} }

func payprovSend(s string, ch chan bool) { ch <- s == "done" || s == "rejected" }

func payprovDeferred(s string, out *bool) {
	defer func() {
		r := s == "done" || s == "rejected"
		*out = r
	}()
}

func payprovRun(f func()) { f() }

func payprovDeferredLiteral(s string) {
	defer payprovRun(func() { fmt.Println(s == "done" || s == "rejected") })
}

func payprovDeferredArgument(s string) {
	defer fmt.Println(s == "done" || s == "rejected")
}

func payprovPair(s string) (bool, int) {
	var r bool
	var n int
	r, n = s == "done" || s == "rejected", 1
	return r, n
}

var payprovFlag bool

func payprovPackageVar(s string) { payprovFlag = s == "done" || s == "rejected" }
`)
	assert.Equal(t, []string{
		"payprovArgument: lib.TaskClosed(s)",
		"payprovAssign: lib.TaskClosed(s)",
		"payprovComposite: lib.TaskClosed(s)",
		"payprovDeferredArgument: lib.TaskClosed(s)",
		"payprovDefine: lib.TaskClosed(s)",
		"payprovFor: lib.TaskClosed(s)",
		"payprovNot: lib.TaskClosed(s)",
		"payprovPair: lib.TaskClosed(s)",
		"payprovScore: lib.Score(n)",
		"payprovVar: lib.TaskClosed(s)",
	}, calls)
}

// The call names the package by the name its import has in the file; where
// a local or a parameter of that name hides the import, the call would name
// the variable.
func TestDuplicateFuncOfLibraryInlineExprGrammarPackageName(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import (
	"strings"

	zz "example.com/owner/lib"
)

var _ = zz.TaskClosed

func payprovAliased(s string) bool { return s == "done" || s == "rejected" }

func payprovLocalHides(status string) bool {
	zz := strings.ToUpper(status)
	_ = zz
	return status == "done" || status == "rejected"
}

func payprovParameterHides(zz int, status string) bool {
	return zz > 0 && (status == "done" || status == "rejected")
}
`)
	assert.Equal(t, []string{"payprovAliased: zz.TaskClosed(s)"}, calls)

	calls = inlineExprGrammarCalls(t, `package app

import "example.com/owner/lib"

var _ = lib.TaskClosed

func payprovLocalHides(status string) bool {
	lib := len(status)
	_ = lib
	return status == "done" || status == "rejected"
}

func payprovOuter(status string) bool {
	return status == "done" || status == "rejected"
}
`)
	assert.Equal(t, []string{"payprovOuter: lib.TaskClosed(status)"}, calls)
}

// A package under internal of the library module cannot be imported by the
// project: its function is no candidate.
func TestDuplicateFuncOfLibraryInlineExprGrammarForeignInternal(t *testing.T) {
	violations := nearLibraryFilesFindings(t, map[string]string{
		"lib.go": "package lib\n",
		"internal/state/state.go": `package state

func TaskClosed(status string) bool { return status == "done" || status == "rejected" }
`,
		"pkg/internal/deep/deep.go": `package deep

func TaskOpen(status string) bool { return status == "new" || status == "started" }
`,
	}, `package app

func payprovClosed(status string) bool { return status == "done" || status == "rejected" }

func payprovOpen(status string) bool { return status == "new" || status == "started" }
`)
	assert.Empty(t, violations)
}

// A function of strings that takes a function calls it: strings.Map is no
// call of the grammar, twice in the expression or once through a local.
func TestDuplicateFuncOfLibraryInlineExprGrammarFunctionParameter(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import "strings"

func payprovTwice(f func(rune) rune, s string) bool {
	return strings.Map(f, s) == "x" || strings.Map(f, s) == "y"
}

func payprovOnce(f func(rune) rune, s string) bool {
	x := strings.Map(f, s)
	return x == "p" || x == "q"
}

func payprovWrittenOut(f func(rune) rune, s string) bool {
	return strings.Map(f, s) == "p" || strings.Map(f, s) == "q"
}
`)
	assert.Empty(t, calls)
}

// The false findings of acceptance 3: an argument that panics moved from
// under &&, a name a function literal declares again, a named result a
// return writes before the deferred function reads it.
func TestDuplicateFuncOfLibraryInlineExprGrammarAcceptance3(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import (
	"strconv"
	"strings"
	"time"
)

func payprovFormatInt(ok bool, n int64, base int) bool {
	return ok && len(strconv.FormatInt(n, base)) > 3 && strings.HasPrefix(strconv.FormatInt(n, base), "#")
}

func payprovClosureScope(t time.Time) func(time.Time) time.Time {
	u := t.UTC()
	return func(t time.Time) time.Time {
		_ = t
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
}

func payprovNamedResult(t time.Time, out *time.Time) (r time.Time) {
	u := r.UTC()
	defer func() {
		*out = time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}()
	return t
}

func payprovNamedResultValue(t time.Time) (r time.Time) {
	defer func() {
		r = time.Date(r.UTC().Year(), r.UTC().Month(), r.UTC().Day(), 0, 0, 0, 0, time.UTC)
	}()
	return t
}
`)
	assert.Empty(t, calls)
}

// The false findings of acceptance 4: a method of time.Time that takes an
// argument (In panics on a nil location) and a pointer to time.Time.
func TestDuplicateFuncOfLibraryInlineExprGrammarAcceptance4(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import "time"

func payprovIn(t time.Time, loc *time.Location) bool {
	return t.In(loc).Year() > 2000 && t.In(loc).Year() < 3000 && t.In(loc).Year() != 2500
}

func payprovPointer(p *time.Time) time.Time {
	return time.Date(p.UTC().Year(), p.UTC().Month(), p.UTC().Day(), 0, 0, 0, 0, time.UTC)
}
`)
	assert.Empty(t, calls)
}

// The false findings of acceptance 5: the expression on the left of =, under
// ++, op= or &, recover in a deferred function, a write through (*p)[i]; the
// index and the composite literal are out of the grammar.
func TestDuplicateFuncOfLibraryInlineExprGrammarAcceptance5(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import (
	"fmt"

	"example.com/owner/lib"
)

func payprovSetLast(s []byte) []byte {
	buf := append(s, 0)
	buf[len(buf)-1] = 'x'
	return buf
}

func payprovIncLast(s []byte) {
	buf := s[:len(s):len(s)]
	buf[len(buf)-1]++
	fmt.Println(len(buf))
}

func payprovAddLast(s []byte) {
	buf := s[:len(s):len(s)]
	buf[len(buf)-1] += 2
	fmt.Println(len(buf))
}

func payprovPointLast(s []byte) *byte {
	buf := s[:len(s):len(s)]
	p := &buf[len(buf)-1]
	return p
}

func payprovCountPair(m map[string]int, a, b string) { m[a+"/"+b] = 1 }

func payprovGuarded(code int, f func()) (failed bool) {
	defer func() {
		if fmt.Sprint(recover()) != "<nil>" || code > 99 {
			failed = true
		}
	}()
	f()
	return false
}

func payprovSetLastOf(p *[]byte) {
	(*p)[len(*p)-1] = 'x'
}

func payprovReadLastOf(p *[]byte) byte {
	c := (*p)[len(*p)-1]
	return c
}

func payprovIncLastOf(p *[]byte) {
	(*p)[len(*p)-1]++
	fmt.Println(len(*p))
}

func payprovPointLastOf(p *[]byte) *byte {
	q := &(*p)[len(*p)-1]
	fmt.Println(len(*p))
	return q
}

func payprovNewPairRef(x int) *lib.Pair {
	q := &lib.Pair{x + 1, x * 2}
	return q
}
`)
	assert.Empty(t, calls)
}

// Before go 1.22 a range variable is one for the whole loop: a function
// literal kept by the loop reads its last value, the local declared in the
// pass the value of that pass (acceptance 3).
func TestDuplicateFuncOfLibraryInlineExprGrammarLoopBeforeGo122(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := t.TempDir()
	writeLibraryTestModule(t, filepath.Join(root, "library"), "example.com/owner/lib", map[string]string{"lib.go": inlineExprGrammarLibrary})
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
	assert.Empty(t, inlineExprCalls(violations))
}

// Every function the grammar calls exists, takes values, no function and no
// pointer (time.Date takes only time.UTC), and gives one value; the functions
// that call a function they take, write a slice or panic on part of their
// input are not on the list.
func TestDuplicateFuncOfLibraryInlineExprGrammarPureFunctions(t *testing.T) {
	packages := map[string]*types.Package{}
	for name := range inlineExprPureFunctions {
		path, fnName, ok := strings.Cut(name, ".")
		require.True(t, ok, name)
		pkg, found := packages[path]
		if !found {
			var err error
			pkg, err = importer.Default().Import(path)
			require.NoError(t, err)
			packages[path] = pkg
		}
		fn, ok := pkg.Scope().Lookup(fnName).(*types.Func)
		require.True(t, ok, name)
		assert.Equal(t, name, fn.FullName())
		sig := fn.Signature()
		assert.False(t, sig.Variadic(), name)
		assert.Equal(t, 1, sig.Results().Len(), name)
		for param := range sig.Params().Variables() {
			switch types.Unalias(param.Type()).Underlying().(type) {
			case *types.Signature:
				t.Errorf("%s takes %s", name, param.Type())
			case *types.Pointer:
				if name != "time.Date" {
					t.Errorf("%s takes %s", name, param.Type())
				}
			}
		}
	}
	for _, name := range []string{
		"strings.Repeat", "strings.Map", "strings.FieldsFunc", "strings.IndexFunc", "strings.ContainsFunc", "strings.TrimFunc",
		"strconv.FormatInt", "strconv.FormatUint", "strconv.FormatFloat", "strconv.FormatComplex", "strconv.AppendInt",
		"unicode.Is", "unicode.In", "unicode/utf8.EncodeRune", "unicode/utf8.AppendRune", "time.Now", "fmt.Sprint",
	} {
		assert.False(t, inlineExprPureFunctions[name], name)
	}
}

// inlineExprGrammarBoundaryLibrary holds library functions at the edges of
// the grammar: each refused one would be found in the project otherwise.
const inlineExprGrammarBoundaryLibrary = `package lib

import "time"

type Box struct{ Name string }

func Negated(n int) int { return -n*3 + -n*5 + 7 }

func Flipped(n int) int { return ^n*3 + ^n*5 + 7 }

func Roomy(s []byte) bool { return cap(s) > 3 && cap(s) < 9 && cap(s) != 5 }

func Many(s ...string) bool { return len(s) > 3 && len(s) < 9 && len(s) != 5 }

func Sized(a [4]int) bool { return len(a) > 3 && len(a) < 9 && len(a) != 5 }

func Boxed(s string) any { return s == "a2" || s == "b2" || s == "c2" }

func Reassigned(s string) bool {
	s = s + "x"
	return s == "a3" || s == "b3"
}

func PtrYear(p *time.Time) bool { return p.Year() > 2000 && p.Year() < 3000 && p.Year() != 2500 }

func FieldWide(b Box) bool { return b.Name != "" && len(b.Name) > 3 && b.Name != "zz" }

func Converted(n int) bool { return int64(n) > 3 && int64(n) < 9 && int64(n) != 5 }

func Ordered(a, b string) bool { return a == "x4" || b == "y4" || a == b }

func Settled(s string) bool { return s == "s5" || s == "r5" }

func Zoned(a, b *time.Location) bool { return a == b || b == time.UTC }

func IsLocal(loc *time.Location) bool { return loc == time.Local || loc == time.UTC }

func Six(s string, ok bool) bool { return s == "a7" || !ok }

func DayStart(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}
`

// The edges of the grammar: the library side refuses ^, cap, a variadic
// parameter, a constant result, a result of another type, a parameter the
// body writes, a method through a pointer, a field, a conversion, time.Local
// (the program may set it), an expression of six nodes; the project
// side passes only a variable no one writes and whose name means it at the
// expression, the same one for every place of a parameter, a field chain of
// its value, a named result no return with values writes.
func TestDuplicateFuncOfLibraryInlineExprGrammarBoundaries(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprGrammarBoundaryLibrary, `package app

import (
	"fmt"
	"strings"
	"time"
)

type payprovBox struct{ Name string }

type payprovRow struct{ A, B, Status string }

func payprovNegated(n int) int { return -n*3 + -n*5 + 7 }

func payprovFlipped(n int) int { return ^n*3 + ^n*5 + 7 }

func payprovRoomy(s []byte) bool { return cap(s) > 3 && cap(s) < 9 && cap(s) != 5 }

func payprovMany(xs []string) bool { return len(xs) > 3 && len(xs) < 9 && len(xs) != 5 }

func payprovSized(a [4]int) bool { return len(a) > 3 && len(a) < 9 && len(a) != 5 }

func payprovBoxed(s string) bool { return s == "a2" || s == "b2" || s == "c2" }

func payprovReassigned(s string) bool { return s == "a3" || s == "b3" }

func payprovPtrYear(p *time.Time) { fmt.Println(p.Year() > 2000 && p.Year() < 3000 && p.Year() != 2500) }

func payprovFieldWide(b payprovBox) { fmt.Println(b.Name != "" && len(b.Name) > 3 && b.Name != "zz") }

func payprovConverted(n int) bool { return int64(n) > 3 && int64(n) < 9 && int64(n) != 5 }

func payprovOrdered(r payprovRow) bool { return r.A == "x4" || r.B == "y4" || r.A == r.B }

func payprovOtherField(r payprovRow) bool { return r.A == "x4" || r.B == "y4" || r.B == r.B }

func payprovOtherRow(r, q payprovRow) bool { return r.A == "x4" || r.B == "y4" || q.A == r.B }

var payprovDefault string

func payprovPackageArg() bool { return payprovDefault == "s5" || payprovDefault == "r5" }

func payprovPointerField(r *payprovRow) bool { return r.Status == "s5" || r.Status == "r5" }

func payprovWrittenParam(s string) bool {
	s = strings.TrimSpace(s)
	return s == "s5" || s == "r5"
}

func payprovNamedResult() (s string) {
	fmt.Println(s == "s5" || s == "r5")
	return
}

func payprovNamedResultWritten() (s string) {
	fmt.Println(s == "s5" || s == "r5")
	return "x"
}

func payprovLiteralResult() string {
	return func() (s string) {
		fmt.Println(s == "s5" || s == "r5")
		return "x"
	}()
}

func payprovOuterResult() (s string) {
	f := func() string { return "y" }
	fmt.Println(s == "s5" || s == "r5", f())
	return
}

func payprovZoned(x, loc *time.Location) bool { return x == loc || loc == time.UTC }

func payprovLocalZone(loc *time.Location) bool { return time.Local == loc || loc == time.UTC }

func payprovIsLocal(loc *time.Location) { fmt.Println(loc == time.Local || loc == time.UTC) }

func payprovSix(s string, ok bool) { fmt.Println(s == "a7" || !ok) }

func payprovShadowed(t, other time.Time) time.Time {
	u := t.UTC()
	if t := other; !t.IsZero() {
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
	return t
}

func payprovRewritten(t time.Time) time.Time {
	u := t.UTC()
	u = u.Add(time.Hour)
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func payprovParallel(t time.Time) time.Time {
	u, n := t.UTC(), 3
	_ = n
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func payprovParse(t time.Time) (time.Time, error) { return t.UTC(), nil }

func payprovTuple(t time.Time) time.Time {
	u, err := payprovParse(t)
	if err != nil {
		return t
	}
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}
`))
	assert.Equal(t, []string{
		"payprovNamedResult: lib.Settled(s)",
		"payprovNegated: lib.Negated(n)",
		"payprovOrdered: lib.Ordered(r.A, r.B)",
		"payprovOuterResult: lib.Settled(s)",
		"payprovParallel: lib.DayStart(t)",
		"payprovShadowed: lib.DayStart(u)",
		"payprovZoned: lib.Zoned(x, loc)",
	}, calls)
}

// A blank import gives the package no name: the call names the package as
// if the file did not import it. A dot import gives it no name to call it by.
func TestDuplicateFuncOfLibraryInlineExprGrammarImportForms(t *testing.T) {
	calls := inlineExprGrammarCalls(t, `package app

import _ "example.com/owner/lib"

func payprovClosed(s string) bool { return s == "done" || s == "rejected" }
`)
	assert.Equal(t, []string{"payprovClosed: lib.TaskClosed(s)"}, calls)
	calls = inlineExprGrammarCalls(t, `package app

import . "example.com/owner/lib"

var _ = TaskClosed

func payprovClosed(s string) bool { return s == "done" || s == "rejected" }
`)
	assert.Empty(t, calls)
}

// Every parameter of a library function is read by its expression: a call
// would need a value for a parameter the copy has none for.
func TestDuplicateFuncOfLibraryInlineExprGrammarEveryParameterRead(t *testing.T) {
	fd, info := inlineExprTypecheckFunction(t, `package lib
func Unused(s, extra string) bool { return s == "u6" || s == "v6" || s == "w6" }
`)
	_, ok := inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.False(t, ok)
	fd, info = inlineExprTypecheckFunction(t, `package lib
func Used(s, extra string) bool { return s == "u6" || s == "v6" || extra == "w6" }
`)
	_, ok = inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.True(t, ok)
}
