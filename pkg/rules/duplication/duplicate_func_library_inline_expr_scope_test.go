package duplication

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// inlineExprScopeLibrary holds library functions a copy reaches through a
// local of the project, and Tagged, whose package name the call needs free.
const inlineExprScopeLibrary = `package lib

import (
	"strings"
	"time"
	"unsafe"
)

type Pt struct{ X, Y int }

type Ref struct{ P *int }

// Time is no time.Time: it holds a pointer.
type Time struct{ P *int }

func Joined(parts []string) bool { return strings.Join(parts, "+") == "x+y" || len(parts) > 5 }

func Few(m map[string]int) bool { return len(m) > 0 && len(m) < 3 }

func Upper(s string) bool { return strings.ToUpper(s) == "AB" || len(s) > 5 }

func DayStart(t time.Time) time.Time {
	return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC)
}

func StartUnix(t time.Time) int64 {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix()
}

func SameStamp(a, b Time, n int) bool { return n > 0 && a == b && n < 100 }

func SameTimer(a, b time.Timer, n int) bool { return n > 0 && a == b && n < 100 }

func SameAddr(a, b unsafe.Pointer, n int) bool { return n > 0 && a == b && n < 100 }

func SamePt(a, b Pt, n int) bool { return n > 0 && a == b && n < 100 }

func SameRef(a, b Ref, n int) bool { return n > 0 && a == b && n < 100 }

func SameGrid(a, b [2]int, n int) bool { return n > 0 && a == b && n < 100 }

func SamePtrs(a, b [2]*int, n int) bool { return n > 0 && a == b && n < 100 }

func Tagged(s string) bool { return strings.HasPrefix(s, "#") && strings.Contains(s, ":") && len(s) > 3 }
`

// A local of the project stands for its declaration only where it reads
// values: what a slice, a map, a channel or a pointer refers to may change
// between the declaration and the expression (slices.Reverse, delete), which
// no write of a variable shows, and the call would read the changed content.
// A time.Time (time.UTC its zone), a string, a struct or an array of values
// is copied by the declaration.
func TestDuplicateFuncOfLibraryInlineExprProjectLocalReadsValues(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprScopeLibrary, `package app

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unsafe"

	"example.com/owner/lib"
)

type payprovBook struct {
	At    time.Time
	Index map[string]int
}

func payprovReorder(parts []string) bool {
	j := strings.Join(parts, "+")
	slices.Reverse(parts)
	return j == "x+y" || len(parts) > 5
}

func payprovDelete(m map[string]int) bool {
	n := len(m)
	delete(m, "a")
	return n > 0 && n < 3
}

func payprovForMap(m map[string]int, keys []string) int {
	steps := 0
	for n := len(m); n > 0 && n < 3; {
		delete(m, keys[steps])
		steps++
		if steps == len(keys) {
			break
		}
	}
	return steps
}

func payprovFieldMap(b payprovBook) bool {
	n := len(b.Index)
	delete(b.Index, "a")
	return n > 0 && n < 3
}

func payprovUpper(s string) bool {
	u := strings.ToUpper(s)
	fmt.Println(s)
	return u == "AB" || len(s) > 5
}

func payprovDay(t time.Time) time.Time {
	u := t.UTC()
	d := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	fmt.Println(t)
	return d
}

func payprovFieldDay(b payprovBook) time.Time {
	u := b.At.UTC()
	d := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	fmt.Println(b)
	return d
}

func payprovStartUnix(t time.Time) int64 {
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	fmt.Println(t)
	return d.Unix()
}

func payprovSameStamp(a, b lib.Time, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}

func payprovSameTimer(a, b time.Timer, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}

func payprovSameAddr(a, b unsafe.Pointer, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}

func payprovSamePt(a, b lib.Pt, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}

func payprovSameRef(a, b lib.Ref, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}

func payprovSameGrid(a, b [2]int, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}

func payprovSamePtrs(a, b [2]*int, n int) bool {
	same := a == b
	fmt.Println(n)
	return n > 0 && same && n < 100
}
`))
	assert.Equal(t, []string{
		"payprovDay: lib.DayStart(t)",
		"payprovFieldDay: lib.DayStart(b.At)",
		"payprovSameGrid: lib.SameGrid(a, b, n)",
		"payprovSamePt: lib.SamePt(a, b, n)",
		"payprovStartUnix: lib.StartUnix(t)",
		"payprovUpper: lib.Upper(s)",
	}, calls)
}

// A file that does not import the library package calls it by the name of
// the package only where that name means nothing at the expression: a local
// before it, a variable of the package or another package imported under the
// name would take the call. A local declared after the expression does not.
func TestDuplicateFuncOfLibraryInlineExprPackageNameUnbound(t *testing.T) {
	libFiles := map[string]string{
		"lib.go":           inlineExprScopeLibrary,
		"other/lib/lib.go": "package lib\n\nfunc Tagged(s string) bool { return s == \"\" }\n",
	}
	calls := inlineExprCalls(nearLibraryFilesFindings(t, libFiles, `package app

import (
	"fmt"
	"strings"
)

func payprovFree(s string) {
	ok := strings.HasPrefix(s, "#") && strings.Contains(s, ":") && len(s) > 3
	fmt.Println(ok)
}

func payprovLocalBefore(s string) {
	lib := 2
	ok := strings.HasPrefix(s, "#") && strings.Contains(s, ":") && len(s) > 3
	fmt.Println(ok, lib)
}

func payprovLocalAfter(s string) {
	ok := strings.HasPrefix(s, "#") && strings.Contains(s, ":") && len(s) > 3
	lib := 2
	fmt.Println(ok, lib)
}
`))
	assert.Equal(t, []string{
		"payprovFree: lib.Tagged(s)",
		"payprovLocalAfter: lib.Tagged(s)",
	}, calls)

	calls = inlineExprCalls(nearLibraryFilesFindings(t, libFiles, `package app

import (
	"fmt"
	"strings"
)

var lib = 3

func payprovPackageVar(s string) {
	ok := strings.HasPrefix(s, "#") && strings.Contains(s, ":") && len(s) > 3
	fmt.Println(ok, lib)
}
`))
	assert.Empty(t, calls)

	calls = inlineExprCalls(nearLibraryFilesFindings(t, libFiles, `package app

import (
	"fmt"
	"strings"

	"example.com/owner/lib/other/lib"
)

func payprovCollide(s string) {
	ok := strings.HasPrefix(s, "#") && strings.Contains(s, ":") && len(s) > 3
	fmt.Println(ok, lib.Tagged(s))
}
`))
	assert.Empty(t, calls)
}

// An alias of time.Time is time.Time: a local of the project that reads a
// value of the alias the library declares stands for its declaration.
func TestDuplicateFuncOfLibraryInlineExprProjectLocalReadsTimeAlias(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, `package lib

import "time"

type Moment = time.Time

func MomentDay(m Moment) time.Time { return time.Date(m.Year(), m.Month(), m.Day(), 0, 0, 0, 0, time.UTC) }
`, `package app

import (
	"fmt"
	"time"

	"example.com/owner/lib"
)

func payprovMomentLocal(m lib.Moment) time.Time {
	y := m.Year()
	fmt.Println(y)
	return time.Date(y, m.Month(), m.Day(), 0, 0, 0, 0, time.UTC)
}
`))
	assert.Equal(t, []string{"payprovMomentLocal: lib.MomentDay(m)"}, calls)
}
