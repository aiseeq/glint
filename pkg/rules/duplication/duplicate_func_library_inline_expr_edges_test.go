package duplication

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// inlineExprEdgesLibrary holds library functions whose locals the call
// evaluates before the expression guards them, and the controls of the
// literal, the constant, the place and the argument of the grammar.
const inlineExprEdgesLibrary = `package lib

import (
	"strings"
	"time"
)

const Limit = 64

type Pair struct{ X any }

func Dense(total, n int) bool {
	mean := total / n
	return n > 0 && mean > 10 && total > 100
}

func Spread(total, n int) bool {
	rest := total % n
	return n != 0 && rest == 0 && total > 50
}

func SameKind(a, b any, n int) bool {
	same := a == b
	return n > 0 && same && n < 100
}

func Differs(a, b any, n int) bool {
	differ := a != b
	return n > 0 && differ && n < 100
}

func SamePair(a, b Pair, n int) bool {
	same := a == b
	return n > 0 && same && n < 100
}

func DenseLater(total, n int) bool {
	mean := total/n > 10 && n != 3
	return n > 0 && mean && total > 100
}

func SameArray(a, b [2]any, n int) bool {
	same := a == b
	return n > 0 && same && n < 100
}

func SameOne(a any, n int) bool {
	same := n == a
	return n > 0 && same && n < 100
}

func SameLeft(a any, n int) bool {
	same := a != n
	return n > 0 && same && n < 100
}

func Halved(total, n int) bool {
	half := total / 2
	return n > 0 && half > 10 && total > 100
}

func SameName(a, b string, n int) bool {
	same := a == b
	return n > 0 && same && n < 100
}

func Unit(v float64) bool {
	k := 1e16
	return v*(k+1.0-k) == v && v > 0
}

func Short(s string) bool { return len(s) < Limit && strings.TrimSpace(s) != "" }

func Weight(s string) int { return strings.Count(s, ",")*2 + len(s) }

func DayStartUTC(t time.Time) time.Time {
	return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC)
}
`

// A call evaluates the locals of the library function before its expression
// runs: a local whose right side may panic (a division or a remainder by a
// variable, == of two interface values or of two structs or arrays holding
// one, even after a comparison that cannot panic) would
// panic where the copy guards it with n > 0. A division by a constant, ==
// over strings, of an interface value with an int cannot panic.
func TestDuplicateFuncOfLibraryInlineExprLibraryLocalCannotPanic(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprEdgesLibrary, `package app

import (
	"fmt"

	"example.com/owner/lib"
)

func payprovDense(total, n int) bool {
	ok := n > 0 && total/n > 10 && total > 100
	fmt.Println(total)
	return ok
}

func payprovSpread(total, n int) bool {
	ok := n != 0 && total%n == 0 && total > 50
	fmt.Println(total)
	return ok
}

func payprovSameKind(a, b any, n int) bool {
	ok := n > 0 && a == b && n < 100
	fmt.Println(n)
	return ok
}

func payprovDiffers(a, b any, n int) bool {
	ok := n > 0 && a != b && n < 100
	fmt.Println(n)
	return ok
}

func payprovSamePair(a, b lib.Pair, n int) bool {
	ok := n > 0 && a == b && n < 100
	fmt.Println(n)
	return ok
}

func payprovDenseLater(total, n int) bool {
	ok := n > 0 && (total/n > 10 && n != 3) && total > 100
	fmt.Println(total)
	return ok
}

func payprovSameArray(a, b [2]any, n int) bool {
	ok := n > 0 && a == b && n < 100
	fmt.Println(n)
	return ok
}

func payprovSameOne(a any, n int) bool {
	ok := n > 0 && n == a && n < 100
	fmt.Println(n)
	return ok
}

func payprovSameLeft(a any, n int) bool {
	ok := n > 0 && a != n && n < 100
	fmt.Println(n)
	return ok
}

func payprovHalved(total, n int) bool {
	ok := n > 0 && total/2 > 10 && total > 100
	fmt.Println(total)
	return ok
}

func payprovSameName(a, b string, n int) bool {
	ok := n > 0 && a == b && n < 100
	fmt.Println(n)
	return ok
}
`))
	assert.Equal(t, []string{
		"payprovHalved: lib.Halved(total, n)",
		"payprovSameLeft: lib.SameLeft(a, n)",
		"payprovSameName: lib.SameName(a, b, n)",
		"payprovSameOne: lib.SameOne(a, n)",
	}, calls)
}

// A literal has its type: 1e16+1.0-1e16 of the copy is a constant the
// compiler folds to 1 exactly, the same literals in a float64 local of the
// library are added at run time and lose the one.
func TestDuplicateFuncOfLibraryInlineExprLiteralKeepsItsType(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprEdgesLibrary, `package app

import "fmt"

func payprovFold(v float64) bool {
	ok := v*(1e16+1.0-1e16) == v && v > 0
	fmt.Println(v)
	return ok
}

func payprovRunTime(v float64) bool {
	k := 1e16
	ok := v*(k+1.0-k) == v && v > 0
	fmt.Println(v)
	return ok
}
`))
	assert.Equal(t, []string{"payprovRunTime: lib.Unit(v)"}, calls)
}

// A constant of the library is that object: a constant of the project of the
// same value and type is another one, which the project may change.
func TestDuplicateFuncOfLibraryInlineExprConstantIsTheObject(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprEdgesLibrary, `package app

import (
	"fmt"
	"strings"

	"example.com/owner/lib"
)

const payprovLimit = 64

func payprovOwnConst(s string) bool {
	ok := len(s) < payprovLimit && strings.TrimSpace(s) != ""
	fmt.Println(len(s))
	return ok
}

func payprovLibConst(s string) bool {
	ok := len(s) < lib.Limit && strings.TrimSpace(s) != ""
	fmt.Println(len(s))
	return ok
}
`))
	assert.Equal(t, []string{"payprovLibConst: lib.Short(s)"}, calls)
}

// An operand of + is no place: the whole return is not the library
// expression, and only && || ! and parentheses are transparent.
func TestDuplicateFuncOfLibraryInlineExprArithmeticOperandIsNoPlace(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprEdgesLibrary, `package app

import (
	"fmt"
	"strings"
)

func payprovArith(s string) int { return strings.Count(s, ",")*2 + len(s) + 1 }

func payprovWeight(s string) int {
	w := strings.Count(s, ",")*2 + len(s)
	fmt.Println(w)
	return w
}
`))
	assert.Equal(t, []string{"payprovWeight: lib.Weight(s)"}, calls)
}

// An argument is one variable for every place of its parameter: t at the
// site is the inner t, the local u reads the outer one, though both are
// named t.
func TestDuplicateFuncOfLibraryInlineExprArgumentIsTheVariable(t *testing.T) {
	calls := inlineExprCalls(nearLibraryFindings(t, inlineExprEdgesLibrary, `package app

import (
	"fmt"
	"time"
)

func payprovMixShadow(t, other time.Time) time.Time {
	u := t.UTC()
	{
		t := other
		d := time.Date(t.UTC().Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		fmt.Println(t)
		return d
	}
}

func payprovOneDay(t time.Time) time.Time {
	u := t.UTC()
	d := time.Date(t.UTC().Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	fmt.Println(t)
	return d
}
`))
	assert.Equal(t, []string{"payprovOneDay: lib.DayStartUTC(t)"}, calls)
}
