package duplication

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A local the library declares from a field of a parameter or from a method
// of a time.Time value stays a local of the special case: the special case
// reads in place of a local only an expression of conversions, operators and
// functions of strings over its variables, so a function that writes the
// field or the method out is no special case of it.
func TestDuplicateFuncOfLibrarySpecialCaseKeepsFieldAndMethodLocals(t *testing.T) {
	const amountLib = `package lib

import (
	"fmt"
	"strings"
)

type Amount struct {
	Cents    int64
	Currency string
}

func Describe(a AMOUNT, label string) string {
	cur := a.Currency
	if cur == "" {
		return fmt.Sprintf("%s: %d", label, a.Cents)
	}
	return fmt.Sprintf("%s: %d %s", label, a.Cents, strings.ToUpper(cur))
}
`
	const amountApp = `package app

import (
	"fmt"
	"strings"

	"example.com/owner/lib"
)

func payprovDescribeTotal(a AMOUNT) string {
	if a.Currency == "" {
		return fmt.Sprintf("%s: %d", "total", a.Cents)
	}
	return fmt.Sprintf("%s: %d %s", "total", a.Cents, strings.ToUpper(a.Currency))
}
`
	const stampLib = `package lib

import (
	"fmt"
	"time"
)

func Stamp(t time.Time, label string) string {
	h := t.READ
	if h < 6 {
		return fmt.Sprintf("%s: night", label)
	}
	return fmt.Sprintf("%s: %d", label, h)
}
`
	const stampApp = `package app

import (
	"fmt"
	"time"
)

func payprovStampTotal(t time.Time) string {
	if t.READ < 6 {
		return fmt.Sprintf("%s: night", "total")
	}
	return fmt.Sprintf("%s: %d", "total", t.READ)
}
`
	amount := func(pointer string) specialPair {
		return specialPair{strings.ReplaceAll(amountLib, "AMOUNT", pointer+"Amount"), strings.ReplaceAll(amountApp, "AMOUNT", pointer+"lib.Amount"), ""}
	}
	stamp := func(read string) specialPair {
		return specialPair{strings.ReplaceAll(stampLib, "READ", read), strings.ReplaceAll(stampApp, "READ", read), ""}
	}
	for title, c := range map[string]specialPair{
		"field of a value":       amount(""),
		"field behind a pointer": amount("*"),
		"method of a time value": stamp("Hour()"),
		"method over the zone":   stamp("Local().Hour()"),
	} {
		t.Run(title, func(t *testing.T) {
			for _, v := range nearLibraryFindings(t, c.lib, c.app) {
				assert.NotContains(t, v.Message, "special case")
			}
		})
	}
}
