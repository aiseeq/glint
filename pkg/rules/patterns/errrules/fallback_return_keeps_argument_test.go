package errrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// pickShelf is a caller that logs the failure of better and uses the shelf
// better returned beside the error. The callee lives in another file.
const pickShelf = `package shelf

import "log/slog"

// Finder asks a remote store for a free shelf.
type Finder interface {
	Free(near int) (int, bool, error)
}

// Pick returns the first free shelf, moved to a nicer one when possible.
func Pick(f Finder, near []int, nice func(int) bool) (int, bool) {
	for _, n := range near {
		s, ok, err := f.Free(n)
		if err != nil {
			slog.Warn("free shelf query failed", "near", n, "err", err)
			continue
		}
		if !ok {
			continue
		}
		s, err = better(f, s, nice)
		if err != nil {
			slog.Warn("nicer shelf query failed", "shelf", s, "err", err)
		}
		return s, true
	}
	return 0, false
}
`

// A callee that answers "keep what you have" both when its query finds
// nothing and when the query fails hands back a value the caller already had.
// What stays a finding: a callee whose argument is a good answer only when the
// query is not needed, one that changes the argument, one that returns
// something else beside the error, one that only checks its argument.
func TestFallbackReturn_CalleeKeepsItsArgument(t *testing.T) {
	const signature = "func better(f Finder, cur int, nice func(int) bool) (int, error) {\n"
	line := []int{22}
	cases := []struct {
		name, better string
		want         []int
	}{
		{"nothing found and failure share a return", signature + `
	if nice(cur) {
		return cur, nil
	}
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, nil},
		{"each outcome has its own return", signature + `
	s, ok, err := f.Free(cur)
	if err != nil {
		return cur, fmt.Errorf("free shelf: %w", err)
	}
	if !ok {
		return cur, nil
	}
	return s, nil
}`, nil},
		{"query in a loop", signature + `
	for range 3 {
		s, ok, err := f.Free(cur)
		if err != nil {
			return cur, err
		}
		if ok && nice(s) {
			return s, nil
		}
	}
	return cur, nil
}`, nil},
		{"outcomes in a switch", signature + `
	s, ok, err := f.Free(cur)
	switch {
	case err != nil:
		return cur, err
	case ok:
		return s, nil
	}
	return cur, nil
}`, nil},
		{"zero beside the error", signature + `
	if nice(cur) {
		return cur, nil
	}
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return 0, err
}`, line},
		{"another value beside one of two errors", signature + `
	s, ok, err := f.Free(cur)
	if err != nil {
		return cur, err
	}
	if !ok {
		return cur, nil
	}
	again, _, err := f.Free(s)
	if err != nil {
		return s, err
	}
	return again, nil
}`, line},
		{"the second query never keeps the argument", signature + `
	s, ok, err := f.Free(cur)
	if err != nil {
		return cur, err
	}
	if !ok {
		return cur, nil
	}
	again, _, err := f.Free(s)
	if err != nil {
		return cur, err
	}
	return again, nil
}`, line},
		{"argument kept only before the query", signature + `
	if nice(cur) {
		return cur, nil
	}
	s, _, err := f.Free(cur)
	if err != nil {
		return cur, err
	}
	return s, nil
}`, line},
		{"argument kept only when the query is skipped", signature + `
	s := 0
	if !nice(cur) {
		free, _, err := f.Free(cur)
		if err != nil {
			return cur, err
		}
		s = free
		return s, nil
	}
	return cur, nil
}`, line},
		{"argument kept after a swallowed failure alone", signature + `
	s, ok, err := f.Free(cur)
	if err != nil {
		if ok {
			return cur, nil
		}
		return cur, err
	}
	return s, nil
}`, line},
		{"argument changed", signature + `
	cur++
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, line},
		{"argument changed through its address", signature + `
	if _, err := fmt.Sscan("7", &cur); err != nil {
		return cur, err
	}
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, line},
		{"argument taken by a range", signature + `
	for cur = range 3 {
	}
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, line},
		{"failure alone keeps the argument in a switch", signature + `
	s, _, err := f.Free(cur)
	switch {
	case err != nil:
		return cur, err
	}
	return s, nil
}`, line},
		{"an error a constructor returned", signature + `
	if cur < 0 {
		err := negative(cur)
		return cur, err
	}
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}

func negative(shelf int) error { return fmt.Errorf("negative shelf %d", shelf) }`, line},
		{"an error built over the query's own", signature + `
	s, ok, err := f.Free(cur)
	if cur < 0 {
		err = errors.New("negative shelf")
	}
	if err != nil {
		return cur, err
	}
	if !ok {
		return cur, nil
	}
	return s, nil
}`, line},
		{"argument changed in a closure", signature + `
	func() { cur = 0 }()
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, line},
		{"a check of the argument", signature + `
	_, _, err := f.Free(cur)
	return cur, err
}`, line},
		{"an error no query returned", signature + `
	s, ok, err := f.Free(cur)
	if err != nil {
		return cur, err
	}
	if s < 0 {
		return cur, errors.New("negative shelf")
	}
	if !ok {
		return cur, nil
	}
	return s, nil
}`, line},
		{"named results changed by a deferred call", `func better(f Finder, cur int, nice func(int) bool) (out int, err error) {
	defer func() { out = 0 }()
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, line},
		{"named result changed through its address", `func zeroOnError(out *int, err *error) {
	if *err != nil {
		*out = 0
	}
}

func better(f Finder, cur int, nice func(int) bool) (out int, err error) {
	defer zeroOnError(&out, &err)
	s, ok, err := f.Free(cur)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}`, line},
		{"error set through its address", signature + `
	s, ok, err := f.Free(cur)
	reject(cur, &err)
	if ok && err == nil {
		return s, nil
	}
	return cur, err
}

func reject(shelf int, err *error) {
	if shelf < 0 {
		*err = errors.New("negative shelf")
	}
}`, line},
		{"an error of the previous iteration", signature + `
	var s int
	var ok bool
	var err error
	for range 3 {
		if nice(s) {
			return s, err
		}
		s, ok, err = f.Free(cur)
		if ok && err == nil {
			return s, nil
		}
	}
	return cur, err
}`, line},
	}
	files := make(map[string]map[string]string, len(cases))
	for _, tc := range cases {
		files[tc.name] = map[string]string{"pick.go": pickShelf, "better.go": "package shelf\n" + importsOf(tc.better) + tc.better + "\n"}
	}
	found := rulestest.RunRuleOnCases(t, NewFallbackReturnRule(), nil, files)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rulestest.ViolationLines(found[tc.name]))
		})
	}
}

// importsOf imports the standard packages a body names.
func importsOf(body string) string {
	var imports strings.Builder
	for _, name := range []string{"errors", "fmt"} {
		if strings.Contains(body, name+".") {
			imports.WriteString("import \"" + name + "\"\n")
		}
	}
	return imports.String()
}

// walletPackage hides the memory its values share.
const walletPackage = `package wallet

type Wallet struct{ sum *int }

func (w Wallet) Clear() { *w.sum = 0 }

func (w Wallet) Sum() int { return *w.sum }
`

// The argument of a converted amount is in the old currency: beside the error
// it is no answer, whether or not the callee returns it early when there is
// nothing to convert. A record half filled by the failed query is no old value
// either, and neither is a variable the caller did not pass.
func TestFallbackReturn_ReturnedArgumentIsNoAnswer(t *testing.T) {
	const head = `package pay

import (
	"log/slog"
	"time"
)

type Rates interface {
	Rate(currency string) (float64, error)
}

type User struct{ Name string }

type Users interface {
	Load(u *User) (bool, error)
}

func At(r Rates, day time.Time) time.Time {
	day, err := tradingDay(r, day)
	if err != nil {
		slog.Warn("no calendar", "err", err)
	}
	return day.UTC()
}

func tradingDay(r Rates, day time.Time) (time.Time, error) {
	rate, err := r.Rate(day.String())
	if err != nil {
		return day, err
	}
	if rate > 0 {
		return day, nil
	}
	return day.AddDate(0, 0, 1), nil
}

`
	cases := []struct {
		name, source string
		want         []int
	}{
		{"conversion with an early return", `func toUSD(r Rates, amount float64, currency string) (float64, error) {
	if currency == "USD" {
		return amount, nil
	}
	rate, err := r.Rate(currency)
	if err != nil {
		return amount, err
	}
	return amount * rate, nil
}

func Total(r Rates, amount float64, currency string) float64 {
	amount, err := toUSD(r, amount, currency)
	if err != nil {
		slog.Warn("no rate", "err", err)
	}
	return amount * 2
}
`, []int{50}},
		{"conversion", `func toUSD(r Rates, amount float64, currency string) (float64, error) {
	rate, err := r.Rate(currency)
	if err != nil {
		return amount, err
	}
	return amount * rate, nil
}

func Total(r Rates, amount float64, currency string) float64 {
	amount, err := toUSD(r, amount, currency)
	if err != nil {
		slog.Warn("no rate", "err", err)
	}
	return amount * 2
}
`, []int{47}},
		{"record behind a pointer", `func enrich(s Users, u *User) (*User, error) {
	ok, err := s.Load(u)
	if ok && err == nil {
		return &User{Name: u.Name}, nil
	}
	return u, err
}

func Name(s Users, u *User) string {
	u, err := enrich(s, u)
	if err != nil {
		slog.Warn("no user", "err", err)
	}
	return u.Name
}
`, []int{47}},
		{"value with a pointer another package hides", `func better(r Rates, w wallet.Wallet) (wallet.Wallet, error) {
	w.Clear()
	rate, err := r.Rate("USD")
	if rate > 0 && err == nil {
		return wallet.Wallet{}, nil
	}
	return w, err
}

func Sum(r Rates, w wallet.Wallet) int {
	w, err := better(r, w)
	if err != nil {
		slog.Warn("no rate", "err", err)
	}
	return w.Sum()
}
`, []int{49}},
		{"answer kept in another variable", `func nearest(r Rates, amount float64) (float64, error) {
	rate, err := r.Rate("USD")
	if rate > 0 && err == nil {
		return rate, nil
	}
	return amount, err
}

func Total(r Rates, amount float64) float64 {
	rate, err := nearest(r, amount)
	if err != nil {
		slog.Warn("no rate", "err", err)
	}
	return rate * 2
}
`, []int{47}},
	}
	files := make(map[string]map[string]string, len(cases))
	for _, tc := range cases {
		source := head + tc.source
		if strings.Contains(source, "wallet.") {
			source = strings.Replace(source, "import (", "import (\n\t\"example.com/rulestest/wallet\"", 1)
		}
		files[tc.name] = map[string]string{"pay.go": source, "wallet/wallet.go": walletPackage}
	}
	found := rulestest.RunRuleOnCases(t, NewFallbackReturnRule(), nil, files)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rulestest.ViolationLines(found[tc.name]))
		})
	}
}
