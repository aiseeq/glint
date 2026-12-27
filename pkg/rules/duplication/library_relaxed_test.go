package duplication

import (
	"strings"
	"testing"
)

const libraryGuardedSource = `package lib

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrTooLarge = errors.New("body exceeds the limit")

var ErrPaused = errors.New("paused too long")

// ReadLimit reads a body up to limit bytes.
func ReadLimit(body io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("invalid limit %d", limit)
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

// CanRead reports who reads a page: an administrator reads every one.
func CanRead(admin bool, groups []string, owner string) bool {
	if admin {
		return true
	}
	for _, group := range groups {
		if strings.HasPrefix(group, "team-") && strings.TrimPrefix(group, "team-") == owner {
			return true
		}
	}
	return strings.Contains(owner, "public") && len(groups) > 2
}

// Sum adds the amounts of the lines of a file.
func Sum(path string, lines []string, most int) (int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, fmt.Errorf("no lines in %s", path)
	}
	total := 0
	for i, line := range lines {
		amount, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			return 0, fmt.Errorf("line %d: %w", i, err)
		}
		if amount > most {
			return 0, fmt.Errorf("%w: line %d", ErrTooLarge, i)
		}
		total += amount
	}
	return total, nil
}

// ParsePair reads a name and a role.
func ParsePair(raw string) (string, string, error) {
	left, right, found := strings.Cut(strings.TrimSpace(raw), ":")
	if !found {
		return "", "", fmt.Errorf("no colon in %q", raw)
	}
	left = strings.ToLower(strings.TrimSpace(left))
	right = strings.ToUpper(strings.TrimSpace(right))
	if left == "" || right == "" {
		return "", "", fmt.Errorf("empty part in %q", raw)
	}
	return left, right, nil
}

// Spread shares an amount between names.
func Spread(names []string, amount int) (map[string]int, error) {
	if len(names) == 0 {
		return nil, errors.New("nobody to share with")
	} else {
		slices.Sort(names)
	}
	out := make(map[string]int, len(names))
	for i, name := range names {
		out[name] = amount / len(names)
		if i < amount%len(names) {
			out[name]++
		}
	}
	return out, nil
}

// Load reads the numbers of a file.
func Load(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: file %s", err, path)
	}
	fields := strings.Fields(strings.ReplaceAll(string(data), ",", " "))
	slices.Sort(fields)
	return slices.Compact(fields), nil
}

var source = "list"

// Keys reads the keys of a file.
func Keys(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	keys := strings.Split(strings.TrimSpace(string(data)), "=")
	slices.Reverse(keys)
	return slices.Clip(keys), nil
}

// Label is the name of a pair in a list.
func Label(first, second string) (string, bool) {
	left, right := strings.TrimSpace(first), strings.TrimSpace(second)
	if left == "" || right == "" {
		return "", false
	}
	left = strings.ToUpper(strings.ReplaceAll(left, "_", " "))
	return fmt.Sprintf("%s-%s", left, right), true
}

// Rate reads a share written as a number or in percent.
func Rate(raw string, most float64) (float64, error) {
	if most <= 0 {
		return 0, errors.New("no limit of the rate")
	}
	text, percent := strings.CutSuffix(strings.TrimSpace(raw), "%")
	value, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, fmt.Errorf("read rate: %w", err)
	}
	if percent && value <= most*100 {
		return value / 100, nil
	} else if value < 0 {
		return 0, fmt.Errorf("negative rate %q", raw)
	} else if value <= most {
		return value, nil
	} else {
		return 0, fmt.Errorf("%w: rate %q", ErrTooLarge, raw)
	}
}

type Limiter struct {
	mu    sync.Mutex
	limit time.Duration
	until time.Time
}

func (l *Limiter) refusal(now time.Time) error {
	if l.limit <= 0 || l.until.IsZero() || !l.until.After(now) {
		return nil
	}
	left := l.until.Sub(now).Round(time.Second)
	until := l.until.UTC().Format(time.RFC3339)
	if left > l.limit {
		return fmt.Errorf("%w: %s left until %s, limit %s", ErrPaused, left, until, l.limit)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (l *Limiter) Wait(ctx context.Context) error {
	return sleep(ctx, l.limit)
}

func (l *Limiter) Check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refusal(time.Now())
}
`

// readCopy is ReadLimit in a project, with what its body starts with and what
// it returns for a body above the limit.
func readCopy(start, over string) string {
	library := ""
	if strings.Contains(over, "lib.") {
		library = `"example.com/owner/lib"`
	}
	return `package app

import (
	"errors"
	"fmt"
	"io"

	` + library + `
)

var errOwn = errors.New("own")

func readAll(r io.Reader, most int64) ([]byte, error) {
` + start + `	raw, err := io.ReadAll(io.LimitReader(r, most+1))
	if err != nil {
		return nil, fmt.Errorf("read answer: %w", err)
	}
	if int64(len(raw)) > most {
		return nil, ` + over + `
	}
	return raw, nil
}
`
}

// A copy that leaves out the checks the library function starts with, or
// returns plain text where the library returns its error, does the same work
// and has lost a part of it.
func TestDuplicateFuncOfLibraryCopyThatLostAPart(t *testing.T) {
	lost := func(part string) string {
		return "near copy (100% alike) of function ReadLimit of library example.com/owner/lib, " + part + " — call lib.ReadLimit instead"
	}
	const check = "\tif most <= 0 {\n\t\treturn nil, fmt.Errorf(\"wrong limit %d\", most)\n\t}\n"
	checkNearCases(t, libraryGuardedSource, map[string]nearCase{
		"without the check and the error": {readCopy("", `fmt.Errorf("answer over %d bytes", most)`), lost("without the check it starts with and the error it returns")},
		"without the error":               {readCopy(check, `fmt.Errorf("answer over %d bytes", most)`), lost("without the error it returns")},
		"other texts": {`package app

import (
	"fmt"
	"strings"
)

func pair(line string) (string, string, error) {
	name, role, ok := strings.Cut(strings.TrimSpace(line), ":")
	if !ok {
		return "", "", fmt.Errorf("Write name:role, for example anna:editor, instead of %q", line)
	}
	name = strings.ToLower(strings.TrimSpace(name))
	role = strings.ToUpper(strings.TrimSpace(role))
	if name == "" || role == "" {
		return "", "", fmt.Errorf("Fill both the name and the role in %q", line)
	}
	return name, role, nil
}
`, "of function ParsePair of library example.com/owner/lib, with other texts of its errors"},
		"suppressed":                {strings.Replace(readCopy("", `fmt.Errorf("answer over %d bytes", most)`), "func readAll", "//nolint:duplicate-func-of-library -- glint#1\nfunc readAll", 1), ""},
		"without the check":         {readCopy("", `fmt.Errorf("%w: %d bytes", lib.ErrTooLarge, most)`), lost("without the check it starts with")},
		"error of its own":          {readCopy("", `fmt.Errorf("%w: %d bytes", errOwn, most)`), ""},
		"wrapped error of the read": {readCopy("", `fmt.Errorf("%w: %d bytes", err, most)`), ""},
		"another value in the text": {readCopy("", `fmt.Errorf("answer over %d bytes", len(raw))`), ""},
	})
}

// A function without a statement that does more than refuse an argument is
// another function, not a copy that lost a part.
func TestDuplicateFuncOfLibraryCopyThatIsAnother(t *testing.T) {
	sum := func(over string) string {
		return `package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

var _ = os.Stat

func add(file string, rows []string, limit int) (int, error) {
` + over + `	all := 0
	for n, row := range rows {
		value, err := strconv.Atoi(strings.TrimSpace(row))
		if err != nil {
			return 0, fmt.Errorf("line %d: %w", n, err)
		}
		if value > limit {
			return 0, fmt.Errorf("row %d is too large", n)
		}
		all += value
	}
	return all, nil
}
`
	}
	load := func(failed string) string {
		return `package app

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

func words(name string) ([]string, error) {
	text, err := os.ReadFile(name)
	if err != nil {
		return nil, ` + failed + `
	}
	list := strings.Fields(strings.ReplaceAll(string(text), ",", " "))
	slices.Sort(list)
	return slices.Compact(list), nil
}
`
	}
	checkNearCases(t, libraryGuardedSource, map[string]nearCase{
		"without a check that answers": {`package app

import "strings"

func mayOpen(teams []string, owner string) bool {
	for _, team := range teams {
		if strings.HasPrefix(team, "team-") && strings.TrimPrefix(team, "team-") == owner {
			return true
		}
	}
	return strings.Contains(owner, "public") && len(teams) > 2
}
`, ""},
		"without a check that calls": {sum(""), ""},
		"plain error in a loop":      {sum("\tif _, err := os.Stat(file); err != nil {\n\t\treturn 0, fmt.Errorf(\"no rows in %s\", file)\n\t}\n"), "of function Sum of library example.com/owner/lib, without the error it returns"},
		"plain errors after else": {`package app

import (
	"fmt"
	"strconv"
	"strings"
)

func share(line string, top float64) (float64, error) {
	number, hundred := strings.CutSuffix(strings.TrimSpace(line), "%")
	part, err := strconv.ParseFloat(number, 64)
	if err != nil {
		return 0, fmt.Errorf("read rate: %w", err)
	}
	if hundred && part <= top*100 {
		return part / 100, nil
	} else if part < 0 {
		return 0, fmt.Errorf("%q is below zero", line)
	} else if part <= top {
		return part, nil
	} else {
		return 0, fmt.Errorf("%q is too much", line)
	}
}
`, "of function Rate of library example.com/owner/lib, without the check it starts with and the error it returns"},
		"another text returned": {`package app

import (
	"fmt"
	"strings"
)

func path(folder, file string) (string, bool) {
	dir, name := strings.TrimSpace(folder), strings.TrimSpace(file)
	if dir == "" || name == "" {
		return "", false
	}
	dir = strings.ToUpper(strings.ReplaceAll(dir, "_", " "))
	return fmt.Sprintf("%s/%s", dir, name), true
}
`, ""},
		"cause lost after a name": {`package app

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

func names(file string) ([]string, error) {
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("no file: %v", err)
	}
	list := strings.Split(strings.TrimSpace(string(text)), "=")
	slices.Reverse(list)
	return slices.Clip(list), nil
}
`, ""},
		"without a check and its else": {`package app

func share(people []string, sum int) (map[string]int, error) {
	parts := make(map[string]int, len(people))
	for n, person := range people {
		parts[person] = sum / len(people)
		if n < sum%len(people) {
			parts[person]++
		}
	}
	return parts, nil
}
`, ""},
		"error of a call kept": {load(`fmt.Errorf("%w: file %s", err, name)`), "duplicates function Load"},
		"error of a call lost": {load(`fmt.Errorf("no file %s", name)`), ""},
	})
}

// A copy of a function of an internal package has nothing to call either.
func TestDuplicateFuncOfLibraryCopyOfInternal(t *testing.T) {
	plain := readCopy("", `fmt.Errorf("answer over %d bytes", most)`)
	checkNearFilesCases(t, map[string]string{"lib.go": "package lib\n", "internal/read/read.go": strings.Replace(libraryGuardedSource, "package lib", "package read", 1)}, map[string]nearCase{
		"lost a part": {plain, ""},
	})
}

// limiterCopy is the refusal of the library limiter over a type of the project.
func limiterCopy(compared string) string {
	return `package app

import (
	"fmt"
	"time"

	"example.com/owner/lib"
)

type gate struct {
	most time.Duration
	end  time.Time
}

func (g *gate) refuse(at time.Time) error {
	if g.most <= 0 || g.end.IsZero() || !g.end.After(at) {
		return nil
	}
	rest := g.end.Sub(at).Round(time.Second)
	end := g.end.UTC().Format(time.RFC3339)
	if rest > ` + compared + ` {
		return fmt.Errorf("%w: %s left until %s, limit %s", lib.ErrPaused, rest, end, g.most)
	}
	return nil
}
`
}

// A copy of a function the library does not export has nothing to call: the
// library has to export it first.
func TestDuplicateFuncOfLibraryCopyOfUnexported(t *testing.T) {
	checkNearCases(t, libraryGuardedSource, map[string]nearCase{
		"method of another type": {limiterCopy("g.most"), "alike) of Limiter.refusal of library example.com/owner/lib, which it does not export"},
		"another comparison":     {limiterCopy("2*g.most"), ""},
		"short function": {`package app

import (
	"context"
	"time"
)

func pause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
`, ""},
	})
}

// A library may export nothing at all.
func TestDuplicateFuncOfLibraryCopyFromLibraryWithoutExports(t *testing.T) {
	const body = `(names []string, weights map[string]int, most int) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || weights[trimmed] < 0 {
			continue
		}
		out = append(out, trimmed)
	}
	sort.Slice(out, func(i, j int) bool { return weights[out[i]] > weights[out[j]] })
	if len(out) > most {
		out = out[:most]
	}
	return out
}
`
	const imports = "\n\nimport (\n\t\"sort\"\n\t\"strings\"\n)\n\n"
	checkNearCases(t, "package lib"+imports+"func rank"+body+"\nvar _ = rank\n", map[string]nearCase{
		"copy":       {"package app" + imports + "func order" + body, "of rank of library example.com/owner/lib, which it does not export"},
		"suppressed": {"package app" + imports + "//nolint:duplicate-func-of-library -- glint#1\nfunc order" + body, ""},
	})
}
