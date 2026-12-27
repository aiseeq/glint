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
	const lost = "near copy (100% alike) of function ReadLimit"
	checkNearCases(t, libraryGuardedSource, map[string]nearCase{
		"without the check and the error": {readCopy("", `fmt.Errorf("answer over %d bytes", most)`), lost},
		"without the error":               {readCopy("\tif most <= 0 {\n\t\treturn nil, fmt.Errorf(\"wrong limit %d\", most)\n\t}\n", `fmt.Errorf("answer over %d bytes", most)`), lost},
		"without the check":               {readCopy("", `fmt.Errorf("%w: %d bytes", lib.ErrTooLarge, most)`), lost},
		"error of its own":                {readCopy("", `fmt.Errorf("%w: %d bytes", errOwn, most)`), ""},
		"wrapped error of the read":       {readCopy("", `fmt.Errorf("%w: %d bytes", err, most)`), ""},
		"another value in the text":       {readCopy("", `fmt.Errorf("answer over %d bytes", len(raw))`), ""},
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
