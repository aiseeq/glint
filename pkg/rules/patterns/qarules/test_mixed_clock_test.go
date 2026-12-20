package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// mixedClockCode is the code under test: it ages files by the clock it is given.
const mixedClockCode = `package sweep

import (
	"context"
	"os"
	"time"
)

type Hooks struct{ Now func() time.Time }

type Item struct{ Created time.Time }

func Old(h Hooks, path string, age time.Duration) bool {
	info, err := os.Stat(path)
	return err == nil && h.Now().Sub(info.ModTime()) > age
}

func Fresh(now func() time.Time, items []Item) int { return len(items) }

func Wait(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
`

func TestTestMixesFixedAndRealClock(t *testing.T) {
	assert.Equal(t, []string{
		"sweep/inline_test.go:14",
		"sweep/inline_test.go:23",
		"sweep/more_test.go:13",
		"sweep/more_test.go:18",
		"sweep/more_test.go:30",
		"sweep/more_test.go:37",
		"sweep/more_test.go:47",
		"sweep/sweep_test.go:11",
		"sweep/sweep_test.go:21",
		"sweep/sweep_test.go:30",
	}, rulestest.ProjectFilesRulePlaces(t, NewTestMixesFixedAndRealClockRule(), map[string]string{
		"sweep/sweep.go": mixedClockCode,
		// The fixed clock is set in a helper of another file of the package.
		"sweep/fixture_test.go": `package sweep

import (
	"testing"
	"time"
)

func fixture(t *testing.T) (Hooks, time.Time) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	return Hooks{Now: func() time.Time { return now }}, now
}
`,
		"sweep/sweep_test.go": `package sweep

import (
	"os"
	"testing"
	"time"
)

func TestOldFile(t *testing.T) {
	h, _ := fixture(t)
	old := time.Now().Add(-200 * time.Hour)
	_ = os.Chtimes("f", old, old)
	if !Old(h, "f", 168*time.Hour) {
		t.Fatal("old file kept")
	}
}

func TestOldFileInSubtest(t *testing.T) {
	t.Run("old", func(t *testing.T) {
		h, _ := fixture(t)
		old := time.Now().Add(-200 * time.Hour)
		_ = os.Chtimes("f", old, old)
		_ = Old(h, "f", 168*time.Hour)
	})
}

func TestOldFileSubtest(t *testing.T) {
	h, _ := fixture(t)
	t.Run("old", func(t *testing.T) {
		_ = os.Chtimes("f", time.Now().AddDate(0, 0, -8), time.Now())
		if !Old(h, "f", 168*time.Hour) {
			t.Fatal("old file kept")
		}
	})
}
`,
		// The clock of another value is set back, the code's stays fixed; an
		// expiry is data the code checks by its clock.
		"sweep/more_test.go": `package sweep

import (
	"testing"
	"time"
)

func TestOtherClockReset(t *testing.T) {
	h, _ := fixture(t)
	other := Hooks{}
	other.Now = time.Now
	_ = other
	_ = Old(h, "f", time.Since(time.Now().Add(-time.Hour)))
}

func TestExpiry(t *testing.T) {
	h, _ := fixture(t)
	expiresAt := time.Now().Add(time.Hour)
	_ = Fresh(h.Now, []Item{{Created: expiresAt}})
}

type runner struct{}

func (runner) Run(f func()) { f() }

// The data dated inside a Run closure see the fixture of the test around it.
func TestRunnerClosure(t *testing.T) {
	h, _ := fixture(t)
	runner{}.Run(func() {
		_ = Fresh(h.Now, []Item{{Created: time.Now().Add(-time.Hour)}})
	})
}

// A date checked against the real clock outside a loop is still data.
func TestCheckedFixture(t *testing.T) {
	h, _ := fixture(t)
	validThrough := time.Now().Add(-time.Hour)
	if time.Until(validThrough) > 0 || !validThrough.Before(time.Now()) {
		t.Fatal("invalid fixture")
	}
	_ = Fresh(h.Now, []Item{{Created: validThrough}})
}

func TestClockFieldAssigned(t *testing.T) {
	h := Hooks{}
	h.Now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	_ = Fresh(h.Now, []Item{{Created: time.Now().Add(-time.Hour)}})
}
`,
		// The fixed clock is set in the test itself.
		"sweep/inline_test.go": `package sweep

import (
	"testing"
	"time"
)

func clock() time.Time { return time.Now() }

func TestFreshInline(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	items := []Item{
		{Created: now.Add(-time.Hour)},
		{Created: time.Now().Add(-48 * time.Hour)},
	}
	if Fresh(func() time.Time { return now }, items) != 1 {
		t.Fatal("stale item counted")
	}
}

func TestFreshClockLiteral(t *testing.T) {
	fixed := func() time.Time { return time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC) }
	items := []Item{{Created: time.Now().Add(-48 * time.Hour)}}
	if Fresh(fixed, items) != 0 {
		t.Fatal("stale item counted")
	}
}
`,
	}))
}

func TestTestMixesFixedAndRealClockNegatives(t *testing.T) {
	assert.Empty(t, rulestest.ProjectFilesRulePlaces(t, NewTestMixesFixedAndRealClockRule(), map[string]string{
		"sweep/sweep.go": mixedClockCode,
		"sweep/fixture_test.go": `package sweep

import (
	"testing"
	"time"
)

func fixture(t *testing.T) (Hooks, time.Time) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	return Hooks{Now: func() time.Time { return now }}, now
}

func realFixture(t *testing.T) Hooks { return Hooks{Now: time.Now} }

type env struct {
	home string
	now  time.Time
}

// fakeHome keeps a fixed moment for the tests that ask for it.
func fakeHome(t *testing.T) env {
	return env{home: t.TempDir(), now: time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)}
}
`,
		"sweep/sweep_test.go": `package sweep

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// The data are dated from the clock the code runs on; a test that keeps the
// fixed moment has chosen time.Now() for whatever else it dates by it.
func TestOldFileFixed(t *testing.T) {
	h, now := fixture(t)
	old := now.Add(-200 * time.Hour)
	_ = os.Chtimes("f", old, old)
	_ = Old(h, "f", 168*time.Hour)
	_, later := fixture(t)
	_ = os.Chtimes("g", later, time.Now().Add(time.Hour))
}

// The code runs on the real clock too.
func TestOldFileReal(t *testing.T) {
	h := realFixture(t)
	old := time.Now().Add(-200 * time.Hour)
	_ = os.Chtimes("f", old, old)
	_ = Old(h, "f", 168*time.Hour)
}

// time.Now() sets how long the test waits, not the data.
func TestWaitDeadline(t *testing.T) {
	h, _ := fixture(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Second))
	defer cancel()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		break
	}
	var conn net.Conn
	if conn != nil {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	}
	_ = Wait(ctx)
	_ = Old(h, "f", time.Hour)
}

// The helper holds a fixed moment, but the test never asks for it: the code
// it runs checks the data against the real clock.
func TestFreshHeartbeat(t *testing.T) {
	e := fakeHome(t)
	beat := time.Now().Add(-time.Minute)
	_ = os.Chtimes(e.home, beat, beat)
}

// The test drops the fixed moment and sets the clock of the code back to the
// real one.
func TestRealClockAgain(t *testing.T) {
	h, _ := fixture(t)
	h.Now = time.Now
	old := time.Now().Add(-200 * time.Hour)
	_ = os.Chtimes("f", old, old)
	_ = Old(h, "f", 168*time.Hour)
}

// A fixed moment passed as a plain argument is the data of a message, not the
// clock of the code.
func TestExpiredMessage(t *testing.T) {
	fixedNow := time.Date(2026, 11, 20, 12, 0, 0, 0, time.Local)
	_ = fixedNow.Add(-time.Hour).Format(time.Kitchen)
	_ = os.Chtimes("f", time.Now().Add(time.Hour), time.Now())
	_ = Old(realFixture(t), "f", time.Hour)
}

// A fixed clock kept under a name and then set back to the real one.
func TestNamedClockReset(t *testing.T) {
	fixedNow := func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	h := Hooks{Now: fixedNow}
	h.Now = time.Now
	stale := time.Now().Add(-time.Hour)
	_ = os.Chtimes("f", stale, stale)
	_ = Old(h, "f", time.Minute)
}

// A fixture of one subtest is not the clock of its sibling.
func TestSiblingSubtests(t *testing.T) {
	t.Run("fixed", func(t *testing.T) {
		h, _ := fixture(t)
		_ = Old(h, "f", time.Hour)
	})
	t.Run("real", func(t *testing.T) {
		_ = os.Chtimes("f", time.Now().Add(-time.Hour), time.Now())
	})
}

// A moment the test holds time.Now() against bounds a wait, whatever its name.
func TestWaitLimit(t *testing.T) {
	h, _ := fixture(t)
	limit := time.Now().Add(time.Second)
	for time.Now().Before(limit) {
		break
	}
	_ = Old(h, "f", time.Hour)
}

// A fixed date that is the data to parse, not the clock.
func TestParsedDate(t *testing.T) {
	want := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	items := []Item{{Created: time.Now().Add(-time.Hour)}}
	_ = Fresh(time.Now, items)
	_ = want
}
`,
	}))
}

// A helper declared twice under build tags counts as dropping the fixed
// moment only where every declaration returns it.
func TestTestMixesFixedAndRealClockBuildTags(t *testing.T) {
	fixed := `//go:build fixedclock

package sweep

import (
	"testing"
	"time"
)

func fixture(t *testing.T) (Hooks, time.Time) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	return Hooks{Now: func() time.Time { return now }}, now
}
`
	moving := `//go:build !fixedclock

package sweep

import (
	"testing"
	"time"
)

func fixture(t *testing.T) (Hooks, time.Time) {
	return Hooks{Now: func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) }}, time.Now()
}
`
	test := `package sweep

import (
	"os"
	"testing"
	"time"
)

func TestOldFile(t *testing.T) {
	h, _ := fixture(t)
	old := time.Now().Add(-200 * time.Hour)
	_ = os.Chtimes("f", old, old)
	_ = Old(h, "f", 168*time.Hour)
}
`
	for _, order := range [][2]string{{fixed, moving}, {moving, fixed}} {
		assert.Empty(t, rulestest.ProjectFilesRulePlaces(t, NewTestMixesFixedAndRealClockRule(), map[string]string{
			"sweep/sweep.go":        mixedClockCode,
			"sweep/clock_a_test.go": order[0],
			"sweep/clock_b_test.go": order[1],
			"sweep/sweep_test.go":   test,
		}))
	}
}
