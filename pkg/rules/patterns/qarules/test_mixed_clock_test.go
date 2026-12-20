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
		"sweep/sweep_test.go:11",
		"sweep/sweep_test.go:21",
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
`,
		"sweep/sweep_test.go": `package sweep

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// The data are dated from the clock the code runs on.
func TestOldFileFixed(t *testing.T) {
	h, now := fixture(t)
	old := now.Add(-200 * time.Hour)
	_ = os.Chtimes("f", old, old)
	_ = Old(h, "f", 168*time.Hour)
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
