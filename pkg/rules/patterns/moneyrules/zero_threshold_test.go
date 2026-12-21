package moneyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A threshold configured as 0 means "off" — the webhook check knows it, the
// inactivity check compares against 0 and warns after every success.
func TestZeroThresholdNotHonored(t *testing.T) {
	violations, err := NewZeroThresholdNotHonoredRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"health/monitor.go": `package health

import "time"

type Thresholds struct {
	Inactivity        time.Duration
	WebhookInactivity time.Duration
	Timeout           time.Duration
	Failures          int
	Retries           int
}

var defaults = map[string]Thresholds{
	"api":  {Inactivity: time.Hour, WebhookInactivity: 12 * time.Hour, Timeout: time.Second, Failures: 3, Retries: 2},
	"mail": {Inactivity: 0, WebhookInactivity: 0, Timeout: time.Second, Failures: 0, Retries: 0},
}

type Status struct {
	LastSuccess, LastWebhook time.Time
	Failures, Attempts       int
	Warning                  bool
}

func checkInactivity(s *Status, t Thresholds, now time.Time) {
	if now.Sub(s.LastSuccess) <= t.Inactivity {
		return
	}
	s.Warning = true
}

func checkWebhook(s *Status, t Thresholds, now time.Time) {
	if t.WebhookInactivity <= 0 {
		return
	}
	if now.Sub(s.LastWebhook) <= t.WebhookInactivity {
		return
	}
	s.Warning = true
}

func checkFailures(s *Status, t Thresholds) {
	if s.Failures >= t.Failures {
		s.Warning = true
	}
}

func slow(elapsed time.Duration, t Thresholds) bool {
	return elapsed > t.Timeout
}

func byFailures(ts []Thresholds) func(i, j int) bool {
	return func(i, j int) bool { return ts[i].Failures < ts[j].Failures }
}

func retry(s *Status, t Thresholds) bool {
	if t.Retries == 0 {
		return false
	}
	return s.Attempts < t.Retries
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{"health/monitor.go:25", "health/monitor.go:42"}, patterntest.FoundLines(violations))
}

// A point checked against the bounds of a box: the bound is the limit, and
// a 0 coordinate of the point is a place on the map, not a threshold off.
func TestZeroThresholdNotHonoredSkipsBoxBounds(t *testing.T) {
	violations, err := NewZeroThresholdNotHonoredRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"geo/box.go": `package geo

type Point struct{ X, Y int32 }

var Origin = Point{X: 0, Y: 0}

func (p Point) Unset() bool { return p.X == 0 && p.Y == 0 }

type box struct{ minX, minY, maxX, maxY int32 }

func (b box) inside(p Point) bool {
	return p.X >= b.minX && p.X <= b.maxX && p.Y >= b.minY && p.Y <= b.maxY
}

func (b box) gapX(p Point) int64 {
	if p.X < b.minX {
		return int64(b.minX) - int64(p.X)
	} else if p.X > b.maxX {
		return int64(p.X) - int64(b.maxX)
	}
	return 0
}

func span(ps []Point, p Point) bool {
	minY, maxY := ps[0].Y, ps[0].Y
	for _, q := range ps {
		minY, maxY = min(minY, q.Y), max(maxY, q.Y)
	}
	return p.Y >= minY && p.Y <= maxY
}

`,
	}))
	require.NoError(t, err)
	assert.Empty(t, patterntest.FoundLines(violations))
}

// A threshold of 0 against the observed peak of a window is still the
// defect: the peak is one bound alone, no point is placed between two.
func TestZeroThresholdNotHonoredOneBoundIsNoBox(t *testing.T) {
	violations, err := NewZeroThresholdNotHonoredRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"latency/alert.go": `package latency

import "time"

type Thresholds struct{ Latency time.Duration }

var Defaults = map[string]Thresholds{"mail": {Latency: 0}}

type window struct{ minLatency, maxLatency time.Duration }

func alert(w window, t Thresholds) bool {
	return w.maxLatency > t.Latency
}

func alertSamples(samples []time.Duration, t Thresholds) bool {
	minLatency, maxLatency := samples[0], samples[0]
	for _, s := range samples {
		minLatency, maxLatency = min(minLatency, s), max(maxLatency, s)
	}
	_ = minLatency
	return maxLatency > t.Latency
}

func page(w window, t Thresholds) int {
	if w.minLatency > t.Latency {
		return 2
	}
	if w.maxLatency > t.Latency {
		return 1
	}
	return 0
}

func level(w window, t Thresholds) int {
	if w.minLatency > t.Latency {
		return 2
	}
	if w.maxLatency < t.Latency {
		return 0
	}
	return 1
}
`,
		"latency/errors.go": `package latency

type Limits struct{ Errors, Warnings int }

var Quiet = Limits{Errors: 0, Warnings: 0}

func (l Limits) Silent() bool { return l.Warnings == 0 }

type sample struct{ n0, n1 int }

func crossed(s sample, l Limits) bool {
	return s.n0 < l.Errors && s.n1 >= l.Errors
}
`,
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"latency/alert.go:12", "latency/alert.go:21", "latency/alert.go:25", "latency/alert.go:28",
		"latency/alert.go:35", "latency/alert.go:38", "latency/errors.go:12", "latency/errors.go:12",
	}, patterntest.FoundLines(violations))
}
