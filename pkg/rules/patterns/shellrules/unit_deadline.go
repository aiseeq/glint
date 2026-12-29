package shellrules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

const (
	// longUnitDeadline is the length from which the start of a oneshot unit
	// is a run of work: shorter ones guard the boot or a small cleanup.
	longUnitDeadline = 30 * time.Minute

	unitDeadlineMessage = "systemd stops this unit at the end of its start timeout, and a oneshot unit is starting for as long as it works: the work done by then is lost"
	unitDeadlineFix     = "Set TimeoutStartSec=infinity and report a run that takes long instead of stopping it. If the work done by then is kept, say so in a nolint reason"
)

// checkUnit reads a systemd service or a drop-in of one. The last start
// timeout counts, as systemd reads them; TimeoutSec sets it too.
func (r *runDeadlineRule) checkUnit(ctx *core.FileContext) []*core.Violation {
	// A drop-in does not repeat the type of its unit; a service without a type
	// is a server, and its start timeout ends when it is up.
	oneshot := !ctx.IsSystemdService()
	section, line := "", 0
	var deadline time.Duration
	continued := false
	for i, text := range ctx.Lines {
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";") {
			continue // also between the lines of a continued value
		}
		inValue := continued
		continued = strings.HasSuffix(text, `\`)
		if inValue {
			continue
		}
		if strings.HasPrefix(text, "[") {
			section = text
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok || section != "[Service]" {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "Type":
			oneshot = value == "oneshot"
		case "TimeoutStartSec", "TimeoutSec":
			span, err := unitTimeSpan(value)
			if err != nil {
				continue // systemd skips a value it cannot read; expected for a template (@LIMIT@)
			}
			deadline, line = span, i+1
		}
	}
	if !oneshot || deadline < longUnitDeadline {
		return nil
	}
	return appendReport(nil, (&patternkit.ShellSource{Ctx: ctx}).Report(r, line, unitDeadlineMessage, unitDeadlineFix))
}

var (
	unitSpan     = regexp.MustCompile(`^(?:\s*[0-9]+(?:\.[0-9]+)?\s*[a-zA-Z]*)+$`)
	unitSpanPart = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)`)
	unitLengths  = map[string]time.Duration{
		"": time.Second, "s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second,
		"m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute,
		"h": time.Hour, "hr": time.Hour, "hour": time.Hour, "hours": time.Hour,
		"d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour,
		"w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour,
		"ms": time.Millisecond, "msec": time.Millisecond, "us": time.Microsecond, "usec": time.Microsecond,
	}
)

// unitTimeSpan reads a time span of systemd (1h 30min, 90); zero for
// infinity and for 0, which means the same.
func unitTimeSpan(value string) (time.Duration, error) {
	if value == "infinity" {
		return 0, nil
	}
	if !unitSpan.MatchString(value) {
		return 0, fmt.Errorf("%q is no time span", value)
	}
	var total time.Duration
	for _, part := range unitSpanPart.FindAllStringSubmatch(value, -1) {
		length, known := unitLengths[part[2]]
		if !known {
			return 0, fmt.Errorf("%q is no unit of time", part[2])
		}
		n, err := strconv.ParseFloat(part[1], 64)
		if err != nil {
			return 0, fmt.Errorf("read a time span: %w", err)
		}
		total += time.Duration(n * float64(length))
	}
	return total, nil
}
