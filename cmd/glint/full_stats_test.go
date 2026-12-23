package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aiseeq/glint/pkg/rules"
)

func TestFullOnlyRulesAreMarkedAndNotCountedSilent(t *testing.T) {
	old := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"interface-any"}
	t.Cleanup(func() { rules.FullOnlyRules = old })
	withFlags(t, "")
	output, err := captureRuleOutput(t, func() error { return runRules(nil, nil) })
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, "interface-any") && strings.Contains(line, "full") {
			found = true
		}
	}
	if !found {
		t.Fatal("rule listing does not mark full-only rule")
	}
	day := localDay(time.Now())
	report, err := buildStats(nil, dailyHeader{}, 1, day, day)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(report.RulesWithoutFindings, func(entry statsRuleEmpty) bool { return entry.Rule == "interface-any" }) {
		t.Fatal("full-only rule reported as silent")
	}
}
