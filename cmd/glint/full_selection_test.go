package main

import (
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

func TestFullModeSelectionAndCache(t *testing.T) {
	previous := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"interface-any"}
	t.Cleanup(func() { rules.FullOnlyRules = previous })
	prevFull := flagFull
	t.Cleanup(func() { flagFull = prevFull })
	withFlags(t, "")
	cfg := core.DefaultConfig()
	selected := func() bool {
		list, err := getEnabledRules(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(list, func(r rules.Rule) bool { return r.Name() == "interface-any" })
	}
	flagFull = false
	if selected() {
		t.Fatal("ordinary check selected full-only rule")
	}
	a, err := cacheStamp(cfg, false, false, "build")
	if err != nil {
		t.Fatal(err)
	}
	flagFull = true
	if !selected() {
		t.Fatal("full check omitted rule")
	}
	b, err := cacheStamp(cfg, false, false, "build")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("different modes share a cache stamp")
	}
	flagFull = false
	flagRules = []string{"interface-any"}
	if !selected() {
		t.Fatal("explicit rule was omitted")
	}
	if len(configuredRules(cfg)) < 2 {
		t.Fatal("--rule narrowed the configured set, which exceptions are judged by")
	}
	flagRules = nil
	flagCategory = "typesafety"
	if selected() {
		t.Fatal("category selected full-only rule")
	}
}

func TestFullOnlyNamesRegistered(t *testing.T) {
	for _, name := range rules.FullOnlyRules {
		if _, ok := rules.Get(name); !ok {
			t.Fatalf("unknown full-only rule %s", name)
		}
	}
}
