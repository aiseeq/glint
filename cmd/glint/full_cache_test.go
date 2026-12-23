package main

import (
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

func TestFullAndOrdinaryRunsDoNotShareFindings(t *testing.T) {
	old := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"interface-any"}
	t.Cleanup(func() { rules.FullOnlyRules = old })
	previous := flagFull
	t.Cleanup(func() { flagFull = previous })
	t.Setenv("GLINT_CACHE_DIR", t.TempDir())
	root := t.TempDir()
	writeModuleFile(t, root, "go.mod", "module example.com/test\n\ngo 1.24\n")
	writeModuleFile(t, root, "a.go", "package test\n\nfunc f(x interface{}) {}\n")
	rule, ok := rules.Get("interface-any")
	if !ok {
		t.Fatal("missing test rule")
	}
	for _, full := range []bool{false, true, false, true} {
		flagFull = full
		var selected []rules.Rule
		if full {
			selected = []rules.Rule{rule}
		}
		_, findings := analyzeCachedRoot(t, root, selected)
		got := slices.ContainsFunc(findings, func(v *core.Violation) bool { return v.Rule == "interface-any" })
		if got != full {
			t.Fatalf("full=%v: findings %v", full, findings)
		}
	}
}
