package main

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

func TestFullOnlyRuleDoesNotRequestProjectOrSSA(t *testing.T) {
	old := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"full-project"}
	t.Cleanup(func() { rules.FullOnlyRules = old })
	registry := rules.NewRegistry()
	rule := &projectStubRule{BaseRule: rules.NewBaseRule("full-project", "patterns", "fixture", core.SeverityLow), requireSSA: true}
	if err := registry.Register(rule); err != nil {
		t.Fatal(err)
	}
	names, _, ssa := rootProjectRulePlan(registry.GetEnabled(core.DefaultConfig(), false))
	if len(names) != 0 || ssa {
		t.Fatalf("ordinary run asks for project rules %v, SSA %v", names, ssa)
	}
	names, _, ssa = rootProjectRulePlan(registry.GetEnabled(core.DefaultConfig(), true))
	if len(names) != 1 || !ssa {
		t.Fatalf("full run asks for project rules %v, SSA %v", names, ssa)
	}
}
