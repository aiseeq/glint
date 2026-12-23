package rules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"gopkg.in/yaml.v3"
)

func TestFullModeSelection(t *testing.T) {
	old := FullOnlyRules
	FullOnlyRules = []string{"test-rule"}
	t.Cleanup(func() { FullOnlyRules = old })
	for _, tc := range []struct {
		name, yaml string
		full, want bool
	}{
		{"default", "{}", false, false},
		{"full", "{}", true, true},
		{"category", "categories: {test: {enabled: true}}", false, false},
		{"enabled", "categories: {test: {rules: {test-rule: {enabled: true}}}}", false, true},
		{"settings", "categories: {test: {rules: {test-rule: {settings: {limit: 2}}}}}", false, true},
		{"exceptions", "categories: {test: {rules: {test-rule: {exceptions: [{files: '*.go'}]}}}}", false, false},
		{"disabled", "categories: {test: {rules: {test-rule: {enabled: false, settings: {limit: 2}}}}}", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c core.Config
			if err := yaml.Unmarshal([]byte(tc.yaml), &c); err != nil {
				t.Fatal(err)
			}
			if got := EnabledForRun(&c, "test", "test-rule", tc.full); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFullOnlyListValid(t *testing.T) {
	for i, name := range FullOnlyRules {
		if i > 0 && FullOnlyRules[i-1] >= name {
			t.Fatalf("list is not strictly sorted: %q", name)
		}

	}
}
