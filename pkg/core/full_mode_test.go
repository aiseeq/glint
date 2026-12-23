package core

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestExplicitRuleSelection(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		want bool
	}{
		{"rules: {example: {enabled: true}}", true},
		{"rules: {example: {settings: {limit: 2}}}", true},
		{"rules: {example: {exceptions: [{files: '*.go'}]}}", false},
		{"rules: {example: {severity: high}}", false},
		{"rules: {example: {enabled: false, settings: {limit: 2}}}", false},
	} {
		var category CategoryConfig
		if err := yaml.Unmarshal([]byte(tc.yaml), &category); err != nil {
			t.Fatal(err)
		}
		c := Config{Categories: map[string]CategoryConfig{"example": category}}
		if got := c.IsRuleExplicit("example", "example"); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.yaml, got, tc.want)
		}
	}
}
