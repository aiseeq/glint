package core

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestExplicitRuleAcrossOverrides(t *testing.T) {
	decode := func(text string) *Config {
		var cfg Config
		if err := yaml.Unmarshal([]byte(text), &cfg); err != nil {
			t.Fatal(err)
		}
		return &cfg
	}
	base := decode("categories: {example: {rules: {sample: {enabled: false}}}}")
	override := decode("categories: {example: {rules: {sample: {exceptions: [{files: '*.go'}]}}}}")
	merged := MergeConfigs(base, override)
	if !merged.IsRuleEnabled("example", "sample") {
		t.Fatal("an omitted enabled keeps the existing default-true merge semantics")
	}
	if merged.IsRuleExplicit("example", "sample") {
		t.Fatal("an inherited disabled switch and an exception do not explicitly enable the rule")
	}
	base = decode("categories: {example: {rules: {sample: {enabled: true}}}}")
	if !MergeConfigs(base, override).IsRuleExplicit("example", "sample") {
		t.Fatal("explicit enable was lost")
	}
}
