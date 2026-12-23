package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
)

func TestFullOnlyFixKeepsExplicitDisable(t *testing.T) {
	old := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"interface-any"}
	t.Cleanup(func() { rules.FullOnlyRules = old })
	withFlags(t, "")
	root := fixRepo(t)
	config := "version: 1\ncategories:\n  typesafety:\n    rules:\n      interface-any:\n        enabled: false\n"
	if err := os.WriteFile(filepath.Join(root, ".glint.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := captureRuleOutput(t, func() error { return fixProjectRoot(root) }); err != nil {
		t.Fatal(err)
	}
	if got := readSource(t, root); got != fixableSource {
		t.Fatalf("disabled rule changed source: %s", got)
	}
}
