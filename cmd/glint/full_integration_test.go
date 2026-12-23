package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/deadcode"
)

func TestFullOnlyExplicitFix(t *testing.T) {
	old := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"interface-any"}
	t.Cleanup(func() { rules.FullOnlyRules = old })
	withFlags(t, "")
	root := fixRepo(t)
	if _, err := captureRuleOutput(t, func() error { return fixProjectRoot(root) }); err != nil {
		t.Fatal(err)
	}
	if got := readSource(t, root); got != "package a\n\nfunc F(x any) {}\n" {
		t.Fatalf("fix: %s", got)
	}
}

func TestFullOnlySuppressionIsKnownAndNotStale(t *testing.T) {
	old := rules.FullOnlyRules
	rules.FullOnlyRules = []string{"interface-any"}
	t.Cleanup(func() { rules.FullOnlyRules = old })
	withFlags(t, "")
	root := t.TempDir()
	path := filepath.Join(root, "sample.go")
	content := []byte("package sample\n//nolint:interface-any\nvar x = 1\n")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	ctx := core.NewFileContext(path, root, content, cfg)
	stale, ok := rules.Get("stale-suppression")
	if !ok {
		t.Fatal("missing stale rule")
	}
	found, err := staleSuppressions([]rules.Rule{stale}, deadcode.StaleSuppressionRun{Contexts: []*core.FileContext{ctx}, Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(found, func(v *core.Violation) bool { return v.Line == 2 }) {
		t.Fatalf("unexecuted rule suppression reported stale: %v", found)
	}
}
