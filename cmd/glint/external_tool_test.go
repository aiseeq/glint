package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

// A root with a shell script fails the run when shellcheck is missing,
// instead of passing the script unchecked; a root without one does not
// need it.
func TestMissingShellcheckFailsTheRun(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	analyze := func(files map[string]string) error {
		root := t.TempDir()
		for name, content := range files {
			path := filepath.Join(root, name)
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte(content), 0o755))
		}
		cfg, enabled, err := loadConfig(root)
		require.NoError(t, err)
		prepared, err := prepareAnalysis(core.NewGoProjectLoader(), root, cfg, enabled, false)
		if err != nil {
			return err
		}
		rules.ResetState(enabled)
		_, _, err = analyzePrepared(prepared, enabled, cfg)
		return err
	}

	err := analyze(map[string]string{"notes.md": "# Notes\n", "tools/deploy": "#!/bin/bash\necho deploy\n"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule shellcheck: 1 shell scripts need shellcheck")

	assert.NoError(t, analyze(map[string]string{"notes.md": "# Notes\n"}))
}

// toolOrderRule waits for a tool: it notes when it ran and reports each Go file.
type toolOrderRule struct {
	*rules.BaseRule
	ran    *[]string
	panics bool
}

func (r *toolOrderRule) CheckTools([]*core.FileContext) error { return nil }
func (r *toolOrderRule) StartsProcesses()                     {}
func (r *toolOrderRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	*r.ran = append(*r.ran, "tool")
	if r.panics {
		panic("no output of the tool")
	}
	return []*core.Violation{r.CreateViolation(ctx.RelPath, 1, "found by the tool")}
}

type orderedLoader struct {
	goProjectLoader
	ran *[]string
}

func (l orderedLoader) Load(root string, files []*core.FileContext, options core.GoProjectOptions) (*core.GoProjectContext, error) {
	*l.ran = append(*l.ran, "load")
	return l.goProjectLoader.Load(root, files, options)
}

// The memory of a tool and of the loaded project must not add up: the tool is
// done before the load, and its findings are reported once.
func TestToolsRunBeforeTheProjectIsLoaded(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/tools\n\ngo 1.24\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644))
	var ran []string
	tool := &toolOrderRule{BaseRule: rules.NewBaseRule("test-tool-order", "patterns", "", core.SeverityHigh), ran: &ran}
	enabled := []rules.Rule{tool, newProjectStubRule()}

	cfg := core.DefaultConfig()
	prepared, err := prepareAnalysis(orderedLoader{core.NewGoProjectLoader(), &ran}, root, cfg, enabled, false)
	require.NoError(t, err)
	rules.ResetState(enabled)
	violations, panics, err := analyzePrepared(prepared, enabled, cfg)
	require.NoError(t, err)
	require.Empty(t, panics)
	assert.Equal(t, []string{"tool", "load"}, ran)
	violations = slices.DeleteFunc(violations, func(v *core.Violation) bool { return v.Rule != tool.Name() })
	require.Len(t, violations, 1)
	assert.Equal(t, "main.go", violations[0].File)
}

// What a tool rule answers counts as the answer of any other rule: with the
// severity of the configuration, and its panic fails the run.
func TestToolRulesKeepSeverityAndPanics(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "notes.txt"), []byte("notes\n"), 0o644))
	var ran []string
	found := &toolOrderRule{BaseRule: rules.NewBaseRule("test-tool-found", "patterns", "", core.SeverityHigh), ran: &ran}
	broken := &toolOrderRule{BaseRule: rules.NewBaseRule("test-tool-broken", "patterns", "", core.SeverityHigh), ran: &ran, panics: true}
	enabled := []rules.Rule{found, broken}
	cfg := core.DefaultConfig()
	cfg.Categories["patterns"] = core.CategoryConfig{Enabled: true, Rules: map[string]core.RuleConfig{found.Name(): {Enabled: true, Severity: "low"}}}

	ctx := core.NewFileContext(filepath.Join(root, "notes.txt"), root, []byte("notes\n"), cfg)
	tools, err := runToolRules([]*core.FileContext{ctx}, enabled, cfg)
	require.NoError(t, err)
	violations, panics, err := analyzePrepared(&preparedRoot{contexts: []*core.FileContext{ctx}, rootFiles: []*core.FileContext{ctx}, tools: tools}, enabled, cfg)
	require.NoError(t, err)
	assert.Equal(t, []string{broken.Name()}, panics.rules())
	require.Len(t, violations, 1)
	assert.Equal(t, core.SeverityLow, violations[0].Severity)
	assert.Equal(t, []string{"tool", "tool"}, ran)
}

// A rule that starts a tool and does not say so runs beside the loaded
// project, and the memory of both adds up.
func TestRulesOfToolsRunBeforeTheLoad(t *testing.T) {
	var before []string
	for _, rule := range rules.All() {
		if _, ok := rule.(rules.ToolProcessRule); ok {
			before = append(before, rule.Name())
		}
	}
	assert.ElementsMatch(t, []string{"shellcheck", "tsc"}, before)
}
