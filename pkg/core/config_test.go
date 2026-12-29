package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	assert.Equal(t, 1, cfg.Version)
	assert.Equal(t, "low", cfg.Settings.MinSeverity)
	assert.Equal(t, "high", cfg.Settings.FailOn)
	assert.Equal(t, "console", cfg.Settings.Output)
	assert.Contains(t, cfg.Settings.Exclude, "vendor/**")
	assert.Contains(t, cfg.Settings.Exclude, "node_modules/**")
}

func TestConfigGetMinSeverity(t *testing.T) {
	tests := []struct {
		input    string
		expected Severity
		wantErr  bool
	}{
		{"low", SeverityLow, false},
		{"medium", SeverityMedium, false},
		{"high", SeverityHigh, false},
		{"critical", SeverityCritical, false},
		{"invalid", SeverityLow, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Settings.MinSeverity = tt.input
			severity, err := cfg.GetMinSeverity()
			assert.Equal(t, tt.expected, severity)
			assert.Equal(t, tt.wantErr, err != nil)
		})
	}
}

// fail_on is the lowest severity that fails the run; without it a run fails
// on high findings as before.
func TestConfigGetFailOn(t *testing.T) {
	tests := []struct {
		input    string
		expected Severity
		wantErr  bool
	}{
		{"low", SeverityLow, false},
		{"medium", SeverityMedium, false},
		{"high", SeverityHigh, false},
		{"critical", SeverityCritical, false},
		{"warning", SeverityHigh, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Settings.FailOn = tt.input
			severity, err := cfg.GetFailOn()
			assert.Equal(t, tt.wantErr, err != nil)
			if !tt.wantErr {
				assert.Equal(t, tt.expected, severity)
			}
		})
	}
}

func TestLoadConfigFailOn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".glint.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: 1\nsettings:\n  fail_on: medium\n"), 0o644))

	cfg, err := LoadConfigWithDefaults(dir)
	require.NoError(t, err)
	severity, err := cfg.GetFailOn()
	require.NoError(t, err)
	assert.Equal(t, SeverityMedium, severity)
}

func TestValidateRejectsUnknownFailOn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".glint.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: 1\nsettings:\n  fail_on: warning\n"), 0o644))

	_, err := LoadConfig(path)
	require.Error(t, err, "an unknown fail_on must not fall back to the default threshold")
	assert.Contains(t, err.Error(), "settings.fail_on")
}

func TestValidateRejectsSkipDirThatIsNoName(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".glint.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: 1\nsettings:\n  skip_dirs: [\"\\0\"]\n"), 0o644))

	_, err := LoadConfig(path)
	require.ErrorContains(t, err, "settings.skip_dirs[0]")
}

func TestConfigIsCategoryEnabled(t *testing.T) {
	cfg := DefaultConfig()

	// Default categories should be enabled
	assert.True(t, cfg.IsCategoryEnabled("architecture"))
	assert.True(t, cfg.IsCategoryEnabled("patterns"))

	// Unknown category defaults to enabled
	assert.True(t, cfg.IsCategoryEnabled("unknown"))
}

func TestConfigIsRuleEnabled(t *testing.T) {
	cfg := DefaultConfig()
	assert.False(t, cfg.IsRuleEnabled("patterns", "deprecated-nginx-http2-listen"))

	// Default categories should have all rules enabled
	assert.True(t, cfg.IsRuleEnabled("architecture", "any-rule"))
	assert.True(t, cfg.IsRuleEnabled("patterns", "any-rule"))

	// Disable a category
	cat := cfg.Categories["architecture"]
	cat.Enabled = false
	cfg.Categories["architecture"] = cat
	assert.False(t, cfg.IsRuleEnabled("architecture", "any-rule"))

	// Disable specific rule
	patternsCat := cfg.Categories["patterns"]
	patternsCat.Rules = map[string]RuleConfig{
		"specific-rule": {Enabled: false},
	}
	cfg.Categories["patterns"] = patternsCat
	assert.False(t, cfg.IsRuleEnabled("patterns", "specific-rule"))
	assert.True(t, cfg.IsRuleEnabled("patterns", "other-rule"))
}

func TestConfigShouldExclude(t *testing.T) {
	cfg := DefaultConfig()

	// Single-star patterns match within one path segment; ** is covered by
	// TestShouldExcludeSupportsDoubleStar.
	cfg.Settings.Exclude = []string{
		"vendor/*",
		"node_modules/*",
		"*.generated.go",
	}

	assert.True(t, cfg.ShouldExclude("vendor/pkg"))
	assert.True(t, cfg.ShouldExclude("node_modules/pkg"))
	assert.True(t, cfg.ShouldExclude("file.generated.go"))
	assert.False(t, cfg.ShouldExclude("pkg/main.go"))
	assert.False(t, cfg.ShouldExclude("src/app.ts"))
}

func TestLoadConfig(t *testing.T) {
	// Create a temp config file
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, ".glint.yaml")

	configContent := `version: 1
settings:
  min_severity: high
  output: json
  exclude:
    - "*.test.go"
categories:
  architecture:
    enabled: false
`
	err := os.WriteFile(configPath, []byte(configContent), 0644)
	require.NoError(t, err)

	cfg, err := LoadConfig(configPath)
	require.NoError(t, err)

	assert.Equal(t, 1, cfg.Version)
	assert.Equal(t, "high", cfg.Settings.MinSeverity)
	assert.Equal(t, "json", cfg.Settings.Output)
	assert.Contains(t, cfg.Settings.Exclude, "*.test.go")
	assert.False(t, cfg.Categories["architecture"].Enabled)
}

func TestFindConfig(t *testing.T) {
	// Create temp directory structure
	tmpDir := t.TempDir()
	subDir := filepath.Join(tmpDir, "sub", "dir")
	err := os.MkdirAll(subDir, 0755)
	require.NoError(t, err)

	// Create config in root
	configPath := filepath.Join(tmpDir, ".glint.yaml")
	err = os.WriteFile(configPath, []byte("version: 1"), 0644)
	require.NoError(t, err)

	// Find from subdir should find parent config
	found, err := FindConfig(subDir)
	require.NoError(t, err)
	assert.Equal(t, configPath, found)

	// Find from root should find config
	found, err = FindConfig(tmpDir)
	require.NoError(t, err)
	assert.Equal(t, configPath, found)
}

func TestMergeConfigs(t *testing.T) {
	base := DefaultConfig()
	base.Settings.MinSeverity = "low"

	override := &Config{
		Version: 1,
		Settings: SettingsConfig{
			MinSeverity: "high",
			Exclude:     []string{"custom/**"},
		},
		Categories: map[string]CategoryConfig{
			"custom": {Enabled: true},
		},
	}

	result := MergeConfigs(base, override)

	assert.Equal(t, "high", result.Settings.MinSeverity)
	assert.Contains(t, result.Settings.Exclude, "custom/**")
	assert.True(t, result.Categories["custom"].Enabled)
}

// A child config that sets only one field of a rule must not wipe the rest:
// severity-only override used to erase the base's settings and exceptions.
func TestMergeConfigsMergesRuleConfigFields(t *testing.T) {
	base := &Config{Categories: map[string]CategoryConfig{
		"patterns": {Enabled: true, Rules: map[string]RuleConfig{
			"magic-number": {
				Enabled:    true,
				Settings:   map[string]any{"min_value": 100},
				Exceptions: []Exception{{Files: "gen/**", Reason: "generated"}},
			},
		}},
	}}
	override := &Config{Categories: map[string]CategoryConfig{
		"patterns": {Enabled: true, Rules: map[string]RuleConfig{
			"magic-number": {Enabled: true, Severity: "low"},
		}},
	}}

	merged := MergeConfigs(base, override)

	rule := merged.Categories["patterns"].Rules["magic-number"]
	assert.Equal(t, "low", rule.Severity)
	assert.Equal(t, map[string]any{"min_value": 100}, rule.Settings, "base settings must survive a severity-only override")
	require.Len(t, rule.Exceptions, 1, "base exceptions must survive a severity-only override")

	baseRule := base.Categories["patterns"].Rules["magic-number"]
	assert.Empty(t, baseRule.Severity, "MergeConfigs must not mutate the base config")
}

func TestLoadConfigWithDefaults(t *testing.T) {
	tmpDir := t.TempDir()

	// No config file - should return defaults
	cfg, err := LoadConfigWithDefaults(tmpDir)
	require.NoError(t, err)
	assert.Equal(t, "low", cfg.Settings.MinSeverity)
	assert.True(t, cfg.IsCategoryEnabled("architecture"))
}

func TestGetRuleExceptions(t *testing.T) {
	cfg := DefaultConfig()

	// No exceptions initially
	exceptions := cfg.GetRuleExceptions("patterns", "some-rule")
	assert.Empty(t, exceptions)

	// Add exceptions
	patternsCat := cfg.Categories["patterns"]
	patternsCat.Rules = map[string]RuleConfig{
		"some-rule": {
			Enabled: true,
			Exceptions: []Exception{
				{File: "legacy.go", Reason: "Legacy code"},
			},
		},
	}
	cfg.Categories["patterns"] = patternsCat

	exceptions = cfg.GetRuleExceptions("patterns", "some-rule")
	assert.Len(t, exceptions, 1)
	assert.Equal(t, "legacy.go", exceptions[0].File)
}

func TestIsFileExceptedOnlyUsesFileOnlyExceptions(t *testing.T) {
	cfg := DefaultConfig()
	patternsCat := cfg.Categories["patterns"]
	patternsCat.Rules = map[string]RuleConfig{
		"query-in-loop": {
			Enabled: true,
			Exceptions: []Exception{
				{File: "repo.go", Line: 42, Reason: "line-specific exception"},
				{File: "generated.go", Reason: "whole-file exception"},
			},
		},
	}
	cfg.Categories["patterns"] = patternsCat

	assert.False(t, cfg.IsFileExcepted("patterns", "query-in-loop", "repo.go"))
	assert.True(t, cfg.IsFileExcepted("patterns", "query-in-loop", "generated.go"))
}

func TestIsViolationExceptedMatchesSpecificFields(t *testing.T) {
	cfg := DefaultConfig()
	patternsCat := cfg.Categories["patterns"]
	patternsCat.Rules = map[string]RuleConfig{
		"query-in-loop": {
			Enabled: true,
			Exceptions: []Exception{
				{File: "repo.go", Line: 42, Pattern: "Update", Function: "SyncLedger", Reason: "intentional per-wallet write"},
			},
		},
	}
	cfg.Categories["patterns"] = patternsCat

	matched := NewViolation("query-in-loop", "patterns", "repo.go", 42, SeverityMedium, "query in loop").
		WithCode("repo.Update(ctx, item)").
		WithContext("function", "SyncLedger")
	wrongLine := NewViolation("query-in-loop", "patterns", "repo.go", 41, SeverityMedium, "query in loop").
		WithCode("repo.Update(ctx, item)").
		WithContext("function", "SyncLedger")
	wrongPattern := NewViolation("query-in-loop", "patterns", "repo.go", 42, SeverityMedium, "query in loop").
		WithCode("repo.Create(ctx, item)").
		WithContext("function", "SyncLedger")

	assert.True(t, cfg.IsViolationExcepted("patterns", "query-in-loop", "repo.go", matched))
	assert.False(t, cfg.IsViolationExcepted("patterns", "query-in-loop", "repo.go", wrongLine))
	assert.False(t, cfg.IsViolationExcepted("patterns", "query-in-loop", "repo.go", wrongPattern))
}

// CoversFile is where the run silences an exception's rule: a file-only
// exception keeps the rule off a file its files glob or its file names,
// either one, a file by its path or its base name; any other matches a file
// both name, and one that names nothing matches no file and no finding.
func TestExceptionCoversFileAsTheRunMatches(t *testing.T) {
	cases := []struct {
		exception Exception
		covered   []string
		uncovered []string
	}{
		{Exception{File: "a.go"}, []string{"a.go", "cmd/app/a.go"}, []string{"b.go"}},
		{Exception{File: "cmd/app/a.go"}, []string{"cmd/app/a.go"}, []string{"a.go", "internal/cmd/app/a.go"}},
		{Exception{Files: "*.go"}, []string{"a.go", "cmd/app/b.go"}, []string{"a.ts"}},
		{Exception{Files: "cmd/**", File: "a.go"}, []string{"cmd/b.go", "internal/a.go"}, []string{"internal/b.go"}},
		{Exception{Files: "cmd/**", File: "a.go", Line: 3}, []string{"cmd/app/a.go"}, []string{"cmd/b.go", "internal/a.go"}},
		{Exception{Line: -1}, []string{"a.go", "cmd/app/b.go"}, nil},
		{Exception{Reason: "names nothing"}, nil, []string{"a.go"}},
	}
	for _, c := range cases {
		cfg := DefaultConfig()
		patternsCat := cfg.Categories["patterns"]
		patternsCat.Rules = map[string]RuleConfig{"query-in-loop": {Enabled: true, Exceptions: []Exception{c.exception}}}
		cfg.Categories["patterns"] = patternsCat
		for _, file := range c.covered {
			assert.True(t, c.exception.CoversFile(file), "%+v covers %s", c.exception, file)
			excepted := cfg.IsFileExcepted("patterns", "query-in-loop", file) || cfg.IsViolationExcepted("patterns", "query-in-loop", file, &Violation{Line: 3})
			assert.True(t, excepted, "the run excepts %s with %+v", file, c.exception)
		}
		for _, file := range c.uncovered {
			assert.False(t, c.exception.CoversFile(file), "%+v covers %s", c.exception, file)
			excepted := cfg.IsFileExcepted("patterns", "query-in-loop", file) || cfg.IsViolationExcepted("patterns", "query-in-loop", file, &Violation{Line: 3})
			assert.False(t, excepted, "the run excepts %s with %+v", file, c.exception)
		}
	}
}
