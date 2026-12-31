package core

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"gopkg.in/yaml.v3"
)

// Config represents the glint configuration
type Config struct {
	Version    int                       `yaml:"version"`
	Extends    string                    `yaml:"extends,omitempty"`
	Settings   SettingsConfig            `yaml:"settings"`
	Categories map[string]CategoryConfig `yaml:"categories"`

	// rootPrefix is the checked directory relative to the directory of the
	// configuration file, when the file was found above it: the paths the
	// configuration names start at its own directory.
	rootPrefix string
	// path is the configuration file, absolute; empty for the defaults.
	path string
}

// SettingsConfig contains global settings
type SettingsConfig struct {
	Exclude     []string `yaml:"exclude"`
	SkipDirs    []string `yaml:"skip_dirs,omitempty"`
	MinSeverity string   `yaml:"min_severity"`
	// FailOn is the lowest severity of a reported finding that makes the run
	// exit non-zero (default high).
	FailOn string `yaml:"fail_on,omitempty"`
	Output string `yaml:"output"`
	// RespectGitignore — учитывать ли .gitignore при обходе (по умолчанию да):
	// сгенерированные и локальные файлы, которые проект сам исключил из git,
	// не анализируются. Указатель, потому что zero-value bool не отличим от
	// явного false в YAML.
	RespectGitignore *bool `yaml:"respect_gitignore,omitempty"`
}

// DefaultSkipDirs are the directory names the walker never descends into
// unless settings.skip_dirs says otherwise.
var DefaultSkipDirs = []string{
	".git", ".svn", ".hg",
	".idea", ".vscode",
	"node_modules", "vendor",
	".next", "out", "dist", "build", "bin",
}

// RespectGitignore reports whether the walker honours .gitignore files.
// Enabled unless the config explicitly turns it off.
func (c *Config) RespectGitignore() bool {
	if c.Settings.RespectGitignore != nil {
		return *c.Settings.RespectGitignore
	}
	return true
}

// SkipDirs returns the configured directory names to skip, or the defaults.
func (c *Config) SkipDirs() []string {
	if len(c.Settings.SkipDirs) > 0 {
		return c.Settings.SkipDirs
	}
	return DefaultSkipDirs
}

// CategoryConfig contains category-specific settings
type CategoryConfig struct {
	Enabled          bool   `yaml:"enabled"`
	SeverityOverride string `yaml:"severity_override,omitempty"`
	// Rule settings are user-authored YAML whose shape each rule defines.
	// any-in-public-contract: safe — a typed struct would have to know every rule's settings
	Settings map[string]any        `yaml:"settings,omitempty"`
	Rules    map[string]RuleConfig `yaml:"rules,omitempty"`
}

// UnmarshalYAML defaults Enabled to true. Without it, naming a category in
// order to configure its rules would switch the whole category off, because
// the zero value of a bool is false.
func (c *CategoryConfig) UnmarshalYAML(value *yaml.Node) error {
	type plainCategory CategoryConfig
	decoded := plainCategory{Enabled: true}
	if err := value.Decode(&decoded); err != nil {
		return err
	}
	*c = CategoryConfig(decoded)
	return nil
}

// RuleConfig contains rule-specific settings
type RuleConfig struct {
	Enabled         bool   `yaml:"enabled"`
	EnabledExplicit bool   `yaml:"-"`
	Severity        string `yaml:"severity,omitempty"`
	// any-in-public-contract: safe — user-authored YAML, see CategoryConfig.Settings.
	Settings   map[string]any `yaml:"settings,omitempty"`
	Exceptions []Exception    `yaml:"exceptions,omitempty"`
}

// UnmarshalYAML defaults Enabled to true, for the same reason as
// CategoryConfig.UnmarshalYAML: setting a rule's severity, settings or
// exceptions must not disable it as a side effect.
func (r *RuleConfig) UnmarshalYAML(value *yaml.Node) error {
	type plainRule RuleConfig
	decoded := plainRule{Enabled: true}
	if err := value.Decode(&decoded); err != nil {
		return err
	}
	var presence struct {
		Enabled *bool `yaml:"enabled"`
	}
	if err := value.Decode(&presence); err != nil {
		return err
	}
	*r = RuleConfig(decoded)
	r.EnabledExplicit = presence.Enabled != nil
	return nil
}

// Exception defines when a rule should be skipped
type Exception struct {
	File     string `yaml:"file,omitempty"`
	Line     int    `yaml:"line,omitempty"`
	Files    string `yaml:"files,omitempty"`    // Glob pattern
	Pattern  string `yaml:"pattern,omitempty"`  // Code pattern
	Function string `yaml:"function,omitempty"` // Function name
	Reason   string `yaml:"reason,omitempty"`

	// source, at and atColumn are the configuration file and node position
	// that declare the exception.
	source   string
	at       int
	atColumn int
}

// UnmarshalYAML keeps the line of the exception in its file.
func (e *Exception) UnmarshalYAML(value *yaml.Node) error {
	type plainException Exception
	var decoded plainException
	if err := value.Decode(&decoded); err != nil {
		return err
	}
	*e = Exception(decoded)
	e.at = value.Line
	e.atColumn = value.Column
	return nil
}

// DeadException is a rule exception that suppresses nothing: the files it
// names do not exist, or none of them declares the function it names.
type DeadException struct {
	Category, Rule string
	Exception      Exception
	// Source and Line are the configuration file and the line that declare it.
	Source string
	Line   int
	// NoFunction is set when the files exist and the function does not.
	NoFunction bool
}

// DeadExceptions returns the rule exceptions that name files (file or
// files) and match none of the given ones - paths relative to the directory
// of the configuration, the way exceptions name them - or whose function
// none of the matched files declares. functions lists the functions a file
// declares, false when it cannot tell (not Go): such a file keeps the
// exception. A dead exception was written for a path or a function that
// moved, or relative to another directory.
func (c *Config) DeadExceptions(files []string, functions func(path string) ([]string, bool, error)) ([]DeadException, error) {
	var dead []DeadException
	for _, category := range slices.Sorted(maps.Keys(c.Categories)) {
		cat := c.Categories[category]
		for _, rule := range slices.Sorted(maps.Keys(cat.Rules)) {
			for _, exc := range cat.Rules[rule].Exceptions {
				isDead, noFunction, err := deadException(exc, files, functions)
				if err != nil {
					return nil, err
				}
				if isDead {
					dead = append(dead, DeadException{Category: category, Rule: rule, Exception: exc, Source: exc.source, Line: exc.at, NoFunction: noFunction})
				}
			}
		}
	}
	return dead, nil
}

// deadException reports an exception that covers none of the files, or none
// that declares its function (noFunction).
func deadException(exc Exception, files []string, functions func(path string) ([]string, bool, error)) (dead, noFunction bool, err error) {
	if exc.File == "" && exc.Files == "" {
		return false, false, nil
	}
	matched := slices.DeleteFunc(slices.Clone(files), func(path string) bool { return !exc.CoversFile(path) })
	if len(matched) == 0 || exc.Function == "" {
		return len(matched) == 0, false, nil
	}
	declared, err := declaresFunction(matched, exc.Function, functions)
	return !declared, !declared, err
}

// declaresFunction reports whether one of the files declares the function,
// or cannot tell (a file that is not Go).
func declaresFunction(files []string, name string, functions func(path string) ([]string, bool, error)) (bool, error) {
	for _, path := range files {
		names, known, err := functions(path)
		if err != nil {
			return false, err
		}
		if !known || slices.Contains(names, name) {
			return true, nil
		}
	}
	return false, nil
}

// NamesFile reports whether the exception's file or files names the path.
func (e Exception) NamesFile(path string) bool {
	if e.Files != "" && !MatchGlob(e.Files, path) {
		return false
	}
	return e.File == "" || e.File == path || e.File == filepath.Base(path)
}

// ConfigFiles returns the files under the configuration's directory,
// relative to it, leaving out the directories settings.skip_dirs names and
// .git; nil for the defaults. Nested repositories stay in: a check scoped to
// one analyzes it, and its exceptions then suppress findings.
func (c *Config) ConfigFiles() ([]string, error) {
	if c.path == "" {
		return nil, nil
	}
	dir := filepath.Dir(c.path)
	// Files git ignores are not analyzed (respect_gitignore), so an exception
	// naming one suppresses nothing in any checkout; leaving them out keeps
	// the verdict the same in a clean clone and in a tree with local files.
	var ignore *gitignoreIndex
	if c.RespectGitignore() {
		idx, err := newGitignoreIndex(dir)
		if err != nil {
			return nil, fmt.Errorf("load gitignore patterns for the configuration's directory %q: %w", dir, err)
		}
		ignore = idx
	}
	var files []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ignore != nil && path != dir {
			skip, err := ignore.ignored(path, entry.IsDir())
			if err != nil {
				return err
			}
			if skip && entry.IsDir() {
				return filepath.SkipDir
			}
			if skip {
				return nil
			}
		}
		if entry.IsDir() {
			if path != dir && (entry.Name() == ".git" || slices.Contains(c.SkipDirs(), entry.Name())) {
				return filepath.SkipDir
			}

			if ignore != nil {
				return ignore.addDir(path)
			}
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list the files under the configuration's directory %q: %w", dir, err)
	}
	return files, nil
}

// ConfigPath returns the configuration file the settings were read from, ""
// for the defaults.
func (c *Config) ConfigPath() string { return c.path }

// DefaultConfig returns the default configuration
func DefaultConfig() *Config {
	return &Config{
		Version: 1,
		Settings: SettingsConfig{
			Exclude: []string{
				"vendor/**",
				"node_modules/**",
				".git/**",
				"**/*.generated.go",
				"**/*.pb.go",
			},
			MinSeverity: "low",
			FailOn:      "high",
			Output:      "console",
		},
		// Must stay in sync with the registered rule categories; a test in
		// cmd/glint asserts the two sets match (core cannot import rules).
		Categories: map[string]CategoryConfig{
			"architecture": {Enabled: true},
			"patterns": {Enabled: true, Rules: map[string]RuleConfig{
				"deprecated-nginx-http2-listen": {Enabled: false},
			}},
			"typesafety":    {Enabled: true},
			"duplication":   {Enabled: true},
			"deadcode":      {Enabled: true},
			"security":      {Enabled: true},
			"documentation": {Enabled: true},
			"naming":        {Enabled: true},
		},
	}
}

// maxConfigChain bounds how many `extends` hops a configuration may use.
const maxConfigChain = 16

// SupportedConfigVersion is the schema version this glint understands. A
// config written for a different one is rejected rather than half-applied.
const SupportedConfigVersion = 1

// LoadConfig loads a configuration file, resolving its `extends` chain.
func LoadConfig(path string) (*Config, error) {
	cfg, err := loadConfigChain(path, make(map[string]bool))
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

// loadConfigChain reads one config file and merges it on top of the config it
// extends. `extends` is resolved relative to the directory of the file that
// declares it.
func loadConfigChain(path string, visiting map[string]bool) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve config path %q: %w", path, err)
	}
	if visiting[absPath] {
		return nil, fmt.Errorf("config extends cycle at %q", absPath)
	}
	if len(visiting) >= maxConfigChain {
		return nil, fmt.Errorf("config extends chain longer than %d files at %q", maxConfigChain, absPath)
	}
	visiting[absPath] = true
	defer delete(visiting, absPath)

	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file %q: %w", absPath, err)
	}
	for _, cat := range cfg.Categories {
		for _, rule := range cat.Rules {
			for i := range rule.Exceptions {
				rule.Exceptions[i].source = absPath
			}
		}
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("failed to parse config file %q: %w", absPath, err)
	}
	if err := checkKnownKeys(&document, reflect.TypeFor[Config](), ""); err != nil {
		return nil, fmt.Errorf("config file %q: %w", absPath, err)
	}

	if cfg.Extends == "" {
		return &cfg, nil
	}

	basePath := cfg.Extends
	if !filepath.IsAbs(basePath) {
		basePath = filepath.Join(filepath.Dir(absPath), basePath)
	}
	base, err := loadConfigChain(basePath, visiting)
	if err != nil {
		return nil, fmt.Errorf("config %q extends %q: %w", absPath, cfg.Extends, err)
	}
	return MergeConfigs(base, &cfg), nil
}

// OutputFormats lists the report formats settings.output and --output accept.
var OutputFormats = []string{"console", "json", "summary"}

// Validate reports configuration values that glint would otherwise have to
// guess about: unparseable severities, unknown output formats, malformed globs
// and exceptions that match nothing.
func (c *Config) Validate() error {
	// Version 0 means the key is absent, which older configs rely on.
	if c.Version != 0 && c.Version != SupportedConfigVersion {
		return fmt.Errorf("version: unsupported config version %d (this glint understands version %d)",
			c.Version, SupportedConfigVersion)
	}
	if c.Settings.MinSeverity != "" {
		if _, err := ParseSeverity(c.Settings.MinSeverity); err != nil {
			return fmt.Errorf("settings.min_severity: %w", err)
		}
	}
	if c.Settings.FailOn != "" {
		if _, err := ParseSeverity(c.Settings.FailOn); err != nil {
			return fmt.Errorf("settings.fail_on: %w", err)
		}
	}
	if c.Settings.Output != "" && !slices.Contains(OutputFormats, c.Settings.Output) {
		return fmt.Errorf("settings.output: unknown format %q (known: %s)",
			c.Settings.Output, strings.Join(OutputFormats, ", "))
	}
	for i, name := range c.Settings.SkipDirs {
		if name == SkipWholeTree {
			return fmt.Errorf("settings.skip_dirs[%d]: %q cannot be the name of a directory", i, name)
		}
	}
	for i, pattern := range c.Settings.Exclude {
		if !doublestar.ValidatePattern(pattern) {
			return fmt.Errorf("settings.exclude[%d]: malformed glob pattern %q", i, pattern)
		}
	}
	for name, cat := range c.Categories {
		if cat.SeverityOverride != "" {
			if _, err := ParseSeverity(cat.SeverityOverride); err != nil {
				return fmt.Errorf("categories.%s.severity_override: %w", name, err)
			}
		}
		for ruleName, ruleCfg := range cat.Rules {
			if ruleCfg.Severity != "" {
				if _, err := ParseSeverity(ruleCfg.Severity); err != nil {
					return fmt.Errorf("categories.%s.rules.%s.severity: %w", name, ruleName, err)
				}
			}
			for i, exc := range ruleCfg.Exceptions {
				if exc.File == "" && exc.Files == "" && exc.Line == 0 && exc.Pattern == "" && exc.Function == "" {
					return fmt.Errorf("categories.%s.rules.%s.exceptions[%d]: names no file, files, line, pattern or function, so it matches nothing",
						name, ruleName, i)
				}
				if strings.TrimSpace(exc.Reason) == "" {
					return fmt.Errorf("categories.%s.rules.%s.exceptions[%d]: no reason - say why the finding does not apply there, so it can be checked later",
						name, ruleName, i)
				}
				if exc.Files != "" && !doublestar.ValidatePattern(exc.Files) {
					return fmt.Errorf("categories.%s.rules.%s.exceptions[%d].files: malformed glob pattern %q",
						name, ruleName, i, exc.Files)
				}
			}
		}
	}
	return nil
}

// SeverityOverrideFor returns the severity configured for a rule, if any. A
// rule-level `severity` wins over its category's `severity_override`; when
// neither is set the rule keeps the severity it reports itself.
func (c *Config) SeverityOverrideFor(category, rule string) (Severity, bool, error) {
	cat, ok := c.Categories[category]
	if !ok {
		return SeverityLow, false, nil
	}
	if ruleCfg, ok := cat.Rules[rule]; ok && ruleCfg.Severity != "" {
		severity, err := ParseSeverity(ruleCfg.Severity)
		if err != nil {
			return SeverityLow, false, fmt.Errorf("categories.%s.rules.%s.severity: %w", category, rule, err)
		}
		return severity, true, nil
	}
	if cat.SeverityOverride != "" {
		severity, err := ParseSeverity(cat.SeverityOverride)
		if err != nil {
			return SeverityLow, false, fmt.Errorf("categories.%s.severity_override: %w", category, err)
		}
		return severity, true, nil
	}
	return SeverityLow, false, nil
}

// ConfigFileName is the configuration file of a project.
const ConfigFileName = ".glint.yaml"

// formerConfigFileName is the second name glint read the configuration by.
const formerConfigFileName = "glint.yaml"

// FindConfig searches for .glint.yaml in the directory and its parents. A
// configuration under the former name is an error: without it the check would
// run with other settings than the project has. So is one that cannot be
// looked at.
func FindConfig(startDir string) (string, error) {
	dir := startDir
	for {
		configPath := filepath.Join(dir, ConfigFileName)
		if _, err := os.Stat(configPath); err == nil {
			return configPath, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("look for the configuration: %w", err)
		}
		former := filepath.Join(dir, formerConfigFileName)
		if _, err := os.Stat(former); err == nil {
			return "", fmt.Errorf("%s is not read: rename it to %s", former, ConfigFileName)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("look for the configuration: %w", err)
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			// Reached root
			return "", nil
		}
		dir = parent
	}
}

// LoadConfigWithDefaults loads config and merges with defaults
func LoadConfigWithDefaults(projectRoot string) (*Config, error) {
	cfg := DefaultConfig()

	// Try to find and load project config
	configPath, err := FindConfig(projectRoot)
	if err != nil {
		return nil, err
	}

	if configPath != "" {
		projectCfg, err := LoadConfig(configPath)
		if err != nil {
			return nil, err
		}
		cfg = MergeConfigs(cfg, projectCfg)
		prefix, err := configRootPrefix(configPath, projectRoot)
		if err != nil {
			return nil, err
		}
		cfg.rootPrefix = prefix
		if cfg.path, err = filepath.Abs(configPath); err != nil {
			return nil, fmt.Errorf("resolve configuration path %q: %w", configPath, err)
		}
	}

	return cfg, nil
}

// configRootPrefix returns the checked directory relative to the directory
// of its configuration file, "" when they are the same.
func configRootPrefix(configPath, projectRoot string) (string, error) {
	configDir, err := filepath.Abs(filepath.Dir(configPath))
	if err != nil {
		return "", fmt.Errorf("resolve configuration directory %q: %w", configPath, err)
	}
	root, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", fmt.Errorf("resolve project root %q: %w", projectRoot, err)
	}
	rel, err := filepath.Rel(configDir, root)
	if err != nil {
		return "", fmt.Errorf("make %q relative to configuration directory %q: %w", root, configDir, err)
	}
	if rel == "." {
		return "", nil
	}
	return filepath.ToSlash(rel), nil
}

// AnalyzesConfigDir reports whether the configuration comes from a file in
// the directory being analyzed, so that paths of the run are the paths its
// exceptions name.
func (c *Config) AnalyzesConfigDir() bool {
	return c.path != "" && c.rootPrefix == ""
}

// AtConfigDir returns the configuration as a check of its own directory reads
// it: the paths of a walk of that directory are the paths it names.
func (c *Config) AtConfigDir() *Config {
	at := *c
	at.rootPrefix = ""
	return &at
}

// configPath returns a path relative to the checked directory as the
// configuration names it: relative to the configuration's own directory.
func (c *Config) configPath(path string) string {
	if c.rootPrefix == "" {
		return path
	}
	return c.rootPrefix + "/" + filepath.ToSlash(path)
}

// MergeConfigs merges two configs, with override taking precedence
func MergeConfigs(base, override *Config) *Config {
	result := &Config{
		Version:    override.Version,
		Extends:    override.Extends,
		Settings:   base.Settings,
		Categories: make(map[string]CategoryConfig),
	}

	// Merge settings
	if len(override.Settings.Exclude) > 0 {
		result.Settings.Exclude = override.Settings.Exclude
	}
	if len(override.Settings.SkipDirs) > 0 {
		result.Settings.SkipDirs = override.Settings.SkipDirs
	}
	if override.Settings.RespectGitignore != nil {
		result.Settings.RespectGitignore = override.Settings.RespectGitignore
	}
	if override.Settings.MinSeverity != "" {
		result.Settings.MinSeverity = override.Settings.MinSeverity
	}
	if override.Settings.FailOn != "" {
		result.Settings.FailOn = override.Settings.FailOn
	}
	if override.Settings.Output != "" {
		result.Settings.Output = override.Settings.Output
	}

	// Copy base categories
	maps.Copy(result.Categories, base.Categories)

	// Merge override categories
	for name, cat := range override.Categories {
		if existing, ok := result.Categories[name]; ok {
			// Merge with existing
			existing.Enabled = cat.Enabled
			if cat.SeverityOverride != "" {
				existing.SeverityOverride = cat.SeverityOverride
			}
			if cat.Settings != nil {
				existing.Settings = cat.Settings
			}
			if cat.Rules != nil {
				// Clone before writing: the map header was copied from base,
				// so writing through it would mutate the base config.
				merged := make(map[string]RuleConfig, len(existing.Rules)+len(cat.Rules))
				maps.Copy(merged, existing.Rules)
				for ruleName, ruleCfg := range cat.Rules {
					merged[ruleName] = mergeRuleConfig(merged[ruleName], ruleCfg)
				}
				existing.Rules = merged
			}
			result.Categories[name] = existing
		} else {
			result.Categories[name] = cat
		}
	}

	return result
}

// mergeRuleConfig overlays an override rule config onto the base one field by
// field. Replacing the whole struct made a severity-only override erase the
// base's settings and exceptions.
func mergeRuleConfig(base, override RuleConfig) RuleConfig {
	merged := base
	// Enabled has no "unset" state: UnmarshalYAML defaults it to true, so the
	// override's value is always explicit.
	merged.Enabled = override.Enabled
	merged.EnabledExplicit = override.EnabledExplicit || (base.EnabledExplicit && base.Enabled)
	if override.Severity != "" {
		merged.Severity = override.Severity
	}
	if override.Settings != nil {
		merged.Settings = override.Settings
	}
	if override.Exceptions != nil {
		merged.Exceptions = override.Exceptions
	}
	return merged
}

// IsCategoryEnabled checks if a category is enabled
func (c *Config) IsCategoryEnabled(name string) bool {
	if cat, ok := c.Categories[name]; ok {
		return cat.Enabled
	}
	return true // Enabled by default
}

// IsRuleEnabled checks if a specific rule is enabled
func (c *Config) IsRuleEnabled(category, rule string) bool {
	if !c.IsCategoryEnabled(category) {
		return false
	}

	cat, ok := c.Categories[category]
	if !ok {
		return true
	}

	if cat.Rules == nil {
		return true
	}

	if ruleCfg, ok := cat.Rules[rule]; ok {
		return ruleCfg.Enabled
	}

	return true
}

// IsRuleExplicit reports a named enable or rule-specific settings. Exceptions
// and severity alone do not opt a rule into the ordinary check.
func (c *Config) IsRuleExplicit(category, rule string) bool {
	r, ok := c.Categories[category].Rules[rule]
	return ok && r.Enabled && (r.EnabledExplicit || r.Settings != nil)
}

// IsRuleDisabled reports whether the configuration switches the rule off by
// name, whatever its category's switch says.
func (c *Config) IsRuleDisabled(category, rule string) bool {
	ruleCfg, ok := c.Categories[category].Rules[rule]
	return ok && !ruleCfg.Enabled
}

// GetRuleExceptions returns exceptions for a specific rule
func (c *Config) GetRuleExceptions(category, rule string) []Exception {
	cat, ok := c.Categories[category]
	if !ok {
		return nil
	}

	if cat.Rules == nil {
		return nil
	}

	if ruleCfg, ok := cat.Rules[rule]; ok {
		return ruleCfg.Exceptions
	}

	return nil
}

// GetMinSeverity returns the configured minimum severity level.
func (c *Config) GetMinSeverity() (Severity, error) {
	sev, err := ParseSeverity(c.Settings.MinSeverity)
	if err != nil {
		return SeverityLow, fmt.Errorf("parse minimum severity %q: %w", c.Settings.MinSeverity, err)
	}
	return sev, nil
}

// GetFailOn returns the lowest severity that fails the run.
func (c *Config) GetFailOn() (Severity, error) {
	sev, err := ParseSeverity(c.Settings.FailOn)
	if err != nil {
		return SeverityHigh, fmt.Errorf("parse fail_on severity %q: %w", c.Settings.FailOn, err)
	}
	return sev, nil
}

// IsFileExcepted checks if a file should be excepted from a specific rule based on YAML exceptions.
// Supports ** glob patterns by converting to substring match on path segments.
func (c *Config) IsFileExcepted(category, rule, filePath string) bool {
	_, ok := c.FileException(category, rule, filePath)
	return ok
}

// FileException returns the first file-only exception — a file or a files
// glob and nothing else — that keeps the rule off the file.
func (c *Config) FileException(category, rule, filePath string) (Exception, bool) {
	filePath = c.configPath(filePath)
	for _, exc := range c.GetRuleExceptions(category, rule) {
		if exc.IsFileOnly() && exc.keepsFile(filePath) {
			return exc, true
		}
	}
	return Exception{}, false
}

// keepsFile reports whether a file-only exception keeps its rule off the
// file: its files glob or its file names it, either one.
func (e Exception) keepsFile(path string) bool {
	return e.Files != "" && MatchGlob(e.Files, path) || e.File != "" && (e.File == path || e.File == filepath.Base(path))
}

// CoversFile reports whether the exception silences findings of its rule in
// the file, relative to the configuration's directory, at some line: a
// file-only one where FileException keeps the rule off the file, any other
// where MatchingException matches the file (both file and files name it).
func (e Exception) CoversFile(path string) bool {
	if e.IsFileOnly() {
		return e.keepsFile(path)
	}
	return e.matchesFile(path)
}

// matchesFile reports whether MatchingException can match a finding in the
// file with the exception: both its file and its files name the file, and it
// names something - one that names no file, line, pattern or function
// matches nothing.
func (e Exception) matchesFile(path string) bool {
	namesNothing := e.File == "" && e.Files == "" && e.Line == 0 && e.Pattern == "" && e.Function == ""
	return !namesNothing && e.NamesFile(path)
}

// IsViolationExcepted checks whether a specific violation matches a rule exception.
func (c *Config) IsViolationExcepted(category, rule, filePath string, violation *Violation) bool {
	_, ok := c.MatchingException(category, rule, filePath, violation)
	return ok
}

// MatchingException returns the first rule exception the violation matches.
func (c *Config) MatchingException(category, rule, filePath string, violation *Violation) (Exception, bool) {
	filePath = c.configPath(filePath)
	for _, exc := range c.GetRuleExceptions(category, rule) {
		if exc.matchesViolation(filePath, violation) {
			return exc, true
		}
	}
	return Exception{}, false
}

// ExceptionKey identifies an exception by the configuration file and the
// position that declares it. A file under the directory of the configuration is named
// relative to it: a worktree's copy of the file declares the same exception,
// and the result cache it starts from names the main worktree's copy.
func (c *Config) ExceptionKey(e Exception) string {
	return c.ExceptionKeyAt(e.source, e.at, e.atColumn)
}

// ExceptionKeyAt identifies an exception declaration at a supplied source
// position, for readers that decode configuration nodes outside LoadConfig.
func (c *Config) ExceptionKeyAt(source string, line, column int) string {
	source = filepath.Clean(source)
	if c.path != "" {
		if rel, err := filepath.Rel(filepath.Dir(c.path), source); err == nil && filepath.IsLocal(rel) {
			source = rel
		}
	}
	return fmt.Sprintf("%s:%d:%d", source, line, column)
}

// Source and DeclaredAt are the configuration file and the line that declare
// the exception.
func (e Exception) Source() string { return e.source }

// DeclaredAt is the line of the configuration file that declares the exception.
func (e Exception) DeclaredAt() int { return e.at }

// DeclaredAtColumn is the column of the YAML node that declares the exception.
func (e Exception) DeclaredAtColumn() int { return e.atColumn }

// RuleException is one exception of a rule's configuration.
type RuleException struct {
	Category, Rule string
	Exception      Exception
}

// Exceptions returns every rule exception of the configuration, by category
// and rule.
func (c *Config) Exceptions() []RuleException {
	var list []RuleException
	for _, category := range slices.Sorted(maps.Keys(c.Categories)) {
		cat := c.Categories[category]
		for _, rule := range slices.Sorted(maps.Keys(cat.Rules)) {
			for _, exc := range cat.Rules[rule].Exceptions {
				list = append(list, RuleException{Category: category, Rule: rule, Exception: exc})
			}
		}
	}
	return list
}

// IsFileOnly reports whether the exception names files and nothing else, so
// that it keeps the rule off those files altogether.
func (e Exception) IsFileOnly() bool {
	return (e.File != "" || e.Files != "") && e.Line == 0 && e.Pattern == "" && e.Function == ""
}

func (e Exception) matchesViolation(filePath string, violation *Violation) bool {
	if violation == nil {
		return false
	}
	if !e.matchesFile(filePath) {
		return false
	}
	if e.Line > 0 && e.Line != violation.Line {
		return false
	}
	if e.Pattern != "" && !strings.Contains(violation.Code, e.Pattern) && !strings.Contains(violation.Message, e.Pattern) {
		return false
	}
	if e.Function != "" && !exceptionFunctionMatches(e.Function, violation) {
		return false
	}
	return true
}

func exceptionFunctionMatches(name string, violation *Violation) bool {
	if violation.Context == nil {
		return false
	}
	for _, key := range []string{"function", "func", "method"} {
		value, ok := violation.Context[key]
		if !ok {
			continue
		}
		if text, ok := value.(string); ok && text == name {
			return true
		}
	}
	return false
}

// MatchGlob matches a project-relative path against a glob pattern.
// `*` matches within one path segment, `**` spans segments; a pattern without
// a separator also matches the file's base name, so that "*_test.go" keeps
// covering nested test files. This is the single glob implementation — path
// exclusion and rule exceptions must both go through it.
func MatchGlob(pattern, path string) bool {
	path = filepath.ToSlash(path)
	if globMatches(pattern, path) {
		return true
	}
	// A directory pattern also covers the directory itself: "vendor/**" is what
	// users write, but "vendor" alone reads as the whole tree too.
	if strings.HasSuffix(pattern, "/**") && globMatches(strings.TrimSuffix(pattern, "/**"), path) {
		return true
	}
	return globMatches(pattern, filepath.Base(path))
}

// ValidateGlobPattern reports whether pattern is a valid project path glob.
func ValidateGlobPattern(pattern string) bool {
	return doublestar.ValidatePattern(pattern)
}

// globMatches reports whether a well-formed pattern matches. Malformed
// patterns never reach here: Config.Validate rejects the configuration that
// declares them.
func globMatches(pattern, path string) bool {
	matched, err := doublestar.Match(pattern, path)
	return err == nil && matched
}

// ExcludesDirectoryOf reports whether a pattern with a separator excludes the
// path: one that names where the file lives (vendor/*, docs/**), unlike one
// that names what it is (*.md).
func (c *Config) ExcludesDirectoryOf(path string) bool {
	path = c.configPath(path)
	for _, pattern := range c.Settings.Exclude {
		if strings.Contains(pattern, "/") && MatchGlob(pattern, path) {
			return true
		}
	}
	return false
}

// ShouldExclude checks if a path should be excluded based on glob patterns
func (c *Config) ShouldExclude(path string) bool {
	path = c.configPath(path)
	for _, pattern := range c.Settings.Exclude {
		if MatchGlob(pattern, path) {
			return true
		}
	}
	return false
}
