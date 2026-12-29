package main

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/fix"
	"github.com/aiseeq/glint/pkg/output"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/doccheck"
	"github.com/aiseeq/glint/pkg/toolcache"

	// Rule packages - imported for init() registration
	_ "github.com/aiseeq/glint/pkg/rules/architecture"
	"github.com/aiseeq/glint/pkg/rules/deadcode"
	_ "github.com/aiseeq/glint/pkg/rules/doccheck"
	_ "github.com/aiseeq/glint/pkg/rules/duplication"
	_ "github.com/aiseeq/glint/pkg/rules/naming"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/concurrencyrules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/dbrules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/errrules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/frontendrules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/moneyrules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/qarules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/shellrules"
	_ "github.com/aiseeq/glint/pkg/rules/patterns/timerules"
	_ "github.com/aiseeq/glint/pkg/rules/security"
	_ "github.com/aiseeq/glint/pkg/rules/typesafety"
)

var version = "dev"

// resolveVersion prefers the version injected by graft build and falls back to the
// module version Go stamps into `go install`-built binaries — otherwise every
// binary a user installs from a pseudo-version reports itself as "dev" and
// there is no way to tell which commit they actually got. Explicit by-design
// fallback: "dev" survives only for builds that carry no version at all
// (plain `go build` in the repo).
func resolveVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

const (
	defaultFilePermissions = 0644
)

// CLI flags
var (
	flagChdir         []string
	flagCategory      string
	flagRules         []string
	flagMinSeverity   string
	flagOutput        string
	flagVerbose       bool
	flagDebug         bool
	flagNoColor       bool
	flagTolerant      bool
	flagJobs          int
	flagTiming        bool
	flagCPUProfile    string
	flagNoCache       bool
	flagFull          bool
	flagBaseline      string
	flagWriteBaseline string
	// Fix command flags
	flagDryRun   bool
	flagForce    bool
	flagFixRules []string
)

// timings collects per-phase and per-rule durations under --timing; nil (the
// default) disables collection at every call site. A package-level variable,
// like the flags above, so the rule funnel does not grow a parameter that
// every test would have to pass.
var timings *timingCollector

func main() {
	if err := rootCmd.Execute(); err != nil {
		// Findings were already printed by the reporter; only real failures
		// need an error line.
		if !errors.Is(err, errFindingsReported) {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		var usageErr usageError
		if errors.As(err, &usageErr) {
			os.Exit(exitUsage)
		}
		os.Exit(1)
	}
}

// exitUsage is the status of a command line that cannot run at all, like a
// -C directory that does not exist, as opposed to 1 for a failed analysis.
const exitUsage = 2

// usageError marks an error of the command line itself, so main exits with
// exitUsage instead of the status of a failed analysis.
type usageError struct {
	err error
}

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

var rootCmd = &cobra.Command{
	Use:   "glint",
	Short: "Glint - Unified Code Analyzer",
	Long: `Glint is a fast, configurable static analyzer for Go and TypeScript projects.
Originally built to help AI agents understand codebases.

Use -C <path> to change directory before running a command; it may be repeated.`,
	Version: resolveVersion(),
	// A failed analysis is not a usage mistake: printing the full help text
	// after every error buries the message that explains what went wrong.
	// main reports the error itself, so cobra must not print it a second time.
	SilenceUsage:  true,
	SilenceErrors: true,
	// Args turns down a word that names no command, and RunE makes glint
	// alone print the help, as it does without Args.
	Args:                       rootArgs,
	RunE:                       func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	SuggestionsMinimumDistance: 2,
	// -C runs before every subcommand reads .glint.yaml, resolves its path
	// arguments or opens the cache; each value is relative to the previous
	// one, as with git -C.
	PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
		for _, dir := range flagChdir {
			if err := os.Chdir(dir); err != nil {
				return usageError{err: fmt.Errorf("-C %q: %w", dir, err)}
			}
		}
		return nil
	},
}

var checkCmd = &cobra.Command{
	Use:   "check [paths...]",
	Short: "Analyze code for issues",
	Long:  "Analyze code in the specified paths (or current directory if none specified). Use --full to include rules reserved for full checks; explicitly named rules also run without it.",
	RunE:  runCheck,
}

var instructionSizeCmd = &cobra.Command{
	Use:   "instruction-size [paths...]",
	Short: "Show the size and limit share of instruction files",
	RunE:  runInstructionSize,
}

var rulesCmd = &cobra.Command{
	Use:   "rules [name]",
	Short: "List available rules",
	Long:  "List available rules or show details and settings for glint rules <name>.",
	Args:  cobra.MaximumNArgs(1),
	RunE:  runRules,
}

//go:embed docs/guide.md
var agentGuide string

var guideCmd = &cobra.Command{
	Use:   "guide [section]",
	Short: "Show the agent guide",
	Args:  cobra.MaximumNArgs(1),
	RunE:  runGuide,
}

var explainCmd = &cobra.Command{
	Use:   "explain <rule>",
	Short: "Explain a specific rule",
	Args:  cobra.ExactArgs(1),
	RunE:  runExplain,
}

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize .glint.yaml configuration",
	RunE:  runInit,
}

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Configuration commands",
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show effective configuration",
	RunE:  runConfigShow,
}

var configValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate configuration",
	RunE:  runConfigValidate,
}

var fixCmd = &cobra.Command{
	Use:   "fix [paths...]",
	Short: "Auto-fix issues that have fixers available",
	Long: `Auto-fix issues that have fixers available.
By default runs in dry-run mode to show what would be fixed.
Use --dry-run=false to actually apply fixes.

Findings silenced by configuration exceptions or by inline suppression
comments are left alone, exactly as 'glint check' reports them.

Available fixers:
  - interface-any: Replace the empty interface type with any (Go 1.18+)
  - deprecated-ioutil: Replace io/ioutil with io/os
  - bool-compare: Simplify boolean comparisons (x == true -> x)
  - map-iteration-order: Range over slices.Sorted(maps.Keys(m)) where the order shows
  - reimplemented-stdlib: Replace an exact linear search with slices.Contains and
    collected and sorted map keys with slices.Sorted(maps.Keys(m))
  - md-line-break, md-list-after-label: Markdown formatting`,
	RunE: runFix,
}

func init() {
	rootCmd.SetFlagErrorFunc(rootFlagError)
	rootCmd.PersistentFlags().StringArrayVarP(&flagChdir, "directory", "C", nil, "Run as if glint was started in this directory (may be repeated)")

	// Check command flags
	checkCmd.Flags().StringVarP(&flagCategory, "category", "c", "", "Run only specified category")
	checkCmd.Flags().StringSliceVarP(&flagRules, "rule", "r", nil, "Run only the specified rules (repeat the flag or separate names with commas)")
	checkCmd.Flags().BoolVar(&flagFull, "full", false, "Include rules reserved for full checks")
	checkCmd.Flags().StringVarP(&flagMinSeverity, "min-severity", "s", "", "Minimum severity (low, medium, high, critical)")
	// Empty default: a non-empty one would be indistinguishable from an
	// explicit -o and would override settings.output from the config.
	checkCmd.Flags().StringVarP(&flagOutput, "output", "o", "", "Output format: console, json, summary (default from config, else console)")
	checkCmd.Flags().BoolVarP(&flagVerbose, "verbose", "v", false, "Show analyzed files")
	checkCmd.Flags().BoolVar(&flagDebug, "debug", false, "Enable debug output")
	checkCmd.Flags().BoolVar(&flagNoColor, "no-color", false, "Disable colored output")
	checkCmd.Flags().IntVarP(&flagJobs, "jobs", "j", defaultJobs, "Threads the run may use (type checking and the rules)")
	checkCmd.Flags().BoolVar(&flagTolerant, "tolerate-broken-packages", false, "Analyze packages that type-check and report the ones that do not, instead of failing (for trees that do not compile as a whole)")
	checkCmd.Flags().BoolVar(&flagTiming, "timing", false, "Report per-rule timings to stderr; on Ctrl+C also names the rule and file still running")
	checkCmd.Flags().StringVar(&flagCPUProfile, "cpuprofile", "", "Write a CPU profile of the run to this file (go tool pprof)")
	checkCmd.Flags().StringVar(&flagBaseline, "baseline", "", "Report only the findings beyond the accepted ones listed in this file")
	checkCmd.Flags().StringVar(&flagWriteBaseline, "write-baseline", "", "Write the findings of this run to this file as the accepted ones")
	checkCmd.Flags().BoolVar(&flagNoCache, "no-cache", false, "Analyze every file instead of reusing the findings of unchanged files from the previous run (GLINT_CACHE_DIR, an absolute path, moves the result cache)")

	// Rules command flags
	rulesCmd.Flags().StringVarP(&flagCategory, "category", "c", "", "Filter by category")

	// Config subcommands
	configCmd.AddCommand(configShowCmd)
	configCmd.AddCommand(configValidateCmd)

	// Fix command flags
	fixCmd.Flags().BoolVar(&flagDryRun, "dry-run", true, "Show what would be fixed without applying (default: true)")
	fixCmd.Flags().BoolVar(&flagForce, "force", false, "Apply fixes even to files with uncommitted changes or outside git")
	fixCmd.Flags().StringSliceVarP(&flagFixRules, "rule", "r", nil, "Fix only the specified rules (repeat the flag or separate names with commas)")
	fixCmd.Flags().BoolVarP(&flagVerbose, "verbose", "v", false, "Show detailed output")
	fixCmd.Flags().IntVarP(&flagJobs, "jobs", "j", defaultJobs, "Threads the run may use (type checking and the rules)")
	fixCmd.Flags().BoolVar(&flagTolerant, "tolerate-broken-packages", false, "Fix the packages that type-check and report the ones that do not, instead of failing")

	// Root commands
	rootCmd.AddCommand(&cobra.Command{
		Use: "tickets-state", Short: "Print a fingerprint of ticket statuses", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := deadcode.TicketState()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), state)
			return err
		},
	})
	rootCmd.AddCommand(checkCmd)
	rootCmd.AddCommand(instructionSizeCmd)
	rootCmd.AddCommand(markdownLinksCmd)
	rootCmd.AddCommand(guideCmd)
	rootCmd.AddCommand(rulesCmd)
	rootCmd.AddCommand(explainCmd)
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(configCmd)
	rootCmd.AddCommand(fixCmd)
}

// rootArgs rejects the arguments of glint itself, which name no command. A
// path there, as in go vet ./..., is a call of check without its name, so the
// error spells that call out.
func rootArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	if looksLikePath(args[0]) {
		return checkHint(cmd, args[0])
	}
	msg := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
	if suggestions := cmd.SuggestionsFor(args[0]); len(suggestions) > 0 {
		msg += "\n\nDid you mean this?\n\t" + strings.Join(suggestions, "\n\t")
	}
	return usageError{err: errors.New(msg)}
}

// rootFlagError gives the path hint of rootArgs to glint ./... -r name: the
// flags of check are unknown to glint itself, and cobra parses them before it
// looks at the arguments.
func rootFlagError(cmd *cobra.Command, err error) error {
	if cmd.HasParent() {
		return err
	}
	if args := cmd.Flags().Args(); len(args) > 0 && looksLikePath(args[0]) {
		return checkHint(cmd, args[0])
	}
	return err
}

// checkHint is the error of a path given to glint without a command: it
// repeats the command line with check in front, flags included.
func checkHint(cmd *cobra.Command, path string) error {
	return usageError{err: fmt.Errorf("unknown command %q for %q; to analyze a path, run: glint check %s",
		path, cmd.CommandPath(), strings.Join(os.Args[1:], " "))}
}

// looksLikePath reports whether arg is a path rather than a mistyped command:
// it has a slash or starts with a dot, or names an existing file. Args are
// checked before -C changes the directory, so the file is looked up under it.
func looksLikePath(arg string) bool {
	if strings.HasPrefix(arg, ".") || strings.Contains(arg, "/") {
		return true
	}
	dir := "."
	for _, chdir := range flagChdir {
		if filepath.IsAbs(chdir) {
			dir = chdir
		} else {
			dir = filepath.Join(dir, chdir)
		}
	}
	_, err := os.Stat(filepath.Join(dir, arg))
	return err == nil
}

// defaultJobs is how many threads a run takes unless --jobs says otherwise:
// glint runs in gates next to builds and tests on a shared machine, and every
// CPU at once slows them down for little gain.
const defaultJobs = 4

// applyJobs limits the run to --jobs threads: GOMAXPROCS bounds type checking,
// and the walker and the rule workers size their pools by it.
func applyJobs() error {
	if flagJobs < 1 {
		return fmt.Errorf("--jobs must be at least 1, got %d", flagJobs)
	}
	runtime.GOMAXPROCS(flagJobs)
	return nil
}

func recordDeadConfigRule(enabledRules []rules.Rule, cfg *core.Config, configs map[string]*core.Config) *deadcode.DeadConfigExceptionRule {
	configPath := cfg.ConfigPath()
	if configPath == "" {
		return nil
	}
	for _, rule := range enabledRules {
		if dead, ok := rule.(*deadcode.DeadConfigExceptionRule); ok {
			configs[configPath] = cfg
			return dead
		}
	}
	return nil
}

func analyzeConfigurationRules(enabledRules []rules.Rule, cfg *core.Config, contexts []*core.FileContext, root analysisRoot, silenced silencedSeverities) ([]*core.Violation, error) {
	projectRoot := root.dir
	var findings []*core.Violation
	for _, rule := range enabledRules {
		switch rule.Name() {
		case "broad-exclusion":
			done := timings.track("broad-exclusion", "(project config)")
			violations, err := broadExclusionFindings(cfg, root.walkScopes(), silenced)
			done()
			if err != nil {
				return nil, err
			}
			findings = append(findings, violations...)
		case "suppression-without-reason":
			configPath := cfg.ConfigPath()
			if configPath == "" || slices.ContainsFunc(contexts, func(ctx *core.FileContext) bool { return ctx.Path == configPath }) {
				continue
			}
			data, err := os.ReadFile(configPath)
			if err != nil {
				return nil, fmt.Errorf("read configuration for suppression markers: %w", err)
			}
			ctx := core.NewFileContext(configPath, projectRoot, data, cfg)
			done := timings.track("suppression-without-reason", ctx.RelPath)
			findings = append(findings, rule.AnalyzeFile(ctx)...)
			done()
		}
	}
	return findings, nil
}

func runInstructionSize(cmd *cobra.Command, args []string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("find project directory: %w", err)
	}
	if len(args) > 0 {
		var fileErrors []error
		for _, arg := range args {
			path, err := filepath.Abs(arg)
			if err != nil {
				fileErrors = append(fileErrors, fmt.Errorf("resolve path %q: %w", arg, err))
				continue
			}
			info, err := os.Stat(path)
			if err != nil {
				fileErrors = append(fileErrors, fmt.Errorf("%s: %w", arg, err))
				continue
			}
			root := filepath.Dir(path)
			if info.IsDir() {
				root = path
			}
			configRoot, found, err := nearestConfigRoot(root)
			if err != nil {
				fileErrors = append(fileErrors, fmt.Errorf("%s: find config: %w", arg, err))
				continue
			}
			if found {
				root = configRoot
			}
			cfg, enabledRules, err := loadConfig(root)
			if err != nil {
				fileErrors = append(fileErrors, fmt.Errorf("%s: %w", arg, err))
				continue
			}
			rule, err := instructionSizeRule(enabledRules, cfg)
			if err != nil {
				fileErrors = append(fileErrors, fmt.Errorf("%s: configure instruction-size: %w", arg, err))
				continue
			}
			if rule == nil {
				fileErrors = append(fileErrors, fmt.Errorf("%s: instruction-size rule is disabled", arg))
				continue
			}
			walker := instructionSizeWalker(root, cfg).WithScopes([]string{path})
			contexts, walkErrors := walker.WalkSync()
			if len(walkErrors) > 0 {
				fileErrors = append(fileErrors, fmt.Errorf("%s: walk instruction files: %w", arg, errors.Join(walkErrors...)))
				continue
			}
			sort.Slice(contexts, func(i, j int) bool { return contexts[i].RelPath < contexts[j].RelPath })
			for _, ctx := range contexts {
				size, limit, unit, ok := rule.MeasureInstructionSize(ctx.Path, ctx.Lines)
				if !ok {
					continue
				}
				label := ctx.RelPath
				if !info.IsDir() {
					label = arg
				} else if rel, err := filepath.Rel(cwd, ctx.Path); err == nil {
					label = rel
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s  %d %s  %d%% of %d\n", label, size, unit, size*100/limit, limit); err != nil {
					return fmt.Errorf("write instruction size: %w", err)
				}
			}
		}
		return errors.Join(fileErrors...)
	}
	cfg, enabledRules, err := loadConfig(cwd)
	if err != nil {
		return err
	}
	rule, err := instructionSizeRule(enabledRules, cfg)
	if err != nil {
		return fmt.Errorf("configure instruction-size: %w", err)
	}
	if rule == nil {
		return errors.New("instruction-size rule is disabled")
	}
	walker := instructionSizeWalker(cwd, cfg)
	contexts, walkErrors := walker.WalkSync()
	if len(walkErrors) > 0 {
		return fmt.Errorf("walk instruction files: %w", errors.Join(walkErrors...))
	}
	sort.Slice(contexts, func(i, j int) bool { return contexts[i].RelPath < contexts[j].RelPath })
	for _, ctx := range contexts {
		size, limit, unit, ok := rule.MeasureInstructionSize(ctx.Path, ctx.Lines)
		if !ok {
			continue
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s  %d %s  %d%% of %d\n", ctx.RelPath, size, unit, size*100/limit, limit); err != nil {
			return fmt.Errorf("write instruction size: %w", err)
		}
	}
	return nil
}

func instructionSizeRule(enabledRules []rules.Rule, cfg *core.Config) (*doccheck.InstructionSizeRule, error) {
	for _, candidate := range enabledRules {
		if _, ok := candidate.(*doccheck.InstructionSizeRule); ok {
			sized := doccheck.NewInstructionSizeRule()
			settings := make(map[string]any)
			if category, ok := cfg.Categories[sized.Category()]; ok {
				maps.Copy(settings, category.Settings)
				if rule, ok := category.Rules[sized.Name()]; ok {
					maps.Copy(settings, rule.Settings)
				}
			}
			return sized, sized.Configure(settings)
		}
	}
	return nil, nil
}

func instructionSizeWalker(root string, cfg *core.Config) *core.Walker {
	return core.NewWalker(root, cfg).WithGoParsing(false).
		WithRequiredFilePredicate(func(path string) bool { return core.InstructionKindOf(path) != core.NotInstruction }).
		WithExcludedInstructions(true)
}

func nearestConfigRoot(dir string) (string, bool, error) {
	for current := filepath.Clean(dir); ; current = filepath.Dir(current) {
		info, err := os.Stat(filepath.Join(current, core.ConfigFileName))
		if err == nil && !info.IsDir() {
			return current, true, nil
		}
		if err != nil && !os.IsNotExist(err) {
			return "", false, err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", false, nil
		}
	}
}

func runCheck(_ *cobra.Command, args []string) (runErr error) {
	startTime := time.Now()
	journal := runJournalEntry{Time: runJournalTime(startTime), Version: resolveVersion(), Findings: map[string]int{}, RuleMS: map[string]int64{}}
	defer func() {
		journal.WallMS = time.Since(startTime).Milliseconds()
		journal.Exit = runExitCode(runErr)
		journal.RuleMS = ruleMilliseconds(timings)
		appendRunJournalWarning(journal)
	}()
	if err := applyJobs(); err != nil {
		return err
	}

	timings = newTimingCollectorMode(flagTiming)
	if flagTiming {
		stop := reportTimingsOnInterrupt(timings)
		defer stop()
	}
	if flagCPUProfile != "" {
		stop, err := startCPUProfile(flagCPUProfile)
		if err != nil {
			return err
		}
		defer stop()
	}

	roots, err := analysisRoots(args)
	if err != nil {
		return err
	}
	journal.Root = journalRoot(roots)
	journal.Project = journalProject(journal.Root)

	run := newCheckRun(&journal)
	if run.findings.baseline, err = runBaseline(); err != nil {
		return err
	}
	for _, root := range roots {
		if err := run.checkRoot(root); err != nil {
			return err
		}
	}
	if err := addDeadExceptions(&run.findings, run.deadRule, run.deadCheckConfigs); err != nil {
		return err
	}
	return run.finish(startTime)
}

// checkRun gathers what one run finds in all its roots.
type checkRun struct {
	journal *runJournalEntry
	// loader is one for all roots: roots of one Go module share its typed load.
	loader   goProjectLoader
	findings checkFindings
	// analyzedFiles are the files by path: overlapping roots (./backend and
	// ./backend/auth) walk the same file twice.
	analyzedFiles map[string]struct{}
	stats         output.Stats
	outputFormat  string
	// rulesRun are the distinct rules that ran overall: different roots can
	// enable different rule sets.
	rulesRun map[string]struct{}
	// panics are the rule panics of every root: the run reports the other
	// findings, names them and fails.
	panics rulePanics
	// failed is set when a root reports a finding at or above its fail_on.
	failed bool
	// deadCheckConfigs are the configurations whose dead-exception finding
	// file is in the run, by file: each is checked once.
	deadCheckConfigs map[string]*core.Config
	deadRule         *deadcode.DeadConfigExceptionRule
}

func newCheckRun(journal *runJournalEntry) *checkRun {
	return &checkRun{
		journal:          journal,
		loader:           core.NewGoProjectLoader(),
		findings:         checkFindings{issues: newFindingSet(), advisories: newFindingSet()},
		analyzedFiles:    make(map[string]struct{}),
		rulesRun:         make(map[string]struct{}),
		deadCheckConfigs: make(map[string]*core.Config),
	}
}

// checkRoot runs the rules enabled for one root and adds what they find.
func (c *checkRun) checkRoot(root analysisRoot) error {
	projectRoot := root.dir
	cfg, enabledRules, err := loadConfig(projectRoot)
	if err != nil {
		return err
	}
	if dead := recordDeadConfigRule(enabledRules, cfg, c.deadCheckConfigs); dead != nil {
		c.deadRule = dead
	}

	if len(enabledRules) == 0 {
		return fmt.Errorf("no rules enabled for %s — every category is disabled in the configuration", projectRoot)
	}
	if c.outputFormat == "" {
		c.outputFormat = cfg.Settings.Output
	}

	if root.alone {
		alone := *cfg
		alone.Settings.SkipDirs = []string{core.SkipWholeTree}
		cfg = &alone
		if err := rules.ConfigureAll(cfg); err != nil {
			return err
		}
	}

	// --no-cache asks shellcheck and tsc again too.
	toolcache.Disabled = flagNoCache
	loadDone := timings.phase("load " + projectRoot)
	prepared, err := prepareScopedAnalysis(c.loader, root, cfg, enabledRules, !flagNoCache)
	loadDone()
	if err != nil {
		return err
	}

	// Rules are process-wide singletons: cross-file state from a previous
	// root must not influence this one.
	rules.ResetState(enabledRules)

	analyzeDone := timings.phase("analyze " + projectRoot)
	violations, rootPanics, err := analyzePrepared(prepared, enabledRules, cfg)
	analyzeDone()
	if err != nil {
		return err
	}
	c.panics = append(c.panics, rootPanics...)
	if cache := prepared.cache; cache != nil {
		c.journal.CachedFiles += cache.reused
		c.journal.noteCacheMiss(cache)
		saveResultCache(cache, prepared, projectRoot)
	}
	violations, err = checkSuppressions(root, prepared, enabledRules, cfg, violations)
	if err != nil {
		return err
	}
	if err := c.addFindings(projectRoot, cfg, violations); err != nil {
		return err
	}
	c.count(prepared, enabledRules)
	return nil
}

// addFindings adds the findings of a root that its configuration shows.
func (c *checkRun) addFindings(projectRoot string, cfg *core.Config, violations core.ViolationList) error {
	minSeverity, err := cfg.GetMinSeverity()
	if err != nil {
		return err
	}
	issues, err := c.findings.addShown(projectRoot, violations.BySeverity(minSeverity))
	if err != nil {
		return err
	}
	failOn, err := cfg.GetFailOn()
	if err != nil {
		return err
	}
	// Each root fails by its own threshold: roots can carry different configs.
	c.failed = c.failed || issues.AnyAtLeast(failOn)
	return nil
}

// count adds the files and rules of a root to the statistics of the run.
func (c *checkRun) count(prepared *preparedRoot, enabledRules []rules.Rule) {
	for _, ctx := range slices.Concat(prepared.contexts, prepared.excludedInstructions, prepared.ticketFiles) {
		c.analyzedFiles[ctx.Path] = struct{}{}
	}
	c.stats.FilesSkipped += prepared.walker.Stats().SkippedFiles
	c.stats.PackagesSkipped += len(prepared.skipped)
	for _, rule := range enabledRules {
		c.rulesRun[rule.Name()] = struct{}{}
	}
}

// finish writes the report of the run and returns the error it fails with.
func (c *checkRun) finish(startTime time.Time) error {
	c.stats.RulesRun = len(c.rulesRun)
	c.stats.RulesPanicked = c.panics.rules()
	c.stats.FilesAnalyzed = len(c.analyzedFiles)
	c.journal.Files = c.stats.FilesAnalyzed
	c.journal.Findings = findingsByRule(c.findings.issues.list)
	c.stats.Duration = time.Since(startTime).Seconds()
	if err := writeTimingReport(); err != nil {
		return fmt.Errorf("write timing report: %w", err)
	}

	report := output.Report{Issues: c.findings.issues.list, Advisories: c.findings.advisories.list, Stats: c.stats}
	if err := writeResults(os.Stdout, c.outputFormat, report); err != nil {
		return fmt.Errorf("output error: %w", err)
	}
	if len(c.panics) > 0 {
		if err := c.panics.writeStacks(os.Stderr); err != nil {
			return err
		}
		return c.panics
	}
	if err := finishBaseline(c.findings.baseline); err != nil {
		return err
	}
	if c.failed {
		return errFindingsReported
	}
	return nil
}

// closedTicketSuppressions checks current ticket state independently of the result cache.
func closedTicketSuppressions(enabled []rules.Rule, run deadcode.StaleSuppressionRun) (core.ViolationList, error) {
	var check *deadcode.ExceptionTicketClosedRule
	for _, rule := range enabled {
		if candidate, ok := rule.(*deadcode.ExceptionTicketClosedRule); ok {
			check = candidate
			break
		}
	}
	if check == nil {
		return nil, nil
	}
	done := timings.track(check.Name(), "(suppressions)")
	found, err := check.Check(run)
	if err != nil {
		return nil, fmt.Errorf("check closed-ticket suppressions: %w", err)
	}
	done()
	return silenceLateFindings(check, run, found), nil
}

// ticketFileSuppressionNames returns the rules whose markers are judged in
// YAML files read only for exception-ticket-closed.
func ticketFileSuppressionNames(enabled []rules.Rule) []string {
	var names []string
	for _, rule := range enabled {
		if _, ok := rule.(*deadcode.ExceptionTicketClosedRule); ok {
			names = append(names, rule.Name())
		}
	}
	return names
}

// readOnlySuppressionsWithoutReason judges markers in files read only for
// named rules, returning both findings left visible and exception entries for
// findings the regular file-rule path would silence.
func readOnlySuppressionsWithoutReason(enabled []rules.Rule, cfg *core.Config, files []*core.FileContext, names []string) (core.ViolationList, core.ViolationList) {
	var check *deadcode.SuppressionWithoutReasonRule
	for _, rule := range enabled {
		if candidate, ok := rule.(*deadcode.SuppressionWithoutReasonRule); ok {
			check = candidate
		}
	}
	if check == nil || len(names) == 0 {
		return nil, nil
	}
	var kept, suppressions core.ViolationList
	for _, ctx := range files {
		for _, v := range check.MarkersWithoutReasonFor(ctx, names...) {
			if exc, ok := cfg.FileException(check.Category(), check.Name(), v.File); ok {
				suppressions = append(suppressions, fileExceptionSuppression(cfg, v.File, check, exc, []*core.Violation{v}, nil)...)
				continue
			}
			if entry := exceptionSuppression(cfg, check, v.File, v); entry != nil {
				suppressions = append(suppressions, entry)
				continue
			}
			if ctx.IsSuppressed(v.Line, check.Name()) {
				continue
			}
			kept = append(kept, v)
		}
	}
	return kept, suppressions
}

// staleSuppressions runs the stale-suppression check over one analyzed root
// when it is among the enabled rules, and filters its findings like any rule's.
func staleSuppressions(enabledRules []rules.Rule, run deadcode.StaleSuppressionRun) (core.ViolationList, error) {
	var check *deadcode.StaleSuppressionRule
	run.Executed = make(map[string]rules.Rule, len(enabledRules))
	for _, rule := range enabledRules {
		run.Executed[rule.Name()] = rule
		if stale, ok := rule.(*deadcode.StaleSuppressionRule); ok {
			check = stale
		}
	}
	if check == nil {
		return nil, nil
	}
	found, err := check.Check(run)
	if err != nil {
		return nil, fmt.Errorf("check stale suppressions: %w", err)
	}
	overrides, err := buildSeverityOverrides(run.Config, []rules.Rule{check})
	if err != nil {
		return nil, err
	}
	for _, violation := range found {
		overrides.apply(violation)
	}
	return silenceLateFindings(check, run, found), nil
}

// addDeadExceptions reports the exceptions of each configuration that match
// no file under its directory, named relative to the working directory. They
// are advisories: none fails the run.
func addDeadExceptions(findings *checkFindings, rule *deadcode.DeadConfigExceptionRule, configs map[string]*core.Config) error {
	if len(configs) == 0 {
		return nil
	}
	base, err := resolvedWorkingDir()
	if err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(configs)) {
		cfg := configs[path]
		files, err := cfg.ConfigFiles()
		if err != nil {
			return err
		}
		violations, err := rule.CheckConfig(cfg, files, base)
		if err != nil {
			return err
		}
		minSeverity, err := cfg.GetMinSeverity()
		if err != nil {
			return err
		}
		if _, err := findings.addShown(base, core.ViolationList(violations).BySeverity(minSeverity)); err != nil {
			return err
		}
	}
	return nil
}

// resolvedWorkingDir returns the directory the names of a report are relative
// to: resolved through symlinks, as the roots are (resolvePath).
func resolvedWorkingDir() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", fmt.Errorf("resolve working directory %s: %w", cwd, err)
	}
	return dir, nil
}

// errFindingsReported signals that the analysis itself succeeded but reported
// findings severe enough to fail the run. Returning it instead of calling
// os.Exit keeps the exit path in one place and lets cobra unwind normally.
var errFindingsReported = errors.New("findings at or above the fail_on severity")

type checkFindings struct {
	issues, advisories *findingSet
	// baseline hides the accepted findings; nil when the run has no list.
	baseline *baseline
}

// isAdvisory tells a message from an issue, by the finding or by its rule;
// findings read from the result cache too.
func isAdvisory(v *core.Violation) bool {
	rule, _ := rules.Get(v.Rule)
	return v.Advisory || rules.IsAdvisory(rule)
}

// hasSizeThreshold looks up the rule of a suppression entry.
func hasSizeThreshold(entry *core.Violation) bool {
	rule, _ := rules.Get(entry.Rule)
	return rules.HasSizeThreshold(rule)
}

// addShown classifies both fresh and cached findings by their registered rule.
// Return this root's issues before deduplication so its own fail_on applies
// even when another root already reported the same issue.
func (f *checkFindings) addShown(root string, shown core.ViolationList) (core.ViolationList, error) {
	shown, err := f.baseline.beyond(root, shown)
	if err != nil {
		return nil, err
	}
	issues := make(core.ViolationList, 0, len(shown))
	var advisories core.ViolationList
	for _, v := range shown {
		if isAdvisory(v) {
			advisories = append(advisories, v)
		} else {
			issues = append(issues, v)
		}
	}
	f.issues.add(root, issues)
	f.advisories.add(root, advisories)
	return issues, nil
}

// findingSet collects the findings of every analyzed root and drops the ones
// that overlapping roots (./backend and ./backend/auth) report twice. A
// finding's File is relative to the root that produced it, so identity is
// keyed on the absolute path: the same file reached from two roots has two
// different relative names. The message is part of the identity: one rule can
// legitimately report several distinct problems on the same line.
type findingSet struct {
	seen map[findingKey]struct{}
	list core.ViolationList
}

type findingKey struct {
	file    string
	line    int
	column  int
	rule    string
	message string
}

// keyOfFinding returns the identity of a finding of a root.
func keyOfFinding(root string, violation *core.Violation) findingKey {
	file := violation.File
	if !filepath.IsAbs(file) {
		file = filepath.Join(root, file)
	}
	return findingKey{
		file:    file,
		line:    violation.Line,
		column:  violation.Column,
		rule:    violation.Rule,
		message: violation.Message,
	}
}

func newFindingSet() *findingSet {
	return &findingSet{seen: make(map[findingKey]struct{})}
}

// add records the findings of one root; the first root to report a finding
// keeps it, with its own relative path.
func (s *findingSet) add(root string, violations core.ViolationList) {
	for _, violation := range violations {
		k := keyOfFinding(root, violation)
		if _, ok := s.seen[k]; ok {
			continue
		}
		s.seen[k] = struct{}{}
		s.list = append(s.list, violation)
	}
}

func getProjectRoots(args []string) ([]string, error) {
	return resolvePaths(args, false)
}

// resolvePaths turns the path arguments into absolute clean paths, each once;
// files are accepted only when allowFiles is set.
func resolvePaths(args []string, allowFiles bool) ([]string, error) {
	paths := args
	if len(paths) == 0 {
		paths = []string{"."}
	}

	roots := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		root, err := resolvePath(path, allowFiles)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[root]; ok {
			continue
		}
		seen[root] = struct{}{}
		roots = append(roots, root)
	}
	return roots, nil
}

// analysisRoot is a root analyzed as one project: its directory, and the
// directories under it the run walks — none for the whole root.
type analysisRoot struct {
	dir    string
	scopes []string
	// alone marks the Go files of a tolerant run that no configuration governs
	// and no module holds: the other files of their directory are nothing to
	// them and are not read.
	alone bool
}

// analysisRoots groups the path arguments by the configuration that governs
// them: the paths under one .glint.yaml are walked as scopes of its directory,
// so findings name files relative to it, the project rules see the files of
// every path together, and the run keeps one result cache. A directory no
// configuration governs is a root of its own; a file is a scope of the
// directory that holds it. Files checked alone are a root apart from the files
// of other languages beside them, which are still compared with the directory.
func analysisRoots(args []string) ([]analysisRoot, error) {
	paths, err := resolvePaths(args, true)
	if err != nil {
		return nil, err
	}
	type rootKey struct {
		dir   string
		alone bool
	}
	var roots []analysisRoot
	index := make(map[rootKey]int)
	for _, path := range paths {
		dir := path
		if info, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("stat %q: %w", path, err)
		} else if !info.IsDir() {
			dir = filepath.Dir(path)
		}
		configPath, err := core.FindConfig(dir)
		if err != nil {
			return nil, err
		}
		base := dir
		if configPath != "" {
			base = filepath.Dir(configPath)
		}
		key := rootKey{dir: base, alone: configPath == "" && path != dir && checkedAlone(path)}
		i, ok := index[key]
		if !ok {
			i = len(roots)
			index[key] = i
			roots = append(roots, analysisRoot{dir: base, alone: key.alone})
		}
		roots[i].addScope(path, path == base)
	}
	whole := make(map[string]bool)
	for _, root := range roots {
		whole[root.dir] = whole[root.dir] || root.wholeRoot()
	}
	return slices.DeleteFunc(roots, func(root analysisRoot) bool { return root.alone && whole[root.dir] }), nil
}

// checkedAlone reports a file a tolerant run checks without its directory: a
// Go file no module holds. A go.mod that cannot be looked up is left to the
// rules that need the module: they report it.
func checkedAlone(path string) bool {
	if !flagTolerant || filepath.Ext(path) != ".go" {
		return false
	}
	_, inModule, err := core.NearestGoModule(filepath.Dir(path))
	return err == nil && !inModule
}

// addScope adds a directory to the walk of a root; the root itself, or a
// directory a scope already covers, makes the walk wider instead.
func (r *analysisRoot) addScope(dir string, whole bool) {
	if r.wholeRoot() {
		return
	}
	if whole {
		r.scopes = []string{r.dir}
		return
	}
	kept := r.scopes[:0]
	for _, scope := range r.scopes {
		if core.WithinPath(dir, scope) {
			return
		}
		if !core.WithinPath(scope, dir) {
			kept = append(kept, scope)
		}
	}
	r.scopes = append(kept, dir)
}

// wholeRoot reports a root walked in full.
func (r *analysisRoot) wholeRoot() bool {
	return len(r.scopes) == 1 && r.scopes[0] == r.dir
}

// walkScopes returns the scopes the walker takes: none for the whole root.
func (r analysisRoot) walkScopes() []string {
	if r.wholeRoot() {
		return nil
	}
	return r.scopes
}

// resolvePath turns a path argument into an absolute directory, or a file
// when allowFiles is set. A Go package pattern ("./...", "./internal/...")
// names the directory it starts from: glint always walks a root recursively.
func resolvePath(path string, allowFiles bool) (string, error) {
	projectRoot := path
	if projectRoot == "..." {
		projectRoot = "."
	}
	projectRoot = strings.TrimSuffix(projectRoot, "/...")
	absRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", fmt.Errorf("make project root %q absolute: %w", projectRoot, err)
	}
	projectRoot = filepath.Clean(absRoot)
	info, err := os.Stat(projectRoot)
	if err != nil {
		return "", fmt.Errorf("invalid project root %q: %w", projectRoot, err)
	}
	if !info.IsDir() && !allowFiles {
		return "", fmt.Errorf("invalid project root %q: not a directory", projectRoot)
	}
	// The walk does not descend a root that is a symlink, so a directory is
	// resolved whole. A file keeps its own name: a symlinked file of the
	// project is reported, excluded and loaded under the path the tree
	// gives it, and only the directories above it are resolved.
	if info.IsDir() {
		resolvedRoot, err := filepath.EvalSymlinks(projectRoot)
		if err != nil {
			return "", fmt.Errorf("resolve project root %q: %w", projectRoot, err)
		}
		return filepath.Clean(resolvedRoot), nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(projectRoot))
	if err != nil {
		return "", fmt.Errorf("resolve the directory of %q: %w", projectRoot, err)
	}
	return filepath.Join(dir, filepath.Base(projectRoot)), nil
}

func loadConfig(projectRoot string) (*core.Config, []rules.Rule, error) {
	cfg, err := core.LoadConfigWithDefaults(projectRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load config: %w", err)
	}

	if flagMinSeverity != "" {
		cfg.Settings.MinSeverity = flagMinSeverity
	}
	if flagOutput != "" {
		cfg.Settings.Output = flagOutput
	}
	// Command-line values go through the same validation as the file: an
	// unknown -o must not quietly fall back to the console report.
	if err := cfg.Validate(); err != nil {
		return nil, nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if err := rules.ValidateConfig(cfg); err != nil {
		return nil, nil, fmt.Errorf("invalid configuration: %w", err)
	}

	if err := rules.ConfigureAll(cfg); err != nil {
		return nil, nil, fmt.Errorf("failed to configure rules: %w", err)
	}

	enabledRules, err := getEnabledRules(cfg)
	if err != nil {
		return nil, nil, err
	}

	return cfg, enabledRules, nil
}

// getEnabledRules resolves the rule set for this run. An unknown --rule or
// --category is an error: silently falling back to "all rules" made glint
// report findings the caller never asked for.
func getEnabledRules(cfg *core.Config) ([]rules.Rule, error) {
	// --category and --rule below replace the configured set, and with it
	// broad-exclusion added to it.
	enabledRules := withBroadExclusion(rules.GetEnabled(cfg, flagFull))

	if flagCategory != "" {
		categoryRules := rules.GetByCategory(flagCategory)
		if len(categoryRules) == 0 {
			return nil, fmt.Errorf("unknown category %q; known categories: %s",
				flagCategory, strings.Join(rules.Categories(), ", "))
		}
		// Asking for a category runs it even if the configuration switched
		// the category off, but a rule the configuration disabled by name
		// stays off: it was disabled for a reason the flag does not revisit.
		enabledRules = enabledRules[:0:0]
		for _, rule := range categoryRules {
			if !cfg.IsRuleDisabled(rule.Category(), rule.Name()) && rules.SelectedByMode(cfg, rule.Category(), rule.Name(), flagFull) {
				enabledRules = append(enabledRules, rule)
			}
		}
	}

	if len(flagRules) > 0 {
		requested, err := requestedRules(flagRules)
		if err != nil {
			return nil, err
		}
		if flagDebug {
			for _, rule := range requested {
				fmt.Printf("DEBUG: Found rule %s in category %s\n", rule.Name(), rule.Category())
			}
		}
		enabledRules = requested
	}

	if flagVerbose {
		fmt.Printf("Running %d rules...\n", len(enabledRules))
	}

	return enabledRules, nil
}

// withBroadExclusion adds broad-exclusion to a run of the configured rules
// when the configuration switches it off. Its category holds the rules that
// watch suppressions, so switching the category off would take away the
// watch, and the report of that switch, in one line: broad-exclusion runs
// and reports it. Switched off by name, it runs to report only that
// (broadExclusionFindings).
func withBroadExclusion(enabled []rules.Rule) []rules.Rule {
	broad, ok := rules.Get(broadExclusionRule)
	if !ok || (rules.IsFullOnly(broadExclusionRule) && !flagFull) || slices.ContainsFunc(enabled, func(rule rules.Rule) bool { return rule.Name() == broadExclusionRule }) {
		return enabled
	}
	enabled = append(slices.Clone(enabled), broad)
	slices.SortFunc(enabled, func(a, b rules.Rule) int {
		return cmp.Or(cmp.Compare(a.Category(), b.Category()), cmp.Compare(a.Name(), b.Name()))
	})
	return enabled
}

// requestedRules resolves the --rule names, each once, in the order given.
func requestedRules(names []string) ([]rules.Rule, error) {
	var requested []rules.Rule
	seen := make(map[string]bool)
	for _, name := range names {
		rule, ok := rules.Get(name)
		if !ok {
			return nil, fmt.Errorf("unknown rule %q; run 'glint rules' to list them", name)
		}
		if !seen[name] {
			seen[name] = true
			requested = append(requested, rule)
		}
	}
	return requested, nil
}

func walkWithWalker(walker *core.Walker) ([]*core.FileContext, *core.Walker, error) {
	contexts, walkErrors := walker.WalkSync()
	sort.Slice(contexts, func(i, j int) bool { return contexts[i].Path < contexts[j].Path })

	if flagVerbose {
		stats := walker.Stats()
		fmt.Printf("Found %d files to analyze\n", stats.TotalFiles)
	}

	if len(walkErrors) > 0 {
		// Несогласованное дерево (исторический срез, битый симлинк, файл без
		// прав) не должно останавливать анализ целиком: под флагом файлы,
		// которые не читаются, называются и пропускаются.
		if !flagTolerant {
			return nil, walker, fmt.Errorf("walk project files: %w", errors.Join(walkErrors...))
		}
		fmt.Fprintf(os.Stderr, "Skipped %d unreadable file(s)\n", len(walkErrors))
		if flagVerbose {
			for _, walkErr := range walkErrors {
				fmt.Fprintf(os.Stderr, "  %v\n", walkErr)
			}
		}
	}

	return contexts, walker, nil
}

// analyzedFiles counts the files the analysis of the root reads: its
// contexts and the instruction files kept for the rules that measure them.
func (p *preparedRoot) analyzedFiles() int {
	return len(p.contexts) + len(p.excludedInstructions) + len(p.ticketFiles)
}

// preparedRoot is a walked project root ready for analysis.
type preparedRoot struct {
	contexts []*core.FileContext
	// ticketFiles are additional YAML files read only for ticket suppressions.
	ticketFiles []*core.FileContext
	// excludedInstructions are the Claude Code instruction files an exclude
	// pattern leaves out, kept for the rules that measure them; no other rule
	// sees them.
	excludedInstructions []*core.FileContext
	// rootFiles are every file of the root, for the rules that compare a
	// file with the rest of the project: the contexts themselves when the
	// whole root is walked; for a run over scopes, the root's other files
	// beside them.
	rootFiles []*core.FileContext
	walker    *core.Walker
	// project is the typed load, nil when no project rule runs, the root has
	// no Go files, or the cache holds the project findings for unchanged
	// inputs; the Go files have their syntax trees in every case.
	project *core.GoProjectContext
	// skipped are the packages left out of typed analysis.
	skipped []core.SkippedPackage
	cache   *resultCache
	// enabledRules excludes typed rules whose root-specific prerequisites are
	// absent, so they do not add per-file work to unrelated projects.
	enabledRules []rules.Rule
	// tools is what the rules that wait for a tool found before the load.
	tools toolFindings
}

// toolFindings are the findings of the ToolProcessRules that already ran.
type toolFindings struct {
	rules      []rules.Rule
	violations core.ViolationList
	panics     rulePanics
}

// runToolRules runs the rules that wait for a tool, one after another: each
// tool takes the threads of the run, and the memory of two would add up.
func runToolRules(contexts []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config) (toolFindings, error) {
	var done toolFindings
	for _, rule := range enabledRules {
		if _, ok := rule.(rules.ToolProcessRule); !ok {
			continue
		}
		only := []rules.Rule{rule}
		overrides, err := buildSeverityOverrides(cfg, only)
		if err != nil {
			return done, err
		}
		violations, panics, err := analyzeFilesContained(contexts, only, cfg, overrides, nil)
		if err != nil {
			return done, err
		}
		if err := validateFindingFiles(violations, only, contexts); err != nil {
			return done, err
		}
		done.rules = append(done.rules, rule)
		done.violations = append(done.violations, violations...)
		done.panics = append(done.panics, panics...)
	}
	return done, nil
}

// goProjectLoader loads the typed Go project and hashes the inputs of the load.
type goProjectLoader interface {
	Load(root string, contexts []*core.FileContext, opts core.GoProjectOptions) (*core.GoProjectContext, error)
	GoInputs(root string, contexts []*core.FileContext, tolerate bool) (string, bool, error)
}

// prepareAnalysis prepares a whole root.
func prepareAnalysis(loader goProjectLoader, projectRoot string, cfg *core.Config, enabledRules []rules.Rule, useCache bool) (*preparedRoot, error) {
	return prepareScopedAnalysis(loader, analysisRoot{dir: projectRoot}, cfg, enabledRules, useCache)
}

// parseFilesOutsideLoad gives the Go files of the modules the run does not
// touch their trees for the rules that compare a file with the root, as the
// cached path gives.
func parseFilesOutsideLoad(projectRoot string, rootFiles, loaded []*core.FileContext) error {
	if len(loaded) >= len(rootFiles) {
		return nil
	}
	inLoad := make(map[*core.FileContext]bool, len(loaded))
	for _, ctx := range loaded {
		inLoad[ctx] = true
	}
	others := slices.DeleteFunc(slices.Clone(rootFiles), func(ctx *core.FileContext) bool { return inLoad[ctx] })
	if err := core.ParseGoFiles(projectRoot, others, flagTolerant); err != nil {
		return fmt.Errorf("parse Go files of %s: %w", projectRoot, err)
	}
	return nil
}

// requiredFilePredicate returns a union of the enabled rules' path predicates.
// If any rule does not declare its inputs, the walk must retain its old scope.
func requiredFilePredicate(enabledRules []rules.Rule) (func(string) bool, bool) {
	if len(enabledRules) == 0 {
		return nil, false
	}
	predicates := make([]rules.RequiredFileRule, 0, len(enabledRules))
	for _, rule := range enabledRules {
		predicate, ok := rule.(rules.RequiredFileRule)
		if !ok {
			return nil, false
		}
		predicates = append(predicates, predicate)
	}
	return func(path string) bool {
		for _, predicate := range predicates {
			if predicate.RequiresFile(path) {
				return true
			}
		}
		return false
	}, true
}

func additionalFilePredicate(enabledRules []rules.Rule) (func(string) bool, bool) {
	predicates := make([]rules.AdditionalFileRule, 0, len(enabledRules))
	for _, rule := range enabledRules {
		if predicate, ok := rule.(rules.AdditionalFileRule); ok {
			predicates = append(predicates, predicate)
		}
	}
	if len(predicates) == 0 {
		return nil, false
	}
	return func(path string) bool {
		for _, predicate := range predicates {
			if predicate.RequiresAdditionalFile(path) {
				return true
			}
		}
		return false
	}, true
}

// sortWalked tells the files every rule reads from those walked for one rule
// only.
func (p *preparedRoot) sortWalked(walked []*core.FileContext) {
	for _, ctx := range walked {
		switch {
		case p.walker.ExcludedInstruction(ctx.Path):
			p.excludedInstructions = append(p.excludedInstructions, ctx)
		case p.walker.TicketFile(ctx.Path):
			p.ticketFiles = append(p.ticketFiles, ctx)
		default:
			p.contexts = append(p.contexts, ctx)
		}
	}
}

// prepareScopedAnalysis walks the scopes of a root and loads what its rules
// need.
func prepareScopedAnalysis(loader goProjectLoader, root analysisRoot, cfg *core.Config, enabledRules []rules.Rule, useCache bool) (*preparedRoot, error) {
	projectRoot := root.dir
	projectRules, typedProjectRules, requireSSA := rootProjectRulePlan(enabledRules)
	var typedProjectImports []string
	for _, typedRule := range typedProjectRules {
		typedProjectImports = append(typedProjectImports, typedRule.TypedGoProjectImports()...)
	}
	slices.Sort(typedProjectImports)
	typedProjectImports = slices.Compact(typedProjectImports)
	slices.Sort(projectRules)
	projectRuleCount := len(projectRules)
	walker, err := scopedAnalysisWalker(projectRoot, root, cfg, enabledRules, typedProjectImports, projectRuleCount)
	if err != nil {
		return nil, err
	}
	walked, walker, err := walkWithWalker(walker)
	prepared := &preparedRoot{walker: walker}
	if err != nil {
		return prepared, err
	}
	prepared.sortWalked(walked)
	contexts := prepared.contexts
	compared := root.walkScopes() != nil && !root.alone // with the other files of the root
	typedProjectRules = typedProjectRulesForRun(typedProjectRules, contexts)
	if err := refuseOutsideModules(root, contexts, projectRuleCount > 0, typedProjectRules); err != nil {
		return prepared, err
	}
	typedFiles := contexts
	if len(typedProjectRules) > 0 && compared {
		if typedFiles, err = filesOfRoot(projectRoot, cfg, contexts, projectRuleCount == 0, typedProjectImports); err != nil {
			return prepared, err
		}
	}
	projectRules, prepared.enabledRules = selectTypedProjectRules(enabledRules, projectRules, typedProjectRules, typedFiles)
	if !hasGoFiles(contexts) {
		projectRules, prepared.enabledRules = projectRulesForRun(projectRules, prepared.enabledRules, contexts)
	}
	prepared.enabledRules = projectFilesRulesForRun(prepared.enabledRules, contexts)
	slices.Sort(projectRules)
	projectRuleCount = len(projectRules)
	// A run over some files of the root judges them against the whole root:
	// the project rules load and analyze all of it and report on the run's
	// files, the rules that compare a file with the project index all of it.
	prepared.rootFiles = contexts
	if compared && (projectRuleCount > 0 || slices.ContainsFunc(prepared.enabledRules, comparesWithRoot)) {
		if len(typedProjectRules) > 0 {
			prepared.rootFiles = typedFiles
		} else {
			if prepared.rootFiles, err = filesOfRoot(projectRoot, cfg, contexts, projectRuleCount == 0, nil); err != nil {
				return prepared, err
			}
		}
	}
	if prepared.tools, err = runToolRules(contexts, prepared.enabledRules, cfg); err != nil {
		return prepared, err
	}
	// Дерево без Go-файлов (например, frontend): Go-project правилам нечего
	// анализировать, а загрузка Go-контекста упала бы с "no packages found".
	needProject := projectRuleCount > 0 && hasGoFiles(prepared.rootFiles)
	if useCache {
		prepared.cache = openRootCache(projectRoot, root.walkScopes(), cfg, needProject)
	}
	if !needProject {
		// The Go files of the root outside a run without Go files get their
		// trees here, as the load would give them.
		if !hasGoFiles(contexts) && len(prepared.rootFiles) > len(contexts) && hasGoFiles(prepared.rootFiles) {
			if err := core.ParseGoFiles(projectRoot, prepared.rootFiles, flagTolerant); err != nil {
				return prepared, fmt.Errorf("parse Go files of %s: %w", projectRoot, err)
			}
		}
		return prepared, nil
	}
	loaded := prepared.rootFiles
	if len(prepared.rootFiles) > len(contexts) && hasGoFiles(contexts) {
		if loaded, err = core.FilesOfRunModules(projectRoot, contexts, prepared.rootFiles, flagTolerant); err != nil {
			return prepared, fmt.Errorf("find the Go modules of the run: %w", err)
		}
	}
	if hit, err := prepared.cachedProject(loader, projectRoot, loaded, projectRules, prepared.enabledRules, reportScopeKey(contexts, prepared.rootFiles)); err != nil || hit {
		return prepared, err
	}
	project, err := loader.Load(projectRoot, loaded, core.GoProjectOptions{
		RequireSSA:             requireSSA,
		TolerateBrokenPackages: flagTolerant,
	})
	if err != nil {
		return prepared, fmt.Errorf("load Go project context: %w", err)
	}
	if err := parseFilesOutsideLoad(projectRoot, prepared.rootFiles, loaded); err != nil {
		return prepared, err
	}
	prepared.project = project
	prepared.skipped = project.SkippedPackages
	reportSkippedPackages(prepared.skipped, cfg.Settings.Output)
	return prepared, nil
}

// refuseOutsideModules refuses the Go files of a run over some files of a root
// that no module holds, as the load for the project rules, or for the typed
// rules these files need, would. It comes before the root is read: without a
// configuration that is any directory, such as one of temporary files.
func refuseOutsideModules(root analysisRoot, contexts []*core.FileContext, projectRules bool, typedRules []rules.TypedGoProjectRule) error {
	if flagTolerant || root.walkScopes() == nil || !hasGoFiles(contexts) {
		return nil
	}
	if !projectRules && !slices.ContainsFunc(typedRules, func(rule rules.TypedGoProjectRule) bool { return rule.NeedsTypedGoProject(contexts) }) {
		return nil
	}
	if _, err := core.FilesOfRunModules(root.dir, contexts, nil, false); err != nil {
		return fmt.Errorf("find the Go modules of the run: %w", err)
	}
	return nil
}

// ticketFilesWanted reports whether the walk must also read YAML files for
// exception-ticket-closed. The user config is read only when that rule runs,
// so a broken config does not fail a run without it.
func ticketFilesWanted(enabledRules []rules.Rule) (bool, error) {
	if !slices.ContainsFunc(enabledRules, func(rule rules.Rule) bool {
		_, ok := rule.(*deadcode.ExceptionTicketClosedRule)
		return ok
	}) {
		return false, nil
	}
	configured, err := deadcode.TicketsConfigured()
	if err != nil {
		return false, fmt.Errorf("configure ticket files: %w", err)
	}
	return configured, nil
}

func scopedAnalysisWalker(projectRoot string, root analysisRoot, cfg *core.Config, enabledRules []rules.Rule, typedImports []string, projectRuleCount int) (*core.Walker, error) {
	walker := core.NewWalker(projectRoot, cfg).WithGoParsing(projectRuleCount == 0).
		WithGoImportPaths(typedImports).WithScopes(root.walkScopes()).
		WithExcludedInstructions(slices.ContainsFunc(enabledRules, rules.ReadsExcludedInstructions))
	required, hasRequired := requiredFilePredicate(enabledRules)
	if hasRequired {
		walker.WithRequiredFilePredicate(required)
	}
	ticketsConfigured, err := ticketFilesWanted(enabledRules)
	if err != nil {
		return nil, err
	}
	extraFiles, hasAdditional := additionalFilePredicate(enabledRules)
	if ticketsConfigured {
		walker.WithTicketFilePredicate(func(path string) bool {
			if core.IsGraftConfigName(filepath.Base(path)) {
				return false
			}
			ext := strings.ToLower(filepath.Ext(path))
			return ext == ".yaml" || ext == ".yml"
		})
	}
	if ticketsConfigured || hasAdditional {
		walker.WithAdditionalFilePredicate(func(path string) bool {
			if hasAdditional && extraFiles(path) {
				return true
			}
			if !ticketsConfigured {
				return false
			}
			ext := strings.ToLower(filepath.Ext(path))
			return ext == ".yaml" || ext == ".yml"
		})
	}
	return walker, nil
}

func rootProjectRulePlan(enabledRules []rules.Rule) ([]string, []rules.TypedGoProjectRule, bool) {
	var projectRules []string
	var typedRules []rules.TypedGoProjectRule
	requireSSA := false
	for _, rule := range enabledRules {
		if projectRule, ok := rule.(rules.GoProjectRule); ok {
			projectRules = append(projectRules, rule.Name())
			requireSSA = requireSSA || projectRule.RequiresSSA()
			continue
		}
		if typedRule, ok := rule.(rules.TypedGoProjectRule); ok {
			typedRules = append(typedRules, typedRule)
		}
	}
	return projectRules, typedRules, requireSSA
}

// projectRulesForRun keeps Go project rules only when the run includes a file
// kind they can report on. Undeclared rules may report on any file.
func projectRulesForRun(projectRuleNames []string, enabledRules []rules.Rule, contexts []*core.FileContext) ([]string, []rules.Rule) {
	wanted := make(map[string]bool, len(projectRuleNames))
	for _, name := range projectRuleNames {
		wanted[name] = true
	}
	keptNames := make([]string, 0, len(projectRuleNames))
	keptRules := make([]rules.Rule, 0, len(enabledRules))
	for _, rule := range enabledRules {
		if _, isProject := rule.(rules.GoProjectRule); !isProject || !wanted[rule.Name()] || projectRuleReportsOnRun(rule, contexts) {
			keptRules = append(keptRules, rule)
			continue
		}
		delete(wanted, rule.Name())
	}
	for _, name := range projectRuleNames {
		if wanted[name] {
			keptNames = append(keptNames, name)
		}
	}
	return keptNames, keptRules
}

func projectRuleReportsOnRun(rule rules.Rule, contexts []*core.FileContext) bool {
	declared, ok := rule.(rules.FindingFileRule)
	if !ok {
		return true
	}
	return slices.ContainsFunc(contexts, declared.ReportsOn)
}

func typedProjectRulesForRun(typedRules []rules.TypedGoProjectRule, contexts []*core.FileContext) []rules.TypedGoProjectRule {
	return slices.DeleteFunc(typedRules, func(rule rules.TypedGoProjectRule) bool {
		return !projectRuleReportsOnRun(rule, contexts)
	})
}

func projectFilesRulesForRun(enabledRules []rules.Rule, contexts []*core.FileContext) []rules.Rule {
	return slices.DeleteFunc(enabledRules, func(rule rules.Rule) bool {
		projectFilesRule, ok := rule.(rules.ProjectFilesRule)
		if !ok {
			return false
		}
		declared, ok := projectFilesRule.(rules.FindingFileRule)
		if !ok {
			return false
		}
		return !slices.ContainsFunc(contexts, declared.ReportsOn)
	})
}

func selectTypedProjectRules(enabledRules []rules.Rule, projectRules []string, typedRules []rules.TypedGoProjectRule, files []*core.FileContext) ([]string, []rules.Rule) {
	required := make(map[string]bool, len(typedRules))
	for _, rule := range typedRules {
		if rule.NeedsTypedGoProject(files) {
			projectRules = append(projectRules, rule.Name())
			required[rule.Name()] = true
		}
	}
	active := make([]rules.Rule, 0, len(enabledRules))
	for _, rule := range enabledRules {
		if _, typed := rule.(rules.TypedGoProjectRule); typed && !required[rule.Name()] {
			continue
		}
		active = append(active, rule)
	}
	return projectRules, active
}

// inRun keeps the findings and suppressions of the run's files.
func inRun(list core.ViolationList, contexts []*core.FileContext) core.ViolationList {
	run := make(map[string]bool, len(contexts))
	for _, ctx := range contexts {
		run[ctx.RelPath] = true
	}
	return slices.DeleteFunc(list, func(v *core.Violation) bool { return !run[v.File] })
}

// comparesWithRoot reports a rule that compares a file with the rest of the
// project.
func comparesWithRoot(rule rules.Rule) bool {
	_, ok := rule.(rules.ProjectFilesRule)
	return ok
}

// filesOfRoot walks the whole root for a run over some of its files: the
// files of the run stand for themselves, so a rule that indexes the root
// sees the same contexts it then analyzes.
func filesOfRoot(projectRoot string, cfg *core.Config, run []*core.FileContext, parseGo bool, importPaths []string) ([]*core.FileContext, error) {
	walked, _, err := walkWithWalker(core.NewWalker(projectRoot, cfg).WithGoParsing(parseGo).WithGoImportPaths(importPaths))
	if err != nil {
		return nil, fmt.Errorf("walk the root for the rules that compare a file with it: %w", err)
	}
	inRun := make(map[string]*core.FileContext, len(run))
	for _, ctx := range run {
		inRun[ctx.Path] = ctx
	}
	for i, ctx := range walked {
		if own, ok := inRun[ctx.Path]; ok {
			walked[i] = own
			delete(inRun, ctx.Path)
		}
	}
	for _, ctx := range run {
		if inRun[ctx.Path] != nil {
			walked = append(walked, ctx)
		}
	}
	return walked, nil
}

// cachedProject takes the project findings from the cache when no input of
// the typed load changed and the same project rules run, and gives the Go files the syntax trees the load
// would have given them. An input hash that cannot be computed is reported and
// the project is loaded.
func (p *preparedRoot) cachedProject(loader goProjectLoader, projectRoot string, loaded []*core.FileContext, projectRules []string, enabledRules []rules.Rule, reportScope string) (bool, error) {
	if p.cache == nil {
		return false, nil
	}
	inputs, cacheable, err := loader.GoInputs(projectRoot, loaded, flagTolerant)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: project findings of %s not cached: %v\n", projectRoot, err)
		p.cache.projectMiss = "inputs-error"
		return false, nil
	}
	if !cacheable {
		p.cache.projectMiss = "uncacheable"
		return false, nil
	}
	hit := p.cache.keyProject(projectRoot, inputs, projectRules, enabledRules, reportScope)
	if hit == nil {
		return false, nil
	}
	canSkipLoad := true
	for _, rule := range enabledRules {
		if _, keyed := slices.BinarySearch(projectRules, rule.Name()); keyed && !p.cache.projectRuleReusable(rule) {
			canSkipLoad = false
		}
		if _, ok := rule.(rules.CachedProjectFilesRule); ok && !p.cache.projectStateReusable(rule) {
			canSkipLoad = false
		}
	}
	if !canSkipLoad {
		return false, nil
	}
	if err := core.ParseGoFiles(projectRoot, p.rootFiles, flagTolerant); err != nil {
		return false, fmt.Errorf("parse Go files of %s: %w", projectRoot, err)
	}
	return true, nil
}

func reportScopeKey(contexts, rootFiles []*core.FileContext) string {
	if contextsCoverRoot(contexts, rootFiles) {
		return ""
	}
	paths := make([]string, 0, len(contexts))
	for _, file := range contexts {
		paths = append(paths, file.RelPath)
	}
	slices.Sort(paths)
	sum := sha256.Sum256([]byte(strings.Join(paths, "\x00")))
	return hex.EncodeToString(sum[:])
}

// reportSkippedPackages keeps a tolerated load honest: whatever was left out of
// typed analysis is named, so findings are never read as full coverage.
func reportSkippedPackages(skipped []core.SkippedPackage, outputFormat string) {
	if len(skipped) == 0 {
		return
	}
	if outputFormat == "json" {
		return
	}
	fmt.Fprintf(os.Stderr, "Skipped %d package(s) that do not type-check; their files are analyzed without type information\n", len(skipped))
	if !flagVerbose {
		return
	}
	for _, pkg := range skipped {
		fmt.Fprintf(os.Stderr, "  %s: %s\n", pkg.PkgPath, pkg.Reason)
	}
}

// severityOverrides maps a rule name to the severity configured for it. It is
// resolved once per project root so that analysis never has to parse — and
// never has to silently ignore — a severity string.
type severityOverrides map[string]core.Severity

func buildSeverityOverrides(cfg *core.Config, enabledRules []rules.Rule) (severityOverrides, error) {
	overrides := make(severityOverrides)
	for _, rule := range enabledRules {
		severity, ok, err := cfg.SeverityOverrideFor(rule.Category(), rule.Name())
		if err != nil {
			return nil, fmt.Errorf("severity for rule %q: %w", rule.Name(), err)
		}
		if ok {
			overrides[rule.Name()] = severity
		}
	}
	return overrides, nil
}

// apply overrides the violation's severity when the configuration asks for it.
func (o severityOverrides) apply(violation *core.Violation) {
	if severity, ok := o[violation.Rule]; ok {
		violation.Severity = severity
	}
}

// severity is the severity a finding of the rule rated found is reported
// with.
func (o severityOverrides) severity(rule string, found core.Severity) core.Severity {
	if severity, ok := o[rule]; ok {
		return severity
	}
	return found
}

// analyzeFiles runs every rule over every file. Stateless rules run in
// parallel across files; rules that accumulate cross-file state run in a fixed
// file order afterwards. Findings are collected per (file, rule) and only then
// flattened, so the output does not depend on scheduling.
// analyzeFiles runs the file rules. With a cache, an unchanged file gets the
// stored findings of its file-local rules back, and every file's findings are
// stored for the next run.
func analyzeFiles(contexts []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config, overrides severityOverrides, cache *resultCache) (core.ViolationList, error) {
	violations, panics, err := analyzeFilesContained(contexts, enabledRules, cfg, overrides, cache)
	if err != nil {
		return nil, err
	}
	if len(panics) > 0 {
		return nil, panics
	}
	return violations, nil
}

// analyzeFilesContained runs the file rules; a rule panic is returned apart
// from the findings of the other rules, and a file with one is not cached.
func analyzeFilesContained(contexts []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config, overrides severityOverrides, cache *resultCache) (core.ViolationList, rulePanics, error) {
	for _, rule := range enabledRules {
		if tool, ok := rule.(rules.ExternalToolRule); ok {
			if err := tool.CheckTools(contexts); err != nil {
				return nil, nil, fmt.Errorf("rule %s: %w", rule.Name(), err)
			}
		}
	}
	if len(contexts) == 0 || len(enabledRules) == 0 {
		return nil, nil, nil
	}

	stateful := make([]bool, len(enabledRules))
	for i, rule := range enabledRules {
		_, stateful[i] = rule.(rules.StatefulRule)
	}

	found := make([][]core.ViolationList, len(contexts))
	for i := range found {
		found[i] = make([]core.ViolationList, len(enabledRules))
	}
	failures := make([]error, len(contexts))
	panicked := make([]rulePanics, len(contexts))

	local, keys := fileCacheRules(cache, enabledRules, contexts[0].ProjectRoot)
	var contents [][sha256.Size]byte
	var reuse []map[string][]core.Violation
	if cache != nil {
		contents = make([][sha256.Size]byte, len(contexts))
		reuse = make([]map[string][]core.Violation, len(contexts))
		for i, ctx := range contexts {
			if hash, ok := cache.rootContentHashes[ctx.RelPath]; ok {
				contents[i] = hash
			} else {
				contents[i] = sha256.Sum256(ctx.Content)
			}
			reuse[i] = cache.lookup(ctx.RelPath, contents[i], keys)
		}
	}

	run := fileRulesRun{rules: enabledRules, isStateful: stateful, local: local, reuse: reuse, cfg: cfg, overrides: overrides}
	run.runStateless(contexts, found, failures, panicked)
	run.runStateful(contexts, found, failures, panicked)
	if err := errors.Join(failures...); err != nil {
		return nil, nil, err
	}
	var panics rulePanics
	for _, filePanics := range panicked {
		panics = append(panics, filePanics...)
	}
	if cache != nil {
		for fileIndex, ctx := range contexts {
			if len(panicked[fileIndex]) == 0 {
				cache.storeFile(ctx.RelPath, contents[fileIndex], enabledRules, local, found[fileIndex], reuse[fileIndex], keys)
			}
		}
	}

	var allViolations core.ViolationList
	for _, perRule := range found {
		for _, violations := range perRule {
			allViolations = append(allViolations, violations...)
		}
	}
	return allViolations, panics, nil
}

// fileCacheRules identifies file findings reusable with the additional inputs
// declared by a rule. Project and stateful rules cannot use the file cache.
func fileCacheRules(cache *resultCache, enabled []rules.Rule, root string) ([]bool, map[string]string) {
	local := fileLocalRules(enabled)
	if cache == nil {
		return local, nil
	}
	keys := cache.fingerprints(enabled)
	for i, rule := range enabled {
		input, ok := rule.(rules.CacheInputRule)
		if !ok {
			continue
		}
		if _, stateful := rule.(rules.StatefulRule); stateful {
			continue
		}
		if _, project := rule.(rules.GoProjectRule); project {
			continue
		}
		reader, reads := rule.(rules.ReadsOtherFiles)
		if !reads || !reader.ReadsOtherFiles() {
			continue
		}
		value, err := input.CacheInputs(root)
		if err != nil {
			if flagTiming || flagVerbose {
				fmt.Fprintf(os.Stderr, "result cache: %s inputs unavailable: %v\n", rule.Name(), err)
			}
			continue
		}
		sum := sha256.Sum256([]byte(keys[rule.Name()] + "\x00" + value))
		keys[rule.Name()] = fmt.Sprintf("%x", sum)
		local[i] = true
	}
	return local, keys
}

// recordRuleFailure files the error of one rule on one file: a panic apart,
// any other failure into the run's failures.
func recordRuleFailure(fileIndex int, err error, failures []error, panicked []rulePanics) {
	p, other := splitRulePanic(err)
	if p != nil {
		panicked[fileIndex] = append(panicked[fileIndex], p)
	}
	failures[fileIndex] = errors.Join(failures[fileIndex], other)
}

// fileRulesRun is one pass of the file rules. reuse, when set, holds per file
// the cached findings by rule name; a file-local rule found there is not run.
// Each goroutine owns its own cells of the result matrix, so no
// synchronization is needed beyond waiting for them.
type fileRulesRun struct {
	rules      []rules.Rule
	isStateful []bool
	local      []bool
	reuse      []map[string][]core.Violation
	cfg        *core.Config
	overrides  severityOverrides
}

// runStateless runs the stateless rules, the files side by side.
func (s fileRulesRun) runStateless(contexts []*core.FileContext, found [][]core.ViolationList, failures []error, panicked []rulePanics) {
	inParallel(len(contexts), func(fileIndex int) {
		for ruleIndex, rule := range s.rules {
			if s.isStateful[ruleIndex] {
				continue
			}
			if s.local[ruleIndex] && s.reuse != nil {
				if stored, ok := s.reuse[fileIndex][rule.Name()]; ok {
					found[fileIndex][ruleIndex] = core.ViolationListOf(stored)
					continue
				}
			}
			violations, err := runRule(contexts[fileIndex], rule, s.cfg, s.overrides)
			found[fileIndex][ruleIndex] = violations
			recordRuleFailure(fileIndex, err, failures, panicked)
		}
	})
}

// runStateful runs the stateful rules side by side: the state is each rule's
// own, and a rule still sees the files one after another in their order.
func (s fileRulesRun) runStateful(contexts []*core.FileContext, found [][]core.ViolationList, failures []error, panicked []rulePanics) {
	errs := make([][]error, len(s.rules))
	inParallel(len(s.rules), func(ruleIndex int) {
		if !s.isStateful[ruleIndex] {
			return
		}
		errs[ruleIndex] = make([]error, len(contexts))
		for fileIndex, ctx := range contexts {
			found[fileIndex][ruleIndex], errs[ruleIndex][fileIndex] = runRule(ctx, s.rules[ruleIndex], s.cfg, s.overrides)
		}
	})
	for _, ruleErrs := range errs {
		for fileIndex, err := range ruleErrs {
			recordRuleFailure(fileIndex, err, failures, panicked)
		}
	}
}

// inParallel calls f for 0..n-1 on a goroutine per thread the run may use.
func inParallel(n int, f func(i int)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), n) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				f(i)
			}
		})
	}
	wg.Wait()
}

// runRule applies one rule to one file and filters the findings the same way
// for every caller: generated files, rule exceptions, inline suppression,
// severity overrides. A panicking rule fails the run with the rule and the
// file named, instead of a bare stack trace from a worker goroutine.
func runRule(ctx *core.FileContext, rule rules.Rule, cfg *core.Config, overrides severityOverrides) (kept core.ViolationList, err error) {
	if ctx.IsGenerated() {
		return nil, nil
	}
	fileException, excepted := cfg.FileException(rule.Category(), rule.Name(), ctx.RelPath)

	defer timings.track(rule.Name(), ctx.RelPath)()
	defer func() {
		if recovered := recover(); recovered != nil {
			kept = nil
			err = &rulePanic{rule: rule.Name(), file: ctx.RelPath, value: recovered, stack: debug.Stack()}
		}
	}()
	violations := rule.AnalyzeFile(ctx)
	if excepted {
		// Markers in the file are not judged: drop the ones the rule consulted.
		ctx.TakeSuppressionHits(rule.Name())
		return fileExceptionSuppression(cfg, ctx.RelPath, rule, fileException, violations, overrides), nil
	}

	honorsSuppression := rules.HonorsSuppression(rule)
	kept = make(core.ViolationList, 0, len(violations))
	for _, violation := range violations {
		ctx.AnnotateFunction(violation)
		// A silenced finding is rated as it would be reported.
		overrides.apply(violation)
		if suppression := exceptionSuppression(cfg, rule, ctx.RelPath, violation); suppression != nil {
			kept = append(kept, suppression)
			continue
		}
		if honorsSuppression && ctx.SuppressesFinding(violation.Line, rule.Name(), violation.Severity) {
			continue
		}
		kept = append(kept, violation)
	}
	kept = append(kept, inlineSuppressions(ctx, rule, overrides)...)
	if len(kept) == 0 {
		return nil, nil
	}
	return kept, nil
}

// exceptionSuppression returns the suppression entry of a finding a configured
// exception silences, nil when none does; it carries the finding's severity
// and, for a finding about a marker, the marker's rules.
func exceptionSuppression(cfg *core.Config, rule rules.Rule, relPath string, violation *core.Violation) *core.Violation {
	exc, ok := cfg.MatchingException(rule.Category(), rule.Name(), relPath, violation)
	if !ok {
		return nil
	}
	entry := core.NewSuppressionEntry(rule.Name(), rule.Category(), relPath, violation.Line, violation.Severity, core.SuppressionExceptionPrefix+cfg.ExceptionKey(exc))
	entry.MarkerRules = violation.MarkerRules
	return entry
}

// fileExceptionSuppression returns the suppression entries of a file a
// file-only exception keeps the rule off, when the rule found anything there:
// the rule runs on such a file only for stale-suppression to know whether the
// exception silences something. There is one entry per line with a finding,
// with the highest severity found on it as it would be reported and the
// rules of the markers the findings there are about.
func fileExceptionSuppression(cfg *core.Config, relPath string, rule rules.Rule, exc core.Exception, violations []*core.Violation, overrides severityOverrides) core.ViolationList {
	var entries core.ViolationList
	at := map[int]*core.Violation{}
	for _, violation := range violations {
		severity := overrides.severity(rule.Name(), violation.Severity)
		if entry, ok := at[violation.Line]; ok {
			entry.Severity = max(entry.Severity, severity)
			entry.MarkerRules = append(entry.MarkerRules, violation.MarkerRules...)
			continue
		}
		entry := core.NewSuppressionEntry(rule.Name(), rule.Category(), relPath, violation.Line, severity, core.SuppressionExceptionPrefix+cfg.ExceptionKey(exc))
		entry.MarkerRules = slices.Clone(violation.MarkerRules)
		at[violation.Line] = entry
		entries = append(entries, entry)
	}
	return entries
}

// inlineSuppressions turns the markers that silenced the rule's findings in
// the file — in the rule itself or above — into suppression entries, each
// with the highest severity of what it silenced, as the configuration
// reports it: a severity set for the rule replaces the one the rule rated
// the marker with on its own, as it replaces the findings'. A marker the
// rule consulted unrated silenced a finding of the rule's severity.
func inlineSuppressions(ctx *core.FileContext, rule rules.Rule, overrides severityOverrides) core.ViolationList {
	var entries core.ViolationList
	for _, hit := range ctx.TakeSuppressions(rule.Name()) {
		severity := hit.Severity
		if !hit.Rated {
			severity = rule.DefaultSeverity()
		}
		severity = overrides.severity(rule.Name(), severity)
		entries = append(entries, core.NewSuppressionEntry(rule.Name(), rule.Category(), ctx.RelPath, hit.Line, severity, core.SuppressionInline))
	}
	return entries
}

func hasGoFiles(contexts []*core.FileContext) bool {
	for _, ctx := range contexts {
		if ctx != nil && ctx.IsGoFile() {
			return true
		}
	}
	return false
}

func analyzeProject(contexts []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config, project *core.GoProjectContext, cache *resultCache) (core.ViolationList, error) {
	violations, panics, err := analyzeProjectContained(contexts, contexts, enabledRules, enabledRules, cfg, project, cache)
	if err != nil {
		return nil, err
	}
	if len(panics) > 0 {
		return nil, panics
	}
	return violations, nil
}

// analyzePrepared analyzes a prepared root: every rule on its files, and the
// rules that measure instruction files on the ones an exclude pattern leaves
// out.
func analyzePrepared(prepared *preparedRoot, enabledRules []rules.Rule, cfg *core.Config) (core.ViolationList, rulePanics, error) {
	originalEnabledRules := enabledRules
	if prepared.enabledRules != nil {
		enabledRules = prepared.enabledRules
	}
	toRun := slices.DeleteFunc(slices.Clone(enabledRules), func(rule rules.Rule) bool { return slices.Contains(prepared.tools.rules, rule) })
	violations, panics, err := analyzeProjectContained(prepared.contexts, prepared.rootFiles, toRun, originalEnabledRules, cfg, prepared.project, prepared.cache)
	violations = append(violations, prepared.tools.violations...)
	panics = append(panics, prepared.tools.panics...)
	if err != nil {
		return violations, panics, err
	}
	templateFindings, templatePanics, err := analyzeTemplateJavaScript(prepared.contexts, enabledRules, cfg)
	if err != nil {
		return nil, append(panics, templatePanics...), err
	}
	violations = violations.AppendNew(templateFindings)
	panics = append(panics, templatePanics...)
	if len(prepared.excludedInstructions) == 0 {
		return violations, panics, nil
	}
	readers := slices.DeleteFunc(slices.Clone(enabledRules), func(rule rules.Rule) bool {
		return !rules.ReadsExcludedInstructions(rule) || panics.lostIndex(rule)
	})
	overrides, err := buildSeverityOverrides(cfg, readers)
	if err != nil {
		return nil, nil, err
	}
	kept, keptPanics, err := analyzeFilesContained(prepared.excludedInstructions, readers, cfg, overrides, prepared.cache)
	if err != nil {
		return nil, nil, err
	}
	violations = append(violations, kept...)
	// A marker there hides what a reader that honors markers reports, so it
	// is judged too.
	var honoring []string
	for _, rule := range readers {
		if rules.HonorsSuppression(rule) {
			honoring = append(honoring, rule.Name())
		}
	}
	readOnlyFindings, readOnlySuppressions := readOnlySuppressionsWithoutReason(enabledRules, cfg, prepared.excludedInstructions, honoring)
	violations = append(violations, readOnlyFindings...)
	violations = append(violations, readOnlySuppressions...)
	return violations, append(panics, keptPanics...), validateFindingFiles(kept, readers, prepared.excludedInstructions)
}

func analyzeTemplateJavaScript(contexts []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config) (core.ViolationList, rulePanics, error) {
	var virtual []*core.FileContext
	for _, ctx := range contexts {
		virtual = append(virtual, core.ExtractTemplateJavaScript(ctx)...)
	}
	if len(virtual) == 0 {
		return nil, nil, nil
	}
	var findings core.ViolationList
	var panics rulePanics
	for _, rule := range enabledRules {
		if !rules.FileLocal(rule) {
			continue
		}
		if _, typed := rule.(rules.TypedGoProjectRule); typed {
			continue
		}
		if _, projectFiles := rule.(rules.ProjectFilesRule); projectFiles {
			continue
		}
		if _, external := rule.(rules.ExternalToolRule); external {
			continue
		}
		eligible := virtual
		if declared, ok := rule.(rules.FindingFileRule); ok {
			eligible = slices.DeleteFunc(slices.Clone(virtual), func(ctx *core.FileContext) bool {
				return !declared.ReportsOn(ctx)
			})
		}
		if len(eligible) == 0 {
			continue
		}
		found, failed, err := analyzeFilesContained(eligible, []rules.Rule{rule}, cfg, nil, nil)
		if err != nil {
			return findings, append(panics, failed...), err
		}
		findings = append(findings, found...)
		panics = append(panics, failed...)
	}
	return findings, panics, nil
}

// analyzeProjectContained runs the project and the file rules on contexts,
// the rules that compare a file with the project knowing rootFiles; a rule
// panic is returned apart from the findings of the other rules and is not
// cached.
func analyzeProjectContained(contexts, rootFiles []*core.FileContext, enabledRules, rootEnabledRules []rules.Rule, cfg *core.Config, project *core.GoProjectContext, cache *resultCache) (core.ViolationList, rulePanics, error) {
	overrides, err := buildSeverityOverrides(cfg, enabledRules)
	if err != nil {
		return nil, nil, err
	}
	fullRoot := contextsCoverRoot(contexts, rootFiles)
	keyRootFileCache(cache, rootFiles, rootEnabledRules, cfg, fullRoot)
	fileRules := projectFilesRulesForRun(nonGoProjectRules(enabledRules), contexts)
	allViolations, panics, err := analyzeProjectRules(contexts, rootFiles, enabledRules, cfg, project, overrides, cache)
	if err != nil {
		return nil, panics, err
	}
	fileRules, panics, err = indexProjectRules(fileRules, rootFiles, cache, project, panics, allViolations)
	if err != nil {
		return nil, panics, err
	}
	cachedRootFindings := cachedRootProjectFindings(cache, enabledRules, contexts)
	fileViolations, filePanics, err := analyzeFilesContained(contexts, fileRules, cfg, overrides, cache)
	if err != nil {
		return nil, nil, err
	}
	storeRootProjectFindings(cache, fileRules, fileViolations, filePanics)
	allViolations = append(allViolations, cachedRootFindings...)
	allViolations = append(allViolations, fileViolations...)
	if err := validateFindingFiles(allViolations, enabledRules, contexts); err != nil {
		return nil, append(filePanics, panics...), err
	}
	return allViolations, append(filePanics, panics...), nil
}

// validateFindingFiles enforces each rule's declared finding-file predicate at
// the common boundary where project and file findings are combined.
func validateFindingFiles(violations core.ViolationList, enabledRules []rules.Rule, contexts []*core.FileContext) error {
	byName := make(map[string]rules.Rule, len(enabledRules))
	byPath := make(map[string]*core.FileContext, len(contexts))
	for _, rule := range enabledRules {
		byName[rule.Name()] = rule
	}
	for _, ctx := range contexts {
		byPath[filepath.Clean(ctx.RelPath)] = ctx
	}
	for _, violation := range violations {
		rule, ok := byName[violation.Rule]
		if !ok {
			continue
		}
		declared, ok := rule.(rules.FindingFileRule)
		if !ok {
			continue
		}
		ctx := byPath[filepath.Clean(violation.File)]
		if ctx != nil && !declared.ReportsOn(ctx) {
			return fmt.Errorf("rule %q reported a finding on %q but ReportsOn is false", violation.Rule, violation.File)
		}
	}
	return nil
}

func contextsCoverRoot(contexts, rootFiles []*core.FileContext) bool {
	if len(contexts) != len(rootFiles) {
		return false
	}
	seen := make(map[string]bool, len(contexts))
	for _, ctx := range contexts {
		seen[ctx.RelPath] = true
	}
	for _, ctx := range rootFiles {
		if !seen[ctx.RelPath] {
			return false
		}
	}
	return true
}

func keyRootFileCache(cache *resultCache, rootFiles []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config, fullRoot bool) {
	if cache == nil {
		return
	}
	allRules := sameRootRuleNames(enabledRules, rules.GetEnabled(cfg, flagFull))
	cache.rootRunComplete = fullRoot && allRules
	cache.rootScopeComplete = cache.scopeSpecific
	hashes := make(map[string][sha256.Size]byte, len(rootFiles))
	for _, ctx := range rootFiles {
		hashes[ctx.RelPath] = sha256.Sum256(ctx.Content)
	}
	cache.keyRootFiles(rootFiles, hashes, enabledRules)
}

func nonGoProjectRules(enabledRules []rules.Rule) []rules.Rule {
	fileRules := make([]rules.Rule, 0, len(enabledRules))
	for _, rule := range enabledRules {
		_, project := rule.(rules.GoProjectRule)
		_, otherFiles := rule.(rules.NonGoFilesRule)
		if !project || otherFiles {
			fileRules = append(fileRules, rule)
		}
	}
	return fileRules
}

func analyzeProjectRules(contexts, rootFiles []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config, project *core.GoProjectContext, overrides severityOverrides, cache *resultCache) (core.ViolationList, rulePanics, error) {
	cached := cache != nil && cache.projectHit != nil
	var findings core.ViolationList
	if cached {
		findings = core.ViolationListOf(cache.projectFindings(enabledRules))
	}
	var panics rulePanics
	if project != nil {
		toRun := enabledRules
		if cached {
			toRun = slices.DeleteFunc(slices.Clone(enabledRules), func(rule rules.Rule) bool {
				_, isProjectRule := rule.(rules.GoProjectRule)
				return !isProjectRule || cache.projectRuleReusable(rule)
			})
		}
		newFindings, newPanics, err := analyzeGoProjectRules(contexts, rootFiles, toRun, cfg, project, overrides)
		findings = append(findings, newFindings...)
		panics = append(panics, newPanics...)
		if err != nil {
			return nil, panics, err
		}
	} else if !cached && hasGoFiles(contexts) {
		for _, rule := range enabledRules {
			if _, ok := rule.(rules.GoProjectRule); ok {
				return nil, nil, fmt.Errorf("analyze Go project with rule %q: project context is nil", rule.Name())
			}
		}
	}
	return findings, panics, nil
}

func indexProjectRules(fileRules []rules.Rule, rootFiles []*core.FileContext, cache *resultCache, project *core.GoProjectContext, panics rulePanics, findings core.ViolationList) ([]rules.Rule, rulePanics, error) {
	indexed := fileRules[:0:0]
	indexes := make([]int, 0, len(fileRules))
	reusable := make([]bool, len(fileRules))
	for i, rule := range fileRules {
		if cache != nil && cache.rootRuleReusable(rule) {
			reusable[i] = true
			continue
		}
		if _, ok := rule.(rules.ProjectFilesRule); ok {
			indexes = append(indexes, i)
		}
	}
	results := runProjectFileIndexes(indexes, fileRules, rootFiles, cache)
	nextIndex := 0
	for i, rule := range fileRules {
		if reusable[i] {
			continue
		}
		if nextIndex >= len(indexes) || indexes[nextIndex] != i {
			indexed = append(indexed, rule)
			continue
		}
		result := results[nextIndex]
		nextIndex++
		if err := result.err; err != nil {
			return nil, nil, err
		}
		if indexPanic := result.panic; indexPanic != nil {
			panics = append(panics, indexPanic)
			continue
		}
		indexed = append(indexed, rule)
	}
	if cache == nil || project == nil || len(panics) != 0 {
		return indexed, panics, nil
	}
	state, statePanic, err := cachedProjectFilesState(indexed)
	if err != nil {
		return nil, panics, err
	}
	if statePanic != nil {
		panics = append(panics, statePanic)
		indexed = slices.DeleteFunc(indexed, panics.lostIndex)
	} else {
		cache.storeProject(findings, state)
	}
	return indexed, panics, nil
}

type projectFileIndexResult struct {
	panic *rulePanic
	err   error
}

// runProjectFileIndexes builds independent project-file indexes on the same
// bounded worker pool as Go project rules. Results remain keyed by rule index
// so panics and errors are handled in rule order by indexProjectRules.
func runProjectFileIndexes(indexes []int, list []rules.Rule, rootFiles []*core.FileContext, cache *resultCache) []projectFileIndexResult {
	results := make([]projectFileIndexResult, len(indexes))
	inParallel(len(indexes), func(n int) {
		results[n].panic, results[n].err = indexProjectFiles(list[indexes[n]], rootFiles, cache)
	})
	return results
}

func cachedRootProjectFindings(cache *resultCache, enabledRules []rules.Rule, contexts []*core.FileContext) core.ViolationList {
	var found core.ViolationList
	if cache == nil {
		return found
	}
	for _, rule := range enabledRules {
		if cache.rootRuleReusable(rule) {
			found = append(found, cache.rootRuleFindingsFor(rule, contexts)...)
		}
	}
	return found
}

func storeRootProjectFindings(cache *resultCache, fileRules []rules.Rule, violations core.ViolationList, panics rulePanics) {
	if cache == nil {
		return
	}
	rootFindings := make(map[string]core.ViolationList)
	for _, rule := range fileRules {
		if rootProjectRuleCacheable(rule) && cache.rootRuleFingerprints[rule.Name()] != "" {
			rootFindings[rule.Name()] = slices.DeleteFunc(slices.Clone(violations), func(v *core.Violation) bool { return v.Rule != rule.Name() })
		}
	}
	for _, name := range panics.rules() {
		delete(rootFindings, name)
	}
	cache.storeRootProjectResults(rootFindings)
}

func analyzeGoProjectRules(contexts, rootFiles []*core.FileContext, enabledRules []rules.Rule, cfg *core.Config, project *core.GoProjectContext, overrides severityOverrides) (core.ViolationList, rulePanics, error) {
	project.SetReportFiles(contexts)
	results := runProjectRules(enabledRules, project)
	var allViolations core.ViolationList
	var panics rulePanics
	for i, rule := range enabledRules {
		if _, ok := rule.(rules.GoProjectRule); !ok {
			continue
		}
		violations, err := results[i].violations, results[i].err
		p, err := splitRulePanic(err)
		if p != nil {
			panics = append(panics, p)
			continue
		}
		if err != nil {
			return nil, panics, fmt.Errorf("analyze Go project with rule %q: %w", rule.Name(), err)
		}
		for _, violation := range violations {
			if violation == nil {
				return nil, panics, fmt.Errorf("analyze Go project with rule %q: nil violation", rule.Name())
			}
			fileCtx, err := project.File(violation.File)
			if err != nil {
				return nil, panics, fmt.Errorf("map finding from Go project rule %q: %w", rule.Name(), err)
			}
			fileCtx.AnnotateFunction(violation)
			if fileCtx.IsGenerated() {
				continue
			}
			if exc, ok := cfg.FileException(rule.Category(), rule.Name(), fileCtx.RelPath); ok {
				allViolations = append(allViolations, fileExceptionSuppression(cfg, fileCtx.RelPath, rule, exc, []*core.Violation{violation}, overrides)...)
				continue
			}
			// A silenced finding is rated as it would be reported.
			overrides.apply(violation)
			if suppression := exceptionSuppression(cfg, rule, fileCtx.RelPath, violation); suppression != nil {
				allViolations = append(allViolations, suppression)
				continue
			}
			if rules.HonorsSuppression(rule) && fileCtx.SuppressesFinding(violation.Line, rule.Name(), violation.Severity) {
				continue
			}
			violation.File = fileCtx.RelPath
			allViolations = append(allViolations, violation)
		}
		for _, fileCtx := range project.Files {
			if !project.IsReportFile(fileCtx) {
				continue
			}
			allViolations = append(allViolations, inlineSuppressions(fileCtx, rule, overrides)...)
		}
	}
	if len(rootFiles) > len(contexts) {
		allViolations = inRun(allViolations, contexts)
	}
	return allViolations, panics, nil
}

// indexProjectFiles gives a project-files rule the root files, or the index a
// cached run kept. A panic becomes a rule panic: without its index the rule
// would judge the files against nothing.
func indexProjectFiles(rule rules.Rule, rootFiles []*core.FileContext, cache *resultCache) (indexPanic *rulePanic, err error) {
	projectFiles, ok := rule.(rules.ProjectFilesRule)
	if !ok {
		return nil, nil
	}
	if cache != nil && cache.rootRuleReusable(rule) {
		return nil, nil
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			indexPanic = &rulePanic{rule: rule.Name(), file: projectFilesPanic, value: recovered, stack: debug.Stack()}
		}
	}()
	if cached, ok := rule.(rules.CachedProjectFilesRule); ok && cache != nil && cache.projectStateReusable(rule) {
		if err := cached.RestoreProjectFiles(cache.projectHit.RuleState[rule.Name()]); err != nil {
			return nil, fmt.Errorf("restore cached project files for rule %q: %w", rule.Name(), err)
		}
		return nil, nil
	}
	projectFiles.UseProjectFiles(rootFiles)
	return nil, nil
}

// cachedProjectFilesState collects the indexes the project entry keeps; a
// panic of one rule leaves the entry unstored, as a panic always does.
func cachedProjectFilesState(list []rules.Rule) (state map[string][]byte, statePanic *rulePanic, err error) {
	state = make(map[string][]byte)
	for _, rule := range list {
		cached, ok := rule.(rules.CachedProjectFilesRule)
		if !ok {
			continue
		}
		data, err := func() (data []byte, err error) {
			defer func() {
				if recovered := recover(); recovered != nil {
					statePanic = &rulePanic{rule: rule.Name(), file: projectFilesCachePanic, value: recovered, stack: debug.Stack()}
				}
			}()
			return cached.CacheProjectFiles()
		}()
		if statePanic != nil {
			return nil, statePanic, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("cache project files for rule %q: %w", rule.Name(), err)
		}
		state[rule.Name()] = data
	}
	return state, nil, nil
}

// projectRuleResult is what one Go project rule returned.
type projectRuleResult struct {
	violations []*core.Violation
	err        error
}

// runProjectRules runs the Go project rules of list on a worker per thread
// the run may use: each rule reads the whole project, so one at a time they
// leave the other threads idle. The result of list[i] is at index i, empty
// for a rule that is not a project rule.
func runProjectRules(list []rules.Rule, project *core.GoProjectContext) []projectRuleResult {
	results := make([]projectRuleResult, len(list))
	inParallel(len(list), func(i int) {
		if projectRule, ok := list[i].(rules.GoProjectRule); ok {
			results[i].violations, results[i].err = runProjectRule(projectRule, project)
		}
	})
	return results
}

// runProjectRule runs one Go project rule; a panic becomes an error that names
// the rule.
func runProjectRule(rule rules.GoProjectRule, project *core.GoProjectContext) (violations []*core.Violation, err error) {
	defer timings.track(rule.Name(), "(go project)")()
	defer func() {
		if recovered := recover(); recovered != nil {
			violations = nil
			err = &rulePanic{rule: rule.Name(), file: "(go project)", value: recovered, stack: debug.Stack()}
		}
	}()
	return rule.AnalyzeGoProject(project)
}

func writeResults(w io.Writer, format string, report output.Report) error {
	switch format {
	case "json":
		out := output.NewJSONOutput().WithWriter(w)
		return out.WriteReport(report)
	case "summary":
		out := output.NewSummaryOutput().WithWriter(w)
		return out.WriteReport(report)
	case "console", "":
		out := output.NewConsoleOutput().
			WithWriter(w).
			WithNoColor(flagNoColor)
		return out.WriteReport(report)
	default:
		return fmt.Errorf("unknown output format %q (known: %s)", format, strings.Join(core.OutputFormats, ", "))
	}
}

func runRules(_ *cobra.Command, args []string) error {
	if len(args) == 1 {
		return showRule(args[0])
	}
	allRules := rules.All()

	if flagCategory != "" {
		allRules = rules.GetByCategory(flagCategory)
	}

	if len(allRules) == 0 {
		fmt.Println("No rules found.")
		return nil
	}

	fmt.Println("AVAILABLE RULES")
	fmt.Println("===============")
	fmt.Println()

	currentCategory := ""
	for _, r := range allRules {
		if r.Category() != currentCategory {
			currentCategory = r.Category()
			fmt.Printf("\n[%s]\n", currentCategory)
		}

		info := rules.GetRuleInfo(r)
		autofix := ""
		// fix.DefaultRegistry is the authority on auto-fix: a rule-side
		// interface check used to mark 1 of the 7 fixable rules.
		if _, ok := fix.DefaultRegistry.Get(info.Name); ok {
			autofix = " (auto-fix)"
		}

		if rules.IsFullOnly(info.Name) {
			autofix += " (full only)"
		}
		fmt.Printf("  %-20s %s [%s]%s\n",
			info.Name,
			info.Description,
			info.Severity.Label(),
			autofix,
		)
		if len(info.Settings) > 0 {
			types := make([]string, len(info.Settings))
			for i, setting := range info.Settings {
				types[i] = setting.Key + " (" + setting.Type + ")"
			}
			fmt.Printf("    settings: %s\n", strings.Join(types, ", "))
		}
	}

	fmt.Printf("\nTotal: %d rules\n", len(allRules))
	return nil
}

func showRule(name string) error {
	rule, ok := rules.Get(name)
	if !ok {
		all := rules.All()
		sort.Slice(all, func(i, j int) bool { return ruleDistance(name, all[i].Name()) < ruleDistance(name, all[j].Name()) })
		if len(all) > 0 && ruleDistance(name, all[0].Name()) <= 4 {
			return fmt.Errorf("unknown rule %q; did you mean %q", name, all[0].Name())
		}
		return fmt.Errorf("unknown rule: %s", name)
	}
	info := rules.GetRuleInfo(rule)
	fmt.Printf("RULE: %s\nCATEGORY: %s\nSEVERITY: %s\nDESCRIPTION: %s\n", info.Name, info.Category, info.Severity.Label(), info.Description)
	if rules.IsFullOnly(name) {
		fmt.Println("MODE: full only (unless explicitly selected)")
	}
	if _, ok := fix.DefaultRegistry.Get(info.Name); ok {
		fmt.Println("AUTO-FIX: Available")
	} else {
		fmt.Println("AUTO-FIX: Unavailable")
	}
	if len(info.Settings) == 0 {
		fmt.Println("\nsettings: none")
		return nil
	}
	values := make(map[string]any, len(info.Settings))
	for _, setting := range info.Settings {
		fmt.Printf("\n%s (%s)\n  Default: %s\n  %s\n", setting.Key, setting.Type, fmt.Sprint(setting.Default), setting.Description)
		values[setting.Key] = setting.Example
	}
	block := map[string]any{"categories": map[string]any{info.Category: map[string]any{"rules": map[string]any{info.Name: map[string]any{"settings": values}}}}}
	data, err := yaml.Marshal(block)
	if err != nil {
		return fmt.Errorf("marshal rule settings YAML: %w", err)
	}
	fmt.Println("\nYAML (.glint.yaml):")
	fmt.Print(string(data))
	return nil
}

func ruleDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i, ar := range a {
		cur := make([]int, len(b)+1)
		cur[0] = i + 1
		for j, br := range b {
			cost := 1
			if ar == br {
				cost = 0
			}
			cur[j+1] = min(cur[j]+1, prev[j+1]+1, prev[j]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func runGuide(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(cmd.OutOrStdout(), agentGuide)
		return err
	}
	sections := strings.Split(agentGuide, "\n## ")
	var names []string
	for _, section := range sections[1:] {
		name, body, _ := strings.Cut(section, "\n")
		names = append(names, name)
		// A section is named as printed or with hyphens for spaces.
		if strings.EqualFold(strings.ReplaceAll(args[0], "-", " "), name) {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "## %s\n%s", name, body)
			return err
		}
	}
	return fmt.Errorf("unknown guide section; choose one of: %s", strings.Join(names, ", "))
}

func runExplain(_ *cobra.Command, args []string) error {
	ruleName := args[0]

	rule, ok := rules.Get(ruleName)
	if !ok {
		return fmt.Errorf("unknown rule: %s", ruleName)
	}

	info := rules.GetRuleInfo(rule)

	fmt.Printf("RULE: %s\n", info.Name)
	fmt.Printf("CATEGORY: %s\n", info.Category)
	fmt.Printf("SEVERITY: %s\n", info.Severity.Label())
	if _, ok := fix.DefaultRegistry.Get(info.Name); ok {
		fmt.Println("AUTO-FIX: Available")
	}
	fmt.Println()
	fmt.Println("DESCRIPTION:")
	fmt.Printf("  %s\n", info.Description)

	return nil
}

func runInit(_ *cobra.Command, _ []string) error {
	var b strings.Builder
	b.WriteString(`# Glint configuration
# See: https://github.com/aiseeq/glint

version: 1

settings:
  exclude:
    - vendor/**
    - node_modules/**
  min_severity: medium
  output: console

categories:
`)
	// The registry is the authority on categories; a hardcoded list here went
	// stale (it named a nonexistent "config" and knew nothing of security).
	for _, category := range rules.Categories() {
		fmt.Fprintf(&b, "  %s:\n    enabled: true\n", category)
	}
	configContent := b.String()

	filename := core.ConfigFileName
	if _, err := os.Stat(filename); err == nil {
		return fmt.Errorf("%s already exists", filename)
	}

	if err := os.WriteFile(filename, []byte(configContent), defaultFilePermissions); err != nil {
		return fmt.Errorf("failed to create config: %w", err)
	}

	fmt.Printf("Created %s\n", filename)
	return nil
}

func runConfigShow(_ *cobra.Command, _ []string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("find the directory whose configuration to show: %w", err)
	}

	cfg, err := core.LoadConfigWithDefaults(cwd)
	if err != nil {
		return err
	}

	fmt.Println("Effective configuration:")
	fmt.Println()
	fmt.Printf("Min severity: %s\n", cfg.Settings.MinSeverity)
	fmt.Printf("Output: %s\n", cfg.Settings.Output)
	fmt.Println()
	fmt.Println("Excluded patterns:")
	for _, p := range cfg.Settings.Exclude {
		fmt.Printf("  - %s\n", p)
	}
	fmt.Println()
	fmt.Println("Categories:")
	names := slices.Sorted(maps.Keys(cfg.Categories))
	for _, name := range names {
		status := "enabled"
		if !cfg.Categories[name].Enabled {
			status = "disabled"
		}
		fmt.Printf("  %s: %s\n", name, status)
	}

	return nil
}

func runConfigValidate(_ *cobra.Command, _ []string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("find the directory whose configuration to validate: %w", err)
	}

	configPath, err := core.FindConfig(cwd)
	if err != nil {
		return err
	}

	if configPath == "" {
		fmt.Println("No configuration file found")
		return nil
	}

	cfg, err := core.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if err := rules.ValidateConfig(cfg); err != nil {
		return fmt.Errorf("invalid configuration %q: %w", configPath, err)
	}

	fmt.Printf("Configuration valid: %s\n", configPath)
	return nil
}

func runFix(_ *cobra.Command, args []string) error {
	if err := applyJobs(); err != nil {
		return err
	}
	projectRoots, err := getProjectRoots(args)
	if err != nil {
		return err
	}

	if _, err := requestedRules(flagFixRules); err != nil {
		return err
	}

	// A root that refuses or fails does not keep the roots after it unfixed.
	var failures []error
	for _, projectRoot := range projectRoots {
		if err := fixProjectRoot(projectRoot); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", projectRoot, err))
		}
	}
	return errors.Join(failures...)
}

func fixProjectRoot(projectRoot string) error {
	engine := fix.NewEngine(fix.DefaultRegistry, flagDryRun)

	// Load config and get enabled rules
	cfg, enabledRules, err := loadConfig(projectRoot)
	if err != nil {
		return err
	}

	if len(flagFixRules) > 0 {
		enabledRules, err = requestedRules(flagFixRules)
		if err != nil {
			return err
		}
		enabledRules = slices.DeleteFunc(enabledRules, func(rule rules.Rule) bool {
			return !cfg.IsRuleEnabled(rule.Category(), rule.Name())
		})
	}

	// Filter to only rules that have fixers
	var fixableRules []rules.Rule
	for _, r := range enabledRules {
		if len(flagFixRules) > 0 && !slices.Contains(flagFixRules, r.Name()) {
			continue
		}
		if _, ok := fix.DefaultRegistry.Get(r.Name()); ok {
			fixableRules = append(fixableRules, r)
		}
	}

	if len(fixableRules) == 0 {
		if len(flagFixRules) > 0 {
			fmt.Printf("No fixer available for rules: %s\n", strings.Join(flagFixRules, ", "))
		} else {
			fmt.Println("No fixable rules enabled.")
		}
		return nil
	}

	if flagVerbose {
		fmt.Printf("Running %d fixable rules...\n", len(fixableRules))
	}

	if flagDryRun {
		fixes, err := collectFixes(projectRoot, cfg, fixableRules, engine)
		if err != nil || len(fixes) == 0 {
			return err
		}
		fmt.Print(engine.Preview(fixes))
		reason, err := unrecoverableReason(projectRoot, fixes, nil, engine)
		if err != nil {
			return err
		}
		if reason != "" {
			fmt.Printf("NOTE: %s.\n", reason)
			fmt.Println("Run with --dry-run=false --force to apply anyway.")
			return nil
		}
		fmt.Println("Run with --dry-run=false to apply changes.")
		return nil
	}
	return applyFixesUntilStable(projectRoot, cfg, fixableRules, engine)
}

// unrecoverableReason names, as the preview does, the files of this pass's
// fixes git could not give back, leaving out the ones this run has fixed
// already: those differ from HEAD by the run's own edits. It is "" when there
// are none or --force holds nothing back.
func unrecoverableReason(projectRoot string, fixes []*fix.Fix, fixedFiles map[string]struct{}, engine *fix.Engine) (string, error) {
	if flagForce {
		return "", nil
	}
	var fresh []*fix.Fix
	for _, f := range fixes {
		if _, fixed := fixedFiles[f.File]; !fixed {
			fresh = append(fresh, f)
		}
	}
	targets, err := engine.UnrecoverableTargets(projectRoot, fresh)
	if err != nil {
		return "", err
	}
	var reasons []string
	if len(targets.Uncommitted) > 0 {
		reasons = append(reasons, "files to fix have uncommitted changes: "+displayPaths(targets.Uncommitted)+" (commit them first)")
	}
	if len(targets.Untracked) > 0 {
		reasons = append(reasons, "files to fix are outside any git repository: "+displayPaths(targets.Untracked))
	}
	return strings.Join(reasons, "; "), nil
}

func displayPaths(files []string) string {
	shown := make([]string, len(files))
	for i, file := range files {
		shown[i] = fix.DisplayPath(file)
	}
	return strings.Join(shown, ", ")
}

// maxFixPasses bounds the analyze-and-fix loop. A fix that overlaps another
// one is deferred to the next pass; a chain longer than this means the fixers
// keep producing work and the run must say so rather than stop silently.
const maxFixPasses = 5

// applyFixesUntilStable applies fixes, analyzes the fixed files again and
// repeats while a pass still applies something: overlapping fixes are deferred
// by the engine and only the fresh analysis of the changed text finds them anew.
func applyFixesUntilStable(projectRoot string, cfg *core.Config, fixableRules []rules.Rule, engine *fix.Engine) error {
	totalFixed := 0
	fixedFiles := make(map[string]struct{})
	for pass := 1; pass <= maxFixPasses; pass++ {
		fixes, err := collectFixes(projectRoot, cfg, fixableRules, engine)
		if err != nil {
			return err
		}
		if len(fixes) == 0 {
			if pass > 1 {
				fmt.Printf("\nApplied %d fixes in %d files.\n", totalFixed, len(fixedFiles))
			}
			return nil
		}
		reason, err := unrecoverableReason(projectRoot, fixes, fixedFiles, engine)
		if err != nil {
			return err
		}
		if pass == 1 {
			fmt.Print(engine.Preview(fixes))
			if reason != "" {
				return fmt.Errorf("%s; nothing was changed: use --force to apply fixes anyway", reason)
			}
		} else if reason != "" {
			fmt.Printf("\nApplied %d fixes in %d files.\n", totalFixed, len(fixedFiles))
			return fmt.Errorf("pass %d: %s; use --force to apply fixes anyway", pass, reason)
		}

		applied, deferred := 0, 0
		var failures []error
		results := engine.ApplyFixes(fixes)
		for _, result := range results {
			deferred += len(result.Deferred)
			if result.Error != nil {
				failures = append(failures, fmt.Errorf("fix %s: %w", result.File, result.Error))
				continue
			}
			if result.FixesApplied > 0 {
				applied += result.FixesApplied
				fixedFiles[result.File] = struct{}{}
				if flagVerbose {
					fmt.Printf("Fixed %d issues in %s\n", result.FixesApplied, result.File)
				}
			}
		}
		totalFixed += applied
		if len(failures) > 0 {
			fmt.Printf("\nApplied %d fixes in %d files.\n", totalFixed, len(fixedFiles))
			return fmt.Errorf("%d of %d files could not be fixed: %w", len(failures), len(results), errors.Join(failures...))
		}
		if deferred == 0 {
			fmt.Printf("\nApplied %d fixes in %d files.\n", totalFixed, len(fixedFiles))
			return nil
		}
		if applied == 0 {
			return fmt.Errorf("%d overlapping fixes could not be applied", deferred)
		}
		if flagVerbose {
			fmt.Printf("%d overlapping fixes deferred to pass %d\n", deferred, pass+1)
		}
	}
	fmt.Printf("\nApplied %d fixes in %d files.\n", totalFixed, len(fixedFiles))
	return fmt.Errorf("fixes still overlapping after %d passes; commit the fixed files and run glint fix again", maxFixPasses)
}

// collectFixes analyzes the root through the same pipeline as `check` — project
// rules run, configuration exceptions and inline suppressions are honored — and
// returns the fixes for what it finds. Files are read afresh on every call.
func collectFixes(projectRoot string, cfg *core.Config, fixableRules []rules.Rule, engine *fix.Engine) ([]*fix.Fix, error) {
	prepared, err := prepareAnalysis(core.NewGoProjectLoader(), projectRoot, cfg, fixableRules, false)
	if err != nil {
		return nil, err
	}
	contexts, project := prepared.contexts, prepared.project
	contextMap := make(map[string]*core.FileContext, 2*len(contexts))
	for _, ctx := range contexts {
		contextMap[ctx.Path] = ctx
		contextMap[ctx.RelPath] = ctx
	}

	rules.ResetState(fixableRules)
	violations, err := analyzeProject(contexts, fixableRules, cfg, project, nil)
	if err != nil {
		return nil, err
	}
	violations, _ = core.SplitSuppressions(violations)
	if len(violations) == 0 {
		fmt.Println("No issues found that can be fixed.")
		return nil, nil
	}
	fixes := engine.GenerateFixes(violations, contextMap)
	if len(fixes) == 0 {
		fmt.Println("No automatic fixes available for the found issues.")
	}
	return fixes, nil
}

// saveResultCache keeps the result cache of a root for the next run; a cache
// not saved costs time, never findings, so it is a warning. A run that left
// packages out is not kept: what they lacked, an embedded file or a module, is
// not in the key, and once it is there their files have more to report.
func saveResultCache(cache *resultCache, prepared *preparedRoot, projectRoot string) {
	kept := len(prepared.skipped) == 0
	if kept {
		if err := cache.save(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: result cache of %s not saved: %v\n", projectRoot, err)
		}
	}
	if flagTiming {
		fmt.Fprintln(os.Stderr, cache.keyDescription)
		fmt.Fprintf(os.Stderr, "result cache %s: %d of %d files unchanged, project rules %s\n",
			projectRoot, cache.reused, prepared.analyzedFiles(), cache.projectState())
		if !kept {
			fmt.Fprintf(os.Stderr, "results of %s not kept: packages were skipped\n", projectRoot)
		}
	}
}
