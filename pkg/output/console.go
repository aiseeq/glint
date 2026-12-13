package output

import (
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/fatih/color"

	"github.com/aiseeq/glint/pkg/core"
)

const (
	outputLineWidth = 60
	topIssuesLimit  = 5
)

// ReportWriter accumulates the first write error so that report code reads as
// a sequence of writes rather than a chain of identical error checks. Once a
// write fails every later one is a no-op, and Err returns the failure.
// ("Errors are values" — https://go.dev/blog/errors-are-values)
type ReportWriter struct {
	w   io.Writer
	err error
}

// NewReportWriter returns a writer of a report to w.
func NewReportWriter(w io.Writer) *ReportWriter {
	return &ReportWriter{w: w}
}

// Line writes its arguments followed by a newline.
func (rw *ReportWriter) Line(args ...any) {
	if rw.err != nil {
		return
	}
	_, rw.err = fmt.Fprintln(rw.w, args...)
}

// Printf writes formatted text.
func (rw *ReportWriter) Printf(format string, args ...any) {
	if rw.err != nil {
		return
	}
	_, rw.err = fmt.Fprintf(rw.w, format, args...)
}

// colored writes formatted text in the given color.
func (rw *ReportWriter) colored(c *color.Color, format string, args ...any) {
	if rw.err != nil {
		return
	}
	if c == nil {
		rw.Printf(format, args...)
		return
	}
	_, rw.err = c.Fprintf(rw.w, format, args...)
}

// Err returns the first write error, if any.
func (rw *ReportWriter) Err() error {
	return rw.err
}

// Report holds the findings of a check after severity filtering. Only Issues
// contribute to totals and rankings.
type Report struct {
	Issues     core.ViolationList
	Advisories core.ViolationList
	Stats      Stats
}

// ConsoleOutput writes violations to console with colors
type ConsoleOutput struct {
	writer io.Writer
}

// NewConsoleOutput creates a new console output
func NewConsoleOutput() *ConsoleOutput {
	return &ConsoleOutput{
		writer: os.Stdout,
	}
}

// WithWriter sets a custom writer
func (c *ConsoleOutput) WithWriter(w io.Writer) *ConsoleOutput {
	c.writer = w
	return c
}

// WithNoColor disables colors
func (c *ConsoleOutput) WithNoColor(v bool) *ConsoleOutput {
	if v {
		color.NoColor = true
	}
	return c
}

// Write outputs violations to console
func (c *ConsoleOutput) Write(violations core.ViolationList, stats Stats) error {
	return c.WriteReport(Report{Issues: violations, Stats: stats})
}

// WriteReport prints advisories separately after any issues.
func (c *ConsoleOutput) WriteReport(report Report) error {
	out := NewReportWriter(c.writer)
	if len(report.Issues) == 0 && len(report.Advisories) == 0 {
		c.printSuccess(out, report.Stats)
		return out.Err()
	}

	c.printHeader(out, report.Stats)
	if len(report.Issues) > 0 {
		c.printViolations(out, report.Issues)
		c.printSummary(out, report.Issues)
	}
	if len(report.Advisories) > 0 {
		out.Line()
		out.Line("ADVISORIES (do not affect exit status)")
		c.printViolations(out, report.Advisories)
	}
	return out.Err()
}

func (c *ConsoleOutput) printHeader(out *ReportWriter, stats Stats) {
	out.Line()
	out.Line("GLINT ANALYSIS RESULTS")
	out.Line(strings.Repeat("=", outputLineWidth))
	out.Printf("Files analyzed: %d\n", stats.FilesAnalyzed)
	if stats.FilesSkipped > 0 {
		out.Printf("Files skipped: %d\n", stats.FilesSkipped)
	}
	c.printPanicked(out, stats)
	out.Line()
}

func (c *ConsoleOutput) printSuccess(out *ReportWriter, stats Stats) {
	out.Line()
	if len(stats.RulesPanicked) > 0 {
		out.Line("No issues found by the rules that finished.")
		c.printPanicked(out, stats)
	} else {
		out.colored(color.New(color.FgGreen, color.Bold), "No issues found!\n")
	}
	out.Printf("Files analyzed: %d\n", stats.FilesAnalyzed)
	out.Line()
}

// printPanicked names the rules whose findings are missing.
func (c *ConsoleOutput) printPanicked(out *ReportWriter, stats Stats) {
	if len(stats.RulesPanicked) > 0 {
		out.colored(color.New(color.FgRed, color.Bold), "%s\n", panickedLine(stats))
	}
}

// panickedLine names the rules that panicked for the text formats.
func panickedLine(stats Stats) string {
	return "Rules that panicked, their findings are missing (see the error output): " + strings.Join(stats.RulesPanicked, ", ")
}

func (c *ConsoleOutput) printViolations(out *ReportWriter, violations core.ViolationList) {
	// Group by file
	byFile := make(map[string]core.ViolationList)
	for _, v := range violations {
		byFile[v.File] = append(byFile[v.File], v)
	}

	// Sort files
	files := slices.Sorted(maps.Keys(byFile))

	cyan := color.New(color.FgCyan, color.Bold)
	for _, file := range files {
		fileViolations := byFile[file]

		// Sort violations by line, then by rule so that equal lines keep a
		// stable order.
		sort.SliceStable(fileViolations, func(i, j int) bool {
			if fileViolations[i].Line != fileViolations[j].Line {
				return fileViolations[i].Line < fileViolations[j].Line
			}
			return fileViolations[i].Rule < fileViolations[j].Rule
		})

		out.colored(cyan, "%s\n", file)
		for _, v := range fileViolations {
			c.printViolation(out, v)
		}
		out.Line()
	}
}

func (c *ConsoleOutput) printViolation(out *ReportWriter, v *core.Violation) {
	var sevColor *color.Color
	switch v.Severity {
	case core.SeverityCritical:
		sevColor = color.New(color.FgRed, color.Bold)
	case core.SeverityHigh:
		sevColor = color.New(color.FgRed)
	case core.SeverityMedium:
		sevColor = color.New(color.FgYellow)
	case core.SeverityLow:
		sevColor = color.New(color.FgBlue)
	}

	gray := color.New(color.FgHiBlack)
	out.colored(gray, "  %d: ", v.Line)
	out.colored(sevColor, "[%s] ", v.Severity.Label())
	out.Printf("%s ", v.Message)
	out.colored(gray, "(%s)\n", v.Rule)

	if v.Code != "" {
		out.colored(gray, "     > %s\n", strings.TrimSpace(v.Code))
	}
	if v.Suggestion != "" {
		out.colored(color.New(color.FgGreen), "     Suggestion: %s\n", v.Suggestion)
	}
}

func (c *ConsoleOutput) printSummary(out *ReportWriter, violations core.ViolationList) {
	counts := violations.CountBySeverity()

	out.Line(strings.Repeat("-", outputLineWidth))
	out.Printf("SUMMARY: %d issues found\n", len(violations))

	for _, level := range []struct {
		severity core.Severity
		label    string
		color    *color.Color
	}{
		{core.SeverityCritical, "Critical", color.New(color.FgRed, color.Bold)},
		{core.SeverityHigh, "High", color.New(color.FgRed)},
		{core.SeverityMedium, "Medium", color.New(color.FgYellow)},
		{core.SeverityLow, "Low", color.New(color.FgBlue)},
	} {
		if count := counts[level.severity]; count > 0 {
			out.colored(level.color, "  %s: %d\n", level.label, count)
		}
	}

	out.Line()
	printFindingNextSteps(out)
}

// FindingNextSteps closes a report with findings: what to do with a finding
// of each level, as the Finding section of the guide says, and the commands
// for a finding that is wrong or a design that is intentional.
var FindingNextSteps = []string{
	"What to do next:",
	"  Critical, high: handle in your task.",
	"  Medium, low: resolve before the ticket is done; if unfinished, record the remaining work on an open ticket.",
	"  Rule details: glint explain <rule>",
	"  Finding is wrong: glint guide false-positive",
	"  Design is intentional: glint guide exceptions",
}

func printFindingNextSteps(out *ReportWriter) {
	for _, line := range FindingNextSteps {
		out.Line(line)
	}
}

// Stats contains analysis statistics
type Stats struct {
	FilesAnalyzed int
	FilesSkipped  int
	// PackagesSkipped counts packages left out of typed analysis because they
	// do not type-check; non-zero only under --tolerate-broken-packages.
	PackagesSkipped int
	RulesRun        int
	Duration        float64
	// RulesPanicked names the rules that panicked: their findings are missing
	// from the report, which holds the findings of the other rules.
	RulesPanicked []string
}

// SummaryOutput writes a compact summary for AI agents
type SummaryOutput struct {
	writer io.Writer
}

// NewSummaryOutput creates a new summary output
func NewSummaryOutput() *SummaryOutput {
	return &SummaryOutput{
		writer: os.Stdout,
	}
}

// WithWriter sets a custom writer
func (s *SummaryOutput) WithWriter(w io.Writer) *SummaryOutput {
	s.writer = w
	return s
}

// Write outputs a compact summary
func (s *SummaryOutput) Write(violations core.ViolationList, stats Stats) error {
	return s.WriteReport(Report{Issues: violations, Stats: stats})
}

// WriteReport counts advisories separately from issues.
func (s *SummaryOutput) WriteReport(report Report) error {
	out := NewReportWriter(s.writer)
	violations, stats := report.Issues, report.Stats
	s.printHeader(out, violations)
	out.Printf("Advisories: %d\n", len(report.Advisories))
	out.Line()
	if len(violations) > 0 {
		s.printTopIssues(out, violations)
	}
	out.Printf("Files analyzed: %d | Duration: %.2fs\n", stats.FilesAnalyzed, stats.Duration)
	if len(stats.RulesPanicked) > 0 {
		out.Line(panickedLine(stats))
	}
	if len(violations) > 0 {
		out.Line()
		printFindingNextSteps(out)
	}

	return out.Err()
}

func (s *SummaryOutput) printHeader(out *ReportWriter, violations core.ViolationList) {
	counts := violations.CountBySeverity()

	out.Line("GLINT ANALYSIS SUMMARY")
	out.Line("======================")
	out.Printf("Critical: %d | High: %d | Medium: %d | Low: %d\n",
		counts[core.SeverityCritical],
		counts[core.SeverityHigh],
		counts[core.SeverityMedium],
		counts[core.SeverityLow],
	)
}

type ruleCount struct {
	rule  string
	count int
	sev   core.Severity
}

func (s *SummaryOutput) printTopIssues(out *ReportWriter, violations core.ViolationList) {
	ruleCounts := s.buildRuleCounts(violations)

	out.Line("TOP ISSUES:")
	limit := min(len(ruleCounts), topIssuesLimit)
	for i := range limit {
		rc := ruleCounts[i]
		out.Printf("%d. [%s] %s: %d violations\n", i+1, rc.sev.Label(), rc.rule, rc.count)
	}
	out.Line()
}

func (s *SummaryOutput) buildRuleCounts(violations core.ViolationList) []ruleCount {
	byRule := violations.CountByRule()
	ruleCounts := make([]ruleCount, 0, len(byRule))

	for rule, count := range byRule {
		var sev core.Severity
		for _, v := range violations {
			if v.Rule == rule {
				sev = v.Severity
				break
			}
		}
		ruleCounts = append(ruleCounts, ruleCount{rule, count, sev})
	}

	// The rule name breaks ties: without it, equally severe and equally
	// frequent rules would swap places between runs (map iteration order).
	sort.Slice(ruleCounts, func(i, j int) bool {
		if ruleCounts[i].sev != ruleCounts[j].sev {
			return ruleCounts[i].sev > ruleCounts[j].sev
		}
		if ruleCounts[i].count != ruleCounts[j].count {
			return ruleCounts[i].count > ruleCounts[j].count
		}
		return ruleCounts[i].rule < ruleCounts[j].rule
	})

	return ruleCounts
}
