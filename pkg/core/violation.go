package core

import (
	"fmt"
	"maps"
)

// Violation represents a single issue found by a rule
type Violation struct {
	// Rule identification
	Rule     string // Rule name (e.g., "error_masking")
	Category string // Category name (e.g., "patterns")

	// Location
	File    string // Absolute or relative file path
	Line    int    // Line number (1-based)
	Column  int    // Column number (1-based, 0 = unknown)
	EndLine int    // End line for multi-line issues (0 = single line)

	// Severity
	Severity Severity
	// Advisory makes this finding a message, whatever its severity, when the
	// other findings of its rule are issues (see rules.IsAdvisory).
	Advisory bool

	// Description
	Message    string // What's wrong
	Suggestion string // How to fix it

	// Context
	Code string // The offending code snippet
	// Context carries rule-specific metadata consumed by config exceptions and
	// by the JSON output. Every rule attaches its own keys, so the payload has
	// no single schema to declare.
	// any-in-public-contract: safe — each rule attaches its own keys.
	Context map[string]any

	// Suppression is set on an entry that is no finding: it records that an
	// inline marker (SuppressionInline, at the marker's line) or a configured
	// exception (SuppressionExceptionPrefix + key) silenced one. Such entries
	// travel with the findings, through the result cache too, only so that a
	// suppression nothing needs can be told apart and the finding about a
	// suppression is as severe as what it silenced (Severity, the highest);
	// they never reach the output.
	Suppression string

	// MarkerRules is set on a finding about a suppression marker
	// (suppression-without-reason) and on the entry of an exception that
	// silenced one: the rules the marker names without a reason. The finding
	// is as severe as what the marker silenced of those, not as every marker
	// of its line. It never reaches the output.
	MarkerRules []string
}

// NewSuppressionEntry makes the entry of a silenced finding of the rule: at
// the marker's line for SuppressionInline, at the finding's line for an
// exception, with the highest severity of what it silenced there.
func NewSuppressionEntry(rule, category, file string, line int, severity Severity, suppression string) *Violation {
	return &Violation{Rule: rule, Category: category, File: file, Line: line, Severity: severity, Suppression: suppression}
}

// SplitSuppressions separates the suppression entries from the findings.
func SplitSuppressions(list ViolationList) (findings, suppressions ViolationList) {
	for _, v := range list {
		if v.Suppression != "" {
			suppressions = append(suppressions, v)
			continue
		}
		findings = append(findings, v)
	}
	return findings, suppressions
}

// NewViolation creates a new violation with required fields
func NewViolation(rule, category, file string, line int, severity Severity, message string) *Violation {
	return &Violation{
		Rule:     rule,
		Category: category,
		File:     file,
		Line:     line,
		Severity: severity,
		Message:  message,
		Context:  make(map[string]any),
	}
}

// WithSuggestion adds a suggestion to the violation
func (v *Violation) WithSuggestion(suggestion string) *Violation {
	v.Suggestion = suggestion
	return v
}

// WithCode adds the code snippet to the violation
func (v *Violation) WithCode(code string) *Violation {
	v.Code = code
	return v
}

// WithColumn adds column information
func (v *Violation) WithColumn(col int) *Violation {
	v.Column = col
	return v
}

// WithEndLine marks this as a multi-line violation
func (v *Violation) WithEndLine(endLine int) *Violation {
	v.EndLine = endLine
	return v
}

// WithContext adds context metadata
func (v *Violation) WithContext(key string, value any) *Violation {
	if v.Context == nil {
		v.Context = make(map[string]any)
	}
	v.Context[key] = value
	return v
}

// Location returns a formatted location string (file:line or file:line:col)
func (v *Violation) Location() string {
	if v.Column > 0 {
		return fmt.Sprintf("%s:%d:%d", v.File, v.Line, v.Column)
	}
	return fmt.Sprintf("%s:%d", v.File, v.Line)
}

// String returns a human-readable representation
func (v *Violation) String() string {
	return fmt.Sprintf("[%s] %s: %s (%s)", v.Severity.Label(), v.Location(), v.Message, v.Rule)
}

// ViolationList is a slice of violations with helper methods
type ViolationList []*Violation

// AppendNew appends the findings of other that the list does not hold yet: the
// same rule, file, line and message is one finding, found twice.
func (vl ViolationList) AppendNew(other ViolationList) ViolationList {
	type key struct {
		rule, file, message string
		line                int
	}
	seen := make(map[key]bool, len(vl))
	for _, finding := range vl {
		seen[key{finding.Rule, finding.File, finding.Message, finding.Line}] = true
	}
	for _, finding := range other {
		findingKey := key{finding.Rule, finding.File, finding.Message, finding.Line}
		if seen[findingKey] {
			continue
		}
		seen[findingKey] = true
		vl = append(vl, finding)
	}
	return vl
}

// BySeverity returns violations filtered by minimum severity
func (vl ViolationList) BySeverity(minSeverity Severity) ViolationList {
	result := make(ViolationList, 0, len(vl))
	for _, v := range vl {
		if v.Severity.IsAtLeast(minSeverity) {
			result = append(result, v)
		}
	}
	return result
}

// AnyAtLeast reports a violation at or above the severity.
func (vl ViolationList) AnyAtLeast(minSeverity Severity) bool {
	for _, v := range vl {
		if v.Severity.IsAtLeast(minSeverity) {
			return true
		}
	}
	return false
}

// Values copies the violations by value, each with its own context: a copy
// to keep (a cache entry) that later changes of the list do not reach.
func (vl ViolationList) Values() []Violation {
	values := make([]Violation, len(vl))
	for i, v := range vl {
		values[i] = *v
		values[i].Context = maps.Clone(v.Context)
	}
	return values
}

// ViolationListOf returns fresh copies of kept violations: the caller may
// change what it gets.
func ViolationListOf(values []Violation) ViolationList {
	if len(values) == 0 {
		return nil
	}
	list := make(ViolationList, len(values))
	for i := range values {
		v := values[i]
		v.Context = maps.Clone(values[i].Context)
		list[i] = &v
	}
	return list
}

// CountBySeverity returns a map of severity to count
func (vl ViolationList) CountBySeverity() map[Severity]int {
	counts := make(map[Severity]int)
	for _, v := range vl {
		counts[v.Severity]++
	}
	return counts
}

// CountByCategory returns a map of category to count
func (vl ViolationList) CountByCategory() map[string]int {
	counts := make(map[string]int)
	for _, v := range vl {
		counts[v.Category]++
	}
	return counts
}

// CountByRule returns a map of rule to count
func (vl ViolationList) CountByRule() map[string]int {
	counts := make(map[string]int)
	for _, v := range vl {
		counts[v.Rule]++
	}
	return counts
}
