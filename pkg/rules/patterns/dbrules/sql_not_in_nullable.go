package dbrules

import (
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewNotInNullableSubqueryRule())
}

// NotInNullableSubqueryRule detects NOT IN over a subquery whose column can be
// NULL, per the migrations:
//
//	SELECT t.id FROM tasks t WHERE t.id NOT IN (SELECT parent_id FROM tasks)
//	-- parent_id BIGINT REFERENCES tasks (id)
//
// One NULL among the rows of the subquery makes the comparison unknown for
// every outer row, and the query returns nothing at all, without an error. A
// condition that keeps NULL out of the subquery (parent_id IS NOT NULL) and
// NOT EXISTS are fine.
type NotInNullableSubqueryRule struct {
	*rules.BaseRule
}

// NewNotInNullableSubqueryRule creates the rule
func NewNotInNullableSubqueryRule() *NotInNullableSubqueryRule {
	return &NotInNullableSubqueryRule{BaseRule: rules.NewBaseRule(
		"not-in-nullable-subquery",
		"patterns",
		"Detects NOT IN over a subquery whose column can be NULL — one NULL there and the query returns no rows at all",
		core.SeverityHigh,
	).DeclareSettings(migrationSettingSpec())}
}

// ReadsOtherFiles reports that the findings depend on the migrations' columns.
func (r *NotInNullableSubqueryRule) ReadsOtherFiles() bool { return true }

// AnalyzeFile reports the NOT IN of a file's SQL that a NULL empties.
func (r *NotInNullableSubqueryRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	if !patternkit.ProductionGoFile(ctx) {
		return nil
	}
	schema, ok := fileSchema(ctx, r.BaseRule)
	if !ok || schema == nil {
		return nil
	}
	var violations []*core.Violation
	reported := make(map[int]bool)
	for _, literal := range sqlFragments(ctx.GoAST) {
		for _, excluded := range schema.NullableExclusions(literal.Text) {
			line := literal.LineAt(ctx, excluded.Offset)
			if reported[line] || ctx.IsSuppressed(line, r.Name()) {
				continue
			}
			reported[line] = true
			violations = append(violations, patternkit.SqlViolation(r.BaseRule, ctx, line,
				"Column "+excluded.Column+" can be NULL and feeds NOT IN — one NULL there and the condition holds for no row",
				"Add "+excluded.Column+" IS NOT NULL to the WHERE of the subquery, or use NOT EXISTS"))
		}
	}
	return violations
}
