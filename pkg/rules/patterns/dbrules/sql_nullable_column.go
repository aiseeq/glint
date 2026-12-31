package dbrules

import (
	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
	"github.com/aiseeq/glint/pkg/sqlschema"
)

func init() {
	rules.Register(NewNotInNullableSubqueryRule())
	rules.Register(NewOrderByNullableWithoutNullsRule())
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
	return schemaFindings(ctx, r.BaseRule, func(schema *sqlschema.Schema, sql string) []schemaFinding {
		var found []schemaFinding
		for _, excluded := range schema.NullableExclusions(sql) {
			found = append(found, schemaFinding{excluded.Offset,
				"Column " + excluded.Column + " can be NULL and feeds NOT IN — one NULL there and the condition holds for no row",
				"Add " + excluded.Column + " IS NOT NULL to the WHERE of the subquery, or use NOT EXISTS"})
		}
		return found
	})
}

// OrderByNullableWithoutNullsRule detects a query that takes its first rows
// from the greatest down by a column that can be NULL, and does not say where
// NULL goes:
//
//	SELECT id FROM jobs ORDER BY finished_at DESC LIMIT 20
//
// PostgreSQL puts NULL first in a descending order: the page of the latest
// finished jobs fills up with jobs that have not finished, while SQLite puts
// them last, and the same query in a test shows the right page. NULLS LAST, or
// a WHERE that keeps NULL out, says what is meant.
type OrderByNullableWithoutNullsRule struct {
	*rules.BaseRule
}

// NewOrderByNullableWithoutNullsRule creates the rule
func NewOrderByNullableWithoutNullsRule() *OrderByNullableWithoutNullsRule {
	return &OrderByNullableWithoutNullsRule{BaseRule: rules.NewBaseRule(
		"order-by-nullable-without-nulls",
		"patterns",
		"Detects ORDER BY col DESC LIMIT n over a column that can be NULL without NULLS FIRST or LAST — PostgreSQL puts the rows without a value first",
		core.SeverityLow,
	).DeclareSettings(migrationSettingSpec())}
}

// ReadsOtherFiles reports that the findings depend on the migrations' columns.
func (r *OrderByNullableWithoutNullsRule) ReadsOtherFiles() bool { return true }

// AnalyzeFile reports the queries of a file that NULL comes first in.
func (r *OrderByNullableWithoutNullsRule) AnalyzeFile(ctx *core.FileContext) []*core.Violation {
	return schemaFindings(ctx, r.BaseRule, func(schema *sqlschema.Schema, sql string) []schemaFinding {
		var found []schemaFinding
		for _, order := range schema.NullableOrders(sql) {
			found = append(found, schemaFinding{order.Offset,
				"Column " + order.Column + " can be NULL, and PostgreSQL puts NULL first in a descending order — the LIMIT takes the rows without a value",
				"Say where they go: ORDER BY " + order.Column + " DESC NULLS LAST, or leave them out: WHERE " + order.Column + " IS NOT NULL"})
		}
		return found
	})
}

// schemaFinding is a place of a query the schema shows to be wrong.
type schemaFinding struct {
	offset              int
	message, suggestion string
}

// schemaFindings checks the SQL of a production Go file against the tables of
// the migrations, one finding a line.
func schemaFindings(ctx *core.FileContext, rule *rules.BaseRule, check func(schema *sqlschema.Schema, sql string) []schemaFinding) []*core.Violation {
	if !patternkit.ProductionGoFile(ctx) {
		return nil
	}
	schema, ok := fileSchema(ctx, rule)
	if !ok || schema == nil {
		return nil
	}
	var violations []*core.Violation
	reported := make(map[int]bool)
	for _, literal := range sqlFragments(ctx.GoAST) {
		for _, finding := range check(schema, literal.Text) {
			line := literal.LineAt(ctx, finding.offset)
			if reported[line] || ctx.IsSuppressed(line, rule.Name()) {
				continue
			}
			reported[line] = true
			violations = append(violations, patternkit.SqlViolation(rule, ctx, line, finding.message, finding.suggestion))
		}
	}
	return violations
}
