package sqlschema

import (
	"regexp"
	"slices"
	"strings"

	pgquery "github.com/pganalyze/pg_query_go/v6"
)

// rowTrigger is a BEFORE UPDATE trigger of a table, which may change the row
// being written.
type rowTrigger struct {
	name, function string
	// of are the columns of UPDATE OF, empty for every UPDATE.
	of []string
}

var (
	sqlComment = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/`)
	// newRowAssignment is a PL/pgSQL statement assigning a column of the new
	// row: the column and the value. PL/pgSQL assigns with = too, so a match
	// starts where a statement does: IF NEW.status = 'x' is a comparison.
	newRowAssignment = regexp.MustCompile(`(?is)(?:;|\bbegin\b|\bthen\b|\belse\b|\bloop\b)\s*NEW\.(\w+)\s*:?=\s*([^;]+)`)
	// noValue is a value that leaves the column empty or as it was.
	noValue = regexp.MustCompile(`(?i)^(?:null|OLD\.\w+)(?:\s*::\s*\w+)?\s*$`)
)

// newRowColumns returns the columns of the new row a trigger function's body
// gives a value of its own, on any of its branches.
func newRowColumns(body string) map[string]bool {
	columns := make(map[string]bool)
	for _, m := range newRowAssignment.FindAllStringSubmatch(sqlComment.ReplaceAllString(body, " "), -1) {
		if !noValue.MatchString(m[2]) {
			columns[strings.ToLower(m[1])] = true
		}
	}
	return columns
}

// addRowTrigger records a trigger that runs before an UPDATE writes a row.
func (t *Table) addRowTrigger(stmt *pgquery.CreateTrigStmt) {
	trigger := rowTrigger{name: strings.ToLower(stmt.GetTrigname()), function: qualifiedName(stmt.GetFuncname())}
	for _, column := range stmt.GetColumns() {
		trigger.of = append(trigger.of, strings.ToLower(column.GetString_().GetSval()))
	}
	t.dropTrigger(trigger.name) // CREATE OR REPLACE
	t.triggers = append(t.triggers, trigger)
}

func (t *Table) dropTrigger(name string) {
	t.triggers = slices.DeleteFunc(t.triggers, func(trigger rowTrigger) bool { return trigger.name == strings.ToLower(name) })
}

// SetByTriggerOnUpdate reports a column that a BEFORE UPDATE trigger of the
// table gives a value when an UPDATE writes the written column: the row does
// not stay without it when the UPDATE leaves it out.
func (s *Schema) SetByTriggerOnUpdate(table, written, column string) bool {
	found := s.Table(table)
	if found == nil {
		return false
	}
	return slices.ContainsFunc(found.triggers, func(trigger rowTrigger) bool {
		return (len(trigger.of) == 0 || slices.Contains(trigger.of, strings.ToLower(written))) &&
			s.newRowFuncs[trigger.function][strings.ToLower(column)]
	})
}
