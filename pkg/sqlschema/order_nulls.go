package sqlschema

import (
	"regexp"
	"strings"

	pgquery "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/proto"
)

// NullableOrder is a query whose first rows are those with no value in the
// column it sorts by.
type NullableOrder struct {
	Column string
	// Offset is the offset of the column in the text.
	Offset int
}

var ordersDescending = regexp.MustCompile(`(?is)\border\s+by\b.*\bdesc\b.*\b(?:limit|fetch)\b`)

// NullableOrders returns the queries that take the first rows by a column that
// can be NULL, from the greatest down, without saying where NULL goes:
//
//	SELECT id FROM jobs ORDER BY finished_at DESC LIMIT 20
//
// PostgreSQL puts NULL first in a descending order. Only the leading key of a
// query with a LIMIT counts: without one every row is returned, and the keys
// after the first only order rows equal in it.
func (s *Schema) NullableOrders(sql string) []NullableOrder {
	if !ordersDescending.MatchString(sql) {
		return nil
	}
	result, shift, ok := parseCode(sql)
	if !ok {
		return nil
	}
	ctes := make(map[string]bool)
	var limited []*pgquery.SelectStmt
	walk(result.ProtoReflect(), func(message proto.Message) {
		switch node := message.(type) {
		case *pgquery.CommonTableExpr:
			ctes[strings.ToLower(node.GetCtename())] = true
		case *pgquery.SelectStmt:
			if node.GetLimitCount() != nil && len(node.GetSortClause()) > 0 && node.GetOp() == pgquery.SetOperation_SETOP_NONE {
				limited = append(limited, node)
			}
		}
	})
	var found []NullableOrder
	for _, sel := range limited {
		key := sel.GetSortClause()[0].GetSortBy()
		column := key.GetNode().GetColumnRef()
		if column == nil || key.GetSortbyDir() != pgquery.SortByDir_SORTBY_DESC || key.GetSortbyNulls() != pgquery.SortByNulls_SORTBY_NULLS_DEFAULT || sortsByOutput(sel, column) {
			continue
		}
		var sources []targetSource
		var quals []*pgquery.Node
		for _, item := range sel.GetFromClause() {
			sources, quals = appendSources(sources, quals, item, false, s, ctes)
		}
		for _, qual := range append(quals, sel.GetWhereClause()) {
			markNotNull(qual, sources)
		}
		if nullableRead(key.GetNode(), sources) {
			found = append(found, NullableOrder{Column: columnName(key.GetNode()), Offset: max(0, int(column.GetLocation())-shift)})
		}
	}
	return found
}

// sortsByOutput reports a bare name that is an output column computed under
// that name: ORDER BY reads the output, COALESCE(at, now()) AS at.
func sortsByOutput(sel *pgquery.SelectStmt, column *pgquery.ColumnRef) bool {
	if len(column.GetFields()) != 1 {
		return false
	}
	name := column.GetFields()[0].GetString_().GetSval()
	for _, node := range sel.GetTargetList() {
		target := node.GetResTarget()
		if target.GetName() == name && target.GetVal().GetColumnRef() == nil {
			return true
		}
	}
	return false
}
