package sqlschema

import (
	"regexp"
	"slices"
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
// after the first only order rows equal in it. A column with a default is empty
// only where NULL was written on purpose, and a WHERE that holds the row in one
// state (status = 'done', reviewed_by IS NOT NULL) usually fixes the column with
// it: neither is reported.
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
		source, name, ok := resolveColumn(column, sources)
		if !ok || source.table == nil || holdsState(sel.GetWhereClause(), source, sources) {
			continue
		}
		if found := source.table.Column(name); found != nil && found.HasDefault && !source.outer {
			continue
		}
		if nullableRead(key.GetNode(), sources) {
			found = append(found, NullableOrder{Column: columnName(key.GetNode()), Offset: max(0, int(column.GetLocation())-shift)})
		}
	}
	return found
}

// holdsState reports a condition whose AND terms keep a column of the source at
// a literal value or out of NULL. A parameter says whose rows are read, not
// what state they are in.
func holdsState(qual *pgquery.Node, source *targetSource, sources []targetSource) bool {
	if boolExpr := qual.GetBoolExpr(); boolExpr.GetBoolop() == pgquery.BoolExprType_AND_EXPR {
		return slices.ContainsFunc(boolExpr.GetArgs(), func(arg *pgquery.Node) bool { return holdsState(arg, source, sources) })
	}
	var column *pgquery.ColumnRef
	if test := qual.GetNullTest(); test.GetNulltesttype() == pgquery.NullTestType_IS_NOT_NULL {
		column = test.GetArg().GetColumnRef()
	}
	if expr := qual.GetAExpr(); expr.GetKind() == pgquery.A_Expr_Kind_AEXPR_OP && expr.GetRexpr().GetAConst() != nil && operatorName(expr) == "=" {
		column = expr.GetLexpr().GetColumnRef()
	}
	held, _, ok := resolveColumn(column, sources)
	return ok && held == source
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
