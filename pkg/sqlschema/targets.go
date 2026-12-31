package sqlschema

import (
	"maps"
	"strings"

	pgquery "github.com/pganalyze/pg_query_go/v6"
)

// Target is a column of the rows a SELECT returns.
type Target struct {
	// Name is the column name the row has, as PostgreSQL gives it: the
	// alias, the column read, the function called. It is empty where
	// PostgreSQL names the column ?column? or after a type.
	Name string
	// Nullable is a column read as it is that can be NULL: nullable in its
	// table, or from the outer side of a join. An expression, or a column the
	// schema does not know, is not.
	Nullable bool
	// Offset is the offset of the column in the text.
	Offset int
}

// targetSource is a relation of the FROM clause.
type targetSource struct {
	name  string
	table *Table // nil for a subquery, a function or a table the schema lacks
	outer bool   // on the outer side of a join: its columns can be NULL
	// notNull are the columns a condition every row meets keeps NULL out of.
	notNull map[string]bool
}

// SelectTargets returns the columns of a single SELECT, in order. Without a
// schema (nil) the names are known and nullability is not. It returns false
// for any other statement, a set operation, or a SELECT with *.
func SelectTargets(sql string, schema *Schema) ([]Target, bool) {
	result, ok := parse(sql)
	if !ok || len(result.GetStmts()) != 1 {
		return nil, false
	}
	return selectTargets(result.GetStmts()[0].GetStmt().GetSelectStmt(), schema, nil)
}

// selectTargets returns the columns of a SELECT. The names in ctes are not
// tables of the schema.
func selectTargets(sel *pgquery.SelectStmt, schema *Schema, ctes map[string]bool) ([]Target, bool) {
	if sel == nil || sel.GetOp() != pgquery.SetOperation_SETOP_NONE || len(sel.GetTargetList()) == 0 {
		return nil, false
	}
	var sources []targetSource
	var quals []*pgquery.Node
	for _, item := range sel.GetFromClause() {
		sources, quals = appendSources(sources, quals, item, false, schema, ctes)
	}
	for _, qual := range append(quals, sel.GetWhereClause()) {
		markNotNull(qual, sources)
	}
	targets := make([]Target, 0, len(sel.GetTargetList()))
	for _, node := range sel.GetTargetList() {
		res := node.GetResTarget()
		if hasStar(res.GetVal()) {
			return nil, false
		}
		name := res.GetName()
		if name == "" {
			name = columnName(res.GetVal())
		}
		targets = append(targets, Target{
			Name:     name,
			Nullable: nullableRead(res.GetVal(), sources),
			Offset:   int(res.GetLocation()),
		})
	}
	return targets, true
}

// appendSources adds the relations of a FROM item, and the ON conditions of
// its inner joins, which every row meets.
func appendSources(sources []targetSource, quals []*pgquery.Node, item *pgquery.Node, outer bool, schema *Schema, ctes map[string]bool) ([]targetSource, []*pgquery.Node) {
	switch {
	case item.GetRangeVar() != nil:
		rv := item.GetRangeVar()
		source := targetSource{name: strings.ToLower(rv.GetRelname()), outer: outer}
		if rv.GetAlias() != nil {
			source.name = rv.GetAlias().GetAliasname()
		}
		if schema != nil {
			if table := schema.relation(rv, ctes); table != nil && !table.View {
				source.table = table
			}
		}
		return append(sources, source), quals
	case item.GetJoinExpr() != nil:
		join := item.GetJoinExpr()
		kind := join.GetJointype()
		full := kind == pgquery.JoinType_JOIN_FULL
		sources, quals = appendSources(sources, quals, join.GetLarg(), outer || full || kind == pgquery.JoinType_JOIN_RIGHT, schema, ctes)
		sources, quals = appendSources(sources, quals, join.GetRarg(), outer || full || kind == pgquery.JoinType_JOIN_LEFT, schema, ctes)
		if kind == pgquery.JoinType_JOIN_INNER && !outer {
			quals = append(quals, join.GetQuals())
		}
		return sources, quals
	case item.GetRangeSubselect() != nil:
		return append(sources, targetSource{name: item.GetRangeSubselect().GetAlias().GetAliasname(), outer: outer}), quals
	case item.GetRangeFunction() != nil:
		return append(sources, targetSource{name: item.GetRangeFunction().GetAlias().GetAliasname(), outer: outer}), quals
	}
	return sources, quals
}

// markNotNull records the columns a condition keeps NULL out of: where one is
// NULL, the condition is not true.
func markNotNull(qual *pgquery.Node, sources []targetSource) {
	for read := range notNullReads(qual, sources) {
		if read.source.notNull == nil {
			read.source.notNull = make(map[string]bool)
		}
		read.source.notNull[read.column] = true
	}
}

// columnRead is a column of a source.
type columnRead struct {
	source *targetSource
	column string
}

// notNullReads returns the columns that are not NULL where a condition holds:
// those of any AND term, and those every OR term keeps NULL out of.
func notNullReads(qual *pgquery.Node, sources []targetSource) map[columnRead]bool {
	reads := make(map[columnRead]bool)
	switch boolExpr := qual.GetBoolExpr(); boolExpr.GetBoolop() {
	case pgquery.BoolExprType_AND_EXPR:
		for _, arg := range boolExpr.GetArgs() {
			maps.Copy(reads, notNullReads(arg, sources))
		}
		return reads
	case pgquery.BoolExprType_OR_EXPR:
		reads = notNullReads(boolExpr.GetArgs()[0], sources)
		for _, arg := range boolExpr.GetArgs()[1:] {
			other := notNullReads(arg, sources)
			maps.DeleteFunc(reads, func(read columnRead, _ bool) bool { return !other[read] })
		}
		return reads
	}
	for _, operand := range notNullOperands(qual) {
		for _, ref := range strictColumns(operand) {
			if source, column, ok := resolveColumn(ref, sources); ok {
				reads[columnRead{source, column}] = true
			}
		}
	}
	return reads
}

// strictFunctions give NULL for NULL.
var strictFunctions = map[string]bool{
	"abs": true, "age": true, "btrim": true, "ceil": true, "date": true, "date_part": true, "date_trunc": true, "extract": true,
	"floor": true, "left": true, "length": true, "lower": true, "ltrim": true, "md5": true, "replace": true, "right": true, "round": true,
	"rtrim": true, "split_part": true, "substr": true, "substring": true, "timezone": true, "to_char": true, "trunc": true, "upper": true,
}

// strictColumns returns the columns an expression cannot do without: it is NULL
// where one of them is.
func strictColumns(expr *pgquery.Node) []*pgquery.ColumnRef {
	switch {
	case expr.GetColumnRef() != nil:
		return []*pgquery.ColumnRef{expr.GetColumnRef()}
	case expr.GetTypeCast() != nil:
		return strictColumns(expr.GetTypeCast().GetArg())
	case expr.GetAExpr().GetKind() == pgquery.A_Expr_Kind_AEXPR_OP:
		return append(strictColumns(expr.GetAExpr().GetLexpr()), strictColumns(expr.GetAExpr().GetRexpr())...)
	case strictFunctions[functionName(expr.GetFuncCall())]:
		var columns []*pgquery.ColumnRef
		for _, arg := range expr.GetFuncCall().GetArgs() {
			columns = append(columns, strictColumns(arg)...)
		}
		return columns
	}
	return nil
}

// comparedParts returns the parts of a side of a comparison that are not NULL
// where it holds. (at, id) < ($1, $2) is decided by the second column only where
// the first ones are equal, and <> by any one that differs.
func comparedParts(expr *pgquery.A_Expr, side *pgquery.Node) []*pgquery.Node {
	row := side.GetRowExpr().GetArgs()
	if len(row) == 0 {
		return []*pgquery.Node{side}
	}
	switch expr.GetName()[len(expr.GetName())-1].GetString_().GetSval() {
	case "=":
		return row
	case "<", "<=", ">", ">=":
		return row[:1]
	}
	return nil
}

// functionName returns the name of a function without its schema, in lower case.
func functionName(call *pgquery.FuncCall) string {
	name := call.GetFuncname()
	if len(name) == 0 {
		return ""
	}
	return strings.ToLower(name[len(name)-1].GetString_().GetSval())
}

// notNullOperands returns the expressions that are not NULL where a condition
// without AND and OR holds.
func notNullOperands(qual *pgquery.Node) []*pgquery.Node {
	if boolExpr := qual.GetBoolExpr(); boolExpr.GetBoolop() == pgquery.BoolExprType_NOT_EXPR { // NOT (at IS NULL)
		denied := boolExpr.GetArgs()[0]
		if test := denied.GetNullTest(); test.GetNulltesttype() == pgquery.NullTestType_IS_NULL {
			return []*pgquery.Node{test.GetArg()}
		}
		// NOT (at < $1) is NULL where at is; NOT of a row comparison may hold.
		if expr := denied.GetAExpr(); expr != nil && expr.GetLexpr().GetRowExpr() == nil && expr.GetRexpr().GetRowExpr() == nil {
			switch expr.GetKind() {
			case pgquery.A_Expr_Kind_AEXPR_OP, pgquery.A_Expr_Kind_AEXPR_LIKE, pgquery.A_Expr_Kind_AEXPR_ILIKE:
				return []*pgquery.Node{expr.GetLexpr(), expr.GetRexpr()}
			}
		}
	}
	if test := qual.GetNullTest(); test.GetNulltesttype() == pgquery.NullTestType_IS_NOT_NULL {
		return []*pgquery.Node{test.GetArg()}
	}
	if expr := qual.GetAExpr(); expr != nil {
		switch expr.GetKind() {
		case pgquery.A_Expr_Kind_AEXPR_OP, pgquery.A_Expr_Kind_AEXPR_OP_ANY, pgquery.A_Expr_Kind_AEXPR_OP_ALL,
			pgquery.A_Expr_Kind_AEXPR_IN, pgquery.A_Expr_Kind_AEXPR_LIKE, pgquery.A_Expr_Kind_AEXPR_ILIKE,
			pgquery.A_Expr_Kind_AEXPR_BETWEEN, pgquery.A_Expr_Kind_AEXPR_NOT_BETWEEN, pgquery.A_Expr_Kind_AEXPR_SIMILAR:
			return append(comparedParts(expr, expr.GetLexpr()), comparedParts(expr, expr.GetRexpr())...)
		}
	}
	if link := qual.GetSubLink(); link.GetTestexpr() != nil && link.GetSubLinkType() == pgquery.SubLinkType_ANY_SUBLINK {
		return []*pgquery.Node{link.GetTestexpr()}
	}
	if call := qual.GetFuncCall(); functionName(call) == "starts_with" && len(call.GetArgs()) > 0 {
		return []*pgquery.Node{call.GetArgs()[0]}
	}
	return nil
}

func hasStar(expr *pgquery.Node) bool {
	fields := expr.GetColumnRef().GetFields()
	return len(fields) > 0 && fields[len(fields)-1].GetAStar() != nil
}

// columnName names a column the way PostgreSQL does when the SELECT gives
// no alias; empty where it would say ?column? or name a type.
func columnName(expr *pgquery.Node) string {
	switch {
	case expr.GetColumnRef() != nil:
		fields := expr.GetColumnRef().GetFields()
		return fields[len(fields)-1].GetString_().GetSval()
	case expr.GetFuncCall() != nil:
		names := expr.GetFuncCall().GetFuncname()
		return names[len(names)-1].GetString_().GetSval()
	case expr.GetTypeCast() != nil:
		return columnName(expr.GetTypeCast().GetArg())
	case expr.GetCoalesceExpr() != nil:
		return "coalesce"
	case expr.GetMinMaxExpr() != nil:
		if expr.GetMinMaxExpr().GetOp() == pgquery.MinMaxOp_IS_GREATEST {
			return "greatest"
		}
		return "least"
	case expr.GetCaseExpr() != nil:
		return "case"
	case expr.GetAArrayExpr() != nil:
		return "array"
	case expr.GetRowExpr() != nil:
		return "row"
	case expr.GetAExpr() != nil && expr.GetAExpr().GetKind() == pgquery.A_Expr_Kind_AEXPR_NULLIF:
		return "nullif"
	case expr.GetSubLink() != nil:
		link := expr.GetSubLink()
		switch link.GetSubLinkType() {
		case pgquery.SubLinkType_EXISTS_SUBLINK:
			return "exists"
		case pgquery.SubLinkType_ARRAY_SUBLINK:
			return "array"
		case pgquery.SubLinkType_EXPR_SUBLINK:
			if targets := link.GetSubselect().GetSelectStmt().GetTargetList(); len(targets) == 1 {
				if name := targets[0].GetResTarget().GetName(); name != "" {
					return name
				}
				return columnName(targets[0].GetResTarget().GetVal())
			}
		}
	}
	return ""
}

// nullableRead reports a column read as it is, or through a type cast, that
// can be NULL.
func nullableRead(expr *pgquery.Node, sources []targetSource) bool {
	if cast := expr.GetTypeCast(); cast != nil {
		return nullableRead(cast.GetArg(), sources)
	}
	source, column, ok := resolveColumn(expr.GetColumnRef(), sources)
	if !ok || source.table == nil || source.notNull[column] {
		return false
	}
	found := source.table.Column(column)
	return found != nil && (!found.NotNull || source.outer)
}

// resolveColumn finds the source a column reference reads and the column's
// name; false when the reference is not a column or the source is not
// certain.
func resolveColumn(ref *pgquery.ColumnRef, sources []targetSource) (*targetSource, string, bool) {
	if ref == nil {
		return nil, "", false
	}
	var names []string
	for _, field := range ref.GetFields() {
		names = append(names, field.GetString_().GetSval())
	}
	column := strings.ToLower(names[len(names)-1])
	var candidates []*targetSource
	if len(names) >= 2 {
		qualifier := names[len(names)-2]
		for i := range sources {
			if sources[i].name == qualifier {
				candidates = append(candidates, &sources[i])
			}
		}
	} else {
		for i := range sources {
			if sources[i].table == nil {
				return nil, "", false // a subquery or a function may have the column: unknown
			}
			if sources[i].table.Column(column) != nil {
				candidates = append(candidates, &sources[i])
			}
		}
	}
	if len(candidates) != 1 {
		return nil, "", false
	}
	return candidates[0], column, true
}
