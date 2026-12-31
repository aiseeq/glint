package sqlschema

import (
	"regexp"
	"strings"

	pgquery "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/proto"
)

// NullableExclusion is a NOT IN over a subquery whose column can be NULL.
type NullableExclusion struct {
	Column string
	// Offset is the offset of the column in the text.
	Offset int
}

// excludesSubquery finds the text that can hold a NOT IN (SELECT ...) or its
// other form, <> ALL (SELECT ...), before the text is parsed.
var excludesSubquery = regexp.MustCompile(`(?is)(?:\bnot\b.*\bin|(?:<>|!=)\s*all)\s*\(\s*(?:select|with)\b`)

// NullableExclusions returns the subqueries of NOT IN whose column can be NULL:
//
//	SELECT t.id FROM tasks t WHERE t.id NOT IN (SELECT parent_id FROM tasks)
//
// A column can be NULL when its table allows it or when it comes from the
// outer side of a join, unless a condition of the subquery keeps NULL out. An
// expression and a column the schema does not know are left out. The text may
// be a statement or a condition written apart from one.
func (s *Schema) NullableExclusions(sql string) []NullableExclusion {
	if !excludesSubquery.MatchString(sql) {
		return nil
	}
	result, shift, ok := parseCode(sql)
	if !ok {
		return nil
	}
	ctes := make(map[string]bool)
	var excluded []*pgquery.SelectStmt
	walk(result.ProtoReflect(), func(message proto.Message) {
		switch node := message.(type) {
		case *pgquery.CommonTableExpr:
			ctes[strings.ToLower(node.GetCtename())] = true
		case *pgquery.BoolExpr:
			if link := node.GetArgs()[0].GetSubLink(); node.GetBoolop() == pgquery.BoolExprType_NOT_EXPR &&
				link.GetSubLinkType() == pgquery.SubLinkType_ANY_SUBLINK && len(link.GetOperName()) == 0 {
				excluded = append(excluded, link.GetSubselect().GetSelectStmt())
			}
		case *pgquery.SubLink:
			if operator := node.GetOperName(); node.GetSubLinkType() == pgquery.SubLinkType_ALL_SUBLINK &&
				len(operator) > 0 && operator[len(operator)-1].GetString_().GetSval() == "<>" {
				excluded = append(excluded, node.GetSubselect().GetSelectStmt())
			}
		}
	})
	var found []NullableExclusion
	for _, sel := range excluded {
		for _, target := range s.unionTargets(sel, ctes) {
			if target.Nullable {
				found = append(found, NullableExclusion{Column: target.Name, Offset: max(0, target.Offset-shift)})
			}
		}
	}
	return found
}

// unionTargets returns the columns of a SELECT, or of every SELECT a UNION
// adds up. The right side of EXCEPT adds no row; INTERSECT is not followed.
func (s *Schema) unionTargets(sel *pgquery.SelectStmt, ctes map[string]bool) []Target {
	switch sel.GetOp() {
	case pgquery.SetOperation_SETOP_UNION:
		return append(s.unionTargets(sel.GetLarg(), ctes), s.unionTargets(sel.GetRarg(), ctes)...)
	case pgquery.SetOperation_SETOP_NONE:
		targets, _ := selectTargets(sel, s, ctes)
		return targets
	}
	return nil
}
