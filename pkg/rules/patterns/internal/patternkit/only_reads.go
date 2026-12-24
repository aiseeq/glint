package patternkit

import (
	"go/ast"
	"go/constant"
	"go/types"
	"regexp"
	"strings"

	"github.com/aiseeq/glint/pkg/rules/helpers"
)

// NamedStruct returns the name of a named struct type or a pointer to one.
func NamedStruct(t types.Type) string {
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok {
		return ""
	}
	if _, ok := named.Underlying().(*types.Struct); !ok {
		return ""
	}
	return types.TypeString(named, nil)
}

// ShortTypeName drops the package path of a type name.
func ShortTypeName(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

var (
	// sqlStatement matches a text that starts an SQL statement, past leading
	// comments, and captures its verb.
	sqlStatement = regexp.MustCompile(`(?is)^\s*(?:--[^\n]*\n\s*|/\*.*?\*/\s*)*\(?\s*(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|UPSERT)\b`)
	// sqlWriteVerb matches SQL that changes rows, once quoted strings and
	// sqlRowLock are cut out.
	sqlWriteVerb = regexp.MustCompile(`(?i)\b(?:INSERT|UPDATE|DELETE|MERGE|UPSERT)\b`)
	sqlRowLock   = regexp.MustCompile(`(?i)\bFOR\s+(?:NO\s+KEY\s+)?UPDATE\b`)
	// sqlCall matches a word before a parenthesis: a function or a keyword.
	sqlCall   = regexp.MustCompile(`([A-Za-z_][\w.$]*)\s*\(`)
	sqlQuoted = regexp.MustCompile(`'(?:[^']|'')*'`)
)

// sqlComputes are the keywords a parenthesis may follow and the functions that
// compute a value from their arguments or rows.
var sqlComputes = func() map[string]bool {
	words := make(map[string]bool)
	for word := range strings.FieldsSeq(`
		SELECT WITH AS FROM JOIN LATERAL ON USING WHERE AND OR NOT IN EXISTS ANY ALL SOME BY HAVING OVER FILTER
		VALUES DISTINCT UNION EXCEPT INTERSECT CASE WHEN THEN ELSE BETWEEN LIKE ILIKE IS LIMIT OFFSET ARRAY ROW
		MATERIALIZED INTERVAL
		COUNT SUM MIN MAX AVG BOOL_AND BOOL_OR EVERY ARRAY_AGG STRING_AGG JSON_AGG JSONB_AGG JSON_OBJECT_AGG JSONB_OBJECT_AGG
		ROW_NUMBER RANK DENSE_RANK LAG LEAD FIRST_VALUE LAST_VALUE
		COALESCE NULLIF GREATEST LEAST CAST ABS ROUND CEIL CEILING FLOOR MOD SIGN TRUNC
		LOWER UPPER TRIM BTRIM LTRIM RTRIM LENGTH CHAR_LENGTH SUBSTRING SUBSTR LEFT RIGHT POSITION STRPOS REPLACE CONCAT CONCAT_WS
		SPLIT_PART FORMAT MD5 SHA256 ENCODE DECODE STARTS_WITH REGEXP_REPLACE
		NOW DATE DATE_TRUNC DATE_PART EXTRACT AGE TO_CHAR TO_DATE TO_TIMESTAMP TO_NUMBER MAKE_INTERVAL
		ARRAY_LENGTH CARDINALITY ARRAY_POSITION ARRAY_REMOVE UNNEST GENERATE_SERIES
		ROW_TO_JSON TO_JSON TO_JSONB JSON_BUILD_OBJECT JSONB_BUILD_OBJECT JSON_BUILD_ARRAY JSONB_BUILD_ARRAY
		JSONB_ARRAY_ELEMENTS JSONB_ARRAY_ELEMENTS_TEXT JSONB_ARRAY_LENGTH JSONB_EXTRACT_PATH_TEXT JSONB_TYPEOF
		VARCHAR CHAR NUMERIC DECIMAL TIMESTAMP TIMESTAMPTZ TIME BIT`) {
		words[word] = true
	}
	return words
}()

// OnlyReads reports a method body of receiver type recv that shows a SELECT
// (a literal or a string constant, a package one too) and writes nothing:
// no call led by a write verb (Updates too), no call of another method of
// recv or of a loaded store's method that is not a read, no SQL that changes
// rows. SQL out of sight (a package variable) proves no read.
func OnlyReads(decls map[*types.Func]TypedFuncDecl, decl TypedFuncDecl, recv string) bool {
	return onlyReads(decls, decl, recv, func(string) bool { return true })
}

// ProvenOnlyReads is OnlyReads for a method named after a write: a SELECT may
// do the writing in a database function (SELECT create_order($1), nextval),
// so its texts call none but the built-in functions that only compute.
func ProvenOnlyReads(decls map[*types.Func]TypedFuncDecl, decl TypedFuncDecl, recv string) bool {
	return onlyReads(decls, decl, recv, func(sql string) bool {
		for _, call := range sqlCall.FindAllStringSubmatch(sql, -1) {
			if !sqlComputes[strings.ToUpper(call[1])] {
				return false
			}
		}
		return true
	})
}

func onlyReads(decls map[*types.Func]TypedFuncDecl, decl TypedFuncDecl, recv string, accepts func(sql string) bool) bool {
	var texts []string
	for _, literal := range SqlTexts(decl.Decl.Body, func(string) bool { return true }) {
		texts = append(texts, literal.Text)
	}
	writes := false
	ast.Inspect(decl.Decl.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			name := strings.TrimSuffix(helpers.CalleeName(n), "s")
			writes = writes || helpers.IsWriteName(name) || callsMethodOf(decls, decl.Info, n, recv)
		case *ast.Ident:
			if c, ok := decl.Info.Uses[n].(*types.Const); ok && c.Val().Kind() == constant.String {
				texts = append(texts, constant.StringVal(c.Val()))
			}
		}
		return !writes
	})
	if writes {
		return false
	}
	reads := false
	for _, text := range texts {
		statement := sqlStatement.FindStringSubmatch(text)
		if statement == nil {
			continue
		}
		text = sqlRowLock.ReplaceAllString(sqlQuoted.ReplaceAllString(text, "''"), "")
		if sqlWriteVerb.MatchString(text) || !accepts(text) {
			return false
		}
		reads = reads || strings.EqualFold(statement[1], "SELECT") || strings.EqualFold(statement[1], "WITH")
	}
	return reads
}

// callsMethodOf reports a call of another method of the named struct recv,
// or of a store's method whose name is not a read (Query, Get, Sum, ...).
// The store is one of the loaded packages: a driver's DB (database/sql,
// sqlx, gorm) is reached through BeginTx, PrepareContext, Raw and Rebind to
// read as well.
func callsMethodOf(decls map[*types.Func]TypedFuncDecl, info *types.Info, call *ast.CallExpr, recv string) bool {
	callee := helpers.CalledFunc(call, info)
	if callee == nil {
		return false
	}
	sig, ok := callee.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	owner := NamedStruct(sig.Recv().Type())
	if owner == recv {
		return true
	}
	if _, loaded := decls[callee.Origin()]; !loaded {
		return false
	}
	name := callee.Name()
	return IsDataAccessReceiver(ShortTypeName(owner)) && !ReadMethod.MatchString(strings.ToUpper(name[:1])+name[1:])
}
