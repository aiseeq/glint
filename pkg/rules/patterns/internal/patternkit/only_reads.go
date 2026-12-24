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
	sqlQuoted    = regexp.MustCompile(`'(?:[^']|'')*'`)
)

// OnlyReads reports a method body of receiver type recv that shows a SELECT
// (a literal or a string constant, a package one too) and writes nothing:
// no call led by a write verb (Updates too), no call of another method of
// recv or of a loaded store's method that is not a read, no SQL that changes
// rows. SQL out of sight (a package variable) proves no read.
func OnlyReads(decls map[*types.Func]TypedFuncDecl, decl TypedFuncDecl, recv string) bool {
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
		if sqlWriteVerb.MatchString(sqlRowLock.ReplaceAllString(sqlQuoted.ReplaceAllString(text, "''"), "")) {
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
