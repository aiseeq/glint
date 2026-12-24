package patternkit

import (
	"go/ast"
	"go/constant"
	"go/types"
	"regexp"
	"slices"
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

// IsStoreType reports a type, named with its package, that is a store by its
// own name: example.com/app/storage.store.
func IsStoreType(name string) bool {
	return IsDataAccessReceiver(name[strings.LastIndex(name, ".")+1:])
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

// storeWrite matches the calls that write rows without a write verb in front:
// NamedExecContext, MustExec, pgx's CopyFrom and SendBatch.
var storeWrite = regexp.MustCompile(`^(?:(?:Must|Named)+Exec|CopyFrom|SendBatch)`)

// OnlyReads reports a method body of receiver type recv that shows a SELECT
// (a literal or a string constant, a package one too) and writes nothing:
// no call led by a write verb (Updates too), no call of another method of
// recv or of a loaded store's method that is not a read, no SQL that changes
// rows. SQL out of sight (a package variable) proves no read.
func OnlyReads(decls map[*types.Func]TypedFuncDecl, decl TypedFuncDecl, recv string) bool {
	reads, writes := bodySQL(decl, func(string) bool { return true })
	return reads && !writes && !helpers.ContainsNode[*ast.CallExpr](decl.Decl.Body, func(call *ast.CallExpr) bool {
		return namedAsWrite(call) || callsMethodOf(decls, decl.Info, call, recv)
	})
}

// ReadProof answers for the methods named after a write that only read. The
// name speaks for a write, so whatever may write and is not shown to read
// leaves the method a write.
type ReadProof struct {
	Decls map[*types.Func]TypedFuncDecl
	// Loaded holds the packages with source: what their interfaces do is not
	// known from the name of the library they come from.
	Loaded map[*types.Package]bool
	// writers are the loaded functions examined so far: true, if one may
	// write. One still being examined adds nothing to its own calls.
	writers map[*types.Func]bool
}

// OnlyReads is the function of the same name for a method named after a
// write. A SELECT may do the writing in a database function
// (SELECT create_order($1), nextval), so its texts call none but the built-in
// functions that only compute, and every loaded function it calls is held to
// the same.
func (p *ReadProof) OnlyReads(decl TypedFuncDecl, recv string) bool {
	reads, _ := bodySQL(decl, computesOnly)
	return reads && !p.mayWrite(decl, recv)
}

// computesOnly reports SQL that calls no function that may write.
func computesOnly(sql string) bool {
	for _, call := range sqlCall.FindAllStringSubmatch(sql, -1) {
		if !sqlComputes[strings.ToUpper(call[1])] {
			return false
		}
	}
	return true
}

func (p *ReadProof) mayWrite(decl TypedFuncDecl, recv string) bool {
	if _, writes := bodySQL(decl, computesOnly); writes {
		return true
	}
	writes := false
	ast.Inspect(decl.Decl.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			writes = writes || namedAsWrite(n) || callsMethodOf(p.Decls, decl.Info, n, recv) || p.calleeMayWrite(n, decl.Info)
		case *ast.Ident:
			writes = writes || packageText(decl.Info.Uses[n])
		}
		return !writes
	})
	return writes
}

// calleeMayWrite looks into a loaded callee. One without a body is a function
// value or a method of a project's interface: handed the context, it may do
// anything unless it logs or is named a read.
func (p *ReadProof) calleeMayWrite(call *ast.CallExpr, info *types.Info) bool {
	callee := helpers.CalledFunc(call, info)
	if callee != nil {
		callee = callee.Origin()
		if decl, loaded := p.Decls[callee]; loaded {
			if storeRead(callee) {
				return false
			}
			writes, known := p.writers[callee]
			if !known {
				if p.writers == nil {
					p.writers = make(map[*types.Func]bool)
				}
				p.writers[callee] = false
				writes = p.mayWrite(decl, "")
				p.writers[callee] = writes
			}
			return writes
		}
		if !p.Loaded[callee.Pkg()] || isReadName(callee.Name()) {
			return false
		}
	}
	if _, literal := ast.Unparen(call.Fun).(*ast.FuncLit); literal || helpers.IsLoggerCallTyped(call, info) {
		return false
	}
	return slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return IsContextArg(info.TypeOf(arg)) })
}

// packageText reports a string variable of a package: SQL kept in one is out
// of sight.
func packageText(obj types.Object) bool {
	v, ok := obj.(*types.Var)
	if !ok || !IsPackageLevelVar(v) {
		return false
	}
	basic, ok := v.Type().Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// namedAsWrite reports a call whose name says it writes.
func namedAsWrite(call *ast.CallExpr) bool {
	name := helpers.CalleeName(call)
	return helpers.IsWriteName(strings.TrimSuffix(name, "s")) || storeWrite.MatchString(name)
}

// bodySQL reads the SQL statements of a body, its literals and the string
// constants it uses: whether one is a SELECT, and whether one changes rows or
// is not accepted.
func bodySQL(decl TypedFuncDecl, accepts func(sql string) bool) (reads, writes bool) {
	var texts []string
	for _, literal := range SqlTexts(decl.Decl.Body, func(string) bool { return true }) {
		texts = append(texts, literal.Text)
	}
	ast.Inspect(decl.Decl.Body, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok {
			if c, ok := decl.Info.Uses[ident].(*types.Const); ok && c.Val().Kind() == constant.String {
				texts = append(texts, constant.StringVal(c.Val()))
			}
		}
		return true
	})
	for _, text := range texts {
		statement := sqlStatement.FindStringSubmatch(text)
		if statement == nil {
			continue
		}
		text = sqlRowLock.ReplaceAllString(sqlQuoted.ReplaceAllString(text, "''"), "")
		if sqlWriteVerb.MatchString(text) || !accepts(text) {
			return reads, true
		}
		reads = reads || strings.EqualFold(statement[1], "SELECT") || strings.EqualFold(statement[1], "WITH")
	}
	return reads, false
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
	owner := receiverStruct(callee)
	if owner == "" {
		return false
	}
	if owner == recv {
		return true
	}
	_, loaded := decls[callee.Origin()]
	return loaded && IsStoreType(owner) && !isReadName(callee.Name())
}

// storeRead reports a store's method named a read.
func storeRead(method *types.Func) bool {
	return IsStoreType(receiverStruct(method)) && isReadName(method.Name())
}

// receiverStruct names the struct a method belongs to, "" for a function.
func receiverStruct(fn *types.Func) string {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return ""
	}
	return NamedStruct(sig.Recv().Type())
}

func isReadName(name string) bool {
	return ReadMethod.MatchString(strings.ToUpper(name[:1]) + name[1:])
}
