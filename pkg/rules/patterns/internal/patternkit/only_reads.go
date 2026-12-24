package patternkit

import (
	"go/ast"
	"go/constant"
	"go/token"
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
// own name: example.com/app/storage.store, storage.Repository[int].
func IsStoreType(name string) bool {
	name, _, _ = strings.Cut(name, "[")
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
	// sqlInto matches SELECT ... INTO items_copy, which makes a table.
	sqlInto = regexp.MustCompile(`(?i)\bINTO\b`)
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
// name speaks for a write, so the body has to show the opposite by itself:
// what it hands to other functions of the project is out of sight, and the
// method stays a write.
type ReadProof struct {
	// Loaded holds the paths of the packages with source.
	Loaded map[string]bool
}

// OnlyReads reports a body that shows a SELECT and makes no call that may
// write. A SELECT may do the writing in a database function
// (SELECT create_order($1), nextval), so its texts call none but the built-in
// functions that only compute.
func (p *ReadProof) OnlyReads(decl TypedFuncDecl) bool {
	reads, writes := bodySQL(decl, computesOnly)
	return reads && !writes && !helpers.ContainsNode[*ast.CallExpr](decl.Decl.Body, func(call *ast.CallExpr) bool {
		return p.mayWrite(decl, call)
	})
}

// computesOnly reports SQL that calls no function that may write.
func computesOnly(sql string) bool {
	if sqlInto.MatchString(sql) {
		return false
	}
	for _, call := range sqlCall.FindAllStringSubmatch(sql, -1) {
		if !sqlComputes[strings.ToUpper(call[1])] {
			return false
		}
	}
	return true
}

var (
	// txControl matches the calls around the statements of a transaction.
	txControl = regexp.MustCompile(`^(?:Begin|Commit|Rollback)`)
	// orWrite matches a read that writes what it does not find: FirstOrCreate.
	orWrite = regexp.MustCompile(`Or(?:Create|Insert|Add|Save|Store|Put|Update|Init)`)
	// logOf matches a function of the project named after what it logs. It may
	// keep that log in the database: logChange.
	logOf = regexp.MustCompile(`^[Ll]og[A-Z]`)
)

// keepsLog reports a function of the project that may keep its log in the
// database: logChange, or a method of the same type named just log that
// answers whether it did. The Log of a logger the type embeds is a log.
func keepsLog(decl TypedFuncDecl, callee *types.Func) bool {
	if logOf.MatchString(callee.Name()) {
		return true
	}
	own, ok := decl.Info.Defs[decl.Decl.Name].(*types.Func)
	if !ok || !strings.EqualFold(callee.Name(), "log") || callee.Signature().Results().Len() == 0 {
		return false
	}
	owner := receiverStruct(callee)
	return owner != "" && owner == receiverStruct(own)
}

// mayWrite reports a call that is not seen to be harmless: a query whose SQL
// is not in the body, a function of the project, a function value, called or
// handed on, a library call that is handed the context.
func (p *ReadProof) mayWrite(decl TypedFuncDecl, call *ast.CallExpr) bool {
	if kind := decl.Info.Types[call.Fun]; kind.IsType() || kind.IsBuiltin() {
		return false
	}
	callee := helpers.CalledFunc(call, decl.Info)
	loaded := callee != nil && callee.Pkg() != nil && p.Loaded[callee.Pkg().Path()]
	if helpers.IsLoggerCallTyped(call, decl.Info) && (!loaded || !keepsLog(decl, callee)) {
		return false
	}
	if _, literal := ast.Unparen(call.Fun).(*ast.FuncLit); literal || IsNamedType(decl.Info.TypeOf(call.Fun), "context", "CancelFunc") {
		return false // the calls of a literal are looked at as well
	}
	if callee == nil || namedAsWrite(call) || orWrite.MatchString(callee.Name()) || slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return isFuncValue(decl.Info, arg) }) {
		return true
	}
	recv := callee.Signature().Recv()
	reads := isReadName(callee.Name())
	if slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return showsStatement(decl, arg) }) {
		return !reads && (recv == nil || !types.IsInterface(recv.Type()))
	}
	if loaded {
		return true
	}
	// error.Error, context.WithTimeout
	if pkg := callee.Pkg(); pkg == nil || pkg.Path() == "context" || txControl.MatchString(callee.Name()) {
		return false
	}
	return reads && recv != nil || slices.ContainsFunc(call.Args, func(arg ast.Expr) bool { return IsContextArg(decl.Info.TypeOf(arg)) })
}

// isFuncValue reports a function that is not written out in place.
func isFuncValue(info *types.Info, arg ast.Expr) bool {
	typ := info.TypeOf(arg)
	if _, literal := ast.Unparen(arg).(*ast.FuncLit); literal || typ == nil {
		return false
	}
	_, ok := typ.Underlying().(*types.Signature)
	return ok
}

// showsStatement reports an argument whose SQL is in sight: a constant, or a
// variable of the function that only constants are assigned to. bodySQL has
// read the text itself.
func showsStatement(decl TypedFuncDecl, arg ast.Expr) bool {
	constantSQL := func(expr ast.Expr) bool {
		value := decl.Info.Types[expr].Value
		return value != nil && value.Kind() == constant.String && sqlStatement.MatchString(constant.StringVal(value))
	}
	if constantSQL(arg) {
		return true
	}
	ident, ok := ast.Unparen(arg).(*ast.Ident)
	if !ok {
		return false
	}
	variable, ok := decl.Info.Uses[ident].(*types.Var)
	if !ok {
		return false
	}
	shown, hidden := false, false
	assigned := func(target ast.Expr, values []ast.Expr, i, targets int) {
		if name, ok := ast.Unparen(target).(*ast.Ident); !ok || decl.Info.ObjectOf(name) != variable {
			return
		}
		if len(values) == targets && constantSQL(values[i]) {
			shown = true
		} else {
			hidden = true
		}
	}
	ast.Inspect(decl.Decl.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, target := range n.Lhs {
				assigned(target, n.Rhs, i, len(n.Lhs))
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if len(n.Values) > 0 {
					assigned(name, n.Values, i, len(n.Names))
				}
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				assigned(n.X, nil, 0, 1)
			}
		}
		return true
	})
	return shown && !hidden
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
