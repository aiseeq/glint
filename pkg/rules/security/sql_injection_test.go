package security

import (
	"maps"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

func TestSQLInjectionRule(t *testing.T) {
	tests := []struct {
		name           string
		code           string
		wantViolations int
		wantPattern    string // "concatenation" or "sprintf"
	}{
		{
			name: "safe parameterized query",
			code: `package main

import "database/sql"

func getUser(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = $1", id)
}`,
			wantViolations: 0,
		},
		{
			name: "safe query with ? placeholder",
			code: `package main

import "database/sql"

func getUser(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = ?", id)
}`,
			wantViolations: 0,
		},
		{
			name: "string concatenation in Query",
			code: `package main

import "database/sql"

func getUser(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = " + id)
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "chained concatenation with trailing literal",
			code: `package main

import "database/sql"

func getUser(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = " + id + " LIMIT 1")
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "string concatenation in Exec",
			code: `package main

import "database/sql"

func deleteUser(db *sql.DB, id string) {
	db.Exec("DELETE FROM users WHERE id = " + id)
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "string concatenation in QueryRow",
			code: `package main

import "database/sql"

func getUser(db *sql.DB, name string) {
	db.QueryRow("SELECT * FROM users WHERE name = " + name)
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "fmt.Sprintf in Query",
			code: `package main

import (
	"database/sql"
	"fmt"
)

func getUser(db *sql.DB, id string) {
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
}`,
			wantViolations: 1,
			wantPattern:    "sprintf",
		},
		{
			name: "fmt.Sprintf in Exec",
			code: `package main

import (
	"database/sql"
	"fmt"
)

func updateUser(db *sql.DB, id, name string) {
	db.Exec(fmt.Sprintf("UPDATE users SET name = '%s' WHERE id = %s", name, id))
}`,
			wantViolations: 1,
			wantPattern:    "sprintf",
		},
		{
			name: "sqlx Get - SQL in 2nd arg",
			code: `package main

import "github.com/jmoiron/sqlx"

func getUser(db *sqlx.DB, id string) {
	var user User
	db.Get(&user, "SELECT * FROM users WHERE id = " + id)
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "sqlx Select - SQL in 2nd arg",
			code: `package main

import (
	"fmt"
	"github.com/jmoiron/sqlx"
)

func getUsers(db *sqlx.DB, role string) {
	var users []User
	db.Select(&users, fmt.Sprintf("SELECT * FROM users WHERE role = '%s'", role))
}`,
			wantViolations: 1,
			wantPattern:    "sprintf",
		},
		{
			name: "QueryContext - SQL in 2nd arg",
			code: `package main

import (
	"context"
	"database/sql"
)

func getUser(ctx context.Context, db *sql.DB, id string) {
	db.QueryContext(ctx, "SELECT * FROM users WHERE id = " + id)
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "Prepare with concatenation - should detect",
			code: `package main

import "database/sql"

func prepare(db *sql.DB, table string) {
	db.Prepare("SELECT * FROM " + table)
}`,
			wantViolations: 1,
			wantPattern:    "concatenation",
		},
		{
			name: "NamedExec with Sprintf",
			code: `package main

import (
	"fmt"
	"github.com/jmoiron/sqlx"
)

func insertUser(db *sqlx.DB, table string) {
	db.NamedExec(fmt.Sprintf("INSERT INTO %s (name) VALUES (:name)", table), map[string]interface{}{"name": "John"})
}`,
			wantViolations: 1,
			wantPattern:    "sprintf",
		},
		{
			name: "non-SQL concatenation - should not flag",
			code: `package main

import "database/sql"

func getUser(db *sql.DB, id string) {
	msg := "Hello " + id
	db.Query("SELECT * FROM users WHERE id = $1", id)
	println(msg)
}`,
			wantViolations: 0,
		},
		{
			name: "concatenation without SQL keywords - should not flag",
			code: `package main

import "database/sql"

func doSomething(db *sql.DB, value string) {
	db.Query("data: " + value)
}`,
			wantViolations: 0,
		},
	}

	cases := make(map[string]string, len(tests))
	for _, tt := range tests {
		cases[tt.name] = tt.code
	}
	found := analyzeSQLInjectionCases(t, cases)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations := found[tt.name]

			assert.Len(t, violations, tt.wantViolations, "Code:\n%s", tt.code)

			if tt.wantPattern != "" && len(violations) > 0 {
				pattern := violations[0].Context["pattern"]
				assert.Equal(t, tt.wantPattern, pattern,
					"Expected pattern '%s' but got '%s'", tt.wantPattern, pattern)
			}
		})
	}
}

// fakeSQLXModule stands in for github.com/jmoiron/sqlx so the typed load
// resolves the import without network access.
var fakeSQLXModule = map[string]string{
	"go.mod":                  "module example.com/rulestest\n\ngo 1.24\n\nrequire github.com/jmoiron/sqlx v1.0.0\n\nreplace github.com/jmoiron/sqlx => ./third_party/sqlx\n",
	"third_party/sqlx/go.mod": "module github.com/jmoiron/sqlx\n\ngo 1.24\n",
	"third_party/sqlx/sqlx.go": `package sqlx

type DB struct{}

func (db *DB) Get(dest interface{}, query string, args ...interface{}) error    { return nil }
func (db *DB) Select(dest interface{}, query string, args ...interface{}) error { return nil }
func (db *DB) NamedExec(query string, arg interface{}) (interface{}, error)     { return nil, nil }
`,
}

// analyzeSQLInjection loads code as db/db.go of a typed module and returns the
// rule's findings in it. User stands in for the row type the cases scan into.
func analyzeSQLInjection(t *testing.T, code string) []*core.Violation {
	t.Helper()
	files := map[string]string{"db/db.go": code + "\n\ntype User struct{}\n"}
	maps.Copy(files, fakeSQLXModule)
	project := rulestest.Project(t, files)
	violations, err := NewSQLInjectionRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var inFile []*core.Violation
	for _, v := range violations {
		if filepath.ToSlash(v.File) == "db/db.go" {
			inFile = append(inFile, v)
		}
	}
	return inFile
}

// analyzeSQLInjectionCases loads isolated source files in one module and
// returns each case's findings by its original name.
func analyzeSQLInjectionCases(t *testing.T, cases map[string]string) map[string][]*core.Violation {
	t.Helper()
	sources := make(map[string]map[string]string, len(cases))
	for name, code := range cases {
		sources[name] = map[string]string{"db.go": code + "\n\ntype User struct{}\n"}
	}
	return rulestest.RunRuleOnCases(t, NewSQLInjectionRule(), fakeSQLXModule, sources)
}

func analyzeSQLInjectionFileCases(t *testing.T, cases map[string]map[string]string) map[string][]*core.Violation {
	t.Helper()
	return rulestest.RunRuleOnCases(t, NewSQLInjectionRule(), fakeSQLXModule, cases)
}

func TestSQLInjectionWhitelistFunctionDeclarations(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{
			name: "declaration below call in same file",
			files: map[string]string{"db/db.go": `package db
import "database/sql"
func query(db *sql.DB, value string) { if !isKnownCol(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
func isKnownCol(v string) bool { return v == "name" || v == "email" }
`},
		},
		{
			name: "declaration in another package file",
			files: map[string]string{
				"db/db.go": `package db
import "database/sql"
func query(db *sql.DB, value string) { if !isKnownCol(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`,
				"db/whitelist.go": `package db
func isKnownCol(v string) bool { return v == "name" || v == "email" }
`,
			},
		},
		{
			name: "dynamic predicate in another package file",
			files: map[string]string{
				"db/db.go": `package db
import "database/sql"
func query(db *sql.DB, value string) { if !accept(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`,
				"db/whitelist.go": `package db
func accept(v string) bool { return v != "" }
`,
			},
			want: 1,
		},
		{
			name: "package selector calls finite whitelist",
			files: map[string]string{
				"db/db.go": `package db
import (
 "database/sql"
 "example.com/rulestest/filter"
)
func query(db *sql.DB, value string) { if !filter.Accept(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`,
				"filter/filter.go": `package filter
func Accept(v string) bool { return v == "name" || v == "email" }
`,
			},
			want: 0,
		},
		{
			name: "concrete method calls finite whitelist",
			files: map[string]string{"db/db.go": `package db
import "database/sql"
type checker struct{}
func (checker) known(v string) bool { return v == "name" || v == "email" }
func query(db *sql.DB, c checker, value string) { if !c.known(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`},
			want: 0,
		},
	}
	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		cases[tt.name] = tt.files
	}
	found := analyzeSQLInjectionFileCases(t, cases)
	// Alone, for the first package of the module to be one the answer hangs on.
	const another = "declaration in another package file"
	found[another] = analyzeSQLInjectionFileCases(t, map[string]map[string]string{another: cases[another]})[another]
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Len(t, found[tt.name], tt.want)
		})
	}
}

func TestSQLInjectionWhitelistPackageSelector(t *testing.T) {
	assertSQLInjectionWhitelistFindingCount(t, map[string]string{
		"db/db.go": `package db
import (
 "database/sql"
 "example.com/rulestest/filter"
)
func query(db *sql.DB, value string) { if !filter.Accept(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`,
		"filter/filter.go": `package filter
func Accept(v string) bool { return v == "name" || v == "email" }
`,
	}, 0)
}

func TestSQLInjectionWhitelistMethod(t *testing.T) {
	assertSQLInjectionWhitelistFindingCount(t, map[string]string{"db/db.go": `package db
import "database/sql"
type checker struct{}
func (checker) known(v string) bool { return v == "name" || v == "email" }
func query(db *sql.DB, c checker, value string) { if !c.known(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`}, 0)
}

func TestSQLInjectionWhitelistExplicitInstantiation(t *testing.T) {
	assertSQLInjectionWhitelistFindingCount(t, map[string]string{"db/db.go": `package db
import "database/sql"
func known[T ~string](v T) bool { return v == "name" || v == "email" }
func query(db *sql.DB, value string) { if !known[string](value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`}, 0)
}

func TestSQLInjectionWhitelistSwitchForm(t *testing.T) {
	assertSQLInjectionWhitelistFindingCount(t, map[string]string{"db/db.go": `package db
import "database/sql"
func known(v string) bool {
 switch v {
 case "name", "email": return true
 }
 return false
}
func query(db *sql.DB, value string) { if !known(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`}, 0)
}

func TestSQLInjectionWhitelistFormsOpenSetKeepsFinding(t *testing.T) {
	files := map[string]string{
		"db/db.go": `package db
import (
 "database/sql"
 "example.com/rulestest/filter"
)
type checker struct{}
func (checker) known(v string) bool { return v != "" }
func generic[T ~string](v T) bool { return v != "" }
func switched(v string) bool {
 switch v { case "name", "email": return true; default: return true }
}
func query(db *sql.DB, c checker, value string) {
 if !filter.Accept(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value)
}
func queryMethod(db *sql.DB, c checker, value string) {
 if !c.known(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value)
}
func queryGeneric(db *sql.DB, value string) {
 if !generic[string](value) { return }; db.Query("SELECT * FROM items ORDER BY " + value)
}
func querySwitch(db *sql.DB, value string) {
 if !switched(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value)
}
`,
		"filter/filter.go": `package filter
import "strings"
func Accept(v string) bool { return strings.HasPrefix(v, "name") }
`,
	}
	assertSQLInjectionWhitelistFindingCount(t, files, 4)
}

func TestSQLInjectionWhitelistInterfaceMethodKeepsFinding(t *testing.T) {
	assertSQLInjectionWhitelistFindingCount(t, map[string]string{"db/db.go": `package db
import "database/sql"
type checker interface { known(string) bool }
func query(db *sql.DB, c checker, value string) { if !c.known(value) { return }; db.Query("SELECT * FROM items ORDER BY " + value) }
`}, 1)
}

func assertSQLInjectionWhitelistFindingCount(t *testing.T, files map[string]string, want int) {
	t.Helper()
	maps.Copy(files, fakeSQLXModule)
	project := rulestest.Project(t, files)
	violations, err := NewSQLInjectionRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Len(t, violations, want)
}

func TestSQLInjectionQueryArgumentBySignature(t *testing.T) {
	code := `package main

import (
	"context"
	"database/sql"
	"fmt"
)

const usersTable = "users"

type Cache struct{}

func (Cache) Get(key string) string { return key }

func byIDCtx(ctx context.Context, db *sql.DB, id string) {
	db.QueryContext(ctx, "SELECT * FROM users WHERE id = '"+id+"'")
}

func byIDVar(db *sql.DB, id string) {
	q := "SELECT * FROM users WHERE id = '" + id + "'"
	db.Query(q)
}

func byIDAppended(db *sql.DB, id string) {
	q := "SELECT * FROM users"
	q += " WHERE id = '" + id + "'"
	db.Query(q)
}

func delCtx(ctx context.Context, db *sql.DB, id string) {
	db.ExecContext(ctx, fmt.Sprintf("DELETE FROM users WHERE id = '%s'", id))
}

func all(db *sql.DB) {
	db.Query("SELECT * FROM " + usersTable)
}

func allSprintfConst(db *sql.DB) {
	db.Query(fmt.Sprintf("SELECT * FROM %s", usersTable))
}

func ordered(db *sql.DB) {
	q := "SELECT * FROM users"
	q += " ORDER BY name"
	db.Query(q)
}

func last(c Cache, id string) string {
	return c.Get("lastUpdated:" + id)
}

func selectKey(c Cache, id string) string {
	return c.Get("select from where:" + id)
}
`
	violations := analyzeSQLInjection(t, code)
	var lines []int
	for _, v := range violations {
		lines = append(lines, v.Line)
	}
	// byIDCtx, byIDVar, byIDAppended, delCtx.
	assert.Equal(t, []int{16, 21, 27, 31}, lines)
}

func TestSQLInjectionWrapperMethodWithQueryParameter(t *testing.T) {
	code := `package main

import "context"

type DBTX interface {
	QueryContext(ctx context.Context, query string, args ...interface{}) (interface{}, error)
}

type Store struct{ db DBTX }

func (s Store) byID(ctx context.Context, id string) {
	s.db.QueryContext(ctx, "SELECT * FROM users WHERE id = " + id)
}
`
	violations := analyzeSQLInjection(t, code)
	require.Len(t, violations, 1)
	assert.Equal(t, 12, violations[0].Line)
}

func TestSQLInjectionSkipsNonGoFiles(t *testing.T) {
	rule := NewSQLInjectionRule()

	ctx := core.NewFileContext("/src/file.ts", "/src", []byte("db.query('SELECT * FROM ' + id)"), core.DefaultConfig())

	violations := rule.AnalyzeFile(ctx)

	assert.Empty(t, violations)
}

func TestSQLInjectionNoAST(t *testing.T) {
	rule := NewSQLInjectionRule()

	// Go file without AST
	ctx := core.NewFileContext("/src/file.go", "/src", []byte("package main"), core.DefaultConfig())
	// Don't set AST

	violations := rule.AnalyzeFile(ctx)

	assert.Empty(t, violations)
}
