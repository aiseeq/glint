package dbrules

import (
	"maps"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/core"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSQLRowsCloseRule_Metadata(t *testing.T) {
	rule := NewSQLRowsCloseRule()

	assert.Equal(t, "sql-rows-close", rule.Name())
	assert.Equal(t, "patterns", rule.Category())
	assert.Equal(t, core.SeverityHigh, rule.DefaultSeverity())
}

func TestSQLRowsCloseRule_Detection(t *testing.T) {
	rule := NewSQLRowsCloseRule()

	tests := []struct {
		name        string
		code        string
		extra       map[string]string
		expectMatch bool
	}{
		{
			name: "query without close",
			code: `package main

import "database/sql"

func example(db *sql.DB) {
	rows, err := db.Query("SELECT * FROM users")
	if err != nil {
		return
	}
	_ = rows
}
`,
			expectMatch: true,
		},
		{
			name: "query with defer close",
			code: `package main

import "database/sql"

func example(db *sql.DB) {
	rows, err := db.Query("SELECT * FROM users")
	if err != nil {
		return
	}
	defer rows.Close()
}
`,
			expectMatch: false,
		},
		{
			name: "query with close",
			code: `package main

import "database/sql"

func example(db *sql.DB) {
	rows, err := db.Query("SELECT * FROM users")
	if err != nil {
		return
	}
	rows.Close()
}
`,
			expectMatch: false,
		},
		{
			name: "queryContext without close",
			code: `package main

import (
	"context"
	"database/sql"
)

func example(ctx context.Context, db *sql.DB) {
	rows, err := db.QueryContext(ctx, "SELECT * FROM users")
	if err != nil {
		return
	}
	_ = rows
}
`,
			expectMatch: true,
		},
		{
			name: "rows handed to a same-file helper that closes them",
			code: `package main

import "database/sql"

func example(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	return scanNames(rows)
}

func scanNames(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
`,
			expectMatch: false,
		},
		{
			name: "rows handed to a same-file helper that leaks them",
			code: `package main

import "database/sql"

func example(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	return scanNames(rows)
}

func scanNames(rows *sql.Rows) ([]string, error) {
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
`,
			expectMatch: true,
		},
		{
			name: "rows returned to the caller",
			code: `package main

import "database/sql"

func example(db *sql.DB) (*sql.Rows, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	return rows, nil
}
`,
			expectMatch: false,
		},
		{
			name: "rows handed to a method of another package",
			code: `package main

import (
	"database/sql"

	"example.com/rulestest/scan"
)

func example(db *sql.DB, s *scan.Scanner) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	return s.Names(rows)
}
`,
			extra: map[string]string{"scan/scan.go": `package scan

import "database/sql"

type Scanner struct{}

func (s *Scanner) Names(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	return nil, rows.Err()
}
`},
			expectMatch: false,
		},
		{
			// Repro: url.Values from URL.Query() was taken for SQL rows —
			// only receivers spelled URL or url were excluded.
			name: "url values are not rows",
			code: `package main

import "net/url"

func example(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	values := parsed.Query()
	return values.Get("a"), nil
}
`,
			expectMatch: false,
		},
		{
			name: "query string getter is not rows",
			code: `package main

type ginLike struct{}

func (ginLike) Query(key string) string { return key }

func example(c ginLike) string {
	id := c.Query("id")
	return id
}
`,
			expectMatch: false,
		},
		{
			// Repro: the rows leaked inside the returned handler closure were
			// never looked at — function literals were skipped.
			name: "rows leaked inside a returned handler",
			code: `package main

import (
	"database/sql"
	"net/http"
)

type API struct{ db *sql.DB }

func (a *API) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := a.db.Query("SELECT id FROM t")
		if err != nil {
			return
		}
		for rows.Next() {
		}
	}
}
`,
			expectMatch: true,
		},
		{
			name: "rows-like interface of another driver",
			code: `package main

type Rows interface {
	Close()
	Next() bool
	Scan(dest ...any) error
	Err() error
}

type Pool interface {
	Query(sql string, args ...any) (Rows, error)
}

func example(p Pool) {
	rows, err := p.Query("SELECT 1")
	if err != nil {
		return
	}
	for rows.Next() {
	}
}
`,
			expectMatch: true,
		},
		{
			name: "rows ignored",
			code: `package main

import "database/sql"

func example(db *sql.DB) {
	_, err := db.Query("SELECT * FROM users")
	if err != nil {
		return
	}
}
`,
			expectMatch: false, // Ignored with _
		},
	}

	cases := make(map[string]map[string]string, len(tests))
	for _, tt := range tests {
		files := map[string]string{"service.go": tt.code}
		maps.Copy(files, tt.extra)
		cases[tt.name] = files
	}
	found := rulestest.RunRuleOnCases(t, rule, nil, cases)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations := found[tt.name]

			if tt.expectMatch {
				require.NotEmpty(t, violations, "Expected violation for: %s", tt.name)
				assert.Equal(t, "sql_rows_leak", violations[0].Context["pattern"])
			} else {
				assert.Empty(t, violations, "Expected no violations for: %s", tt.name)
			}
		})
	}
}

// A resource put into a field belongs to the owner of the field when Close of
// the owner closes it.
func TestSQLRowsCloseRule_OwnerStruct(t *testing.T) {
	const head = `package sample

import (
	"database/sql"
	"io"
)

var _ io.Closer

`
	handed := map[string]string{
		"returned owner that closes it": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"owner without field names": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{rows}, nil
}
`,
		"owner in a variable": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	r := &reader{f: rows}
	return r, nil
}
`,
		"owner in a declared variable": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	var r = &reader{f: rows}
	return r, nil
}
`,
		"owner in a named result": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (r *reader, err error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	r = &reader{f: rows}
	return
}
`,
		"owner closed here": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	r := &reader{f: rows}
	defer r.Close()
	return nil, nil
}
`,
		"owner passed to a function that closes it": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func finish(c io.Closer) { _ = c.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	finish(&reader{f: rows})
	return nil, nil
}
`,
		"owner of an owner": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
type outer struct { in *reader }
func (o outer) Close() error { return o.in.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return outer{in: &reader{f: rows}}, nil
}
`,
		"closed through a variable": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { f := r.f; r.f = nil; return f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"closed by another method": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.stop() }
func (r *reader) stop() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"closed by a function": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { finish(r.f); return nil }
func finish(f *sql.Rows) { _ = f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"generic owner": `type reader[T any] struct { last T; f *sql.Rows }
func (r *reader[T]) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader[int]{f: rows}, nil
}
`,
	}
	leaked := map[string]string{
		"owner without Close": `type reader struct { f *sql.Rows }
func open(db *sql.DB) (*reader, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"Close that leaves the field open": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return nil }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"Close of another field": `type reader struct { f, g *sql.Rows }
func (r *reader) Close() error { return r.g.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"methods that call each other": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.stop() }
func (r *reader) stop() error { return r.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return &reader{f: rows}, nil
}
`,
		"owner that goes nowhere": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	_ = &reader{f: rows}
	return nil, nil
}
`,
		"owner in a variable that goes nowhere": `type reader struct { f *sql.Rows }
func (r *reader) Close() error { return r.f.Close() }
func open(db *sql.DB) (io.Closer, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	r := &reader{f: rows}
	_ = r
	return nil, nil
}
`,
		"list of what nobody closes": `type reader struct { f *sql.Rows }
func open(db *sql.DB) ([]any, error) {
	rows, err := db.Query("SELECT 1")
	if err != nil { return nil, err }
	return []any{rows}, nil
}
`,
	}
	cases := make(map[string]map[string]string)
	for _, group := range []map[string]string{handed, leaked} {
		for name, code := range group {
			cases[name] = map[string]string{"sample.go": head + code}
		}
	}
	found := rulestest.RunRuleOnCases(t, NewSQLRowsCloseRule(), nil, cases)
	for name := range cases {
		_, leaks := leaked[name]
		assert.Len(t, found[name], map[bool]int{true: 1}[leaks], name)
	}
}

// Close of the rows themselves closes them, whatever it does inside.
func TestSQLRowsCloseRule_OwnRowsType(t *testing.T) {
	const head = `package sample

type Rows struct{ cancel func() }

func (r *Rows) Next() bool        { return false }
func (r *Rows) Scan(...any) error { return nil }
func (r *Rows) Err() error        { return nil }
func (r *Rows) Close() error      { r.cancel(); return nil }

func query() (*Rows, error) { return &Rows{}, nil }

`
	const use = `func use() (*page, error) {
	rows, err := query()
	if err != nil {
		return nil, err
	}
`
	handed := map[string]string{
		"closed by a function": "type page struct{}\nfunc finish(r *Rows) { _ = r.Close() }\n" + use + "\tfinish(rows)\n\treturn nil, nil\n}\n",
		"closed by a method":   "type page struct{}\nfunc (r *Rows) end() { _ = r.Close() }\nfunc finish(r *Rows) { r.end() }\n" + use + "\tfinish(rows)\n\treturn nil, nil\n}\n",
		"closed by the owner":  "type page struct{ rows *Rows }\nfunc (p *page) Close() error { return p.rows.Close() }\n" + use + "\treturn &page{rows}, nil\n}\n",
		"embedded":             "type page struct{ *Rows }\n" + use + "\treturn &page{rows}, nil\n}\n",
	}
	leaked := map[string]string{
		"only read by a function": "type page struct{}\nfunc finish(r *Rows) { _ = r.Next() }\n" + use + "\tfinish(rows)\n\treturn nil, nil\n}\n",
		"left open by the owner":  "type page struct{ rows *Rows }\nfunc (p *page) Close() error { return p.rows.Err() }\n" + use + "\treturn &page{rows}, nil\n}\n",
	}
	cases := make(map[string]map[string]string)
	for _, group := range []map[string]string{handed, leaked} {
		for name, code := range group {
			cases[name] = map[string]string{"sample.go": head + code}
		}
	}
	found := rulestest.RunRuleOnCases(t, NewSQLRowsCloseRule(), nil, cases)
	for name := range cases {
		_, leaks := leaked[name]
		assert.Len(t, found[name], map[bool]int{true: 1}[leaks], name)
	}
}

// Rows of a second query put into the variable of the first need their own close.
func TestSQLRowsCloseRule_SecondQuery(t *testing.T) {
	const head = `package sample

import "database/sql"

func load(db *sql.DB, more int) error {
	rows, err := db.Query("a")
	if err != nil {
		return err
	}
`
	const second = "\trows, err = db.Query(\"b\") // second\n\tif err != nil {\n\t\treturn err\n\t}\n"
	const again = "\tagain, err := db.Query(\"b\") // second\n\tif err != nil {\n\t\treturn err\n\t}\n\trows = again\n"
	const read = "\tfor rows.Next() {\n\t}\n\treturn rows.Err()\n}\n"
	leaked := map[string]string{
		"deferred before":          "\tdefer rows.Close()\n" + second + read,
		"deferred before, by name": "\tdefer rows.Close()\n" + again + read,
		"closed before":            "\t_ = rows.Close()\n" + second + read,
	}
	closed := map[string]string{
		"both closed":          "\t_ = rows.Close()\n" + second + "\tdefer rows.Close()\n" + read,
		"both closed, by name": "\tdefer rows.Close()\n" + again + "\tdefer rows.Close()\n" + read,
		"by another name":      "\t_ = rows.Close()\n" + again + "\tcur := rows\n\tdefer cur.Close()\n" + read,
		"deferred literal":     "\tdefer func() { _ = rows.Close() }()\n\t_ = rows.Close()\n" + second + read,
		"in a loop":            "\tfor range more {\n\t\t_ = rows.Close()\n" + second + "\t}\n\tdefer rows.Close()\n" + read,
	}
	cases := make(map[string]map[string]string)
	for _, group := range []map[string]string{leaked, closed} {
		for name, code := range group {
			cases[name] = map[string]string{"sample.go": head + code}
		}
	}
	found := rulestest.RunRuleOnCases(t, NewSQLRowsCloseRule(), nil, cases)
	for name, files := range cases {
		if _, leaks := leaked[name]; !leaks {
			assert.Empty(t, found[name], name)
			continue
		}
		if assert.Len(t, found[name], 1, name) {
			assert.Contains(t, strings.Split(files["sample.go"], "\n")[found[name][0].Line-1], "// second", name)
		}
	}
}
