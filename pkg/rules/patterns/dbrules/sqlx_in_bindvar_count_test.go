package dbrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sqlxInBindvarFilesPrefix = "module example.com/rulestest\n\ngo 1.24\n\nrequire github.com/jmoiron/sqlx v1.0.0\n\nreplace github.com/jmoiron/sqlx => ./third_party/sqlx\n"

const sqlxInBindvarStub = `package sqlx

func In(query string, args ...interface{}) (string, []interface{}, error) { return query, args, nil }
`

func sqlxInBindvarViolations(t *testing.T, source string) ([]*core.Violation, map[string]string) {
	t.Helper()
	files := map[string]string{
		"go.mod":                   sqlxInBindvarFilesPrefix,
		"third_party/sqlx/go.mod":  "module github.com/jmoiron/sqlx\n\ngo 1.24\n",
		"third_party/sqlx/sqlx.go": sqlxInBindvarStub,
		"storage/repo.go":          source,
	}
	violations, err := NewSQLXInBindvarCountRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	return violations, files
}

func TestSqlxInBindvarCount(t *testing.T) {
	violations, files := sqlxInBindvarViolations(t, `package storage

import "github.com/jmoiron/sqlx"

const staticQuery = "UPDATE users SET a = ?"

func update(unreachable string, ids []int, now int) {
	query, args, err := sqlx.In("UPDATE users SET a = ?, updated_at = ? WHERE id IN (?)", unreachable, ids) // want sqlx-in-bindvar-count
	_, _, _ = query, args, err
	args = append(args, now)
	query, args, err = sqlx.In(staticQuery, unreachable, ids) // want sqlx-in-bindvar-count
	_, _, _ = query, args, err
	_ = unreachable
}
`)
	require.Len(t, violations, 2)
	assert.Equal(t, patterntest.WantedLines(files, "sqlx-in-bindvar-count"), patterntest.FoundLines(violations))
	assert.Equal(t, core.SeverityHigh, violations[0].Severity)
	assert.Contains(t, violations[0].Message, "3")
	assert.Contains(t, violations[0].Message, "2")
	assert.Contains(t, violations[0].Message, "In")
	assert.Contains(t, violations[0].Suggestion, "all")
	assert.Contains(t, violations[0].Suggestion, "after")
}

func TestSqlxInBindvarCountNegatives(t *testing.T) {
	violations, _ := sqlxInBindvarViolations(t, `package storage

import "github.com/jmoiron/sqlx"

func In(query string, args ...interface{}) (string, []interface{}, error) { return query, args, nil }

func update(query string, values []interface{}) {
	static := "SELECT * FROM users WHERE id IN (" + "?)"
	_, _, _ = sqlx.In("SELECT * FROM users WHERE id = ?", values)
	_, _, _ = sqlx.In("SELECT * FROM users WHERE id = ?", values...)
	_, _, _ = sqlx.In(query, values)
	_, _, _ = In("SELECT * FROM users WHERE id = ? AND active = ?", values)
	_, _, _ = sqlx.In(static, values)
}
`)
	assert.Empty(t, violations)
}

// A variable two queries go through holds one of them at each call.
func TestSqlxInBindvarCountQueryAssignedAgain(t *testing.T) {
	violations, files := sqlxInBindvarViolations(t, `package storage

import "github.com/jmoiron/sqlx"

var archived = "SELECT id FROM users WHERE id IN (?) AND archived = ?"

func list(ids []int, active, byName bool) {
	query := "SELECT id FROM users WHERE id IN (?)"
	_, _, _ = sqlx.In(query, ids)
	query = "SELECT id FROM users WHERE id IN (?) AND active = ?"
	_, _, _ = sqlx.In(query, ids) // want sqlx-in-bindvar-count
	_, _, _ = sqlx.In(query, ids, active)
	_, _, _ = sqlx.In(archived, ids) // want sqlx-in-bindvar-count
	if byName {
		query = "SELECT id FROM users WHERE id IN (?)"
	}
	_, _, _ = sqlx.In(query, ids)
	query += " ORDER BY id"
	_, _, _ = sqlx.In(query, ids)
}
`)
	assert.Equal(t, patterntest.WantedLines(files, "sqlx-in-bindvar-count"), patterntest.FoundLines(violations))
}

// The query is the one the variable holds at the call: that of the last
// iteration, or one passed on through any number of variables.
func TestSQLXInBindvarCount_ByControlFlow(t *testing.T) {
	violations, _ := sqlxInBindvarViolations(t, `package storage

import "github.com/jmoiron/sqlx"

func Loop(ids []int) {
	q := "SELECT * FROM things WHERE id IN (?) AND a = ?"
	for i := 0; i < 2; i++ {
		if i == 0 {
			q = "SELECT * FROM things WHERE id IN (?)"
		} else {
			_, _, _ = sqlx.In(q, ids)
		}
	}
}

func Many(ids []int) {
	a := "SELECT * FROM things WHERE id IN (?) AND a = ?"
	b := a; c := b; d := c; e := d; f := e; g := f; h := g; i := h; j := i
	_, _, _ = sqlx.In(j, ids)
}
`)
	assert.Equal(t, []int{19}, rulestest.ViolationLines(violations))
}
