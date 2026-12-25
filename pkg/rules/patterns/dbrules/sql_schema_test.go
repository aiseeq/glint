package dbrules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aiseeq/glint/pkg/core"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sqlSchemaMigration = `
CREATE TABLE accounts (id UUID PRIMARY KEY, email TEXT NOT NULL, note TEXT);
CREATE TABLE positions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL,
    amount NUMERIC NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE ledger (id BIGSERIAL PRIMARY KEY, ref TEXT);
`

// sqlSchemaProject writes a project with the migration and the Go file and
// returns the file's context.
func sqlSchemaProject(t *testing.T, migration, source string) *core.FileContext {
	t.Helper()
	ctx := rulestest.GoFile(t, "storage/repo.go", source)
	path := filepath.Join(ctx.ProjectRoot, "storage/migrations/001_init.up.sql")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(migration), 0o644))
	return ctx
}

func sqlRuleLines(t *testing.T, rule interface {
	AnalyzeFile(*core.FileContext) []*core.Violation
}, ctx *core.FileContext) []int {
	t.Helper()
	lines := rulestest.ViolationLines(rule.AnalyzeFile(ctx))
	slices.Sort(lines)
	return lines
}

// A query naming a column or a table the migrations never created fails on
// its first run; the line is the one with the name.
func TestSQLUnknownColumn(t *testing.T) {
	source := "package storage\n\n" +
		"import \"fmt\"\n\n" +
		"const exists = \"SELECT 1 FROM ledger WHERE chain_ref = $1\"\n\n" +
		"func stats(table string) []string {\n" +
		"\treturn []string{\n" +
		"\t\t`SELECT COUNT(*), COALESCE(SUM(amount), 0)\n" +
		"\t\t FROM positions\n" +
		"\t\t WHERE account_id = $1 AND status = 'active'`,\n" +
		"\t\t\"SELECT p.id, a.email \" +\n" +
		"\t\t\t\"FROM positions p JOIN accounts a ON a.id = p.account_id \" +\n" +
		"\t\t\t\"WHERE p.market_value > p.amount\",\n" +
		"\t\tfmt.Sprintf(\"SELECT id FROM accounts WHERE id IN (%s) AND nickname = $1\", table),\n" +
		"\t\t\"SELECT 1 FROM team_members WHERE account_id = $1\",\n" +
		"\t\t\"SELECT id, email FROM accounts WHERE note IS NULL\",\n" +
		"\t\t\"SELECT id FROM \" + table + \" WHERE missing = $1\",\n" +
		"\t\t\"select the option you want\",\n" +
		"\t}\n" +
		"}\n"
	ctx := sqlSchemaProject(t, sqlSchemaMigration, source)
	assert.Equal(t, []int{5, 11, 14, 15, 16}, sqlRuleLines(t, NewSQLUnknownColumnRule(), ctx))
}

// A sentence of the interface that parses is not a query: an article reads as
// a column or a table, and the noun after it as its alias.
func TestSQLUnknownColumnSentence(t *testing.T) {
	for text, want := range map[string]int{
		"Select a size from the list":                               0,
		"Select an account from your accounts":                      0,
		"Select a size from list":                                   0,
		"Delete from the list":                                      0,
		"Select another size from my list":                          0,
		"Select files from each folder":                             0,
		"SELECT size FROM the_missing_table":                        1,
		"SELECT size FROM the_missing_table t":                      1,
		"SELECT a, b FROM missing":                                  1,
		"SELECT a FROM missing":                                     1,
		"SELECT a AS size FROM missing":                             1,
		"SELECT note, 'pick from the list' FROM missing":            1,
		"UPDATE missing SET note = a WHERE id = $1":                 1,
		"WITH a AS (SELECT 1 AS n) SELECT x.n FROM a x, missing":    1,
		"SELECT m.id FROM missing m WHERE m.note = 'from the list'": 1,
	} {
		ctx := sqlSchemaProject(t, sqlSchemaMigration, "package storage\n\nvar messages = map[string]string{\n\t\"hint\": \""+text+"\",\n}\n")
		assert.Len(t, sqlRuleLines(t, NewSQLUnknownColumnRule(), ctx), want, text)
	}
}

// A sequence is a relation a query reads its state from: last_value,
// is_called and log_cnt are its columns, anything else is not.
func TestSQLUnknownColumnSequence(t *testing.T) {
	migration := sqlSchemaMigration + `
CREATE SEQUENCE order_number_seq START WITH 1000;
CREATE SEQUENCE IF NOT EXISTS invoice_seq;
CREATE SEQUENCE dropped_seq;
DROP SEQUENCE dropped_seq;
ALTER SEQUENCE invoice_seq RENAME TO bill_seq;
`
	source := "package storage\n\n" +
		"const current = \"SELECT last_value, is_called FROM order_number_seq\"\n\n" +
		"const counted = \"SELECT log_cnt FROM bill_seq\"\n\n" +
		"const wrong = \"SELECT next_value FROM order_number_seq\"\n\n" +
		"const dropped = \"SELECT last_value FROM dropped_seq\"\n\n" +
		"const renamed = \"SELECT last_value FROM invoice_seq\"\n"
	ctx := sqlSchemaProject(t, migration, source)
	assert.Equal(t, []int{7, 9, 11}, sqlRuleLines(t, NewSQLUnknownColumnRule(), ctx))
}

// An INSERT listing its columns without a NOT NULL column that has no default
// fails on every run.
func TestSQLInsertMissingNotNull(t *testing.T) {
	source := "package storage\n\n" +
		"const insertPosition = `INSERT INTO positions (id, account_id, amount)\n" +
		"VALUES ($1, $2, $3)`\n\n" +
		"const insertFull = `INSERT INTO positions (account_id, amount, updated_at) VALUES ($1, $2, now())`\n"
	ctx := sqlSchemaProject(t, sqlSchemaMigration, source)
	assert.Equal(t, []int{3}, sqlRuleLines(t, NewSQLInsertMissingNotNullRule(), ctx))
}

// A NOT NULL column bound through a helper that turns an empty string into
// NULL fails the INSERT for every empty value, though the column is listed.
// The same helper on a nullable column is what it is for.
func TestSQLInsertNotNullBoundAsNullForEmpty(t *testing.T) {
	source := `package storage

import "database/sql"

type DB interface{ Exec(query string, args ...any) error }

func save(db DB, email, note string) error {
	query := "INSERT INTO accounts (id, email, note) VALUES ($1, $2, $3)"
	return db.Exec(query, "id", nullStr(email), nullStr(note))
}

func rename(db DB, email string) error {
	return db.Exec("UPDATE accounts SET email = $1 WHERE id = $2",
		sql.NullString{String: email, Valid: email != ""}, "id")
}

func nullStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
`
	ctx := sqlSchemaProject(t, sqlSchemaMigration, source)
	assert.Equal(t, []int{9, 14}, sqlRuleLines(t, NewSQLInsertMissingNotNullRule(), ctx))
}

// A migration that does not parse is reported on the migration: the schema
// rules checked nothing.
func TestSQLUnknownColumnReportsBrokenMigration(t *testing.T) {
	ctx := sqlSchemaProject(t, "CREATE TABLE accounts (id UUID", "package storage\n\nconst q = \"SELECT id FROM accounts\"\n")
	assert.Empty(t, NewSQLUnknownColumnRule().AnalyzeFile(ctx), "the Go file is not checked")
	migration := migrationContext(t, ctx, "storage/migrations/001_init.up.sql")
	for _, rule := range []interface {
		AnalyzeFile(*core.FileContext) []*core.Violation
	}{NewSQLUnknownColumnRule(), NewSQLInsertMissingNotNullRule()} {
		violations := rule.AnalyzeFile(migration)
		require.Len(t, violations, 1)
		assert.Equal(t, "storage/migrations/001_init.up.sql", violations[0].File)
		assert.Equal(t, core.SeverityCritical, violations[0].Severity)
	}
}

// migrationContext returns the context of a migration of the project of ctx.
func migrationContext(t *testing.T, ctx *core.FileContext, rel string) *core.FileContext {
	t.Helper()
	path := filepath.Join(ctx.ProjectRoot, rel)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	migration, err := core.NewFileContextChecked(path, ctx.ProjectRoot, content, core.DefaultConfig())
	require.NoError(t, err)
	return migration
}

// A temporary table the file creates is known to the statements beside it.
func TestSQLUnknownColumnTempTable(t *testing.T) {
	source := "package storage\n\n" +
		"const createStaging = `CREATE TEMP TABLE staging (id UUID, amount NUMERIC) ON COMMIT DROP`\n\n" +
		"const countStaging = `SELECT count(*), min(amount) FROM staging`\n\n" +
		"const countMissing = `SELECT count(*) FROM staging WHERE missing = $1`\n"
	ctx := sqlSchemaProject(t, sqlSchemaMigration, source)
	assert.Equal(t, []int{7}, sqlRuleLines(t, NewSQLUnknownColumnRule(), ctx))
}

// An ALTER of a table a later migration creates is reported on the migration:
// a fresh database fails there. Queries see the change.
func TestSQLUnknownColumnReportsAlterBeforeCreate(t *testing.T) {
	ctx := rulestest.GoFile(t, "storage/repo.go", "package storage\n\nconst q = \"SELECT id, category FROM conversations\"\n")
	for name, content := range map[string]string{
		"storage/migrations/001_categories.up.sql":    "\nALTER TABLE conversations ADD COLUMN category TEXT;\n",
		"storage/migrations/002_conversations.up.sql": "CREATE TABLE conversations (id UUID PRIMARY KEY);\n",
	} {
		path := filepath.Join(ctx.ProjectRoot, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	assert.Empty(t, NewSQLUnknownColumnRule().AnalyzeFile(ctx), "category is in the table")
	migration := migrationContext(t, ctx, "storage/migrations/001_categories.up.sql")
	violations := NewSQLUnknownColumnRule().AnalyzeFile(migration)
	require.Len(t, violations, 1)
	assert.Equal(t, "storage/migrations/001_categories.up.sql", violations[0].File)
	assert.Equal(t, 2, violations[0].Line)
	assert.Empty(t, NewSQLInsertMissingNotNullRule().AnalyzeFile(migration), "one rule reports the migration")
	assert.Empty(t, NewSQLUnknownColumnRule().AnalyzeFile(migrationContext(t, ctx, "storage/migrations/002_conversations.up.sql")))
}
