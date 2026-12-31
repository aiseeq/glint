package dbrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/sqlschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const taskMigration = `CREATE TABLE tasks (
    id BIGINT PRIMARY KEY,
    parent_id BIGINT REFERENCES tasks (id),
    owner_id BIGINT NOT NULL,
    note TEXT
);
CREATE TABLE owners (id BIGINT PRIMARY KEY, boss_id BIGINT);`

func notInFindings(t *testing.T, sql string) int {
	t.Helper()
	return len(moduleSQLRuleLines(t, NewNotInNullableSubqueryRule(), map[string]string{
		"migrations/001_init.up.sql": taskMigration,
		"storage/repo.go":            "package storage\n\nconst query = `" + sql + "`\n",
	}, "storage/repo.go"))
}

// The query for tasks that are nobody's parent returns nothing as soon as one
// task has no parent.
func TestNotInNullableSubquery(t *testing.T) {
	assert.Equal(t, []int{7}, moduleSQLRuleLines(t, NewNotInNullableSubqueryRule(), map[string]string{
		"migrations/001_init.up.sql": taskMigration,
		"storage/repo.go": `package storage

const leafTasks = ` + "`" + `
SELECT t.id FROM tasks t
WHERE t.owner_id = $1
  AND t.id NOT IN (
    SELECT parent_id FROM tasks)` + "`" + `
`,
	}, "storage/repo.go"))

	for _, sql := range []string{
		"SELECT id FROM tasks WHERE NOT (id IN (SELECT parent_id FROM tasks))",
		"SELECT id FROM tasks WHERE id <> ALL (SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE id != ALL (SELECT parent_id FROM tasks)",
		"DELETE FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks WHERE owner_id = $1)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT DISTINCT p.parent_id::bigint FROM tasks p)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks WHERE parent_id IS NOT NULL OR owner_id = 1)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT id FROM tasks UNION SELECT parent_id FROM tasks)",
		"SELECT id FROM owners WHERE id NOT IN (SELECT t.owner_id FROM owners o LEFT JOIN tasks t ON t.owner_id = o.id)",
		"SELECT id FROM tasks WHERE (id, owner_id) NOT IN (SELECT parent_id, owner_id FROM tasks)",
		"WITH mine AS (SELECT 1) SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks)",
		"id NOT IN (SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE owner_id = ? AND id NOT IN (SELECT parent_id FROM tasks)",
	} {
		assert.Equal(t, 1, notInFindings(t, sql), sql)
	}
}

func TestNotInNullableSubquery_NullKeptOut(t *testing.T) {
	for _, sql := range []string{
		"SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks WHERE parent_id IS NOT NULL)",
		"SELECT id FROM tasks t WHERE NOT EXISTS (SELECT 1 FROM tasks c WHERE c.parent_id = t.id)",
		"SELECT id FROM owners WHERE id NOT IN (SELECT owner_id FROM tasks)",
		"SELECT id FROM tasks WHERE id IN (SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE NOT (id IN (1, 2)) AND id IN (SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE id = ALL (SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE id = ALL (SELECT parent_id FROM tasks) AND id NOT IN (1, 2)",
		"SELECT id FROM tasks WHERE id IN (SELECT parent_id FROM tasks) AND id NOT IN (1, 2)",
		"SELECT id FROM tasks WHERE id IN (SELECT parent_id FROM tasks) AND id NOT IN (SELECT id FROM owners)",
		"SELECT id FROM tasks WHERE id = ALL (SELECT parent_id FROM tasks) AND id NOT IN (SELECT id FROM owners)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks WHERE parent_id > 10)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks WHERE parent_id IN (SELECT id FROM owners))",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT p.parent_id FROM tasks p JOIN owners o ON o.id = p.parent_id)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT COALESCE(parent_id, 0) FROM tasks)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT id FROM tasks EXCEPT SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE id NOT IN (SELECT boss_id FROM unknown_table)",
		"WITH tasks AS (SELECT 1 AS id, 2 AS parent_id) SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks)",
		"SELECT id FROM tasks WHERE id NOT IN ($1, $2)",
	} {
		assert.Zero(t, notInFindings(t, sql), sql)
	}
	// Without migrations nothing is known of the column.
	assert.Empty(t, moduleSQLRuleLines(t, NewNotInNullableSubqueryRule(), map[string]string{
		"storage/repo.go": "package storage\n\nconst q = `SELECT id FROM tasks WHERE id NOT IN (SELECT parent_id FROM tasks)`\n",
	}, "storage/repo.go"))
}

// The newest finished jobs start with the jobs that have not finished.
func TestOrderByNullableWithoutNulls(t *testing.T) {
	findings := func(sql string) int {
		return len(moduleSQLRuleLines(t, NewOrderByNullableWithoutNullsRule(), map[string]string{
			"migrations/001_init.up.sql": "CREATE TABLE jobs (id BIGINT PRIMARY KEY, finished_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL, owner_id BIGINT, status TEXT, active BOOLEAN, seen_at TIMESTAMPTZ DEFAULT now(), reason TEXT, reviewed_at TIMESTAMPTZ, CHECK (status <> 'done' OR finished_at IS NOT NULL), CHECK ((reason IS NULL) = (reviewed_at IS NULL)));",
			"storage/repo.go":            "package storage\n\nconst query = `" + sql + "`\n",
		}, "storage/repo.go"))
	}
	for _, sql := range []string{
		"SELECT id FROM jobs ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs j WHERE owner_id = $1 ORDER BY j.finished_at DESC, id LIMIT $2 OFFSET $3",
		"SELECT id, finished_at AS finished_at FROM jobs ORDER BY finished_at DESC FETCH FIRST 5 ROWS ONLY",
		"SELECT * FROM (SELECT id FROM jobs ORDER BY finished_at DESC LIMIT 1) latest",
		"SELECT a.id FROM jobs a LEFT JOIN jobs b ON b.owner_id = a.id ORDER BY b.created_at DESC LIMIT 1",
		"SELECT a.id FROM jobs a LEFT JOIN jobs b ON b.owner_id = a.id ORDER BY b.seen_at DESC LIMIT 1",
		"SELECT id FROM jobs WHERE status = $1 ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE id IN (SELECT id FROM jobs WHERE status = 'done') ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE active = true ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE status = 'done' ORDER BY reviewed_at DESC LIMIT 20",
		"SELECT a.id FROM jobs a JOIN jobs b ON b.id = a.owner_id WHERE b.status = 'done' ORDER BY a.finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE (id, finished_at) < ($1, $2) ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE (finished_at, id) <> ($1, $2) ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE finished_at < $1 OR id < $2 ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE COALESCE(finished_at, now()) < $1 ORDER BY finished_at DESC LIMIT 20",
	} {
		assert.Equal(t, 1, findings(sql), sql)
	}
	for _, sql := range []string{
		"SELECT id FROM jobs ORDER BY finished_at DESC NULLS LAST LIMIT 20",
		"SELECT id FROM jobs ORDER BY finished_at DESC NULLS FIRST LIMIT 20",
		"SELECT id FROM jobs ORDER BY (finished_at IS NULL), finished_at DESC LIMIT 20",
		"SELECT id FROM jobs ORDER BY created_at DESC, finished_at DESC LIMIT 20",
		"SELECT id FROM jobs ORDER BY finished_at LIMIT 20",
		"SELECT id FROM jobs ORDER BY finished_at, id DESC LIMIT 20",
		"SELECT id FROM jobs ORDER BY finished_at DESC",
		"SELECT id FROM jobs WHERE finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE finished_at < $1 ORDER BY finished_at DESC LIMIT 20",
		"SELECT id, COALESCE(finished_at, created_at) AS finished_at FROM jobs ORDER BY finished_at DESC LIMIT 20",
		"WITH jobs AS (SELECT 1 AS finished_at) SELECT finished_at FROM jobs ORDER BY finished_at DESC LIMIT 1",
		"SELECT id FROM unknown ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs ORDER BY seen_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE owner_id = $1 AND status = 'done' ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs j WHERE j.reason IS NOT NULL ORDER BY j.reviewed_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE NOT (finished_at IS NULL) ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE (finished_at, id) < ($1, $2) ORDER BY finished_at DESC, id DESC LIMIT 20",
		"SELECT id FROM jobs WHERE (id, finished_at) = ($1, $2) ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE finished_at < $1 OR (finished_at = $1 AND id < $2) ORDER BY finished_at DESC, id DESC LIMIT 20",
		"SELECT id FROM jobs WHERE now() - finished_at < interval '1 day' ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE date_trunc('day', finished_at) = $1 ORDER BY finished_at DESC LIMIT 20",
		"SELECT id FROM jobs WHERE (finished_at AT TIME ZONE 'UTC')::date = $1 ORDER BY finished_at DESC LIMIT 20",
	} {
		assert.Zero(t, findings(sql), sql)
	}
}

// The advice names the column as the query does, and a dropped constraint ties
// nothing any more.
func TestOrderByNullableWithoutNulls_Advice(t *testing.T) {
	files := map[string]string{
		"migrations/001_init.up.sql": "CREATE TABLE jobs (id BIGINT PRIMARY KEY, finished_at TIMESTAMPTZ, status TEXT, CONSTRAINT done_at CHECK (status <> 'done' OR finished_at IS NOT NULL));",
		"storage/repo.go":            "package storage\n\nconst query = `SELECT j.id FROM jobs j WHERE j.status = 'done' ORDER BY j.finished_at DESC LIMIT 20`\n",
	}
	assert.Empty(t, moduleSQLRuleLines(t, NewOrderByNullableWithoutNullsRule(), files, "storage/repo.go"))
	files["migrations/002_loose.up.sql"] = "ALTER TABLE jobs DROP CONSTRAINT done_at;"
	assert.Len(t, moduleSQLRuleLines(t, NewOrderByNullableWithoutNullsRule(), files, "storage/repo.go"), 1)
	schema := (*sqlschema.Schema)(nil).With([]string{"CREATE TABLE jobs (id BIGINT, finished_at TIMESTAMPTZ)"})
	orders := schema.NullableOrders("SELECT j.id FROM jobs j ORDER BY j.finished_at DESC LIMIT 20")
	require.Len(t, orders, 1)
	assert.Equal(t, "j.finished_at", orders[0].Column)
}
