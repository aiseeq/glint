package dbrules

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
