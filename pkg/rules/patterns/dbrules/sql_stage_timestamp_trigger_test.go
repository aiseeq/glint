package dbrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A BEFORE UPDATE trigger stamps closed_at whenever the status is written, so
// the write that leaves the column out and the read by it are both right;
// without the trigger the same code is reported.
func TestStatusWriteSkipsStageTimestampSetByTrigger(t *testing.T) {
	const table = "CREATE TABLE lots (id BIGINT PRIMARY KEY, status TEXT, closed_at TIMESTAMPTZ, updated_at TIMESTAMPTZ);\n"
	const trigger = `CREATE FUNCTION set_lot_close_time() RETURNS trigger AS $$
BEGIN
    IF NEW.status <> 'closed' THEN
        NEW.closed_at := NULL;
    ELSIF TG_OP = 'INSERT' OR OLD.status <> 'closed' THEN
        NEW.closed_at := COALESCE(NEW.closed_at, NEW.updated_at);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER lot_close_time BEFORE INSERT OR UPDATE OF status ON lots
    FOR EACH ROW EXECUTE FUNCTION set_lot_close_time();
`
	project := func(migration string) map[string]string {
		return map[string]string{
			"go.mod": "module example.com/rulestest\n\ngo 1.24\n",
			"store/repo.go": `package store

import "context"

type Pool struct{}

func (p *Pool) Exec(ctx context.Context, sql string, args ...any) error { return nil }

type Repo struct{ db *Pool }

func (r *Repo) SetStatus(ctx context.Context, id int64, status string) error {
	return r.db.Exec(ctx, "UPDATE lots SET status = $1, updated_at = NOW() WHERE id = $2", status, id) // want status-write-skips-stage-timestamp
}

func (r *Repo) Transfer(ctx context.Context, id int64) error {
	return r.db.Exec(ctx, "UPDATE lots SET status = 'closed', closed_at = NOW() WHERE id = $1", id)
}

func (r *Repo) ClosedSince(ctx context.Context, day string) error {
	return r.db.Exec(ctx, "SELECT id FROM lots WHERE status = 'closed' AND closed_at > $1", day) // want status-write-skips-stage-timestamp
}
`,
			"migrations/000001_init.up.sql": migration,
		}
	}
	found := func(files map[string]string) []string {
		violations, err := NewStatusWriteSkipsStageTimestampRule().AnalyzeGoProject(rulestest.Project(t, files))
		require.NoError(t, err)
		return patterntest.FoundLines(violations)
	}
	plain := project(table)
	wanted := patterntest.WantedLines(plain, "status-write-skips-stage-timestamp")
	require.Len(t, wanted, 2)
	assert.Equal(t, wanted, found(plain))
	assert.Equal(t, wanted, found(project("CREATE TABLE lots (")), "a migration that does not load is no reason to keep silent")
	assert.Empty(t, found(project(table+trigger)))
}
