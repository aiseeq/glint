package sqlschema

import (
	"testing"

	"github.com/aiseeq/glint/internal/testtree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A column a BEFORE UPDATE row trigger gives a value of its own is kept by the
// database whatever an UPDATE of the watched column leaves out.
func TestSetByTriggerOnUpdate(t *testing.T) {
	root := t.TempDir()
	testtree.Write(t, root, map[string]string{
		"migrations/000001_init.up.sql": `
CREATE TABLE lots (id UUID PRIMARY KEY, status TEXT, note TEXT, closed_at TIMESTAMPTZ, opened_at TIMESTAMPTZ, failed_at TIMESTAMPTZ);
CREATE TABLE bids (id UUID PRIMARY KEY, status TEXT, closed_at TIMESTAMPTZ);
CREATE TABLE asks (id UUID PRIMARY KEY, status TEXT, closed_at TIMESTAMPTZ);
CREATE TABLE fees (id UUID PRIMARY KEY, status TEXT, closed_at TIMESTAMPTZ);
CREATE TABLE runs (id UUID PRIMARY KEY, status TEXT, closed_at TIMESTAMPTZ);

CREATE FUNCTION lot_times() RETURNS trigger AS $$
BEGIN
    -- NEW.failed_at := NOW(); is written by the caller
    IF NEW.status <> 'closed' THEN
        NEW.closed_at := NULL;
        NEW.failed_at := NULL;
    ELSIF TG_OP = 'INSERT' OR OLD.status <> 'closed' THEN
        NEW.closed_at := COALESCE(NEW.closed_at, NEW.updated_at);
    ELSIF NEW.opened_at = OLD.opened_at THEN
        RETURN NEW;
    END IF;
    NEW.failed_at = OLD.failed_at;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER lot_times BEFORE INSERT OR UPDATE OF status ON lots FOR EACH ROW EXECUTE FUNCTION lot_times();

CREATE FUNCTION close_time() RETURNS trigger AS $$ BEGIN NEW.closed_at = NOW(); RETURN NEW; END; $$ LANGUAGE plpgsql;
CREATE TRIGGER bid_time AFTER UPDATE ON bids FOR EACH ROW EXECUTE FUNCTION close_time();
CREATE TRIGGER ask_time BEFORE INSERT ON asks FOR EACH ROW EXECUTE FUNCTION close_time();
CREATE TRIGGER fee_time BEFORE UPDATE ON fees FOR EACH ROW EXECUTE FUNCTION close_time();
CREATE TRIGGER run_time BEFORE UPDATE ON runs FOR EACH ROW EXECUTE FUNCTION close_time();
`,
		"migrations/000002_drop.up.sql": `DROP TRIGGER run_time ON runs;`,
	})
	schema, err := Load(root, nil, true)
	require.NoError(t, err)
	for _, tc := range []struct {
		table, written, column string
		want                   bool
		why                    string
	}{
		{"lots", "status", "closed_at", true, "set under a condition on the status"},
		{"LOTS", "Status", "Closed_At", true, "names in another case"},
		{"lots", "note", "closed_at", false, "the trigger watches only the status"},
		{"lots", "status", "opened_at", false, "only compared"},
		{"lots", "status", "failed_at", false, "only cleared or kept"},
		{"fees", "status", "closed_at", true, "every update"},
		{"bids", "status", "closed_at", false, "an AFTER trigger does not change the written row"},
		{"asks", "status", "closed_at", false, "only inserts"},
		{"runs", "status", "closed_at", false, "dropped later"},
		{"gone", "status", "closed_at", false, "no such table"},
	} {
		assert.Equal(t, tc.want, schema.SetByTriggerOnUpdate(tc.table, tc.written, tc.column), "%s: %s", tc.table, tc.why)
	}
	var none *Schema
	assert.False(t, none.SetByTriggerOnUpdate("lots", "status", "closed_at"))
}
