package dbrules

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The text of a condition is the one the variable holds where the function
// returns it, on each path that comes there.
func TestSQLLiteralCopiesConstant_TextByPath(t *testing.T) {
	const query = `package store
func read(db interface{ Query(string, ...any) }) {
 db.Query("SELECT id FROM users WHERE COND AND region = $1")
}
`
	const (
		active = "status = 'active'"
		debug  = "kind = 'debug'"
	)
	for name, tc := range map[string]struct {
		body          string
		active, debug int
	}{
		"shadowed in a block": {`clause := "status = 'active'"
	if verbose { clause := "kind = 'debug'"; log(clause) }`, 1, 0},
		"assigned in one branch": {`clause := "status = 'active'"
	if verbose { clause = "kind = 'debug'" }`, 1, 1},
		"assigned in every branch": {`clause := "status = 'active'"
	if verbose { clause = "kind = 'debug'" } else { clause = "kind = 'debug'" }`, 0, 1},
		"added to": {`clause := "status = 'active'"
	clause += " AND kind = 'debug'"`, 1, 1},
		"added to in one branch": {`clause := "status = 'active'"
	if verbose { clause += " AND kind = 'debug'" }`, 1, 1},
		"replaced": {`clause := "status = 'active'"
	clause = "kind = 'debug'"`, 0, 1},
		"replaced by an unknown text": {`clause := "status = 'active'"
	clause = other()`, 0, 0},
		"replaced by a closure": {`clause := "status = 'active'"
	reset := func() { clause = other() }
	reset()`, 0, 0},
		"replaced before a jump": {`clause := "status = 'active'"
	for _, name := range names() {
		if name == "" { clause = "kind = 'debug'"; break }
	}`, 1, 1},
		"swapped": {`clause, rest := "status = 'active'", "kind = 'debug'"
	clause, rest = rest, clause
	log(rest)`, 0, 1},
	} {
		source := `package consts
import "fmt"
func names() []string { return nil }
func other() string { return fmt.Sprint(1) }
func log(string) {}
func UserClause(verbose bool) string {
	` + tc.body + `
	return fmt.Sprintf(" AND %s", clause)
}
`
		for cond, want := range map[string]int{active: tc.active, debug: tc.debug} {
			found := predicateCopyFindings(t, map[string]string{"consts/user.go": source, "store/user.go": strings.Replace(query, "COND", cond, 1)})
			assert.Len(t, found, want, "%s: %s", name, cond)
		}
	}
}

// The texts of one return are sources of their own: a filter repeats one of
// them, not a condition of each.
func TestGoFilterCopiesSQLPredicate_TextByPath(t *testing.T) {
	const source = `package consts
func OrderClause(wide bool) string {
	clause := "status = 'ready' AND kind = 'sale'"
	if wide {
		clause = "status = 'done' AND region = 'north'"
	}
	return clause
}
`
	const filter = `package report
type order struct { Status, Kind, Region string }
func eligible(o order) bool { return COND }
`
	for cond, want := range map[string]int{
		`o.Status == "ready" && o.Kind == "sale"`:   1,
		`o.Status == "done" && o.Region == "north"`: 1,
		`o.Status == "done" && o.Kind == "sale"`:    0,
		`o.Kind == "sale" && o.Region == "north"`:   0,
	} {
		found := goFilterCopiesSQLFindings(t, map[string]string{"consts/order.go": source, "report/order.go": strings.Replace(filter, "COND", cond, 1)})
		assert.Len(t, found, want, cond)
	}
}

// A function of many choices is read to a bound, not to every one of them.
func TestSQLLiteralCopiesConstant_ManyChoices(t *testing.T) {
	var body strings.Builder
	for i := range 40 {
		body.WriteString("\tif on(" + strings.Repeat("1", i%9+1) + ") { clause += \" AND c" + strings.Repeat("x", i+1) + " = 'v'\" }\n")
	}
	found := predicateCopyFindings(t, map[string]string{
		"consts/user.go": "package consts\nimport \"fmt\"\nfunc on(int) bool { return false }\nfunc UserClause() string {\n\tclause := \"status = 'active'\"\n" + body.String() + "\treturn fmt.Sprintf(\" AND %s\", clause)\n}\n",
		"store/user.go":  "package store\nfunc read(db interface{ Query(string, ...any) }) {\n db.Query(\"SELECT id FROM users WHERE status = 'active' AND region = $1\")\n}\n",
	})
	assert.Len(t, found, 1)
}
