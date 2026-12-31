package timerules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

func classClockFindings(t *testing.T, path, head, method string) []string {
	t.Helper()
	return patterntest.LinesOf(t, NewClockBypassRule(), path, head+"\n  touch(session) { session.updatedAt = this.now() }\n"+method+"\n}\n")
}

// record() reads the standard clock in a class that is given its own.
func TestClockBypass_Class(t *testing.T) {
	head := "class Store {\n  constructor(private readonly now: () => Date) {}"
	for _, method := range []string{
		"  record(turn) { turn.at = new Date() }",
		"  record(turn: Turn): void { turn.at = Date.now() }",
		"  async record(turns) { turns.forEach((turn) => { turn.at = new Date().toISOString() }) }",
	} {
		assert.Equal(t, []string{"src/store.ts:4"}, classClockFindings(t, "src/store.ts", head, method), method)
	}
	for _, other := range []string{
		"class Store {\n  constructor(db, now = () => new Date()) { this.db = db; this.now = now }",
		"export class Store extends Base<Row> {\n  constructor(private db: Db, private now: Clock = systemClock) { super() }",
		"class Store {\n  constructor({ db, now }) { this.db = db; this.now = now }",
	} {
		assert.Equal(t, []string{"src/store.js:4"}, classClockFindings(t, "src/store.js", other, "  record(turn) { turn.at = new Date() }"), other)
	}
}

func TestClockBypass_ClassTakesItsClock(t *testing.T) {
	head := "class Store {\n  constructor(private readonly now: () => Date) {}"
	for _, method := range []string{
		"  record(turn) { turn.at = this.now() }",
		"  record(turn) { turn.at = new Date(turn.sentAt) }",
		"  record(turn) { const start = Date.now(); run(turn); this.took = Date.now() - start }",
		"  record(turn) { const start = Date.now(); run(turn); log(performance.now() - start) }",
		"  record(turn) { turn.at = this.now ? this.now() : new Date() }",
		"  created = new Date()",
		"  static systemClock = () => new Date()",
		"}\nclass Other {\n  record(turn) { turn.at = new Date() }",
	} {
		assert.Empty(t, classClockFindings(t, "src/store.ts", head, method), method)
	}
	record := "  record(turn) { turn.at = new Date() }"
	assert.Empty(t, classClockFindings(t, "src/store.test.ts", head, record))
	assert.Empty(t, patterntest.LinesOf(t, NewClockBypassRule(), "src/store.ts", "class Store {\n  constructor(private now: Date) {}\n"+record+"\n}\n"), "a moment is not a clock")
	assert.Empty(t, patterntest.LinesOf(t, NewClockBypassRule(), "src/store.ts", "class Store {\n  constructor(private db: Db) {}\n"+record+"\n}\n"))
}
