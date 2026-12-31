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
		"  touched() { this.lastSeen = Date.now() }  expired() { return this.now() - this.lastSeen > 1000 }",
		"  wait() { const start = Date.now(); run(); log(this.now() - start) }",
		"  wait() { const at = this.now(); run(); log(Date.now() - at) }",
		"  touched() { this.lastSeen = Date.now() }  expired() { const at = this.now(); return at - this.lastSeen > 1000 }",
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
		"  async record(job) { const start = new Date().getTime(); await job(); log(new Date().getTime() - start) }",
		"  async record() { const deadline = Date.now() + 5000; while (Date.now() < deadline) { await poll() } }",
		"  open() { this.opened = Date.now() }  close() { log(Date.now() - this.opened) }",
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

func TestClockBypass_ClassKeepsClockElsewhere(t *testing.T) {
	for _, class := range []string{
		"class Store {\n  constructor(now) { this._now = now }\n  touch(s) { s.at = this._now() }",
		"class Store {\n  #now\n  constructor(now) { this.#now = now } touch(s) { s.at = this.#now() }",
		"class Store {\n  constructor(private deps: { now: () => Date }) {}\n  touch(s) { s.at = this.deps.now() }",
		"class Store {\n  constructor(private clock: Clock) {}\n  touch(s) { s.at = this.clock.instant() }",
		"class Store {\n  constructor(deps) { this.clock = deps.clock }\n  touch(s) { s.at = this.clock.now() }",
	} {
		assert.Equal(t, []string{"src/store.ts:4"}, patterntest.LinesOf(t, NewClockBypassRule(), "src/store.ts", class+"\n  record(turn) { turn.at = new Date() }\n}\n"), class)
	}
	for _, class := range []string{
		"class Scene {\n  constructor(private clock: THREE.Clock) {}\n  tick() { this.move(this.clock.getDelta()) }",
		"class Header {\n  constructor(private clock: HTMLElement) {}\n  hide() { this.clock.remove() }",
		"class Store {\n  constructor(db) { this.now = () => new Date() }\n  touch(s) { s.at = this.now() }",
	} {
		assert.Empty(t, patterntest.LinesOf(t, NewClockBypassRule(), "src/store.ts", class+"\n  record(turn) { turn.at = new Date() }\n}\n"), class)
	}
}

// A length of time taken from the standard clock gives a moment, and the clock
// of the class does not control it. A parameter that holds a moment is no clock.
func TestClockBypass_ClassCutoff(t *testing.T) {
	head := "class Store {\n  constructor(private readonly now: () => Date, private ttlMs: number) {}"
	for _, method := range []string{
		"  drop() { this.db.dropBefore(Date.now() - this.ttlMs) }",
		"  drop() { this.db.dropBefore(new Date(Date.now() - this.opts.maxAge)) }",
		"  drop() { const cutoff = Date.now() - RETENTION_MS; this.db.dropBefore(cutoff) }",
	} {
		assert.Equal(t, []string{"src/store.ts:4"}, classClockFindings(t, "src/store.ts", head, method), method)
	}
	for _, method := range []string{
		"  idle() { return Date.now() - this.lastSeen > this.ttlMs }",
		"  idle() { return Date.now() - session.createdAt > this.ttlMs }",
		"  idle() { return Date.now() - this.windowStart > this.ttlMs }",
	} {
		assert.Empty(t, classClockFindings(t, "src/store.ts", head, method), method)
	}
	fake := "class FakeClock {\n  private at\n  constructor(now: Date) { this.at = now }\n  now() { return this.at }\n  wait() { log(this.now()) }\n  real() { return new Date() }\n}\n"
	assert.Empty(t, patterntest.LinesOf(t, NewClockBypassRule(), "src/clock.ts", fake))
}
