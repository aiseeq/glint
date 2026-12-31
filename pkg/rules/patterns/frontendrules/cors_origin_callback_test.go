package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// A foreign origin refused with an error gets a 500 instead of an answer
// without the CORS header.
func TestCORSOriginCallbackThrows(t *testing.T) {
	rule := NewCORSOriginCallbackThrowsRule()
	assert.Equal(t, []string{"src/server.ts:4"}, patterntest.LinesOf(t, rule, "src/server.ts", `await app.register(cors, {
  origin: (origin, cb) => {
    if (allowed.has(origin)) return cb(null, true)
    cb(new Error('origin not allowed'))
  },
})
`))
	for _, source := range []string{
		"const origin = (origin, cb) => allowed.has(origin) ? cb(null, true) : cb(new Error('no'), false)",
		"app.use(cors({ origin(origin, callback) { if (!allowed.has(origin)) { callback(Error('no')) } else { callback(null, true) } } }))",
		"function check(origin: string | undefined, callback: (err: Error | null, allow?: boolean) => void): void { if (!ok(origin)) callback(new ForbiddenError('no')); else callback(null, true) }",
		"app.use(cors({ origin: function (origin, cb) { if (!ok(origin)) throw new Error('no'); cb(null, true) } }))",
		"app.use(cors({ origin: async (origin, cb) => { if (!ok(origin)) return cb(new errors.Forbidden.Error('no')); cb(null, true) } }))",
	} {
		assert.Equal(t, []string{"src/server.js:1"}, patterntest.LinesOf(t, rule, "src/server.js", source+"\n"), source)
	}
}

func TestCORSOriginCallbackThrows_Refusal(t *testing.T) {
	rule := NewCORSOriginCallbackThrowsRule()
	for _, source := range []string{
		"app.register(cors, { origin: (origin, cb) => cb(null, origin === undefined || allowed.has(origin)) })",
		"app.use(cors({ origin: (origin, cb) => { cb(null, allowed.has(origin)) } })); start((err) => { throw err })",
		"load(origin, target); function fail(cb) { cb(new Error('no')) }",
		"function move(origin, target) { if (!target) throw new Error('no target'); return origin }",
		"app.use(cors({ origin: (origin, c) => allowed.has(origin) ? origin : null }))",
		"// origin: (origin, cb) => cb(new Error('no'))",
		"function load(origin, cb) { fetch(origin).then((r) => cb(null, r), () => cb(new Error('no'))) }",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/server.ts", source+"\n"), source)
	}
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/server.test.ts", "const o = (origin, cb) => cb(new Error('no'))\n"))
}
