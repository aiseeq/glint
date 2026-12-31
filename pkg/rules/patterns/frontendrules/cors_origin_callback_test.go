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

// @fastify/cors takes false for a refusal; undefined is an invalid option, and a
// request without an Origin header gets a 500.
func TestCORSOriginCallbackThrows_MissingOrigin(t *testing.T) {
	setup := func(module, answer string) string {
		return "import cors from '" + module + "'\nawait app.register(cors, { origin: (origin, cb) => cb(null, " + answer + ") })\n"
	}
	for _, answer := range []string{"origin && allowed.has(origin)", "origin?.endsWith('.example.com')", "list.find((item) => item === origin)"} {
		assert.Equal(t, []string{"src/app.ts:2"}, patterntest.LinesOf(t, NewCORSOriginCallbackThrowsRule(), "src/app.ts", setup("@fastify/cors", answer)), answer)
		assert.Empty(t, patterntest.LinesOf(t, NewCORSOriginCallbackThrowsRule(), "src/app.ts", setup("cors", answer)), "cors takes any falsy value")
	}
	for _, answer := range []string{"allowed.has(origin)", "list.find((item) => item === origin) != null && enabled(origin)", "origin?.endsWith('.example.com') === true", "origin === undefined || allowed.has(origin)", "!!origin && allowed.has(origin)", "Boolean(origin && allowed.has(origin))", "list.find((item) => item === origin) ?? false", "origin && allowed.has(origin) || false"} {
		assert.Empty(t, patterntest.LinesOf(t, NewCORSOriginCallbackThrowsRule(), "src/app.ts", setup("@fastify/cors", answer)), answer)
	}
	asked := "import cors from '@fastify/cors'\nawait app.register(cors, { origin: (origin, cb) => { if (!origin) return cb(null, true); cb(null, origin && allowed.has(origin)) } })\n"
	assert.Empty(t, patterntest.LinesOf(t, NewCORSOriginCallbackThrowsRule(), "src/app.ts", asked))
}

// The callback asks whether there is an origin in another way.
func TestCORSOriginCallbackThrows_AskedOrigin(t *testing.T) {
	setup := func(body string) string {
		return "import cors from '@fastify/cors'\nawait app.register(cors, { origin: (origin, cb) => { " + body + " } })\n"
	}
	for _, body := range []string{
		"if (typeof origin === 'undefined') return cb(null, true); cb(null, origin && allowed.has(origin))",
		"if (origin) { cb(null, origin && allowed.has(origin)) } else { cb(null, true) }",
		"if (origin) return cb(null, origin && allowed.has(origin)); cb(null, true)",
		"const ok = origin && allowed.has(origin); if (!ok) return cb(null, false); cb(null, ok)",
	} {
		assert.Empty(t, patterntest.LinesOf(t, NewCORSOriginCallbackThrowsRule(), "src/app.ts", setup(body)), body)
	}
	logged := setup("if (origin) { log({ origin }) } cb(null, origin && allowed.has(origin))")
	assert.Equal(t, []string{"src/app.ts:2"}, patterntest.LinesOf(t, NewCORSOriginCallbackThrowsRule(), "src/app.ts", logged))
}
