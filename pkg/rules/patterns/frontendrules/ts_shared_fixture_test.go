package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	addsToCart = "  it('adds', () => { cart.add(sku); expect(cart.size).toBe(1) })\n"
	emptyCart  = "  it('starts empty', () => expect(cart.size).toBe(0))\n"
)

func sharedFixtureFindings(t *testing.T, source string) []string {
	t.Helper()
	return patterntest.LinesOf(t, namedRule(t, "shared-mutable-test-fixture"), "src/cart.test.ts", source)
}

// One cart for both tests: the second passes only when it runs first.
func TestSharedMutableTestFixture(t *testing.T) {
	for _, source := range []string{
		"\ndescribe('cart', () => {\n  const cart = new Cart()\n" + addsToCart + emptyCart + "})\n",
		"\n\nconst cart: Item[] = []\n" + "it('adds', () => { cart.push(sku) })\ntest('empty', () => { expect(cart).toHaveLength(0) })\n",
		"\n\nconst cart = { size: 0 }\ntest('sets', () => { cart.size = 2 })\n" + emptyCart,
		"\ndescribe.each(kinds)('cart %s', function (kind) {\n  const cart = new Cart(kind)\n" + emptyCart + "  it.each([1, 2])('adds %d', (n) => { cart.add(n) })\n})\n",
		"describe('fresh', () => { const cart = new Cart(); beforeEach(() => { cart.clear() }) })\ndescribe('shared', () => {\n  const cart = new Cart()\n" + addsToCart + emptyCart + "})\n",
		"\n\nconst seen = new Set<string>()\nit('adds', () => { seen.add('a') })\nit('empty', () => { expect([...seen]).toEqual([]) })\n",
		"\n\nconst opts = { a: 1, b: 1 }\nit('sets', () => { opts.a = 5; opts.b = 5; run(opts) })\nit('keeps', () => { expect(opts.a).toBe(1) })\n",
		"\n\nconst user = { roles: ['a'] }\nit('adds', () => { user.roles.push('admin') })\nit('keeps', () => { expect(can(user)).toBe(false) })\n",
		"describe('cart', () => {\n  beforeEach(() => { vi.clearAllMocks() })\n  const cart = new Cart()\n" + addsToCart + emptyCart + "})\n",
		"beforeEach(() => { resetDatabase() })\n\nconst rows = [1]\nit('adds', () => { rows.push(2) })\nit('keeps', () => { expect(rows).toEqual([1]) })\n",
		"function setup() { render() }\ndescribe('cart', () => {\n  const cart = new Cart()\n  beforeEach(setup)\n" + addsToCart + emptyCart + "})\n",
		"describe('cart', () => {\n  afterEach(() => { sinon.restore() })\n  const cart = new Cart()\n" + addsToCart + emptyCart + "})\n",
		"const box = sinon.createSandbox()\nafterEach(() => { box.restore() })\nconst cart = new Cart()\n" + addsToCart + emptyCart,
		"describe('cart', () => {\n  beforeEach(() => { user = userEvent.setup() })\n  const cart = new Cart()\n" + addsToCart + emptyCart + "})\n",
		"\ndescribe('cart', () => {\n  const cart = new Cart()\n" + addsToCart + "  it('deletes', () => { cart.add(2); cart.delete(2); expect(cart.has(2)).toBe(false) })\n" + emptyCart + "})\n",
		"beforeEach(() => { log('SELECT 1') })\n\nconst cart = new Cart('/tmp/cart')\n" + addsToCart + emptyCart,
		"\n\nconst rows = [1]\nit('adds', () => { rows.pop(); rows.push(2) })\nit('keeps', () => { expect(rows).toEqual([1]) })\n",
	} {
		assert.Equal(t, []string{"src/cart.test.ts:3"}, sharedFixtureFindings(t, source), source)
	}
}

func TestSharedMutableTestFixture_FreshOrUnchanged(t *testing.T) {
	declared := "describe('cart', () => {\n  const cart = new Cart()\n"
	for _, source := range []string{
		"describe('cart', () => {\n  let cart: Cart\n  beforeEach(() => { cart = new Cart() })\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(() => { cart.clear() })\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(async () => { await truncateAll() })\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(resetDatabase)\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(async () => { await Item.deleteMany({}) })\n" + addsToCart + emptyCart + "})\n",
		declared + "  afterEach(() => prisma.item.deleteMany())\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(async () => { await pool.query('DELETE FROM items') })\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(async () => { await db.delete(items) })\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(async () => { await knex('items').del() })\n" + addsToCart + emptyCart + "})\n",
		"const cart = new Cart('/tmp/cart')\nbeforeEach(() => { fs.rmSync('/tmp/cart', { force: true }) })\n" + addsToCart + emptyCart,
		declared + "  beforeEach(() => { localStorage.clear() })\n" + addsToCart + emptyCart + "})\n",
		"import { setupTestDb } from './db'\nsetupTestDb()\n" + declared + addsToCart + emptyCart + "})\n",
		"const rows = [1]\nit('adds', () => { rows.push(2); run(rows); rows.pop() })\nit('keeps', () => { expect(rows).toEqual([1]) })\n",
		"const opts = { a: 1 }\nit('adds', () => { opts.extra = 5; run(opts); delete opts.extra })\nit('keeps', () => { expect(opts).toEqual({ a: 1 }) })\n",
		"const rows = [1]\nit('adds', () => { rows.splice(0); run(rows) })\nit('keeps', () => { rows.splice(0, rows.length); expect(rows).toEqual([]) })\n",
		"const rows = [1]\nit('own', () => { const { rows } = useStore(); rows.push(3) })\nit('keeps', () => { expect(rows).toEqual([1]) })\n",
		"const rows = [1]\nit('own', () => { build((rows) => { rows.push(3) }) })\nit('keeps', () => { expect(rows).toEqual([1]) })\n",
		"function empty() { cart.clear() }\n" + declared + "  beforeEach(empty)\n" + addsToCart + emptyCart + "})\n",
		"function empty() { cart.clear() }\n" + declared + "  afterEach(() => { empty() })\n" + addsToCart + emptyCart + "})\n",
		declared + emptyCart + "  it('sizes', () => { expect(price(cart)).toBe(0) })\n})\n",
		declared + addsToCart + "  it('other', () => { expect(price(1)).toBe(0) })\n})\n",
		declared + addsToCart + "  it('other', () => { prepare(cart); expect(price(1)).toBe(0) })\n})\n",
		declared + addsToCart + "})\ndescribe('fresh', () => {\n  const cart = new Cart()\n" + emptyCart + "})\n",
		declared + addsToCart + "  it('own', () => { const cart = new Cart(); expect(cart.size).toBe(0) })\n})\n",
		declared + addsToCart + "  it('again', () => { cart.reset(); expect(cart.size).toBe(0) })\n})\n",
		"const calc = new Calculator()\nit('adds', () => { const sum = calc.add(1, 2); expect(sum).toBe(3) })\nit('zero', () => { expect(calc.total()).toBe(0) })\n",
		"const repo = new UserRepo(db)\nit('removes', async () => { await repo.delete(7) })\nit('finds', async () => { expect(await repo.find(8)).toBeNull() })\n",
		"const repo = new UserRepo(db)\nbeforeEach(async () => { await db.reset() })\nit('removes', async () => { await repo.delete(7) })\nit('lists', async () => { expect(await repo.all()).toEqual([]) })\n",
		"const service = new Service(api)\nit('removes', async () => { await service.remove(7); expect(api.remove).toHaveBeenCalledWith(7) })\nit('lists', async () => { expect(await service.list()).toEqual([]) })\n",
		"const opts = { limit: 1 }\nit('a', () => { opts.limit = 5; run(opts) })\nit('b', () => { opts.limit = 2; expect(opts.limit).toBe(2) })\n",
		"const opts = { a: 1 }\nit('sets', () => { opts.a = 5; run(opts); opts.a = 1 })\nit('keeps', () => { expect(opts.a).toBe(1) })\n",
		"describe.sequential('cart', () => {\n  const cart = new Cart()\n" + addsToCart + emptyCart + "})\n",
		"test.describe.configure({ mode: 'serial' })\nconst cart = new Cart()\n" + addsToCart + emptyCart,
		"it('adds', () => { const cart = new Cart(); cart.add(sku) })\nit('b', () => { expect(cart.size).toBe(0) })\n",
	} {
		assert.Empty(t, sharedFixtureFindings(t, source), source)
	}
}

// namedRule returns a rule that has no constructor of its own.
func namedRule(t *testing.T, name string) rules.Rule {
	t.Helper()
	rule, ok := rules.Get(name)
	require.True(t, ok, name)
	return rule
}

// The change is written in another way; what it does to the fixture is the same.
func TestSharedMutableTestFixture_OtherChanges(t *testing.T) {
	for _, change := range []string{"cart?.items.push(sku)", "cart!.items.push(sku)", "cart.size ||= 2", "cart.size ??= 2", "++cart.size", "delete cart.size", "Object.assign(cart, { size: 2 })"} {
		source := "\n\nconst cart = { size: 0, items: [] }\nit('changes', () => { " + change + " })\n" + emptyCart
		assert.Equal(t, []string{"src/cart.test.ts:3"}, sharedFixtureFindings(t, source), source)
	}
	for _, use := range []string{"run(cart?.items)", "const next = Object.assign({}, cart)", "expect(-cart.size).toBe(0)", "delete other.cart", "cart.size || run()", "++count; run(cart)", "calls++\ncart.items.at(0)", "const saved = { ...cart }; Object.assign(cart, { size: 2 }); run(cart); Object.assign(cart, saved)"} {
		source := "const cart = { size: 0, items: [] }\nit('uses', () => { " + use + " })\n" + emptyCart
		assert.Empty(t, sharedFixtureFindings(t, source), source)
	}
	assert.Empty(t, sharedFixtureFindings(t, "const cart = { size: 0 }\nit('sets', () => { cart.extra = 1; run(cart); delete cart.extra })\n"+emptyCart), "takes its change back")
	assert.Empty(t, sharedFixtureFindings(t, "const cart = { size: 0 }\nbeforeEach(() => { cart.size = 0 })\nit('sets', () => { ++cart.size })\n"+emptyCart))
}
