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
	} {
		assert.Equal(t, []string{"src/cart.test.ts:3"}, sharedFixtureFindings(t, source), source)
	}
}

func TestSharedMutableTestFixture_FreshOrUnchanged(t *testing.T) {
	declared := "describe('cart', () => {\n  const cart = new Cart()\n"
	for _, source := range []string{
		"describe('cart', () => {\n  let cart: Cart\n  beforeEach(() => { cart = new Cart() })\n" + addsToCart + emptyCart + "})\n",
		declared + "  beforeEach(() => { cart.clear() })\n" + addsToCart + emptyCart + "})\n",
		"function empty() { cart.clear() }\n" + declared + "  beforeEach(empty)\n" + addsToCart + emptyCart + "})\n",
		"function empty() { cart.clear() }\n" + declared + "  afterEach(() => { empty() })\n" + addsToCart + emptyCart + "})\n",
		declared + emptyCart + "  it('sizes', () => { expect(price(cart)).toBe(0) })\n})\n",
		declared + addsToCart + "  it('other', () => { expect(price(1)).toBe(0) })\n})\n",
		declared + addsToCart + "  it('other', () => { prepare(cart); expect(price(1)).toBe(0) })\n})\n",
		declared + addsToCart + "})\ndescribe('fresh', () => {\n  const cart = new Cart()\n" + emptyCart + "})\n",
		declared + addsToCart + "  it('own', () => { const cart = new Cart(); expect(cart.size).toBe(0) })\n})\n",
		declared + addsToCart + "  it('again', () => { cart.reset(); expect(cart.size).toBe(0) })\n})\n",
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
