package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func goFixtureFindings(t *testing.T, path, code string) []string {
	t.Helper()
	return patterntest.FoundLines(namedRule(t, "shared-mutable-test-fixture").AnalyzeFile(rulestest.GoFile(t, path, "package cart\n\nimport (\n\t\"testing\"\n\n\t\"github.com/stretchr/testify/assert\"\n\t\"github.com/stretchr/testify/require\"\n)\n\n"+code)))
}

const (
	goCartAdds  = "\nfunc TestAdds(t *testing.T) {\n\tcart.Add(\"a\")\n\trequire.Equal(t, 1, cart.Len())\n}\n"
	goCartEmpty = "\nfunc TestEmpty(t *testing.T) {\n\tif cart.Len() != 0 {\n\t\tt.Fatal(\"not empty\")\n\t}\n}\n"
)

// Each test passes alone; TestEmpty fails after TestAdds.
func TestSharedMutableTestFixture_Go(t *testing.T) {
	for _, code := range []string{
		"var cart = NewCart()\n" + goCartAdds + goCartEmpty,
		"var cart = &Cart{}\n" + goCartEmpty + goCartAdds,
		"var cart Cart\n" + goCartAdds + goCartEmpty,
		"var prices = map[string]int{\"a\": 1}\n\nfunc TestSet(t *testing.T) { prices[\"b\"] = 2 }\n\nfunc TestCount(t *testing.T) { require.Len(t, prices, 1) }\n",
		"var sent []string\n\nfunc TestSend(t *testing.T) { sent = append(sent, \"a\") }\n\nfunc TestNone(t *testing.T) { assert.Empty(t, sent) }\n",
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { cfg.Limit = 5; run(cfg) }\n\nfunc TestDefault(t *testing.T) {\n\tif got := run(cfg); got != 1 {\n\t\tt.Errorf(\"got %d\", got)\n\t}\n}\n",
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { t.Run(\"five\", func(t *testing.T) { cfg.Limit++ }) }\n\nfunc TestDefault(t *testing.T) { assert.Equal(t, 1, cfg.Limit) }\n",
	} {
		assert.Equal(t, []string{"cart/cart_test.go:10"}, goFixtureFindings(t, "cart/cart_test.go", code), code)
	}
}

func TestSharedMutableTestFixture_GoSetUpAgain(t *testing.T) {
	limit := "\nfunc TestDefault(t *testing.T) { assert.Equal(t, 1, cfg.Limit) }\n"
	for _, code := range []string{
		"var cart = NewCart()\n" + goCartEmpty,
		"var cart = NewCart()\n" + goCartAdds,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tcart := NewCart()\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tcart = NewCart()\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tdefer cart.Reset()\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc fresh() { cart = NewCart() }\n\nfunc TestAdds(t *testing.T) {\n\tfresh()\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tresetAll(t)\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { cfg.Name = \"b\"; run(cfg) }\n" + limit,
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { old := cfg.Limit; cfg.Limit = 5; run(cfg); cfg.Limit = old }\n" + limit,
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { cfg.Limit = 5; t.Cleanup(func() { cfg.Limit = 1 }) }\n" + limit,
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { cfg.Limit = 5 }\n\nfunc TestDefault(t *testing.T) { cfg.Limit = 1; assert.Equal(t, 1, cfg.Limit) }\n",
		"var prices = map[string]int{\"a\": 1}\n\nfunc TestSet(t *testing.T) { prices[\"b\"] = 2; delete(prices, \"b\") }\n\nfunc TestCount(t *testing.T) { require.Len(t, prices, 1) }\n",
		"var cart = NewCart()\n\nfunc TestAll(t *testing.T) {\n\tt.Run(\"a\", func(t *testing.T) { cart.Add(\"a\") })\n\tt.Run(\"b\", func(t *testing.T) { require.Equal(t, 1, cart.Len()) })\n}\n",
	} {
		assert.Empty(t, goFixtureFindings(t, "cart/cart_test.go", code), code)
	}
	assert.Empty(t, goFixtureFindings(t, "cart/cart.go", "var cart = NewCart()\n"+goCartAdds+goCartEmpty))
}
