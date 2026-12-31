package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func goFixtureFindings(t *testing.T, path, code string) []string {
	t.Helper()
	return patterntest.FoundLines(namedRule(t, "shared-mutable-test-fixture").AnalyzeFile(rulestest.GoFile(t, path, "package cart\n\nimport (\n\t\"path/filepath\"\n\t\"testing\"\n\n\t\"github.com/stretchr/testify/assert\"\n\t\"github.com/stretchr/testify/require\"\n)\n\n"+code)))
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
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tif err := cart.AddItem(\"a\"); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) { require.NoError(t, cart.Add(\"a\")) }\n" + goCartEmpty,
		"var cart = NewCart()\n" + goCartAdds + "\nfunc TestEmpty(t *testing.T) {\n\tgot := cart.Len()\n\tif got != 0 {\n\t\tt.Fatal(got)\n\t}\n}\n",
		"var cache = NewCache()\n\nfunc TestSet(t *testing.T) { cache.Set(\"a\", 1) }\n\nfunc TestAbsent(t *testing.T) { require.Nil(t, cache.Get(\"a\")) }\n",
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) { t.Cleanup(func() { os.Remove(dir) }); cart.Add(filepath.Clean(\"a\")) }\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) { var out bytes.Buffer; out.Reset(); srv.Start(); cart.Add(\"a\") }\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) { cart.AddItem(\"a\") }\n\nfunc TestItems(t *testing.T) { require.Empty(t, cart.Items()) }\n",
		"var calls int\n\nfunc TestCalls(t *testing.T) { run(func() { calls++ }) }\n\nfunc TestNoCalls(t *testing.T) { require.Zero(t, calls) }\n",
		"var cfg = Config{Limit: 1}\n\nfunc TestLimit(t *testing.T) { t.Run(\"five\", func(t *testing.T) { cfg.Limit++ }) }\n\nfunc TestDefault(t *testing.T) { assert.Equal(t, 1, cfg.Limit) }\n",
	} {
		assert.Equal(t, []string{"cart/cart_test.go:11"}, goFixtureFindings(t, "cart/cart_test.go", code), code)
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
		"var events []string\n\nfunc TestCollect(t *testing.T) { events = append(events, \"x\") }\n\nfunc TestReport(t *testing.T) {\n\tgot := build()\n\tif len(got.events) != 0 {\n\t\tt.Fatal(got)\n\t}\n}\n",
		"var total []int\n\nfunc TestCollect(t *testing.T) { total = append(total, 1) }\n\nfunc TestReport(t *testing.T) { require.Zero(t, build().total()) }\n",
		"var cart = NewCart()\n\nfunc reset(c *Cart) { c.items = nil }\n\nfunc TestAdds(t *testing.T) {\n\treset(cart)\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\t*cart = Cart{}\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc seed(c *Cart) { c.items = c.items[:0] }\n\nfunc TestAdds(t *testing.T) {\n\tseed(cart)\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc seed(c *Cart) { c.items = map[string]int{} }\n\nfunc TestAdds(t *testing.T) {\n\tseed(cart)\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var srv = &Srv{}\n\nfunc TestAddUser(t *testing.T) { srv.AddUser(\"a\") }\n\nfunc TestPing(t *testing.T) {\n\tif err := srv.Ping(); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n",
		"var srv = &Srv{}\n\nfunc TestAddUser(t *testing.T) { srv.AddUser(\"a\") }\n\nfunc TestVersion(t *testing.T) {\n\tgot := srv.Version()\n\tif got != \"1\" {\n\t\tt.Fatal(got)\n\t}\n}\n",
		"var cart = NewCart()\n\nfunc prepared(t *testing.T) { wipe() }\n\nfunc wipe() { cart = NewCart() }\n\nfunc TestAdds(t *testing.T) {\n\tprepared(t)\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tnewEnv(t)\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cart = NewCart()\n\nfunc TestAdds(t *testing.T) {\n\tenv.begin()\n\tcart.Add(\"a\")\n}\n" + goCartEmpty,
		"var cache = NewCache()\n\nfunc TestSet(t *testing.T) { cache.Set(\"user:1\", 1) }\n\nfunc TestAbsent(t *testing.T) { require.Nil(t, cache.Get(\"absent\")) }\n",
		"var cart = NewCart()\n" + goCartAdds + "\nfunc TestMade(t *testing.T) {\n\tif cart == nil {\n\t\tt.Fatal(\"none\")\n\t}\n\trequire.NotNil(t, cart)\n}\n",
		"var start = time.Now()\n\nfunc TestLater(t *testing.T) { later := start.Add(time.Hour); run(later) }\n\nfunc TestStart(t *testing.T) { require.False(t, start.IsZero()) }\n",
		"var prices = map[string]int{\"a\": 1}\n\nfunc TestSet(t *testing.T) { prices[\"b\"] = 2; delete(prices, \"b\") }\n\nfunc TestCount(t *testing.T) { require.Len(t, prices, 1) }\n",
		"var cart = NewCart()\n\nfunc TestAll(t *testing.T) {\n\tt.Run(\"a\", func(t *testing.T) { cart.Add(\"a\") })\n\tt.Run(\"b\", func(t *testing.T) { require.Equal(t, 1, cart.Len()) })\n}\n",
	} {
		assert.Empty(t, goFixtureFindings(t, "cart/cart_test.go", code), code)
	}
	assert.Empty(t, goFixtureFindings(t, "cart/cart.go", "var cart = NewCart()\n"+goCartAdds+goCartEmpty))
}
