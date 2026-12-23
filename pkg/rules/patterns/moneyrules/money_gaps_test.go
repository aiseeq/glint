package moneyrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A display formatter whose parameter admits a missing value and that
// coerces it with Number(x) || 0 renders a missing amount as a real "$0.00"
// or "+0.00%". A formatter that answers the missing value with a dash, and
// one that treats a zero as missing, are fine.

// A money local initialized to zero and never assigned again, that still
// enters a calculation and the result: a placeholder for an amount nobody
// computes, stored as a real zero.

// A float money field of a JSON struct another module declares (a provider
// client) converted to decimal at the consumer: the module's own declaration
// check never sees the field, and the amount already went through float64.
func TestFinancialJSONFloat_DependencyFieldConvertedAtConsumer(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"go.mod": "module example.com/rulestest\n\ngo 1.24\n\n" +
			"require (\n\tgithub.com/shopspring/decimal v0.0.0\n\texample.com/client v0.0.0\n)\n\n" +
			"replace github.com/shopspring/decimal => ./third_party/decimal\n\n" +
			"replace example.com/client => ./third_party/client\n",
		"third_party/decimal/go.mod":     "module github.com/shopspring/decimal\n\ngo 1.24\n",
		"third_party/decimal/decimal.go": patterntest.DecimalStub,
		"third_party/client/go.mod":      "module example.com/client\n\ngo 1.24\n",
		"third_party/client/feed/feed.go": `package feed

type Position struct {
	Attributes struct {
		Price float64 ` + "`json:\"price\"`" + `
		Value float64 ` + "`json:\"value\"`" + `
		Ratio float64 ` + "`json:\"ratio\"`" + `
	} ` + "`json:\"attributes\"`" + `
}

type Jetton struct {
	Price struct {
		Prices map[string]float64 ` + "`json:\"prices\"`" + `
	} ` + "`json:\"price\"`" + `
}
`,
		"app/app.go": `package app

import (
	"example.com/client/feed"
	"github.com/shopspring/decimal"
)

type Local struct {
	Amount float64 ` + "`json:\"amount\"`" + `
}

func Convert(pos feed.Position, j feed.Jetton, l Local, x float64) []decimal.Decimal {
	price := decimal.NewFromFloat(pos.Attributes.Price)
	value := decimal.NewFromFloat(pos.Attributes.Value)
	ratio := decimal.NewFromFloat(pos.Attributes.Ratio)
	priceF := j.Price.Prices["USD"]
	usd := decimal.NewFromFloat(priceF)
	local := decimal.NewFromFloat(l.Amount)
	plain := decimal.NewFromFloat(x)
	return []decimal.Decimal{price, value, ratio, usd, local, plain}
}
`,
	})
	violations, err := NewFinancialJSONFloatRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	var app []string
	for _, line := range patterntest.FoundLines(violations) {
		if strings.HasPrefix(line, "app/") {
			app = append(app, line)
		}
	}
	assert.Equal(t, []string{"app/app.go:13", "app/app.go:14", "app/app.go:17", "app/app.go:9"}, app)
}
