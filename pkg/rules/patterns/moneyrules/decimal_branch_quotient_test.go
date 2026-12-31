package moneyrules

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

const decimalBranchPrelude = `package ledger

import "github.com/shopspring/decimal"

type Token struct {
	Price  decimal.Decimal
	Value  decimal.Decimal
	Amount decimal.Decimal
}

var one = decimal.NewFromInt(1)

`

// Repro from a real project: the ratio was computed in a branch, next to the
// value it has when there is nothing to divide by.
func TestDecimalDividedBeforeMultipliedInBranch(t *testing.T) {
	patterntest.DecimalWanted(t, NewDecimalDividedBeforeMultipliedRule(), decimalBranchPrelude+`
func zeroByDefault(amount, part, total decimal.Decimal) decimal.Decimal {
	var ratio decimal.Decimal
	if total.IsPositive() {
		ratio = part.Div(total)
	}
	return amount.Mul(ratio) // want
}

func received(amount, out, total decimal.Decimal, count int64) decimal.Decimal {
	share := decimal.NewFromInt(1)
	switch {
	case count == 1:
	case total.IsPositive():
		share = out.Div(total)
	default:
		share = decimal.NewFromInt(1).Div(decimal.NewFromInt(count))
	}
	return amount.Mul(share) // want
}

func writeOff(cost decimal.Decimal, lot Token, part, total decimal.Decimal, i int) decimal.Decimal {
	lotPart := lot.Amount
	switch i {
	case 0:
	case 1:
		lotPart = decimal.Min(part, lot.Amount)
	default:
		lotPart = part.Div(total)
	}
	return cost.Mul(lotPart) // want
}

func costOfPart(cost decimal.Decimal, lot Token, part, total decimal.Decimal, last bool) decimal.Decimal {
	lotPart := lot.Amount
	switch {
	case part.Equal(total):
	case last:
		lotPart = decimal.Min(part, lot.Amount)
	default:
		lotPart = part.Mul(lot.Amount).Div(total)
	}
	lotCost := cost
	if !lotPart.Equal(lot.Amount) {
		lotCost = cost.Mul(lotPart).Div(lot.Amount) // want
	}
	return lotCost
}

func drift(amount decimal.Decimal, token Token) decimal.Decimal {
	price := token.Price
	if price.IsZero() {
		price = token.Value.Div(token.Amount)
	}
	return amount.Mul(price) // want
}

func oneOfTwo(amount, pct, part, total decimal.Decimal, percent bool) decimal.Decimal {
	var ratio decimal.Decimal
	if percent {
		ratio = pct.Div(decimal.NewFromInt(100))
	} else {
		ratio = part.Div(total)
	}
	return amount.Mul(ratio) // want
}

func otherWay(amount, pct, part, total decimal.Decimal, percent bool) decimal.Decimal {
	var ratio decimal.Decimal
	if percent {
		ratio = part.Div(total)
	} else {
		ratio = pct.Div(decimal.NewFromInt(100))
	}
	return amount.Mul(ratio) // want
}

func inLoop(amounts []decimal.Decimal, part, total decimal.Decimal) decimal.Decimal {
	sum := decimal.Zero
	for i, amount := range amounts {
		ratio := one
		if i > 0 {
			ratio = part.Div(total)
		}
		sum = sum.Add(amount.Mul(ratio)) // want
	}
	return sum
}

func parameter(amount, ratio, part, total decimal.Decimal, kind int) decimal.Decimal {
	switch kind {
	case 1:
		ratio = part.Div(total)
	case 2:
		ratio = one
	}
	return amount.Mul(ratio) // want
}

func scaleOfCaller(price, raw, scale decimal.Decimal, kind int) decimal.Decimal {
	switch kind {
	case 1:
		scale = decimal.New(1, 6)
	case 2:
		scale = decimal.New(1, 18)
	}
	return price.Mul(raw.Div(scale)) // want
}

func mixedDivisor(amount, part, total decimal.Decimal, whole bool) decimal.Decimal {
	divisor := decimal.New(1, 6)
	if whole {
		divisor = total
	}
	return amount.Mul(part.Div(divisor)) // want
}

func divisorSetLaterInLoop(price, part decimal.Decimal, totals []decimal.Decimal) decimal.Decimal {
	divisor, sum := decimal.New(1, 6), decimal.Zero
	for _, total := range totals {
		sum = sum.Add(price.Mul(part.Div(divisor))) // want
		divisor = total
	}
	return sum
}

func divisorSetBeforeCall(price, part, total decimal.Decimal) decimal.Decimal {
	divisor := decimal.New(1, 6)
	pay := func() decimal.Decimal { return price.Mul(part.Div(divisor)) } // want
	divisor = total
	return pay()
}

func amountSetInLoop(part, total decimal.Decimal, costs []decimal.Decimal) decimal.Decimal {
	cost, sum := one, decimal.Zero
	for _, next := range costs {
		sum = sum.Add(cost.Mul(part.Div(total))) // want
		cost = next
	}
	return sum
}

var packageScale = decimal.New(1, 6)

func divisorOfCallerGuarded(cost, part, total decimal.Decimal, percent bool) decimal.Decimal {
	if total.IsZero() {
		total = one
	}
	scale := total
	if percent {
		scale = decimal.NewFromInt(100)
	}
	return cost.Mul(part.Div(scale)) // want
}

func divisorRead(cost, part decimal.Decimal, data []byte) (decimal.Decimal, error) {
	var scale decimal.Decimal
	if len(data) == 0 {
		scale = decimal.NewFromInt(100)
	} else if err := scale.UnmarshalText(data); err != nil {
		return decimal.Decimal{}, err
	}
	return cost.Mul(part.Div(scale)), nil // want
}

func divisorOfTypeSwitch(cost, part decimal.Decimal, value any, percent, whole bool) decimal.Decimal {
	switch scale := value.(type) {
	case decimal.Decimal:
		if percent {
			scale = decimal.NewFromInt(100)
		}
		if whole {
			scale = one
		}
		return cost.Mul(part.Div(scale)) // want
	}
	return cost
}

func packageDivisorSetHere(cost, part, total decimal.Decimal) decimal.Decimal {
	packageScale = total
	return cost.Mul(part.Div(packageScale)) // want
}
`)
}

// What reaches the multiplication is no ratio Div rounded, or cannot be told.
func TestDecimalDividedBeforeMultipliedInBranchAccepted(t *testing.T) {
	patterntest.DecimalWanted(t, NewDecimalDividedBeforeMultipliedRule(), decimalBranchPrelude+`
func rewritten(amount, part, total, fee decimal.Decimal) (decimal.Decimal, decimal.Decimal) {
	ratio := part.Div(total)
	show := ratio
	ratio = fee
	return amount.Mul(ratio), show
}

func rewrittenInBothBranches(amount, part, total, fee decimal.Decimal, whole bool) (decimal.Decimal, decimal.Decimal) {
	ratio := part.Div(total)
	show := ratio
	if whole {
		ratio = one
	} else {
		ratio = fee
	}
	return amount.Mul(ratio), show
}

func dividedAfter(amount, part, total, fee decimal.Decimal) (decimal.Decimal, decimal.Decimal) {
	ratio := fee
	taken := amount.Mul(ratio)
	ratio = part.Div(total)
	return taken, ratio
}

func otherBranch(amount, part, total, fee decimal.Decimal, whole bool) decimal.Decimal {
	ratio := fee
	if whole {
		ratio = part.Div(total)
	} else {
		return amount.Mul(ratio)
	}
	return ratio
}

func branchLeaves(amount, part, total, fee decimal.Decimal, whole bool) decimal.Decimal {
	ratio := fee
	if whole {
		ratio = part.Div(total)
		return ratio
	}
	return amount.Mul(ratio)
}

func branchPanics(amount, part, total, fee decimal.Decimal, whole bool) decimal.Decimal {
	ratio := fee
	if whole {
		ratio = part.Div(total)
		panic(ratio.String())
	}
	return amount.Mul(ratio)
}

func earlierInLoop(amounts []decimal.Decimal, part, total, fee decimal.Decimal) decimal.Decimal {
	ratio, sum := fee, decimal.Zero
	for _, amount := range amounts {
		sum = sum.Add(amount.Mul(ratio))
		ratio = part.Div(total)
	}
	return sum
}

func percents(amount, pct decimal.Decimal, basis bool) decimal.Decimal {
	var ratio decimal.Decimal
	if basis {
		ratio = pct.Div(decimal.NewFromInt(10000))
	} else {
		ratio = pct.Div(decimal.NewFromInt(100))
	}
	return amount.Mul(ratio)
}

func tokensDeclared(price, raw decimal.Decimal, native bool, decimals int32) decimal.Decimal {
	var scale, count decimal.Decimal
	if native {
		scale = decimal.New(1, decimals)
	} else {
		scale = decimal.NewFromInt(100)
	}
	if raw.IsPositive() {
		count = raw.Div(scale)
	}
	return price.Mul(count)
}

func namesake(amount, part, total decimal.Decimal, whole bool) (decimal.Decimal, string) {
	ratio, text := one, ""
	if whole {
		ratio := part
		ratio = part.Div(total)
		text = ratio.String()
	} else {
		ratio = part
	}
	return amount.Mul(ratio), text
}

func byAddress(amount, part, total decimal.Decimal, fill func(*decimal.Decimal)) decimal.Decimal {
	ratio := one
	if total.IsPositive() {
		ratio = part.Div(total)
	}
	fill(&ratio)
	return amount.Mul(ratio)
}

func byClosure(amount, part, total, fee decimal.Decimal) decimal.Decimal {
	ratio := one
	if total.IsPositive() {
		ratio = part.Div(total)
	}
	func() { ratio = fee }()
	return amount.Mul(ratio)
}

func ranged(amount, part, total decimal.Decimal, fees []decimal.Decimal) decimal.Decimal {
	ratio, sum := one, decimal.Zero
	if total.IsPositive() {
		ratio = part.Div(total)
	}
	for _, ratio = range fees {
		sum = sum.Add(amount.Mul(ratio))
	}
	return sum
}

func days(amount, worked, inMonth decimal.Decimal, partial bool) decimal.Decimal {
	weight := one
	if partial {
		weight = worked.Div(inMonth.Mul(daysPerMonth))
	}
	return amount.Mul(weight)
}

var daysPerMonth = decimal.NewFromInt(30)

func copiedBeforeDivided(cost, ratio, part, total decimal.Decimal, whole bool) decimal.Decimal {
	share := one
	if whole {
		share = ratio
	}
	ratio = part.Div(total)
	return cost.Mul(share).Add(ratio)
}

func copiedTwiceBeforeDivided(cost, rate, part, total decimal.Decimal, update, waived bool) (decimal.Decimal, decimal.Decimal) {
	old := rate
	if update {
		rate = part.Div(total)
	}
	applied := old
	if waived {
		applied = decimal.Zero
	}
	return cost.Mul(applied), rate
}

func namedResultCopied(cost, part, total decimal.Decimal, whole bool) (ratio decimal.Decimal) {
	share := one
	if whole {
		share = ratio
	}
	ratio = part.Div(total)
	return cost.Mul(share)
}

func copiedAfterPointer(cost, part, total decimal.Decimal, fill func(*decimal.Decimal), whole bool) decimal.Decimal {
	ratio := part.Div(total)
	fill(&ratio)
	share := one
	if whole {
		share = ratio
	}
	return cost.Mul(share)
}

func namedScale(cost, raw decimal.Decimal, native bool) (scale decimal.Decimal) {
	if native {
		scale = decimal.New(1, 18)
	} else {
		scale = decimal.New(1, 6)
	}
	count := one
	if raw.IsPositive() {
		count = raw.Div(scale)
	}
	return cost.Mul(count)
}

func usedBeforeUpdate(cost, rate, part, total decimal.Decimal, refresh bool) (decimal.Decimal, decimal.Decimal) {
	charge := cost.Mul(rate)
	if refresh {
		next := one
		if total.IsPositive() {
			next = part.Div(total)
		}
		rate = next
	}
	return charge, rate
}

func byFlag(cost decimal.Decimal, lot Token, part, total decimal.Decimal, last bool) decimal.Decimal {
	lotPart, proportional := lot.Amount, false
	switch {
	case part.Equal(total):
	case last:
		lotPart = decimal.Min(part, lot.Amount)
	default:
		proportional = true
		lotPart = part.Mul(lot.Amount).Div(total)
	}
	lotCost := cost
	if proportional {
		lotCost = cost.Mul(part).Div(total)
	} else if !lotPart.Equal(lot.Amount) {
		lotCost = cost.Mul(lotPart).Div(lot.Amount)
	}
	return lotCost
}

func byFlagAndRatio(cost, part, total decimal.Decimal, whole bool) decimal.Decimal {
	ratio := one
	if !whole {
		ratio = part.Div(total)
	}
	if whole && ratio.IsPositive() {
		return cost.Mul(ratio)
	}
	return cost.Mul(part).Div(total)
}

func underNegatedFlag(cost, part, total decimal.Decimal, derived bool) decimal.Decimal {
	ratio := one
	if derived {
		ratio = part.Div(total)
	}
	if !(derived || ratio.IsZero()) {
		return cost.Mul(ratio)
	}
	return cost
}

func underFlagComparedToFalse(cost, part, total decimal.Decimal, derived bool) decimal.Decimal {
	ratio := one
	if derived {
		ratio = part.Div(total)
	}
	if (derived || ratio.IsZero()) == false {
		return cost.Mul(ratio)
	}
	return cost
}

func limitUnlessDerived(cost, part, total, limit decimal.Decimal, derived bool) (decimal.Decimal, bool) {
	price := one
	if derived {
		price = part.Div(total)
	}
	return price, !derived && cost.Mul(price).GreaterThan(limit)
}

func readAgain(cost, part, total decimal.Decimal, text []byte) decimal.Decimal {
	price := one
	if total.IsPositive() {
		price = part.Div(total)
	}
	if price.UnmarshalText(text) == nil {
		return cost.Mul(price)
	}
	return cost
}

func leavesByFlag(cost, part, total, fee decimal.Decimal, whole bool) decimal.Decimal {
	ratio := fee
	if whole {
		ratio = part.Div(total)
	}
	if whole {
		return cost.Mul(part).Div(total)
	}
	return cost.Mul(ratio)
}

func jumpsBack(cost, part, total decimal.Decimal, tries int) decimal.Decimal {
	ratio := one
retry:
	ratio = total
	if tries > 0 {
		tries--
		ratio = part.Div(total)
		goto retry
	}
	return cost.Mul(ratio)
}
`)
}

// A ratio known for certain is named before one a branch may have left.
func TestDecimalDividedBeforeMultipliedNamesCertainRatio(t *testing.T) {
	violations, err := NewDecimalDividedBeforeMultipliedRule().AnalyzeGoProject(patterntest.DecimalProject(t, map[string]string{
		"ledger/ledger.go": decimalBranchPrelude + `
func value(quote, volume, units, paid decimal.Decimal, cash bool) decimal.Decimal {
	price := quote.Div(volume)
	amount := units
	if cash {
		amount = paid.Div(units)
	}
	return amount.Mul(price)
}
`}))
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "quote.Div(volume)")
}
