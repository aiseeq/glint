package moneyrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

func TestFloatToTokenUnitsRule(t *testing.T) {
	patterntest.RunLineRuleCases(t, NewFloatToTokenUnitsRule(), []patterntest.LineRuleCase{
		{Name: "floor of amount times a million", Filename: "web/static/pool.js",
			Code: "const amountWei = Math.floor(amount * 1000000); // 6 decimals\n", Want: []int{1}},
		{Name: "floor of amount times a power of ten", Filename: "web/static/pool.js",
			Code: "const amountWei = Math.floor(amount * Math.pow(10, 6))\n", Want: []int{1}},
		{Name: "exponent operator with the token decimals", Filename: "web/src/send.ts",
			Code: "const units = BigInt(Math.round(amount * 10 ** decimals))\n", Want: []int{1}},
		{Name: "wei through a float", Filename: "web/src/send.ts",
			Code: "const wei = Math.floor(depositAmount * 1e18)\n", Want: []int{1}},
		{Name: "cents grid belongs to financial-fp-rounding", Filename: "web/src/send.ts",
			Code: "const v = Math.floor(balance * 100) / 100\n", Want: nil},
		{Name: "truncation to a precision, divided back", Filename: "web/src/send.ts",
			Code: "const v = Math.floor(amount * 1e6) / 1e6\n", Want: nil},
		{Name: "round to micro units is exact at this scale", Filename: "web/src/send.ts",
			Code: "const units = Math.round(amount * 1e6)\n", Want: nil},
		{Name: "not money", Filename: "web/src/clock.ts",
			Code: "const micros = Math.floor(elapsed * 1000000)\nconst n = Math.floor(count * 1e6)\n", Want: nil},
		{Name: "parsed from the string", Filename: "web/src/send.ts",
			Code: "const units = parseUnits(amount.toString(), 6)\n", Want: nil},
		{Name: "test file", Filename: "web/src/send.test.ts",
			Code: "const amountWei = Math.floor(amount * 1000000)\n", Want: nil},
	})
}

func TestMoneyMaxRoundedHalfUpRule(t *testing.T) {
	patterntest.RunLineRuleCases(t, NewMoneyMaxRoundedHalfUpRule(), []patterntest.LineRuleCase{
		{Name: "maximum rounded half up into the amount state", Filename: "web/src/Withdraw.tsx",
			Code: "<button onClick={() => maxWithdraw !== null && setWithdrawalAmount(maxWithdraw.toFixed(2))}>Max</button>\n", Want: []int{1}},
		{Name: "maximum rounded down first", Filename: "web/src/Withdraw.tsx",
			Code: "<button onClick={() => maxWithdraw !== null && setWithdrawalAmount(floorToCent(maxWithdraw).toFixed(2))}>Max</button>\n", Want: nil},
		{Name: "input value from a maximum", Filename: "web/static/pool.js",
			Code: "const maxAmount = Math.max(0, usdcBalance - 1);\ninput.value = maxAmount.toFixed(2);\n", Want: []int{2}},
		{Name: "input value from a maximum floored on the line before", Filename: "web/static/pool.js",
			Code: "const maxAmount = Math.floor(usdcBalance * 100) / 100;\ninput.value = maxAmount.toFixed(2);\n", Want: nil},
		{Name: "available balance into a form field", Filename: "web/src/Send.tsx",
			Code: "setValue('amount', availableBalance.toFixed(2))\nsetAmount(balance.toFixed(6))\n", Want: []int{1, 2}},
		{Name: "maximum shown, not entered", Filename: "web/src/Withdraw.tsx",
			Code: "<span>{maxWithdraw.toFixed(2)}</span>\n", Want: nil},
		{Name: "maximum of something other than money", Filename: "web/src/Table.tsx",
			Code: "setPageSize(maxRows.toFixed(0))\nsetSlippage(maxSlippage.toFixed(2))\n", Want: nil},
		{Name: "test file", Filename: "web/src/Withdraw.test.tsx",
			Code: "setWithdrawalAmount(maxWithdraw.toFixed(2))\n", Want: nil},
	})
}

func TestMoneyFormatBypassesFormatterRule(t *testing.T) {
	formatter := core.NewFileContext("web/shared/lib/format.ts", ".", []byte(
		"export const formatters = {\n"+
			"  formatAmount: (amount: number, decimals = 2): string => amount.toFixed(decimals),\n"+
			"}\n"), nil)
	component := core.NewFileContext("web/app/src/components/History.tsx", ".", []byte(
		"const rows = items.map(t => [\n"+ // 1
			"  t.amount.toFixed(2),\n"+ // 2
			"  `${sign}${Math.abs(op.amount).toFixed(2)}`,\n"+ // 3
			"])\n"+ // 4
			"return <td>{transaction.amount.toLocaleString()} USDC</td>\n"+ // 5
			"const shown = count.toLocaleString()\n"+ // 6
			"const precise = amount.toLocaleString('en-US', { minimumFractionDigits: 2 })\n"+ // 7
			"console.log(`sent ${amount.toFixed(2)}`)\n"+ // 8
			"const usd = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' })\n"+ // 9
			"const pct = new Intl.NumberFormat('en-US', { style: 'percent' })\n"+ // 10
			"const width = `${Math.min(100, (balance / goal) * 100).toFixed(1)}%`\n"), nil) // 11
	script := core.NewFileContext("tools/scripts/report.js", ".", []byte("console.info(total.toFixed(2))\nconst s = fee.toFixed(2)\n"), nil)
	test := core.NewFileContext("web/app/src/components/History.test.tsx", ".", []byte("expect(t.amount.toFixed(2)).toBe('1.00')\n"), nil)

	rule := NewMoneyFormatBypassesFormatterRule()
	rule.UseProjectFiles([]*core.FileContext{formatter, component, script, test})
	patterntest.AssertLines(t, rule.AnalyzeFile(component), []int{2, 3, 5, 9})
	patterntest.AssertLines(t, rule.AnalyzeFile(formatter), nil)
	patterntest.AssertLines(t, rule.AnalyzeFile(script), nil)
	patterntest.AssertLines(t, rule.AnalyzeFile(test), nil)

	rule.ResetState()
	rule.UseProjectFiles([]*core.FileContext{component})
	patterntest.AssertLines(t, rule.AnalyzeFile(component), nil)

	// A screen's own helper is not the project's formatter.
	screen := core.NewFileContext("web/app/src/components/Wallets.tsx", ".", []byte(
		"const formatBalance = (balance: string) => Number(balance).toFixed(2)\n"), nil)
	rule.ResetState()
	rule.UseProjectFiles([]*core.FileContext{screen, component})
	patterntest.AssertLines(t, rule.AnalyzeFile(component), nil)
	patterntest.AssertLines(t, rule.AnalyzeFile(screen), nil)
}
