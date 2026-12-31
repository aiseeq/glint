package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func inTest(body string) string { return "test('pays once', async ({ page }) => {\n" + body + "\n})\n" }

// The second click goes around the disabled state the test has just found.
func TestForcedClickPastDisabled(t *testing.T) {
	rule := NewForcedClickPastDisabledRule()
	disabled := "  await expect(submit).toBeDisabled()\n"
	for _, click := range []string{
		"  await submit.click({ force: true })",
		"  await submit.click({ timeout: 100, force: true })",
		"  await submit.dispatchEvent('click')",
		"  await submit.evaluate(el => el.click())",
		"  await submit.evaluate((el: HTMLElement) => el.click())",
		"  await submit.evaluate((el) => (el as HTMLButtonElement).click())",
	} {
		assert.Equal(t, []string{"e2e/pay.spec.ts:3"}, patterntest.LinesOf(t, rule, "e2e/pay.spec.ts", inTest(disabled+click)), click)
	}
	assert.Equal(t, []string{"e2e/pay.spec.ts:3"}, patterntest.LinesOf(t, rule, "e2e/pay.spec.ts", inTest(
		"  await expect(page.getByRole('button', { name: 'Pay' })).toBeDisabled({ timeout: 5 })\n  await page.getByRole('button', { name: 'Pay' }).click({ force: true })")))

	for _, body := range []string{
		disabled + "  await expect(submit.click({ timeout: 300 })).rejects.toThrow()",
		"  await submit.click({ force: true })\n" + disabled,
		"  await expect(submit).toBeEnabled()\n  await submit.click({ force: true })",
		disabled + "  await expect(submit).toBeEnabled()\n  await submit.click({ force: true })",
		"  await expect(submit).not.toBeDisabled()\n  await submit.click({ force: true })",
		disabled + "  await cancel.click({ force: true })",
		disabled + "  await page.getByRole('button').click({ force: true })",
		disabled + "  await submit.click()",
		disabled + "  await submit.dispatchEvent('focus')",
		disabled + "  // await submit.click({ force: true })",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "e2e/pay.spec.ts", inTest(body)), body)
	}
	assert.Empty(t, patterntest.LinesOf(t, rule, "e2e/pay.spec.ts", inTest(disabled)+inTest("  await submit.click({ force: true })")))
}

// 'credential_ref' cannot stand in a text that has no 'credential'.
func TestSubsumedNegativeAssert(t *testing.T) {
	rule := NewSubsumedNegativeAssertRule()
	short, long := "  expect(blob).not.toContain('credential')\n", "  expect(blob).not.toContain('credential_ref')\n"
	for _, text := range []string{
		"  const blob = res.body + stdout + stderr\n",
		"  const blob = JSON.stringify(rows)\n",
		"  let blob: string = read()\n",
		"  const blob = await page.content()\n",
	} {
		assert.Equal(t, []string{"src/log.test.ts:4"}, patterntest.LinesOf(t, rule, "src/log.test.ts", inTest(text+short+long)), text)
		assert.Equal(t, []string{"src/log.test.ts:3"}, patterntest.LinesOf(t, rule, "src/log.test.ts", inTest(text+long+short)), text)
	}
	assert.Equal(t, []string{"src/log.test.ts:3"}, patterntest.LinesOf(t, rule, "src/log.test.ts", inTest(
		"  await expect(row).not.toContainText(\"paid\")\n  await expect(row).not.toContainText(\"unpaid\")")))

	text := "  let blob = res.body + stdout\n"
	for _, body := range []string{
		text + short,
		text + short + short,
		text + short + "  expect(blob).not.toContain('token')\n",
		text + short + "  expect(other.body).not.toContain('credential_ref')\n",
		text + short + "  expect(blob).toContain('credential_ref')\n",
		text + short + "  blob = await second.text()\n" + long,
		"  const blob = ['a', 'b' + c]\n" + short + long,
		"  const blob = rows.map(name)\n" + short + long,
		text + "  if (a) {\n" + short + "  } else {\n" + long + "  }\n",
		text + short + "  // expect(blob).not.toContain('credential_ref')\n",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/log.test.ts", inTest(body)), body)
	}
}

func TestSubsumedNegativeAssertGo(t *testing.T) {
	rule := NewSubsumedNegativeAssertRule()
	findings := func(body string) []string {
		return patterntest.FoundLines(rule.AnalyzeFile(rulestest.GoFile(t, "logs/log_test.go", "package logs\n\nfunc TestLog(t *testing.T) {\n"+body+"}\n")))
	}
	pair := "\tassert.NotContains(t, out, \"credential\")\n\tassert.NotContains(t, out, \"credential_ref\", \"leak\")\n"
	assert.Equal(t, []string{"logs/log_test.go:6"}, findings("\tout := string(raw)\n"+pair))
	assert.Equal(t, []string{"logs/log_test.go:6"}, findings("\tout := buf.String()\n"+pair))
	assert.Equal(t, []string{"logs/log_test.go:5"}, findings("\ts.NotContains(buf.String(), \"id\")\n\ts.NotContains(buf.String(), \"user_id\")\n"))
	for _, body := range []string{
		"\tout := names(rows)\n" + pair,
		"\tout := []string{\"a\"}\n" + pair,
		"\tout := string(raw)\n\tassert.NotContains(t, out, \"credential\")\n\tout = string(second)\n\tassert.NotContains(t, out, \"credential_ref\")\n",
		"\tout := string(raw)\n\tassert.NotContains(t, out, \"credential\")\n\tassert.Contains(t, out, \"credential_ref\")\n",
		"\tout := string(raw)\n\tassert.NotContains(t, out, \"credential\")\n\tassert.NotContains(t, out, \"\")\n",
	} {
		assert.Empty(t, findings(body), body)
	}
}
