package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

const stubsRetry = "vi.spyOn(sync, 'fetchWithRetry').mockResolvedValue({ ok: true })\n"

// The test stubs the function whose result it checks.
func TestMockedSubjectUnderTest(t *testing.T) {
	rule := NewMockedSubjectUnderTestRule()
	imports := "import * as sync from '../src/sync'\n"
	check := "it('retries', async () => {\n  await expect(sync.fetchWithRetry(url)).resolves.toEqual({ ok: true })\n})\n"
	assert.Equal(t, []string{"src/sync.test.ts:4"}, patterntest.LinesOf(t, rule, "src/sync.test.ts", imports+stubsRetry+check))
	for _, source := range []string{
		imports + "beforeEach(() => {\n" + stubsRetry + "})\n" + check,
		imports + "\n\nit('retries', async () => {\n" + stubsRetry + "  expect(await sync.fetchWithRetry(url)).toEqual({ ok: true })\n})\n",
		"const sync = require('../src/sync')\n\n\njest.spyOn(sync, 'fetchWithRetry').mockImplementation(() => 1)\nit('retries', () => { expect(sync.fetchWithRetry(url)).toBe(1) })\n",
	} {
		assert.Len(t, patterntest.LinesOf(t, rule, "src/sync.test.ts", source), 1, source)
	}
}

func TestMockedSubjectUnderTest_StubbedDependency(t *testing.T) {
	rule := NewMockedSubjectUnderTestRule()
	imports := "import * as sync from '../src/sync'\nimport { run } from '../src/run'\n"
	for _, source := range []string{
		imports + stubsRetry + "it('runs', async () => { await expect(run(url)).resolves.toEqual({ ok: true }) })\n",
		imports + stubsRetry + "it('runs', async () => { await run(url); expect(sync.fetchWithRetry).toHaveBeenCalled() })\n",
		imports + stubsRetry + "it('runs', async () => { expect(run(sync.fetchWithRetry(url))).toBe(1) })\n",
		imports + "vi.spyOn(sync, 'fetchWithRetry')\nit('runs', async () => { expect(await sync.fetchWithRetry(url)).toBe(1) })\n",
		imports + "vi.spyOn(sync, 'send').mockResolvedValue(1)\nit('runs', async () => { expect(await sync.fetchWithRetry(url)).toBe(1) })\n",
		imports + "it('a', () => {\n" + stubsRetry + "})\nit('b', async () => { expect(await sync.fetchWithRetry(url)).toBe(1) })\n",
		imports + "it('a', async () => {\n" + stubsRetry + "vi.restoreAllMocks()\nexpect(await sync.fetchWithRetry(url)).toBe(1) })\n",
		"vi.spyOn(Date, 'now').mockReturnValue(5)\nit('a', () => { expect(Date.now()).toBe(5) })\n",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/sync.test.ts", source), source)
	}
}
