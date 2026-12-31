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
		imports + "it('retries', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  expect(got.ok).toBe(true)\n})\n",
		imports + "it('retries', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  expect(got).toBeDefined(); expect(1).toBe(1)\n})\n",
		imports + "it('retries', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  expect(Array.isArray(got)).toBe(true)\n  expect(got.ok).toBe(true)\n})\n",
		imports + "it('retries', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(\n    makeURL(1),\n    2)\n  await vi.runAllTimersAsync()\n  expect(got.ok).toBe(true)\n})\n",
		imports + "const spy = vi.spyOn(sync, 'fetchWithRetry')\nspy.mockResolvedValue({ ok: true })\n" + check,
		imports + "describe('sync', () => {\nbeforeEach(() => {\n" + stubsRetry + "})\nafterEach(() => { vi.restoreAllMocks() })\n" + check + "})\n",
	} {
		assert.Len(t, patterntest.LinesOf(t, rule, "src/sync.test.ts", source), 1, source)
	}
}

// An assertion on the result does not change it for the next one.
func TestMockedSubjectUnderTest_TwoAssertions(t *testing.T) {
	source := "import * as sync from '../src/sync'\nit('retries', async () => {\n" + stubsRetry +
		"  const got = await sync.fetchWithRetry(url)\n  expect(got).toBeTruthy()\n  expect(got.ok).toBe(true)\n})\n"
	assert.Len(t, patterntest.LinesOf(t, NewMockedSubjectUnderTestRule(), "src/sync.test.ts", source), 2)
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
		imports + "describe('stubbed', () => {\nbeforeEach(() => {\n" + stubsRetry + "})\n})\nit('b', async () => { expect(await sync.fetchWithRetry(url)).toBe(1) })\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  const got = await run(url)\n  expect(got).toBe(1)\n})\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  await run(url)\n  expect(got.release).toHaveBeenCalledWith(1)\n})\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  run(url, got)\n  expect(got.log).toEqual(['x'])\n})\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  await handle()\n  expect(got.log).toEqual(['x'])\n})\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  const got = await sync.fetchWithRetry(url)\n  click()\n  expect(got.push.mock.calls[0][0]).toBe('/home')\n  expect(got.push).toHaveReturned()\n})\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  vi.restoreAllMocks()\n  const got = await sync.fetchWithRetry(url)\n  expect(got.ok).toBe(true)\n})\n",
		imports + "it('a', async () => {\n" + stubsRetry + "  if (warm) { const got = await sync.fetchWithRetry(url) }\n  const got = await run(url)\n  expect(got.ok).toBe(true)\n})\n",
		imports + "const spy = vi.spyOn(sync, 'fetchWithRetry')\nother.mockResolvedValue(1)\nit('a', async () => { expect(await sync.fetchWithRetry(url)).toBe(1) })\n",
		imports + "it('a', async () => {\nvi.spyOn(sync, 'fetchWithRetry').mockRejectedValueOnce(new Error('no'))\nawait expect(run(url)).rejects.toThrow()\nexpect(await sync.fetchWithRetry(url)).toBe(1)\n})\n",
		"vi.spyOn(Date, 'now').mockReturnValue(5)\nit('a', () => { expect(Date.now()).toBe(5) })\n",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/sync.test.ts", source), source)
	}
}
