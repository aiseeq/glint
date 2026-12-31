package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A Next.js build that skips the type check ships a page that destructures a
// method its context type lacks: the first click fails in production. Lint
// skipped in the build is left out: projects run it as a separate step.
func TestNextConfigIgnoresBuildErrors(t *testing.T) {
	config := `module.exports = {
  typescript: {
    ignoreBuildErrors: true,
  },
  eslint: { ignoreDuringBuilds: true },
  images: { unoptimized: true },
}
`
	rule := NewNextConfigIgnoresBuildErrorsRule()
	assert.Equal(t, []string{"web/next.config.js:3"}, patterntest.LinesOf(t, rule, "web/next.config.js", config))
	assert.Empty(t, patterntest.LinesOf(t, rule, "web/other.config.js", config))
}

// A missing setting answered with a warning and a substitute: the page works
// on a value nobody configured.
func TestFrontendWarnedFallback(t *testing.T) {
	rule := NewFrontendWarnedFallbackRule()
	assert.Equal(t, []string{"src/hooks/useAddress.ts:10", "src/hooks/useAddress.ts:4"}, patterntest.LinesOf(t, rule, "src/hooks/useAddress.ts", `export async function load(api: Api) {
  const currency = await api.defaultCurrency()
  if (!currency?.code) {
    logger.warn('Default currency not configured, using USDC fallback')
    return api.address('USDC')
  }
  try {
    return await api.fees()
  } catch (err) {
    logger.warn('Failed to load fees, using defaults', { err })
    return DEFAULT_FEES
  }
}
export function strict(value?: string) {
  if (!value) {
    console.warn('value not configured')
    throw new Error('value is required')
  }
  console.warn('slow response, retrying')
  return value
}
`))
	assert.Equal(t, []string{"app/next.config.js:3"}, patterntest.LinesOf(t, rule, "app/next.config.js", "const usdc = config.usdc[net] || ''\n"+
		"if (!usdc) {\n"+
		"  console.warn(`USDC address не настроен для сети ${net}`)\n"+
		"}\n"))
}

// allSettled turns rejections into data; keeping only the fulfilled ones
// drops the failures without a trace.
func TestAllSettledRejectionsIgnored(t *testing.T) {
	assert.Equal(t, []string{"src/feed.ts:2"}, patterntest.LinesOf(t, NewAllSettledRejectionsIgnoredRule(), "src/feed.ts", `export async function loadAll(types: string[]) {
  const settled = await Promise.allSettled(types.map(load))
  const all: Item[] = []
  for (const r of settled) {
    if (r.status === 'fulfilled') all.push(...r.value)
  }
  return all
}
export async function loadReported(types: string[]) {
  const settled = await Promise.allSettled(types.map(load))
  for (const r of settled) {
    if (r.status === 'rejected') report(r.reason)
  }
}
export function passThrough(types: string[]) {
  return Promise.allSettled(types.map(load))
}
`))
}

// A hand-written .js next to the .ts module wins the resolution of an import
// without an extension and serves stale exports.
func TestJSFileShadowsTSModule(t *testing.T) {
	rule := NewJSFileShadowsTSModuleRule()
	files := []*core.FileContext{
		rulestest.TextFile(t, "e2e/utils/helpers.js", "module.exports = { wait }\n"),
		rulestest.TextFile(t, "e2e/utils/helpers.ts", "export function wait() {}\n"),
		rulestest.TextFile(t, "src/single.js", "export const a = 1\n"),
		rulestest.TextFile(t, "src/widget.tsx", "export const W = () => null\n"),
		rulestest.TextFile(t, "src/widget.js", "export const W = () => null\n"),
		rulestest.TextFile(t, "node_modules/p/index.js", "module.exports = {}\n"),
		rulestest.TextFile(t, "node_modules/p/index.ts", "export {}\n"),
	}
	rule.UseProjectFiles(files)
	var violations []*core.Violation
	for _, f := range files {
		violations = append(violations, rule.AnalyzeFile(f)...)
	}
	assert.Equal(t, []string{"e2e/utils/helpers.js:1", "src/widget.js:1"}, patterntest.FoundLines(violations))
}

// A bundler resolves an import without an extension to .mjs and .mts as well
// (Vite tries .mjs, .js, .mts, .ts in that order); .cjs and .cts are reached
// only by an explicit extension, so they shadow nothing.
func TestJSFileShadowsTSModuleModuleExtensions(t *testing.T) {
	rule := NewJSFileShadowsTSModuleRule()
	files := []*core.FileContext{
		rulestest.TextFile(t, "src/esm.mjs", "export const a = 1\n"),
		rulestest.TextFile(t, "src/esm.ts", "export const a = 1\n"),
		rulestest.TextFile(t, "src/mod.js", "export const b = 1\n"),
		rulestest.TextFile(t, "src/mod.mts", "export const b = 1\n"),
		rulestest.TextFile(t, "src/cfg.cjs", "module.exports = {}\n"),
		rulestest.TextFile(t, "src/cfg.ts", "export {}\n"),
		rulestest.TextFile(t, "src/lib.js", "export const c = 1\n"),
		rulestest.TextFile(t, "src/lib.cts", "export const c = 1\n"),
	}
	rule.UseProjectFiles(files)
	var violations []*core.Violation
	for _, f := range files {
		violations = append(violations, rule.AnalyzeFile(f)...)
	}
	assert.Equal(t, []string{"src/esm.mjs:1", "src/mod.js:1"}, patterntest.FoundLines(violations))
}

// toISOString is the UTC date: a range built from local calendar days
// ("yesterday") lands on the day before for every zone east of UTC.
func TestISODateAsLocalDate(t *testing.T) {
	assert.Equal(t, []string{"src/range.ts:4"}, patterntest.LinesOf(t, NewISODateAsLocalDateRule(), "src/range.ts", `export function defaultRange() {
  const yesterday = new Date()
  yesterday.setDate(yesterday.getDate() - 1)
  const fmt = (d: Date) => d.toISOString().split('T')[0]
  return { to: fmt(yesterday) }
}
export function stamp(at: Date) {
  return at.toISOString().slice(0, 10)
}
`))
}

// The date of the terms is a fact about the document; the time of the page
// view is not.
func TestDocumentDateFromNow(t *testing.T) {
	assert.Equal(t, []string{"src/app/terms/page.tsx:3"}, patterntest.LinesOf(t, NewDocumentDateFromNowRule(), "src/app/terms/page.tsx", `export default function Terms() {
  return (
    <p>Последнее обновление: {new Date().toLocaleDateString('ru-RU')}</p>
  )
}
export function Clock() {
  return <span>{new Date().toLocaleTimeString()}</span>
}
`))
}

// An async IIFE yields a Promise: stored as a value, it reaches the state as
// "[object Promise]" instead of the balance.
func TestAsyncIIFEResultUnawaited(t *testing.T) {
	assert.Equal(t, []string{"src/hooks/useBalance.ts:2"}, patterntest.LinesOf(t, NewAsyncIIFEResultUnawaitedRule(), "src/hooks/useBalance.ts", `export async function refresh(ref: Ref, set: Setter) {
  const fallback = (async () => {
    return ref.current?.value ?? '0'
  })()
  set({ eth: fallback })
  const awaited = await (async () => ref.current)()
  const later = (async () => ref.current)()
  set({ eth: await later, other: awaited })
}
`))
}

// A credential with a literal fallback works on every machine where the
// variable is missing — with the password from the source.
func TestEnvSecretLiteralFallback(t *testing.T) {
	assert.Equal(t, []string{"shared/config/test-config.ts:3", "shared/config/test-config.ts:4"}, patterntest.LinesOf(t, NewEnvSecretLiteralFallbackRule(), "shared/config/test-config.ts", `export const db = {
  host: process.env['TEST_DB_HOST'] || 'localhost',
  password: process.env['TEST_DB_PASSWORD'] || 'devpass',
  dsn: process.env.TEST_DB_DSN || "postgresql://dev:devpass@localhost:5432/app",
  token: process.env.API_TOKEN ?? '',
}
`))
}

// A missing network or fee answered with a made-up value: the admin sees a
// polygon payout with no fee where the record has neither.
func TestDefaultInventsDomainValue(t *testing.T) {
	assert.Equal(t, []string{"src/app/withdrawals/page.tsx:15", "src/app/withdrawals/page.tsx:3", "src/app/withdrawals/page.tsx:4"}, patterntest.LinesOf(t, NewDefaultInventsDomainValueRule(), "src/app/withdrawals/page.tsx", `export function toRow(w: Withdrawal) {
  return {
    network: w.network ?? 'polygon',
    serviceFee: w.serviceFee?.toString() ?? '0',
    clientNumber: w.clientNumber ?? '',
    status: w.status ?? 'unknown',
    shown: w.network || '—',
    label: w.network || 'network not set',
    symbol: row.symbol || '-',
    pending: byStatus('pending')?.amount ?? '0',
    hasDeposit: (m.balance ?? 0) > 0,
  }
}
export class Client {
  async depositAddress(currency: string = 'USDC') {
    return this.get(currency)
  }
  async page(sort: string = 'desc') { return this.get(sort) }
}
`))
}

// A balance field missing from the response read as '0' through ||: the
// dashboard shows a zero balance instead of an error.
func TestDefaultInventsDomainValueOrZero(t *testing.T) {
	assert.Equal(t, []string{"src/lib/dashboard.ts:2", "src/lib/dashboard.ts:3", "src/lib/dashboard.ts:5", "src/lib/dashboard.ts:6"}, patterntest.LinesOf(t, NewDefaultInventsDomainValueRule(), "src/lib/dashboard.ts", `export function stats(balance: Balance, inv: Investment, page: Page) {
  const totalBalance = parseFloat(balance.total || '0')
  const locked = Number(userBalance.locked || 0)
  const count = page.total || 0
  const invested = parseFloat(inv.amount || '0')
  const current = parseFloat(inv.currentValue || inv.amount || '0')
  const hasFee = Number(inv.fee || 0) > 0
  const items = page.feeCount || 0
  return { totalBalance, locked, count, invested, current, hasFee, items }
}
`))
}

// A parser that answers anything it cannot read with 0, used on amounts: a
// broken payload shows as a zero-amount operation.
func TestMissingAmountCoercedToZero(t *testing.T) {
	assert.Equal(t, []string{"src/lib/history.ts:1"}, patterntest.LinesOf(t, NewMissingAmountCoercedToZeroRule(), "src/lib/history.ts", `function parseSafe(value: unknown): number {
  return typeof value === 'number' ? value : 0
}
function parseCount(value: unknown): number {
  return typeof value === 'number' ? value : 0
}
export function row(txn: Txn) {
  return { amount: parseSafe(txn.amount), n: parseCount(txn.items) }
}
`))
}

// A display formatter puts thousands separators into a CSV cell: the
// spreadsheet reads "10 000.00" as text.
func TestCSVCellDisplayFormatter(t *testing.T) {
	rule := NewCSVCellDisplayFormatterRule()
	assert.Equal(t, []string{"src/ops/op-csv.ts:2"}, patterntest.LinesOf(t, rule, "src/ops/op-csv.ts", `export function csvAmount(op: Op): string {
  return formatters.formatAmount(op.amount)
}
export function plain(op: Op): string {
  return formatters.formatAmountPlain(op.amount)
}
`))
	assert.Equal(t, []string{"src/ops/Reports.tsx:3"}, patterntest.LinesOf(t, rule, "src/ops/Reports.tsx", `export function Reports({ months }: Props) {
  const downloadAll = () => {
    const rows = months.map(m => [m.start, formatters.formatAmount(m.yield)])
    downloadCsv('all.csv', buildCsv(header, rows))
  }
  return <td>{formatters.formatAmount(total)}</td>
}
`))
}

func TestMetricFallbackZero(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	assert.Equal(t, []string{"src/lib/metrics.ts:2", "src/lib/metrics.ts:3", "src/lib/metrics.ts:4", "src/lib/metrics.ts:5", "src/lib/metrics.ts:6"}, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", `export function metrics(previous: Period, stats: Stats, response: Response) {
  const prevCount = previous?.depositsCount ?? 0
  const total = stats?.totalUsers || 0
  const conversion = Number(response?.summary.conversionRate ?? 0)
  const rate = response.rates?.avgPercent ?? '0'
  const usd = response.amount.usd ?? '0'
  return { prevCount, total, conversion, rate, usd }
}
	`))
	assert.Equal(t, []string{"src/components/Metric.tsx:2"}, patterntest.LinesOf(t, rule, "src/components/Metric.tsx", `export function Metric({ previous }: Props) {
  return <DeltaBadge previous={previous?.depositsCount ?? 0} />
}
`))
	assert.NoError(t, rule.Configure(map[string]any{"metric_words": "Count|Total|Sum|Avg|Average|Rate|Ratio|Pct|Percent|Usd|Users"}))
	assert.Equal(t, []string{"src/lib/metrics.ts:1"}, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", "const users = response.activeUsers ?? 0\n"))
	customRule := NewMissingAmountCoercedToZeroRule()
	assert.NoError(t, customRule.Configure(map[string]any{"metric_words": "Count"}))
	assert.Empty(t, patterntest.LinesOf(t, customRule, "src/lib/metrics.ts", "const users = response.totalUsers ?? 0\n"))
}

func TestMetricFallbackLiteralPrefiltersKeepOperatorAlternatives(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	assert.Equal(t, []string{"src/lib/metrics.ts:1", "src/lib/metrics.ts:2"}, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", `const visits = stats?.visitCount || '0'
const total = report ? report.totalAmount : 0
const nearby = report.totalAmount + 1
`))
}

func TestMetricFallbackZeroTernary(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	assert.Equal(t, []string{"src/lib/metrics.ts:2", "src/lib/metrics.ts:3", "src/lib/metrics.ts:4"}, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", `export function metrics(report: Report, coverage: Coverage, a?: A, items: Item[], response: Response) {
  const alertCount = report ? report.alertCount : 0
  const wallet = coverage ? coverage.chainCount : '0'
  const failed = a?.b ? a.b.failedCount : "0"
  const length = items.length ? items.length : 0
  const unavailable = report ? report.alertCount : '—'
  const missing = report ? report.alertCount : undefined
  const unrelated = response ? report.failedCount : 0
  const compared = (report ? report.alertCount : 0) > 0
  return { alertCount, wallet, failed, length, unavailable, missing, unrelated, compared }
}
`))
}

func TestMetricFallbackZeroAfterParser(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	assert.Equal(t, []string{"src/lib/metrics.ts:2", "src/lib/metrics.ts:3", "src/lib/metrics.ts:4"}, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", `export function metrics(inv: Inv, form: Form, row: Row, a: A) {
  const share = (num(inv.sharePct) ?? 0).toFixed(0)
  const optional = parseOptional(form.sharePct) ?? '0'
  const success = Number(row.successRate) || 0
  const max = Math.max(a.totalCount, 0)
  const multi = parseMetric(row.successRate, row.totalCount) ?? 0
  const compared = Number(row.successRate) || 0 > 0
  return { share, optional, success, max, multi, compared }
}
`))
}

func TestMetricFallbackZeroComparisonAnywhere(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/components/Flows.tsx", `const rendered = [
  { label: 'flows', value: (row.unverifiedFlowCount ?? 0) > 0 ? t('x', { count: row.unverifiedFlowCount }) : '—' },
  {(row.unverifiedFlowCount ?? 0) > 0 && <div>…</div>}
]
const shown = (s?.openCount || 0) >= 1
`))
	assert.Equal(t, []string{"src/components/Flows.tsx:2"}, patterntest.LinesOf(t, rule, "src/components/Flows.tsx", `const rendered = [
  { label: 'flows', value: (row.unverifiedFlowCount ?? 0) > 0 ? t('x', { count: row.unverifiedFlowCount ?? 0 }) : '—' },
]
`))
}

// The zero a step is added to is where a count begins, and the zero of an
// accumulator is where its sum begins: neither shows a missing value.
func TestMetricFallbackZeroStartsCount(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	for _, line := range []string{
		"const percent = (job.percent ?? 0) + 10",
		"const percent = ((job.percent ?? 0)) + 0.5",
		"const percent = Math.min(100, (job.percent || 0) + 1_000)",
		"const attempt = (job ? job.retryCount : 0) + 1",
		"const attempt = (Number(job.retryCount) || 0) + 1",
		"return (job.percent ?? 0) + 10",
		"return 10 + (job.percent ?? 0)",
		"const percent = Math.min(100, 1_000 + (job.percent || 0))",
		"totals.sum = value + (totals.sum ?? 0)",
		"totals.sum = item.price + (totals?.sum ?? 0)",
		"const percent = (job.percent ?? 0) + 10\nconst next = 1",
		"const percent = (job.percent ?? 0)\n  + 10\n",
		"return (job.percent ?? 0) > 0",
		"const busy = limit > (job.percent ?? 0)",
		"const busy = limit >= (job.percent ?? 0)",
		"totals.sum = (totals.sum ?? 0) + value",
		"totals.sum = (totals?.sum ?? 0) + value * 2",
		"if (value) totals.sum = (totals.sum ?? 0) + value",
		"totals.sum = (Number(totals.sum) || 0) + value",
		"this.state.byDay[key].total.sum = (this.state.byDay[key].total.sum ?? 0) + value",
		"days['a'].all.sum = (days['a'].all.sum ?? 0) + value",
		"totals.sum =\n  (totals.sum ?? 0) + value",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/lib/progress.ts", line+"\n"), line)
	}
	for _, line := range []string{
		"const rate = stats.rate ?? 0",
		"const [rate] = useState<number>(stats.rate ?? 0)",
		"const percent = (t.percent ?? 0) + bonus",
		"const percent = bonus + (t.percent ?? 0)",
		"const percent = 0 + (t.percent ?? 0)",
		"const percent = bonus * 10 + (t.percent ?? 0)",
		"const percent = 10 + (t.percent ?? 0) * bonus",
		"const percent = 10 + (t.percent ?? 0) + bonus",
		"totals.sum = value + (t.percent ?? 0)",
		"totals.sum = 'Total: ' + (totals.sum ?? 0)",
		"const percent = (t.percent ?? 0) + 0",
		"const percent = (t.percent ?? 0) + 10 + bonus",
		"const percent = (t.percent ?? 0) + 10 * bonus",
		"const percent = bonus + 10 + (t.percent ?? 0)",
		"const percent = bonus + (t.percent ?? 0) + 10",
		"const percent = (t.percent ?? 0) * 10",
		"const percent = (t.percent ?? 0) - 10",
		"const label = (t.percent ?? 0) + '10'",
		"const percent = (t.percent ?? 0) + 10\n  + bonus",
		"const percent = (t.percent ?? 0) + 10\n  * bonus",
		"stats.rate = (stats.rate ?? 0) + '%'",
		"stats.rate = (stats.rate ?? 0) + `%`",
		"stats.rate = (stats.rate ?? 0) + 0",
		"stats.rate = 'Rate ' + (stats.rate ?? 0)",
		"stats.rate = value + (stats.rate ?? 0) * 3",
		"const text = format?.(t.percent ?? 0) + 10",
		"const text = ц(t.percent ?? 0) + 10",
		"const percent = t.percent ?? 0 + 10",
		"const text = format(t.percent ?? 0) + 10",
		"totals.sum = (order.sum ?? 0) + value",
		"all.totals.sum = (totals.sum ?? 0) + value",
		"totals.sum = (totals.sum ?? 0) * value",
		"totals.sum = (totals.sum ?? 0)",
		"totals.sum = format(value + (totals.sum ?? 0))",
		"totals.sum += (totals.sum ?? 0) + value",
		"totals.sum = totals.sum + (item.sum ?? 0)",
		"totals.sum = (totals.sum ?? 0) + (item.sum ?? 0)",
		"days['a'].all.sum = (days['b'].all.sum ?? 0) + value",
	} {
		assert.Equal(t, []string{"src/lib/report.ts:1"}, patterntest.LinesOf(t, rule, "src/lib/report.ts", line+"\n"), line)
	}
}

func TestMetricFallbackZeroNegatives(t *testing.T) {
	rule := NewMissingAmountCoercedToZeroRule()
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", `export function metrics(stats: Stats, value: number, response: Response) {
  const count = value ?? 0
  const length = response.items?.length ?? 0
  if ((response?.depositCount ?? 0) > 0) return count
  const label = (response?.conversionRate ?? 0) > 0 ? 'active' : 'none'
  return stats.count
}
`))
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/lib/metrics.test.ts", "const count = stats.depositCount ?? 0\n"))
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/lib/generated/metrics.ts", "const count = stats.depositCount ?? 0\n"))
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/lib/metrics.ts", "// Code generated by fixture. DO NOT EDIT.\nconst count = stats.depositCount ?? 0\n"))
}
