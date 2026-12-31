package frontendrules

import (
	"path/filepath"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const totalsRow = "interface Row { total: number; share?: number | null; name: string; ownerId: number; spent: Decimal }\n"

// A total of 0 is data, and the table shows it as a dash.
func TestFalsyFallbackHidesZero(t *testing.T) {
	rule := namedRule(t, "falsy-fallback-hides-zero")
	for _, code := range []string{
		"const num = (x?: number) => (x ? x.toLocaleString() : '—')",
		"cells.push(row.total || '—')",
		"return <td>{row.total || '-'}</td>",
		"return <td>{row.share ? `${row.share}%` : \"N/A\"}</td>",
		"const show = (totalTime: number) => totalTime ? totalTime.toFixed(0) : '—'",
		"const show = (elapsed: number) => elapsed ? formatDuration(elapsed) : '—'",
		"const show = (ordersPerDay: number) => ordersPerDay || '—'",
		"const show = (total: number, done: number) => total ? progress(total, done) : '—'",
		"function show(a: number, b: number) { if (!a && b) { return '' } return a || '—' }",
		"const show = (exitCode: number | null) => exitCode || '—'",
		"const show = (elapsed: number) => elapsed ? formatTime(elapsed) : '—'",
		"const show = (elapsed: number) => elapsed ? <Time value={elapsed} /> : '—'",
		"const show = (comments: number) => comments ? pluralize(comments, 'comment') : '—'",
		"const show = (items: number) => items ? pluralize(items, 'address') : '—'",
		"const show = (score: number) => score ? <CandidateScore value={score} /> : '—'",
		"const show = (responseTime: number) => responseTime ? formatTime(responseTime) : '—'",
		"cells.push(row.total ? nf.format(row.total) : '—')",
		"cells.push(row.total ? format(row.total, '0,0.00') : '—')",
		"cells.push(row.share ? showPrice(row.share, 'RUB') : '—')",
		"cells.push(row.share ? <Money value={row.share} /> : '—')",
		"const text = row.total\n  ? format(row.total)\n  : '–'",
	} {
		assert.Equal(t, []string{"src/table.tsx:2"}, patterntest.LinesOf(t, rule, "src/table.tsx", totalsRow+code+"\n"), code)
	}
	shown := "\nconst text = rate ? rate.toFixed(2) : '—'\n"
	assert.Equal(t, []string{"src/table.tsx:2"}, patterntest.LinesOf(t, rule, "src/table.tsx", shown), "only a number has toFixed here")
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/table.tsx", "import Decimal from 'decimal.js'"+shown), "a decimal object is truthy at zero")
}

func TestFalsyFallbackHidesZero_MissingOnly(t *testing.T) {
	rule := namedRule(t, "falsy-fallback-hides-zero")
	for _, code := range []string{
		"const num = (x?: number | null) => (x == null ? '—' : x.toLocaleString())",
		"cells.push(row.total ?? '—')",
		"cells.push(row.name || '—')",
		"cells.push(row.unknown || '—')",
		"cells.push(row.ownerId || '—')",
		"cells.push(row.total || 'free')",
		"cells.push(row.total > row.share ? row.share.toFixed(1) : '—')",
		"cells.push(row.total ? 'paid' : '—')",
		"cells.push(row.spent ? row.spent.toFixed(2) : '—')",
		"function show(row: Row) { if (row.total === 0) return '0'; return row.total || '—' }",
		"function show(row: Row) { if (!row.total) { return zero }\n return row.total ? row.total.toFixed(2) : '—' }",
		"// row.total || '—'",
		"cells.push(row.total ? (row.share / row.total).toFixed(2) : '—')",
		"cells.push(row.total ? new Date(row.total).toISOString() : '—')",
		"const show = (lastRun: number | null) => lastRun ? formatAgo(lastRun) : '—'",
		"const show = (lastSync: number | null) => lastSync ? dayjs(lastSync).fromNow() : '—'",
		"const show = (lastRun: number) => lastRun ? format(lastRun, 'dd.MM.yyyy') : '—'",
		"const show = (lastRun: number) => lastRun ? format(lastRun, 'P') : '—'",
		"const show = (lastRun: number) => lastRun ? new Intl.DateTimeFormat('ru').format(lastRun) : '—'",
		"const show = (lastRun: number) => lastRun ? format(lastRun, \"dd.MM 'в' HH:mm\") : '—'",
		"const show = (lastRun: number) => lastRun ? dtf.format(lastRun) : '—'",
		"const show = (accountCreated: number) => accountCreated ? formatDate(accountCreated) : '—'",
		"const show = (lastRun: number) => lastRun ? dateFmt.format(lastRun) : '—'",
		"const show = (lastRun: number) => lastRun ? <TimeAgo date={lastRun} /> : '—'",
		"const show = (lastRun: number) => lastRun ? <Relative short date={lastRun} /> : '—'",
		"const show = (lastRun: number) => lastRun ? formatDistance(lastRun, Date.now()) : '—'",
		"const show = (total: number, done: number) => total ? percent(done, total) : '—'",
		"const show = (code: number, statusCode: number) => [code || '—', statusCode || '—']",
		"function show(a: number, b: number) { if (!b || !a) return null\n return a ? a.toFixed(1) : '—' }",
		"const show = (startTime: number, lastSeen: number) => [startTime ? startTime.toFixed(0) : '—', lastSeen || '—']",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/table.tsx", totalsRow+code+"\n"), code)
	}
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/table.test.tsx", totalsRow+"cells.push(row.total || '—')\n"))
}

func importedTypeFindings(t *testing.T, types, code string) []string {
	t.Helper()
	root := t.TempDir()
	patterntest.WriteFiles(t, root, map[string]string{"package.json": "{}", "src/kit/index.ts": "export * from '../types'\n", "src/kit/named.ts": "export type { Row as Line } from '../types'\n", "src/types.ts": types, "src/table.tsx": code})
	ctx, err := core.NewFileContextChecked(filepath.Join(root, "src/table.tsx"), root, []byte(code), core.DefaultConfig())
	require.NoError(t, err)
	return patterntest.FoundLines(namedRule(t, "falsy-fallback-hides-zero").AnalyzeFile(ctx))
}

// The row and its total are described in another file.
func TestFalsyFallbackHidesZero_ImportedType(t *testing.T) {
	types := "export interface Row {\n  name: string\n  total: number\n  meta: { name: number; size: number }\n  spent?: number | null\n}\nexport type Other = { total: string }\n"
	for _, code := range []string{
		"import { Row } from './types'\nconst show = (row: Row) => row.total || '—'\n",
		"import type { Other, Row as Line } from './types'\nconst show = (row: Line) => row.spent || '—'\n",
		"import { type Row } from '@/types'\nconst show = ({ row }: { row: Row }) => (row.total ? row.total.toLocaleString() : '—')\n",
		"import { Row } from './types'\nconst show = (rows: Row[]) => rows.map((row) => row.total || '—')\n",
		"import { Row } from './types'\nconst Cell = ({ row }: Props) => <td>{row.total || '—'}</td>\ninterface Props { row: Row }\n",
		"import { Row } from './types'\nconst Table = ({ rows, onPick: pick }: Props) => rows.map((row) => <td>{row.total ? row.total.toLocaleString() : '—'}</td>)\ntype Props = { rows: Row[]; onPick: () => void }\n",
		"import { Row } from './types'\nconst Table = ({ rows }: { rows: Array<Row> }) => rows.map((row) => row.total || '—')\n",
		"import { Row } from './types'\nfunction Table() { const [rows, setRows] = useState<Row[]>([]); const drop = (id) => setRows((rows) => rows.filter((r) => r.id !== id)); return rows.map((row) => row.total || '—') }\n",
		"import { Row } from './types'\nfunction Table() { const [rows, setRows] = useState<Row[]>([]); load().then((rows) => { setRows(rows) }); setRows(rows => [...rows, add]); return rows.map((row) => row.total || '—') }\n",
		"import { Row } from './kit'\nconst show = (row: Row) => row.total || '—'\n",
		"import { Line } from './kit/named'\nconst show = (row: Line) => row.total || '—'\n",
		"import { Row } from './types'\nfunction Table() { const [rows, setRows] = useState<Row[]>([]); return rows.map((row) => row.total || '—') }\n",
		"import { Row } from './types'\nfunction print(rows: Row[]) { for (const row of rows) { log(row.total || '—') } }\n",
		"import { Row } from './types'\nconst Cell = ({ total }: Row) => <td>{total || '—'}</td>\n",
	} {
		assert.Equal(t, []string{"src/table.tsx:2"}, importedTypeFindings(t, types, code), code)
	}
	assert.Equal(t, []string{"src/table.tsx:2"}, importedTypeFindings(t, "export type Row = { total: number }\n", "import { Row } from './types'\nconst show = (row: Row) => row.total || '—'\n"))
	for _, code := range []string{
		"import { Other } from './types'\nconst show = (row: Other) => row.total || '—'\n",
		"import { Row } from './types'\nconst show = (row: Row) => row.name || '—'\n",
		"import { Row } from './types'\nconst show = (row: Row) => row.size || '—'\n",
		"import { Row } from './types'\nconst show = (row: Row) => row.total ?? '—'\n",
		"import { Row } from './types'\nexport const Line = ({ row }: { row: Row }) => <td>{row.total.toFixed(2)}</td>\nexport function Invoices() {\n  const { data: invoices } = useInvoices()\n  return invoices.map((row) => <td>{row.total || '—'}</td>)\n}\n",
		"import { Row } from './types'\nfunction Table(rows: Row[]) { log(rows.map((row) => row.name)); const { row } = useCell(); return row.total || '—' }\n",
		"import { Row } from './types'\nconst columns = (first: Row, row: Row) => [{ cell: ({ row }) => row.total || '—' }]\n",
		"import { Row } from './types'\nconst Cell = ({ total }: Row) => <List cell={({ total }) => <td>{total || '—'}</td>} />\n",
		"import { Row } from './types'\nconst Cell = ({ row }: Props) => <td>{row.total || '—'}</td>\ninterface Props { row: Line }\n",
		"import { Row } from './types'\nfunction Table({ row, views }: { row: Row; views: View[] }) {\n  return <table>{views.map((row) =>\n    <tr>\n      <td>{row.total || '—'}</td>\n    </tr>\n  )}{row.id}</table>\n}\n",
		"import { Row } from './types'\nconst list = (rows: Row[]) => rows.map((rows) => rows.map((row) => row.total || '—'))\n",
		"import { Row } from './types'\nfunction Table(rows: Row[]) { const row = useRow(); return row.total || '—' }\n",
		"import { Row } from './absent'\nconst show = (row: Row) => row.total || '—'\n",
		"import { Row } from 'table-kit'\nconst show = (row: Row) => row.total || '—'\n",
		"import { Row } from './types'\nconst show = (row: Row, other) => other.total || '—'\n",
	} {
		assert.Empty(t, importedTypeFindings(t, types, code), code)
	}
}

// The row of a cell written over several lines, with text around it.
func TestFalsyFallbackHidesZero_LongRow(t *testing.T) {
	code := "import { Row } from './types'\nfunction Table({ rows }: { rows: Row[] }) {\n  return <table>{rows.map(row => <tr key={row.id}>\n      <td>&nbsp;1) {row.name}</td> <td>{row.total || '—'}</td>\n    </tr>)}</table>\n}\n"
	assert.Equal(t, []string{"src/table.tsx:4"}, importedTypeFindings(t, "export interface Row { name: string; total: number }\n", code))
}

// The type of a row that may be absent, of a list nobody changes, and of a list
// filtered or sorted before it is shown.
func TestFalsyFallbackHidesZero_TypeOfRow(t *testing.T) {
	types := "export interface Row { name: string; open: boolean; total: number }\n"
	for _, code := range []string{
		"const show = (row: Row | null) => row?.total || '—'\n",
		"const show = (row: undefined | Row) => row?.total || '—'\n",
		"function Card() { const [row, setRow] = useState<Row | null>(null); return <b>{row?.total || '—'}</b> }\n",
		"const Card = ({ row }: Props) => <b>{row?.total || '—'}</b>\ninterface Props { row: Row | null }\n",
		"const show = (rows: readonly Row[]) => rows.map((row) => row.total || '—')\n",
		"const show = (rows: Row[] | undefined) => rows?.map((row) => row.total || '—')\n",
		"const Table = ({ rows, onSelect }: { rows: Row[]; onSelect: (r: Row | null) => void }) => rows.map((row) => <li onClick={() => onSelect(row.open ? row : null)}>{row.total || '—'}</li>)\n",
		"const Table = ({ rows, ready }: { rows: Row[]; ready: boolean }) => { log(ready ? rows : undefined); return rows.map((row) => row.total || '—') }\n",
		"const show = (rows: Row[]) => [...rows].sort((a, b) => a.total - b.total).map((row) => row.total || '—')\n",
		"const show = (rows: Row[]) => rows.filter((row) => row.open).map((row) => row.total || '—')\n",
		"const show = (rows: Row[]) => rows.slice(0, 5).sort((a, b) => a.total - b.total).map((row) => row.total || '—')\n",
	} {
		assert.Equal(t, []string{"src/table.tsx:2"}, importedTypeFindings(t, types, "import { Row } from './types'\n"+code), code)
	}
	for _, code := range []string{
		"const show = (row: Row | Draft) => row.total || '—'\n",
		"const show = (row: Row | null) => row?.name || '—'\n",
		"const show = (rows: Row[]) => rows.map(toView).map((row) => row.total || '—')\n",
		"const show = (rows: Row[]) => group(rows).filter((row) => row.open).map((row) => row.total || '—')\n",
		"function Card({ rows }: { rows: Row[] }) { log(rows.map((row) => row.name)); const [row] = useOrders(); return row.total || '—' }\n",
		"function Card({ rows }: { rows: Row[] }) { log(rows.map((row) => row.name)); const [row] = useState<Order | null>(null); return row?.total || '—' }\n",
		"function Card({ rows, byDay }: { rows: Row[]; byDay: Days }) { log(rows); return [...byDay].map(([day, rows]) => rows.map((row) => row.total || '—')) }\n",
	} {
		assert.Empty(t, importedTypeFindings(t, types, "import { Row } from './types'\n"+code), code)
	}
}
