package frontendrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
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
		"const show = (startTime: number, lastSeen: number) => [startTime ? startTime.toFixed(0) : '—', lastSeen || '—']",
	} {
		assert.Empty(t, patterntest.LinesOf(t, rule, "src/table.tsx", totalsRow+code+"\n"), code)
	}
	assert.Empty(t, patterntest.LinesOf(t, rule, "src/table.test.tsx", totalsRow+"cells.push(row.total || '—')\n"))
}
