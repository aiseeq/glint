package duplication

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const shapeLibraryTS = "export function payoutDay(when: Date): string {\n" +
	"  const year = when.getFullYear()\n" +
	"  const month = String(when.getMonth() + 1).padStart(2, '0')\n" +
	"  const day = String(when.getDate()).padStart(2, '0')\n" +
	"  return `${year}-${month}-${day}`\n" +
	"}\n\n" +
	"export function planLabel(name: string): string {\n" +
	"  const bare = name.replace(/^\\[[^\\]]+\\]\\s*/, '').trim()\n" +
	"  return bare || name\n" +
	"}\n\n" +
	"export function pairKey(first: string, second: string): string {\n" +
	"  const a = second.trim().toLowerCase()\n" +
	"  const b = first.trim().toLowerCase()\n" +
	"  return `${b}-${a}`\n" +
	"}\n\n" +
	"export function firstKey(first: string, second: string): string {\n" +
	"  const a = first.trim().toUpperCase()\n" +
	"  const b = second.trim().toUpperCase()\n" +
	"  return `${a}-x-y`\n" +
	"}\n\n" +
	"export function doubled(a: number, b: number): string {\n" +
	"  const sum = a + b\n" +
	"  return (sum * 2).toFixed(2).padStart(9, ' ')\n" +
	"}\n\n" +
	"export function isoDay(when: Date): string {\n" +
	"  const text = when.toISOString()\n" +
	"  return text.slice(0, 10).trim()\n" +
	"}\n\n" +
	"export function slugOf(text: string): string {\n" +
	"  const low = text.trim().toLowerCase()\n" +
	"  return low.replace(/\\s+/g, '-')\n" +
	"}\n\n" +
	"export function firstOf(text: string): string {\n" +
	"  const low = text?.trim()\n" +
	"  return low.toLowerCase().replace(/\\s+/g, '-')\n" +
	"}\n\n" +
	"export function inMoney(text: string): string {\n" +
	"  const low = text.trim().toLowerCase()\n" +
	"  return `${low.replace(/\\s+/g, '-').slice(0, 40)} is \\${text}`\n" +
	"}\n\n" +
	"export function shortHash(hash: string): string {\n" +
	"  const head = 'tx-'\n" +
	"  return head + hash.slice(0, 6) + '...' + hash.slice(-4)\n" +
	"}\n\n" +
	"export const inBrackets = (a: string, b: string, c: string): string => a.concat(`(${b}`) + c.trim().toLowerCase().padEnd(4, '-')\n\n" +
	"export const eitherLow = (a: string, b: string): string => a.trim().toLowerCase() || b.trim().toLowerCase().padEnd(4, '-')\n\n" +
	"export function lastWord(text: string): string {\n" +
	"  const at = text.trim()\n" +
	"  return at || text\n" +
	"}\n\n" +
	"export function cutTo(text: string, most: number): string {\n" +
	"  const line = text.replace(/\\s+/g, ' ').trim()\n" +
	"  return line.toLowerCase() || text\n" +
	"}\n"

type shapeCase struct {
	source, message string
	line            int
}

func checkShapeCases(t *testing.T, cases map[string]shapeCase) {
	t.Helper()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			violations := tsLibraryFilesFindings(t, map[string]string{
				"lib.go":       "package lib\n",
				"ts/plan.ts":   shapeLibraryTS,
				"package.json": `{"name": "@owner/lib"}`,
			}, "src/view.ts", ".", tc.source)
			if tc.message == "" {
				assert.Empty(t, violations)
				return
			}
			require.Len(t, violations, 1)
			assert.Contains(t, violations[0].Message, tc.message)
			assert.Equal(t, tc.line, violations[0].Line)
		})
	}
}

// A function that writes the parts in the text it returns is a copy of one
// that names them first.
func TestTSCopyWithoutConstants(t *testing.T) {
	const day = "const viewDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`\n"
	const found = "Function viewDay duplicates function payoutDay of library"
	checkShapeCases(t, map[string]shapeCase{
		"one expression":         {day, found, 1},
		"followed by a function": {"\n" + day + "export function other(): number { return 1 }\n", found, 2},
		"a block":                {"function viewDay(d: Date): string {\n  return " + strings.TrimPrefix(day, "const viewDay = (d: Date) => ") + "}\n", found, 1},
		"one constant left":      {"function viewDay(d: Date) {\n  const y = d.getFullYear()\n  return " + strings.Replace(strings.TrimPrefix(day, "const viewDay = (d: Date) => "), "d.getFullYear()", "y", 1) + "}\n", found, 1},
		"in UTC":                 {strings.ReplaceAll(day, "d.get", "d.getUTC"), "", 0},
		"another separator":      {strings.ReplaceAll(day, "}-$", "}/$"), "", 0},
		"month not moved":        {strings.Replace(day, " + 1", "", 1), "", 0},
		"another type":           {strings.Replace(day, "d: Date", "d: Moment", 1), "", 0},
		"String passed on":       {day + "export const names = (list: number[]) => list.map(String)\n", found, 1},
		"String declared":        {day + "const String = (n: number) => n\n", "", 0},
		"String of its own":      {"import { String } from './text'\n" + day, "", 0},
		"String an enum":         {day + "enum String { A }\n", "", 0},
		"String of a pattern":    {"const { String } = helpers\n" + day, "", 0},
		"String a namespace":     {day + "namespace String { export const a = 1 }\n", "", 0},
		"read in another order":  {"export const key = (a: string, b: string) => `${a.trim().toLowerCase()}-${b.trim().toLowerCase()}`\n", "", 0},
		"a constant not read":    {"export const key = (a: string, b: string) => `${a.trim().toUpperCase()}-x-y`\n", "", 0},
		"a chain in its place":   {"export const slug = (s: string) => s.trim().toLowerCase().replace(/\\s+/g, '-')\n", "function slugOf of library", 1},
		"a sum of its own chain": {"export const slug = (s: string) => s.trim() + s.toLowerCase().replace(/\\s+/g, '-')\n", "", 0},
		"nothing without a name": {"export const first = (s: string) => s?.trim().toLowerCase().replace(/\\s+/g, '-')\n", "", 0},
		"the sum in its place":   {"export const twice = (a: number, b: number) => ((a + b) * 2).toFixed(2).padStart(9, ' ')\n", "function doubled of library", 1},
		"another sum":            {"export const twice = (a: number, b: number) => (a + b * 2).toFixed(2).padStart(9, ' ')\n", "", 0},
		"a name in the text":     {"export const money = (line: string) => `${line.trim().toLowerCase().replace(/\\s+/g, '-').slice(0, 40)} is \\${line}`\n", "", 0},
		"a day of an ISO text":   {"export const dayOf = (at: Date) => at.toISOString().slice(0, 10).trim()\n", "", 0},
		"inside a function":      {"export function outer() {\n  " + day + "  return viewDay\n}\n", "", 0},
		"a text in its place":    {"export const short = (id: string) => 'tx-' + id.slice(0, 6) + '...' + id.slice(-4)\n", "function shortHash of library", 1},
		"a bracket in the text":  {"export function lowered(a: string, b: string, c: string): string {\n  const s = a.concat(`(${b}`) + c\n  return s.trim().toLowerCase().padEnd(4, '-')\n}\n", "", 0},
		"after the brackets":     {"export function lowered(a: string, b: string): string {\n  const s = a.trim().toLowerCase() || b\n  return s.trim().toLowerCase().padEnd(4, '-')\n}\n", "", 0},
		"constant read late":     {"function viewDay(d: Date) {\n  const y = d.getFullYear()\n  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${y}`\n}\n", "", 0},
	})
}

// A function that ends with the body of a library function over a value of its
// own is to call it.
func TestTSCopyAtTheEnd(t *testing.T) {
	view := func(tail string) string {
		return "export const poolLabel = (t: Translate, plan?: Plan): string => {\n  if (!plan) return t('plan.none')\n  const primary = mainLabel(t, plan)\n" + tail + "}\n"
	}
	const cut = "  const rest = primary.replace(/^\\[[^\\]]+\\]\\s*/, '').trim()\n"
	const dayTail = "  const year = at.getFullYear()\n  const month = String(at.getMonth() + 1).padStart(2, '0')\n  const day = String(at.getDate()).padStart(2, '0')\n  return `${year}-${month}-${day}`\n}\n"
	const found = "Function poolLabel ends with the body of function planLabel of library"
	checkShapeCases(t, map[string]shapeCase{
		"over a constant":          {view(cut + "  return rest || primary\n"), found, 4},
		"with semicolons":          {view(strings.Replace(cut, "\n", ";\n", 1) + "  return rest || primary;\n"), found, 4},
		"another value":            {view(cut + "  return rest || plan\n"), "", 0},
		"another expression":       {view(strings.Replace(cut, "\\s*", "", 1) + "  return rest || primary\n"), "", 0},
		"something in between":     {view(cut + "  count(rest)\n  return rest || primary\n"), "", 0},
		"a variable":               {view(strings.Replace(cut, "const", "let", 1) + "  return rest || primary\n"), "", 0},
		"the names reversed":       {view(cut + "  return primary || rest\n"), "", 0},
		"String of its own":        {"const String = (n: number) => `${n}`\nexport function dayOf(deal: Deal): string {\n  const at = closed(deal)\n" + dayTail, "", 0},
		"String of the language":   {"export function dayOf(deal: Deal): string {\n  const at = closed(deal)\n" + dayTail, "Function dayOf ends with the body of function payoutDay of library", 3},
		"Date of its own":          {"import { Date } from './calendar'\nexport function dayOf(deal: Deal): string {\n  const at = closed(deal)\n" + dayTail, "", 0},
		"Date of its own type":     {"type Date = { getFullYear(): number }\nexport function dayOf(deal: Deal): string {\n  const at = closed(deal)\n" + dayTail, "", 0},
		"Date only read":           {"const days = new Map<string, Date>()\nconst last = raw as Date\n" + view(cut+"  return rest || primary\n"), found, 6},
		"short":                    {view("  const rest = primary.trim()\n  return rest || primary\n"), "", 0},
		"no value for a parameter": {view("  const rest = primary.replace(/\\s+/g, ' ').trim()\n  return rest.toLowerCase() || primary\n"), "", 0},
		"suppressed":               {view(strings.Replace(cut, "\n", " //nolint:duplicate-func-of-library -- glint#1\n", 1) + "  return rest || primary\n"), "", 0},
	})
}
