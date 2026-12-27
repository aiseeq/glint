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
		"inside a function":      {"export function outer() {\n  " + day + "  return viewDay\n}\n", "", 0},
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
	const found = "Function poolLabel ends with the body of function planLabel of library"
	checkShapeCases(t, map[string]shapeCase{
		"over a constant":      {view(cut + "  return rest || primary\n"), found, 4},
		"with semicolons":      {view(strings.Replace(cut, "\n", ";\n", 1) + "  return rest || primary;\n"), found, 4},
		"another value":        {view(cut + "  return rest || plan\n"), "", 0},
		"another expression":   {view(strings.Replace(cut, "\\s*", "", 1) + "  return rest || primary\n"), "", 0},
		"something in between": {view(cut + "  count(rest)\n  return rest || primary\n"), "", 0},
		"a variable":           {view(strings.Replace(cut, "const", "let", 1) + "  return rest || primary\n"), "", 0},
		"the names reversed":   {view(cut + "  return primary || rest\n"), "", 0},
		"suppressed":           {view(strings.Replace(cut, "\n", " //nolint:duplicate-func-of-library -- glint#1\n", 1) + "  return rest || primary\n"), "", 0},
	})
}
