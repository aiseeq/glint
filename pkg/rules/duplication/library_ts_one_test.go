package duplication

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

const oneReturnDay = "export function payoutDay(when: Date): string {\n  return when.toISOString().slice(0, 10)\n}\n"

const oneReturnDayCopy = "function tidyDay(d: Date): string {\n  return d.toISOString().slice(0, 10)\n}\n"

const oneReturnShare = "export function feeShare(part: number, whole: number): number {\n  return ((part / whole) * 100 - 1).valueOf()\n}\n"

const oneReturnShareCopy = "function tidyShare(a: number, b: number): number {\n  return ((a / b) * 100 - 1).valueOf()\n}\n"

// oneReturnKeys are the keys of the functions of a file.
func oneReturnKeys(source string) []string {
	src := parseTSSource(strings.Split(source, "\n"))
	var keys []string
	for _, f := range src.funcs {
		if key := src.oneReturnKey(f); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

func dayCopyOf(body string) string {
	return strings.Replace(oneReturnDayCopy, "d.toISOString().slice(0, 10)", body, 1)
}

// Functions that return an expression, copies and not.
func TestTSOneReturnKey(t *testing.T) {
	const arrow = "(d: Date): string => {\n  return d.toISOString().slice(0, 10)\n}\n"
	const pick = "function pick(list: any, at: number): unknown {\n  return list?.at(at) ?? list?.[0] ?? null\n}\n"
	for name, tc := range map[string]struct {
		a, b string
		same bool
	}{
		"other names":                {oneReturnDay, oneReturnDayCopy, true},
		"a semicolon":                {oneReturnDay, dayCopyOf("d.toISOString().slice(0, 10);"), true},
		"an arrow function":          {oneReturnDay, "export const tidyDay = " + arrow, true},
		"over two lines":             {oneReturnDay, dayCopyOf("d\n    .toISOString()\n    .slice(0, 10)"), true},
		"two parameters":             {oneReturnShare, oneReturnShareCopy, true},
		"no result type":             {strings.Replace(oneReturnDay, ": string", "", 1), strings.Replace(oneReturnDayCopy, ": string", "", 1), true},
		"an optional parameter kept": {strings.Replace(oneReturnDay, "when:", "when?:", 1), strings.Replace(oneReturnDayCopy, "d:", "d?:", 1), true},
		"a property as a parameter":  {pick, strings.NewReplacer("list: any", "l: any", "at: number", "i: number", "list?.", "l?.", "(at)", "(i)").Replace(pick), true},
		"a list":                     {pick, strings.ReplaceAll(pick, "any", "string[] | null"), false},
		"a property of the name":     {oneReturnDay, oneReturnDayCopy + "box.tidyDay = tidyDay\n", true},
		"an optional property":       {oneReturnDay, "const hits = box?.tidyDay.hits\n" + oneReturnDayCopy, true},
		"a class Date, not read":     {pick, "class Date {}\n" + pick, true},
		"a string":                   {dayCopyOf("d.toISOString().slice(0, 'EUR')"), dayCopyOf("d.toISOString().slice(0, 'EUR')"), true},
		"a Date in use": {oneReturnDay, "import type { Dates } from './x'\ninterface Span extends Date {\n  from: Date\n}\ntype Pair = { to: Date } | Date\ntype P2 = Array<Date> & Date\ntype P3 = Date\nconst label = 'Date of import'\n" +
			"const now = new Date\nconst all = [Date(), Date.now()]\nconst f = (p: { from: Date }): Date => new Date(Date.now())\nif (x instanceof Date && typeof Date) { f(Date) }\nconst g = () => Date\n" + oneReturnDayCopy, true},
		"CRLF": {oneReturnDay, strings.ReplaceAll(oneReturnDayCopy, "\n", "\r\n"), true},

		"another method":               {oneReturnDay, dayCopyOf("d.toJSON().slice(0, 10)"), false},
		"another case":                 {oneReturnDay, dayCopyOf("d.toISOString().Slice(0, 10)"), false},
		"another constant":             {oneReturnDay, dayCopyOf("d.toISOString().slice(0, 16)"), false},
		"another string":               {dayCopyOf("d.toISOString().slice(0, 'EUR')"), dayCopyOf("d.toISOString().slice(0, 'USD')"), false},
		"another last token":           {oneReturnShare, strings.Replace(oneReturnShareCopy, "- 1).valueOf()", "- 1).valueOf() - 1", 1), false},
		"another last constant":        {dayCopyOf("d.toISOString().length * 10 - 1"), dayCopyOf("d.toISOString().length * 10 - 2"), false},
		"a sign more":                  {oneReturnDay, dayCopyOf("d.toISOString().slice(0, -10)"), false},
		"parameters swapped":           {oneReturnShare, strings.Replace(oneReturnShareCopy, "(a / b)", "(b / a)", 1), false},
		"parameters in other places":   {oneReturnShare, strings.Replace(oneReturnShareCopy, "a: number, b: number", "b: number, a: number", 1), false},
		"one parameter more":           {oneReturnShare, strings.Replace(oneReturnShareCopy, "b: number)", "b: number, c: number)", 1), false},
		"a parameter for the result":   {oneReturnShare, strings.Replace(oneReturnShareCopy, "(a: number, b: number): number", "(a: number, b: number, c: number)", 1), false},
		"a result or a list":           {"function f(a: any): any[] {\n  return + a || [7].concat(a, a)\n}\n", "function f(a: any): any {\n  return [] + a || [7].concat(a, a)\n}\n", false},
		"a type of two":                {"function f(a: any | any) {\n  return [a, 1, 2, 3, 4, 5, a]\n}\n", "function f(a: any, b: | any) {\n  return [a, 1, 2, 3, 4, 5, a]\n}\n", false},
		"another type":                 {oneReturnDay, strings.Replace(oneReturnDayCopy, "d: Date", "d: any", 1), false},
		"another result type":          {oneReturnDay, strings.Replace(oneReturnDayCopy, ": string", ": unknown", 1), false},
		"an optional parameter":        {oneReturnDay, strings.Replace(oneReturnDayCopy, "d: Date", "d?: Date", 1), false},
		"async":                        {oneReturnDay, "async " + oneReturnDayCopy, false},
		"an async arrow function":      {oneReturnDay, "const tidyDay = async " + arrow, false},
		"a generator":                  {oneReturnDay, strings.Replace(oneReturnDayCopy, "function tidyDay", "function* tidyDay", 1), false},
		"a method":                     {oneReturnDay, "class Book {\n  tidyDay(d: Date): string {\n    return d.toISOString().slice(0, 10)\n  }\n}\n", false},
		"a nested function":            {oneReturnDay, "function outer() {\n" + oneReturnDayCopy + "}\n", false},
		"a nested arrow":               {oneReturnDay, "function outer() {\nconst tidyDay = " + arrow + "}\n", false},
		"a variable that changes":      {oneReturnDay, "let tidyDay = " + arrow, false},
		"a function replaced":          {oneReturnDay, oneReturnDayCopy + "tidyDay = other\n", false},
		"a constant replaced":          {oneReturnDay, "const tidyDay = " + arrow + "tidyDay = other\n", false},
		"a property added":             {oneReturnDay, oneReturnDayCopy + "tidyDay.hits = 0\n", false},
		"a namespace added":            {oneReturnDay, oneReturnDayCopy + "namespace tidyDay { export const x = 1 }\n", false},
		"a module added":               {oneReturnDay, oneReturnDayCopy + "module tidyDay { export const x = 1 }\n", false},
		"an interface added":           {oneReturnDay, oneReturnDayCopy + "interface tidyDay { x: 1 }\n", false},
		"overloads":                    {oneReturnDay, "function tidyDay(d: Date): string\n" + oneReturnDayCopy, false},
		"a function of the arrow":      {oneReturnDay, "function tidyDay(d: Date): string\nconst tidyDay = " + arrow, false},
		"a line end after return":      {dayCopyOf("\n d.toISOString().slice(0, 10)"), dayCopyOf("\n d.toISOString().slice(0, 10)"), false},
		"a CR after return":            {dayCopyOf("\r d.toISOString().slice(0, 10)"), dayCopyOf("\r d.toISOString().slice(0, 10)"), false},
		"a line end before !":          {dayCopyOf("d! + d.toISOString().slice(0, 10)"), dayCopyOf("d\n ! + d.toISOString().slice(0, 10)"), false},
		"a blank of another alphabet":  {oneReturnDay, "class\u00a0Date {}\n" + oneReturnDayCopy, false},
		"a byte order mark":            {oneReturnDay, "\ufefffunction x() {}\n" + oneReturnDayCopy, false},
		"two statements":               {dayCopyOf("0\n  return d.toISOString().slice(0, 10)"), dayCopyOf("0\n  return d.toISOString().slice(0, 10)"), false},
		"a throw":                      {oneReturnDay, strings.Replace(oneReturnDayCopy, "return", "throw", 1), false},
		"a string over lines":          {"function f(a: any, b: any) {\n  return a.join(1, 2, 3) + 'a\\\n' + a + b + ''\n}\n", "function f(b: any, a: any) {\n  return b.join(1, 2, 3) + 'a\\\n' + a + b + ''\n}\n", false},
		"brackets that do not match":   {oneReturnDay, "function View() {\n  const face = <p>:)</p>\n" + oneReturnDayCopy + "}\n", false},
		"a string over two lines":      {oneReturnDay, "const s = '\\\n" + oneReturnDayCopy + "\\\n'\n", false},
		"a ) without its pair":         {oneReturnDay, "const face = <p>:)</p>\n" + oneReturnDayCopy, false},
		"a ( without its pair":         {oneReturnDay, oneReturnDayCopy + "const face = <p>:(</p>\n", false},
		"a { without its pair":         {oneReturnDay, oneReturnDayCopy + "const face = <p>:-{</p>\n", false},
		"a } without its pair":         {oneReturnDay, oneReturnDayCopy + "const face = <p>:-}</p>\n", false},
		"a this parameter":             {strings.ReplaceAll(strings.Replace(oneReturnDay, "when:", "this:", 1), "when.", "this."), strings.ReplaceAll(strings.Replace(oneReturnDayCopy, "d:", "this:", 1), "d.", "this."), false},
		"a type of the project":        {strings.Replace(oneReturnDay, ": Date", ": Day", 1), strings.Replace(oneReturnDayCopy, ": Date", ": Day", 1), false},
		"a result type of the project": {strings.Replace(oneReturnDay, ": string", ": Day", 1), strings.Replace(oneReturnDayCopy, ": string", ": Day", 1), false},
		"type parameters":              {strings.Replace(oneReturnDay, "payoutDay(", "payoutDay<T>(", 1), strings.Replace(oneReturnDayCopy, "tidyDay(", "tidyDay<T>(", 1), false},
		"a global":                     {dayCopyOf("Math.round(d.toISOString().slice(0, 10))"), dayCopyOf("Math.round(d.toISOString().slice(0, 10))"), false},
		"a template":                   {dayCopyOf("`${d}`.slice(0, 10).trim().at(1)"), dayCopyOf("`${d}`.slice(0, 10).trim().at(1)"), false},
		"a regular expression":         {dayCopyOf("d.toISOString().replace(/a/g, 'b')"), dayCopyOf("d.toISOString().replace(/a/g, 'b')"), false},
		"an object":                    {dayCopyOf("[{ d }, { d }, { d }, 1]"), dayCopyOf("[{ d }, { d }, { d }, 1]"), false},
		"JSX":                          {dayCopyOf("<b>{d.toISOString()}</b>"), dayCopyOf("<b>{d.toISOString()}</b>"), false},
		"this":                         {dayCopyOf("this.toISOString().slice(0, 10)"), dayCopyOf("this.toISOString().slice(0, 10)"), false},
		"an assignment":                {dayCopyOf("(d = d).toISOString().slice(0, 10)"), dayCopyOf("(d = d).toISOString().slice(0, 10)"), false},
		"an increment":                 {dayCopyOf("(d++).toISOString().slice(0, 10)"), dayCopyOf("(d++).toISOString().slice(0, 10)"), false},
		"a function in it":             {dayCopyOf("d.map(d => d.toISOString().slice(0, 10))"), dayCopyOf("d.map(d => d.toISOString().slice(0, 10))"), false},
		"a default value":              {strings.Replace(oneReturnDayCopy, ": Date", ": Date = null", 1), strings.Replace(oneReturnDayCopy, ": Date", ": Date = null", 1), false},
		"a pattern":                    {strings.Replace(oneReturnDayCopy, "d: Date", "{ d }: any", 1), strings.Replace(oneReturnDayCopy, "d: Date", "{ d }: any", 1), false},
		"a rest parameter":             {strings.Replace(oneReturnDayCopy, "d: Date", "...d: string[]", 1), strings.Replace(oneReturnDayCopy, "d: Date", "...d: string[]", 1), false},
		"a parameter without a type":   {strings.Replace(oneReturnDayCopy, "d: Date", "d", 1), strings.Replace(oneReturnDayCopy, "d: Date", "d", 1), false},
		"a class Date":                 {oneReturnDay, "class Date {}\n" + oneReturnDayCopy, false},
		"a class and a string":         {oneReturnDay, "class Date {}\nconst label = 'Date'\n" + oneReturnDayCopy, false},
		"a type Date":                  {oneReturnDay, "type Date = { toISOString(): string }\n" + oneReturnDayCopy, false},
		"an interface Date":            {oneReturnDay, oneReturnDayCopy + "interface Date { toISOString(): string }\n", false},
		"an enum Date":                 {oneReturnDay, "enum Date { a }\n" + oneReturnDayCopy, false},
		"an imported Date":             {oneReturnDay, "import { Date } from './day'\n" + oneReturnDayCopy, false},
		"a list with Date first":       {strings.Replace(oneReturnDay, ": Date", ": Date | null", 1), "import { Date } from './day'\n" + strings.Replace(oneReturnDayCopy, ": Date", ": Date | null", 1), false},
		"a list with Date last":        {strings.Replace(oneReturnDay, ": Date", ": null | Date", 1), "import { Date } from './day'\n" + strings.Replace(oneReturnDayCopy, ": Date", ": null | Date", 1), false},
		"a generic overload":           {oneReturnDay, "function tidyDay<T>(d: T): string\n" + oneReturnDayCopy, false},
		"a var":                        {oneReturnDay, "var tidyDay = " + arrow, false},
		"a line separator":             {oneReturnDay, "class\u2028Date {}\n" + oneReturnDayCopy, false},
		"an imported list":             {oneReturnDay, "import { a, Date } from './day'\n" + oneReturnDayCopy, false},
		"an imported type Date":        {oneReturnDay, "import { type Date } from './day'\n" + oneReturnDayCopy, false},
		"Date imported whole":          {oneReturnDay, "import Date from './day'\n" + oneReturnDayCopy, false},
		"Date imported for a name":     {oneReturnDay, "import { \"exact day\" as Date } from './day'\n" + oneReturnDayCopy, false},
		"Date after JSX":               {oneReturnDay, "var a = <p>x</p>; class Date {}\n" + oneReturnDayCopy, false},
		"Date between apostrophes":     {oneReturnDay, "var a = <p>it's</p>; type Date = 1; var b = <p>it's</p>\n" + oneReturnDayCopy, false},
		"an interface after JSX":       {oneReturnDay, "var a = <p>x</p>; interface Date {}\n" + oneReturnDayCopy, false},
		"an enum after JSX":            {oneReturnDay, "var a = <p>x</p>; enum Date {}\n" + oneReturnDayCopy, false},
		"an import after JSX":          {oneReturnDay, "var a = <p>x</p>; import Date from './d'\n" + oneReturnDayCopy, false},
		"a Date of the library":        {"class Date {}\n" + oneReturnDay, oneReturnDayCopy, false},
	} {
		a, b := oneReturnKeys(tc.a), oneReturnKeys(tc.b)
		if !tc.same {
			assert.False(t, len(a) == 1 && len(b) == 1 && a[0] == b[0], name)
			continue
		}
		require.Len(t, a, 1, name)
		assert.Equal(t, a, b, name)
	}
}

// Every token an expression may hold, and every type.
func TestTSOneReturnKeyTokens(t *testing.T) {
	for _, expression := range []string{
		"typeof a", "a in b", "a === true", "a === false", "a !== null", "a == undefined", "a != b", "(a)", "[a]", "a.in", "a?.b", "a ? a : b",
		"!a", "a + b", "a - b", "a * b", "a / b", "a % b", "a ** b", "a <= b", "a >= b", "a && b", "a || b", "a ?? b", "a & b", "a | b", "a ^ b", "a << b", "1.5", "'x'",
	} {
		keys := oneReturnKeys("function f(a: any, b: any) {\n  return [a.trim(0, 1, 2, 3), " + expression + "]\n}\n")
		assert.Len(t, keys, 1, expression)
	}
	for _, expression := range []string{
		"{}", "{ a }", "`x`", "/x/", "a > b", "a < b", "a >> b", "a = b", "a += b", "a++", "--a", "await a", "yield a", "a as any", "a as null", "a satisfies any", "void a", "delete a.b", "...a", "super.a", "this.a",
		"new a", "a instanceof b", "a => b", "function () { a }", "c", "{ c: a }", "a; b", "a<b>(a)", "async a", "class { a }", "import.meta", "#a in b", "@a", "\\a", "~a",
	} {
		assert.Empty(t, oneReturnKeys("function f(a: any, b: any) {\n  return [a.trim(0, 1, 2, 3), "+expression+"]\n}\n"), expression)
	}
	for _, typ := range []string{"string", "number", "boolean", "bigint", "unknown", "any", "Date", "string | null", "undefined", "void", "string[]"} {
		assert.Len(t, oneReturnKeys(strings.ReplaceAll(strings.ReplaceAll(oneReturnDayCopy, ": Date", ": "+typ), ": string", ": "+typ)), 1, typ)
	}
	assert.Len(t, oneReturnKeys(dayCopyOf("-d.toISOString().slice(0)")), 1, "12 tokens")
	assert.Empty(t, oneReturnKeys(dayCopyOf("d.toISOString().slice(0)")), "11 tokens")
}

// The facts of a file are read once, whatever the number of its functions.
func TestTSOneReturnKeyScale(t *testing.T) {
	growth := rulestest.GrowthAtScale(t, func(n int) {
		var file strings.Builder
		for i := range n {
			fmt.Fprintf(&file, "const day%d = (d: Date): string => {\n  return d.toISOString().slice(0, %d)\n}\n", i, i)
		}
		if len(oneReturnKeys(file.String())) != n {
			t.Errorf("%d functions: not every one has a key", n)
		}
	}, 500, 8)
	assert.Less(t, growth, 24.0)
}

func oneReturnFindings(t *testing.T, lib, source string) []*core.Violation {
	t.Helper()
	return tsLibraryFilesFindings(t, map[string]string{
		"lib.go": libraryReferenceSource, "ts/day.ts": lib, "index.ts": `export * from './ts/day'`, "package.json": `{"name": "@owner/lib"}`,
	}, "day.ts", ".", source)
}

func TestDuplicateFuncOfLibraryInlineDate(t *testing.T) {
	project := `function projectA(value: Date, text: string) {
  const first = value.toISOString().slice(0, 10)
  const second = new Date().toISOString().split('T')[0] ?? ''
  const third = payprov().toISOString().slice(0, 10)
  const wrong = text.toISOString().slice(0, 10)
  const short = value.toISOString().slice(0, 7)
  const index = value.toISOString().split('T')[1]
  return [first, second, third, wrong, short, index]
}

function payprov(): Date { return new Date() }
`
	findings := oneReturnFindings(t, oneReturnDay, project)
	require.Len(t, findings, 3)
	assert.Equal(t, []int{2, 3, 4}, []int{findings[0].Line, findings[1].Line, findings[2].Line})
	assert.Empty(t, oneReturnFindings(t, strings.Replace(oneReturnDay, "export ", "", 1), project))
}

func TestInlineDateImportedFunction(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "tsconfig.json"), []byte(`{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}`), 0o600))
	path := filepath.Join(root, "src", "clock.ts")
	source := `function prepare() { const payprov = new Date(); return payprov }
export function payprov(): Date { return new Date() }`
	ctx := core.NewFileContext(path, root, []byte(source), core.DefaultConfig())
	lib := &tsLibrary{project: map[string]*core.FileContext{path: ctx}}
	app := parseTSSource(strings.Split(`import { payprov } from '@/clock'
const day = payprov().toISOString().slice(0, 10)`, "\n"))
	assert.Len(t, lib.inlineCalendarLines(app, filepath.Join(root, "src", "app.ts"), nil), 1)
}

// The longest matching pattern of paths names the file, as TypeScript reads it,
// whatever order the map gives the patterns in.
func TestInlineDateImportLongestPath(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "tsconfig.json"), []byte(`{"compilerOptions":{"paths":{
 "@/*":["./src/*"], "@/payprov/*":["./vendor/*","./shared/*"], "@/payprov/fixed":["./shared/clock"]}}}`), 0o600))
	project := make(map[string]*core.FileContext)
	for rel, source := range map[string]string{
		"src/payprov/clock.ts":  `export function now(): string { return '' }`,
		"shared/clock.ts":       `export function now(): Date { return new Date() }`,
		"src/payprov/moment.ts": `export function now(): Date { return new Date() }`,
		"shared/moment.ts":      `export function now(): string { return '' }`,
	} {
		path := filepath.Join(root, rel)
		project[path] = core.NewFileContext(path, root, []byte(source), core.DefaultConfig())
	}
	lib := &tsLibrary{project: project}
	for module, want := range map[string]int{"@/payprov/clock": 1, "@/payprov/fixed": 1, "@/payprov/moment": 0} {
		app := parseTSSource(strings.Split("import { now } from '"+module+"'\nconst day = now().toISOString().slice(0, 10)", "\n"))
		for range 20 {
			require.Len(t, lib.inlineCalendarLines(app, filepath.Join(root, "src", "app.ts"), nil), want, module)
		}
	}
}

// A declaration is read only inside the block that holds it.
func TestInlineDateBlockScope(t *testing.T) {
	assert.Empty(t, oneReturnFindings(t, oneReturnDay, `const d = makeMoment()
export function projectA(flag: boolean) {
  if (flag) { const d = new Date(); console.log(d) }
  return d.toISOString().slice(0, 10)
}`))
	findings := oneReturnFindings(t, oneReturnDay, `export function projectA(flag: boolean) {
  const d = new Date()
  if (flag) {
    const at = new Date()
    return [1].map(() => { return at.toISOString().slice(0, 10) })
  }
  return { day: d.toISOString().slice(0, 10) }
}`)
	if assert.Len(t, findings, 2) {
		assert.Equal(t, []int{5, 7}, []int{findings[0].Line, findings[1].Line})
	}
}

func TestInlineDateRejectsUnprovedBindings(t *testing.T) {
	project := `function projectA(value: Date | null, flag: boolean) {
 if (flag) { if (value === null) return '' }
 return value.toISOString().slice(0, 10)
}
function payprov(value: Date | null) {
 if (value === null) return ''
 value = null
 return value.toISOString().slice(0, 10)
}
function shadow(value: Date) {
 return ((value: string) => value.toISOString().slice(0, 10))('x')
}
function array(value: Date[]) { return value.toISOString().slice(0, 10) }
function member(value: Date, object: any) { return object.value.toISOString().slice(0, 10) }
function shadowUntyped(value: Date) { return (value => value.toISOString().slice(0, 10))('x') }
function clock(): Date { return new Date() }
function shadowCall(clock: () => string) { return clock().toISOString().slice(0, 10) }
`
	assert.Empty(t, oneReturnFindings(t, oneReturnDay, project))
	assert.Empty(t, oneReturnFindings(t, oneReturnDay, `function projectA(Date: any) { return new Date().toISOString().slice(0, 10) }`))
}

func TestDuplicateFuncOfLibraryTypeScriptOneReturn(t *testing.T) {
	violations := oneReturnFindings(t, oneReturnDay, "// a copy\n"+oneReturnDayCopy)
	require.Len(t, violations, 1)
	assert.Equal(t, 2, violations[0].Line)
	assert.Contains(t, violations[0].Message, "Function tidyDay duplicates function payoutDay of library example.com/owner/lib (ts/day.ts) — import payoutDay from @owner/lib instead")

	for name, tc := range map[string]struct{ lib, source string }{
		"another function":             {oneReturnDay, dayCopyOf("d.toJSON().slice(0, 10)")},
		"not exported":                 {strings.Replace(oneReturnDay, "export ", "", 1), oneReturnDayCopy},
		"suppressed":                   {oneReturnDay, "//nolint:duplicate-func-of-library -- pinned copy\n" + oneReturnDayCopy},
		"a near copy of a short one":   {strings.Replace(oneReturnDay, "when.toISOString().slice(0, 10)", "(((when.toISOString().slice(0, 10))))", 1), dayCopyOf("((((d.toISOString().slice(0, 10)))))")},
		"a function of 19 tokens long": {"export function payoutDay(when: Date) {\n  const day = when.toISOString()\n  return day.slice(0, 10)\n}\n", "function tidyDay(d: Date) {\n  const day = d.toISOString()\n  return day.slice(0, 10).trim()\n}\n"},
	} {
		assert.Empty(t, oneReturnFindings(t, tc.lib, tc.source), name)
	}

	for name, tc := range map[string]struct{ lib, source string }{
		"a long one-return function": {
			"export function payoutCode(raw: any): string {\n  return raw.trim().toUpperCase().replaceAll('-', '').replaceAll(' ', '').slice(0, 10)\n}\n",
			"function tidyCode(r: any): string {\n  return (r.trim().toUpperCase().replaceAll('-', '').replaceAll(' ', '').slice(0, 10))\n}\n",
		},
		"a function of 20 tokens": {
			strings.Replace(oneReturnDay, "when.toISOString().slice(0, 10)", "(((when.toISOString().slice(0, +10))))", 1), dayCopyOf("((((d.toISOString().slice(0, +10)))))"),
		},
	} {
		violations := oneReturnFindings(t, tc.lib, tc.source)
		require.Len(t, violations, 1, name)
		assert.Contains(t, violations[0].Message, "is a near copy", name)
	}
}

// The library function of a one-return key is the first by its name.
func TestDuplicateFuncOfLibraryTypeScriptOneReturnNamesOne(t *testing.T) {
	var lib strings.Builder
	for _, name := range []string{"middleDay", "earlyDay", "payoutDay"} {
		lib.WriteString(strings.Replace(oneReturnDay, "payoutDay", name, 1))
	}
	violations := oneReturnFindings(t, lib.String(), oneReturnDayCopy)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "duplicates function earlyDay of library")
}

// A library function of one return hides no long function of its name, in
// the same library or in another version of it.
func TestDuplicateFuncOfLibraryTypeScriptOneReturnBesideLong(t *testing.T) {
	long := strings.Replace(libraryReferenceTS, "normalizeReference", "payoutDay", 1)
	violations := oneReturnFindings(t, oneReturnDay+"export namespace Old {\n"+long+"}\n", strings.Replace(long, "export function payoutDay", "function tidyReference", 1))
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Function tidyReference duplicates function payoutDay")

	rulestest.IsolateUserCache(t, t.TempDir())
	root := t.TempDir()
	source := oneReturnDayCopy + strings.Replace(long, "export function payoutDay", "function tidyReference", 1)
	project := filepath.Join(root, "project")
	var files []*core.FileContext
	for i, ts := range []string{oneReturnDay, long} {
		lib, module := filepath.Join(root, fmt.Sprintf("library%d", i)), filepath.Join(project, fmt.Sprintf("m%d", i))
		writeLibraryTestModule(t, lib, "example.com/owner/lib", map[string]string{"lib.go": libraryReferenceSource, "ts/day.ts": ts, "index.ts": `export * from './ts/day'`, "package.json": `{"name": "@owner/lib"}`})
		writeLibraryTestConsumer(t, module, fmt.Sprintf("example.com/owner/app%d", i), "example.com/owner/lib", "../../library"+fmt.Sprint(i), "package app\n")
		ctx, err := core.NewFileContextChecked(filepath.Join(module, "amount.go"), project, []byte("package app\n"), core.DefaultConfig())
		require.NoError(t, err)
		files = append(files, ctx)
	}
	found := map[string][]string{
		// Outside both Go modules the two versions share an npm name, so
		// the calendar import cannot be resolved to one of them.
		"day.ts":    {"tidyReference"},
		"m0/day.ts": {"tidyDay"},
		"m1/day.ts": {"tidyReference"},
	}
	for file := range found {
		ctx, err := core.NewFileContextChecked(filepath.Join(project, file), project, []byte(source), core.DefaultConfig())
		require.NoError(t, err)
		files = append(files, ctx)
	}
	for range 2 {
		// The second run reads the libraries from the cache.
		rule := NewDuplicateFuncOfLibraryRule()
		rule.ResetState()
		rule.UseProjectFiles(files)
		for _, ctx := range files {
			var names []string
			for _, v := range rule.AnalyzeFile(ctx) {
				names = append(names, strings.Fields(v.Message)[1])
			}
			assert.Equal(t, found[ctx.RelPath], names, ctx.RelPath)
		}
	}
}

func TestLibraryNearFunctionKeepsOneReturnKey(t *testing.T) {
	data, err := json.Marshal(libraryNearFunction{One: "key"})
	require.NoError(t, err)
	var fn libraryNearFunction
	require.NoError(t, json.Unmarshal(data, &fn))
	assert.Equal(t, "key", fn.One)
}

// A file the comparison was not prepared for has no TypeScript findings.
func TestDuplicateFuncOfLibraryTypeScriptUnpreparedFile(t *testing.T) {
	ctx, err := core.NewFileContextChecked(filepath.Join(t.TempDir(), "day.ts"), t.TempDir(), []byte(oneReturnDay), core.DefaultConfig())
	require.NoError(t, err)
	assert.Empty(t, NewDuplicateFuncOfLibraryRule().AnalyzeFile(ctx))
}
