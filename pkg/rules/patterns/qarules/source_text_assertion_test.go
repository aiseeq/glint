package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func sourceTextGo(t *testing.T, body string) []string {
	t.Helper()
	return patterntest.FoundLines(NewSourceTextAssertionRule().AnalyzeFile(rulestest.GoFile(t, "api/handler_test.go",
		"package api\n\nfunc TestHandlerHonoursCancel(t *testing.T) {\n"+body+"\n}\n")))
}

// The test holds while the text ctx.Done() is in the file, whatever runs.
func TestSourceTextAssertion(t *testing.T) {
	for _, body := range []string{
		"\tsrc, _ := os.ReadFile(\"../handler.go\")\n\tif !strings.Contains(string(src), \"ctx.Done()\") {\n\t\tt.Fatal(\"no\")\n\t}",
		"\tsrc, err := os.ReadFile(filepath.Join(\"..\", \"web\", \"page.go\"))\n\tassert.NotContains(t, string(src), \"eval\")",
		"\troot := \"..\"; src, _ := os.ReadFile(filepath.Join(root, \"api\", \"handler.go\"))\n\tassert.Contains(t, string(src), \"ctx.Done()\")",
		"\t_, file, _, _ := runtime.Caller(0); dir := filepath.Dir(file); src, _ := os.ReadFile(filepath.Join(dir, \"handler.go\"))\n\tassert.Contains(t, string(src), \"ctx.Done()\")",
		"\tsearchDir(t); src, _ := os.ReadFile(\"handler.go\")\n\tassert.Contains(t, string(src), \"ctx.Done()\")",
		"\tsrc, err := os.ReadFile(\"handler.go\"); text := string(src)\n\trequire.Regexp(t, `ctx\\.Done`, text)",
	} {
		assert.Equal(t, []string{"api/handler_test.go:5"}, sourceTextGo(t, body), body)
	}
	assert.Equal(t, []string{"src/app.test.ts:3"}, patterntest.LinesOf(t, NewSourceTextAssertionRule(), "src/app.test.ts",
		"it('stops', () => {\n  const src = readFileSync(join(__dirname, '../src/app.ts'), 'utf8')\n  expect(src).toContain('signal.aborted')\n})\n"))
	assert.Equal(t, []string{"src/app.test.ts:3"}, patterntest.LinesOf(t, NewSourceTextAssertionRule(), "src/app.test.ts",
		"it('stops', () => {\n  const src = readFileSync(`${__dirname}/app.ts`, 'utf8')\n  expect(src).toContain('signal.aborted')\n})\n"))
	assert.Equal(t, []string{"src/app.test.ts:3"}, patterntest.LinesOf(t, NewSourceTextAssertionRule(), "src/app.test.ts",
		"it('stops', () => {\n  const src = readFileSync('src/app.ts', 'utf8')\n  expect(src).toContain('signal.aborted')\n})\nit('writes', async () => {\n  process.chdir(dir)\n  const src = readFileSync('client.ts', 'utf8')\n  expect(src).toContain('a')\n})\n"))
	assert.Equal(t, []string{"src/app.test.ts:2"}, patterntest.LinesOf(t, NewSourceTextAssertionRule(), "src/app.test.ts",
		"const src = await fs.promises.readFile('src/app.js', 'utf8')\nit('stops', () => { expect(src).not.toMatch(/eval/) })\n"))
	assert.Equal(t, []string{"src/app.test.ts:4"}, patterntest.LinesOf(t, NewSourceTextAssertionRule(), "src/app.test.ts",
		"const root = path.resolve(__dirname, '..')\nit('stops', () => {\n  const src = readFileSync(path.join(root, 'src/app.ts'), 'utf8')\n  expect(src).toContain('signal.aborted')\n})\n"))
}

func TestSourceTextAssertion_FileIsData(t *testing.T) {
	for _, body := range []string{
		"\tsrc, _ := os.ReadFile(\"testdata/handler.go\")\n\tassert.Contains(t, string(src), \"a\")",
		"\tsrc, _ := os.ReadFile(\"api_gen.go\")\n\tassert.Contains(t, string(src), \"a\")",
		"\tsrc, _ := os.ReadFile(\"config.yaml\")\n\tassert.Contains(t, string(src), \"a\")",
		"\tsrc, _ := os.ReadFile(path)\n\tassert.Contains(t, string(src), \"a\")",
		"\tsrc, _ := os.ReadFile(\"handler.go\")\n\tassert.Contains(t, format(src), \"a\")",
		"\tsrc, _ := os.ReadFile(\"handler.go\")\n\tsrc = render()\n\tassert.Contains(t, string(src), \"a\")",
		"\tsrc, _ := os.ReadFile(\"static/app.js\")\n\tassert.Contains(t, string(src), \"storageKey\")",
		"\tsrc, _ := os.ReadFile(\"handler.go\")\n\tassert.Contains(t, string(src), \"limit = \"+limit)",
		"\tsrc, _ := os.ReadFile(\"handler.go\")\n\tstart := strings.Index(string(src), \"const query = \")",
		"\tdir := t.TempDir()\n\tsrc, _ := os.ReadFile(filepath.Join(dir, \"models.go\"))\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\tout := filepath.Join(t.TempDir(), \"out\")\n\tsrc, _ := os.ReadFile(out + \"/models.go\")\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\tdir := \"..\"\n\tdir = generate(t)\n\tsrc, _ := os.ReadFile(filepath.Join(dir, \"models.go\"))\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\tdir := t.TempDir()\n\tif local {\n\t\tdir = \"..\"\n\t}\n\tsrc, _ := os.ReadFile(filepath.Join(dir, \"models.go\"))\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\tt.Chdir(t.TempDir())\n\tgenerate()\n\tsrc, _ := os.ReadFile(\"models.go\")\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\tchdir(t, t.TempDir())\n\tgenerate()\n\tsrc, _ := os.ReadFile(\"models.go\")\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\t_ = os.Chdir(dir)\n\twd, _ := os.Getwd()\n\tsrc, _ := os.ReadFile(filepath.Join(wd, \"models.go\"))\n\tassert.Contains(t, string(src), \"type User struct\")",
		"\terr := handle(ctx, req)\n\trequire.ErrorIs(t, err, context.Canceled)",
	} {
		assert.Empty(t, sourceTextGo(t, body), body)
	}
	assert.Empty(t, patterntest.FoundLines(NewSourceTextAssertionRule().AnalyzeFile(rulestest.GoFile(t, "lint/a_test.go",
		"package lint\n\nimport \"go/parser\"\n\nfunc TestA(t *testing.T) {\n\tsrc, _ := os.ReadFile(\"handler.go\")\n\tparser.ParseFile(nil, \"\", src, 0)\n\tassert.Contains(t, string(src), \"a\")\n}\n"))))
	for _, source := range []string{
		"it('a', () => {\n  const src = readFileSync('fixtures/app.ts', 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const dir = mkdtempSync('gen')\n  const src = readFileSync(path.join(dir, 'client.ts'), 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync(path.join(outDir, 'src', 'client.ts'), 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync(`${dir}/client.ts`, 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync(path.join(`${dir}`, 'client.ts'), 'utf8')\n  expect(src).toContain('a')\n})\n",
		"beforeEach(() => { process.chdir(dir) })\nit('a', () => {\n  const src = readFileSync('client.ts', 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  process.chdir(dir)\n  const src = readFileSync('client.ts', 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync('../api/gift.go', 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync('src/app.ts', 'utf8')\n  expect(src).toContain(`\"${label}\"`)\n})\n",
		"it('a', () => {\n  const src = readFileSync('src/app.ts', 'utf8')\n  expect(src).toContain(label)\n})\n",
		"it('a', () => {\n  const src = readFileSync('schema.sql', 'utf8')\n  expect(src).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync('src/app.ts', 'utf8')\n  expect(lint(src)).toContain('a')\n})\n",
		"it('a', () => {\n  const src = readFileSync('src/app.ts', 'utf8')\n})\nit('b', () => { const src = run(); expect(src).toContain('a') })\n",
	} {
		assert.Empty(t, patterntest.LinesOf(t, NewSourceTextAssertionRule(), "src/app.test.ts", source), source)
	}
}
