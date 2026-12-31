package qarules

import (
	"testing"

	"path/filepath"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func envImportFindings(t *testing.T, config, test string) []string {
	t.Helper()
	root := t.TempDir()
	patterntest.WriteFiles(t, root, map[string]string{
		"src/config.ts":      config,
		"src/upload.ts":      "import { bucket } from './config'\nexport const target = () => bucket\n",
		"src/upload.test.ts": test,
		"src/helper.ts":      "import { spawn } from 'node:child_process'\nexport const run = () => spawn('upload')\n",
	})
	ctx, err := core.NewFileContextChecked(filepath.Join(root, "src/upload.test.ts"), root, []byte(test), core.DefaultConfig())
	require.NoError(t, err)
	return patterntest.FoundLines(NewEnvSetAfterInitReadRule().AnalyzeFile(ctx))
}

const (
	importsUpload = "import { target } from './upload'\n"
	setsEnv       = "it('uploads', () => {\n  process.env.UPLOAD_BUCKET = 'test'\n  expect(target()).toBe('test')\n})\n"
	readsEnv      = "export const bucket = process.env.UPLOAD_BUCKET\n"
)

// The module took the value when it was imported, before the test set it.
func TestEnvSetAfterInitRead_Module(t *testing.T) {
	for _, config := range []string{
		readsEnv,
		"export const bucket = process.env['UPLOAD_BUCKET'] ?? 'main'\n",
		"const settings = {\n  bucket: process.env.UPLOAD_BUCKET,\n}\nexport const { bucket } = settings\n",
		"export const { UPLOAD_BUCKET: bucket } = process.env\n",
		"export const UPLOAD_BUCKET = process.env.UPLOAD_BUCKET ?? 'main'\nexport const bucket = UPLOAD_BUCKET\n",
		"export const bucket = process.env.UPLOAD_BUCKET\nif (!bucket) throw new Error('UPLOAD_BUCKET is required')\n",
		"const { UPLOAD_BUCKET } = process.env\nexport const bucket = () => UPLOAD_BUCKET\n",
		"export const list = ['a'].map((x) => x)\nexport const bucket =\n  process.env.UPLOAD_BUCKET\n",
		"export const settings = {\n  name: () => 'x',\n  bucket: process.env.UPLOAD_BUCKET,\n}\n",
		"export let bucket = 'main'\nif (process.env.UPLOAD_BUCKET) {\n  bucket = process.env.UPLOAD_BUCKET\n}\n",
	} {
		assert.Equal(t, []string{"src/upload.test.ts:3"}, envImportFindings(t, config, importsUpload+setsEnv), config)
	}
	for _, test := range []string{
		"import { target } from './upload.js'\n" + setsEnv,
		"import { bucket } from './config'\n" + setsEnv,
		"import { target } from './upload'\nbeforeEach(() => {\n  vi.stubEnv('UPLOAD_BUCKET', 'test') })\nit('uploads', () => target())\n",
	} {
		assert.Equal(t, []string{"src/upload.test.ts:3"}, envImportFindings(t, readsEnv, test), test)
	}
}

func TestEnvSetAfterInitRead_ModuleReadsLater(t *testing.T) {
	for _, config := range []string{
		"export const bucket = () => process.env.UPLOAD_BUCKET\n",
		"export const target = (path: string): string =>\n  `${process.env.UPLOAD_BUCKET}/${path}`\n",
		"export const target = () => join(\n  process.env.UPLOAD_BUCKET,\n  'x',\n)\n",
		"export const target = () =>\n  forced ||\n  process.env.UPLOAD_BUCKET\n",
		"export function connect(\n  bucket = process.env.UPLOAD_BUCKET,\n) {\n  return bucket\n}\n",
		"export const main = process.env.UPLOAD_BUCKET\nexport const bucket = () => env.UPLOAD_BUCKET\n",
		"export const main = process.env.UPLOAD_BUCKET\nexport const bucket = () => read('UPLOAD_BUCKET')\n",
		"export function bucket()\n{\n  return process.env.UPLOAD_BUCKET\n}\n",
		"export const connect = (\n  bucket = process.env.UPLOAD_BUCKET,\n) => bucket\n",
		"export function bucket() {\n  return process.env.UPLOAD_BUCKET\n}\n",
		"export const settings = {\n  get bucket() { return process.env.UPLOAD_BUCKET },\n}\n",
		"export class Settings {\n  bucket = process.env.UPLOAD_BUCKET\n}\n",
		readsEnv + "export const again = () => process.env.UPLOAD_BUCKET\n",
		"export const bucket = process.env.OTHER\n",
		"// process.env.UPLOAD_BUCKET\nexport const bucket = 'main'\n",
	} {
		assert.Empty(t, envImportFindings(t, config, importsUpload+setsEnv), config)
	}
	for _, test := range []string{
		"it('uploads', async () => {\n  process.env.UPLOAD_BUCKET = 'test'\n  const { target } = await import('./upload')\n})\n",
		importsUpload + "beforeEach(() => vi.resetModules())\n" + setsEnv,
		"process.env.UPLOAD_BUCKET = 'test'\n" + importsUpload, // CommonJS keeps the order
		"import { type Bucket } from './config'\n" + setsEnv,
		"import { Shape } from './config'\n" + setsEnv,
		"import { run } from './helper'\n" + importsUpload + setsEnv,
		importsUpload + "vi.mock('./upload', () => ({ target: () => process.env.UPLOAD_BUCKET }))\n" + setsEnv,
		"import type { Target } from './upload'\n" + setsEnv,
		"import { spawn } from 'node:child_process'\n" + importsUpload + setsEnv,
		importsUpload + "it('uploads', () => { expect(process.env.UPLOAD_BUCKET).toBe('') })\n",
	} {
		assert.Empty(t, envImportFindings(t, readsEnv+"export interface Shape { a: string }\nexport type Bucket = string\n", test), test)
	}
	assert.Equal(t, []string{"src/upload.test.ts:2"}, envImportFindings(t, readsEnv, "import { it } from 'vitest'\nprocess.env.UPLOAD_BUCKET = 'test'\n"+importsUpload), "ES modules load before the assignment")
}

// The schema reads the whole environment as the module is loaded.
func TestEnvSetAfterInitRead_Schema(t *testing.T) {
	schema := "const env = z.object({\n  UPLOAD_BUCKET: z.string(),\n}).parse(process.env)\n"
	for _, config := range []string{
		schema + "export const bucket = env.UPLOAD_BUCKET\n",
		schema + "export const bucket = () => env.UPLOAD_BUCKET\n",
		"export const other = () => z.object({ OTHER: z.string() }).parse(process.env)\nconst env = z.object({ UPLOAD_BUCKET: z.string() }).parse(process.env)\nexport const bucket = env.UPLOAD_BUCKET\n",
		"const shape = z.object({ UPLOAD_BUCKET: z.string() })\nexport const env = shape.parse(process.env)\nexport const bucket = env.UPLOAD_BUCKET\n",
	} {
		assert.Equal(t, []string{"src/upload.test.ts:3"}, envImportFindings(t, config, importsUpload+setsEnv), config)
	}
	for _, config := range []string{
		"const shape = z.object({ UPLOAD_BUCKET: z.string() })\nexport const bucket = () => shape.parse(process.env).UPLOAD_BUCKET\n",
		"const env = z.object({ OTHER: z.string() }).parse(process.env)\nexport const bucket = env.OTHER\n",
		schema + "export const bucket = () => process.env.UPLOAD_BUCKET\n",
		"const main = z.object({ OTHER: z.string() }).parse(process.env)\nexport const bucket = () => z.object({ UPLOAD_BUCKET: z.string() }).parse(process.env).UPLOAD_BUCKET\n",
	} {
		assert.Empty(t, envImportFindings(t, config, importsUpload+setsEnv), config)
	}
}

// The body of a function stands on a line of its own.
func TestEnvSetAfterInitRead_BraceOnItsLine(t *testing.T) {
	for _, config := range []string{
		"export const bucket = () =>\n{\n  return process.env.UPLOAD_BUCKET\n}\n",
		"export function bucket(): string\n{\n  return process.env.UPLOAD_BUCKET\n}\n",
	} {
		assert.Empty(t, envImportFindings(t, config, importsUpload+setsEnv), config)
	}
}
