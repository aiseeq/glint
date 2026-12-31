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
		"process.env.UPLOAD_BUCKET = 'test'\n" + importsUpload,
		importsUpload + "vi.mock('./upload', () => ({ target: () => process.env.UPLOAD_BUCKET }))\n" + setsEnv,
		"import type { Target } from './upload'\n" + setsEnv,
		"import { spawn } from 'node:child_process'\n" + importsUpload + setsEnv,
		importsUpload + "it('uploads', () => { expect(process.env.UPLOAD_BUCKET).toBe('') })\n",
	} {
		assert.Empty(t, envImportFindings(t, readsEnv, test), test)
	}
}
