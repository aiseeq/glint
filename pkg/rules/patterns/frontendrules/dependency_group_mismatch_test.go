package frontendrules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const serverManifest = `{ "dependencies": { "fastify": "^5.0.0" }, "devDependencies": { "pino": "^9.0.0", "@acme/log": "1.0.0", "vitest": "^2.0.0" } }`

func groupFindings(t *testing.T, file, manifest, source string, checked ...string) []string {
	t.Helper()
	files := map[string]string{"package.json": manifest, file: source}
	if len(checked) == 0 {
		return groupFindingsIn(t, files, file)
	}
	files[checked[0]] = manifest
	return groupFindingsIn(t, files, checked[0])
}

// groupFindingsIn checks one file of a project that lies on the disk: the rule
// reads package.json there.
func groupFindingsIn(t *testing.T, files map[string]string, file string) []string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		full := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(text), 0o644))
	}
	ctx, err := core.NewFileContextChecked(filepath.Join(root, file), root, []byte(files[file]), core.DefaultConfig())
	require.NoError(t, err)
	return patterntest.FoundLines(NewDependencyGroupMismatchRule().AnalyzeFile(ctx))
}

// npm ci --omit=dev installs no pino, and the server fails at its import.
func TestDependencyGroupMismatch(t *testing.T) {
	for _, source := range []string{
		"import pino from 'pino'\n",
		"import { file } from \"pino/file\"\n",
		"import '@acme/log/register'\n",
		"const log = require('pino')()\n",
		"export { logger } from 'pino'\n",
		"import { levels } from 'pino'; const a = ok ? levels : null; const b = { levels }\n",
		"import { Logger } from 'pino'; export const make = (log: Logger) => new Logger(log)\n",
		"import pino, { type Logger } from 'pino'; const log: Logger = pino()\n",
		"import { Logger } from 'pino'; export class Log extends Logger {}\n",
		"import { Logger } from 'pino'; export const provider = { provide: 'LOG', useClass: Logger }\n",
		"import pino from 'pino'; const log = opts.logger || pino\n",
		"import pino from 'pino'; const log = opts.logger ? opts.logger : pino\n",
		"import pino from 'pino'; const all = [...pino]\n",
	} {
		assert.Equal(t, []string{"src/server.ts:1"}, groupFindings(t, "src/server.ts", serverManifest, source), source)
	}
	assert.Equal(t, []string{"src/server.ts:1"}, groupFindings(t, "src/server.ts",
		`{ "scripts": { "start": "NODE_ENV=production node dist/server.js" }, "devDependencies": { "pino": "1" } }`, "import pino from 'pino'\n"))
}

func TestDependencyGroupMismatch_NotNeededAtRunTime(t *testing.T) {
	for _, source := range []string{
		"import type { Logger } from 'pino'\n",
		"import { type Logger } from 'pino'\n",
		"import { Logger } from 'pino'\nexport function run(log: Logger) {}\n",
		"import { Logger } from 'pino'\nexport type Log = Logger | null\nconst m = new Map<string, Logger>()\nconst x = y as Logger\nfunction is(v: unknown): v is Logger { return true }\n",
		"import pino from 'pino'\nlet log: typeof pino\n",
		"import { Logger } from 'pino'\nexport type Make = (name: string) => Logger\nexport type Pair = [Logger, string]\n",
		"import { Logger } from 'pino'\nexport class Repo { private log!: Logger }\nlet all: (Logger | null)[] = []\n",
		"import { Logger } from 'pino'\nconst log: Logger = new other.Logger()\n",
		"let pino\ntry { pino = require('pino') } catch { pino = null }\n",
		"import fastify from 'fastify'\n",
		"import pino from './pino'\n",
		"import fs from 'node:fs'\n",
		"import other from 'unlisted'\n",
		"// import pino from 'pino'\n",
	} {
		assert.Empty(t, groupFindings(t, "src/server.ts", serverManifest, source), source)
	}
	source := "import pino from 'pino'\n"
	for _, file := range []string{"src/server.test.ts", "src/db/seed.ts", "src/seeders/users.ts", "cypress/support/commands.ts", "scripts/seed.ts", "vitest.config.ts", "e2e/login.ts", "jest.setup.js", "src/setupTests.ts", "src/test-utils/render.ts", "src/testing/db.ts", "src/__fixtures__/log.ts", "config/paths.js", "prisma/seed.ts", "build.js"} {
		assert.Empty(t, groupFindings(t, file, serverManifest, source), file)
	}
	assert.Len(t, groupFindings(t, "src/config/log.ts", serverManifest, source), 1, "config inside src is the product")
	for _, manifest := range []string{
		`{ "dependencies": { "fastify": "5", "pino": "9" }, "devDependencies": { "pino": "9" } }`,
		`{ "dependencies": { "fastify": "5" }, "peerDependencies": { "pino": "9" }, "devDependencies": { "pino": "9" } }`,
		`{ "dependencies": { "fastify": "5" }, "devDependencies": { "pino": "9", "esbuild": "1" } }`,
		`{ "dependencies": { "react": "19" }, "devDependencies": { "pino": "9" } }`,
	} {
		assert.Empty(t, groupFindings(t, "src/server.ts", manifest, source), manifest)
	}
	assert.Empty(t, groupFindingsIn(t, map[string]string{
		"package.json": serverManifest, "web/package.json": `{ "devDependencies": { "pino": "9" } }`, "web/src/a.ts": source,
	}, "web/src/a.ts"), "the nearest package.json governs the file")
}

// A test runner in dependencies goes to production with the server.
func TestDependencyGroupMismatch_TestToolInDependencies(t *testing.T) {
	manifest := "{\n  \"name\": \"api\",\n  \"scripts\": { \"test\": \"vitest\" },\n  \"dependencies\": {\n    \"fastify\": \"^5.0.0\",\n    \"vitest\": \"^2.0.0\"\n  },\n  \"devDependencies\": { \"@types/jest\": \"1\" }\n}\n"
	assert.Equal(t, []string{"package.json:6"}, groupFindings(t, "src/server.ts", manifest, "", "package.json"))
	for _, other := range []string{
		`{ "dependencies": { "fastify": "^5.0.0" }, "devDependencies": { "vitest": "^2.0.0" } }`,
		`{ "name": "api-e2e", "dependencies": { "fastify": "^5.0.0", "vitest": "^2.0.0" } }`,
		`{ "dependencies": { "react": "^19.0.0", "vitest": "^2.0.0" } }`,
		`{ "dependencies": { "fastify": "^5.0.0", "vitest": "^2.0.0" }, "devDependencies": { "esbuild": "1" } }`,
		`{ "dependencies": { "fastify": "^5.0.0", "vitest": "^2.0.0" }`,
	} {
		assert.Empty(t, groupFindings(t, "src/server.ts", other, "", "package.json"), other)
	}
	assert.Empty(t, groupFindings(t, "e2e/run.ts", manifest, "", "e2e/package.json"), "a package of tests")
	assert.Equal(t, []string{"api/package.json:1"}, groupFindings(t, "api/server.ts", `{ "dependencies": { "express": "5", "sinon": "1" } }`, "", "api/package.json"))
	assert.Empty(t, groupFindings(t, "tests/fixtures/app/server.ts", manifest, "", "tests/fixtures/app/package.json"))
}

func TestDependencyGroupMismatch_ReadsManifests(t *testing.T) {
	rule := NewDependencyGroupMismatchRule()
	assert.True(t, rule.RequiresAdditionalFile("/srv/app/package.json"))
	assert.False(t, rule.RequiresAdditionalFile("/srv/app/package-lock.json"))
	assert.False(t, rule.RequiresAdditionalFile("/srv/app/node_modules/pino/package.json"))
}
