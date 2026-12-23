package shellrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// A path into one developer's home works on that machine only: the service
// started elsewhere reads no .env, and the helper script is not found.
func TestHardcodedHomePath(t *testing.T) {
	goFile := rulestest.GoFile(t, "cmd/server/env.go", `package main

import "os/exec"

var envPaths = []string{
	".env",
	"../.env",
	"/home/dev/work/shop/.env",
}

func run() error {
	cmd := exec.Command("node", "/home/dev/work/shop-agents/w1/scripts/send.js")
	cmd.Dir = "/Users/dev/work/shop"
	_ = `+"`C:\\Users\\dev\\shop\\.env`"+`
	_ = "/home/"
	_ = "/etc/shop/.env"
	_ = "/homework/notes"
	_ = "~/work/shop/.env"
	return cmd.Run()
}
`)
	rule := NewHardcodedHomePathRule()
	assert.Equal(t, []string{"cmd/server/env.go:12", "cmd/server/env.go:13", "cmd/server/env.go:14", "cmd/server/env.go:8"},
		patterntest.FoundLines(rule.AnalyzeFile(goFile)))

	tsFile := rulestest.TextFile(t, "e2e/utils/admin-token.ts", `// generated once on /home/dev/work/shop
export const command = 'cd /home/dev/work/shop/backend && go run ./cmd/token'
export const local = './backend'
`)
	assert.Equal(t, []string{"e2e/utils/admin-token.ts:2"}, patterntest.FoundLines(rule.AnalyzeFile(tsFile)))

	testFile := rulestest.GoFile(t, "cmd/server/env_test.go", `package main

var fixture = "/home/dev/work/shop/.env"
`)
	assert.Empty(t, rule.AnalyzeFile(testFile), "a test fixture path is data")
}

// A client sending "application/json; charset=utf-8" is not JSON to an exact
// comparison: the body is skipped and the request proceeds without it.

// %w means something only to fmt.Errorf: a log line or a Sprintf gets
// "%!w(...)" instead of the error text.

// Slicing a string by a byte count cuts a multi-byte character in half: the
// varchar column receives invalid UTF-8 and the insert fails.

// A project that already parses .env with a library keeps a second, weaker
// parser by hand: it misses quotes, export and inline comments.
func TestHandRolledDotenvParser(t *testing.T) {
	loader := rulestest.GoFile(t, "config/bootstrap.go", `package config

import "github.com/joho/godotenv"

func Bootstrap(path string) error { return godotenv.Load(path) }
`)
	parser := rulestest.GoFile(t, "config/loader.go", `package config

import "strings"

func parseEnvFile(data []byte) map[string]string {
	envVars := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if eq := strings.Index(line, "="); eq > 0 {
			envVars[strings.TrimSpace(line[:eq])] = strings.TrimSpace(line[eq+1:])
		}
	}
	return envVars
}

func parseHeaders(data string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(data, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			out[k] = v
		}
	}
	return out
}
`)
	rule := NewHandRolledDotenvParserRule()
	rule.UseProjectFiles([]*core.FileContext{loader, parser})
	assert.Equal(t, []string{"config/loader.go:5"}, patterntest.FoundLines(rule.AnalyzeFile(parser)))

	rule.ResetState()
	rule.UseProjectFiles([]*core.FileContext{parser})
	assert.Empty(t, rule.AnalyzeFile(parser), "without a dotenv library there is nothing to use instead")
}

// A script reads one key of .env with grep and strips the name with cut or a
// parameter expansion: quotes, export and comments stay in the value. A
// .env.<stage> file is read the same way. A grep that only tests for the key,
// a source of the file and a direnv .envrc (a script) are left alone.
func TestHandRolledDotenvParserShellGrepCut(t *testing.T) {
	src := rulestest.TextFile(t, "scripts/test-db.sh", `#!/bin/bash
dsn=$(grep -E '^TEST_DB_DSN=' "$ROOT/.env" | head -1 | cut -d= -f2-)
line=$(grep -m 1 -E '^TEST_DB_DSN=' "$ROOT/.env")
printf '%s' "${line#TEST_DB_DSN=}"
url=$(grep '^API_URL=' .env | sed 's/^API_URL=//')
if grep -q '^TEST_DB_DSN=' "$ROOT/.env"; then echo present; fi
value=$(set -a; . "$ROOT/.env"; printf '%s' "${TEST_DB_DSN:-}")
secret=$(sudo grep -E '^JWT_SECRET=' /srv/app/shared/.env.stage | head -1 | cut -d= -f2- | tr -d "\"'")
rc=$(grep -E '^LAYOUT=' .envrc | cut -d= -f2-)
`)
	rule := NewHandRolledDotenvParserRule()
	assert.Equal(t, []string{"scripts/test-db.sh:2", "scripts/test-db.sh:3", "scripts/test-db.sh:5", "scripts/test-db.sh:8"}, patterntest.FoundLines(rule.AnalyzeFile(src)))
}
