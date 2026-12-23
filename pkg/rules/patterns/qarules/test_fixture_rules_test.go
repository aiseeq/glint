package qarules

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A template with a fixed name copied from a source database chosen at run
// time: a run against another source reuses the template of the first.
func TestTestTemplateDBSharedAcrossSources(t *testing.T) {
	assert.Equal(t, []string{"tests/db_test.go:9"}, patterntest.DeployFindings(t, "test-template-db-shared-across-sources", map[string]string{
		"tests/db_test.go": `package tests

import "fmt"

const templateName = "app_test_template"

func templateSQL(cfg Config) []string {
	return []string{
		fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", templateName, cfg.DBName),
		fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", templateOf(cfg), cfg.DBName),
		fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", "copy_db", "app_test_template"),
		fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", cfg.TestDB, templateName),
	}
}
`,
	}))
}

// The trigger writes NOW() over the updated_at the fixture sets; the same
// write of NOW() and a table without the trigger are left out.
func TestTestFixtureWriteOverriddenByDBTrigger(t *testing.T) {
	_, contexts := rulestest.Module(t, map[string]string{
		"migrations/001_init.up.sql": patterntest.SyncMigrations,
		"repo/sync_test.go": "package repo\n\nfunc fixtures(db DB, id string) {\n" +
			"\tdb.Exec(`UPDATE batches SET updated_at = NOW() - INTERVAL '30 days' WHERE id = $1`, id)\n" +
			"\tdb.Exec(`UPDATE batches SET updated_at = NOW(), name = 'x' WHERE id = $1`, id)\n" +
			"\tdb.Exec(`UPDATE items SET updated_at = $2 WHERE id = $1`, id)\n" +
			"}\n\nfunc disabled(db DB, id string) {\n" +
			"\tdb.Exec(`ALTER TABLE batches DISABLE TRIGGER batches_touch`)\n" +
			"\tdefer db.Exec(`ALTER TABLE batches ENABLE TRIGGER batches_touch`)\n" +
			"\tdb.Exec(`UPDATE batches SET updated_at = NOW() - INTERVAL '1 day' WHERE id = $1`, id)\n" +
			"}\n\nfunc replica(tx DB, id string) {\n" +
			"\ttx.Exec(`SET LOCAL session_replication_role = 'replica'`)\n" +
			"\ttx.Exec(`UPDATE batches SET updated_at = $2 WHERE id = $1`, id)\n" +
			"}\n\nfunc enabledAfter(db DB, id string) {\n" +
			"\tdb.Exec(`UPDATE batches SET updated_at = $2 WHERE id = $1`, id)\n" +
			"\tdb.Exec(`ALTER TABLE batches DISABLE TRIGGER ALL`)\n" +
			"}\n",
		"repo/sync.go": "package repo\n\nfunc backfill(db DB) {\n" +
			"\tdb.Exec(`UPDATE batches SET updated_at = $1`)\n" +
			"}\n",
	})
	rule, ok := rules.Get("test-fixture-write-overridden-by-db-trigger")
	require.True(t, ok)
	var lines []int
	for _, ctx := range contexts {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, ctx.Path, ctx.Content, parser.ParseComments)
		require.NoError(t, err)
		ctx.SetGoAST(fset, file)
		for _, v := range rule.AnalyzeFile(ctx) {
			assert.Equal(t, "repo/sync_test.go", v.File)
			lines = append(lines, v.Line)
		}
	}
	assert.Equal(t, []int{4, 21}, lines)
}

const proxySignalHelper = `package client

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func searchServer(t *testing.T, hits *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("[]"))
	}))
}
`

// The counter rises when the request arrives; the test then reads the cache
// the client fills only after the answer is parsed.
func TestTestWaitsOnProxySignalNotCompletion(t *testing.T) {
	assert.Equal(t, []string{"client/warm_test.go:24", "client/warm_test.go:40"}, patterntest.DeployFindings(t, "test-waits-on-proxy-signal-not-completion", map[string]string{
		"client/warm_test.go": proxySignalHelper + `
func TestWarm(t *testing.T) {
	var hits atomic.Int64
	server := searchServer(t, &hits)
	defer server.Close()
	client := NewClient(server.URL)
	client.Warm()
	if !waitForSignal(func() bool { return hits.Load() > 0 }, 5*time.Second) {
		t.Fatal("no request")
	}
	records, err := client.Search()
	if err != nil || len(records) != 1 {
		t.Fatal(err)
	}
}

func TestInline(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}))
	client := NewClient(server.URL)
	client.Warm()
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, 10*time.Millisecond)
	client.Search()
}
`,
	}))
	// The test ends at the wait, waits for the stored result, or counts in
	// the client.
	assert.Empty(t, patterntest.DeployFindings(t, "test-waits-on-proxy-signal-not-completion", map[string]string{
		"client/warm_test.go": proxySignalHelper + `
func TestDefers(t *testing.T) {
	var hits atomic.Int64
	server := searchServer(t, &hits)
	client := NewClient(server.URL)
	client.Warm()
	if !waitForSignal(func() bool { return hits.Load() > 0 }, 5*time.Second) {
		t.Fatal("no request")
	}
}

func TestCached(t *testing.T) {
	var hits atomic.Int64
	server := searchServer(t, &hits)
	client := NewClient(server.URL)
	client.Warm()
	if !waitForSignal(func() bool { return client.Cached() }, 5*time.Second) {
		t.Fatal("not warmed")
	}
	client.Search()
}

func TestLocal(t *testing.T) {
	var done atomic.Int64
	go func() { done.Add(1) }()
	waitForSignal(func() bool { return done.Load() > 0 }, time.Second)
	run()
}
`,
	}))
}

const cookieAuthServer = `package server

import "net/http"

func auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		next.ServeHTTP(w, r)
	})
}
`

// The server reads only the session cookie; the tests send a bearer header.
func TestTestAuthSchemeDrift(t *testing.T) {
	assert.Equal(t, []string{"backend/server/api_test.go:5", "frontend/e2e/tests/stats-api.spec.ts:5"}, patterntest.DeployFindings(t, "test-auth-scheme-drift", map[string]string{
		"backend/server/auth.go": cookieAuthServer,
		"backend/server/api_test.go": `package server

func request(token string) *http.Request {
	req := httptest.NewRequest("GET", "/api/stats", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}
`,
		"frontend/e2e/tests/stats-api.spec.ts": `let headers: Record<string, string>
test.beforeAll(async () => {
  const token = await signTestToken('admin@example.test')
  headers = {
    'Authorization': ` + "`Bearer ${token}`" + `,
  }
})
`,
		"frontend/src/api.ts": `const headers = { Authorization: ` + "`Bearer ${token}`" + ` }
`,
	}))
	// The server reads the header too (directly or by a constant), or has no
	// cookie authentication.
	for name, server := range map[string]string{
		"header": cookieAuthServer + `
func bearer(r *http.Request) string { return r.Header.Get("Authorization") }
`,
		"constant": cookieAuthServer + `
const headerAuth = "Authorization"

func bearer(r *http.Request) string { return r.Header.Get(headerAuth) }
`,
		"no cookie": `package server

func ping() {}
`,
		// The header is read inside a library function, which the project's
		// files do not show.
		"library bearer": strings.Replace(cookieAuthServer, `import "net/http"`, `import (
	"net/http"

	"example.com/kit/authhdr"
)`, 1) + `
func serviceToken(r *http.Request) string { return authhdr.BearerToken(r) }
`,
		"local extractor": cookieAuthServer + `
func token(r *http.Request) (string, bool) { return extractBearer(r) }
`,
	} {
		assert.Empty(t, patterntest.DeployFindings(t, "test-auth-scheme-drift", map[string]string{
			"backend/server/auth.go": server,
			"frontend/e2e/stats.spec.ts": `const headers = { Authorization: ` + "`Bearer ${token}`" + ` }
`,
		}), name)
	}
	// A bearer token the server sends to another service, a token helper
	// that reads a cookie, a declaration or a comment is no reading of the
	// incoming header.
	for name, server := range map[string]string{
		"outgoing token": cookieAuthServer + `
func callBilling(req *http.Request) { req.Header.Set("X-Trace", "1"); _ = getBearerToken() }
`,
		"cookie helper": cookieAuthServer + `
func session(r *http.Request) string { return readBearerCookie(r) }
`,
		"declaration": cookieAuthServer + `
func BearerToken(r *http.Request) string { return "" }
`,
		"comment": cookieAuthServer + `
// Unlike BearerToken(r), the service reads the session cookie.
func noop() {}
`,
	} {
		assert.Equal(t, []string{"frontend/e2e/stats.spec.ts:1"}, patterntest.DeployFindings(t, "test-auth-scheme-drift", map[string]string{
			"backend/server/auth.go": server,
			"frontend/e2e/stats.spec.ts": `const headers = { Authorization: ` + "`Bearer ${token}`" + ` }
`,
		}), name)
	}
}

// The template is dropped and created under a fixed name behind a
// sync.Once only; a helper holding an advisory lock is fine.
func TestTestSharedDBRecreatedWithoutCrossProcessLock(t *testing.T) {
	assert.Equal(t, []string{"testdb/testdb.go:23"}, patterntest.DeployFindings(t, "test-shared-db-recreated-without-cross-process-lock", map[string]string{
		"testdb/testdb.go": `package testdb

import (
	"database/sql"
	"fmt"
	"sync"
	"testing"
)

const templateName = "app_test_template"

var once sync.Once

func Template(t *testing.T, db *sql.DB) {
	once.Do(func() {
		if err := create(db); err != nil {
			t.Fatal(err)
		}
	})
}

func create(db *sql.DB) error {
	if _, err := db.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s", templateName)); err != nil {
		return err
	}
	_, err := db.Exec(fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", templateName, "app"))
	return err
}
`,
		"locked/testdb.go": `package locked

import (
	"database/sql"
	"fmt"
	"testing"
)

const templateName = "app_test_template"

func Template(t *testing.T, db *sql.DB) {
	db.Exec("SELECT pg_advisory_lock(1)")
	db.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s", templateName))
	db.Exec(fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s", templateName, "app"))
}
`,
	}))
}
