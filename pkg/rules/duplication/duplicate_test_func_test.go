package duplication

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

const testKeyImports = `
import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)
`

// testKeyHelper is a helper that writes a key, with its name and the text of
// its first failure.
func testKeyHelper(name, failure string) string {
	return `
func ` + name + `(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		` + failure + `
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
`
}

func TestDuplicateFuncAcrossPackagesTestHelpers(t *testing.T) {
	first := "package alpha\n" + testKeyImports + testKeyHelper("makeKeyPEM", `t.Fatalf("generate key: %v", err)`)
	second := func(body string) map[string]string {
		return map[string]string{
			"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
			"alpha/alpha_test.go": first, "beta/beta_test.go": body,
		}
	}
	beta := "package beta\n" + testKeyImports
	small := func(pkg, name string) string {
		return "package " + pkg + "\n\nimport (\n\t\"testing\"\n\t\"time\"\n)\n\nfunc " + name + `(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.DateOnly, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}
`
	}
	comparesError := func(compared string) string {
		return `
import (
	"strings"
	"testing"
)

func requireErrors(t *testing.T, first, second error, parts []string) {
	t.Helper()
	if first == nil || second == nil {
		t.Fatalf("errors %v and %v", first, second)
	}
	for _, part := range parts {
		if !strings.Contains(` + compared + `.Error(), part) {
			t.Fatalf("error has no %q", part)
		}
	}
	if len(parts) == 0 && strings.TrimSpace(first.Error()) == strings.TrimSpace(second.Error()) {
		t.Fatal("one error twice")
	}
}
`
	}
	ownName := func(pkg string) string {
		return "package " + pkg + "\n" + testKeyImports + "\nconst keyBits = 1024\n" +
			testKeyHelper("makeKeyPEM", `t.Fatalf("generate key of %d: %v", keyBits, err)`+"\n\t\tpanic(keyBits)")
	}
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"copy under another name", second(beta + testKeyHelper("newTestKeyPEM", `t.Fatalf("generate key: %v", err)`)), []string{"beta/beta_test.go:11"}},
		{"copy with another failure message", second(beta + testKeyHelper("newTestKeyPEM", `t.Fatal("generate RSA key", err)`)), []string{"beta/beta_test.go:11"}},
		{"copy in an external test package", second("package beta_test\n" + testKeyImports + testKeyHelper("newTestKeyPEM", `t.Fatal(err)`)), []string{"beta/beta_test.go:11"}},
		{"failure that lets the test go on", second(beta + testKeyHelper("makeKeyPEM", `t.Errorf("generate key: %v", err)`)), nil},
		{"text of the same error compared", map[string]string{
			"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
			"alpha/alpha_test.go": "package alpha\n" + comparesError("first"),
			"beta/beta_test.go":   "package beta\n" + comparesError("first"),
		}, []string{"beta/beta_test.go:8"}},
		{"text of another error compared", map[string]string{
			"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
			"alpha/alpha_test.go": "package alpha\n" + comparesError("first"),
			"beta/beta_test.go":   "package beta\n" + comparesError("second"),
		}, nil},
		{"one name, another body", second(beta + `
func makeKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
`), nil},
		{"helper of a few lines", map[string]string{
			"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
			"alpha/alpha_test.go": small("alpha", "mustDate"), "beta/beta_test.go": small("beta", "parseDate"),
		}, nil},
		{"name of the package itself", map[string]string{
			"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
			"alpha/alpha_test.go": ownName("alpha"), "beta/beta_test.go": ownName("beta"),
		}, nil},
		{"test go test runs", map[string]string{
			"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
			"alpha/alpha_test.go": "package alpha\n" + testKeyImports + testKeyHelper("TestKey", "t.Fatal(err)"),
			"beta/beta_test.go":   beta + testKeyHelper("TestKey", "t.Fatal(err)"),
		}, nil},
		{"packages of two files each", map[string]string{
			"alpha/alpha.go": "package alpha\n", "alpha/alpha_test.go": first,
			"alpha/second_test.go": "package alpha_test\n" + testKeyImports + testKeyHelper("otherKeyPEM", "t.Fatal(err)"),
		}, nil},
		{"file of the package and its test", map[string]string{
			"alpha/alpha.go": "package alpha\n", "alpha/alpha_test.go": first,
			"beta/beta.go": beta + testKeyHelper("KeyPEM", `t.Fatalf("generate key: %v", err)`),
		}, nil},
		{"suppressed", second(beta + "\n//nolint:duplicate-func-across-packages // the packages may not share code" +
			testKeyHelper("newTestKeyPEM", `t.Fatal(err)`)), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.want, rulestest.ProjectRulePlaces(t, NewDuplicateFuncAcrossPackagesRule(), tt.files))
		})
	}
}

// testHelperPair is a module where packages alpha and beta have a test file
// each.
func testHelperPair(alpha, beta string) map[string]string {
	return map[string]string{
		"alpha/alpha.go": "package alpha\n", "beta/beta.go": "package beta\n",
		"alpha/alpha_test.go": "package alpha\n" + alpha, "beta/beta_test.go": "package beta\n" + beta,
	}
}

// headerHelper is a helper with a literal of an imported type; declarations
// of the package follow the helper.
func headerHelper(key, declarations string) string {
	return `
import (
	"net/http"
	"strings"
	"testing"
)

func signedRequest(t *testing.T, url, sig string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = http.Header{` + key + `: {sig}, "Accept": {"application/json"}}
	if len(req.Header) != 2 {
		t.Fatal("headers")
	}
	return req
}
` + declarations
}

// dotImport adds the package under test to the imports of a helper, its names
// without a prefix.
func dotImport(name, helper string) string {
	return strings.Replace(helper, "import (\n", "import (\n\t. \"example.com/rulestest/"+name+"\"\n", 1)
}

// cookieHelper is a helper with a struct literal of an imported type, its value
// a parameter of the given name.
func cookieHelper(param string) string {
	helper := strings.Replace(headerHelper(`"X-A"`, ""), "url, sig string", "url, "+param+" string", 1)
	helper = strings.Replace(helper, "{sig}", "{"+param+"}", 1)
	return strings.Replace(helper, "\treturn req\n", "\treq.AddCookie(&http.Cookie{Name: "+param+"})\n\treturn req\n", 1)
}

// renamedImport gives net/http another name in a helper.
func renamedImport(helper string) string {
	return strings.ReplaceAll(strings.Replace(helper, `"net/http"`, `web "net/http"`, 1), "http.", "web.")
}

// keysHelper is a helper that keys a literal of an imported type by its
// parameters.
func keysHelper(params, first, second string) string {
	helper := strings.Replace(headerHelper(first, ""), "url, sig string", "url, sig, "+params+" string", 1)
	return strings.Replace(helper, `"Accept": {"application/json"}`, second+`: {"application/json"}`, 1)
}

// rowsHelper is a helper with literals that leave their type out.
func rowsHelper(element, key, declarations string) string {
	return `
import (
	"strings"
	"testing"
)

func roleRows(t *testing.T, name string) []` + element + ` {
	t.Helper()
	rows := []` + element + `{{` + key + `: "x"}, {` + key + `: strings.TrimSpace(name)}, {` + key + `: strings.ToUpper(name)}}
	if len(rows) != 3 || strings.Contains(name, "x") {
		t.Fatal("rows")
	}
	for range rows {
		name = strings.TrimSpace(name) + strings.Repeat("x", 3)
	}
	return rows
}
` + declarations
}

// The key of a literal is compared as written only when it is a field: a
// constant of the package is another value in every package.
func TestDuplicateFuncAcrossPackagesTestHelperLiteralKeys(t *testing.T) {
	const fields, constants = "struct{ role string }", "map[string]string"
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"constant in a map of an imported type", testHelperPair(
			headerHelper("sigHeader", "\nconst sigHeader = \"X-A\"\n"), headerHelper("sigHeader", "\nconst sigHeader = \"X-B\"\n")), nil},
		{"exported constant of a plain file", map[string]string{
			"alpha/key.go": "package alpha\n\nconst SigHeader = \"X-A\"\n", "alpha/alpha_test.go": "package alpha\n" + headerHelper("SigHeader", ""),
			"beta/key.go": "package beta\n\nconst SigHeader = \"X-B\"\n", "beta/beta_test.go": "package beta\n" + headerHelper("SigHeader", ""),
		}, nil},
		{"constant of the package imported with a dot", map[string]string{
			"alpha/key.go": "package alpha\n\nconst SigHeader = \"X-A\"\n", "alpha/alpha_test.go": "package alpha_test\n" + dotImport("alpha", headerHelper("SigHeader", "")),
			"beta/key.go": "package beta\n\nconst SigHeader = \"X-B\"\n", "beta/beta_test.go": "package beta_test\n" + dotImport("beta", headerHelper("SigHeader", "")),
		}, nil},
		{"parameters as keys in another order", testHelperPair(keysHelper("first, second", "first", "second"), keysHelper("second, first", "first", "second")), nil},
		{"parameters as keys by another name", testHelperPair(keysHelper("first, second", "first", "second"), keysHelper("a, b", "a", "b")), []string{"beta/beta_test.go:9"}},
		{"field in a file with a renamed import", testHelperPair(renamedImport(cookieHelper("sig")), renamedImport(cookieHelper("sig"))), []string{"beta/beta_test.go:9"}},
		{"parameter named as a field", testHelperPair(cookieHelper("sig"), cookieHelper("Name")), []string{"beta/beta_test.go:9"}},
		{"text in a map of an imported type", testHelperPair(headerHelper(`"X-A"`, ""), headerHelper(`"X-A"`, "")), []string{"beta/beta_test.go:9"}},
		{"constant in a map without its type", testHelperPair(
			rowsHelper(constants, "role", "\nconst role = \"a\"\n"), rowsHelper(constants, "role", "\nconst role = \"b\"\n")), nil},
		{"field in a struct without its type", testHelperPair(rowsHelper(fields, "role", ""), rowsHelper(fields, "role", "")), []string{"beta/beta_test.go:8"}},
		{"field named as a constant of the package", testHelperPair(
			rowsHelper(fields, "role", "\nconst role = 1\n"), rowsHelper(fields, "role", "\nconst role = 2\n")), []string{"beta/beta_test.go:8"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.want, rulestest.ProjectRulePlaces(t, NewDuplicateFuncAcrossPackagesRule(), tt.files))
		})
	}
}

// boundsHelper is a helper that reads a string at two constants of its own.
func boundsHelper(first, second string) string {
	return `
import (
	"strings"
	"testing"
)

func pickPart(t *testing.T, s string) string {
	t.Helper()
	const lo = 1
	const hi = 5
	if len(s) < 6 {
		t.Fatal("short")
	}
	s = strings.TrimSpace(s) + strings.Repeat("y", 5)
	if s[` + first + `] == 'x' {
		return s[` + first + `:]
	}
	return s[` + second + `:] + strings.ToUpper(s)
}
`
}

// logHelper is a function that reports through its first parameter.
func logHelper(imported, param, first, second string) string {
	return `
import (
	"strings"
	` + imported + `
)

func publish(` + param + `, name string) string {
	name = strings.TrimSpace(name) + strings.Repeat("x", 3)
	if strings.Contains(name, "deleted") {
		sink.Log(` + first + `)
		name = strings.ToUpper(name)
	}
	if strings.Contains(name, "missing") {
		sink.Error(` + second + `)
		name = strings.ToLower(name)
	}
	return name + strings.Repeat("y", 2)
}
`
}

func TestDuplicateFuncAcrossPackagesTestHelperBodies(t *testing.T) {
	keyHelper := func(prefix, signature string) string {
		return strings.Replace(testKeyImports+testKeyHelper("makeKeyPEM", "t.Fatal(err)"), "func makeKeyPEM(t *testing.T)", prefix+"func "+signature, 1)
	}
	initializer := `
import "strings"

func init() {
	name := strings.TrimSpace(" a ") + strings.Repeat("x", 3)
	if strings.Contains(name, "deleted") {
		name = strings.ToUpper(name) + strings.Repeat("z", 2)
	}
	if strings.Contains(name, "missing") {
		name = strings.ToLower(name) + strings.Repeat("y", 2)
	}
	if name == strings.ToTitle(name) {
		panic(name)
	}
}
`
	const pool = `
import (
	"strings"
	"testing"

	"example.com/third/mockdb/v4"
)

func newPool(t *testing.T, name string) *mockdb.Pool {
	t.Helper()
	p, err := mockdb.New(strings.TrimSpace(name))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name == "" {
		t.Fatal("name")
	}
	for i := range 3 {
		p.Name = p.Name + strings.Repeat("x", i)
	}
	return p
}
`
	const bus, tb = `"example.com/rulestest/bus"`, `"testing"`
	withBus := func(files map[string]string) map[string]string {
		files["bus/bus.go"] = "package bus\n\ntype Bus struct{}\n\nfunc (Bus) Log(args ...any) {}\n\nfunc (Bus) Error(args ...any) {}\n"
		return files
	}
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"constants of the helper", testHelperPair(boundsHelper("lo", "hi"), boundsHelper("lo", "hi")), []string{"beta/beta_test.go:8"}},
		{"constants of the helper swapped", testHelperPair(boundsHelper("lo", "hi"), boundsHelper("hi", "lo")), nil},
		{"messages of a test", testHelperPair(
			logHelper(tb, "sink testing.TB", `"a", 1`, "404"), logHelper(tb, "sink testing.TB", `"b"`, `500, "x"`)), []string{"beta/beta_test.go:8"}},
		{"messages of another type", withBus(testHelperPair(
			logHelper(bus, "sink bus.Bus", `"a", 1`, "404"), logHelper(bus, "sink bus.Bus", `"b"`, `500, "x"`))), nil},
		{"package named before its version", testHelperPair(pool, pool), []string{"beta/beta_test.go:10"}},
		{"function Go calls by itself", testHelperPair(initializer, initializer), nil},
		{"example go test runs", testHelperPair(keyHelper("", "ExampleKey(t *testing.T)"), keyHelper("", "ExampleKey(t *testing.T)")), nil},
		{"methods", testHelperPair(keyHelper("type suite struct{}\n\n", "(suite) key(t *testing.T)"), keyHelper("type suite struct{}\n\n", "(suite) key(t *testing.T)")), nil},
		{"generated file", map[string]string{
			"alpha/alpha.go": "package alpha\n", "alpha/alpha_test.go": "package alpha\n" + keyHelper("", "key(t *testing.T)"),
			"beta/beta.go": "package beta\n", "beta/beta_test.go": "// Code generated by tool. DO NOT EDIT.\n\npackage beta\n" + keyHelper("", "key(t *testing.T)"),
		}, nil},
		{"test data", map[string]string{
			"alpha/alpha.go": "package alpha\n", "alpha/alpha_test.go": "package alpha\n" + keyHelper("", "key(t *testing.T)"),
			"beta/beta.go": "package beta\n", "beta/testdata/beta_test.go": "package beta\n" + keyHelper("", "key(t *testing.T)"),
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.want, rulestest.ProjectRulePlaces(t, NewDuplicateFuncAcrossPackagesRule(), tt.files))
		})
	}
}

// A run on some of the files reports the copies in them and still names the
// original outside them.
func TestDuplicateFuncAcrossPackagesTestHelperReportScope(t *testing.T) {
	helper := testKeyImports + testKeyHelper("makeKeyPEM", "t.Fatal(err)")
	ctx := rulestest.Project(t, testHelperPair(helper, helper))
	for path, want := range map[string]int{"alpha/alpha_test.go": 0, "beta/beta_test.go": 1} {
		var scope []*core.FileContext
		for _, file := range ctx.Files {
			if file.RelPath == path {
				scope = append(scope, file)
			}
		}
		require.Len(t, scope, 1)
		ctx.SetReportFiles(scope)
		violations, err := NewDuplicateFuncAcrossPackagesRule().AnalyzeGoProject(ctx)
		require.NoError(t, err)
		assert.Len(t, violations, want, path)
	}
}

// The finding names the first copy; a copy of another module is not one.
func TestDuplicateFuncAcrossPackagesTestHelperNamesTheFirstCopy(t *testing.T) {
	helper := func(pkg, name string) string {
		return "package " + pkg + "\n" + testKeyImports + testKeyHelper(name, "t.Fatal(err)")
	}
	violations := rulestest.RunRuleOnFiles(t, NewDuplicateFuncAcrossPackagesRule(), map[string]string{
		"gamma/gamma.go": "package gamma\n", "gamma/gamma_test.go": helper("gamma", "gammaKey"),
		"alpha/alpha.go": "package alpha\n", "alpha/alpha_test.go": helper("alpha", "alphaKey"),
		"beta/beta.go": "package beta\n", "beta/beta_test.go": helper("beta", "betaKey"),
		"tool/go.mod": "module example.com/tool\n\ngo 1.24\n", "tool/tool.go": "package tool\n", "tool/tool_test.go": helper("tool", "toolKey"),
	})
	require.Len(t, violations, 2)
	for i, name := range []string{"betaKey", "gammaKey"} {
		assert.Equal(t, "Test helper "+name+" duplicates alphaKey of alpha/alpha_test.go — move it into a package for tests both can import", violations[i].Message)
	}
}
