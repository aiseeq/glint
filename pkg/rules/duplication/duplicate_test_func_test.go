package duplication

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
