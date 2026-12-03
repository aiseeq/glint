package duplication

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// newPayoutCode takes no parameters: it draws a code of random letters.
const newPayoutCode = `package project

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

func newPayoutCode() (string, error) {
	const letters = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	code := make([]byte, 8)
	for i := range code {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			return "", fmt.Errorf("draw a letter of the code: %w", err)
		}
		code[i] = letters[n.Int64()]
	}
	return string(code), nil
}
`

// A function without parameters is compared as one with them, with a peer of
// the project and with a library it requires.
func TestDuplicateFuncOfLibraryComparesFunctionsWithoutParameters(t *testing.T) {
	const copied = "newLinkCode"
	rename := func(s string) string { return strings.ReplaceAll(s, "newPayoutCode", copied) }
	for name, tc := range map[string]struct {
		source string
		found  string
	}{
		"exact":            {rename(newPayoutCode), "duplicates function newPayoutCode"},
		"other names":      {strings.NewReplacer("letters", "alphabet", "code[i]", "out[i]", "code :=", "out :=", "range code", "range out", "string(code)", "string(out)").Replace(rename(newPayoutCode)), "duplicates function newPayoutCode"},
		"another alphabet": {rename(strings.Replace(newPayoutCode, "ABCDEFGHJKMNPQRSTUVWXYZ23456789", "0123456789", 1)), ""},
		"another length":   {rename(strings.Replace(newPayoutCode, "8)", "16)", 1)), ""},
		"another function": {"package project\n\nimport \"os\"\n\nfunc newLinkCode() (string, error) {\n\thost, err := os.Hostname()\n\tif err != nil {\n\t\treturn \"\", err\n\t}\n\treturn host, nil\n}\n", ""},
		"a method":         {strings.Replace(rename(newPayoutCode), "func newLinkCode", "type bot struct{}\n\nfunc (b bot) newLinkCode", 1), ""},
	} {
		t.Run(name, func(t *testing.T) {
			rulestest.IsolateUserCache(t, t.TempDir())
			t.Setenv("GOWORK", "off")
			peers := t.TempDir()
			writePeerModule(t, filepath.Join(peers, "project-a"), "example.com/owner/a", newPayoutCode)
			project := filepath.Join(peers, "project-b")
			writePeerModule(t, project, "example.com/owner/b", tc.source)
			ctx := loadLibraryTestProject(t, project, project, tc.source)
			rule := NewDuplicateFuncOfLibraryRule()
			require.NoError(t, rule.Configure(map[string]any{"peer_roots": []string{filepath.Join(peers, "*")}}))
			violations, err := rule.AnalyzeGoProject(ctx)
			require.NoError(t, err)
			if tc.found == "" {
				assert.Empty(t, violations)
				return
			}
			require.Len(t, violations, 1)
			assert.Contains(t, violations[0].Message, tc.found)
		})
	}
	for name, tc := range map[string]struct {
		edit  func(string) string
		found string
	}{
		"exact": {func(s string) string { return s }, "duplicates function CleanReference"},
		"a step less": {func(s string) string {
			return strings.Replace(s, "\tvalue = strings.ReplaceAll(value, \" \", \"\")\n", "", 1)
		}, ""},
	} {
		noParams := strings.NewReplacer("(raw string)", "()", "strings.TrimSpace(raw)", "strings.TrimSpace(os.Getenv(\"REF\"))", "import \"strings\"", "import (\n\t\"os\"\n\t\"strings\"\n)").Replace(libraryReferenceSource)
		violations := nearLibraryFindings(t, noParams, tc.edit(strings.NewReplacer("CleanReference", "tidyReference", "package lib", "package app").Replace(noParams)))
		if tc.found == "" {
			assert.Empty(t, violations, name)
			continue
		}
		require.Len(t, violations, 1, name)
		assert.Contains(t, violations[0].Message, tc.found, name)
	}
	near := nearLibraryFindings(t, `package lib

import (
	"crypto/sha256"
	"crypto/subtle"
	"os"
)

func MatchKey() int {
	digest := sha256.Sum256([]byte(os.Getenv("KEY")))
	matched := -1
	for i, known := range os.Args {
		if subtle.ConstantTimeCompare(digest[:], []byte(known)) == 1 {
			matched = i
		}
	}
	return matched
}
`, `package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"os"
)

func payprovKey() *string {
	digest := sha256.Sum256([]byte(os.Getenv("KEY")))
	var matched *string
	for _, known := range os.Args {
		if subtle.ConstantTimeCompare(digest[:], []byte(known)) == 1 {
			matched = &known
		}
	}
	return matched
}
`)
	require.Len(t, near, 1)
	assert.Contains(t, near[0].Message, "Function payprovKey is a near copy")
	exported := strings.ReplaceAll(strings.ReplaceAll(newPayoutCode, "newPayoutCode", "NewPayoutCode"), "package project", "package lib")
	local := strings.ReplaceAll(rename(newPayoutCode), "package project", "package app")
	violations := nearLibraryFindings(t, exported, local)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "duplicates function NewPayoutCode")
}

// An init and a blank function are no functions to call.
func TestDuplicateFuncOfLibraryIgnoresUncallable(t *testing.T) {
	for _, name := range []string{"init()", "_()", "_(n int)"} {
		t.Run(name, func(t *testing.T) { checkUncallableIgnored(t, name) })
	}
}

func checkUncallableIgnored(t *testing.T, decl string) {
	t.Helper()
	rulestest.IsolateUserCache(t, t.TempDir())
	t.Setenv("GOWORK", "off")
	source := strings.NewReplacer("func newPayoutCode() (string, error) {", "func "+decl+" {", "return \"\", fmt.Errorf(\"draw a letter of the code: %w\", err)", "panic(err)", "\treturn string(code), nil", "\tfmt.Println(string(code))").Replace(newPayoutCode)
	peers := t.TempDir()
	for _, name := range []string{"a", "b"} {
		writePeerModule(t, filepath.Join(peers, name), "example.com/owner/"+name, source)
	}
	project := filepath.Join(peers, "b")
	_, err := os.Stat(filepath.Join(project, "go.mod"))
	require.NoError(t, err)
	ctx := loadLibraryTestProject(t, project, project, source)
	rule := NewDuplicateFuncOfLibraryRule()
	require.NoError(t, rule.Configure(map[string]any{"peer_roots": []string{filepath.Join(peers, "*")}}))
	violations, err := rule.AnalyzeGoProject(ctx)
	require.NoError(t, err)
	assert.Empty(t, violations)
}
