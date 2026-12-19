package duplication

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const inlineExprLibrary = `package lib

import (
	"strings"
	"time"
)

func StartDay(t time.Time) time.Time {
	return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC)
}

func Closed(s string) bool { return s == "a" || s == "b" }
const ClosedMarker = "a"
func Recursive(s string) bool { return Recursive(s) || s == "a" || s == "b" }
func ClosedWithConst(s string) bool { return s == ClosedMarker || s == "b" || s == "c" }
func ManyInts(v int) bool { return v == 0 || v == 1 || v == 2 || v == 3 }
func Trim(s string) string { return strings.TrimSpace(s) }
func Prefix(s string) bool { return strings.HasPrefix(s, "a") || strings.HasPrefix(s, "b") }
func ArrayClosed(v [2]byte) bool { return len(v) == 2 && v[0] == 'a' && v[1] == 'b' }
func BoxClosed(s string) bool { return s == "a" || s == "b" || s == "c" }
func MoreClosed(s string) bool { return s == "a" || s == "b" || s == "c" || s == "d" }
func TimeFields(t time.Time) bool { return t.Year() > 2000 && t.Month() > 1 && t.Day() > 1 }
func Wide(ok bool, value string) bool { return ok && len(value) > 3 && strings.HasPrefix(value, "#") }
func Recent(ok bool, year, month int) bool { return ok && year > 2000 && month > 1 }
func Positive(ok bool, n int) bool { return ok && n > 0 && n < 5 && n != 3 && n != 4 }
func Divide(s string) bool { return s == s && s != "" && s == "a" }
func SameLocation(a, b *time.Location) bool { return a == b && a == b && a == b && a != nil }
func SameRepeatedLocation(a *time.Location) bool { return a == a && a == a && a == a && a != nil }
`

func TestDuplicateFuncOfLibraryInlineExprUTCField(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package projectA
import "time"
type record struct { Timestamp time.Time }
func payprov(r *record) time.Time {
  at := r.Timestamp.UTC()
  return time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
}

func different(r *record) time.Time {
  at := r.Timestamp.UTC()
  at = time.Now()
  return time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
}
func local(r *record) time.Time {
  at := r.Timestamp
  return time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "StartDay(at)")
}

func TestDuplicateFuncOfLibraryInlineExprUTCInLiteral(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package projectA
import "time"
type record struct { Timestamp time.Time }
func payprov(r *record) record {
  at := r.Timestamp.UTC()
  return record{Timestamp: time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)}
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "StartDay(at)")
}

func TestDuplicateFuncOfLibraryInlineExprUTCReassignment(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package projectA
import "time"
func payprov(now time.Time) time.Time {
 now = now.UTC()
 today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
 return today
}
func different(now time.Time) time.Time {
 now = now.UTC()
 now = time.Now()
 today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
 return today
}
func local(now time.Time) time.Time {
 today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
 return today
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "StartDay(now)")
}

func TestDuplicateFuncOfLibraryInlineExpr(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app

import (
	"time"
	"example.com/owner/lib"
)

func payprovStart(t time.Time) time.Time {
	return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC)
}

func payprovLocalDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func payprovClosed(s string) bool { return s == "a" || s == "b" }

func payprovCall(t time.Time) time.Time { return lib.StartDay(t) }
`)
	require.Len(t, violations, 3)
	messages := []string{violations[0].Message, violations[1].Message, violations[2].Message}
	assert.Contains(t, strings.Join(messages, "\n"), "StartDay")
	assert.Contains(t, strings.Join(messages, "\n"), "Closed")
	assert.Contains(t, strings.Join(messages, "\n"), "lib.StartDay(")
}

func TestDuplicateFuncOfLibraryInlineExprNeighbours(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app

import (
	"time"
)

func payprovDifferentConst(t time.Time) time.Time { return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 1, 0, 0, 0, time.UTC) }
func payprovDifferentField(t time.Time) time.Time { return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Year(), 0, 0, 0, 0, time.UTC) }
func payprovDifferentOrder(t time.Time) time.Time { return time.Date(t.UTC().Day(), t.UTC().Month(), t.UTC().Year(), 0, 0, 0, 0, time.UTC) }
func payprovDifferentOp(s string) bool { return s == "a" && s == "b" }
func payprovBelow(s string) bool { return s == "a" }
func payprovImpure(t time.Time) time.Time { return time.Date(time.Now().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
func payprovRepeatedNow() time.Time { return time.Date(time.Now().UTC().Year(), time.Now().UTC().Month(), time.Now().UTC().Day(), 0, 0, 0, 0, time.UTC) }
func payprovArrayConversion(s []byte) bool { return len([2]byte(s)) == 2 && [2]byte(s)[0] == 'a' && [2]byte(s)[1] == 'b' }
func payprovTwoValues(t time.Time) time.Time { return time.Date(t.UTC().Year(), time.Now().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
func payprovLocalWrite(t time.Time) time.Time { u := t.UTC(); u = time.Now(); return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC) }
func payprovProjectCall(t time.Time) time.Time { return time.Date(PayprovHelper(t).UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
func payprovRepeatedProjectCall(t time.Time) time.Time { return time.Date(PayprovHelper(t).UTC().Year(), PayprovHelper(t).UTC().Month(), PayprovHelper(t).UTC().Day(), 0, 0, 0, 0, time.UTC) }
func PayprovHelper(t time.Time) time.Time { return t }
func payprovClosureWrite(t time.Time) time.Time { u := t; change := func() { u = time.Now() }; _ = change; return time.Date(u.UTC().Year(), u.UTC().Month(), u.UTC().Day(), 0, 0, 0, 0, time.UTC) }
func payprovDifferentArgument(s, other string) bool { return s == "a" || other == "b" }
type InlineBox struct { Value string }
func payprovValueField(b InlineBox) bool { return b.Value == "a" || b.Value == "b" || b.Value == "c" }
func payprovPointerField(b *InlineBox) bool { return b.Value == "a" || b.Value == "b" || b.Value == "c" }
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "BoxClosed")
}

func TestDuplicateFuncOfLibraryInlineExprReportsLargest(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
func payprovNested(s string) bool { return (s == "a" || s == "b") || s == "c" || s == "d" }
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "MoreClosed")
}

func TestDuplicateFuncOfLibraryInlineExprWholeFunctionTakesPriority(t *testing.T) {
	lib := `package lib
import (
	"strings"
	"time"
)
func NormalizeAmount(raw string) string {
	value := strings.TrimSpace(raw)
	value = strings.ReplaceAll(value, ",", "")
	value = strings.ReplaceAll(value, " ", "")
	if value == "" { return "0" }
	if strings.HasPrefix(value, ".") { value = "0" + value }
	if strings.HasSuffix(value, ".") { value += "0" }
	return value
}
func StartDay(t time.Time) time.Time { return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
`
	project := `package app
import (
	"strings"
	"time"
)
func payprovAll(raw string, t time.Time) string {
	value := strings.TrimSpace(raw)
	value = strings.ReplaceAll(value, ",", "")
	value = strings.ReplaceAll(value, " ", "")
	if value == "" { return "0" }
	if strings.HasPrefix(value, ".") { value = "0" + value }
	if strings.HasSuffix(value, ".") { value += "0" }
	_ = time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC)
	return value
}
`
	violations := nearLibraryFindings(t, lib, project)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "NormalizeAmount")
}

func TestDuplicateFuncOfLibraryInlineExprNamedTypesDiffer(t *testing.T) {
	lib := `package lib
type InlineCount int
func AddCount(v InlineCount) InlineCount { return v + 1 + 2 + 3 + 4 }
func HasInlineCount(v InlineCount) bool { return v == 1 || v == 2 || v == 3 }
`
	violations := nearLibraryFindings(t, lib, `package app

type InlineCount int

func payprovAdd(v InlineCount) InlineCount { return v + 1 + 2 + 3 + 4 }
`)
	assert.Empty(t, violations)

	violations = nearLibraryFindings(t, lib, `package app
type InlineCount int
func payprovHas(v InlineCount) bool { return v == 1 || v == 2 || v == 3 }
`)
	assert.Empty(t, violations)

	violations = nearLibraryFindings(t, inlineExprLibrary, `package app

type InlineText string

func payprovClosed(s InlineText) bool { return s == "a" || s == "b" }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprParameterTypeMustMatch(t *testing.T) {
	m, e := inlineExprTestMatcher(t, "v", 1)
	assert.False(t, m.match(&inlineExprNode{Kind: "param", Param: 0, Type: "example.com/lib.InlineCount"}, e))
	assert.True(t, m.match(&inlineExprNode{Kind: "param", Param: 0, Type: "example.com/inline.InlineCount"}, e))
}

func TestDuplicateFuncOfLibraryInlineExprNonParameterNodeTypeMustMatch(t *testing.T) {
	m, e := inlineExprTestMatcher(t, "v == v", 1)
	param := &inlineExprNode{Kind: "param", Param: 0, Type: "example.com/inline.InlineCount"}
	assert.False(t, m.match(&inlineExprNode{Kind: "binary", Text: "==", Type: "string", Args: []*inlineExprNode{param, param}}, e))
	m.args = make([]ast.Expr, 1)
	assert.True(t, m.match(&inlineExprNode{Kind: "binary", Text: "==", Type: "bool", Args: []*inlineExprNode{param, param}}, e))
}

// inlineExprTestMatcher is a matcher of the expression source over a variable
// v of a named type, with params arguments.
func inlineExprTestMatcher(t *testing.T, source string, params int) (*inlineExprSiteMatcher, ast.Expr) {
	t.Helper()
	file, info := inlineExprTypecheck(t, "package inline\ntype InlineCount int\nfunc f(v InlineCount) any { return "+source+" }\n")
	var e ast.Expr
	ast.Inspect(file, func(n ast.Node) bool {
		if ret, ok := n.(*ast.ReturnStmt); ok {
			e = ret.Results[0]
		}
		return true
	})
	require.NotNil(t, e)
	return &inlineExprSiteMatcher{info: info, args: make([]ast.Expr, params)}, e
}

func TestDuplicateFuncOfLibraryInlineExprUntypedArgumentTypeDiffers(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
func payprovIntLiterals() bool { return 1 == 0 || 1 == 1 || 1 == 2 || 1 == 3 }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprBelowThreshold(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import "strings"
func payprovTrim(s string) string { return strings.TrimSpace(s) }
`)
	assert.Empty(t, violations)
}

// A call of a function of the library is no call of the grammar, an exported
// constant is the same object for the library and the project.
func TestDuplicateFuncOfLibraryInlineExprPackageObjects(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app

import "example.com/owner/lib"

func payprovRecursive(s string) bool { return lib.Recursive(s) || s == "a" || s == "b" }
func payprovConst(s string) bool { return s == lib.ClosedMarker || s == "b" || s == "c" }
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "ClosedWithConst")
}

func TestDuplicateFuncOfLibraryInlineExprRejectsPrivateLibraryObject(t *testing.T) {
	lib := `package lib
func hidden(s string) bool { return s == "a" }
func Closed(s string) bool { return hidden(s) || s == "b" || s == "c" || s == "d" }
`
	violations := nearLibraryFindings(t, lib, `package app
func hidden(s string) bool { return s == "a" }
func payprovClosed(s string) bool { return hidden(s) || s == "b" || s == "c" || s == "d" }
`)
	assert.Empty(t, violations)

	lib = `package lib
const hiddenStatus = "a"
func Closed(s string) bool { return s == hiddenStatus || s == "b" || s == "c" }
`
	violations = nearLibraryFindings(t, lib, `package app
const hiddenStatus = "a"
func payprovClosed(s string) bool { return s == hiddenStatus || s == "b" || s == "c" }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprLibraryEligibility(t *testing.T) {
	lib := `package lib
import "time"
var packageValue = "a"
func hidden(s string) bool { return s == "a" || s == "b" || s == "c" }
func Variadic(s ...string) bool { return s[0] == "a" || s[0] == "b" || s[0] == "c" }
func Generic[T ~string](s T) bool { return s == "a" || s == "b" || s == "c" }
func ImpureLocal(s, n int) bool { value := s << n; return value > 0 && value < 5 && value != 3 && value != 4 }
func ClockLocal(s string) bool { value := time.Now().String(); return value == s && s == "a" && s != "b" }
`
	violations := nearLibraryFindings(t, lib, `package app
import "time"
var packageValue = "a"
func payprovHidden(s string) bool { return s == "a" || s == "b" || s == "c" }
func payprovVariadic(s ...string) bool { return s[0] == "a" || s[0] == "b" || s[0] == "c" }
func payprovGeneric[T ~string](s T) bool { return s == "a" || s == "b" || s == "c" }
func payprovImpureLocal(s, n int) bool { value := s << n; if value == 0 { return false }; return value > 0 && value < 5 && value != 3 && value != 4 }
func payprovClockLocal(s string) bool { value := time.Now().String(); if value == "" { return false }; return value == s && s == "a" && s != "b" }
`)
	assert.Empty(t, violations)
}

// A local of the library out of the grammar, here a shift, refuses the
// function; so does a division by a variable, which panics on zero before
// the expression runs; a division by a constant is arithmetic of the grammar.
func TestDuplicateFuncOfLibraryInlineExprRejectsImpureLibraryLocal(t *testing.T) {
	fd, info := inlineExprTypecheckFunction(t, `package lib
func Impure(s, n int) bool { value := s << n; return value > 0 && value < 5 && value != 3 && value != 4 }
`)
	_, ok := inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.False(t, ok)
	fd, info = inlineExprTypecheckFunction(t, `package lib
func Ratio(s, n int) bool { value := s / n; return value > 0 && value < 5 && value != 3 && value != n }
`)
	_, ok = inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.False(t, ok)
	fd, info = inlineExprTypecheckFunction(t, `package lib
func Half(s, n int) bool { value := s / 2; return value > 0 && value < 5 && value != 3 && value != n }
`)
	_, ok = inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.True(t, ok)
}

func TestDuplicateFuncOfLibraryInlineExprAcceptsPureLibraryLocal(t *testing.T) {
	fd, info := inlineExprTypecheckFunction(t, `package lib
func Closed(s string) bool { value := s; return value == "a" && value != "b" && value != "c" && value != "d" }
`)
	_, ok := inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.True(t, ok)
}

func TestDuplicateFuncOfLibraryInlineExprPackageVariableIsNotLocal(t *testing.T) {
	file, info := inlineExprTypecheck(t, `package app
var packageValue int
func f(param int) { local := param; _ = local; _ = packageValue }
`)
	var local, packageValue types.Object
	ast.Inspect(file, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if id.Name == "local" && info.Defs[id] != nil {
			local = info.Defs[id]
		}
		if id.Name == "packageValue" && info.Uses[id] != nil {
			packageValue = info.Uses[id]
		}
		return true
	})
	require.NotNil(t, local)
	require.NotNil(t, packageValue)
	assert.True(t, inlineExprLocalVar(local.(*types.Var)))
	assert.False(t, inlineExprLocalVar(packageValue.(*types.Var)))
}

func TestDuplicateFuncOfLibraryInlineExprRejectsConstantLibraryExpression(t *testing.T) {
	fd, info := inlineExprTypecheckFunction(t, `package lib
func Constant(s string) bool { return (1 == 1 && 2 == 2) || (3 == 3 && 4 == 4) }
`)
	_, ok := inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
	assert.False(t, ok)
}

func TestDuplicateFuncOfLibraryInlineExprRejectsPrivateLibraryObjects(t *testing.T) {
	for _, source := range []string{
		`package lib
func Closed(s string) bool { return hidden(s) || s == "a" || s == "b" }
func hidden(s string) bool { return s == "a" || s == "b" || s == "c" }
`,
		`package lib
func Closed(s string) bool { return s == hidden || s == "b" || s == "c" }
const hidden = "a"
`,
		`package lib
var hidden = "a"
func Closed(s string) bool { return s == hidden || s == "b" || s == "c" }
`,
		`package lib
type hidden string
func Closed(s string) bool { return hidden(s) == hidden("a") || hidden(s) == hidden("b") || hidden(s) == hidden("c") }
`,
	} {
		fd, info := inlineExprTypecheckFunction(t, source)
		_, ok := inlineExprLibraryFunction(fd, info, "example.com/lib", "lib")
		assert.False(t, ok)
	}
}

func TestDuplicateFuncOfLibraryInlineExprRejectsUnlistedPureCallPackage(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import "fmt"
func payprovFmt(s string) bool { return fmt.Sprint(s) == "a" || fmt.Sprint(s) == "b" || fmt.Sprint(s) == "c" || fmt.Sprint(s) == "d" }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprRejectsUnlistedTimeMethod(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import "time"
func payprovRounded(t time.Time) bool { return t.Round(time.Hour).Year() > 2000 && t.Round(time.Hour).Month() > 1 && t.Round(time.Hour).Day() > 1 }
`)
	assert.Empty(t, violations)
}

func inlineExprTypecheckFunction(t *testing.T, source string) (*ast.FuncDecl, *types.Info) {
	t.Helper()
	file, info := inlineExprTypecheck(t, source)
	for _, decl := range file.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok {
			return fd, info
		}
	}
	t.Fatal("function declaration not found")
	return nil, nil
}

func inlineExprTypecheck(t *testing.T, source string) (*ast.File, *types.Info) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "inline.go", source, 0)
	require.NoError(t, err)
	info := &types.Info{Types: make(map[ast.Expr]types.TypeAndValue), Defs: make(map[*ast.Ident]types.Object), Uses: make(map[*ast.Ident]types.Object), Selections: make(map[*ast.SelectorExpr]*types.Selection), Scopes: make(map[ast.Node]*types.Scope)}
	_, err = (&types.Config{Importer: importer.Default()}).Check("example.com/inline", fset, []*ast.File{file}, info)
	require.NoError(t, err)
	return file, info
}

func TestDuplicateFuncOfLibraryInlineExprRejectsNonBasicConversionArgument(t *testing.T) {
	lib := `package lib
type Count int
func CountRange(v Count) bool { return v > 0 && v < 5 && v != 3 && v != 4 }
`
	violations := nearLibraryFindings(t, lib, `package app
import "example.com/owner/lib"
func payprovCount(v int) bool { return lib.Count(v) > 0 && lib.Count(v) < 5 && lib.Count(v) != 3 && lib.Count(v) != 4 }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprInternalPackageIsNotImportable(t *testing.T) {
	violations := nearLibraryFilesFindings(t, map[string]string{
		"lib.go": "package lib\n",
		"internal/shape/shape.go": `package shape
func Closed(s string) bool { return s == "a" || s == "b" || s == "c" }
`,
	}, `package app
func payprovClosed(s string) bool { return s == "a" || s == "b" || s == "c" }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprExcludedFromPeerMode(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/owner/lib\n\ngo 1.26\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "lib.go"), []byte(inlineExprLibrary), 0o644))
	entry, err := loadFunctionKeys(dir, false)
	require.NoError(t, err)
	require.Len(t, entry.InlineExpr, 12)
	peer, err := loadFunctionKeys(dir, true)
	require.NoError(t, err)
	assert.Empty(t, peer.InlineExpr)
}

func TestDuplicateFuncOfLibraryInlineExprSkipsLibraryProject(t *testing.T) {
	rulestest.IsolateUserCache(t, t.TempDir())
	root := t.TempDir()
	source := `package lib
import "time"
func StartDay(t time.Time) time.Time { return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
func localStartDay(t time.Time) time.Time { return time.Date(t.UTC().Year(), t.UTC().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
`
	writeLibraryTestModule(t, root, "example.com/owner/lib", map[string]string{"amount.go": source})
	ctx := loadLibraryTestProject(t, root, root, source)
	violations, err := NewDuplicateFuncOfLibraryRule().AnalyzeGoProject(ctx)
	require.NoError(t, err)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprPureArgumentBoundaries(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import (
	"strings"
	"time"
)
const payprovInlineConstant string = "x"
func payprovConstantArgument() bool { return strings.HasPrefix(string('x'), "a") || strings.HasPrefix(string('x'), "b") }
func payprovDivisionArgument(s string, n int) bool { return strings.Repeat(s, 1/n) == strings.Repeat(s, 1/n) && strings.Repeat(s, 1/n) != "" && strings.Repeat(s, 1/n) == "a" }
func payprovClockArgument(t time.Time) time.Time { return time.Date(t.UTC().Year(), time.Now().Month(), t.UTC().Day(), 0, 0, 0, 0, time.UTC) }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprPointerFieldSavedUTC(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import "time"
type InlineBox struct { Value string }
func payprovPointerField(b *InlineBox) bool { return b.Value == "a" || b.Value == "b" || b.Value == "c" }
type InlinePosition struct { EntryDateTime time.Time }
func payprovPointerEntryDay(position *InlinePosition) time.Time {
	entry := position.EntryDateTime.UTC()
	return time.Date(entry.Year(), entry.Month(), entry.Day(), 0, 0, 0, 0, time.UTC)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "StartDay(entry)")
}

func TestDuplicateFuncOfLibraryInlineExprGenericProjectParameterType(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
func payprovGeneric[T ~string](s T) bool { return s == "a" || s == "b" }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprImplicitResultConversion(t *testing.T) {
	lib := `package lib
type InlineResult interface { Inline() }
type InlineItem int
func ImplicitResult(s int) InlineResult { return InlineItem(s)+InlineItem(s)+InlineItem(s)+InlineItem(s) }
func (InlineItem) Inline() {}
`
	fd, info := inlineExprTypecheckFunction(t, lib)
	_, eligible := inlineExprLibraryFunction(fd, info, "example.com/owner/lib", "lib")
	assert.False(t, eligible)
	fd, info = inlineExprTypecheckFunction(t, lib)
	ret := fd.Body.List[len(fd.Body.List)-1].(*ast.ReturnStmt)
	assert.False(t, types.Identical(info.TypeOf(ret.Results[0]), info.Defs[fd.Name].Type().(*types.Signature).Results().At(0).Type()))
	violations := nearLibraryFindings(t, lib, `package app
import "example.com/owner/lib"
func payprovImplicitResult(s int) lib.InlineResult { return lib.InlineItem(s)+lib.InlineItem(s)+lib.InlineItem(s)+lib.InlineItem(s) }
`)
	assert.Empty(t, violations)
}

func TestDuplicateFuncOfLibraryInlineExprRejectsMovedPanicAndRepeatedPointerArgs(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import (
	"strings"
	"time"
)
func payprovWide(n int) bool {
	return n > 0 && len(strings.Repeat("ab", n)) > 3 && strings.HasPrefix(strings.Repeat("ab", n), "#")
}
func payprovRecent(has bool, p *time.Time) bool {
	return has && p.UTC().Year() > 2000 && p.UTC().Month() > 1
}
func payprovClockReceiver(has bool) bool {
	return has && time.Now().UTC().Year() > 2000 && time.Now().UTC().Month() > 1
}
func payprovRound(has bool, t time.Time) bool {
	return has && t.Round(time.Hour).Year() > 2000 && t.Month() > 1
}
func payprovInLocation(t time.Time) bool {
	return t.In(time.FixedZone("X", 3600)).Location() == time.FixedZone("X", 3600) &&
		t.In(time.FixedZone("X", 3600)).Location() == time.FixedZone("X", 3600) &&
		t.In(time.FixedZone("X", 3600)).Location() != nil
}
func payprovDivision(s string, n int) bool {
	return strings.Repeat(s, 1/n) == strings.Repeat(s, 1/n) && strings.Repeat(s, 1/n) != "" && strings.Repeat(s, 1/n) == "a"
}
func payprovDivisor(ok bool, n int) bool {
	return ok && 1/n > 0 && 1/n < 5 && 1/n != 3 && 1/n != 4
}
func payprovLocation() bool {
	return time.FixedZone("X", 3600) == time.FixedZone("X", 3600) &&
		time.FixedZone("X", 3600) == time.FixedZone("X", 3600) &&
		time.FixedZone("X", 3600) == time.FixedZone("X", 3600) &&
		time.FixedZone("X", 3600) != nil
}
func payprovRepeatedLocation() bool {
	return time.FixedZone("X", 3600) == time.FixedZone("X", 3600) &&
		time.FixedZone("X", 3600) == time.FixedZone("X", 3600) &&
		time.FixedZone("X", 3600) == time.FixedZone("X", 3600) &&
		time.FixedZone("X", 3600) != nil
}
func payprovLocalProjectCall(t time.Time) time.Time {
	u := PayprovHelper(t)
	return time.Date(u.UTC().Year(), u.UTC().Month(), u.UTC().Day(), 0, 0, 0, 0, time.UTC)
}
func PayprovHelper(t time.Time) time.Time { return t }
func payprovNonBasicConversion(v int) bool {
	return InlineCount(v) > 0 && InlineCount(v) < 5 && InlineCount(v) != 3 && InlineCount(v) != 4
}
type InlineCount int
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "StartDay(u)")
}

func TestDuplicateFuncOfLibraryInlineExprShadowedExpandedLocal(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import "time"
func payprovShadow(s, other time.Time) time.Time {
	entry := s.UTC()
	{
		s := other
		_ = s
		return time.Date(entry.Year(), entry.Month(), entry.Day(), 0, 0, 0, 0, time.UTC)
	}
}
func payprovClosureShadow(s, other time.Time) time.Time {
	entry := s.UTC()
	return func(s time.Time) time.Time {
		_ = s
		return time.Date(entry.Year(), entry.Month(), entry.Day(), 0, 0, 0, 0, time.UTC)
	}(other)
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "StartDay(entry)")
}

func TestDuplicateFuncOfLibraryInlineExprBareUntypedBoolean(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
func payprovBareIf(s string) bool {
	if s == "a" || s == "b" { return true }
	return false
}
`)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0].Message, "Closed")
	assert.Equal(t, typeText(types.Typ[types.Bool]), typeText(types.Default(types.Typ[types.UntypedBool])))
}

func TestDuplicateFuncOfLibraryInlineExprLocalDeclarationOrderAndScope(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
import "time"
func payprovLaterShadow(u, other time.Time) time.Time {
	{
		d := time.Date(u.UTC().Year(), u.UTC().Month(), u.UTC().Day(), 0, 0, 0, 0, time.UTC)
		u := other.UTC()
		_, _ = d, u
	}
	return u
}
func payprovSiblingBlock(u, other time.Time) time.Time {
	{ u := other.UTC(); _ = u }
	return time.Date(u.UTC().Year(), u.UTC().Month(), u.UTC().Day(), 0, 0, 0, 0, time.UTC)
}
func payprovIfInit(t, other time.Time) time.Time {
	if u := other.UTC(); t.Year() > 0 {
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
	return t
}
func payprovCaseLocal(t time.Time, n int) time.Time {
	switch n {
	case 1:
		u := t.UTC()
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	default:
		return t
	}
}
func payprovSelectLocal(t time.Time, ch <-chan int) time.Time {
	select {
	case n := <-ch:
		_ = n
		u := t.UTC()
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	default:
		return t
	}
}
func payprovLoopWrite(t time.Time, n int) time.Time {
	u := t.UTC()
	for i := 0; i < n; i++ {
		_ = time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		u = time.Now()
	}
	return t
}
`)
	require.Len(t, violations, 5)
	assert.Contains(t, violations[0].Message, "StartDay(u)")
	assert.Contains(t, violations[1].Message, "StartDay(u)")
}

func TestDuplicateFuncOfLibraryInlineExprSuppressed(t *testing.T) {
	violations := nearLibraryFindings(t, inlineExprLibrary, `package app
func payprovClosed(s string) bool {
	return s == "a" || s == "b" //nolint:duplicate-func-of-library // retained for compatibility
}
`)
	assert.Empty(t, violations)
}
