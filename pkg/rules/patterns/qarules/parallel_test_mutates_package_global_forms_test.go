package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

// Box.Bump writes through g++ alone and Box.Store through (g) = v alone, so
// each form of the writer index is needed by its own tests. Emb, EAlias, EVar
// and MakeExt reach the writer Bump of package ext through types of pkgx;
// InnerAlias and MakeInner reach the writer of its subdirectory inner.
var globalFormsState = `package pkgx
import ("sync"; "example.com/rulestest/ext"; "example.com/rulestest/pkgx/inner")
var g int
var cnt int
var mu sync.Mutex
type Box struct{ v int }
func (b *Box) Bump() { g++ }
func (b Box) Store(v int) { mu.Lock(); defer mu.Unlock(); (g) = v }
func (b *Box) Own() { b.v = 1 }
type Other struct{}
func (*Other) Bump() {}
func (Other) Store(int) {}
func Store(int) {}
type ID int
func (ID) Mark() { cnt += 1 }
func MakeBox() *Box { return &Box{} }
func Pair() (int, *Box) { return 0, &Box{} }
var Global Box
var GlobalPtr = &Box{}
type Wrap struct{ Box }
func SetG(v int) { g, cnt = v, v }
func Shadowed() { g := 1; g = 2; _ = g }
func Param(g int) { g = 3; _ = g }
type Gen[T any] struct{ v T }
func (*Gen[T]) Touch() { g = 2 }
func SetT[T any](T) { g = 4 }
func SetT2[K comparable, V any](K, V) { g = 5 }
type Emb struct{ ext.Box }
type EAlias = ext.Box
var EVar ext.Box
func MakeExt() *ext.Box { return &ext.Box{} }
func MakeGen[T any]() *Box { return &Box{} }
func RangeKey() { for g = range []int{1} {} }
func RangeValue() { for _, cnt = range []int{1} {} }
func RangeDefine() { for g := range []int{1} { _ = g } }
type InnerAlias = inner.T
func MakeInner() *inner.T { return &inner.T{} }
func GenBox[T any]() (T, *Box) { var z T; return z, &Box{} }
`

var globalFormsInner = `package inner
var n int
type T struct{}
func (*T) Bump() { n++ }
`

var globalFormsFiles = map[string]string{
	"pkgx/state.go":       globalFormsState,
	"pkgx/inner/inner.go": globalFormsInner,
	"ext/ext.go": `package ext
var x int
type Box struct{}
func (*Box) Bump() { x = 1 }
func SetX() { x = 2 }
func SetG(int) { x = 3 }
`,
	"alt/pkgx/pkgx.go": `package pkgx
var y int
func SetG(int) { y = 1 }
`,
	"pkgx/a_test.go": `package pkgx
import ("testing"; "example.com/rulestest/ext")
var fixture = &Box{}
func TestLitPtr(t *testing.T) { t.Parallel(); (&Box{}).Bump() }
func TestLitVal(t *testing.T) { t.Parallel(); Box{}.Store(1) }
func TestNew(t *testing.T) { t.Parallel(); new(Box).Bump() }
func TestConv(t *testing.T) { t.Parallel(); ID(3).Mark() }
func TestConvPtr(t *testing.T) { t.Parallel(); (*Box)(GlobalPtr).Bump() }
func TestFuncResult(t *testing.T) { t.Parallel(); MakeBox().Bump() }
func TestPairSecond(t *testing.T) { t.Parallel(); _, b := Pair(); b.Bump() }
func TestGlobal(t *testing.T) { t.Parallel(); Global.Bump() }
func TestGlobalPtr(t *testing.T) { t.Parallel(); GlobalPtr.Store(1) }
func TestDeref(t *testing.T) { t.Parallel(); (*GlobalPtr).Bump() }
func TestParam(t *testing.T) { t.Parallel(); f := func(n int, b *Box) { b.Bump() }; f(1, &Box{}) }
func TestVarTyped(t *testing.T) { t.Parallel(); var b *Box = MakeBox(); b.Bump() }
func TestVarInfer(t *testing.T) { t.Parallel(); var a, b = 1, Box{}; _ = a; b.Store(1) }
func TestChain(t *testing.T) { t.Parallel(); a := &Box{}; b := a; c := b; c.Bump() }
func TestEmbedded(t *testing.T) { t.Parallel(); w := Wrap{}; w.Bump() }
func TestMultiAssign(t *testing.T) { t.Parallel(); n, b := 1, new(Box); _ = n; b.Bump() }
func TestPkgVarTest(t *testing.T) { t.Parallel(); fixture.Bump() }
func TestTupleWriter(t *testing.T) { t.Parallel(); SetG(1) }
func TestGenericExplicit(t *testing.T) { t.Parallel(); SetT[int](1) }
func TestGenericList(t *testing.T) { t.Parallel(); SetT2[int, string](1, "") }
func TestGenericImplicit(t *testing.T) { t.Parallel(); SetT(1) }
func TestFreeSame(t *testing.T) { t.Parallel(); Store(1) }
func TestOtherType(t *testing.T) { t.Parallel(); (&Other{}).Bump(); Other{}.Store(1) }
func TestOwnField(t *testing.T) { t.Parallel(); (&Box{}).Own() }
func TestForeign(t *testing.T) { t.Parallel(); (&ext.Box{}).Bump(); ext.SetX() }
func TestShadowGlobal(t *testing.T) { t.Parallel(); Global := Other{}; Global.Store(1) }
func TestShadowParam(t *testing.T) { t.Parallel(); f := func(Global *Other) { Global.Bump() }; f(nil) }
func TestShadowType(t *testing.T) { t.Parallel(); type Box = Other; var b Box; b.Store(1) }
func TestShadowFunc(t *testing.T) { t.Parallel(); MakeBox := func() *Other { return nil }; MakeBox().Bump() }
func TestShadowNew(t *testing.T) { t.Parallel(); new := func(Box) *Other { return nil }; new(Box{}).Bump() }
func TestShadowConv(t *testing.T) { t.Parallel(); ID := func(int) Other { return Other{} }; ID(3).Store(1) }
func TestLocalWriters(t *testing.T) { t.Parallel(); Shadowed(); Param(1) }
func TestShadowSetG(t *testing.T) { t.Parallel(); var SetG func(int) = func(int) {}; SetG(1) }
func TestDeferLit(t *testing.T) { t.Parallel(); defer func() { SetG(0) }() }
func TestDeferDirect(t *testing.T) { t.Parallel(); defer SetG(0) }
func TestGoDirect(t *testing.T) { t.Parallel(); go SetG(0) }
func TestNested(t *testing.T) { t.Parallel(); f := func() { h := func() { MakeBox().Bump() }; h() }; f() }
func TestSubDeep(t *testing.T) { t.Run("a", func(t *testing.T) { t.Run("b", func(t *testing.T) { t.Parallel(); SetG(1) }) }) }
func TestSubRenamed(t *testing.T) { t.Run("a", func(st *testing.T) { st.Parallel(); Global.Bump() }) }
func TestSubInheritDeep(t *testing.T) { t.Parallel(); t.Run("a", func(t *testing.T) { t.Run("b", func(t *testing.T) { SetG(1) }) }) }
func TestSubSibling(t *testing.T) { t.Run("a", func(t *testing.T) { t.Parallel() }); t.Run("b", func(t *testing.T) { SetG(1) }) }
func TestSubInClosure(t *testing.T) { run := func(name string) { t.Run(name, func(t *testing.T) { t.Parallel(); SetG(1) }) }; run("x") }
func TestCleanupSub(t *testing.T) { t.Run("a", func(t *testing.T) { t.Parallel(); t.Cleanup(func() { (&Box{}).Bump() }) }) }
func TestParamName(tt *testing.T) { tt.Parallel(); SetG(1) }
func TestLateParallel(t *testing.T) { defer SetG(0); t.Parallel() }
func TestSerialMethod(t *testing.T) { (&Box{}).Bump() }
func TestSerialGlobal(t *testing.T) { Global.Store(1) }
func TestSerialCleanup(t *testing.T) { t.Cleanup(func() { GlobalPtr.Bump() }) }
func TestSerialDefer(t *testing.T) { defer func() { SetG(0) }() }
func TestSerialGeneric(t *testing.T) { SetT[int](1) }
func TestSerialOther(t *testing.T) { (&Other{}).Bump() }
func TestSerialFree(t *testing.T) { Store(1) }
func TestSerialForeign(t *testing.T) { ext.SetX() }
func TestSerialShadow(t *testing.T) { Global := Other{}; Global.Store(1) }
func TestEmbForeign(t *testing.T) { t.Parallel(); (&Emb{}).Bump() }
func TestAliasForeign(t *testing.T) { t.Parallel(); (&EAlias{}).Bump() }
func TestVarForeign(t *testing.T) { t.Parallel(); EVar.Bump() }
func TestMakeExt(t *testing.T) { t.Parallel(); MakeExt().Bump() }
func TestMakeGen(t *testing.T) { t.Parallel(); MakeGen[int]().Bump() }
func TestRangeKey(t *testing.T) { t.Parallel(); RangeKey() }
func TestRangeValue(t *testing.T) { t.Parallel(); RangeValue() }
func TestRangeDefine(t *testing.T) { t.Parallel(); RangeDefine() }
func TestSerialEmbForeign(t *testing.T) { (&Emb{}).Bump() }
func TestSerialAliasForeign(t *testing.T) { (&EAlias{}).Bump() }
func TestSerialVarForeign(t *testing.T) { EVar.Bump() }
func TestSerialMakeExt(t *testing.T) { MakeExt().Bump() }
func TestSerialMakeGen(t *testing.T) { MakeGen[int]().Bump() }
func TestSerialRangeKey(t *testing.T) { RangeKey() }
func TestSerialRangeDefine(t *testing.T) { RangeDefine() }
func TestInner(t *testing.T) { t.Parallel(); (&InnerAlias{}).Bump(); MakeInner().Bump() }
func TestPtrPtr(t *testing.T) { t.Parallel(); var p **Box = new(*Box); (*p).Bump() }
func TestGenBoxSecond(t *testing.T) { t.Parallel(); _, b := GenBox[int](); b.Bump() }
func TestSerialInner(t *testing.T) { (&InnerAlias{}).Bump(); MakeInner().Bump() }
func TestSerialPtrPtr(t *testing.T) { var p **Box = new(*Box); (*p).Bump() }
func TestSuppressed(t *testing.T) {
	t.Parallel()
	SetG(1) //nolint:parallel-test-mutates-package-global -- shares state on purpose
}
`,
	"pkgx/b_test.go": `package pkgx_test
import ("testing"; px "example.com/rulestest/pkgx"; "example.com/rulestest/ext")
func TestXAlias(t *testing.T) { t.Parallel(); px.SetG(1) }
func TestXGlobal(t *testing.T) { t.Parallel(); px.Global.Bump() }
func TestXResult(t *testing.T) { t.Parallel(); b := px.MakeBox(); b.Bump() }
func TestXVar(t *testing.T) { t.Parallel(); var b px.Box; b.Store(1) }
func TestXConv(t *testing.T) { t.Parallel(); px.ID(1).Mark() }
func TestXNew(t *testing.T) { t.Parallel(); new(px.Box).Bump() }
func TestXGeneric(t *testing.T) { t.Parallel(); px.SetT[int](1) }
func TestXUnqualified(t *testing.T) { t.Parallel(); SetG(1) }
func TestXShadowImport(t *testing.T) { t.Parallel(); px := ext.Box{}; px.Bump() }
func TestXForeign(t *testing.T) { t.Parallel(); ext.SetX() }
func TestXSerial(t *testing.T) { px.Global.Bump() }
func TestXEmbForeign(t *testing.T) { t.Parallel(); (&px.Emb{}).Bump() }
func TestXMakeExt(t *testing.T) { t.Parallel(); px.MakeExt().Bump() }
func TestXMakeGen(t *testing.T) { t.Parallel(); px.MakeGen[int]().Bump() }
func TestXSerialEmbForeign(t *testing.T) { (&px.Emb{}).Bump() }
func TestXSerialMakeGen(t *testing.T) { px.MakeGen[int]().Bump() }
func SetG(int) {}
`,
	"pkgx/c_test.go": `package pkgx_test
import ("testing"; "example.com/rulestest/pkgx")
func TestXPlain(t *testing.T) { t.Parallel(); pkgx.Global.Store(1) }
`,
	// Another package imported under the name of the package under test.
	"pkgx/e_test.go": `package pkgx_test
import ("testing"; pkgx "example.com/rulestest/ext")
func TestAliasOther(t *testing.T) { t.Parallel(); pkgx.SetG(1) }
func TestAliasOtherSerial(t *testing.T) { pkgx.SetG(1) }
`,
	"pkgx/f_test.go": `package pkgx_test
import ("testing"; "example.com/rulestest/alt/pkgx")
func TestSameNameOther(t *testing.T) { t.Parallel(); pkgx.SetG(1) }
func TestSameNameOtherSerial(t *testing.T) { pkgx.SetG(1) }
`,
}

var globalFormsParallelWant = []string{
	"TestChain", "TestCleanupSub", "TestConv", "TestConvPtr", "TestDeferDirect", "TestDeferLit", "TestDeref",
	"TestEmbedded", "TestFuncResult", "TestGenericExplicit", "TestGenericImplicit", "TestGenericList",
	"TestGlobal", "TestGlobalPtr", "TestGoDirect", "TestLateParallel",
	"TestLitPtr", "TestLitVal", "TestMultiAssign", "TestNested", "TestNew", "TestPairSecond", "TestParam",
	"TestParamName", "TestPkgVarTest", "TestSubDeep", "TestSubInClosure", "TestSubInheritDeep", "TestSubRenamed",
	"TestTupleWriter", "TestVarInfer", "TestVarTyped",
	"TestMakeGen", "TestRangeKey", "TestRangeValue", "TestPtrPtr", "TestGenBoxSecond",
	"TestXAlias", "TestXConv", "TestXGeneric", "TestXGlobal", "TestXMakeGen", "TestXNew", "TestXPlain", "TestXResult",
	"TestXVar",
}

var globalFormsSerialWant = []string{
	"TestAliasOtherSerial", "TestSameNameOtherSerial",
	"TestSerialForeign", "TestSerialFree", "TestSerialOther", "TestSerialShadow",
	"TestSerialAliasForeign", "TestSerialEmbForeign", "TestSerialMakeExt", "TestSerialRangeDefine",
	"TestSerialVarForeign", "TestXSerialEmbForeign", "TestSerialInner",
}

func TestParallelGlobalForms(t *testing.T) {
	checkParallelGlobal(t, rulestest.Project(t, globalFormsFiles), globalFormsParallelWant, globalFormsSerialWant)
}

func TestParallelGlobalFormsTyped(t *testing.T) {
	checkParallelGlobal(t, typedTestProject(t, globalFormsFiles), globalFormsParallelWant, globalFormsSerialWant)
}

// Forms outside the rule's reach on glint's own load (test files without
// types): no finding of the rule, and a sequential test making such a call
// is not exempt from test-without-parallel. A change here is a change of
// the rule's scope.
var globalOutOfScopeFiles = map[string]string{
	"pkgx/state.go":       globalFormsState,
	"pkgx/inner/inner.go": globalFormsInner,
	"ext/ext.go":          globalFormsFiles["ext/ext.go"],
	"pkgx/o_test.go": `package pkgx
import "testing"
func TestGenericType(t *testing.T) { t.Parallel(); (&Gen[int]{}).Touch() }
func TestMethodExpr(t *testing.T) { t.Parallel(); (*Box).Bump(&Box{}) }
func TestTypeAssert(t *testing.T) { t.Parallel(); var x any = &Box{}; x.(*Box).Bump() }
func TestRange(t *testing.T) { t.Parallel(); for _, b := range []*Box{{}} { b.Bump() } }
func TestIndex(t *testing.T) { t.Parallel(); bs := []*Box{{}}; bs[0].Bump() }
func TestField(t *testing.T) { t.Parallel(); tc := struct{ b *Box }{&Box{}}; tc.b.Bump() }
func TestSerialGenericType(t *testing.T) { (&Gen[int]{}).Touch() }
func TestSerialMethodExpr(t *testing.T) { (*Box).Bump(&Box{}) }
func TestSerialTypeAssert(t *testing.T) { var x any = &Box{}; x.(*Box).Bump() }
func TestSerialRange(t *testing.T) { for _, b := range []*Box{{}} { b.Bump() } }
func TestSerialIndex(t *testing.T) { bs := []*Box{{}}; bs[0].Bump() }
func TestSerialField(t *testing.T) { tc := struct{ b *Box }{&Box{}}; tc.b.Bump() }
func TestTypeParamResult(t *testing.T) { t.Parallel(); v, _ := GenBox[Box](); v.Store(1) }
func TestSerialTypeParamResult(t *testing.T) { v, _ := GenBox[Box](); v.Store(1) }
`,
	"pkgx/d_test.go": `package pkgx_test
import ("testing"; . "example.com/rulestest/pkgx")
func TestDot(t *testing.T) { t.Parallel(); SetG(1) }
func TestDotMethod(t *testing.T) { t.Parallel(); (&Box{}).Bump() }
func TestSerialDot(t *testing.T) { SetG(1) }
func TestSerialDotMethod(t *testing.T) { (&Box{}).Bump() }
`,
}

func TestParallelGlobalOutOfScope(t *testing.T) {
	checkParallelGlobal(t, rulestest.Project(t, globalOutOfScopeFiles), nil, []string{
		"TestSerialDot", "TestSerialDotMethod", "TestSerialField", "TestSerialGenericType",
		"TestSerialIndex", "TestSerialMethodExpr", "TestSerialRange", "TestSerialTypeAssert",
		"TestSerialTypeParamResult",
	})
}

// The package lib lives in the directory lib-go, so its import name is not
// the last element of its path. Tests and subtests take an unnamed
// *testing.T, and parenthesised calls name a writer too.
var globalNamesFiles = map[string]string{
	"lib-go/lib.go": `package lib
var l int
func SetL() { l = 1 }
func Gen[T any](T) { l = 2 }
`,
	"lib-go/a_test.go": `package lib
import "testing"
func TestUnnamedSub(t *testing.T) { t.Parallel(); t.Run("x", func(*testing.T) { SetL() }) }
func TestSerialUnnamedSub(t *testing.T) { t.Run("x", func(*testing.T) { SetL() }) }
func TestUnnamedParam(*testing.T) { SetL() }
func TestParSub(t *testing.T) { t.Run("x", func(t *testing.T) { t.Parallel(); Gen[int](1) }) }
func TestParen(t *testing.T) { t.Parallel(); (SetL)() }
`,
	"lib-go/b_test.go": `package lib_test
import ("testing"; "example.com/rulestest/lib-go")
func TestXLib(t *testing.T) { t.Parallel(); lib.SetL() }
func TestXLibGen(t *testing.T) { t.Parallel(); lib.Gen[string]("") }
func TestXSerialLib(t *testing.T) { lib.SetL() }
func TestXParen(t *testing.T) { t.Parallel(); (lib.SetL)() }
func TestXParenGen(t *testing.T) { t.Parallel(); (lib.Gen[int])(1) }
`,
}

var globalNamesParallelWant = []string{
	"TestParSub", "TestParen", "TestUnnamedSub", "TestXLib", "TestXLibGen", "TestXParen", "TestXParenGen",
}

func TestParallelGlobalNames(t *testing.T) {
	checkParallelGlobal(t, rulestest.Project(t, globalNamesFiles), globalNamesParallelWant, nil)
}

func TestParallelGlobalNamesTyped(t *testing.T) {
	checkParallelGlobal(t, typedTestProject(t, globalNamesFiles), globalNamesParallelWant, nil)
}
