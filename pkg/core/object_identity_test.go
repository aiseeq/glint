package core

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestSourceObject(t *testing.T) {
	const src = `package sample
 const C = 1
 var V int
 func F() {}
 type T struct { Field int }
 func (T) Method() {}`
	load := func() *types.Package {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "sample.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg, err := new(types.Config).Check("example.com/sample", fset, []*ast.File{f}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return pkg
	}
	source, imported := load(), load()
	ctx := &GoProjectContext{multipleModules: true, Packages: []*GoPackageContext{{Package: &packages.Package{Types: source}}}}
	objects := func(pkg *types.Package) []types.Object {
		named := pkg.Scope().Lookup("T").Type().(*types.Named)
		return []types.Object{pkg.Scope().Lookup("F"), named.Method(0), named.Underlying().(*types.Struct).Field(0), pkg.Scope().Lookup("C"), pkg.Scope().Lookup("V")}
	}
	for i, obj := range objects(imported) {
		if got, want := ctx.SourceObject(obj), objects(source)[i]; got != want {
			t.Errorf("%s: got %v, want %v", obj.Name(), got, want)
		}
	}
	local := types.NewVar(token.NoPos, imported, "local", types.Typ[types.Int])
	if ctx.SourceObject(local) != local {
		t.Error("unmatched object changed")
	}
	external := types.NewVar(token.NoPos, types.NewPackage("example.com/external", "external"), "V", types.Typ[types.Int])
	if ctx.SourceObject(external) != external {
		t.Error("external object changed")
	}
	for _, obj := range objects(source) {
		if ctx.SourceObject(obj) != obj {
			t.Errorf("source object %s changed", obj.Name())
		}
	}
	single := &GoProjectContext{}
	if single.SourceObject(objects(imported)[0]) != objects(imported)[0] {
		t.Error("single-module object changed")
	}
}

// A module may import another version of the package: a declaration is paired
// with the one of its name and kind, wherever it stands, or stays what it is.
func TestSourceObjectOfAnotherVersion(t *testing.T) {
	load := func(src string) *types.Package {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "sample.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg, err := new(types.Config).Check("example.com/sample", fset, []*ast.File{f}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return pkg
	}
	source := load("package sample\ntype Render int\ntype T struct { Added, Old int }")
	imported := load("package sample\nfunc Render() {}\nfunc Gone() {}\ntype T struct { Old, Dropped int }")
	ctx := &GoProjectContext{multipleModules: true, Packages: []*GoPackageContext{{Package: &packages.Package{Types: source}}}}
	field := func(pkg *types.Package, i int) types.Object {
		return pkg.Scope().Lookup("T").Type().Underlying().(*types.Struct).Field(i)
	}
	for _, obj := range []types.Object{imported.Scope().Lookup("Render"), imported.Scope().Lookup("Gone"), field(imported, 1)} {
		if got := ctx.SourceObject(obj); got != obj {
			t.Errorf("%v became %v", obj, got)
		}
	}
	if got, want := ctx.SourceObject(field(imported, 0)), field(source, 1); got != want {
		t.Errorf("Old: got %v, want %v", got, want)
	}
}

// Two modules of one path below a root: each keeps its own declarations.
func TestSourceObjectOfTwoModulesWithOnePath(t *testing.T) {
	load := func() *types.Package {
		pkg := types.NewPackage("example.com/sample", "sample")
		pkg.Scope().Insert(types.NewConst(token.NoPos, pkg, "Limit", types.Typ[types.Int], constant.MakeInt64(1)))
		return pkg
	}
	one, two := load(), load()
	ctx := &GoProjectContext{multipleModules: true, Packages: []*GoPackageContext{
		{Package: &packages.Package{Types: one}}, {Package: &packages.Package{Types: two}}}}
	for _, pkg := range []*types.Package{one, two} {
		if obj := pkg.Scope().Lookup("Limit"); ctx.SourceObject(obj) != obj {
			t.Error("a declaration of the sources became that of another module")
		}
	}
}

// Fields and methods written inside other types are found through them.
func TestSourceObjectInsideTypes(t *testing.T) {
	const src = `package sample
type List []struct { Item struct { Deep int } }
type Table map[string]*struct { Cell int }
type Box[T any] struct { Value T; next *Box[T] }
func (b *Box[T]) Get() T { return b.Value }
type Finder interface { Find() int; interface { Inner() } }
type Short = struct { Tag int }
var Config struct { Name string }
func Open() (result struct { Code int }) { return }`
	load := func() (*types.Package, []types.Object) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "sample.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		info := &types.Info{Defs: map[*ast.Ident]types.Object{}}
		pkg, err := new(types.Config).Check("example.com/sample", fset, []*ast.File{f}, info)
		if err != nil {
			t.Fatal(err)
		}
		var objects []types.Object
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch id.Name {
				case "Item", "Deep", "Cell", "Value", "next", "Get", "Find", "Inner", "Tag", "Name", "Code":
					if obj := info.Defs[id]; obj != nil {
						objects = append(objects, obj)
					}
				}
			}
			return true
		})
		return pkg, objects
	}
	source, want := load()
	_, imported := load()
	if len(want) != 11 {
		t.Fatalf("%d objects declared, want 11", len(want))
	}
	ctx := &GoProjectContext{multipleModules: true, Packages: []*GoPackageContext{{Package: &packages.Package{Types: source}}}}
	for i, obj := range imported {
		if got := ctx.SourceObject(obj); got != want[i] {
			t.Errorf("%s: not paired with its declaration", obj.Name())
		}
	}
}

func TestSignatureTypeKey(t *testing.T) {
	fn := func(paramName, nestedName string, pkg *types.Package) *types.Signature {
		named := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "Item", nil), types.Typ[types.Int], nil)
		inner := types.NewSignatureType(nil, nil, nil, types.NewTuple(types.NewVar(token.NoPos, nil, nestedName, named)), nil, false)
		return types.NewSignatureType(nil, nil, nil, types.NewTuple(types.NewVar(token.NoPos, nil, paramName, types.NewSlice(inner))), nil, false)
	}
	a := fn("first", "x", types.NewPackage("example.com/a", "same"))
	b := fn("second", "y", types.NewPackage("example.com/a", "same"))
	c := fn("first", "x", types.NewPackage("example.com/b", "same"))
	if signatureTypeKey(a) != signatureTypeKey(b) {
		t.Error("parameter names affected the signature")
	}
	if signatureTypeKey(a) == signatureTypeKey(c) {
		t.Error("different package paths matched")
	}
}

// byte and rune are other names of uint8 and int32, not other types.
func TestSignatureTypeKeyOfBasicTypes(t *testing.T) {
	universe := func(name string) types.Type { return types.Universe.Lookup(name).Type() }
	for alias, name := range map[string]string{"byte": "uint8", "rune": "int32"} {
		if a, b := signatureTypeKey(types.NewSlice(universe(alias))), signatureTypeKey(types.NewSlice(universe(name))); a != b {
			t.Errorf("%s and %s have different keys: %s, %s", alias, name, a, b)
		}
	}
	if signatureTypeKey(universe("int32")) == signatureTypeKey(universe("uint8")) {
		t.Error("different basic types matched")
	}
}
