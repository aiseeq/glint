package core

import (
	"go/ast"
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

// A module that imports another version of the package sees declarations its
// source no longer has in the same place: they stay what they are.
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
	imported := load("package sample\nfunc Render() {}\ntype T struct { Old int }")
	ctx := &GoProjectContext{multipleModules: true, Packages: []*GoPackageContext{{Package: &packages.Package{Types: source}}}}
	field := imported.Scope().Lookup("T").Type().Underlying().(*types.Struct).Field(0)
	for _, obj := range []types.Object{imported.Scope().Lookup("Render"), field} {
		if got := ctx.SourceObject(obj); got != obj {
			t.Errorf("%v became %v", obj, got)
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
