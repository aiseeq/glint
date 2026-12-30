package helpers

import (
	"go/ast"
	"go/types"
)

// NoReturnKind says whether a call returns to its caller and, if not, whether
// the deferred calls of the goroutine still run.
type NoReturnKind int

const (
	// CallReturns: an ordinary call, or one the helper cannot resolve.
	CallReturns NoReturnKind = iota
	// CallUnwinds: the call never returns but unwinds the goroutine, so its
	// deferred calls run — panic, runtime.Goexit, log.Panic*, and the
	// testing Fatal*/FailNow/Skip* methods (they call runtime.Goexit).
	CallUnwinds
	// CallExits: the call ends the process without running deferred calls —
	// os.Exit and log.Fatal*.
	CallExits
)

// noReturnPackageFuncs lists the package-level functions that never return,
// by import path and name.
var noReturnPackageFuncs = map[string]map[string]NoReturnKind{
	"os":      {"Exit": CallExits},
	"runtime": {"Goexit": CallUnwinds},
	"log": {
		"Fatal": CallExits, "Fatalf": CallExits, "Fatalln": CallExits,
		"Panic": CallUnwinds, "Panicf": CallUnwinds, "Panicln": CallUnwinds,
	},
}

// noReturnTestingMethods lists the testing methods that stop the test
// goroutine through runtime.Goexit.
var noReturnTestingMethods = map[string]bool{
	"Fatal": true, "Fatalf": true, "FailNow": true,
	"Skip": true, "Skipf": true, "SkipNow": true,
}

// NoReturnPackageFunc classifies a function of a package.
func NoReturnPackageFunc(importPath, name string) NoReturnKind {
	return noReturnPackageFuncs[importPath][name]
}

// TestingMethodNoReturn reports a method of a test handle that stops the
// test goroutine: Fatal, FailNow, Skip and their forms.
func TestingMethodNoReturn(name string) bool {
	return noReturnTestingMethods[name]
}

// TestingHandleType reports the name of a type of the testing package a
// test, benchmark or fuzz target gets as its handle: T, B, F or TB.
func TestingHandleType(name string) bool {
	switch name {
	case "T", "B", "F", "TB":
		return true
	}
	return false
}

// CallNoReturn classifies a call that never returns to its caller: the builtin
// panic, the package functions above, the Fatal*/Panic* methods of *log.Logger
// and the stopping methods of testing.T/B/F/TB. Where FileScopes did not load
// the package, a function of it is told by its name.
func CallNoReturn(info *types.Info, call *ast.CallExpr) NoReturnKind {
	var ident *ast.Ident
	switch node := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		ident = node
	case *ast.SelectorExpr:
		ident = node.Sel
		if qualifier, ok := node.X.(*ast.Ident); ok {
			if name, ok := info.Uses[qualifier].(*types.PkgName); ok {
				return NoReturnPackageFunc(name.Imported().Path(), ident.Name)
			}
		}
	default:
		return CallReturns
	}
	switch obj := info.Uses[ident].(type) {
	case *types.Builtin:
		if obj.Name() == "panic" {
			return CallUnwinds
		}
	case *types.Func:
		return funcNoReturn(obj)
	}
	return CallReturns
}

func funcNoReturn(fn *types.Func) NoReturnKind {
	if fn.Pkg() == nil {
		return CallReturns
	}
	pkgPath := fn.Pkg().Path()
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return CallReturns
	}
	if sig.Recv() == nil {
		return noReturnPackageFuncs[pkgPath][fn.Name()]
	}
	switch pkgPath {
	case "log":
		// (*log.Logger).Fatal* and Panic* behave like the package functions.
		return noReturnPackageFuncs["log"][fn.Name()]
	case "testing":
		// Methods of T, B, F, the TB interface and the embedded common type.
		if noReturnTestingMethods[fn.Name()] {
			return CallUnwinds
		}
	}
	return CallReturns
}
