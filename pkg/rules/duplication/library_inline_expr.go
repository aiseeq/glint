package duplication

import (
	"go/ast"
	"go/token"
	"go/types"
)

// minimumInlineExprNodes is the size of the smallest library expression worth
// a call: below it an expression is one call or one comparison of a value.
const minimumInlineExprNodes = 7

// inlineExprNode is a node of a library expression in the grammar of
// inlineExprBuilder: a parameter, a literal, a constant or time.UTC (object),
// len (builtin), an operator (binary, unary), a call whose first operand is
// the function, a method of time.Time (selector) over its receiver.
type inlineExprNode struct {
	Kind  string            `json:"k"`
	Text  string            `json:"t,omitempty"`
	Type  string            `json:"y,omitempty"`
	Param int               `json:"p,omitempty"`
	Args  []*inlineExprNode `json:"a,omitempty"`
}

type inlineExprFunction struct {
	libraryFunction
	Params []string       `json:"params"`
	Result string         `json:"result"`
	Body   inlineExprNode `json:"body"`
}

type inlineExprCandidate struct {
	inlineExprFunction
	module string
}

// inlineExprPureFunctions are the functions an expression of the grammar may
// call: their arguments are values, none of them is a function they call, and
// they give one value and cannot panic on any input. strings.Repeat,
// strconv.FormatInt, FormatUint, FormatFloat and FormatComplex panic on part
// of theirs, strings.Map and the other functions over a func call it, the
// Append functions and utf8.EncodeRune write a slice, unicode.Is reads a
// pointer.
var inlineExprPureFunctions = map[string]bool{
	"strings.Clone": true, "strings.Compare": true, "strings.Contains": true, "strings.ContainsAny": true,
	"strings.ContainsRune": true, "strings.Count": true, "strings.EqualFold": true, "strings.Fields": true,
	"strings.HasPrefix": true, "strings.HasSuffix": true, "strings.Index": true, "strings.IndexAny": true,
	"strings.IndexByte": true, "strings.IndexRune": true, "strings.Join": true, "strings.LastIndex": true,
	"strings.LastIndexAny": true, "strings.LastIndexByte": true, "strings.Replace": true, "strings.ReplaceAll": true,
	"strings.Split": true, "strings.SplitAfter": true, "strings.SplitAfterN": true, "strings.SplitN": true,
	"strings.Title": true, "strings.ToLower": true, "strings.ToTitle": true, "strings.ToUpper": true,
	"strings.ToValidUTF8": true, "strings.Trim": true, "strings.TrimLeft": true, "strings.TrimPrefix": true,
	"strings.TrimRight": true, "strings.TrimSpace": true, "strings.TrimSuffix": true,

	"strconv.CanBackquote": true, "strconv.FormatBool": true, "strconv.IsGraphic": true, "strconv.IsPrint": true,
	"strconv.Itoa": true, "strconv.Quote": true, "strconv.QuoteRune": true, "strconv.QuoteRuneToASCII": true,
	"strconv.QuoteRuneToGraphic": true, "strconv.QuoteToASCII": true, "strconv.QuoteToGraphic": true,

	"unicode.IsControl": true, "unicode.IsDigit": true, "unicode.IsGraphic": true, "unicode.IsLetter": true,
	"unicode.IsLower": true, "unicode.IsMark": true, "unicode.IsNumber": true, "unicode.IsPrint": true,
	"unicode.IsPunct": true, "unicode.IsSpace": true, "unicode.IsSymbol": true, "unicode.IsTitle": true,
	"unicode.IsUpper": true, "unicode.SimpleFold": true, "unicode.To": true, "unicode.ToLower": true,
	"unicode.ToTitle": true, "unicode.ToUpper": true,

	"unicode/utf8.FullRune": true, "unicode/utf8.FullRuneInString": true, "unicode/utf8.RuneCount": true,
	"unicode/utf8.RuneCountInString": true, "unicode/utf8.RuneLen": true, "unicode/utf8.RuneStart": true,
	"unicode/utf8.Valid": true, "unicode/utf8.ValidRune": true, "unicode/utf8.ValidString": true,

	"math.Abs": true, "math.Acos": true, "math.Acosh": true, "math.Asin": true, "math.Asinh": true,
	"math.Atan": true, "math.Atan2": true, "math.Atanh": true, "math.Cbrt": true, "math.Ceil": true,
	"math.Copysign": true, "math.Cos": true, "math.Cosh": true, "math.Dim": true, "math.Erf": true,
	"math.Erfc": true, "math.Erfcinv": true, "math.Erfinv": true, "math.Exp": true, "math.Exp2": true,
	"math.Expm1": true, "math.FMA": true, "math.Float32bits": true, "math.Float32frombits": true,
	"math.Float64bits": true, "math.Float64frombits": true, "math.Floor": true, "math.Gamma": true,
	"math.Hypot": true, "math.Ilogb": true, "math.Inf": true, "math.IsInf": true, "math.IsNaN": true,
	"math.J0": true, "math.J1": true, "math.Jn": true, "math.Ldexp": true, "math.Log": true,
	"math.Log10": true, "math.Log1p": true, "math.Log2": true, "math.Logb": true, "math.Max": true,
	"math.Min": true, "math.Mod": true, "math.NaN": true, "math.Nextafter": true, "math.Nextafter32": true,
	"math.Pow": true, "math.Pow10": true, "math.Remainder": true, "math.Round": true, "math.RoundToEven": true,
	"math.Signbit": true, "math.Sin": true, "math.Sinh": true, "math.Sqrt": true, "math.Tan": true,
	"math.Tanh": true, "math.Trunc": true, "math.Y0": true, "math.Y1": true, "math.Yn": true,

	"path.Base": true, "path.Clean": true, "path.Dir": true, "path.Ext": true, "path.IsAbs": true,

	// time.Date panics on a nil location: inlineExprBuilder takes it only
	// with time.UTC.
	"time.Date": true,
}

// inlineExprTimeMethods are the methods of time.Time an expression of the
// grammar may call on a value: none takes an argument, each reads the fields
// of the value and gives one value.
var inlineExprTimeMethods = map[string]bool{
	"(time.Time).Year": true, "(time.Time).Month": true, "(time.Time).Day": true, "(time.Time).Hour": true,
	"(time.Time).Minute": true, "(time.Time).Second": true, "(time.Time).Nanosecond": true,
	"(time.Time).Weekday": true, "(time.Time).YearDay": true, "(time.Time).Unix": true,
	"(time.Time).IsZero": true, "(time.Time).UTC": true,
}

// inlineExprLibraryFunction is a library function of the grammar: exported,
// not generic, not a method, not variadic, its body x := R locals and return
// E, E of the grammar after its locals are read in their place, every
// parameter read by E, E of the result type and of the size of a function.
// Package main is no library package (validLibraryPackage).
func inlineExprLibraryFunction(fd *ast.FuncDecl, info *types.Info, path, pkg string) (inlineExprFunction, bool) {
	if !inlineExprFunctionShape(fd) {
		return inlineExprFunction{}, false
	}
	fn, ok := info.Defs[fd.Name].(*types.Func)
	if !ok || fn.Signature().Variadic() {
		return inlineExprFunction{}, false
	}
	ret, ok := fd.Body.List[len(fd.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || info.Types[ast.Unparen(ret.Results[0])].Value != nil {
		return inlineExprFunction{}, false
	}
	resultType := fn.Signature().Results().At(0).Type()
	if !types.Identical(info.TypeOf(ret.Results[0]), resultType) {
		return inlineExprFunction{}, false
	}
	b := &inlineExprBuilder{info: info, params: map[types.Object]int{}, locals: map[types.Object]ast.Expr{}, read: make([]bool, fn.Signature().Params().Len())}
	paramTypes := make([]string, 0, fn.Signature().Params().Len())
	// An unnamed or blank parameter is never read, which refuses the
	// function below.
	for _, field := range fd.Type.Params.List {
		for _, name := range field.Names {
			b.params[info.Defs[name]] = len(paramTypes)
			paramTypes = append(paramTypes, typeText(fn.Signature().Params().At(len(paramTypes)).Type()))
		}
	}
	// A local is declared by x := R, one variable a statement: an assignment
	// declares nothing. Every local is read by E or by a local E reads, so E
	// reads every R in its place. The call evaluates every R before E, the
	// copy only where E reaches it: R must not panic on any input.
	for _, stmt := range fd.Body.List[:len(fd.Body.List)-1] {
		a, ok := stmt.(*ast.AssignStmt)
		if !ok || len(a.Lhs) != 1 {
			return inlineExprFunction{}, false
		}
		id, ok := a.Lhs[0].(*ast.Ident)
		if !ok || info.Defs[id] == nil || !inlineExprPanicFree(info, a.Rhs[0]) {
			return inlineExprFunction{}, false
		}
		b.locals[info.Defs[id]] = a.Rhs[0]
	}
	root, ok := b.form(ret.Results[0])
	if !ok || inlineExprCount(root) < minimumInlineExprNodes {
		return inlineExprFunction{}, false
	}
	for _, read := range b.read {
		if !read {
			return inlineExprFunction{}, false
		}
	}
	return inlineExprFunction{libraryFunction: libraryFunction{Name: fd.Name.Name, Package: pkg, ImportPath: path}, Params: paramTypes, Result: typeText(resultType), Body: *root}, true
}

func inlineExprFunctionShape(fd *ast.FuncDecl) bool {
	return fd != nil && fd.Name != nil && fd.Body != nil && len(fd.Body.List) > 0 && fd.Recv == nil && fd.Name.IsExported() && fd.Type != nil && fd.Type.TypeParams == nil && fd.Type.Params != nil && fd.Type.Params.NumFields() != 0 && fd.Type.Results != nil && fd.Type.Results.NumFields() == 1
}

// inlineExprBuilder builds the tree of a library expression in the grammar;
// anything out of it refuses the expression. read marks the parameters the
// expression reads.
type inlineExprBuilder struct {
	info   *types.Info
	params map[types.Object]int
	locals map[types.Object]ast.Expr
	read   []bool
}

func (b *inlineExprBuilder) form(e ast.Expr) (*inlineExprNode, bool) {
	e = ast.Unparen(e)
	n := &inlineExprNode{Type: inlineExprTypeOf(b.info, e)}
	switch x := e.(type) {
	case *ast.Ident:
		o := b.info.Uses[x]
		if i, ok := b.params[o]; ok {
			n.Kind, n.Param = "param", i
			b.read[i] = true
			return n, true
		}
		if rhs, ok := b.locals[o]; ok {
			return b.form(rhs)
		}
		return inlineExprObject(n, o)
	case *ast.BasicLit:
		n.Kind, n.Text = "literal", inlineExprLiteralText(b.info, x)
		return n, true
	case *ast.SelectorExpr:
		// A field and a method value name a field or a method, no object
		// of inlineExprObject.
		return inlineExprObject(n, b.info.Uses[x.Sel])
	case *ast.BinaryExpr:
		if !inlineExprBinaryOperators[x.Op] {
			return nil, false
		}
		n.Kind, n.Text = "binary", x.Op.String()
		return b.operands(n, x.X, x.Y)
	case *ast.UnaryExpr:
		if !inlineExprUnaryOperators[x.Op] {
			return nil, false
		}
		n.Kind, n.Text = "unary", x.Op.String()
		return b.operands(n, x.X)
	case *ast.CallExpr:
		return b.call(n, x)
	}
	return nil, false
}

func (b *inlineExprBuilder) operands(n *inlineExprNode, operands ...ast.Expr) (*inlineExprNode, bool) {
	for _, operand := range operands {
		c, ok := b.form(operand)
		if !ok {
			return nil, false
		}
		n.Args = append(n.Args, c)
	}
	return n, true
}

// call is a call of len, of a function inlineExprPureFunctions lists or of a
// method inlineExprTimeMethods lists on a time.Time value. None of them is
// variadic, so no call of them passes a slice with ...
func (b *inlineExprBuilder) call(n *inlineExprNode, call *ast.CallExpr) (*inlineExprNode, bool) {
	n.Kind = "call"
	head := &inlineExprNode{Type: inlineExprTypeOf(b.info, call.Fun)}
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		builtin, ok := b.info.Uses[fun].(*types.Builtin)
		if !ok || builtin.Name() != "len" {
			return nil, false
		}
		head.Kind, head.Text = "builtin", builtin.Name()
	case *ast.SelectorExpr:
		if selection := b.info.Selections[fun]; selection != nil {
			if !inlineExprTimeMethod(selection) {
				return nil, false
			}
			recv, ok := b.form(fun.X)
			if !ok {
				return nil, false
			}
			head.Kind, head.Text, head.Args = "selector", objectText(selection.Obj()), []*inlineExprNode{recv}
			break
		}
		fn, ok := b.info.Uses[fun.Sel].(*types.Func)
		if !ok || !inlineExprPureFunctions[fn.FullName()] {
			return nil, false
		}
		head.Kind, head.Text = "object", objectText(fn)
	default:
		return nil, false
	}
	n.Args = []*inlineExprNode{head}
	if _, ok := b.operands(n, call.Args...); !ok {
		return nil, false
	}
	// time.Date panics on a nil location: it takes only time.UTC.
	if last := n.Args[len(n.Args)-1]; head.Text == "time.Date" && last.Text != "time.UTC" {
		return nil, false
	}
	return n, true
}

// inlineExprTimeMethod reports a method inlineExprTimeMethods lists, called on
// a time.Time value, not through a pointer.
func inlineExprTimeMethod(selection *types.Selection) bool {
	fn, ok := selection.Obj().(*types.Func)
	return ok && !selection.Indirect() && inlineExprTimeMethods[fn.FullName()]
}

// inlineExprObject is the node of an exported constant of a package or of
// time.UTC, the one package variable an expression may read: time.Local and
// any other may be set by the program.
func inlineExprObject(n *inlineExprNode, o types.Object) (*inlineExprNode, bool) {
	switch obj := o.(type) {
	case *types.Const:
		// A constant of a body of the grammar is one of a package: the body
		// declares none.
		if !obj.Exported() {
			return nil, false
		}
		n.Kind, n.Text = "object", objectText(obj)+"="+exactValue(obj.Val())+":"+typeText(obj.Type())
		return n, true
	case *types.Var:
		if !inlineExprStableVar(obj) {
			return nil, false
		}
		n.Kind, n.Text = "object", objectText(obj)
		return n, true
	}
	return nil, false
}

func inlineExprStableVar(v *types.Var) bool {
	return v.Pkg() != nil && v.Pkg().Path() == "time" && v.Name() == "UTC"
}

func inlineExprLiteralText(info *types.Info, x *ast.BasicLit) string {
	return x.Kind.String() + ":" + exactValue(info.Types[x].Value) + ":" + typeText(info.TypeOf(x))
}

func inlineExprTypeOf(info *types.Info, e ast.Expr) string {
	return typeText(types.Default(info.TypeOf(e)))
}

// inlineExprBinaryOperators are the comparisons, the logic and the
// arithmetic of the grammar.
var inlineExprBinaryOperators = map[token.Token]bool{
	token.EQL: true, token.NEQ: true, token.LSS: true, token.LEQ: true, token.GTR: true, token.GEQ: true,
	token.LAND: true, token.LOR: true,
	token.ADD: true, token.SUB: true, token.MUL: true, token.QUO: true, token.REM: true,
}

var inlineExprUnaryOperators = map[token.Token]bool{token.NOT: true, token.SUB: true, token.ADD: true}

func inlineExprCount(n *inlineExprNode) int {
	size := 1
	for _, a := range n.Args {
		size += inlineExprCount(a)
	}
	return size
}

// inlineExprPanicFree tells whether an expression of the grammar cannot
// panic on any input: it divides only by a constant (the compiler refuses a
// zero one), and no == or != compares two values that both are or hold an
// interface value: two such values of one dynamic type that is not
// comparable panic. Against a value without one it never panics.
func inlineExprPanicFree(info *types.Info, e ast.Expr) bool {
	free := true
	ast.Inspect(e, func(n ast.Node) bool {
		x, ok := n.(*ast.BinaryExpr)
		if !ok || !free {
			return free
		}
		switch x.Op {
		case token.QUO, token.REM:
			free = info.Types[x.Y].Value != nil
		case token.EQL, token.NEQ:
			free = !inlineExprHoldsInterface(info.TypeOf(x.X)) || !inlineExprHoldsInterface(info.TypeOf(x.Y))
		}
		return free
	})
	return free
}

// inlineExprHoldsInterface tells whether a value of the type is or holds an
// interface value (a type parameter is one) that == compares.
func inlineExprHoldsInterface(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Interface:
		return true
	case *types.Array:
		return inlineExprHoldsInterface(u.Elem())
	case *types.Struct:
		for field := range u.Fields() {
			if inlineExprHoldsInterface(field.Type()) {
				return true
			}
		}
	}
	return false
}

func inlineExprLocalVar(v types.Object) bool {
	return v.Pkg() != nil && v.Parent() != v.Pkg().Scope()
}
