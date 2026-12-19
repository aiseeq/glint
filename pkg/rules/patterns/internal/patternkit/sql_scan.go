package patternkit

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strings"
)

// SqlxReadArgs is sqlxRead for any typed call.
func SqlxReadArgs(info *types.Info, call *ast.CallExpr) (int, int, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return 0, 0, false
	}
	switch sel.Sel.Name {
	case "Get", "Select", "GetContext", "SelectContext":
	default:
		return 0, 0, false
	}
	if inner, ok := ast.Unparen(sel.X).(*ast.CallExpr); ok {
		if innerSel, ok := inner.Fun.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Unsafe" {
			return 0, 0, false // Unsafe ignores the columns the struct lacks
		}
	}
	sig, ok := info.TypeOf(call.Fun).(*types.Signature)
	if !ok || !sig.Variadic() || sig.Params().Len() < 3 || sig.Results().Len() != 1 {
		return 0, 0, false
	}
	params := sig.Params()
	destIdx, queryIdx := params.Len()-3, params.Len()-2
	if !types.IsInterface(params.At(destIdx).Type()) || !IsStringType(params.At(queryIdx).Type()) || len(call.Args) <= queryIdx {
		return 0, 0, false
	}
	return destIdx, queryIdx, true
}

// DefiningValue returns the value a local variable is declared with: x :=
// value, var x = value.
func DefiningValue(fn *ast.FuncDecl, info *types.Info, ident *ast.Ident) ast.Expr {
	obj := info.Uses[ident]
	if obj == nil {
		return nil
	}
	var value ast.Expr
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if value != nil {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok != token.DEFINE || len(node.Lhs) != len(node.Rhs) {
				return true
			}
			for i, lhs := range node.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && info.Defs[id] == obj {
					value = node.Rhs[i]
				}
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if info.Defs[name] == obj && i < len(node.Values) {
					value = node.Values[i]
				}
			}
		}
		return true
	})
	if value == nil {
		// x, err := db.Query(...): the first value of a call.
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || assign.Tok != token.DEFINE || len(assign.Rhs) != 1 || value != nil {
				return value == nil
			}
			if id, ok := assign.Lhs[0].(*ast.Ident); ok && info.Defs[id] == obj {
				value = assign.Rhs[0]
			}
			return true
		})
	}
	return value
}

// TypeName writes a type without package paths: models.Investment is
// Investment.
func TypeName(typ types.Type) string {
	return types.TypeString(typ, func(*types.Package) string { return "" })
}

// Words that change case inside, read as one word each. After another
// capital the O or I ends an initialism: SSOAuth is SSO and Auth.
var (
	oauthWord = regexp.MustCompile(`(^|[^A-Z])OAuth`)
	ipvWord   = regexp.MustCompile(`(^|[^A-Z])IPv([46])`)
)

// SnakeCase spells a Go name the way a column is: ChannelName is
// channel_name, UserID is user_id, UserIDs is user_ids.
func SnakeCase(name string) string {
	var b strings.Builder
	name = oauthWord.ReplaceAllString(name, "${1}Oauth")
	runes := []rune(ipvWord.ReplaceAllString(name, "${1}Ipv${2}"))
	lowerAt := func(i int) bool { return i < len(runes) && runes[i] >= 'a' && runes[i] <= 'z' }
	for i, r := range runes {
		upper := r >= 'A' && r <= 'Z'
		if upper && i > 0 {
			prevLower := lowerAt(i-1) || runes[i-1] >= '0' && runes[i-1] <= '9'
			// The s of IDs is the plural of the initialism, not a word Ds.
			// Before another word Is and As are words: KYCIsPassed. A unit after
			// an initialism, TTLMs, is spelled as a plural and reads as one.
			plural := i+1 < len(runes) && runes[i+1] == 's' && !lowerAt(i+2) &&
				(i+2 == len(runes) || r != 'I' && r != 'A')
			if prevLower || (lowerAt(i+1) && !plural && runes[i-1] >= 'A' && runes[i-1] <= 'Z') {
				b.WriteByte('_')
			}
		}
		b.WriteString(strings.ToLower(string(r)))
	}
	return b.String()
}
