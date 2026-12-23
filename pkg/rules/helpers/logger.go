package helpers

import (
	"go/ast"
	"go/types"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsLoggerCall recognises calls on a logger: the receiver mentions log (log, logger,
// slog, zlog, r.logger, logging.X) or is a known logging package, and the method is a
// logging verb. fmt.Print* is not a logger: on a CLI stdout is the caller.
func IsLoggerCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if IsStderrPrint(sel, call) {
		return true
	}
	verb := LogVerb(sel)
	if !loggingVerbs[verb] && !strings.HasPrefix(verb, "log") {
		return false
	}
	// A method named log or logf — or Log<Word> (c.LogLine) — says what it does
	// whatever its receiver is called (c.log(...)); the math packages' Log is a
	// logarithm, and Login is not a log at all.
	if (verb == "log" || verb == "logf" || isLogWordName(sel.Sel.Name)) && !isMathPackage(sel.X) {
		return true
	}
	return IsLoggerReceiver(sel.X)
}

// IsLoggerCallTyped recognises logger calls using type information when present.
// The existing text-based recognition remains available for incomplete types.
func IsLoggerCallTyped(call *ast.CallExpr, info *types.Info) bool {
	if info == nil {
		return IsLoggerCall(call)
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	sig, _ := info.TypeOf(sel).(*types.Signature)
	// A method that returns only a string builds a text, as Error() string
	// does, and logs nothing; a logger may still return a count or an error
	// (fmt.Fprintf to os.Stderr, a Log method that returns error).
	if IsLoggerCall(call) {
		return sig == nil || !returnsOnlyString(sig)
	}
	// A match by type alone is a call that returns nothing.
	if sig != nil && sig.Results().Len() != 0 {
		return false
	}
	if !loggingVerbs[LogVerb(sel)] {
		return false
	}
	typ := info.TypeOf(sel.X)
	if typ == nil {
		return false
	}
	if ptr, ok := types.Unalias(typ).(*types.Pointer); ok {
		if named, ok := types.Unalias(ptr.Elem()).(*types.Named); ok {
			obj := named.Obj()
			if obj.Pkg() != nil && obj.Pkg().Path() == "log" && obj.Name() == "Logger" {
				return true
			}
		}
	}
	for _, name := range []string{"Error", "Errorf", "Warn", "Warnf", "Info", "Infof", "Debug", "Debugf"} {
		obj, _, _ := types.LookupFieldOrMethod(typ, true, nil, name)
		if fn, ok := obj.(*types.Func); ok {
			if sig, ok := fn.Type().(*types.Signature); ok && sig.Results().Len() == 0 {
				return true
			}
		}
	}
	return false
}

// IsStderrPrint reports fmt.Fprint, Fprintf or Fprintln to the error stream:
// the log of a command-line tool.
func IsStderrPrint(sel *ast.SelectorExpr, call *ast.CallExpr) bool {
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "fmt" || !strings.HasPrefix(sel.Sel.Name, "Fprint") || len(call.Args) == 0 {
		return false
	}
	return IsOSStderr(call.Args[0]) || isHandedStderr(call.Args[0])
}

// IsOSStderr reports the expression os.Stderr.
func IsOSStderr(expr ast.Expr) bool {
	stream, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	osPkg, ok := stream.X.(*ast.Ident)
	return ok && osPkg.Name == "os" && stream.Sel.Name == "Stderr"
}

// isHandedStderr reports the error stream a tool takes from its caller, for a
// test to read it: a field or a parameter named stderr, a cobra command's
// ErrOrStderr().
func isHandedStderr(expr ast.Expr) bool {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return strings.EqualFold(e.Name, "stderr")
	case *ast.SelectorExpr:
		return strings.EqualFold(e.Sel.Name, "stderr")
	case *ast.CallExpr:
		return CalleeName(e) == "ErrOrStderr"
	}
	return false
}

// isLogWordName — Log or log followed by a capitalised word: LogLine, logEvent.
func isLogWordName(name string) bool {
	if len(name) <= 3 || !strings.EqualFold(name[:3], "log") {
		return false
	}
	r, _ := utf8.DecodeRuneInString(name[3:])
	return unicode.IsUpper(r)
}

func isMathPackage(expr ast.Expr) bool {
	ident, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && (ident.Name == "math" || ident.Name == "cmplx")
}

// LogVerb returns the method name of a logging call in lower case, without
// the Structured/Context suffix of structured loggers: ErrorWithFieldMap and
// WarnContext are error and warn.
func LogVerb(sel *ast.SelectorExpr) string {
	return logVerbOfName(sel.Sel.Name)
}

func logVerbOfName(name string) string {
	verb := strings.ToLower(name)
	return strings.TrimSuffix(strings.TrimSuffix(verb, "structured"), "context")
}

// IsLogLevelName reports whether a function or method name, whatever it is
// called on, says it logs: warn, Errorf, WarnContext, LogLine. The print,
// trace and capture verbs of the table count only on a logger: a.out.Println
// is stdout and a.capture(err) may just keep the error. The name alone proves
// little (err.Error(), fmt.Errorf): the caller decides by how the call is used.
func IsLogLevelName(name string) bool {
	verb := logVerbOfName(name)
	for _, prefix := range []string{"print", "trace", "capture"} {
		if strings.HasPrefix(verb, prefix) {
			return false
		}
	}
	return loggingVerbs[verb] || isLogWordName(name)
}

// IsLoggerReceiver reports whether the receiver of a call is a logger: its
// text mentions log (log, logger, slog, zlog, r.logger, logging.X) or it is a
// known logging package.
func IsLoggerReceiver(expr ast.Expr) bool {
	// A logger a factory returns — logging.Get().Error(...) — is named by the
	// factory.
	if call, ok := ast.Unparen(expr).(*ast.CallExpr); ok {
		expr = call.Fun
	}
	receiver := strings.ToLower(ExprText(expr))
	return strings.Contains(receiver, "log") ||
		strings.HasPrefix(receiver, "zap") || strings.HasPrefix(receiver, "logrus") ||
		strings.HasPrefix(receiver, "zerolog") || strings.HasPrefix(receiver, "slog") ||
		strings.HasPrefix(receiver, "sentry") || strings.HasPrefix(receiver, "span")
}

var loggingVerbs = map[string]bool{
	"error": true, "errorf": true, "errorw": true, "errorln": true,
	"warn": true, "warnf": true, "warnw": true, "warning": true, "warningf": true,
	"info": true, "infof": true, "infow": true,
	"debug": true, "debugf": true, "debugw": true,
	"trace": true, "tracef": true,
	"print": true, "printf": true, "println": true,
	"log": true, "logf": true,
	"capture": true, "captureexception": true, "capturemessage": true, "recorderror": true,
}

// ExprText renders an identifier chain (x, x.y, x.y.z) as text. An empty string means
// the expression is more than a chain of fields and is not matched by text.
func ExprText(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		base := ExprText(e.X)
		if base == "" {
			return ""
		}
		return base + "." + e.Sel.Name
	case *ast.ParenExpr:
		return ExprText(e.X)
	default:
		return ""
	}
}

func returnsOnlyString(sig *types.Signature) bool {
	if sig.Results().Len() != 1 {
		return false
	}
	basic, ok := types.Unalias(sig.Results().At(0).Type()).Underlying().(*types.Basic)
	return ok && basic.Kind() == types.String
}
