package timerules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"time"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewLongContextDeadlineRule())
}

// longDeadline is the length from which a deadline covers a run of work and
// not one request or command.
const longDeadline = 30 * time.Minute

// NewLongContextDeadlineRule creates the rule: a context deadline of half an
// hour or longer.
//
//	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
//	defer cancel()
//	for _, job := range jobs {
//		err = errors.Join(err, wait(ctx, job))
//	}
//
// What runs that long is a batch, and at the end of the deadline a batch that
// is only slow (a busy machine, more data than usual) loses what it has done.
// Only the length is read: what runs under the deadline does not matter, and
// a length the code does not show (a parameter, a flag, the config) is passed
// over.
func NewLongContextDeadlineRule() *patternkit.TypedFuncRule {
	return &patternkit.TypedFuncRule{
		BaseRule: rules.NewBaseRule("long-context-deadline", "patterns",
			"Detects a context deadline of 30 minutes or longer — it covers a run of work, and a run that is only slow loses what it has done",
			core.SeverityHigh),
		Suggestion: "Let the run go on: at the limit only log that it takes long, save each finished part, and leave the stop to whoever has looked into it; put a deadline under 30 minutes on a single request or command. If the work done by then is kept, say so in a nolint reason",
		Check:      longContextDeadline,
	}
}

func longContextDeadline(scope patternkit.FuncScope, fn *ast.FuncDecl) []patternkit.FuncFinding {
	if fn.Body == nil {
		return nil
	}
	lengths := durations{info: scope.Info, fn: fn}
	var found []patternkit.FuncFinding
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		limit := call.Args[1]
		switch name, _ := patternkit.PackageFuncName(nil, scope.Info, call, "context"); name {
		case "WithTimeout", "WithTimeoutCause":
		case "WithDeadline", "WithDeadlineCause":
			if limit = lengths.added(limit); limit == nil {
				return true
			}
		default:
			return true
		}
		if length, ok := lengths.of(limit, 0); ok && length >= longDeadline {
			found = append(found, patternkit.FuncFinding{Node: call,
				Message: "A deadline of " + length.String() + " covers a run of work: one that is only slow loses what it has done"})
		}
		return true
	})
	return found
}

// durations reads the lengths of time a function spells.
type durations struct {
	info *types.Info
	fn   *ast.FuncDecl
}

// added returns d of the time t.Add(d), nil for another expression.
func (d durations) added(at ast.Expr) ast.Expr {
	if value := d.value(at); value != nil {
		at = value
	}
	call, ok := ast.Unparen(at).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil
	}
	fn := patternkit.StaticFunc(d.info, call)
	if fn == nil || fn.FullName() != "(time.Time).Add" {
		return nil
	}
	return call.Args[0]
}

// of returns the length an expression has: a constant, a variable by the
// value it is declared with, their sums and products.
func (d durations) of(e ast.Expr, depth int) (time.Duration, bool) {
	if known := d.info.Types[e].Value; known != nil {
		length, exact := constant.Int64Val(constant.ToInt(known))
		return time.Duration(length), exact
	}
	if depth > 5 {
		return 0, false
	}
	switch e := ast.Unparen(e).(type) {
	case *ast.BinaryExpr:
		x, okX := d.of(e.X, depth+1)
		y, okY := d.of(e.Y, depth+1)
		switch {
		case !okX || !okY:
			return 0, false
		case e.Op == token.ADD:
			return x + y, true
		case e.Op == token.MUL:
			return x * y, true
		}
	case *ast.CallExpr: // time.Duration(minutes)
		if d.info.Types[e.Fun].IsType() && len(e.Args) == 1 {
			return d.of(e.Args[0], depth+1)
		}
	default:
		if value := d.value(e); value != nil {
			return d.of(value, depth+1)
		}
	}
	return 0, false
}

// value returns what a variable is declared with, in the function or in the
// package; nil for another expression and for a variable of unknown value.
func (d durations) value(e ast.Expr) ast.Expr {
	id, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return nil
	}
	v, ok := d.info.ObjectOf(id).(*types.Var)
	if !ok {
		return nil
	}
	if d.fn.Body.Pos() <= v.Pos() && v.Pos() < d.fn.Body.End() { // not a parameter given a default
		return helpers.ReachingDefinitions(d.info, d.fn, v, id).Sole()
	}
	for _, init := range d.info.InitOrder {
		if len(init.Lhs) == 1 && init.Lhs[0] == v {
			return init.Rhs
		}
	}
	return nil
}
