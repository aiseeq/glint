package gorules

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// serverEvents returns the events that the Go code beside a template, in its
// directory or the one above, raises on the page with every response of a
// handler: w.Header().Set("HX-Trigger", "items-listed") under no condition.
func serverEvents(dir string) map[string]bool {
	events := make(map[string]bool)
	for _, dir := range []string{dir, filepath.Dir(dir)} {
		files := goFilesOf(dir)
		constants := make(map[string]string)
		for _, file := range files {
			collectStringConstants(file, constants)
		}
		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				body := functionBody(n)
				if body == nil {
					return true
				}
				for _, stmt := range body.List {
					for _, event := range raisedEvents(stmt, constants) {
						events[event] = true
					}
				}
				return true
			})
		}
	}
	return events
}

func functionBody(n ast.Node) *ast.BlockStmt {
	switch fn := n.(type) {
	case *ast.FuncDecl:
		return fn.Body
	case *ast.FuncLit:
		return fn.Body
	}
	return nil
}

func goFilesOf(dir string) []*ast.File {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil // the name of the directory is not a pattern
	}
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		if file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution); err == nil {
			files = append(files, file)
		}
	}
	return files
}

func collectStringConstants(file *ast.File, constants map[string]string) {
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			values, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range values.Names {
				if i < len(values.Values) {
					if text, ok := stringOf(values.Values[i], nil); ok {
						constants[name.Name] = text
					}
				}
			}
		}
	}
}

func stringOf(expr ast.Expr, constants map[string]string) (string, bool) {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(e.Value)
		return text, err == nil && e.Kind == token.STRING
	case *ast.Ident:
		text, ok := constants[e.Name]
		return text, ok
	}
	return "", false
}

// raisedEvents returns the events of a statement that sets HX-Trigger: a list
// of names or a JSON object with them as keys.
func raisedEvents(stmt ast.Stmt, constants map[string]string) []string {
	expr, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return nil
	}
	call, ok := expr.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return nil
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Set" && method.Sel.Name != "Add" {
		return nil
	}
	header, _ := stringOf(call.Args[0], constants)
	if !slices.Contains([]string{"hx-trigger", "hx-trigger-after-swap", "hx-trigger-after-settle"}, strings.ToLower(header)) {
		return nil
	}
	value, _ := stringOf(call.Args[1], constants)
	var details map[string]json.RawMessage
	if json.Unmarshal([]byte(value), &details) == nil {
		return slices.Collect(maps.Keys(details))
	}
	var events []string
	for event := range strings.SplitSeq(value, ",") {
		events = append(events, strings.TrimSpace(event))
	}
	return events
}
