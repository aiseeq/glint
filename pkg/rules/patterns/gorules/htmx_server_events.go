package gorules

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/aiseeq/glint/pkg/core"
)

// eventsBeside returns the events of the Go code beside a template file. It
// lies in the module of the template, whatever part of it is checked.
func eventsBeside(template string) (map[string]bool, error) {
	template, err := filepath.Abs(template)
	if err != nil {
		return nil, fmt.Errorf("find the Go code beside a template: %w", err)
	}
	dir := filepath.Dir(template)
	module, found, err := core.NearestGoModule(dir)
	if err != nil {
		return nil, err
	}
	if !found {
		module = dir
	}
	inside, err := filepath.Rel(module, dir)
	if err != nil {
		return nil, fmt.Errorf("find the Go code beside a template: %w", err)
	}
	return serverEvents(os.DirFS(module), filepath.ToSlash(inside))
}

// serverEvents returns the events that the Go code beside a template, in its
// directory or the one above, raises on the page with every response of a
// handler: w.Header().Set("HX-Trigger", "items-listed") under no condition.
func serverEvents(project fs.FS, dir string) (map[string]bool, error) {
	events := make(map[string]bool)
	for _, dir := range slices.Compact([]string{dir, path.Dir(dir)}) {
		files, err := goFilesOf(project, dir)
		if err != nil {
			return nil, err
		}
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
					for _, event := range eventsRaisedBy(stmt, constants) {
						events[event] = true
					}
				}
				return true
			})
		}
	}
	return events, nil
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

func goFilesOf(project fs.FS, dir string) ([]*ast.File, error) {
	entries, err := fs.ReadDir(project, dir)
	if err != nil {
		return nil, fmt.Errorf("list the Go files beside a template: %w", err)
	}
	var files []*ast.File
	for _, entry := range entries {
		if path.Ext(entry.Name()) != ".go" || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		name := path.Join(dir, entry.Name())
		code, err := fs.ReadFile(project, name)
		if err != nil {
			return nil, fmt.Errorf("read the Go code beside a template: %w", err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, code, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse the Go code beside a template: %w", err)
		}
		files = append(files, file)
	}
	return files, nil
}

func collectStringConstants(file *ast.File, constants map[string]string) {
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != len(spec.Values) {
			return true
		}
		for i, name := range spec.Names {
			if text, ok := stringOf(spec.Values[i], nil); ok {
				constants[name.Name] = text
			}
		}
		return true
	})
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

// eventsRaisedBy returns the events of a statement that sets HX-Trigger: a list
// of names or a JSON object with them as keys.
func eventsRaisedBy(stmt ast.Stmt, constants map[string]string) []string {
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
	if field, ok := method.X.(*ast.SelectorExpr); ok && field.Sel.Name == "Header" {
		return nil // the header of a request the server sends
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
