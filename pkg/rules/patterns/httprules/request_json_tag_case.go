package httprules

import (
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/helpers"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patternkit"
)

func init() {
	rules.Register(NewRequestJSONTagCaseRule())
}

// RequestJSONTagCaseRule detects a request body decoded into fields whose JSON
// names start with a capital letter and differ from the snake_case keys used
// by the project:
//
//	var req struct {
//		UserID string `json:"UserID"`
//	}
//	json.NewDecoder(r.Body).Decode(&req)
//
// The project's client posts user_id; encoding/json matches keys without
// regard to case, but not names with an extra underscore, so UserID stays
// empty and the request fails or, worse, goes through with empty values. Only structs
// decoded from an incoming request are judged: a provider's response keeps
// the provider's names.
type RequestJSONTagCaseRule struct {
	rules.GoFileFindingRule
	*rules.BaseRule
}

// NewRequestJSONTagCaseRule creates the rule
func NewRequestJSONTagCaseRule() *RequestJSONTagCaseRule {
	return &RequestJSONTagCaseRule{BaseRule: rules.NewBaseRule(
		"request-json-tag-case",
		"patterns",
		"Detects request JSON names that do not match the project's snake_case keys even ignoring case",
		core.SeverityMedium,
	)}
}

// AnalyzeFile is a no-op: the project's style and the decoded type need the
// whole project.
func (r *RequestJSONTagCaseRule) AnalyzeFile(_ *core.FileContext) []*core.Violation { return nil }

// RequiresSSA reports that typed syntax is enough for this rule.
func (r *RequestJSONTagCaseRule) RequiresSSA() bool { return false }

// A project names its JSON keys in lowercase when at least this share of
// its tags, and at least jsonStyleMinTags of them, start with a lowercase
// letter.
const (
	jsonStyleLowerShare = 0.9
	jsonStyleMinTags    = 10
)

// AnalyzeGoProject reports the capitalized JSON names of the structs request
// bodies are decoded into.
func (r *RequestJSONTagCaseRule) AnalyzeGoProject(ctx *core.GoProjectContext) ([]*core.Violation, error) {
	lower, upper, multiword, snake := jsonTagCases(ctx)
	total := lower + upper
	if total < jsonStyleMinTags || float64(lower) < jsonStyleLowerShare*float64(total) || snake*2 <= multiword {
		return nil, nil
	}
	reported := make(map[token.Pos]bool)
	var violations []*core.Violation
	for _, fn := range patternkit.ProjectFuncDecls(ctx) {
		for _, target := range patternkit.RequestDecodeTargets(fn) {
			st, ok := helpers.StructUnder(fn.Info.TypeOf(target))
			if !ok {
				continue
			}
			for i := range st.NumFields() {
				field := st.Field(i)
				name, ok := capitalizedJSONName(st.Tag(i))
				snakeName := patternkit.SnakeCase(name)
				if !ok || strings.EqualFold(name, snakeName) || reported[field.Pos()] {
					continue
				}
				reported[field.Pos()] = true
				file, line, err := ctx.DeclaredAt(field)
				if errors.Is(err, core.ErrObjectNotInRun) {
					continue
				}
				if err != nil {
					return nil, fmt.Errorf("request json tag case: %w", err)
				}
				if file.IsSuppressed(line, r.Name()) {
					continue
				}
				v := r.CreateViolation(file.RelPath, line, fmt.Sprintf(
					"Request field %s uses JSON key %q, which does not match the project's snake_case key %q even ignoring case",
					field.Name(), name, snakeName))
				v.WithCode(strings.TrimSpace(file.GetLine(line)))
				v.WithSuggestion(fmt.Sprintf("Use the snake_case JSON key %q if that is what clients send", snakeName))
				violations = append(violations, v)
			}
		}
	}
	return violations, nil
}

// jsonTagCases counts the JSON names of the project's struct fields that
// start with a lowercase and with an uppercase letter, and counts the
// lowercase multiword names and those containing an underscore.
func jsonTagCases(ctx *core.GoProjectContext) (lower, upper, multiword, snake int) {
	for _, pkg := range ctx.Packages {
		if pkg == nil {
			continue
		}
		for _, file := range pkg.Files {
			if file.GoAST == nil || file.IsTestFile() {
				continue
			}
			ast.Inspect(file.GoAST, func(n ast.Node) bool {
				field, ok := n.(*ast.Field)
				if !ok || field.Tag == nil {
					return true
				}
				name, ok := patternkit.JsonTagName(strings.Trim(field.Tag.Value, "`"))
				if !ok {
					return true
				}
				first, _ := utf8.DecodeRuneInString(name)
				switch {
				case unicode.IsLower(first):
					lower++
					if strings.Contains(patternkit.SnakeCase(name), "_") {
						multiword++
						if strings.Contains(name, "_") {
							snake++
						}
					}
				case unicode.IsUpper(first):
					upper++
				}
				return true
			})
		}
	}
	return lower, upper, multiword, snake
}

// capitalizedJSONName returns a JSON name that starts with a capital letter.
func capitalizedJSONName(tag string) (string, bool) {
	name, ok := patternkit.JsonTagName(tag)
	if !ok {
		return "", false
	}
	first, _ := utf8.DecodeRuneInString(name)
	return name, unicode.IsUpper(first)
}
