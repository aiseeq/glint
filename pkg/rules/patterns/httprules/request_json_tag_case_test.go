package httprules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// encoding/json matches lowerCamel client keys to capitalized names by case folding.
func TestRequestJSONTagCase(t *testing.T) {
	violations, err := NewRequestJSONTagCaseRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"api/models.go": `package api

type Transfer struct {
	ID        string ` + "`json:\"id\"`" + `
	UserID    string ` + "`json:\"userId\"`" + `
	Balance   string ` + "`json:\"balance\"`" + `
	Currency  string ` + "`json:\"currency\"`" + `
	CreatedAt string ` + "`json:\"createdAt\"`" + `
	UpdatedAt string ` + "`json:\"updatedAt\"`" + `
	Status    string ` + "`json:\"status\"`" + `
	Network   string ` + "`json:\"network\"`" + `
	Address   string ` + "`json:\"address\"`" + `
	Label     string ` + "`json:\"label,omitempty\"`" + `
}

type Payout struct {
	ID        string ` + "`json:\"id\"`" + `
	UserID    string ` + "`json:\"userId\"`" + `
	Balance   string ` + "`json:\"balance\"`" + `
	Currency  string ` + "`json:\"currency\"`" + `
	CreatedAt string ` + "`json:\"createdAt\"`" + `
	UpdatedAt string ` + "`json:\"updatedAt\"`" + `
	Status    string ` + "`json:\"status\"`" + `
	Network   string ` + "`json:\"network\"`" + `
	Address   string ` + "`json:\"address\"`" + `
	Label     string ` + "`json:\"label,omitempty\"`" + `
}

type Account struct {
	ID        string ` + "`json:\"id\"`" + `
	UserID    string ` + "`json:\"userId\"`" + `
	Balance   string ` + "`json:\"balance\"`" + `
	Currency  string ` + "`json:\"currency\"`" + `
	CreatedAt string ` + "`json:\"createdAt\"`" + `
	UpdatedAt string ` + "`json:\"updatedAt\"`" + `
	Status    string ` + "`json:\"status\"`" + `
	Network   string ` + "`json:\"network\"`" + `
	Address   string ` + "`json:\"address\"`" + `
	Label     string ` + "`json:\"label,omitempty\"`" + `
}

type depositRequest struct {
	Amount  string ` + "`json:\"amount\"`" + `
	Network string ` + "`json:\"network\"`" + `
}

type ProviderQuote struct {
	Rate   string ` + "`json:\"Rate\"`" + `
}
`,
		"api/handlers.go": `package api

import (
	"encoding/json"
	"io"
	"net/http"
)

func createOrder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		StrategyID string ` + "`json:\"StrategyID\"`" + `
		Amount     string ` + "`json:\"Amount\"`" + `
		Note       string ` + "`json:\"note\"`" + `
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
	}
}

func deposit(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	var req depositRequest
	_ = json.Unmarshal(body, &req)
}

func fetchQuote(client *http.Client) (*ProviderQuote, error) {
	resp, err := client.Get("https://quotes.example/latest")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var quote ProviderQuote
	return &quote, json.NewDecoder(resp.Body).Decode(&quote)
}
`,
	}))
	require.NoError(t, err)
	assert.Empty(t, violations)
}

func TestRequestJSONTagCase_SnakeCase(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
		key  string
	}{
		{name: "UserID", want: true, key: "user_id"},
		{name: "Amount", want: false},
		{name: "IDs", want: false},
		{name: "URLs", want: false},
		{name: "OAuth", want: false},
		{name: "IPv4", want: false},
		{name: "UserIDs", want: true, key: "user_ids"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			violations, err := NewRequestJSONTagCaseRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
				"api.go": "package api\nimport (\"encoding/json\"; \"net/http\")\n" +
					"type Style struct { A string `json:\"user_id\"`; B string `json:\"created_at\"`; C string `json:\"updated_at\"`; D string `json:\"account_id\"`; E string `json:\"first_name\"`; F string `json:\"last_name\"`; G string `json:\"postalCode\"`; H string `json:\"countryCode\"`; I string `json:\"orderId\"`; J string `json:\"totalAmount\"`; K string `json:\"one\"`; L string `json:\"two\"`; M string `json:\"three\"`; N string `json:\"four\"`; O string `json:\"five\"`; P string `json:\"six\"`; Q string `json:\"seven\"`; R string `json:\"eight\"`; S string `json:\"nine\"`; T string `json:\"ten\"` }\n" +
					"func handle(r *http.Request) { var req struct { Value string `json:\"" + tc.name + "\"` }; _ = json.NewDecoder(r.Body).Decode(&req) }\n",
			}))
			require.NoError(t, err)
			if tc.want {
				require.Equal(t, []string{"api.go:4"}, patterntest.FoundLines(violations))
				assert.Contains(t, violations[0].Message, `"`+tc.key+`"`)
			} else {
				assert.Empty(t, violations)
			}
		})
	}
}

func TestRequestJSONTagCase_TrimpathNestedReplaceModule(t *testing.T) {
	root, contexts := rulestest.Module(t, map[string]string{
		"go.mod":        "module example.com/app\n\ngo 1.24\n\nrequire example.com/shared v0.0.0\nreplace example.com/shared => ./shared\n",
		"shared/go.mod": "module example.com/shared\n\ngo 1.24\n",
		"shared/request.go": "package shared\n\ntype ID string\n\ntype Input struct {\n" +
			"StrategyID ID `json:\"StrategyID\"`\n" +
			"A string `json:\"a_value\"`\nB string `json:\"b_value\"`\nC string `json:\"c_value\"`\nD string `json:\"d_value\"`\n" +
			"E string `json:\"e_value\"`\nF string `json:\"f_value\"`\nG string `json:\"g_value\"`\nH string `json:\"h_value\"`\nI string `json:\"i_value\"`\n}\n",
		"handler.go": "package app\n\nimport (\"encoding/json\"; \"net/http\"; \"example.com/shared\")\n\n" +
			"func Handle(w http.ResponseWriter, r *http.Request) { var input shared.Input; _ = json.NewDecoder(r.Body).Decode(&input) }\n",
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{ListPackages: func(cfg *packages.Config, patterns ...string) ([]*packages.Package, error) {
		cfg.BuildFlags = []string{"-trimpath"}
		return packages.Load(cfg, patterns...)
	}})
	require.NoError(t, err)
	violations, err := NewRequestJSONTagCaseRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Equal(t, "shared/request.go", violations[0].File)
	assert.Equal(t, 6, violations[0].Line)
}

// The request type of a nested module that imports "C" is reported in its
// file: cgo type-checks generated files, the trimmed position still names the
// source file.
func TestRequestJSONTagCase_CgoNestedReplaceModule(t *testing.T) {
	rulestest.RequireCgo(t)
	root, contexts := rulestest.Module(t, map[string]string{
		"go.mod":        "module example.com/app\n\ngo 1.24\n\nrequire example.com/shared v0.0.0\nreplace example.com/shared => ./shared\n",
		"shared/go.mod": "module example.com/shared\n\ngo 1.24\n",
		"shared/request.go": "package shared\n\n/*\nstatic int seven(void) { return 7; }\n*/\nimport \"C\"\n\n" +
			"type Input struct {\n\tStrategyID string `json:\"StrategyID\"`\n}\n\nfunc Seven() int { return int(C.seven()) }\n",
		"shared/style.go": "package shared\n\ntype Style struct {\n" +
			"A string `json:\"a_value\"`\nB string `json:\"b_value\"`\nC string `json:\"c_value\"`\nD string `json:\"d_value\"`\nE string `json:\"e_value\"`\n" +
			"F string `json:\"f_value\"`\nG string `json:\"g_value\"`\nH string `json:\"h_value\"`\nI string `json:\"i_value\"`\nJ string `json:\"j_value\"`\n}\n",
		"handler.go": "package app\n\nimport (\"encoding/json\"; \"net/http\"; \"example.com/shared\")\n\n" +
			"func Handle(w http.ResponseWriter, r *http.Request) { var input shared.Input; _ = json.NewDecoder(r.Body).Decode(&input) }\n",
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{})
	require.NoError(t, err)
	violations, err := NewRequestJSONTagCaseRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Equal(t, "shared/request.go", violations[0].File)
}

// Two fields of one name and type on one line - one of an anonymous struct -
// do not stop the run: the capitalized one is reported on its line.
func TestRequestJSONTagCase_NamesakeFieldsOnOneLine(t *testing.T) {
	root, contexts := rulestest.Module(t, map[string]string{
		"go.mod":        "module example.com/app\n\ngo 1.24\n\nrequire example.com/shared v0.0.0\nreplace example.com/shared => ./shared\n",
		"shared/go.mod": "module example.com/shared\n\ngo 1.24\n",
		"shared/request.go": "package shared\n\ntype Input struct {\n" +
			"\tMeta struct{ UserID string `json:\"user_id\"` } `json:\"meta\"`; UserID string `json:\"UserID\"`\n}\n\ntype Style struct {\n" +
			"A string `json:\"a_value\"`\nB string `json:\"b_value\"`\nC string `json:\"c_value\"`\nD string `json:\"d_value\"`\nE string `json:\"e_value\"`\n" +
			"F string `json:\"f_value\"`\nG string `json:\"g_value\"`\nH string `json:\"h_value\"`\nI string `json:\"i_value\"`\nJ string `json:\"j_value\"`\n}\n",
		"handler.go": "package app\n\nimport (\"encoding/json\"; \"net/http\"; \"example.com/shared\")\n\n" +
			"func Handle(w http.ResponseWriter, r *http.Request) { var input shared.Input; _ = json.NewDecoder(r.Body).Decode(&input) }\n",
	})
	project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{})
	require.NoError(t, err)
	violations, err := NewRequestJSONTagCaseRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Equal(t, []string{"shared/request.go:4"}, patterntest.FoundLines(violations))
}

// A request type whose field is declared where the run has no plain file for
// it does not stop the run: under cgo it is reported in its source file, by a
// //line directive to a file outside the project it is skipped.
func TestRequestJSONTagCase_FieldPositionOutsideTheSyntax(t *testing.T) {
	style := "package app\n\ntype Style struct {\n" +
		"A string `json:\"a_value\"`\nB string `json:\"b_value\"`\nC string `json:\"c_value\"`\nD string `json:\"d_value\"`\nE string `json:\"e_value\"`\n" +
		"F string `json:\"f_value\"`\nG string `json:\"g_value\"`\nH string `json:\"h_value\"`\nI string `json:\"i_value\"`\nJ string `json:\"j_value\"`\n}\n"
	handler := "package app\n\nimport (\"encoding/json\"; \"net/http\")\n\n" +
		"func Handle(w http.ResponseWriter, r *http.Request) { var input Input; _ = json.NewDecoder(r.Body).Decode(&input) }\n"
	for _, tc := range []struct {
		name, request string
		cgo           bool
		want          []string
	}{
		{name: "cgo file of the module", cgo: true, want: []string{"request.go:9"},
			request: "package app\n\n/*\nstatic int seven(void) { return 7; }\n*/\nimport \"C\"\n\n" +
				"type Input struct {\n\tStrategyID string `json:\"StrategyID\"`\n}\n\nfunc Seven() int { return int(C.seven()) }\n"},
		{name: "line directive to a file outside",
			request: "package app\n\ntype Input struct {\n//line /elsewhere/request.tmpl:3\n\tStrategyID string `json:\"StrategyID\"`\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cgo {
				rulestest.RequireCgo(t)
			}
			root, contexts := rulestest.Module(t, map[string]string{
				"go.mod": "module example.com/app\n\ngo 1.24\n", "request.go": tc.request, "style.go": style, "handler.go": handler,
			})
			project, err := core.LoadGoProject(root, contexts, core.GoProjectOptions{})
			require.NoError(t, err)
			violations, err := NewRequestJSONTagCaseRule().AnalyzeGoProject(project)
			require.NoError(t, err)
			assert.Equal(t, tc.want, patterntest.FoundLines(violations))
		})
	}
}
