package qarules

import (
	"go/ast"
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// The URL is that of the request the client sends, not of another one the
// variable held before.
func TestHTTPURLFieldsIn_RequestSent(t *testing.T) {
	const src = `package p

import (
	"context"
	"net/http"
)

type C struct{ status, login string }

func (c *C) F(ctx context.Context) {
	req, _ := http.NewRequest("GET", c.status, nil)
	BODY
	http.DefaultClient.Do(req)
}
`
	for body, want := range map[string][]string{
		"": {"status"},
		`req, _ = http.NewRequest("GET", c.login, nil)`: {"login"},
		"req = req.WithContext(ctx)":                    {"status"},
	} {
		project := rulestest.Project(t, map[string]string{"p/p.go": strings.Replace(src, "BODY", body, 1)})
		file := project.Files[0]
		var fields []string
		for field := range httpURLFieldsIn(file.GoAST.Decls[2].(*ast.FuncDecl), file.GoTypesInfo) {
			fields = append(fields, field.Name())
		}
		assert.Equal(t, want, fields, body)
	}
}
