package deadcode

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const codecFixture = `package web

import (
	"encoding/json"
	"example.com/rulestest/yaml"
)

type reply struct {
	ID    int    'json:"id"'
	Title string 'json:"title"'
}

func send(id int) ([]byte, error) { return json.Marshal(reply{ID: id}) }

func readYAML(body []byte, v any) error { return yaml.Unmarshal(body, v) }

type database struct{}

func (database) Get(dst any, query string) error { return nil }
`

// codecLines runs response-field-never-set over the fixture, which sends a
// reply without its Title, and code that uses reply in some other way.
func codecLines(t *testing.T, code string) []string {
	t.Helper()
	return responseFieldNeverSetLines(t, map[string]string{
		"yaml/yaml.go": "package yaml\n\nfunc Unmarshal(body []byte, v any) error { return nil }\n",
		"web/web.go":   strings.ReplaceAll(codecFixture+code, "'", "`"),
	})
}

var replyTitle = []string{"web/web.go:Field reply.Title (j"}

// What a codec fills is input: through named collections, through the exported
// fields of an embedded struct, and by another codec or a database where JSON
// skips the field - whichever call comes first.
func TestCodecReachFilled(t *testing.T) {
	const both = `
type hidden struct {
	Inner reply 'json:"-" yaml:"inner"'
}
`
	for name, code := range map[string]string{
		"named slice": `
type replies []reply

func Use(body []byte) (v replies, err error) { return v, json.Unmarshal(body, &v) }
`,
		"named map in a field": `
type byName map[string]reply

type page struct{ Items byName }

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"a pointer put in, decoded by value": `
func read[T any](body []byte, fresh func() T) (T, error) {
	v := fresh()
	return v, json.Unmarshal(body, v)
}

func Use(body []byte) (*reply, error) { return read(body, func() *reply { return &reply{} }) }
`,
		"recursive map": `
type tree map[string]tree

func Use(body []byte) (v tree, r reply, err error) {
	if err = json.Unmarshal(body, &v); err != nil {
		return v, r, err
	}
	return v, r, json.Unmarshal(body, &r)
}
`,
		"embedded struct with an unexported name": `
type base struct{ Inner reply }

type page struct{ base }

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"YAML": both + `
func Use(body []byte) (v hidden, err error) { return v, yaml.Unmarshal(body, &v) }
`,
		"JSON, then YAML": both + `
func Use(body []byte) (v hidden, err error) {
	if err = json.Unmarshal(body, &v); err != nil {
		return v, err
	}
	return v, yaml.Unmarshal(body, &v)
}
`,
		"YAML, then JSON": both + `
func Use(body []byte) (v hidden, err error) {
	if err = yaml.Unmarshal(body, &v); err != nil {
		return v, err
	}
	return v, json.Unmarshal(body, &v)
}
`,
		"through a YAML wrapper": both + `
func Use(body []byte) (v hidden, err error) { return v, readYAML(body, &v) }
`,
		"JSON, then a database": both + `
func Use(body []byte) (v hidden, err error) {
	if err = json.Unmarshal(body, &v); err != nil {
		return v, err
	}
	return v, database{}.Get(&v, "SELECT 1")
}
`,
		"a database, then JSON": both + `
func Use(body []byte) (v hidden, err error) {
	if err = (database{}).Get(&v, "SELECT 1"); err != nil {
		return v, err
	}
	return v, json.Unmarshal(body, &v)
}
`,
	} {
		t.Run(name, func(t *testing.T) { assert.Empty(t, codecLines(t, code)) })
	}
}

// A field the codec leaves alone fills nothing: the reply behind it is still
// only sent.
func TestCodecReachSkipped(t *testing.T) {
	for name, code := range map[string]string{
		"nothing decoded": ``,
		`json:"-"`: `
type page struct {
	Inner reply 'json:"-"'
}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"unexported field": `
type page struct {
	ID    int
	inner reply
}

func Use(body []byte) (int, error) {
	var v page
	err := json.Unmarshal(body, &v)
	return v.inner.ID, err
}
`,
		"a type that decodes itself": `
type reference struct {
	ID       int
	Resolved reply
}

func (r *reference) UnmarshalJSON(body []byte) error { return json.Unmarshal(body, &r.ID) }

func Use(body []byte) (v []reference, err error) { return v, json.Unmarshal(body, &v) }
`,
		"a value where the decoder needs a pointer": `
func Use(body []byte) (v reply, err error) { return v, json.Unmarshal(body, v) }
`,
		"a value of a type put in": `
func read[T any](body []byte) (v T, err error) { return v, json.Unmarshal(body, v) }

func Use(body []byte) (reply, error) { return read[reply](body) }
`,
		"a field hidden by one of the same name": `
type base struct {
	Shop reply 'json:"shop"'
}

type page struct {
	base
	Shop int 'json:"shop"'
}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, replyTitle, codecLines(t, code)) })
	}
}

// A generic function that decodes the body of a request declares the type put
// in as a request, as a direct decoder does; one that decodes the answer of
// another service does not.
func TestUnusedConfigFieldGenericRequestDecoder(t *testing.T) {
	violations := analyzeConfigFields(t, map[string]string{"handler.go": strings.ReplaceAll(`package api

import (
	"encoding/json"
	"io"
	"net/http"
)

type CreateRequest struct {
	ID    string 'json:"id"'
	Title string 'json:"title"'
}

type RemoteRequest struct {
	ID    string 'json:"id"'
	Title string 'json:"title"'
}

func bind[T any](r *http.Request) (T, error) {
	var out T
	err := json.NewDecoder(r.Body).Decode(&out)
	return out, err
}

func fetch[T any](body io.Reader) (T, error) {
	var out T
	err := json.NewDecoder(body).Decode(&out)
	return out, err
}

func create(w http.ResponseWriter, r *http.Request) {
	req, err := bind[CreateRequest](r)
	if err != nil {
		return
	}
	remote, err := fetch[RemoteRequest](r.Body)
	if err != nil {
		return
	}
	_, _ = w.Write([]byte(req.ID + remote.ID))
}
`, "'", "`")})
	var fields []string
	for _, v := range violations {
		fields = append(fields, v.Context["field"].(string))
	}
	assert.Equal(t, []string{"CreateRequest.Title"}, fields)
}
