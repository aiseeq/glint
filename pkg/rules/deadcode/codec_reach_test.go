package deadcode

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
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
		"a generic struct": `
type box[T any] struct{ Item T }

type boxes []box[reply]

func Use(body []byte) (v boxes, err error) { return v, json.Unmarshal(body, &v) }
`,
		"a method of another signature": `
type page struct{ Inner reply }

func (*page) UnmarshalJSON(body string) error { return nil }

func (*page) UnmarshalText(body []byte) {}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"the least deep and the tagged of one name": `
type deep struct{ Inner int }

type left struct{ deep }

type right struct{ Inner reply }

type page struct {
	left
	right
}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"a wrapper over JSON and a database": both + `
func load(body []byte, v any) error {
	if err := json.Unmarshal(body, v); err != nil {
		return err
	}
	return database{}.Get(v, "SELECT 1")
}

func Use(body []byte) (v hidden, err error) { return v, load(body, &v) }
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
		"the reply decodes itself": `
func (r *reply) UnmarshalJSON(body []byte) error { return json.Unmarshal(body, &r.ID) }

type replies []reply

func Use(body []byte) (v replies, err error) { return v, json.Unmarshal(body, &v) }
`,
		"an embedded collection with an unexported name": `
type replies []reply

type page struct{ replies }

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"a field hidden by one less deep in another embedded struct": `
type base struct{ Shop reply }

type left struct{ base }

type right struct{ Shop int }

type page struct {
	left
	right
}

type pages []page

func Use(body []byte) (v pages, err error) { return v, json.Unmarshal(body, &v) }
`,
		"two fields of one name": `
type left struct{ Shop reply }

type right struct{ Shop int }

type page struct {
	left
	right
}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"a tagged field of the same name": `
type left struct{ Shop reply }

type right struct {
	X int 'json:"Shop"'
}

type page struct {
	left
	right
}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"one struct embedded twice": `
type base struct{ Shop reply }

type left struct{ base }

type right struct{ base }

type page struct {
	left
	right
}

func Use(body []byte) (v page, err error) { return v, json.Unmarshal(body, &v) }
`,
		"an unexported field in YAML": `
type page struct{ inner reply }

func Use(body []byte) (int, error) {
	var v page
	err := yaml.Unmarshal(body, &v)
	return v.inner.ID, err
}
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

type ForwardedRequest struct {
	ID    string 'json:"id"'
	Title string 'json:"title"'
}

func decode(r *http.Request, client, remote any) error {
	if err := json.NewDecoder(r.Body).Decode(client); err != nil {
		return err
	}
	return json.Unmarshal([]byte("{}"), remote)
}

func forward[T any](r *http.Request) (T, error) {
	var out T
	var client map[string]any
	err := decode(r, &client, &out)
	return out, err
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
	other, err := forward[ForwardedRequest](r)
	if err != nil {
		return
	}
	_, _ = w.Write([]byte(req.ID + remote.ID + other.ID))
}
`, "'", "`")})
	var fields []string
	for _, v := range violations {
		fields = append(fields, v.Context["field"].(string))
	}
	assert.Equal(t, []string{"CreateRequest.Title"}, fields)
}

// A field no decoder fills stays nil, and its use panics: decoding a list of
// the struct hides neither the field of a type that decodes itself, nor a
// function, nor a pointer another field of the same name takes the value from.
func TestNeverAssignedFieldOfDecodedStruct(t *testing.T) {
	const head = "package app\n\nimport \"encoding/json\"\n\ntype list []item\n\nfunc load(body []byte) (v list, err error) { return v, json.Unmarshal(body, &v) }\n"
	for name, test := range map[string]struct {
		code  string
		found int
	}{
		"filled by JSON": {`
type item struct{ Ref *int }

func Use(v item) int { return *v.Ref }
`, 0},
		"a type that decodes itself": {`
type item struct {
	ID  int
	Ref *int
}

func (i *item) UnmarshalJSON(body []byte) error { return json.Unmarshal(body, &i.ID) }

func Use(v item) int { return *v.Ref }
`, 1},
		"a function": {`
type item struct{ Hook func() }

func Use(v item) { v.Hook() }
`, 1},
		"a hidden pointer": {`
type base struct{ Ref *int }

type item struct {
	base
	Ref int
}

func Use(v item) int { return *v.base.Ref }
`, 1},
		"deep embedding of the same structs": {`
type a0 struct{ Ref *int }
type b0 struct{ ID int }
type a1 struct{ *a0; *b0 }
type b1 struct{ *a0; *b0 }
type item struct{ *a1; *b1; Next *item }

func Use(v a0) int { return *v.Ref }
`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			violations, err := NewNeverAssignedFieldRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{"app.go": head + test.code}))
			require.NoError(t, err)
			assert.Len(t, violations, test.found)
		})
	}
}

// A setting YAML fills and JSON leaves out of the answer is read by nobody,
// though the struct is sent; so is one its own encoder does not write, unless
// the encoder cannot be called: a value in a map has no address.
func TestUnusedConfigFieldOfEncodedStruct(t *testing.T) {
	for name, test := range map[string]struct {
		code string
		want []string
	}{
		"left out of JSON": {`
type options struct {
	Secret string 'yaml:"secret" json:"-"'
	Name   string 'yaml:"name"'
}

func Use(body []byte) ([]byte, error) {
	var v options
	if err := yaml.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	return json.Marshal(&v)
}
`, []string{"options.Secret"}},
		"an encoder of its own": {`
type options struct {
	Color string 'yaml:"color"'
}

func (*options) MarshalJSON() ([]byte, error) { return []byte("1"), nil }

func Use(body []byte) ([]byte, error) {
	var v options
	if err := yaml.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	return json.Marshal(&v)
}
`, []string{"options.Color"}},
		"an encoder of its own out of reach": {`
type options struct {
	Color string 'yaml:"color"'
}

func (*options) MarshalJSON() ([]byte, error) { return []byte("1"), nil }

func Use(body []byte) ([]byte, error) {
	var v options
	if err := yaml.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]options{"x": v})
}
`, nil},
		"never decoded from YAML": {`
type options struct {
	Name   string
	Secret string 'json:"-" yaml:"secret"'
}

func Use(body []byte) (string, error) {
	var v options
	err := json.Unmarshal(body, &v)
	return v.Name, err
}
`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			violations := analyzeConfigFields(t, map[string]string{
				"yaml/yaml.go": "package yaml\n\nfunc Unmarshal(body []byte, v any) error { return nil }\n",
				"app.go":       "package app\n\nimport (\n\t\"encoding/json\"\n\t\"example.com/rulestest/yaml\"\n)\n\nvar _ = yaml.Unmarshal\n" + strings.ReplaceAll(test.code, "'", "`"),
			})
			var fields []string
			for _, v := range violations {
				fields = append(fields, v.Context["field"].(string))
			}
			assert.Equal(t, test.want, fields)
		})
	}
}
