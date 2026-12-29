package deadcode

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
)

const genericClient = `package client

import "encoding/json"

type Envelope[T any] struct {
	Data T ` + "`json:\"data\"`" + `
}

func Call[T any](body []byte) (T, error) {
	var out T
	err := json.Unmarshal(body, &out)
	return out, err
}

func CallEnvelope[T any](body []byte) (T, error) {
	var out Envelope[T]
	err := json.Unmarshal(body, &out)
	return out.Data, err
}

type Resource[T any] struct{ Path string }

func (r Resource[E]) List(body []byte) ([]E, error) { return Call[[]E](body) }

func Send[T any](value T) ([]byte, error) { return json.Marshal(value) }

func First[T any](values []T) T { return values[0] }
`

// A struct put in for the type parameter of a generic function that decodes
// JSON into it is input: through another generic function, an envelope, a
// method of a generic type, and as an element of the decoded type.
func TestResponseFieldNeverSetDecodedByGenericFunction(t *testing.T) {
	assert.Empty(t, responseFieldNeverSetLines(t, map[string]string{
		"client/client.go": genericClient,
		"web/web.go": `package web

import "example.com/rulestest/client"

type shop struct {
	ID    string ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
}

type shopList struct {
	Shops []shop ` + "`json:\"shops\"`" + `
}

func call[T any](body []byte) (T, error) { return client.Call[T](body) }

func Shops(body []byte) string {
	list, err := call[shopList](body)
	if err != nil {
		list.Shops = []shop{{ID: "a"}}
	}
	return list.Shops[0].Title
}

type order struct {
	ID    string ` + "`json:\"id\"`" + `
	State string ` + "`json:\"state\"`" + `
}

func Order(body []byte) string {
	got, err := client.CallEnvelope[order](body)
	if err != nil {
		got = order{ID: "a"}
	}
	return got.State
}

type coin struct {
	ID   string ` + "`json:\"id\"`" + `
	Name string ` + "`json:\"name\"`" + `
}

var coins = client.Resource[coin]{Path: "/coins"}

func Coin(body []byte) string {
	got, err := coins.List(body)
	if err != nil {
		got = []coin{{ID: "a"}}
	}
	return got[0].Name
}
`,
	}))
}

// The same field of a struct the program only sends is still a finding, also
// when a generic function that decodes nothing takes the struct.
func TestResponseFieldNeverSetSentByGenericFunction(t *testing.T) {
	assert.Equal(t, []string{"web/web.go:Field shop.Title (js", "web/web.go:Field order.State (j"},
		responseFieldNeverSetLines(t, map[string]string{
			"client/client.go": genericClient,
			"web/web.go": `package web

import (
	"encoding/json"

	"example.com/rulestest/client"
)

type shop struct {
	ID    string ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
}

func Shop() ([]byte, error) { return json.Marshal(shop{ID: "a"}) }

type order struct {
	ID    string ` + "`json:\"id\"`" + `
	State string ` + "`json:\"state\"`" + `
}

func Order() ([]byte, error) { return client.Send(client.First([]order{{ID: "a"}})) }
`,
		}))
}

// Settings a generic loader decodes are settings; the ones a generic function
// also writes out are read by the encoder.
func TestUnusedConfigFieldLoadedByGenericFunction(t *testing.T) {
	violations, err := NewUnusedConfigFieldRule().AnalyzeGoProject(rulestest.Project(t, map[string]string{
		"client/client.go": genericClient,
		"app/app.go": `package app

import "example.com/rulestest/client"

type Settings struct {
	Port  int ` + "`yaml:\"port\"`" + `
	Limit int ` + "`yaml:\"limit\"`" + `
}

type State struct {
	Port  int ` + "`yaml:\"port\"`" + `
	Limit int ` + "`yaml:\"limit\"`" + `
}

func Load(body []byte) (int, error) {
	settings, err := client.Call[Settings](body)
	return settings.Port, err
}

func Copy(body []byte) ([]byte, error) {
	state, err := client.Call[State](body)
	if err != nil {
		return nil, err
	}
	return client.Send(state)
}
`,
	}))
	require.NoError(t, err)
	var lines []int
	for _, v := range violations {
		lines = append(lines, v.Line)
	}
	assert.Equal(t, []int{7}, lines)
}

// deadcodeFindings runs the four rules that read the field accesses.
func deadcodeFindings(t *testing.T, files map[string]string) []string {
	t.Helper()
	project := rulestest.Project(t, files)
	var found []string
	for _, rule := range []rules.GoProjectRule{
		NewResponseFieldNeverSetRule(), NewNeverAssignedFieldRule(), NewUnusedConfigFieldRule(), NewUnusedFieldRule(),
	} {
		violations, err := rule.AnalyzeGoProject(project)
		require.NoError(t, err)
		for _, v := range violations {
			found = append(found, fmt.Sprintf("%s:%d", v.Rule, v.Line))
		}
	}
	return found
}

// A generic codec with both methods decodes only the types whose read is
// called and encodes only the ones whose write is, also through a method of an
// embedded codec.
func TestFieldAccessTellsMethodsOfGenericTypeApart(t *testing.T) {
	assert.ElementsMatch(t, []string{
		"response-field-never-set:20", "never-assigned-field:21", "unused-config-field:24", "unused-field:25",
	}, deadcodeFindings(t, map[string]string{"codec/codec.go": `package codec

import "encoding/json"

type codec[T any] struct{}

func (codec[T]) read(b []byte) (v T, err error) {
	err = json.Unmarshal(b, &v)
	return v, err
}

func (c codec[T]) write(v T) ([]byte, error) { return c.encode(v) }

func (codec[T]) encode(v T) ([]byte, error) { return json.Marshal(v) }

type replies struct{ codec[reply] }

type reply struct {
	ID    int    ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
	Count *int
}
type Config struct {
	Failed bool ` + "`json:\"failed\"`" + `
	Spare  int
}

func Read(b []byte) (Config, error) { return codec[Config]{}.read(b) }

func Load(b []byte, c *Config) error { return json.Unmarshal(b, c) }

func Send() ([]byte, error) { return replies{}.write(reply{ID: 1}) }

func Value() int { v := reply{ID: 1}; return *v.Count }
`}))
}

// A decoder leaves alone an unexported field and one its tag takes out: the
// type put in for such a field is not decoded.
func TestFieldAccessSkipsGenericFieldsOutsideTheCodec(t *testing.T) {
	const sentOnly, decoded = "response-field-never-set:18", "unused-config-field:21"
	for field, want := range map[string][]string{
		"Local B `json:\"-\"`":                {sentOnly},
		"Local B `json:\"-\" yaml:\"local\"`": {sentOnly},
		"local B":                             {sentOnly, "unused-field:7"},
		"Local B `yaml:\"-\"`":                {decoded},
		"Local B":                             {decoded},
	} {

		source := `package web

import "encoding/json"

type frame[A, B any] struct {
	Data A
	` + field + `
}

func read[A, B any](b []byte) (frame[A, B], error) {
	var f frame[A, B]
	err := json.Unmarshal(b, &f)
	return f, err
}

type reply struct {
	ID    int    ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
}
type meta struct {
	Failed bool ` + "`json:\"failed\"`" + `
}

func Send(b []byte) ([]byte, error) {
	got, err := READ[int, reply]END(b)
	if err != nil {
		return nil, err
	}
	return json.Marshal(reply{ID: got.Data})
}

func ID(b []byte) (int, error) {
	got, err := READ[int, meta]END(b)
	return got.Data, err
}

func load[T any](b []byte) (v T, err error) {
	err = into(b, &v)
	return v, err
}

func into(b []byte, out any) error { return json.Unmarshal(b, out) }
`
		// The parameter stands in the struct decoded, or the struct is put in.
		for name, read := range map[string]*strings.Replacer{
			"parameter": strings.NewReplacer("READ", "read", "END", ""),
			"argument":  strings.NewReplacer("READ", "load[frame", "END", "]"),
		} {
			assert.Equal(t, want, deadcodeFindings(t, map[string]string{"web/web.go": read.Replace(source)}), "%s: %s", name, field)
		}
	}
}

// A method called through an interface, by the project or by a library, works
// with what is put in for its type, also when another type's is called directly.
func TestFieldAccessFollowsMethodsBehindInterfaces(t *testing.T) {
	const direct = `
func Direct() ([]byte, error) { return writer[int]{}.Write(1) }
`
	for name, use := range map[string]string{
		"interface": `
type sink interface{ Write(Alert) ([]byte, error) }

func send(s sink, v Alert) ([]byte, error) { return s.Write(v) }

func Copy(b []byte) ([]byte, error) { return send(writer[Alert]{}, read[Alert](b)) }
` + direct,
		"embedded": `
type sink interface {
	Write(Alert) ([]byte, error)
	Close()
}

type file struct{ writer[Alert] }

func (file) Close() {}

func send(s sink, v Alert) ([]byte, error) { return s.Write(v) }

func Copy(b []byte) ([]byte, error) { return send(file{}, read[Alert](b)) }
` + direct,
		"generic interface": `
type sink[T any] interface{ Write(T) ([]byte, error) }

func send[T any](s sink[T], v T) ([]byte, error) { return s.Write(v) }

func Copy(b []byte) ([]byte, error) { return send[Alert](writer[Alert]{}, read[Alert](b)) }
` + direct,
		"library": `
func Copy(b []byte) (any, Alert) { return writer[Alert]{}, read[Alert](b) }
`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, deadcodeFindings(t, map[string]string{"web/web.go": `package web

import "encoding/json"

type Alert struct {
	Failed bool ` + "`json:\"failed\"`" + `
}

func read[T any](b []byte) (v T) {
	if err := json.Unmarshal(b, &v); err != nil {
		panic(err)
	}
	return v
}

type writer[T any] struct{}

func (writer[T]) Write(v T) ([]byte, error) { return json.Marshal(v) }
` + use}))
		})
	}
}
