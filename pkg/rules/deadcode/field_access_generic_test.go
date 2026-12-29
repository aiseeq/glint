package deadcode

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
