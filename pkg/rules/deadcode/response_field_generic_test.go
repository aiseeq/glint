package deadcode

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

const genericJSONClient = `package client

import "encoding/json"

type Envelope[T any] struct {
	Data  T
	Local any ` + "`json:\"-\"`" + `
}

func Call[T any](body []byte) (T, error) {
	var none, result T
	if err := json.Unmarshal(body, &result); err != nil {
		return none, err
	}
	return result, nil
}

func CallEnvelope[T any](body []byte) (T, error) {
	var out Envelope[T]
	err := json.Unmarshal(body, &out)
	return out.Data, err
}

func Send[T any](value T) ([]byte, error) { return json.Marshal(value) }

type Frame[A, B any] struct {
	Data  A
	Local B ` + "`json:\"-\"`" + `
	local B
}

func CallFrame[A, B any](body []byte) (A, error) {
	var out Frame[A, B]
	err := json.Unmarshal(body, &out)
	return out.Data, err
}

type Store[T any] struct{}

func (Store[T]) Get(body []byte) (T, error) { return Call[T](body) }

func (Store[T]) Put(value T) ([]byte, error) { return json.Marshal(value) }
`

// A struct put in for the type parameter a generic function decodes JSON into
// comes from outside: through a second generic function, inside an envelope
// and as an element of the decoded type.
func TestResponseFieldNeverSetGenericJSON(t *testing.T) {
	assert.Empty(t, responseFieldNeverSetLines(t, map[string]string{
		"client/client.go": genericJSONClient,
		"web/web.go": `package web

import "example.com/rulestest/client"

type shop struct {
	ID    string ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
}

type shopList struct {
	Shops []shop ` + "`json:\"shops\"`" + `
}

func call[T any](body []byte) (T, error) {
	result, err := client.Call[T](body)
	if err == nil {
		return result, nil
	}
	return result, err
}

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

func orders[T any](body []byte) ([]T, error) { return client.CallEnvelope[[]T](body) }

func Order(body []byte) string {
	got, err := orders[order](body)
	if err != nil {
		got = []order{{ID: "a"}}
	}
	return got[0].State
}
`,
	}))
}

// A struct the program only sends is still a finding when a generic function
// sends it, when it fills a field JSON leaves alone, when it lies behind a named
// slice, as with a direct call of the decoder, and when its type has a method
// that decodes but only the one that encodes is called.
func TestResponseFieldNeverSetGenericSentOnly(t *testing.T) {
	const web = `package web

import "example.com/rulestest/client"

type reply struct {
	ID    int    ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
}
`
	for name, use := range map[string]string{
		"sent by a generic function": `
func Use([]byte) ([]byte, error) { return client.Send(reply{ID: 1}) }
`,
		"parameter of a skipped field": `
func Use(body []byte) ([]byte, error) {
	id, err := client.CallFrame[int, reply](body)
	if err != nil {
		return nil, err
	}
	return client.Send(reply{ID: id})
}
`,
		"skipped field of the struct put in": `
func Use(body []byte) ([]byte, error) {
	got, err := client.Call[client.Frame[int, reply]](body)
	if err != nil {
		return nil, err
	}
	return client.Send(reply{ID: got.Data})
}
`,
		"behind a named slice whose elements decode themselves": `
type reference struct {
	ID       int
	Resolved reply
}

func (r *reference) UnmarshalJSON(body []byte) (err error) {
	r.ID, err = client.Call[int](body)
	return err
}

type references []reference

func Use(body []byte) ([]byte, error) {
	got, err := client.Call[references](body)
	if err != nil {
		return nil, err
	}
	return client.Send(reply{ID: got[0].ID})
}
`,
		"another method decodes": `
func Use([]byte) ([]byte, error) { return client.Store[reply]{}.Put(reply{ID: 1}) }

func Read(body []byte) (int, error) { return client.Store[int]{}.Get(body) }
`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, []string{"web/web.go:Field reply.Title (j"}, responseFieldNeverSetLines(t, map[string]string{
				"client/client.go": genericJSONClient, "web/web.go": web + use,
			}))
		})
	}
}
