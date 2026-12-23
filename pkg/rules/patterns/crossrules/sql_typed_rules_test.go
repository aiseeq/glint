package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// The legacy key the builder sets never reaches the snapshot the
// materializer reads back: there it is always empty.
func TestJSONIgnoredFieldLostInRoundTrip(t *testing.T) {
	assert.Equal(t, []string{"holdings/holdings.go:7"}, rulestest.ProjectRulePlaces(t, httprules.NewJSONIgnoredFieldLostInRoundTripRule(), map[string]string{
		"holdings/holdings.go": `package holdings

import "encoding/json"

type Holding struct {
	Key       string ` + "`json:\"key\"`" + `
	LegacyKey string ` + "`json:\"-\"`" + `
	Cached    string ` + "`json:\"-\"`" + `
	Local     string ` + "`json:\"-\"`" + `
}

type Snapshot struct {
	Holdings []Holding ` + "`json:\"holdings\"`" + `
}

func Build(keys []string) []byte {
	var s Snapshot
	for _, k := range keys {
		s.Holdings = append(s.Holdings, Holding{Key: k, LegacyKey: "old-" + k, Local: k})
	}
	raw, _ := json.Marshal(s)
	return raw
}

func Materialize(raw []byte) int {
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0
	}
	migrated := 0
	for i := range s.Holdings {
		s.Holdings[i].Cached = s.Holdings[i].Key
		if s.Holdings[i].LegacyKey != "" || s.Holdings[i].Cached != "" {
			migrated++
		}
	}
	return migrated
}
`,
	}))
}

// A field the function decoding the type computes anew loses nothing; one a
// builder derives from the stored fields, and no reader of the copy does, is
// lost all the same.
func TestJSONIgnoredFieldRecomputedAfterDecode(t *testing.T) {
	assert.Equal(t, []string{"sums/sums.go:8"}, rulestest.ProjectRulePlaces(t, httprules.NewJSONIgnoredFieldLostInRoundTripRule(), map[string]string{
		"sums/sums.go": `package sums

import "encoding/json"

type Sums struct {
	A    int ` + "`json:\"a\"`" + `
	N    int ` + "`json:\"-\"`" + `
	Sign int ` + "`json:\"-\"`" + `
}

func sign(a int) int { return min(1, max(-1, a)) }

func Build(a int) []byte {
	s := Sums{A: a}
	s.Sign = sign(s.A)
	raw, _ := json.Marshal(s)
	return raw
}

func Apply(raw []byte) int {
	var s Sums
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0
	}
	s.N = sign(s.A)
	return s.N + s.Sign
}
`,
	}))
}
