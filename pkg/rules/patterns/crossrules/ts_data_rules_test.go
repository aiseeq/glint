package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/dbrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// An API that reports the creation time as the time of the last change tells
// the client nothing changed since.
func TestUpdatedAtFromCreatedAt(t *testing.T) {
	ctx := rulestest.GoFile(t, "store/convert.go", `package store

import "time"

type Inv struct{ CreatedAt, UpdatedAt time.Time }
type Resp struct{ CreatedAt, UpdatedAt time.Time }

func updatedAt(i *Inv) time.Time {
	return i.CreatedAt
}

func toResp(i *Inv) Resp {
	return Resp{
		CreatedAt: i.CreatedAt,
		UpdatedAt: updatedAt(i),
	}
}

func direct(i *Inv) Resp {
	return Resp{CreatedAt: i.CreatedAt, UpdatedAt: i.CreatedAt}
}

func right(i *Inv) Resp {
	return Resp{CreatedAt: i.CreatedAt, UpdatedAt: i.UpdatedAt}
}
`)
	assert.Equal(t, []string{"store/convert.go:15", "store/convert.go:20"}, patterntest.FoundLines(dbrules.NewUpdatedAtFromCreatedAtRule().AnalyzeFile(ctx)))
}
