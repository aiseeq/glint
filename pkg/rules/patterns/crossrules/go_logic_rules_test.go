package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/errrules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

// Repro from a real project: the opponent's slot defaulted to 2 and was
// replaced only when the name was found, so an unknown name analysed the
// wrong player.
func TestNotFoundIndexDefaultedPreassigned(t *testing.T) {
	violations := rulestest.GoFileRuleLines(t, errrules.NewNotFoundIndexDefaultedRule(), "app.go", `package app

import "slices"

func Slot(names []string, opp string) int64 {
	p := int64(2) // want
	if i := slices.Index(names, opp); i >= 0 {
		p = int64(i + 1)
	}
	return p
}

func Cut(s string, sep byte) string {
	end := len(s)
	for i := range s {
		if s[i] == sep {
			end = i
			break
		}
	}
	return s[:end]
}

func Section(lines []string, title string) int {
	line := 1
	if i := slices.Index(lines, title); i >= 0 {
		line = i + 1
	}
	return line
}
`)
	assert.Equal(t, []int{6}, violations)
}
