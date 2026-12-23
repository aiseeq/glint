package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/timerules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

const slogLoggerNoDefault = `package logging

import (
	"io"
	"log/slog"
)

func New(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}
`

// The configured logger is built, slog.Default is not set to it: the
// package-level slog calls write to the standard text handler instead.
func TestSlogDefaultNotSet(t *testing.T) {
	files := map[string]string{
		"logging/logger.go": slogLoggerNoDefault,
		"mail/send.go": `package mail

import "log/slog"

func Send(to string) {
	slog.Info("sent", "to", to)
}
`,
	}
	assert.Equal(t, []string{"logging/logger.go:9"}, rulestest.ProjectRulePlaces(t, timerules.NewSlogDefaultNotSetRule(), files))

	files["logging/logger.go"] = `package logging

import (
	"io"
	"log/slog"
)

func New(w io.Writer) *slog.Logger {
	logger := slog.New(slog.NewJSONHandler(w, nil))
	slog.SetDefault(logger)
	return logger
}
`
	assert.Empty(t, rulestest.ProjectRulePlaces(t, timerules.NewSlogDefaultNotSetRule(), files))

	delete(files, "mail/send.go")
	files["logging/logger.go"] = slogLoggerNoDefault
	assert.Empty(t, rulestest.ProjectRulePlaces(t, timerules.NewSlogDefaultNotSetRule(), files), "nothing logs through the default")
}
