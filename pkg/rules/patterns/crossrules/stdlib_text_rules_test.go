package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/patterns/httprules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client sending "application/json; charset=utf-8" is not JSON to an exact
// comparison: the body is skipped and the request proceeds without it.
func TestContentTypeExactCompare(t *testing.T) {
	file := rulestest.GoFile(t, "api/handler.go", `package api

import (
	"net/http"
	"strings"
)

func handle(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Content-Type") == "application/json" {
	}
	if req.Header.Get("content-type") != "application/json" {
	}
	switch req.Header.Get("Content-Type") {
	case "text/plain":
	}
	ct := req.Header.Get("Content-Type")
	if ct == "application/json" {
	}
	if strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
	}
	if req.Header.Get("Content-Type") == "" {
	}
	if req.Header.Get("Accept") == "application/json" {
	}
}
`)
	assert.Equal(t, []string{"api/handler.go:11", "api/handler.go:14", "api/handler.go:17", "api/handler.go:9"},
		patterntest.FoundLines(httprules.NewContentTypeExactCompareRule().AnalyzeFile(file)))
}

// %w means something only to fmt.Errorf: a log line or a Sprintf gets
// "%!w(...)" instead of the error text.
func TestPrintfWrapVerbOutsideErrorf(t *testing.T) {
	file := rulestest.GoFile(t, "service/deposit.go", `package service

import (
	"fmt"
	"log"
)

func process(err error, logger *log.Logger) string {
	logger.Printf("validation failed: %w", err)
	msg := fmt.Sprintf("database error: %w", err)
	_ = fmt.Errorf("begin tx: %w", err)
	_ = wrapf("begin tx: %w", err)
	_ = fmt.Sprintf("100%%w")
	_ = fmt.Sprintf("done: %%w %d", 1)
	logger.Println("literal %w text", err)
	return msg
}

func wrapf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
`)
	rule := gorules.NewPrintfWrapVerbRule()
	rule.UseProjectFiles([]*core.FileContext{file})
	assert.Equal(t, []string{"service/deposit.go:10", "service/deposit.go:9"}, patterntest.FoundLines(rule.AnalyzeFile(file)))
}

// Slicing a string by a byte count cuts a multi-byte character in half: the
// varchar column receives invalid UTF-8 and the insert fails.
func TestStringTruncationSplitsRune(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/rulestest\n\ngo 1.24\n",
		"store/text.go": `package store

import (
	"strings"
	"unicode/utf8"
)

type Record struct{ Description string }

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func clip(r *Record, limit int) {
	if len(r.Description) > limit {
		r.Description = r.Description[:limit] + "..."
	}
}

func clipBytes(b []byte, maxLen int) []byte {
	if len(b) > maxLen {
		return b[:maxLen]
	}
	return b
}

func prefix(s string) string {
	if i := strings.Index(s, ":"); i >= 0 {
		return s[:i]
	}
	return s
}

func runeSafe(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	for maxLen > 0 && !utf8.RuneStart(s[maxLen]) {
		maxLen--
	}
	return s[:maxLen]
}

func unrelated(s string, n int) string {
	return s[:n]
}

func preview(body string) string {
	if len(body) > 200 {
		body = body[:200]
	}
	return body
}

func title(t string) string {
	if len(t) > 12 {
		return t[:12] + "..."
	}
	return t
}

func hasPrefixFold(header, prefix string) bool {
	return len(header) >= len(prefix) && strings.EqualFold(header[:len(prefix)], prefix)
}

func isNew(name string) bool {
	return len(name) > 3 && name[:3] == "New"
}

func day(stamp string) string {
	if len(stamp) >= 10 {
		return stamp[:10]
	}
	return stamp
}

func shortID(requestID string, maxLen int) string {
	if len(requestID) > maxLen {
		return requestID[:maxLen]
	}
	return requestID
}

func before(line string, col int) string {
	if col <= len(line) {
		return line[:col]
	}
	return line
}
`,
		// A negated class of ASCII characters leaves ASCII only: every byte is
		// a whole character and the cut cannot split one.
		"store/slug.go": `package store

import (
	"regexp"
	"strings"
)

var nonWord = regexp.MustCompile(` + "`[^a-z0-9\\s]+`" + `)

func slugTitle(title string) string {
	title = strings.ToLower(title)
	title = regexp.MustCompile(` + "`[^a-z0-9\\s]`" + `).ReplaceAllString(title, "")
	title = regexp.MustCompile(` + "`\\s+`" + `).ReplaceAllString(title, "-")
	title = strings.TrimSpace(title)
	if len(title) > 50 {
		title = title[:50]
	}
	return title
}

func slugName(name string) string {
	name = nonWord.ReplaceAllString(name, "-")
	if len(name) > 40 {
		name = name[:40]
	}
	return name
}

func keepLetters(title string) string {
	title = regexp.MustCompile(` + "`[^a-zа-я\\s]`" + `).ReplaceAllString(title, "")
	if len(title) > 50 {
		title = title[:50]
	}
	return title
}

func cleanedThenRestored(title, original string) string {
	title = nonWord.ReplaceAllString(title, "")
	title = original
	if len(title) > 50 {
		title = title[:50]
	}
	return title
}
`,
	}
	violations, err := gorules.NewStringTruncationSplitsRuneRule().AnalyzeGoProject(rulestest.Project(t, files))
	require.NoError(t, err)
	assert.Equal(t, []string{"store/slug.go:32", "store/slug.go:41", "store/text.go:14", "store/text.go:19", "store/text.go:53", "store/text.go:60"}, patterntest.FoundLines(violations))
}
