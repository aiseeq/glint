package crossrules

import (
	"strings"
	"testing"

	ownrules "github.com/aiseeq/glint/pkg/rules/patterns/errrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/security"
	"github.com/stretchr/testify/assert"
)

func TestErrorCauseDropped5xxLogged(t *testing.T) {
	code := `package h
import (
	"log/slog"
	"net/http"
	"os"
)
type Handler struct{ path string }
func (h *Handler) page(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(h.path)
	if err != nil {
		slog.Error("read page", "err", err)
		http.Error(w, "could not render the page", http.StatusInternalServerError)
		return
	}
	w.Write(data)
}`

	rule := ownrules.NewErrorCauseDroppedRule()
	assert.Empty(t, patterntest.AnalyzeGoSnippet(t, rule, code))
	assert.Empty(t, patterntest.AnalyzeGoSnippet(t, security.NewErrorDetailIn5xxResponseRule(), code))

	withoutLog := strings.Replace(code, "\t\tslog.Error(\"read page\", \"err\", err)\n", "", 1)
	assert.Len(t, patterntest.AnalyzeGoSnippet(t, rule, withoutLog), 1)
}
