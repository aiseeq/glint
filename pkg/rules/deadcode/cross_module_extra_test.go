package deadcode_test

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/deadcode"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/require"
)

func TestConstantParamFunctionValueFromAnotherModule(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/r\n\ngo 1.24\n",
		"internal/svc/svc.go": `package svc
func Render(strict bool) int { if strict { return 1 }; return 2 }
func Base() int { return Render(false) + Render(false) }`,
		"cmd/go.mod": "module example.com/r/cmd\n\ngo 1.24\n\nrequire example.com/r v0.0.0\nreplace example.com/r => ../\n",
		"cmd/main.go": `package main
import "example.com/r/internal/svc"
var Render = svc.Render
func main() { _ = svc.Base() }`,
	}
	require.Empty(t, rulestest.RunRuleOnFiles(t, deadcode.NewParamAlwaysSameConstantRule(), files))
}

func TestInternalMethodRequiredByInterfaceInAnotherModule(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/r\n\ngo 1.24\n",
		"internal/svc/svc.go": `package svc
type Reply struct{}
type Server struct{}
func (Server) Good() Reply { return Reply{} }
func (Server) Wrong() int { return 0 }`,
		"cmd/go.mod": "module example.com/r/cmd\n\ngo 1.24\n\nrequire example.com/r v0.0.0\nreplace example.com/r => ../\n",
		"cmd/main.go": `package main
import "example.com/r/internal/svc"
type Good interface { Good() svc.Reply }
type Wrong interface { Wrong() svc.Reply }
func main() { _ = svc.Server{} }`,
	}
	violations := rulestest.RunRuleOnFiles(t, deadcode.NewUnusedInternalExportRule(), files)
	var messages []string
	for _, v := range violations {
		messages = append(messages, v.Message)
	}
	foundWrong := false
	for _, m := range messages {
		if strings.Contains(m, "Wrong") {
			foundWrong = true
		}
		require.NotContains(t, m, "Good")
	}
	require.True(t, foundWrong, "expected Wrong to be unused: %v", messages)
}

func TestConstructorFieldsFromAnotherModule(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/r\n\ngo 1.24\n",
		"svc/svc.go": `package svc
type Server struct { Handler func() }
func New() *Server { return &Server{Handler: func(){}} }
func (s *Server) Run() { s.Handler() }`,
		"cmd/go.mod": "module example.com/r/cmd\n\ngo 1.24\n\nrequire example.com/r v0.0.0\nreplace example.com/r => ../\n",
		"cmd/main.go": `package main
import "example.com/r/svc"
func main() { _ = svc.Server{Handler: func(){}}; _ = svc.Server{} }`,
	}
	violations := rulestest.RunRuleOnFiles(t, deadcode.NewNeverAssignedFieldRule(), files)
	require.Len(t, violations, 1)
	require.Contains(t, violations[0].Message, "Server")
	require.Contains(t, violations[0].Message, "Handler")
}

func TestConstantParamInterfaceFromAnotherModule(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/r\n\ngo 1.24\n",
		"internal/svc/svc.go": `package svc
type Record struct{}
type Worker struct{}
func (Worker) Handle(_ Record, flag bool) int { if flag { return 1 }; return 2 }
func Run() int { return Worker{}.Handle(Record{}, false) + Worker{}.Handle(Record{}, false) }`,
		"cmd/go.mod": "module example.com/r/cmd\n\ngo 1.24\n\nrequire example.com/r v0.0.0\nreplace example.com/r => ../\n",
		"cmd/main.go": `package main
import "example.com/r/internal/svc"
type Handler interface { Handle(svc.Record, bool) int }
func main() { _ = svc.Run() }`,
	}
	require.Empty(t, rulestest.RunRuleOnFiles(t, deadcode.NewParamAlwaysSameConstantRule(), files))
}
