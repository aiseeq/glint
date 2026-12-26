package deadcode_test

import (
	"fmt"
	"testing"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
	"github.com/aiseeq/glint/pkg/rules/deadcode"
	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/require"
)

const crossModuleService = `// Package svc serves.
package svc

import (
	"encoding/json"
	"io"
)

// Limit is read by the app alone.
const Limit = 3

// Hook is set by the app alone.
var Hook func(int) int

// ServerOptions configure a server.
type ServerOptions struct {
	Name  string
	Retry int
}

// Config is parsed from a file.
type Config struct {
	Port int    ` + "`" + `json:"port"` + "`" + `
	Host string ` + "`" + `json:"host"` + "`" + `
}

// Reply goes out.
type Reply struct {
	ID    int    ` + "`" + `json:"id"` + "`" + `
	Total int    ` + "`" + `json:"total"` + "`" + `
	Note  string ` + "`" + `json:"note"` + "`" + `
}

// Finder finds.
type Finder interface{ Find(id int) Reply }

// Server serves.
type Server struct {
	Log    io.Writer
	Next   *Server
	opts   ServerOptions
	closed bool
}

// New returns a server.
func New(opts ServerOptions) *Server { return &Server{opts: opts} }

// Parse reads the config.
func Parse(data []byte) (Config, error) {
	var c Config
	err := json.Unmarshal(data, &c)
	return c, err
}

// Name returns the name.
func (s *Server) Name() string { return s.opts.Name }

// Write logs.
func (s *Server) Write(text string) error {
	_, err := s.Log.Write([]byte(text))
	return err
}

// Forward passes on.
func (s *Server) Forward() string { return s.Next.Name() }

// Close closes.
func (s *Server) Close() { s.closed = true }

// Closed tells.
func (s *Server) Closed() bool { return s.closed }

// Apply runs the hook.
func Apply(n int) int { return Hook(n) }

// Render renders, strictly or not.
func Render(n int, strict bool) int {
	if strict {
		return n
	}
	return n * 2
}

// Base renders loosely.
func Base(n int) int { return Render(n, false) }

// Make builds a reply.
func Make(id int) *Reply { return &Reply{ID: id, Total: id} }

// Encode encodes.
func Encode(r *Reply) ([]byte, error) { return json.Marshal(r) }
`

const crossModuleApp = `// Command app runs the server.
package main

import (
	"fmt"
	"os"

	"example.com/r/internal/svc"
)

func use(f svc.Finder) int { return f.Find(1).ID }

type store struct{}

func (store) Find(id int) svc.Reply { return *svc.Make(id) }

func main() {
	svc.Hook = func(n int) int { return n + svc.Limit }
	server := svc.New(svc.ServerOptions{Name: "a", Retry: 2})
	server.Log = os.Stdout
	server.Next = svc.New(svc.ServerOptions{Name: "b"})
	defer server.Close()
	config, err := svc.Parse([]byte(` + "`" + `{"port": 1}` + "`" + `))
	if err != nil {
		fmt.Println(err)
		return
	}
	reply := svc.Make(config.Port)
	reply.Note = config.Host
	data, err := svc.Encode(reply)
	fmt.Println(string(data), err, svc.Apply(2), svc.Render(1, true), svc.Base(2), server.Forward(), server.Closed(), use(store{}))
	if err := server.Write("x"); err != nil {
		fmt.Println(err)
	}
}
`

// The modules of a project load separately, so an object of one module is
// another object in the module that imports it. The same code must give the
// same findings as one module and with the command in a module of its own.
func TestFindingsDoNotDependOnModuleSplit(t *testing.T) {
	const root = "module example.com/r\n\ngo 1.24\n"
	one := map[string]string{"go.mod": root, "internal/svc/svc.go": crossModuleService, "cmd/app/main.go": crossModuleApp}
	two := map[string]string{"go.mod": root, "internal/svc/svc.go": crossModuleService, "cmd/app/main.go": crossModuleApp,
		"cmd/go.mod": "module example.com/r/cmd\n\ngo 1.24\n\nrequire example.com/r v0.0.0\n\nreplace example.com/r => ../\n"}
	oneProject, twoProject := rulestest.Project(t, one), rulestest.Project(t, two)
	for _, newRule := range []func() rules.Rule{
		func() rules.Rule { return deadcode.NewUnusedInternalExportRule() },
		func() rules.Rule { return deadcode.NewUnusedFieldRule() },
		func() rules.Rule { return deadcode.NewNeverAssignedFieldRule() },
		func() rules.Rule { return deadcode.NewNeverAssignedFuncVarRule() },
		func() rules.Rule { return deadcode.NewResponseFieldNeverSetRule() },
		func() rules.Rule { return deadcode.NewUnusedConfigFieldRule() },
		func() rules.Rule { return deadcode.NewParamAlwaysSameConstantRule() },
		func() rules.Rule { return gorules.NewOrphanedInterfaceRule() },
	} {
		t.Run(newRule().Name(), func(t *testing.T) {
			findings := func(project *core.GoProjectContext) []string {
				var found []string
				for _, v := range rulestest.RunRuleOnProject(t, newRule(), project) {
					found = append(found, fmt.Sprintf("%s:%d: %s", v.File, v.Line, v.Message))
				}
				return found
			}
			require.ElementsMatch(t, findings(oneProject), findings(twoProject))
		})
	}
}
