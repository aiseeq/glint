package gorules

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The modules of a project load separately, so a type of one module is another
// object in the module that imports it: a use and an implementation in module b
// keep the interfaces of module a alive.
func TestOrphanedInterfaceSeenFromAnotherModule(t *testing.T) {
	violations := orphanedInterfaceProject(t, map[string]string{
		"a/go.mod": "module example.com/a\n\ngo 1.24\n",
		"b/go.mod": "module example.com/b\n\ngo 1.24\n\nrequire example.com/a v0.0.0\n\nreplace example.com/a => ../a\n",
		"a/api/api.go": `package api

type Order struct{ ID int }

type Used interface{ Find(id int) Order }

type Implemented interface{ Load() Order }

type Dead interface{ Vanish() Order }
`,
		"b/impl/impl.go": `package impl

import "example.com/a/api"

type Store struct{}

func (Store) Load() api.Order { return api.Order{} }

func (Store) Vanish() int { return 0 }

func Run(u api.Used) int { return u.Find(1).ID }
`,
	})
	require.Len(t, violations, 1)
	require.Equal(t, "a/api/api.go", violations[0].File)
	require.Contains(t, violations[0].Message, "'Dead'")
}
