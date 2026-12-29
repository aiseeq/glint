package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aiseeq/glint/pkg/core"
	"github.com/aiseeq/glint/pkg/rules"
)

// The walk of a project reaches its systemd units: a rule that reads them is
// of no use when only a direct call hands it the file.
func TestCheckReadsSystemdUnits(t *testing.T) {
	module := t.TempDir()
	writeModuleFile(t, module, "go.mod", "module example.com/check\n\ngo 1.24\n")
	writeModuleFile(t, module, "main.go", "package main\n\nfunc main() {}\n")
	unit := "[Service]\nType=oneshot\nExecStart=/usr/local/bin/check\nTimeoutStartSec="
	writeModuleFile(t, module, "deploy/nightly.service", unit+"3h\n")
	writeModuleFile(t, module, "deploy/endless.service", unit+"infinity\n")
	writeModuleFile(t, module, "deploy/cleanup.service.d/slow.conf", "[Service]\nTimeoutStartSec=5h\n")
	rule, ok := rules.Get("run-killed-by-deadline")
	require.True(t, ok)
	list := []rules.Rule{rule}
	cfg := core.DefaultConfig()

	prepared, err := prepareAnalysis(core.NewGoProjectLoader(), module, cfg, list, false)
	require.NoError(t, err)
	violations, panics, err := analyzePrepared(prepared, list, cfg)
	require.NoError(t, err)
	require.Empty(t, panics)
	var files []string
	for _, v := range violations {
		files = append(files, v.File)
	}
	assert.ElementsMatch(t, []string{"deploy/nightly.service", "deploy/cleanup.service.d/slow.conf"}, files)
}
