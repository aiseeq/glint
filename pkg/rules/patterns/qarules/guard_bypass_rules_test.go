package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request field named as a credential that the handler only tests for
// presence: any non-empty signature passes, nothing verifies it.

// A validator that waves through a value marked as test data: in
// production anyone can send that marker.
func TestTestValueBypass(t *testing.T) {
	file := rulestest.GoFile(t, "auth/verify.go", `package auth

import (
	"errors"
	"strings"
)

func verifySignature(signature string) error {
	if !strings.Contains(signature, "testsignature") {
		if len(signature) < 10 {
			return errors.New("bad signature")
		}
	}
	return nil
}

func isChainAddress(address string) bool {
	if strings.HasPrefix(address, "TEST") && len(address) >= 4 {
		return true
	}
	return len(address) == 34
}

func isAccountToken(token string) (bool, error) {
	if token == "fake-token" {
		return true, nil
	}
	return false, nil
}

func describe(name string) bool {
	return strings.HasPrefix(name, "Test")
}

func label(address string) string {
	if strings.HasPrefix(address, "test") {
		return "sandbox"
	}
	return "live"
}

func environment(env string) error {
	if env == "test" {
		return nil
	}
	return errors.New("not test")
}

func isTestEmail(email string) bool {
	if strings.HasPrefix(email, "test") {
		return true
	}
	return strings.HasSuffix(email, "@test.example")
}
`)
	assert.Equal(t, []string{"auth/verify.go:18", "auth/verify.go:25", "auth/verify.go:9"},
		patterntest.FoundLines(NewTestValueBypassRule().AnalyzeFile(file)))
}

// A getter named for a general setting that hands out the value configured
// for tests: production code calling it runs with test timeouts.
func TestTestConfigInProduction(t *testing.T) {
	project := rulestest.Project(t, map[string]string{
		"go.mod": "module example.com/rulestest\n\ngo 1.24\n",
		"config/config.go": `package config

import "time"

type Timeouts struct {
	Test   struct{ Operation time.Duration }
	Server struct{ Write time.Duration }
}

type Config struct{ Timeouts Timeouts }

type Interface interface {
	OperationTimeout() time.Duration
	WriteTimeout() time.Duration
	TestOperationTimeout() time.Duration
}

func (c *Config) OperationTimeout() time.Duration { return c.Timeouts.Test.Operation }

func (c *Config) WriteTimeout() time.Duration { return c.Timeouts.Server.Write }

func (c *Config) TestOperationTimeout() time.Duration { return c.Timeouts.Test.Operation }
`,
		"server/server.go": `package server

import (
	"time"

	"example.com/rulestest/config"
)

func recovery(cfg config.Interface, c *config.Config) []time.Duration {
	return []time.Duration{
		cfg.OperationTimeout(),
		c.OperationTimeout(),
		cfg.WriteTimeout(),
		cfg.TestOperationTimeout(),
	}
}
`,
	})
	violations, err := NewTestConfigInProductionRule().AnalyzeGoProject(project)
	require.NoError(t, err)
	assert.Equal(t, []string{"server/server.go:11", "server/server.go:12"}, patterntest.FoundLines(violations))
}

// A rejection that runs only while an optional dependency is set: with the
// dependency missing, the dangerous value goes through.

// A safety guard that lists the environments where it refuses lets every
// other value through — an unset or misspelled environment included; and a
// switch that takes an empty setting for development skips the restriction
// when the setting is missing.
