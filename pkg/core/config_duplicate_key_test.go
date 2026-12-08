package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A key written twice in one mapping keeps only the last value, so the
// exceptions of the first block would vanish silently. The load refuses such a
// file and names both lines, at every level: category, rule, exception list,
// exception and a file reached through extends.
func TestConfigDuplicateKeyRefused(t *testing.T) {
	cases := []struct {
		name, config, want string
	}{
		{"rule twice in a category", `version: 1
categories:
  duplication:
    rules:
      value-set-drift:
        exceptions:
          - file: "a.go"
            reason: "first block"
      value-set-drift:
        exceptions:
          - file: "b.go"
            reason: "second block"
`, `line 9: mapping key "value-set-drift" already defined at line 5`},
		{"exceptions twice in a rule", `version: 1
categories:
  errors:
    rules:
      return-nil-error:
        exceptions:
          - function: "startOnce"
            reason: "first block"
        exceptions:
          - file: "b.go"
            reason: "second block"
`, `line 9: mapping key "exceptions" already defined at line 6`},
		{"field twice in an exception", `version: 1
categories:
  errors:
    rules:
      return-nil-error:
        exceptions:
          - file: "a.go"
            file: "b.go"
            reason: "one exception"
`, `line 8: mapping key "file" already defined at line 7`},
		{"category twice", `version: 1
categories:
  errors:
    enabled: true
  errors:
    enabled: false
`, `line 5: mapping key "errors" already defined at line 3`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".glint.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.config), 0o644))
			_, err := LoadConfig(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestConfigDuplicateKeyRefusedInExtendedFile(t *testing.T) {
	dir := t.TempDir()
	base := `version: 1
categories:
  duplication:
    rules:
      value-set-drift:
        enabled: true
      value-set-drift:
        enabled: false
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "base.yaml"), []byte(base), 0o644))
	child := "version: 1\nextends: base.yaml\n"
	path := filepath.Join(dir, ".glint.yaml")
	require.NoError(t, os.WriteFile(path, []byte(child), 0o644))

	_, err := LoadConfig(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `line 7: mapping key "value-set-drift" already defined at line 5`)
	assert.Contains(t, err.Error(), "base.yaml")
}

func TestConfigSameRuleNameInTwoCategoriesLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".glint.yaml")
	config := `version: 1
categories:
  duplication:
    rules:
      value-set-drift:
        exceptions:
          - file: "a.go"
            reason: "first block"
  patterns:
    rules:
      value-set-drift:
        exceptions:
          - file: "b.go"
            reason: "another category"
`
	require.NoError(t, os.WriteFile(path, []byte(config), 0o644))
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Len(t, cfg.Categories["duplication"].Rules["value-set-drift"].Exceptions, 1)
	assert.Len(t, cfg.Categories["patterns"].Rules["value-set-drift"].Exceptions, 1)
}
