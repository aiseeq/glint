package helpers

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWithoutMajorVersion(t *testing.T) {
	for path, want := range map[string]string{
		"github.com/gofrs/uuid":        "github.com/gofrs/uuid",
		"github.com/gofrs/uuid/v5":     "github.com/gofrs/uuid",
		"github.com/gofrs/uuid/v12":    "github.com/gofrs/uuid",
		"github.com/gofrs/uuid/v1":     "github.com/gofrs/uuid/v1", // no such module path
		"github.com/gofrs/uuid/v5/sub": "github.com/gofrs/uuid/v5/sub",
		"math/rand/v2":                 "math/rand",
		"fmt":                          "fmt",
	} {
		assert.Equal(t, want, WithoutMajorVersion(path), path)
	}
}
