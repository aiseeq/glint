package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/aiseeq/akit/v2/glintconf"
)

// UserConfigTicketsDir reads tickets_dir of the glint user config at path as
// it is written there, "" when the file or the key is missing.
func UserConfigTicketsDir(path string) (string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read glint user config %q: %w", path, err)
	}
	dir, err := glintconf.TicketsDir(data)
	if err != nil {
		return "", fmt.Errorf("parse glint user config %q: %w", path, err)
	}
	return dir, nil
}
