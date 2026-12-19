package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"gopkg.in/yaml.v3"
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
	var config struct {
		TicketsDir string `yaml:"tickets_dir"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return "", fmt.Errorf("parse glint user config %q: %w", path, err)
	}
	return config.TicketsDir, nil
}
