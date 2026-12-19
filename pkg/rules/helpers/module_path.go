package helpers

import "golang.org/x/mod/module"

// WithoutMajorVersion returns the path of a module without its major version
// suffix: github.com/gofrs/uuid for github.com/gofrs/uuid/v5. A library is the
// same one under any major version, so a rule that knows it by its path
// compares this one.
func WithoutMajorVersion(modulePath string) string {
	base, _, ok := module.SplitPathVersion(modulePath)
	if !ok {
		return modulePath
	}
	return base
}
