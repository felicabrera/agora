//go:build !linux && !darwin

package main

import (
	"errors"
	"runtime"
)

// renameNoReplace has no atomic no-replace rename to rely on here, so the
// dealer refuses to publish rather than risk replacing an existing directory.
func renameNoReplace(_, _ string) error {
	return errors.New("no atomic no-replace rename on " + runtime.GOOS + "; run the dealer on Linux or macOS")
}
