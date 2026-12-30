//go:build !linux && !darwin

package main

import (
	"errors"
	"runtime"
)

// outDir has no implementation here: the dealer refuses to run anywhere but
// Linux and macOS (see dealerPreconditions), which have the private file modes
// and the atomic no-replace rename it relies on.
type outDir struct{}

var errUnsupported = errors.New("the ceremony dealer runs only on Linux and macOS, not on " + runtime.GOOS)

func openOut(_, _, _ string) (*outDir, error)     { return nil, errUnsupported }
func (*outDir) Close() error                      { return nil }
func (*outDir) check() error                      { return errUnsupported }
func publishSet(*outDir, map[string][]byte) error { return errUnsupported }

var renameDir = func(int, string, string) error { return errUnsupported }
