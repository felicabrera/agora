//go:build linux

package main

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to atomically and fails with EEXIST if to
// exists, whatever it is. A filesystem without RENAME_NOREPLACE makes it fail
// instead of falling back to a rename that could replace to.
func renameNoReplace(from, to string) error {
	return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
}
