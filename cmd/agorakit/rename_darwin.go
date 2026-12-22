//go:build darwin

package main

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to atomically and fails with EEXIST if to
// exists, whatever it is.
func renameNoReplace(from, to string) error {
	return unix.RenamexNp(from, to, unix.RENAME_EXCL)
}
