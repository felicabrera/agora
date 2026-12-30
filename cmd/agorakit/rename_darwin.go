//go:build darwin

package main

import "golang.org/x/sys/unix"

// renameNoReplaceAt renames from to to inside the directory dirfd, atomically,
// and fails with EEXIST if to exists, whatever it is.
func renameNoReplaceAt(dirfd int, from, to string) error {
	return unix.RenameatxNp(dirfd, from, dirfd, to, unix.RENAME_EXCL)
}
