//go:build linux

package main

import "golang.org/x/sys/unix"

// renameNoReplaceAt renames from to to inside the directory dirfd, atomically,
// and fails with EEXIST if to exists, whatever it is. A filesystem without
// RENAME_NOREPLACE makes it fail instead of falling back to a rename that
// could replace to.
func renameNoReplaceAt(dirfd int, from, to string) error {
	return unix.Renameat2(dirfd, from, dirfd, to, unix.RENAME_NOREPLACE)
}
