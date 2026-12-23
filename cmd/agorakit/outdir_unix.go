//go:build linux || darwin

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// outDir is the folder that will hold the ceremony, opened once, and the name
// the ceremony gets in it. Every step works relative to this open folder, never
// through the path again.
type outDir struct {
	dir  *os.File
	out  string // --out as typed
	path string // the folder as typed, for messages
	real string // the folder's resolved path when it was opened, or ""
	base string
}

// openOut opens the folder that will hold the ceremony. The operating system
// resolves dir, with its own rules for symbolic links (including Linux's
// protected symlinks) and for "..", so the dealer publishes where any other
// command would. The folder has to exist already: the dealer does not create
// folders, because a folder it created would only be durable if every
// ancestor's entry were synced too.
func openOut(out, dir, base string) (*outDir, error) {
	// O_DIRECTORY makes a parent that is not a folder fail at once; without it,
	// opening a named pipe would block.
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, fmt.Errorf("the parent folder %s does not exist; create it first, the dealer does not create folders", dir)
	case errors.Is(err, unix.ENOTDIR):
		return nil, fmt.Errorf("%s is not a folder", dir)
	case err != nil:
		return nil, fmt.Errorf("opening %s: %w", dir, err)
	}
	o := &outDir{dir: os.NewFile(uintptr(fd), dir), out: out, path: dir, base: base}
	o.real = o.resolvedPath()
	return o, nil
}

// sameFolder reports whether path currently leads to the open folder.
func (o *outDir) sameFolder(path string) bool {
	var byPath, byFD unix.Stat_t
	return path != "" && unix.Stat(path, &byPath) == nil && unix.Fstat(o.fd(), &byFD) == nil &&
		byPath.Dev == byFD.Dev && byPath.Ino == byFD.Ino
}

// resolvedPath returns a path that leads to the open folder right now, for
// messages only: the dealer never uses it to reach the folder. It tries the
// descriptor's own path on Linux, the path recorded at open and the folder as
// typed, resolved again, and keeps one only if it leads to the same folder as
// the descriptor. It returns "" when none does, so a message never points
// somewhere else.
func (o *outDir) resolvedPath() string {
	candidates := []string{}
	if proc, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", o.fd())); err == nil {
		candidates = append(candidates, proc)
	}
	candidates = append(candidates, o.real)
	if real, err := filepath.EvalSymlinks(o.path); err == nil {
		if abs, aerr := filepath.Abs(real); aerr == nil {
			candidates = append(candidates, abs)
		}
	}
	for _, c := range candidates {
		if o.sameFolder(c) {
			return c
		}
	}
	return ""
}

// where names the open folder for messages: a path that leads to it now when
// one can be found, and otherwise a plain description, never a path that may
// lead elsewhere.
func (o *outDir) where() string {
	if p := o.resolvedPath(); p != "" {
		return p
	}
	return "the folder the dealer opened (its path changed and could not be found again)"
}

// Close closes the open folder.
func (o *outDir) Close() error { return o.dir.Close() }

func (o *outDir) fd() int { return int(o.dir.Fd()) }

// join names an entry of the open folder for messages, by the folder as
// typed. It does not clean the result, which could change what "link/.."
// means.
func (o *outDir) join(name string) string {
	if strings.HasSuffix(o.path, string(filepath.Separator)) {
		return o.path + name
	}
	return o.path + string(filepath.Separator) + name
}

// check refuses an existing --out and a staging directory left next to it. It
// reads the folder's entries, so it must run once, right after openOut.
func (o *outDir) check() error {
	// Only this user may change the folder that will hold the shares. If
	// another user could create, rename or remove entries in it, they could
	// race the dealer between its checks and its steps; a process of this
	// same user can read the shares anyway, so it is outside what the dealer
	// can defend against.
	var parent unix.Stat_t
	if err := unix.Fstat(o.fd(), &parent); err != nil {
		return err
	}
	if int(parent.Uid) != os.Geteuid() || parent.Mode&0o022 != 0 {
		return fmt.Errorf("%s must belong to you and be writable only by you (no group or other write permission), because it will hold the secret shares; use a private folder", o.where())
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(o.fd(), o.base, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case err == nil:
		return fmt.Errorf("%s already exists; refusing to overwrite or mix shares", o.out)
	case !errors.Is(err, unix.ENOENT):
		return err
	}
	entries, err := o.dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			return fmt.Errorf("%s belongs to another dealer run in progress or to an interrupted run, and may hold secret shares; make sure no run is active, then destroy it before dealing again", o.join(e.Name()))
		}
	}
	return nil
}

// renameDir publishes the staging directory; tests replace it to make
// publication fail after every file was written.
var renameDir = renameNoReplaceAt

// publishSet makes the ceremony appear as a whole or not at all. It writes every
// file into a fresh staging directory inside the open folder, which only this
// run owns, and moves that directory to its final name as the last step with a
// rename that refuses to replace anything (renameNoReplaceAt): if the name has
// appeared in the meantime, even as an empty directory, publication fails
// instead of replacing it. If anything fails before the rename, the staging
// directory and every share in it are removed. A process killed mid-run cannot
// clean up; the leftover staging directory is then reported by
// dealerPreconditions on the next run.
//
// The files, the staging directory and the open folder are synced, so once it
// returns the set survives a crash, provided the open folder itself was
// already on disk; see docs/ceremonia.md.
func publishSet(o *outDir, files map[string][]byte) (err error) {
	staging, err := mkdirStaging(o.fd())
	if err != nil {
		return err
	}
	sfd := -1
	var owned unix.Stat_t // the identity of this run's staging directory
	var written []string
	published := false
	defer func() {
		if err != nil && !published {
			// Remove the shares through the descriptor, which always reaches
			// this run's own directory, then that directory's name, but only
			// if the name still denotes it: a name another process replaced is
			// not this run's to remove.
			for _, name := range written {
				if uerr := unix.Unlinkat(sfd, name, 0); uerr != nil {
					err = errors.Join(err, fmt.Errorf("removing %s: %w", name, uerr))
				}
			}
			if sfd >= 0 {
				if same, serr := sameEntry(o.fd(), staging, &owned); same {
					if rerr := unix.Unlinkat(o.fd(), staging, unix.AT_REMOVEDIR); rerr != nil {
						err = errors.Join(err, fmt.Errorf("removing %s: %w; destroy it before dealing again", o.join(staging), rerr))
					}
				} else if serr != nil {
					err = errors.Join(err, fmt.Errorf("could not check %s, so it was left in place: %w; destroy it before dealing again", o.join(staging), serr))
				}
			}
		}
		if sfd >= 0 {
			// After publication the staging descriptor no longer matters: its
			// contents are synced and renamed, so a close error is not news.
			if cerr := unix.Close(sfd); cerr != nil && err == nil && !published {
				err = cerr
			}
		}
	}()
	if sfd, err = openStaging(o.fd(), staging); err != nil {
		sfd = -1
		// Nothing was written. The name is left alone: it cannot be shown to
		// be this run's directory, so the operator checks it.
		return fmt.Errorf("%w; nothing was written, and %s was left in place: check it and destroy it before dealing again", err, o.join(staging))
	}
	if err = unix.Fstat(sfd, &owned); err != nil {
		return err
	}
	for name, data := range files {
		if err = writeNewAt(sfd, name, data); err != nil {
			return err
		}
		written = append(written, name)
	}
	// The files are synced; sync the directory entries too, so a crash after
	// the rename cannot leave the ceremony with some files missing.
	if err = unix.Fsync(sfd); err != nil {
		return fmt.Errorf("syncing the staging directory: %w", err)
	}
	// Rename only the staging directory this run filled: the rename works by
	// name, so check first that the name still denotes it.
	if same, serr := sameEntry(o.fd(), staging, &owned); !same {
		return errors.Join(fmt.Errorf("%s is no longer the staging directory this run filled (another process changed %s), so nothing was published; the shares this run wrote are being removed, and any failure to remove them is reported with this error", o.join(staging), o.where()), serr)
	}
	if err = renameDir(o.fd(), staging, o.base); err != nil {
		return fmt.Errorf("publishing the ceremony to %s: %w", o.join(o.base), err)
	}
	// If the name was swapped in the instant before the rename, what got
	// published is not this run's directory: treat the run as failed, so the
	// shares are removed through the descriptor and the foreign name is left
	// alone. If the check itself fails, the set may well be published, so it
	// is kept and the operator is told that its state is unresolved.
	same, serr := sameEntry(o.fd(), o.base, &owned)
	if serr != nil {
		published = true
		return errors.Join(
			fmt.Errorf("the ceremony was renamed to %s in %s, but checking it afterwards failed (%w), so it was kept; check that folder by hand before using or destroying it", o.base, o.where(), serr),
			o.dir.Sync())
	}
	if !same {
		return fmt.Errorf("after the rename, %s in %s is not the folder this run filled; another process changed that folder, so do not use it. The shares this run wrote are being removed, and any failure to remove them is reported with this error; its empty staging folder may remain wherever that process moved it", o.base, o.where())
	}
	// From here on nothing is removed: the set is published. Sync the open
	// folder first, so the entry is on disk whatever the last check finds;
	// report both problems if both happen.
	published = true
	var syncErr error
	if e := o.dir.Sync(); e != nil {
		syncErr = fmt.Errorf("the ceremony was published as %s in %s, but syncing that folder failed, so it may not survive a crash: %w", o.base, o.where(), e)
	}
	return errors.Join(syncErr, o.confirmTyped(&owned))
}

// openStaging opens the staging directory that mkdirStaging just created and
// checks that it is really this run's: a directory owned by this user, with no
// access for anyone else, and empty. Between the creation and the opening,
// another user with write access to the parent could have put a directory of
// their own under that name; the shares must never be written into it.
func openStaging(dirfd int, name string) (int, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err == nil && (int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0) {
		err = fmt.Errorf("the staging directory %s is not private to this user; another user may have replaced it", name)
	}
	if err == nil {
		// Read the entries through a duplicate, so this descriptor's offset
		// stays untouched.
		var dup int
		if dup, err = unix.Dup(fd); err == nil {
			d := os.NewFile(uintptr(dup), name)
			entries, rerr := d.ReadDir(1)
			cerr := d.Close()
			switch {
			case rerr != nil && !errors.Is(rerr, io.EOF):
				err = rerr
			case len(entries) > 0:
				err = fmt.Errorf("the staging directory %s is not empty; another process may have replaced it", name)
			default:
				err = cerr
			}
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// sameEntry reports whether name in the folder dirfd is the directory whose
// identity is want. A failure to look name up is returned as an error, apart
// from a name that no longer exists, which is simply not the same.
func sameEntry(dirfd int, name string, want *unix.Stat_t) (bool, error) {
	var got unix.Stat_t
	switch err := unix.Fstatat(dirfd, name, &got, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
		return false, nil
	case err != nil:
		return false, err
	}
	return got.Dev == want.Dev && got.Ino == want.Ino, nil
}

// confirmTyped checks that --out as typed leads to the published directory. A
// link in the path can change while the dealer runs; the set then stays in the
// folder that was checked, and the operator is told where it is instead of
// being told that --out holds it.
func (o *outDir) confirmTyped(mine *unix.Stat_t) error {
	var typed unix.Stat_t
	if err := unix.Stat(o.out, &typed); err != nil || typed.Dev != mine.Dev || typed.Ino != mine.Ino {
		return fmt.Errorf("the ceremony was published as %s in %s, the folder checked before dealing, but %s no longer leads there because a link in the path changed; take the set from %s, or destroy it before dealing again", o.base, o.where(), o.out, o.where())
	}
	return nil
}

// mkdirStaging creates a staging directory with a random name and mode 0700
// inside dirfd and returns its name.
func mkdirStaging(dirfd int) (string, error) {
	for range 10 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		name := stagingPrefix + hex.EncodeToString(b[:])
		err := unix.Mkdirat(dirfd, name, 0o700)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", err
		}
	}
	return "", errors.New("could not create a staging directory with a fresh name")
}

// writeNewAt creates name inside dirfd with mode 0600 and fails if it already
// exists or is a symbolic link: a rerun must not silently replace shares that
// were already handed out. The data is synced before it returns.
func writeNewAt(dirfd int, name string, data []byte) (err error) {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			// This run created the file, so it removes it: it may hold a share.
			if uerr := unix.Unlinkat(dirfd, name, 0); uerr != nil {
				err = errors.Join(err, fmt.Errorf("removing %s: %w", name, uerr))
			}
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
