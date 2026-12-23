//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// openForTest runs the dealer's preconditions on out and closes the folder
// when the test ends.
func openForTest(t *testing.T, out string) *outDir {
	t.Helper()
	od, err := dealerPreconditions(runtime.GOOS, out)
	if err != nil {
		t.Fatalf("preconditions: %v", err)
	}
	t.Cleanup(func() { _ = od.Close() })
	return od
}

var oneFile = map[string][]byte{"public.json": []byte("{}\n")}

// TestPublishSetLeavesNothingOnFailure: when the final rename fails after
// every file was written, the staging directory and its shares are removed.
func TestPublishSetLeavesNothingOnFailure(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	od := openForTest(t, out)
	saved := renameDir
	renameDir = func(int, string, string) error { return errors.New("injected rename failure") }
	t.Cleanup(func() { renameDir = saved })
	files := map[string][]byte{"authority-1.json": []byte("secret\n"), "public.json": []byte("{}\n")}
	if err := publishSet(od, files); err == nil {
		t.Fatal("publishSet reported success after a failed rename")
	}
	assertNoStaging(t, parent)
	if _, err := os.Lstat(out); err == nil {
		t.Error("a failed publish left --out behind")
	}
}

// TestPublishSetRefusesAClaimedPath: a directory that appears at --out after
// the checks, even empty, is never replaced.
func TestPublishSetRefusesAClaimedPath(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	od := openForTest(t, out)
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := publishSet(od, oneFile); err == nil {
		t.Fatal("publishSet replaced a directory it did not create")
	}
	if _, err := os.Lstat(out); err != nil {
		t.Errorf("the existing directory was removed: %v", err)
	}
	assertNoStaging(t, parent)
}

// TestDealerRefusesLeftoverStagingAndWindows: a staging directory from an
// interrupted run blocks a new dealing until the operator destroys it, and the
// dealer does not run on Windows.
func TestDealerRefusesLeftoverStagingAndWindows(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	if _, err := dealerPreconditions("windows", out); err == nil {
		t.Error("dealer accepted Windows")
	}
	openForTest(t, out)
	if err := os.Mkdir(filepath.Join(parent, stagingPrefix+"123"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runCeremonyDealer([]string{"--out", out}); err == nil {
		t.Fatal("dealer ran next to a leftover staging directory")
	}
	if _, err := dealerPreconditions(runtime.GOOS, filepath.Join(t.TempDir(), stagingPrefix+"final")); err == nil {
		t.Error("dealer accepted an --out name with the reserved staging prefix")
	}
	if _, err := os.Lstat(out); err == nil {
		t.Error("a refused run created --out")
	}
}

// TestPublishSetThroughASymlinkedParent: through a symbolic link, the set is
// published in the folder the link points to.
func TestPublishSetThroughASymlinkedParent(t *testing.T) {
	base := t.TempDir()
	realParent := filepath.Join(base, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realParent, link); err != nil {
		t.Fatal(err)
	}
	if err := publishSet(openForTest(t, filepath.Join(link, "c")), oneFile); err != nil {
		t.Fatalf("publishSet: %v", err)
	}
	if _, err := os.Stat(filepath.Join(realParent, "c", "public.json")); err != nil {
		t.Errorf("the set is not in the real folder: %v", err)
	}
	assertNoStaging(t, realParent)
}

// TestPublishSetFollowsTheSystemThroughDotDot: "link/../c" goes up from the
// link's target, as the operating system resolves it, not from the folder that
// holds the link.
func TestPublishSetFollowsTheSystemThroughDotDot(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "a", "b")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	out := link + sep + ".." + sep + "c"
	if err := publishSet(openForTest(t, out), oneFile); err != nil {
		t.Fatalf("publishSet: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "a", "c", "public.json")); err != nil {
		t.Errorf("the set is not where the system resolves %s: %v", out, err)
	}
	if _, err := os.Lstat(filepath.Join(base, "c")); err == nil {
		t.Error("the set was published at the lexically cleaned path")
	}
	// Concatenate rather than filepath.Join, which would clean the path too.
	if _, err := os.Stat(out + sep + "public.json"); err != nil {
		t.Errorf("the path as typed does not reach the set: %v", err)
	}
}

// TestPublishSetStaysInTheCheckedFolder: a symbolic link retargeted after the
// checks does not move the publication to a folder that was not checked, and
// the dealer does not claim that --out holds the set.
func TestPublishSetStaysInTheCheckedFolder(t *testing.T) {
	base := t.TempDir()
	checked, other := filepath.Join(base, "checked"), filepath.Join(base, "other")
	for _, d := range []string{checked, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(checked, link); err != nil {
		t.Fatal(err)
	}
	od := openForTest(t, filepath.Join(link, "c"))
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	// The set stays in the checked folder, and the dealer reports that --out
	// no longer leads to it instead of reporting success.
	err := publishSet(od, oneFile)
	if err == nil {
		t.Fatal("publishSet reported success though --out now leads elsewhere")
	}
	realChecked, rerr := filepath.EvalSymlinks(checked)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !strings.Contains(err.Error(), realChecked) {
		t.Errorf("the error does not say where the set is: %v", err)
	}
	if _, err := os.Stat(filepath.Join(checked, "c", "public.json")); err != nil {
		t.Errorf("the set is not in the checked folder: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(other, "c")); err == nil {
		t.Error("the set followed the retargeted link")
	}
	assertNoStaging(t, other)
}

// TestSplitOutNames: a trailing slash names the same folder, and --out has to
// end with the name of the new folder.
func TestSplitOutNames(t *testing.T) {
	sep := string(filepath.Separator)
	if dir, b, err := splitOut("x" + sep + "c" + sep); err != nil || dir != "x" || b != "c" {
		t.Errorf("trailing slash: got %q %q, %v", dir, b, err)
	}
	if dir, b, err := splitOut("c"); err != nil || dir != "." || b != "c" {
		t.Errorf("bare name: got %q %q, %v", dir, b, err)
	}
	for _, bad := range []string{"x" + sep + ".", "x" + sep + "..", sep, "."} {
		if _, _, err := splitOut(bad); err == nil {
			t.Errorf("splitOut accepted %q", bad)
		}
	}
}

// TestDealerRefusesAParentThatIsNotAFolder: a parent that is a named pipe is
// refused at once instead of blocking.
func TestDealerRefusesAParentThatIsNotAFolder(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dealerPreconditions(runtime.GOOS, filepath.Join(fifo, "c")); err == nil {
		t.Error("dealer accepted a named pipe as the parent folder")
	}
}

// TestWriteNewAtKeepsWhatItDidNotCreate: writeNewAt removes a file only when
// it created it, so a refused create leaves an existing share untouched.
func TestWriteNewAtKeepsWhatItDidNotCreate(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := writeNewAt(fd, "a", []byte("secret\n")); err != nil {
		t.Fatal(err)
	}
	// A second create of the same name fails before creating anything and
	// must not remove the file that was already there.
	if err := writeNewAt(fd, "a", []byte("other\n")); err == nil {
		t.Fatal("writeNewAt replaced an existing file")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "a")); err != nil || string(b) != "secret\n" {
		t.Errorf("the existing file changed: %q, %v", b, err)
	}
}

// TestPublishSetRejectsASwappedResult: if what ends up under the final name is
// not this run's staging directory, the run fails, its shares are removed and
// the foreign folder is left alone.
func TestPublishSetRejectsASwappedResult(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	od := openForTest(t, out)
	saved := renameDir
	renameDir = func(int, string, string) error { return os.Mkdir(out, 0o700) }
	t.Cleanup(func() { renameDir = saved })
	files := map[string][]byte{"authority-1.json": []byte("secret\n")}
	if err := publishSet(od, files); err == nil {
		t.Fatal("publishSet reported success with a foreign folder under the final name")
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("the foreign folder was removed: %v", err)
	}
	assertNoStaging(t, parent)
}

// TestOpenStagingRefusesADirectoryThatIsNotPrivateAndEmpty: shares are never
// written into a staging directory that others can reach or that already
// holds something, as one another user put in its place would.
func TestOpenStagingRefusesADirectoryThatIsNotPrivateAndEmpty(t *testing.T) {
	parent := t.TempDir()
	fd, oerr := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if oerr != nil {
		t.Fatal(oerr)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	open := filepath.Join(parent, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(parent, "full")
	if err := os.Mkdir(full, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"open", "full"} {
		if sfd, err := openStaging(fd, name); err == nil {
			_ = unix.Close(sfd)
			t.Errorf("openStaging accepted %s", name)
		}
	}
	if err := os.Mkdir(filepath.Join(parent, "mine"), 0o700); err != nil {
		t.Fatal(err)
	}
	sfd, serr := openStaging(fd, "mine")
	if serr != nil {
		t.Fatalf("openStaging refused a private empty directory: %v", serr)
	}
	_ = unix.Close(sfd)
}

// TestDealerRequiresAPrivateParent: a parent other users can write to is
// refused before any key is dealt, since they could race the dealer.
func TestDealerRequiresAPrivateParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := dealerPreconditions(runtime.GOOS, filepath.Join(parent, "c")); err == nil {
		t.Error("dealer accepted a parent folder that others can write to")
	}
}
