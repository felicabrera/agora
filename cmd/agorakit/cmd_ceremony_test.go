package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCeremonyDealerThenVerify(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the dealer runs only on Linux and macOS")
	}
	dir := filepath.Join(t.TempDir(), "c")
	if err := runCeremonyDealer([]string{"--n", "5", "--t", "3", "--out", dir}); err != nil {
		t.Fatalf("dealer: %v", err)
	}
	pub := filepath.Join(dir, publicFileName)
	for i := uint64(1); i <= 5; i++ {
		path := filepath.Join(dir, authorityFileName(i))
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", path, info.Mode().Perm())
		}
		if err := runCeremonyVerify([]string{"--share", path, "--public", pub}); err != nil {
			t.Errorf("authority %d: %v", i, err)
		}
	}

	// A share swapped in from another authority's file does not verify.
	a3, a4 := filepath.Join(dir, authorityFileName(3)), filepath.Join(dir, authorityFileName(4))
	b3, _ := os.ReadFile(a3)
	b4, _ := os.ReadFile(a4)
	share3 := fieldOf(t, string(b3), "share")
	share4 := fieldOf(t, string(b4), "share")
	if err := os.WriteFile(a3, []byte(strings.Replace(string(b3), share3, share4, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCeremonyVerify([]string{"--share", a3, "--public", pub}); err == nil {
		t.Error("an altered share verified")
	}

	// A second run into the same directory refuses and leaves the files as they were.
	before, _ := os.ReadFile(a4)
	if err := runCeremonyDealer([]string{"--out", dir}); err == nil {
		t.Error("dealer overwrote an existing ceremony")
	}
	after, _ := os.ReadFile(a4)
	if string(before) != string(after) {
		t.Error("a refused rerun changed a share file")
	}
	assertNoStaging(t, filepath.Dir(dir))
}

// TestCeremonyDealerRefusesExistingDirectory: --out must not exist, even empty,
// and a refused run writes nothing anywhere.
func TestCeremonyDealerRefusesExistingDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "c")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runCeremonyDealer([]string{"--out", dir}); err == nil {
		t.Fatal("dealer wrote into an existing directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("a refused run left %d files in --out", len(entries))
	}
	assertNoStaging(t, parent)
}

// TestPublishSetLeavesNothingOnFailure: when the final rename fails after
// every file was written, the staging directory, its shares and the empty
// directory this run claimed are all removed.
func TestPublishSetLeavesNothingOnFailure(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	saved := renameDir
	renameDir = func(string, string) error { return errors.New("injected rename failure") }
	t.Cleanup(func() { renameDir = saved })
	files := map[string][]byte{"authority-1.json": []byte("secret\n"), "public.json": []byte("{}\n")}
	if _, err := publishSet(out, files); err == nil {
		t.Fatal("publishSet reported success after a failed rename")
	}
	assertNoStaging(t, parent)
	if _, err := os.Lstat(out); err == nil {
		t.Error("a failed publish left --out behind")
	}
}

// TestPublishSetRefusesAClaimedPath: a directory that appears at --out before
// publication, even empty, is never replaced.
func TestPublishSetRefusesAClaimedPath(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := publishSet(out, map[string][]byte{"public.json": []byte("{}\n")}); err == nil {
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
	if err := dealerPreconditions("windows", out); err == nil {
		t.Error("dealer accepted Windows")
	}
	if err := dealerPreconditions("linux", out); err != nil {
		t.Fatalf("clean parent refused: %v", err)
	}
	if err := os.Mkdir(filepath.Join(parent, stagingPrefix+"123"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runCeremonyDealer([]string{"--out", out}); err == nil {
		t.Fatal("dealer ran next to a leftover staging directory")
	}
	if err := dealerPreconditions("linux", filepath.Join(t.TempDir(), stagingPrefix+"final")); err == nil {
		t.Error("dealer accepted an --out name with the reserved staging prefix")
	}
	if _, err := os.Lstat(out); err == nil {
		t.Error("a refused run created --out")
	}
}

func assertNoStaging(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			t.Errorf("staging directory %s left behind", e.Name())
		}
	}
}

func TestCeremonyDealerRejectsBadFlags(t *testing.T) {
	// A path that does not exist yet, so the thresholds are what gets rejected
	// and not the output directory.
	parent := t.TempDir()
	out := filepath.Join(parent, "c")
	for _, args := range [][]string{
		{"--n", "5", "--t", "6", "--out", out},
		{"--n", "5", "--t", "0", "--out", out},
		{"--n", "5", "--t", "3"},
		{"--n", "5", "--t", "3", "--out", out, "extra"},
	} {
		if err := runCeremonyDealer(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	entries, _ := os.ReadDir(parent)
	if len(entries) != 0 {
		t.Errorf("a rejected run wrote %d entries", len(entries))
	}
}

func TestCeremonyUnknownSubcommand(t *testing.T) {
	if err := runCeremony([]string{"nope"}); err == nil {
		t.Error("accepted an unknown subcommand")
	}
}

// fieldOf returns the string value of a top-level JSON field of the files the
// ceremony writes, which hold one field per line.
func fieldOf(t *testing.T, doc, name string) string {
	t.Helper()
	key := `"` + name + `": "`
	i := strings.Index(doc, key)
	if i < 0 {
		t.Fatalf("no field %q", name)
	}
	rest := doc[i+len(key):]
	return rest[:strings.Index(rest, `"`)]
}

// TestDealerRequiresAnExistingParent: the dealer does not create folders, so a
// missing parent is refused before any key is dealt and nothing is created.
func TestDealerRequiresAnExistingParent(t *testing.T) {
	base := t.TempDir()
	out := filepath.Join(base, "missing", "c")
	if err := runCeremonyDealer([]string{"--out", out}); err == nil {
		t.Fatal("dealer ran with a missing parent folder")
	}
	if _, err := os.Lstat(filepath.Join(base, "missing")); err == nil {
		t.Error("a refused run created the parent folder")
	}
}

// TestPublishSetResolvesASymlinkedParent: through a symbolic link, the set is
// published in the real folder, the one that is synced.
func TestPublishSetResolvesASymlinkedParent(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the dealer runs only on Linux and macOS")
	}
	base := t.TempDir()
	realParent := filepath.Join(base, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realParent, link); err != nil {
		t.Fatal(err)
	}
	dest, err := publishSet(filepath.Join(link, "c"), map[string][]byte{"public.json": []byte("{}\n")})
	if err != nil {
		t.Fatalf("publishSet: %v", err)
	}
	if _, err := os.Stat(filepath.Join(realParent, "c", "public.json")); err != nil {
		t.Errorf("the set is not in the real folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "public.json")); err != nil {
		t.Errorf("the reported path %s does not hold the set: %v", dest, err)
	}
	assertNoStaging(t, realParent)
}

// TestPublishSetFollowsTheSystemThroughDotDot: "link/../c" goes up from the
// link's target, as the operating system resolves it, not from the folder that
// holds the link, and the path the dealer reports is where the set really is.
func TestPublishSetFollowsTheSystemThroughDotDot(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the dealer runs only on Linux and macOS")
	}
	base := t.TempDir()
	target := filepath.Join(base, "a", "b")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	out := link + string(filepath.Separator) + ".." + string(filepath.Separator) + "c"
	if err := dealerPreconditions(runtime.GOOS, out); err != nil {
		t.Fatalf("preconditions: %v", err)
	}
	dest, err := publishSet(out, map[string][]byte{"public.json": []byte("{}\n")})
	if err != nil {
		t.Fatalf("publishSet: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "a", "c", "public.json")); err != nil {
		t.Errorf("the set is not where the system resolves %s: %v", out, err)
	}
	if _, err := os.Lstat(filepath.Join(base, "c")); err == nil {
		t.Error("the set was published at the lexically cleaned path")
	}
	// Concatenate rather than filepath.Join, which would clean the path too.
	if _, err := os.Stat(out + string(filepath.Separator) + "public.json"); err != nil {
		t.Errorf("the requested path does not reach the set: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "public.json")); err != nil {
		t.Errorf("the reported path %s does not hold the set: %v", dest, err)
	}
}

// TestResolveOutNames: a trailing slash names the same folder, and --out has
// to end with the name of the new folder.
func TestResolveOutNames(t *testing.T) {
	parent := t.TempDir()
	_, b, err := resolveOut(filepath.Join(parent, "c") + string(filepath.Separator))
	if err != nil || b != "c" {
		t.Errorf("trailing slash: got %q, %v", b, err)
	}
	for _, bad := range []string{
		parent + string(filepath.Separator) + ".",
		parent + string(filepath.Separator) + "..",
		string(filepath.Separator),
	} {
		if _, _, err := resolveOut(bad); err == nil {
			t.Errorf("resolveOut accepted %q", bad)
		}
	}
}
