package main

import (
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
