package version

import (
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

const (
	sha      = "0123456789abcdef0123456789abcdef01234567"
	otherSha = "fedcba9876543210fedcba9876543210fedcba98"
)

func stamped(settings ...debug.BuildSetting) func() (*debug.BuildInfo, bool) {
	return func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{Settings: settings}, true }
}

func withLinked(t *testing.T, v string) {
	t.Helper()
	old := revision
	revision = v
	t.Cleanup(func() { revision = old })
}

func TestReadPrefersVCSStamping(t *testing.T) {
	withLinked(t, otherSha)
	got := read(stamped(
		debug.BuildSetting{Key: "vcs.revision", Value: sha},
		debug.BuildSetting{Key: "vcs.modified", Value: "true"},
	))
	if got.Revision != sha || !got.Modified {
		t.Fatalf("got %+v, want the stamped revision, modified", got)
	}
}

func TestReadFallsBackToLinkedRevision(t *testing.T) {
	withLinked(t, sha)
	got := read(stamped())
	if got.Revision != sha || got.Modified {
		t.Fatalf("got %+v, want the linked revision, not modified", got)
	}
	got = read(func() (*debug.BuildInfo, bool) { return nil, false })
	if got.Revision != sha {
		t.Fatalf("without build info got %q, want the linked revision", got.Revision)
	}
}

func TestReadRejectsMalformedLinkedRevision(t *testing.T) {
	for _, v := range []string{
		"",
		"0123456789ab",                 // short
		strings.ToUpper(sha),           // not lowercase
		sha[:39] + "g",                 // not hex
		sha + "0",                      // too long
		`x","status":"down` + sha[:23], // JSON injection attempt
	} {
		withLinked(t, v)
		if got := read(stamped()); got.Revision != "unknown" {
			t.Errorf("linked %q: got revision %q, want unknown", v, got.Revision)
		}
	}
}

func TestPublicNeverShowsGoVersion(t *testing.T) {
	cases := []struct {
		info Info
		want string
	}{
		{Info{Revision: sha, GoVersion: runtime.Version()}, sha[:12]},
		{Info{Revision: sha, Modified: true, GoVersion: runtime.Version()}, sha[:12] + "-dirty"},
		{Info{Revision: "unknown", GoVersion: runtime.Version()}, "unknown"},
	}
	for _, tc := range cases {
		got := tc.info.Public()
		if got != tc.want {
			t.Errorf("Public() = %q, want %q", got, tc.want)
		}
		if strings.Contains(got, "go") {
			t.Errorf("Public() = %q leaks the Go version", got)
		}
	}
}

func TestStringKeepsFullBuildForTheHost(t *testing.T) {
	got := Info{Version: "1.2.3", Revision: sha, Modified: true, GoVersion: "go1.26.11"}.String()
	if want := "1.2.3 (" + sha + "-dirty, go1.26.11)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func TestVersionFileIsASemanticVersion(t *testing.T) {
	if got := Read().Version; got == "unknown" {
		t.Fatalf("VERSION holds %q, want MAJOR.MINOR.PATCH", strings.TrimSpace(versionFile))
	}
}

func TestReleaseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"0.1.0\n":               "0.1.0",
		" 1.20.3 ":              "1.20.3",
		"10.0.0":                "10.0.0",
		"":                      "unknown",
		"v0.1.0":                "unknown", // the tag carries the v, the file does not
		"0.1":                   "unknown",
		"01.1.0":                "unknown", // leading zero
		"0.1.0-rc.1":            "unknown",
		"0.1.0\n0.2.0":          "unknown",
		"\u00a00.1.0":           "unknown", // only ASCII whitespace is trimmed
		"0.1.0\u00a0":           "unknown",
		"\u20030.1.0\n":         "unknown",
		`0.1.0","status":"down`: "unknown", // JSON injection attempt
	} {
		if got := releaseVersion(in); got != want {
			t.Errorf("releaseVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// The release in VERSION must be the newest release in CHANGELOG.md, so a
// promotion cannot bump one and forget the other.
func TestVersionMatchesNewestChangelogRelease(t *testing.T) {
	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[([0-9]+\.[0-9]+\.[0-9]+)\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$`).FindSubmatch(changelog)
	if m == nil {
		t.Fatal("CHANGELOG.md has no release heading like \"## [0.1.0] - 2026-12-14\"")
	}
	if got, want := string(m[1]), strings.TrimSpace(versionFile); got != want {
		t.Fatalf("newest CHANGELOG.md release is %s, VERSION is %s", got, want)
	}
}
