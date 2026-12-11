package version

import (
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
	got := Info{Revision: sha, Modified: true, GoVersion: "go1.26.11"}.String()
	if want := sha + "-dirty (go1.26.11)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
