package version

import (
	"os"
	"strings"
	"testing"
)

const sampleChangelog = `# Changelog

## [Unreleased]

### Added

- Something not released yet.

## [0.10.0] - 2027-02-01

### Added

- Ten.

## [0.1.10] - 2027-01-20

### Fixed

- A fix in 0.1.10.

## [0.1.1] - 2027-01-10

### Fixed

- A fix in 0.1.1.

## [0.1.0] - 2026-12-14

First release.

### Added

- The beginning ([#1](https://example.com/1)).

[Unreleased]: https://example.com/compare/v0.10.0...HEAD
[0.1.0]: https://example.com/releases/tag/v0.1.0
`

func TestReleaseNotes(t *testing.T) {
	tests := []struct {
		version string
		want    string
	}{
		{"0.10.0", "### Added\n\n- Ten.\n"},
		{"0.1.1", "### Fixed\n\n- A fix in 0.1.1.\n"},
		{"0.1.10", "### Fixed\n\n- A fix in 0.1.10.\n"},
		{"0.1.0", "First release.\n\n### Added\n\n- The beginning ([#1](https://example.com/1)).\n"},
	}
	for _, tt := range tests {
		got, err := ReleaseNotes(sampleChangelog, tt.version)
		if err != nil {
			t.Fatalf("ReleaseNotes(%s): %v", tt.version, err)
		}
		if got != tt.want {
			t.Errorf("ReleaseNotes(%s) = %q, want %q", tt.version, got, tt.want)
		}
	}
}

func TestReleaseNotesAcceptsWindowsLineEndings(t *testing.T) {
	got, err := ReleaseNotes(strings.ReplaceAll(sampleChangelog, "\n", "\r\n"), "0.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "### Fixed\n\n- A fix in 0.1.1.\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReleaseNotesRejects(t *testing.T) {
	tests := []struct {
		name      string
		changelog string
		version   string
	}{
		{"missing release", sampleChangelog, "0.2.0"},
		{"unreleased is not a version", sampleChangelog, "Unreleased"},
		{"tag instead of version", sampleChangelog, "v0.1.0"},
		{"pattern instead of version", sampleChangelog, "0.1.*"},
		{"heading without date", "## [0.3.0]\n\n- Undated.\n", "0.3.0"},
		{"empty section", "## [0.3.0] - 2027-03-01\n\n## [0.2.0] - 2027-02-01\n\n- Two.\n", "0.3.0"},
		{"empty last section", "## [0.3.0] - 2027-03-01\n\n[0.3.0]: https://example.com\n", "0.3.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if notes, err := ReleaseNotes(tt.changelog, tt.version); err == nil {
				t.Fatalf("ReleaseNotes(%q) = %q, want an error", tt.version, notes)
			}
		})
	}
}

// The release workflow publishes this section when the current version reaches
// main, so it must exist and say something.
func TestChangelogHasNotesForCurrentVersion(t *testing.T) {
	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReleaseNotes(string(changelog), strings.TrimSpace(versionFile)); err != nil {
		t.Fatal(err)
	}
}
