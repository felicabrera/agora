package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func writeChangelog(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "CHANGELOG.md")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunPrintsTheReleaseSection(t *testing.T) {
	path := writeChangelog(t, "## [0.2.0] - 2027-01-04\n\n### Added\n\n- Two.\n\n## [0.1.0] - 2026-12-14\n\n- One.\n")
	var out bytes.Buffer
	if err := run([]string{"-version", "0.2.0", "-changelog", path}, &out); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "### Added\n\n- Two.\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRunFailsWithoutNotes(t *testing.T) {
	path := writeChangelog(t, "## [0.1.0] - 2026-12-14\n\n- One.\n")
	tests := map[string][]string{
		"missing version":   {"-version", "0.2.0", "-changelog", path},
		"no version given":  {"-changelog", path},
		"missing changelog": {"-version", "0.1.0", "-changelog", filepath.Join(t.TempDir(), "nope.md")},
		"unknown flag":      {"-tag", "v0.1.0"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if err := run(args, &out); err == nil {
				t.Fatalf("run(%q) succeeded, want an error", args)
			}
			if out.Len() != 0 {
				t.Fatalf("run(%q) printed %q on failure", args, out.String())
			}
		})
	}
}
