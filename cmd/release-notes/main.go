// Command release-notes prints the CHANGELOG.md section of a release, for the
// release workflow to publish as the notes of its GitHub Release.
//
//	go run ./cmd/release-notes -version 0.2.0 -changelog CHANGELOG.md
//
// It exits with an error when the changelog has no non-empty section for that
// version, so a release is never published without notes.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/felicabrera/agora/internal/version"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "release-notes:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("release-notes", flag.ContinueOnError)
	release := flags.String("version", "", "release version, MAJOR.MINOR.PATCH")
	path := flags.String("changelog", "CHANGELOG.md", "path to the changelog")
	if err := flags.Parse(args); err != nil {
		return err
	}
	changelog, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	notes, err := version.ReleaseNotes(string(changelog), *release)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, notes)
	return err
}
