// Package version reports what this binary is: its release version and the
// commit it was built from.
//
// The release version is the semantic version in the VERSION file next to this
// source, embedded at compile time, so every build (go build, make build and the
// container) reports it without extra flags. It is bumped when development is
// promoted to main, together with the matching entry in CHANGELOG.md. A value
// that is not MAJOR.MINOR.PATCH reads "unknown".
//
// The revision is the commit the binary was built from. It comes from one of two
// places, in this order:
//
//  1. The Go toolchain's own VCS stamping (vcs.revision), present when the build
//     ran inside a git checkout, as `go build` and `make build` do locally.
//  2. The revision the deploy pipeline links in with -ldflags -X, because the
//     container build has no .git: the deploy copies the source without it and
//     .dockerignore excludes it. The pipeline passes github.sha, the commit it
//     checked out and is building, so the value names the source that was
//     actually compiled. Anything that is not a full 40-character lowercase hex
//     commit hash is discarded and the revision reads "unknown".
//
// What is published and what is not. Public is the only form that leaves the
// process over the network (the /health endpoint): the release version and the
// short commit, enough to tell which build runs in test and in production and to
// find it in git. The Go
// toolchain version is deliberately left out of it, because it tells anyone who
// asks which standard-library vulnerabilities the server still carries. It stays
// in String, for the startup log and --version, which are read on the host.
package version

import (
	_ "embed"
	"fmt"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
)

// versionFile is the release version, embedded from the VERSION file.
//
//go:embed VERSION
var versionFile string

// semver matches MAJOR.MINOR.PATCH with no leading zeros, as semver.org defines
// a normal version number.
var semver = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// revision is set at link time by the deploy pipeline:
//
//	-ldflags "-X github.com/felicabrera/agora/internal/version.revision=<sha>"
//
// It is a var, not a const, because -X can only set package-level string vars.
var revision string

// shortLen is the length of the commit shown publicly. Twelve hex digits are
// unambiguous in a repository of any realistic size and still short to read.
const shortLen = 12

// Info describes the running binary.
type Info struct {
	Version   string
	Revision  string
	Modified  bool
	GoVersion string
}

// Read returns the build information of this binary.
func Read() Info {
	return read(debug.ReadBuildInfo)
}

func read(buildInfo func() (*debug.BuildInfo, bool)) Info {
	info := Info{Version: releaseVersion(versionFile), Revision: "unknown", GoVersion: runtime.Version()}
	if bi, ok := buildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				info.Revision = s.Value
			case "vcs.modified":
				info.Modified = s.Value == "true"
			}
		}
	}
	if info.Revision == "unknown" && isCommitHash(revision) {
		info.Revision = revision
	}
	return info
}

// asciiSpace is the whitespace trimmed around the VERSION file: the six ASCII
// characters of the [:space:] class that .github/scripts/release.sh trims under
// LC_ALL=C. strings.TrimSpace would also strip Unicode spaces such as U+00A0,
// which the script rejects, so the two sides would disagree.
const asciiSpace = " \t\n\v\f\r"

// releaseVersion returns the release version in the VERSION file, or "unknown"
// if it is not a semantic version. Only ASCII whitespace around it is ignored.
func releaseVersion(file string) string {
	v := strings.Trim(file, asciiSpace)
	if !semver.MatchString(v) {
		return "unknown"
	}
	return v
}

// isCommitHash reports whether s is a full SHA-1 git commit hash in lowercase
// hex, the form github.sha takes.
func isCommitHash(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Public renders the commit for responses that leave the host: the short commit,
// with "-dirty" if the working tree had uncommitted changes, and never the Go
// version. The release version is published separately, from Version.
func (i Info) Public() string {
	rev := i.Revision
	if len(rev) > shortLen {
		rev = rev[:shortLen]
	}
	if i.Modified {
		rev += "-dirty"
	}
	return rev
}

// String renders the full build information for --version and the startup log,
// which are read on the host: the release version, the full commit and the Go
// version.
func (i Info) String() string {
	rev := i.Revision
	if i.Modified {
		rev += "-dirty"
	}
	return fmt.Sprintf("%s (%s, %s)", i.Version, rev, i.GoVersion)
}
