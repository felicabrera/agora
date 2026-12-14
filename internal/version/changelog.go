package version

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// linkReference matches a Markdown link reference definition, such as the
// "[0.1.0]: https://..." lines at the end of CHANGELOG.md. They close the last
// release section.
var linkReference = regexp.MustCompile(`^\[[^\]]+\]: `)

// ReleaseNotes returns the body of the CHANGELOG.md section for version: the
// lines after its "## [version] - YYYY-MM-DD" heading, up to the next "## "
// heading or the link references at the end of the file, without the blank
// lines around them. It is the text of the GitHub Release for that version.
//
// It fails when version is not MAJOR.MINOR.PATCH, when the changelog has no
// heading for it, or when the section is empty, so a promotion that bumped
// VERSION without its changelog entry does not publish an empty release.
func ReleaseNotes(changelog, version string) (string, error) {
	if !semver.MatchString(version) {
		return "", fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", version)
	}
	heading := regexp.MustCompile(`^## \[` + regexp.QuoteMeta(version) + `\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$`)

	var body []string
	found := false
	for line := range strings.SplitSeq(strings.ReplaceAll(changelog, "\r\n", "\n"), "\n") {
		if !found {
			found = heading.MatchString(line)
			continue
		}
		if strings.HasPrefix(line, "## ") || linkReference.MatchString(line) {
			break
		}
		body = append(body, line)
	}
	if !found {
		return "", fmt.Errorf("CHANGELOG.md has no %q section", "## ["+version+"] - YYYY-MM-DD")
	}
	notes := strings.TrimSpace(strings.Join(body, "\n"))
	if notes == "" {
		return "", errors.New("the CHANGELOG.md section for " + version + " is empty")
	}
	return notes + "\n", nil
}
