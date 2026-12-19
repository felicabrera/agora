package main

// These tests run .github/scripts/release.sh, which the Release workflow runs
// on every push to main, against a fake gh that records its calls. They check
// what the script publishes without touching GitHub.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	pushedCommit   = "1111111111111111111111111111111111111111"
	backfillCommit = "2222222222222222222222222222222222222222"
	otherCommit    = "3333333333333333333333333333333333333333"

	// mainVersion is the version of the pushed commit in these tests; the
	// back-filled version is 0.1.0, as in the workflow.
	mainVersion = "0.2.0"

	// backfillTag is a tag of the back-filled version on its commit.
	backfillTag = "v0.1.0=" + backfillCommit
	mainTag     = "v" + mainVersion + "=" + pushedCommit
)

// fakeChangelog has a section for each version the tests release.
const fakeChangelog = `# Changelog

## [Unreleased]

## [0.3.0] - 2026-01-03

### Added

- Third.

## [0.2.0] - 2026-01-02

### Added

- Second.

## [0.1.0] - 2026-01-01

### Added

- First.
`

// fakeGh answers the gh calls release.sh makes from FAKE_* variables and
// appends every call to GH_LOG. An API call with a word of FAKE_FAIL in it fails
// as a GitHub outage would. Tags the script creates are kept in GH_TAGS.
const fakeGh = `#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG"
if [ "$1" = api ]; then
  for f in $FAKE_FAIL; do
    case "$*" in *"$f"*) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;; esac
  done
  # Deleting a Release by id.
  case " $* " in *" DELETE "*) exit 0 ;; esac
  # Creating a tag: remember it, so the lookups after it see it.
  case " $* " in
    *" POST "*)
      ref=""; sha=""
      for a in "$@"; do
        case "$a" in ref=*) ref="${a#ref=refs/tags/}" ;; sha=*) sha="${a#sha=}" ;; esac
      done
      echo "$ref=$sha" >> "$GH_TAGS"
      exit 0
      ;;
  esac
fi
case "$1 $2" in
  "release view")
    # FAKE_VIEW_ERROR: the lookup fails for a reason other than a missing Release.
    if [ -n "$FAKE_VIEW_ERROR" ]; then echo "$FAKE_VIEW_ERROR" >&2; exit 1; fi
    # --json isDraft --jq .isDraft: true for the tags in FAKE_DRAFTS.
    for t in $FAKE_DRAFTS; do [ "$t" = "$3" ] && { echo true; exit 0; }; done
    for t in $FAKE_RELEASES; do [ "$t" = "$3" ] && { echo false; exit 0; }; done
    # A Release the script created is there for the calls that follow.
    grep -q "^release create $3 " "$GH_LOG" && { echo false; exit 0; }
    echo "release not found" >&2
    exit 1
    ;;
  "release create"|"release delete"|"release edit")
    exit 0
    ;;
esac
# Tags known to the fake: the ones the test gives and the ones the script made.
all_tags="$FAKE_TAGS $(cat "$GH_TAGS" 2>/dev/null | tr '\n' ' ')"
case "$2" in
  *"/compare/"*"...main") echo "${FAKE_COMPARE:-ahead}" ;;
  */compare/*) echo "${FAKE_TAG_COMPARE:-ahead}" ;;
  */matching-refs/tags/*)
    for pair in $all_tags; do
      [ "${pair%%=*}" = "${2##*/}" ] && { echo 1; exit 0; }
    done
    echo 0
    ;;
  */commits/*)
    # FAKE_MOVED: the tag is moved to FAKE_MOVED once a Release exists.
    if [ -n "$FAKE_MOVED" ] && grep -q '^release create ' "$GH_LOG"; then
      echo "$FAKE_MOVED"; exit 0
    fi
    for pair in $all_tags; do
      [ "${pair%%=*}" = "${2##*/}" ] && { echo "${pair#*=}"; exit 0; }
    done
    echo "no commit found" >&2
    exit 1
    ;;
  */releases/tags/*) echo "${FAKE_RELEASE_ID:-4242}" ;;
  */releases/latest)
    # The latest Release is the last one a release edit made latest, else
    # FAKE_LATEST. The first FAKE_EDIT_IGNORE edits have no effect.
    latest_tag="$(grep -E '^release edit .* --latest$' "$GH_LOG" | tail -n +$((${FAKE_EDIT_IGNORE:-0} + 1)) | tail -n 1 | cut -d' ' -f3)"
    latest_tag="${latest_tag:-$FAKE_LATEST}"
    [ -n "$latest_tag" ] || { echo "HTTP 404: Not Found" >&2; exit 1; }
    echo "$latest_tag"
    ;;
  */releases?per_page=100*)
    # FAKE_RELEASES_AFTER replaces the list once a Release has been created.
    list="$FAKE_RELEASES"
    if [ -n "$FAKE_RELEASES_AFTER" ] && grep -q '^release create ' "$GH_LOG"; then
      list="$FAKE_RELEASES_AFTER"
    fi
    # Without --paginate only the first page comes back: the first release.
    paginate=false; expr=""
    while [ $# -gt 0 ]; do
      case "$1" in --paginate) paginate=true ;; --jq) expr="$2" ;; esac
      shift
    done
    [ "$paginate" = true ] || list="${list%% *}"
    # The releases as GitHub would list them, through the script's own --jq.
    for t in $list; do echo "$t"; done | jq -R '{tag_name: ., draft: false, prerelease: false}' | jq -s . | jq -r "$expr"
    ;;
  *) echo "unexpected call" >&2; exit 2 ;;
esac
`

type scriptRun struct {
	// ref defaults to refs/heads/main.
	ref                       string
	backfillVersion           string
	backfillCommit            string
	releases, releasesAfter   string
	tags, compare, tagCompare string
	fail, moved               string
	// viewError makes the Release lookup fail with this message; latest is the
	// tag GitHub has as the latest Release before the script changes anything.
	viewError, latest string
	// editIgnore is how many release edit calls GitHub accepts without effect.
	editIgnore string
	// drafts are tags whose Release exists as a draft. The back-fill is set by
	// default; these leave BACKFILL_VERSION or BACKFILL_COMMIT empty.
	drafts                                    string
	emptyBackfillVersion, emptyBackfillCommit bool
	// versionFile, when set, replaces the version of the pushed commit (0.2.0).
	versionFile string
}

// runReleaseScript runs the script from the repository root and returns
// whether it succeeded and the gh calls it made.
func runReleaseScript(t *testing.T, r scriptRun) (bool, []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("release.sh runs on the Linux runner")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	if _, jqErr := exec.LookPath("jq"); jqErr != nil {
		t.Skip("jq is not installed")
	}
	bin := t.TempDir()
	if writeErr := os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeGh), 0o700); writeErr != nil { //nolint:gosec // the fake gh has to be executable
		t.Fatal(writeErr)
	}
	work := t.TempDir()
	ghLog := filepath.Join(work, "gh.log")
	changelog := filepath.Join(work, "CHANGELOG.md")
	if writeErr := os.WriteFile(changelog, []byte(fakeChangelog), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if r.ref == "" {
		r.ref = "refs/heads/main"
	}
	backfillVersion, backfillCommitEnv := r.backfillVersion, r.backfillCommit
	if backfillVersion == "" && !r.emptyBackfillVersion {
		backfillVersion = "0.1.0"
	}
	if backfillCommitEnv == "" && !r.emptyBackfillCommit {
		backfillCommitEnv = backfillCommit
	}
	if r.versionFile == "" {
		r.versionFile = versionFile(t, mainVersion+"\n")
	}

	cmd := exec.Command(bash, filepath.Join(root, ".github", "scripts", "release.sh"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GH_LOG="+ghLog,
		"GH_TAGS="+filepath.Join(work, "tags"),
		"REPO=owner/repo",
		"REF="+r.ref,
		"PUSHED_COMMIT="+pushedCommit,
		"BACKFILL_VERSION="+backfillVersion,
		"BACKFILL_COMMIT="+backfillCommitEnv,
		"FAKE_RELEASES="+r.releases,
		"FAKE_RELEASES_AFTER="+r.releasesAfter,
		"FAKE_TAGS="+r.tags,
		"FAKE_COMPARE="+r.compare,
		"FAKE_TAG_COMPARE="+r.tagCompare,
		"FAKE_FAIL="+r.fail,
		"FAKE_MOVED="+r.moved,
		"FAKE_VIEW_ERROR="+r.viewError,
		"FAKE_LATEST="+r.latest,
		"FAKE_EDIT_IGNORE="+r.editIgnore,
		"FAKE_DRAFTS="+r.drafts,
		"VERSION_FILE="+r.versionFile,
		"CHANGELOG_FILE="+changelog,
	)
	out, err := cmd.CombinedOutput()
	t.Logf("release.sh output:\n%s", out)

	calls, readErr := os.ReadFile(ghLog) //nolint:gosec // path built from t.TempDir
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	return err == nil, strings.Split(strings.TrimSpace(string(calls)), "\n")
}

// versionFile writes a VERSION file with the given content and returns its path.
func versionFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "VERSION")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// created returns the release create calls, in order.
func created(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "release create ") {
			out = append(out, c)
		}
	}
	return out
}

// createdFor returns the release create call of a tag, or "" when there is none.
func createdFor(calls []string, tag string) string {
	for _, c := range created(calls) {
		if strings.HasPrefix(c, "release create "+tag+" ") {
			return c
		}
	}
	return ""
}

// withPrefix returns the calls that start with prefix.
func withPrefix(calls []string, prefix string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// tagPosts returns the calls that create a tag.
func tagPosts(calls []string) []string {
	return withPrefix(calls, "api --method POST ")
}

// assertPublished checks the release create call of tag: made with --verify-tag
// and no --target, never as the latest (only ensure_latest marks it), and
// preceded by the creation of the tag on
// commit.
func assertPublished(t *testing.T, calls []string, tag, commit string) {
	t.Helper()
	got := createdFor(calls, tag)
	want := "release create " + tag + " --repo owner/repo --verify-tag --title " + tag + " --notes-file "
	if !strings.HasPrefix(got, want) || !strings.HasSuffix(got, " --latest=false") {
		t.Fatalf("release create call = %q, want %q... --latest=false", got, want)
	}
	if strings.Contains(got, "--target") {
		t.Fatalf("release create call = %q, want no --target: the tag is made first", got)
	}
	wantPost := "api --method POST repos/owner/repo/git/refs -f ref=refs/tags/" + tag + " -f sha=" + commit
	post, rel := -1, -1
	for i, c := range calls {
		switch {
		case c == wantPost:
			post = i
		case strings.HasPrefix(c, "release create "+tag+" "):
			rel = i
		}
	}
	if post < 0 || rel < 0 || post > rel {
		t.Fatalf("gh calls = %q, want %q before the release create", calls, wantPost)
	}
}

func TestReleaseScriptFirstPushPublishesBackfillThenVersion(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{})
	if !ok {
		t.Fatal("release.sh failed")
	}
	all := created(calls)
	if len(all) != 2 || !strings.HasPrefix(all[0], "release create v0.1.0 ") || !strings.HasPrefix(all[1], "release create v"+mainVersion+" ") {
		t.Fatalf("release create calls = %q, want v0.1.0 and then v%s", all, mainVersion)
	}
	assertPublished(t, calls, "v0.1.0", backfillCommit)
	assertPublished(t, calls, "v"+mainVersion, pushedCommit)
	if d := withPrefix(calls, "api -X DELETE "); len(d) != 0 {
		t.Fatalf("deleted a Release on the happy path: %q", d)
	}
	// Both are created not latest; each is then marked, the newer one last.
	want := []string{"release edit v0.1.0 --repo owner/repo --latest", "release edit v" + mainVersion + " --repo owner/repo --latest"}
	if e := withPrefix(calls, "release edit "); strings.Join(e, "|") != strings.Join(want, "|") {
		t.Fatalf("release edit calls = %q, want %q", e, want)
	}
}

func TestReleaseScriptPublishedBackfillIsNotRepeated(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if got := created(calls); len(got) != 1 || !strings.HasPrefix(got[0], "release create v"+mainVersion+" ") {
		t.Fatalf("release create calls = %q, want only v%s", got, mainVersion)
	}
	assertPublished(t, calls, "v"+mainVersion, pushedCommit)
}

func TestReleaseScriptDoesNothingWhenEverythingIsPublished(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag, latest: "v" + mainVersion})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if got := created(calls); len(got) != 0 {
		t.Fatalf("published again: %q", got)
	}
	if e := withPrefix(calls, "release edit "); len(e) != 0 {
		t.Fatalf("edited a Release that is already the latest: %q", e)
	}
	if p := tagPosts(calls); len(p) != 0 {
		t.Fatalf("created a tag: %q", p)
	}
}

// The back-fill of the same version as VERSION is published once, at its commit.
func TestReleaseScriptBackfillOfTheCurrentVersion(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{versionFile: versionFile(t, "0.1.0\n"), tagCompare: "ahead"})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if got := created(calls); len(got) != 1 {
		t.Fatalf("release create calls = %q, want only v0.1.0", got)
	}
	assertPublished(t, calls, "v0.1.0", backfillCommit)
}

// A back-fill tag without a Release, on the back-fill commit, is an interrupted
// publication: the Release is created on that tag (no new tag), and the version
// of main is released after it.
func TestReleaseScriptResumesAnInterruptedBackfill(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{tags: backfillTag})
	if !ok {
		t.Fatal("release.sh failed")
	}
	all := created(calls)
	if len(all) != 2 || !strings.HasPrefix(all[0], "release create v0.1.0 --repo owner/repo --verify-tag ") || !strings.HasPrefix(all[1], "release create v"+mainVersion+" ") {
		t.Fatalf("release create calls = %q, want v0.1.0 (on its tag) and then v%s", all, mainVersion)
	}
	for _, p := range tagPosts(calls) {
		if strings.Contains(p, "refs/tags/v0.1.0 ") {
			t.Fatalf("created a tag that already exists: %q", p)
		}
	}
}

// With BACKFILL_VERSION and BACKFILL_COMMIT both empty the back-fill is
// withdrawn: only the version of main is released and v0.1.0 is not looked at.
func TestReleaseScriptWithoutBackfillReleasesOnlyTheVersion(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{emptyBackfillVersion: true, emptyBackfillCommit: true, tags: backfillTag})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if got := created(calls); len(got) != 1 || !strings.HasPrefix(got[0], "release create v"+mainVersion+" ") {
		t.Fatalf("release create calls = %q, want only v%s", got, mainVersion)
	}
	if v := withPrefix(calls, "release view v0.1.0 "); len(v) != 0 {
		t.Fatalf("looked up the withdrawn back-fill: %q", v)
	}
}

// A Release that exists as a draft is not published: the script stops with an
// error before touching which Release is the latest.
func TestReleaseScriptStopsOnADraftRelease(t *testing.T) {
	// Tags are given so that, treated as published, a draft would pass every
	// other check and the script would go on to change Latest.
	for name, r := range map[string]scriptRun{
		"draft of the version":   {releases: "v0.1.0", tags: backfillTag + " " + mainTag, latest: "v0.1.0", drafts: "v" + mainVersion},
		"draft of the back-fill": {tags: backfillTag, drafts: "v0.1.0"},
	} {
		t.Run(name, func(t *testing.T) {
			ok, calls := runReleaseScript(t, r)
			if ok {
				t.Fatal("release.sh succeeded, want a failure")
			}
			if c := created(calls); len(c) != 0 {
				t.Fatalf("published despite the draft: %q", c)
			}
			if e := withPrefix(calls, "release edit "); len(e) != 0 {
				t.Fatalf("release edit calls = %q, want none: a draft is not a published Release", e)
			}
		})
	}
}

// On main a tag made by hand on the pushed commit is used as it is.
func TestReleaseScriptUsesHandMadeTagOnSameCommit(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag + " " + mainTag})
	if !ok || createdFor(calls, "v"+mainVersion) == "" {
		t.Fatalf("release.sh ok=%v, calls %q, want a published release", ok, calls)
	}
	if p := tagPosts(calls); len(p) != 0 {
		t.Fatalf("created a tag that already exists: %q", p)
	}
}

// A Release is created not latest and then marked by ensure_latest, which marks
// the newest published version: a retried run of an older version must not take
// Latest from a newer release. The edit shows which version it marked.
func TestReleaseScriptMarksTheNewestPublishedVersionAsLatest(t *testing.T) {
	tests := []struct {
		name, releases, latest, wantEdit string
	}{
		{"no releases", "", "", mainVersion},
		{"only older releases", "v0.0.1 v0.0.9", "v0.0.9", mainVersion},
		{"a newer release", "v9.0.0", "v0.0.1", "9.0.0"},
		{"a newer release among older ones", "v0.0.1 v9.0.0 v0.0.9", "v0.0.1", "9.0.0"},
		{"a newer release past the first page", "v0.0.1 v9.0.0", "v0.0.1", "9.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, calls := runReleaseScript(t, scriptRun{releases: tt.releases, latest: tt.latest})
			if !ok {
				t.Fatal("release.sh failed")
			}
			assertPublished(t, calls, "v"+mainVersion, pushedCommit)
			e := withPrefix(calls, "release edit ")
			if want := "release edit v" + tt.wantEdit + " --repo owner/repo --latest"; len(e) == 0 || e[len(e)-1] != want {
				t.Fatalf("release edit calls = %q, want the last one %q", e, want)
			}
		})
	}
}

// If a newer version is published while this one is, the newest published
// version is made the latest again.
func TestReleaseScriptRestoresLatestOfTheNewestRelease(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, latest: "v0.1.0", releasesAfter: "v0.1.0 v9.0.0 v" + mainVersion})
	if !ok {
		t.Fatal("release.sh failed")
	}
	assertPublished(t, calls, "v"+mainVersion, pushedCommit)
	edits := withPrefix(calls, "release edit ")
	if len(edits) != 1 || edits[0] != "release edit v9.0.0 --repo owner/repo --latest" {
		t.Fatalf("release edit calls = %q, want v9.0.0 made the latest", edits)
	}
}

func TestReleaseScriptMarksOursWhenItIsTheNewest(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, latest: "v0.1.0", releasesAfter: "v0.1.0 v" + mainVersion})
	if !ok {
		t.Fatal("release.sh failed")
	}
	want := "release edit v" + mainVersion + " --repo owner/repo --latest"
	if e := withPrefix(calls, "release edit "); len(e) != 1 || e[0] != want {
		t.Fatalf("release edit calls = %q, want only %q", e, want)
	}
}

// A retried run completes a Latest that a previous run left wrong: the Release
// already exists, and the newest published version is not the latest.
func TestReleaseScriptFixesLatestOfExistingReleases(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{
		releases: "v0.1.0 v" + mainVersion + " v0.3.0",
		tags:     backfillTag + " " + mainTag,
		latest:   "v" + mainVersion,
	})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if got := created(calls); len(got) != 0 {
		t.Fatalf("published again: %q", got)
	}
	if e := withPrefix(calls, "release edit "); len(e) == 0 || e[len(e)-1] != "release edit v0.3.0 --repo owner/repo --latest" {
		t.Fatalf("release edit calls = %q, want v0.3.0 made the latest", e)
	}
}

// A Release that is already the latest and newer than the newest the script
// sees is not demoted: another publisher may have made it the latest meanwhile.
func TestReleaseScriptDoesNotDemoteANewerLatest(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{
		releases: "v0.1.0 v" + mainVersion,
		tags:     backfillTag + " " + mainTag,
		latest:   "v0.3.0",
	})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if e := withPrefix(calls, "release edit "); len(e) != 0 {
		t.Fatalf("release edit calls = %q, want none: v0.3.0 is newer and stays the latest", e)
	}
}

// Only tags of the form vMAJOR.MINOR.PATCH are releases of the script: a
// published 1.0.0 (no v) must not decide which version is marked as the latest.
func TestReleaseScriptIgnoresTagsThatAreNotVersions(t *testing.T) {
	for _, other := range []string{"1.0.0", "v2", "v1.0.0-rc.1", "latest", "v01.0.0"} {
		t.Run(other, func(t *testing.T) {
			ok, calls := runReleaseScript(t, scriptRun{releases: other + " v0.1.0", tags: backfillTag, latest: "v0.1.0"})
			if !ok {
				t.Fatal("release.sh failed")
			}
			assertPublished(t, calls, "v"+mainVersion, pushedCommit)
			want := "release edit v" + mainVersion + " --repo owner/repo --latest"
			for _, e := range withPrefix(calls, "release edit ") {
				if e != want {
					t.Fatalf("release edit call = %q, want only %q: %q is not a release version", e, want, other)
				}
			}
		})
	}
}

// A Latest that is not a vMAJOR.MINOR.PATCH tag is not a release of the script,
// however high its number: it is replaced, not respected.
func TestReleaseScriptReplacesALatestWithoutTheVPrefix(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{
		releases: "v0.1.0 v" + mainVersion,
		tags:     backfillTag + " " + mainTag,
		latest:   "1.0.0",
	})
	if !ok {
		t.Fatal("release.sh failed")
	}
	want := "release edit v" + mainVersion + " --repo owner/repo --latest"
	if e := withPrefix(calls, "release edit "); len(e) == 0 || e[len(e)-1] != want {
		t.Fatalf("release edit calls = %q, want %q: 1.0.0 must not be kept as the latest", e, want)
	}
}

// Every Release is created not latest, whatever is published.
func TestReleaseScriptCreatesReleasesNotLatest(t *testing.T) {
	for _, r := range []scriptRun{{}, {releases: "v9.0.0", latest: "v9.0.0"}, {releases: "v0.0.1", latest: "v0.0.1"}} {
		ok, calls := runReleaseScript(t, r)
		if !ok {
			t.Fatal("release.sh failed")
		}
		for _, c := range created(calls) {
			if !strings.HasSuffix(c, " --latest=false") {
				t.Fatalf("release create call = %q, want --latest=false", c)
			}
		}
	}
}

// ensure_latest reads the state again after each edit: an edit that does not
// take is repeated, and it gives up after three.
func TestReleaseScriptRepeatsTheLatestEdit(t *testing.T) {
	existing := scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag, latest: "v0.1.0"}

	t.Run("converges on the second attempt", func(t *testing.T) {
		r := existing
		r.editIgnore = "1"
		ok, calls := runReleaseScript(t, r)
		if !ok {
			t.Fatal("release.sh failed")
		}
		if e := withPrefix(calls, "release edit "); len(e) != 2 {
			t.Fatalf("release edit calls = %q, want 2", e)
		}
	})
	t.Run("fails when the latest never takes", func(t *testing.T) {
		r := existing
		r.editIgnore = "99"
		ok, calls := runReleaseScript(t, r)
		if ok {
			t.Fatal("release.sh succeeded, want a failure")
		}
		if e := withPrefix(calls, "release edit "); len(e) != 3 {
			t.Fatalf("release edit calls = %q, want 3 and then the failure", e)
		}
	})
}

// A failed lookup of the latest Release (anything but a 404) is not "there is no
// latest": the script stops without changing which Release is the latest.
func TestReleaseScriptStopsWhenTheLatestLookupFails(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag, fail: "releases/latest"})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if e := withPrefix(calls, "release edit "); len(e) != 0 {
		t.Fatalf("release edit calls = %q, want none: the latest could not be read", e)
	}
}

// With no latest Release at all (GitHub answers 404), the newest one is marked.
func TestReleaseScriptMarksLatestWhenThereIsNone(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if e := withPrefix(calls, "release edit "); len(e) == 0 || e[len(e)-1] != "release edit v"+mainVersion+" --repo owner/repo --latest" {
		t.Fatalf("release edit calls = %q, want v%s made the latest", e, mainVersion)
	}
}

// A Release is missing only when GitHub says "release not found". Any other
// failure of the lookup stops the script before it publishes or checks a tag.
func TestReleaseScriptStopsWhenTheReleaseLookupFails(t *testing.T) {
	for _, msg := range []string{
		"HTTP 502: Bad Gateway (https://api.github.com/repos/owner/repo/releases/tags/v0.1.0)",
		"error connecting to api.github.com",
	} {
		t.Run(msg, func(t *testing.T) {
			// The back-fill tag exists: if the failure counted as a missing
			// Release, the script would go on to publish on that tag.
			ok, calls := runReleaseScript(t, scriptRun{tags: backfillTag, viewError: msg})
			if ok {
				t.Fatal("release.sh succeeded, want a failure")
			}
			if c := created(calls); len(c) != 0 {
				t.Fatalf("published despite the failure: %q", c)
			}
			if len(withPrefix(calls, "release view ")) != 1 || len(withPrefix(calls, "api ")) != 0 {
				t.Fatalf("gh calls = %q, want the script to stop at the first lookup", calls)
			}
		})
	}
}

// When VERSION is the back-filled version the main pass is skipped, since its
// release is the back-fill: a second pass would find its tag on another commit.
func TestReleaseScriptSkipsMainPassWhenVersionIsTheBackfill(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{versionFile: versionFile(t, "0.1.0\n"), tags: backfillTag})
	if !ok {
		t.Fatal("release.sh failed, want a clean exit")
	}
	if got := created(calls); len(got) != 1 || !strings.HasPrefix(got[0], "release create v0.1.0 ") {
		t.Fatalf("release create calls = %q, want only the back-fill, resumed on its tag", got)
	}
	// The second pass would look up v0.1.0 again, and its tag is on another commit.
	if n := len(withPrefix(calls, "release view v0.1.0 ")); n != 1 {
		t.Fatalf("gh calls = %q, want v0.1.0 looked up once, not a second pass", calls)
	}
}

// The tag is read again after publishing. If it was moved, the Release is
// deleted (not the tag) and the script fails.
func TestReleaseScriptDeletesReleaseWhenTagMoved(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, moved: otherCommit})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	// The Release is deleted by the id read right after it was created, and the
	// tag is kept.
	create, idLookup, reread, del := -1, -1, -1, -1
	for i, c := range calls {
		switch {
		case strings.HasPrefix(c, "release create v"+mainVersion+" "):
			create = i
		case c == "api repos/owner/repo/releases/tags/v"+mainVersion+" --jq .id":
			idLookup = i
		case c == "api repos/owner/repo/commits/v"+mainVersion+" --jq .sha" && create >= 0:
			reread = i
		case c == "api -X DELETE repos/owner/repo/releases/4242":
			del = i
		}
	}
	if create < 0 || idLookup < create || reread < idLookup || del < reread {
		t.Fatalf("gh calls = %q, want create, id lookup, tag read and DELETE of releases/4242 in that order", calls)
	}
	if d := withPrefix(calls, "release delete "); len(d) != 0 {
		t.Fatalf("deleted a Release by tag name: %q", d)
	}
	for _, c := range calls {
		if strings.Contains(c, "cleanup-tag") || strings.HasPrefix(c, "api --method DELETE") {
			t.Fatalf("the tag must be kept, got %q", c)
		}
	}
}

// If the tag cannot be read again it cannot be confirmed: same outcome.
func TestReleaseScriptDeletesReleaseWhenTagCannotBeReread(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, fail: "commits/v" + mainVersion})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if n := len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/")); n != 1 {
		t.Fatalf("gh calls = %q, want the Release deleted", calls)
	}
}

func TestReleaseScriptDeletesBackfillReleaseWhenItsTagMoved(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{moved: otherCommit})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if got := created(calls); len(got) != 1 || !strings.HasPrefix(got[0], "release create v0.1.0 ") {
		t.Fatalf("release create calls = %q, want only the back-fill, then the failure", got)
	}
	if len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/")) != 1 {
		t.Fatalf("gh calls = %q, want the Release of v0.1.0 deleted", calls)
	}
}

func TestReleaseScriptRefuses(t *testing.T) {
	published := scriptRun{releases: "v0.1.0", tags: backfillTag}
	with := func(r scriptRun, f func(*scriptRun)) scriptRun { f(&r); return r }
	tests := []struct {
		name string
		run  scriptRun
	}{
		{"development", scriptRun{ref: "refs/heads/development"}},
		{"other branch", scriptRun{ref: "refs/heads/feature"}},
		{"a tag ref", scriptRun{ref: "refs/tags/v0.2.0"}},
		{"back-fill commit not on main", scriptRun{compare: "diverged"}},
		{"back-fill commit after main", scriptRun{compare: "behind"}},
		{"back-fill tag without a Release on another commit", scriptRun{tags: "v0.1.0=" + otherCommit}},
		{"only BACKFILL_VERSION empty", scriptRun{emptyBackfillVersion: true}},
		{"only BACKFILL_COMMIT empty", scriptRun{emptyBackfillCommit: true}},
		{"back-fill published on another commit", scriptRun{releases: "v0.1.0", tags: "v0.1.0=" + otherCommit}},
		{"version published but its tag not in the history", scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag, tagCompare: "diverged"}},
		{"version published but its tag after the commit", scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag, tagCompare: "behind"}},
		{"history lookup fails", scriptRun{releases: "v0.1.0 v" + mainVersion, tags: backfillTag + " " + mainTag, fail: "compare"}},
		{"main tag on another commit", scriptRun{releases: "v0.1.0", tags: backfillTag + " v" + mainVersion + "=" + otherCommit}},
		{"version without changelog section", with(published, func(r *scriptRun) { r.versionFile = versionFile(t, "9.9.9\n") })},
		{"invalid back-fill version", scriptRun{backfillVersion: "0.1.0; echo x"}},
		{"short back-fill commit", scriptRun{backfillCommit: "f17636e"}},
		{"U+00A0 before VERSION", with(published, func(r *scriptRun) { r.versionFile = versionFile(t, " "+mainVersion+"\n") })},
		{"space inside VERSION", with(published, func(r *scriptRun) { r.versionFile = versionFile(t, "0. 2.0\n") })},
		{"two lines in VERSION", with(published, func(r *scriptRun) { r.versionFile = versionFile(t, "0.2.0\n0.3.0\n") })},
		{"two lines in the back-fill version", scriptRun{backfillVersion: "0.1.0\n9.9.9"}},
		{"two lines in the back-fill commit", scriptRun{backfillCommit: backfillCommit + "\n" + otherCommit}},
		{"tag lookup fails", with(published, func(r *scriptRun) { r.fail = "matching-refs/tags/v" + mainVersion })},
		{"tag commit lookup fails on a tag of another commit", scriptRun{releases: "v0.1.0", tags: backfillTag + " v" + mainVersion + "=" + otherCommit, fail: "commits/v" + mainVersion}},
		{"releases lookup fails", with(published, func(r *scriptRun) { r.fail = "releases" })},
		{"latest lookup fails with an error other than 404", with(published, func(r *scriptRun) { r.fail = "releases/latest" })},
		{"NUL byte after VERSION", with(published, func(r *scriptRun) { r.versionFile = versionFile(t, mainVersion+"\x00\n") })},
		{"NUL byte inside VERSION", with(published, func(r *scriptRun) { r.versionFile = versionFile(t, "0.\x002.0\n") })},
		{"compare lookup fails", scriptRun{fail: "compare"}},
		{"tag creation fails", with(published, func(r *scriptRun) { r.fail = "git/refs" })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, calls := runReleaseScript(t, tt.run)
			if ok {
				t.Fatal("release.sh succeeded, want a failure")
			}
			if c := created(calls); len(c) != 0 {
				t.Fatalf("published despite the failure: %q", c)
			}
		})
	}
}
