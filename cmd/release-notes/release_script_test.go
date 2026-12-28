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

## [0.0.5] - 2025-12-01

### Fixed

- Earlier.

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
  # FAKE_FAIL_AFTER_PUBLISH: lookups that fail once a draft was published.
  if grep -q '^api -X PATCH ' "$GH_LOG"; then
    for f in $FAKE_FAIL_AFTER_PUBLISH; do
      case "$*" in *"$f"*) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;; esac
    done
  fi
  # FAKE_DELETE_LOST: the first delete is applied but its answer is lost, so the
  # ones after it find no Release.
  case " $* " in *" DELETE "*)
    if [ -n "$FAKE_DELETE_LOST" ]; then
      if [ "$(grep -c '^api -X DELETE ' "$GH_LOG")" = 1 ]; then echo "HTTP 502: Bad Gateway" >&2; exit 1; fi
      echo "gh: Not Found (HTTP 404)" >&2; exit 1
    fi
    ;;
  esac
  # Deleting a Release by id, or publishing the draft (PATCH).
  case " $* " in *" DELETE "* | *" PATCH "*) exit 0 ;; esac
  # Creating the draft Release answers its id (--jq .id).
  case "$2 $3" in "-X POST") case "$4" in */releases) echo "${FAKE_RELEASE_ID:-4242}"; exit 0 ;; esac ;; esac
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
    # A Release the script published is there for the calls that follow.
    grep -q "^api -X PATCH .* -F draft=false" "$GH_LOG" && grep -q "tag_name=$3 " "$GH_LOG" && { echo false; exit 0; }
    echo "release not found" >&2
    exit 1
    ;;
  "release delete"|"release edit")
    exit 0
    ;;
esac
# Tags known to the fake: the ones the test gives and the ones the script made.
all_tags="$FAKE_TAGS $(cat "$GH_TAGS" 2>/dev/null | tr '\n' ' ')"
case "$2" in
  *"/compare/"*"...main")
    # FAKE_OFFMAIN: tags that are not in main.
    for t in $FAKE_OFFMAIN; do
      case "$2" in */compare/"$t"...main) echo diverged; exit 0 ;; esac
    done
    echo "${FAKE_COMPARE:-ahead}"
    ;;
  */compare/*) echo "${FAKE_TAG_COMPARE:-ahead}" ;;
  */matching-refs/tags/*)
    for pair in $all_tags; do
      [ "${pair%%=*}" = "${2##*/}" ] && { echo 1; exit 0; }
    done
    echo 0
    ;;
  */commits/*)
    # FAKE_MOVED: the tag is moved to FAKE_MOVED once the draft exists.
    # FAKE_MOVED_AFTER_PUBLISH: the same, once the draft was published.
    if [ -n "$FAKE_MOVED" ] && grep -q '^api -X POST repos/[^ ]*/releases ' "$GH_LOG"; then
      echo "$FAKE_MOVED"; exit 0
    fi
    if [ -n "$FAKE_MOVED_AFTER_PUBLISH" ] && grep -q '^api -X PATCH ' "$GH_LOG"; then
      echo "$FAKE_MOVED_AFTER_PUBLISH"; exit 0
    fi
    for pair in $all_tags; do
      [ "${pair%%=*}" = "${2##*/}" ] && { echo "${pair#*=}"; exit 0; }
    done
    echo "no commit found" >&2
    exit 1
    ;;
  */releases/latest)
    # The latest Release is the last one a release edit made latest, else
    # FAKE_LATEST. The first FAKE_EDIT_IGNORE edits have no effect.
    latest_tag="$(grep -E '^release edit .* --latest$' "$GH_LOG" | tail -n +$((${FAKE_EDIT_IGNORE:-0} + 1)) | tail -n 1 | cut -d' ' -f3)"
    latest_tag="${latest_tag:-$FAKE_LATEST}"
    [ -n "$latest_tag" ] || { echo "HTTP 404: Not Found" >&2; exit 1; }
    echo "$latest_tag"
    ;;
  */releases/[0-9]*)
    # Reading one Release by id (--jq .draft): FAKE_DRAFT_STATE, true by default.
    echo "${FAKE_DRAFT_STATE:-true}"
    ;;
  */releases?per_page=100*)
    # FAKE_RELEASES_AFTER replaces the list once a Release has been created.
    list="$FAKE_RELEASES"
    if [ -n "$FAKE_RELEASES_AFTER" ] && grep -q '^api -X PATCH ' "$GH_LOG"; then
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
    {
      for t in $list; do echo "$t"; done | jq -R '{tag_name: ., draft: false, prerelease: false}'
      for t in $FAKE_DRAFTS; do echo "$t"; done | jq -R '{tag_name: ., draft: true, prerelease: false}'
    } | jq -s . | jq -r "$expr"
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
	// movedAfterPublish moves the tag once the draft was published; offMain
	// lists tags that are not in main; withdrawn is BACKFILL_WITHDRAWN.
	movedAfterPublish, offMain, withdrawn string
	// failAfterPublish makes the lookups matching it fail once a draft was published.
	failAfterPublish string
	// draftState is what GitHub answers for the draft field of a Release read by
	// id; empty means true.
	draftState string
	// deleteLost makes the first delete fail with a lost answer and the next
	// ones answer 404.
	deleteLost string
	// viewError makes the Release lookup fail with this message; latest is the
	// tag GitHub has as the latest Release before the script changes anything.
	viewError, latest string
	// editIgnore is how many release edit calls GitHub accepts without effect.
	editIgnore string
	// drafts are tags whose Release exists as a draft. The back-fill is set by
	// default; these leave BACKFILL_VERSION or BACKFILL_COMMIT empty.
	drafts                                    string
	emptyBackfillVersion, emptyBackfillCommit bool
	// output, when set, receives the output of the script.
	output *string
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
	if r.withdrawn == "" {
		r.withdrawn = "false"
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
		"BACKFILL_WITHDRAWN="+r.withdrawn,
		"FAKE_MOVED_AFTER_PUBLISH="+r.movedAfterPublish,
		"FAKE_OFFMAIN="+r.offMain,
		"FAKE_FAIL_AFTER_PUBLISH="+r.failAfterPublish,
		"FAKE_DRAFT_STATE="+r.draftState,
		"FAKE_DELETE_LOST="+r.deleteLost,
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
	if r.output != nil {
		*r.output = string(out)
	}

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

// draftPrefix starts the call that creates a draft Release.
const draftPrefix = "api -X POST repos/owner/repo/releases "

// created returns the calls that create a Release (as a draft), in order.
func created(calls []string) []string {
	return withPrefix(calls, draftPrefix)
}

// createdFor returns the call that creates the draft of a tag, or "" when none.
func createdFor(calls []string, tag string) string {
	for _, c := range created(calls) {
		if strings.HasPrefix(c, draftPrefix+"-f tag_name="+tag+" ") {
			return c
		}
	}
	return ""
}

// creates reports whether a created call is for tag.
func creates(call, tag string) bool {
	return strings.HasPrefix(call, draftPrefix+"-f tag_name="+tag+" ")
}

// publications returns the calls that publish a draft.
func publications(calls []string) []string {
	return withPrefix(calls, "api -X PATCH repos/owner/repo/releases/")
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

// assertPublished checks how tag was published: the tag is created on commit,
// then the draft is created not latest, the tag is read and only then the draft
// is published (by its id, not latest), and the tag is read once more.
func assertPublished(t *testing.T, calls []string, tag, commit string) {
	t.Helper()
	got := createdFor(calls, tag)
	wantStart := draftPrefix + "-f tag_name=" + tag + " -f name=" + tag + " -F body=@"
	if !strings.HasPrefix(got, wantStart) || !strings.HasSuffix(got, " -F draft=true -f make_latest=false --jq .id") {
		t.Fatalf("create call = %q, want %q... -F draft=true -f make_latest=false --jq .id", got, wantStart)
	}
	wantPost := "api --method POST repos/owner/repo/git/refs -f ref=refs/tags/" + tag + " -f sha=" + commit
	read := "api repos/owner/repo/commits/" + tag + " --jq .sha"
	wantPatch := "api -X PATCH repos/owner/repo/releases/4242 -F draft=false -f make_latest=false"
	post, draft, read1, patch, read2 := -1, -1, -1, -1, -1
	for i, c := range calls {
		switch {
		case c == wantPost:
			post = i
		case c == got:
			draft = i
		case c == read && draft >= 0 && patch < 0 && read1 < 0:
			read1 = i
		case c == wantPatch && draft >= 0 && patch < 0:
			patch = i
		case c == read && patch >= 0 && read2 < 0:
			read2 = i
		}
	}
	if post < 0 || draft < post || read1 < draft || patch < read1 || read2 < patch {
		t.Fatalf("gh calls = %q, want %q, the draft, a tag read, %q and a tag read, in that order", calls, wantPost, wantPatch)
	}
}

func TestReleaseScriptFirstPushPublishesBackfillThenVersion(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{})
	if !ok {
		t.Fatal("release.sh failed")
	}
	all := created(calls)
	if len(all) != 2 || !creates(all[0], "v0.1.0") || !creates(all[1], "v"+mainVersion) {
		t.Fatalf("create calls = %q, want v0.1.0 and then v%s", all, mainVersion)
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
	if got := created(calls); len(got) != 1 || !creates(got[0], "v"+mainVersion) {
		t.Fatalf("create calls = %q, want only v%s", got, mainVersion)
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
		t.Fatalf("create calls = %q, want only v0.1.0", got)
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
	if len(all) != 2 || !creates(all[0], "v0.1.0") || !creates(all[1], "v"+mainVersion) {
		t.Fatalf("create calls = %q, want v0.1.0 (on its tag) and then v%s", all, mainVersion)
	}
	for _, p := range tagPosts(calls) {
		if strings.Contains(p, "refs/tags/v0.1.0 ") {
			t.Fatalf("created a tag that already exists: %q", p)
		}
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

// A draft of the version of main stops the run before the back-fill pass: with
// no Latest at all, that pass would publish v0.1.0 and mark it as the latest.
func TestReleaseScriptStopsOnADraftBeforeTheBackfillPass(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{drafts: "v" + mainVersion})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if c := created(calls); len(c) != 0 {
		t.Fatalf("published despite the draft: %q", c)
	}
	if e := withPrefix(calls, "release edit "); len(e) != 0 {
		t.Fatalf("release edit calls = %q, want none", e)
	}
	if p := tagPosts(calls); len(p) != 0 {
		t.Fatalf("created a tag despite the draft: %q", p)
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

// Every Release is created and published not latest, whatever is published.
func TestReleaseScriptCreatesReleasesNotLatest(t *testing.T) {
	for _, r := range []scriptRun{{}, {releases: "v9.0.0", latest: "v9.0.0"}, {releases: "v0.0.1", latest: "v0.0.1"}} {
		ok, calls := runReleaseScript(t, r)
		if !ok {
			t.Fatal("release.sh failed")
		}
		if len(created(calls)) == 0 || len(publications(calls)) != len(created(calls)) {
			t.Fatalf("gh calls = %q, want every draft published", calls)
		}
		for _, c := range append(created(calls), publications(calls)...) {
			if !strings.Contains(c, " -f make_latest=false") {
				t.Fatalf("call = %q, want make_latest=false", c)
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
			// Only the search for drafts runs before the lookup that fails.
			if len(withPrefix(calls, "release view ")) != 1 || len(withPrefix(calls, "api ")) != len(withPrefix(calls, "api repos/owner/repo/releases?per_page=100 ")) {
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
	if got := created(calls); len(got) != 1 || !creates(got[0], "v0.1.0") {
		t.Fatalf("create calls = %q, want only the back-fill, resumed on its tag", got)
	}
	// The second pass would look up the tag of v0.1.0 again, and it is on another
	// commit. (The drafts are looked up before any pass, so release view is not
	// the call to count.)
	if n := len(withPrefix(calls, "api repos/owner/repo/git/matching-refs/tags/v0.1.0 ")); n != 1 {
		t.Fatalf("gh calls = %q, want the tag of v0.1.0 looked up once, not a second pass", calls)
	}
}

// The tag is read before publishing. If it does not name the commit, the draft
// is deleted by the id of the create (not the tag) and never published.
func TestReleaseScriptDeletesTheDraftWhenTheTagMovedBeforePublishing(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, moved: otherCommit})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if p := publications(calls); len(p) != 0 {
		t.Fatalf("published without a verified tag: %q", p)
	}
	create, reread, del := -1, -1, -1
	for i, c := range calls {
		switch {
		case creates(c, "v"+mainVersion):
			create = i
		case c == "api repos/owner/repo/commits/v"+mainVersion+" --jq .sha" && create >= 0 && reread < 0:
			reread = i
		case c == "api -X DELETE repos/owner/repo/releases/4242":
			del = i
		}
	}
	if create < 0 || reread < create || del < reread {
		t.Fatalf("gh calls = %q, want the draft, a tag read and DELETE of releases/4242 in that order", calls)
	}
	if n := len(withPrefix(calls, "api -X DELETE ")); n != 1 {
		t.Fatalf("gh calls = %q, want only the draft deleted: the tag is kept", calls)
	}
	if d := withPrefix(calls, "release delete "); len(d) != 0 {
		t.Fatalf("deleted a Release by tag name: %q", d)
	}
}

// A tag that is moved after publishing: the Release is deleted by id.
func TestReleaseScriptDeletesTheReleaseWhenTheTagMovedAfterPublishing(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, movedAfterPublish: otherCommit})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	patch, del := -1, -1
	for i, c := range calls {
		switch c {
		case "api -X PATCH repos/owner/repo/releases/4242 -F draft=false -f make_latest=false":
			patch = i
		case "api -X DELETE repos/owner/repo/releases/4242":
			del = i
		}
	}
	if patch < 0 || del < patch {
		t.Fatalf("gh calls = %q, want the draft published and then DELETE of releases/4242", calls)
	}
	for _, c := range calls[del+1:] {
		if strings.HasPrefix(c, "release edit ") {
			t.Fatalf("gh calls = %q, want no release edit after a failed publication", calls)
		}
	}
}

// After publishing, a tag that cannot be read is a check that could not be made,
// not a tag that moved: the Release is not deleted, it is turned back into a
// draft by id so nothing unverified stays public, and the script fails.
func TestReleaseScriptUnpublishesTheReleaseWhenItCannotVerifyAfterPublishing(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, failAfterPublish: "commits/v" + mainVersion, output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	assertUnpublishedNotDeleted(t, calls)
	if !strings.Contains(out, "Could not verify v"+mainVersion+" after publishing; the Release was turned back into a draft") {
		t.Fatalf("output = %q, want the error about the check that could not be made", out)
	}
}

// A tag that moved after publishing and then cannot be read is still a check
// that could not be made: the Release goes back to a draft, it is not left public.
func TestReleaseScriptUnpublishesWhenTheTagMovedAndCannotBeRead(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, movedAfterPublish: otherCommit, failAfterPublish: "commits/v" + mainVersion})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	assertUnpublishedNotDeleted(t, calls)
}

// If the Release cannot be turned back into a draft, it is deleted by id after
// three tries, so nothing unverified stays public.
func TestReleaseScriptDeletesTheReleaseWhenItCannotBeTurnedBackIntoADraft(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, failAfterPublish: "commits/v" + mainVersion + " draft=true", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	assertUnpublishTriesThenDelete(t, calls, 1)
	if !strings.Contains(out, "Could not verify v"+mainVersion+" after publishing; the Release was deleted and the tag kept") {
		t.Fatalf("output = %q, want the error about the deleted Release", out)
	}
}

// GitHub accepts the change but still shows the Release as published: that is
// not a draft, so after three tries the Release is deleted by id.
func TestReleaseScriptDeletesTheReleaseWhenGitHubStillShowsItPublished(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, failAfterPublish: "commits/v" + mainVersion, draftState: "false"})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	assertUnpublishTriesThenDelete(t, calls, 1)
}

// If the Release can neither be turned back into a draft nor deleted, the script
// fails saying that it is still public.
func TestReleaseScriptReportsAReleaseItCouldNotUnpublishNorDelete(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, failAfterPublish: "commits/v" + mainVersion + " draft=true DELETE", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	assertUnpublishTriesThenDelete(t, calls, 3)
	if !strings.Contains(out, "the Release could be neither turned back into a draft nor deleted: it may still be public") {
		t.Fatalf("output = %q, want the error about the Release that is still public", out)
	}
}

// assertUnpublishTriesThenDelete checks three tries to turn the Release back
// into a draft, then the given number of DELETE calls for it by id, and that the
// version of main is never marked as the latest.
func assertUnpublishTriesThenDelete(t *testing.T, calls []string, deletes int) {
	t.Helper()
	if n := len(withPrefix(calls, "api -X PATCH repos/owner/repo/releases/4242 -F draft=true")); n != 3 {
		t.Fatalf("gh calls = %q, want three tries to turn the Release back into a draft", calls)
	}
	if n := len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/4242")); n != deletes {
		t.Fatalf("gh calls = %q, want %d DELETE of releases/4242", calls, deletes)
	}
	if e := withPrefix(calls, "release edit v"+mainVersion+" "); len(e) != 0 {
		t.Fatalf("gh calls = %q, want no release edit of v%s", calls, mainVersion)
	}
}

// In the back-fill pass, a failed check that the newest version is in main is
// only a warning: the version of main is still published and marked latest.
func TestReleaseScriptBackfillLatestCheckFailureDoesNotBlockMain(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{fail: "compare/v0.1.0...main", output: &out})
	if !ok {
		t.Fatalf("release.sh failed, want the version of main published: %s", out)
	}
	assertPublished(t, calls, "v"+mainVersion, pushedCommit)
	if e := withPrefix(calls, "release edit v"+mainVersion+" "); len(e) != 1 {
		t.Fatalf("gh calls = %q, want v%s marked latest", calls, mainVersion)
	}
	if !strings.Contains(out, "Could not check that v0.1.0 is in main; the back-fill pass leaves the latest as it is") {
		t.Fatalf("output = %q, want the warning of the back-fill pass", out)
	}
}

// With no pass of the version of main after it (VERSION is the back-filled
// version), the failed check in the back-fill pass stops the script.
func TestReleaseScriptBackfillLatestCheckFailureFailsWithoutAMainPass(t *testing.T) {
	var out string
	ok, _ := runReleaseScript(t, scriptRun{versionFile: versionFile(t, "0.1.0\n"), fail: "compare/v0.1.0...main", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if !strings.Contains(out, "Could not check that v0.1.0 is in main.") {
		t.Fatalf("output = %q, want the error, since no pass follows", out)
	}
}

// A tag that moved after publishing whose Release cannot be deleted: the Release
// is turned back into a draft instead, so it does not stay public.
func TestReleaseScriptUnpublishesWhenTheMovedTagReleaseCannotBeDeleted(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, movedAfterPublish: otherCommit, failAfterPublish: "DELETE", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if n := len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/4242")); n != 3 {
		t.Fatalf("gh calls = %q, want three tries to delete releases/4242", calls)
	}
	if n := len(withPrefix(calls, "api -X PATCH repos/owner/repo/releases/4242 -F draft=true")); n != 1 {
		t.Fatalf("gh calls = %q, want the Release turned back into a draft after the failed deletes", calls)
	}
	if !strings.Contains(out, "does not point at "+pushedCommit+" after publishing; the Release was turned back into a draft") {
		t.Fatalf("output = %q, want the error about the Release turned back into a draft", out)
	}
}

// A delete whose answer is lost is tried again, and the 404 of that retry counts
// as deleted: the Release is not turned into a draft nor reported as public.
func TestReleaseScriptCountsARepeatedDeleteAnswering404AsDone(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, movedAfterPublish: otherCommit, deleteLost: "1", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if n := len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/4242")); n != 2 {
		t.Fatalf("gh calls = %q, want two tries to delete releases/4242", calls)
	}
	if n := len(withPrefix(calls, "api -X PATCH repos/owner/repo/releases/4242 -F draft=true")); n != 0 {
		t.Fatalf("gh calls = %q, want no draft fallback for a Release that is gone", calls)
	}
	if !strings.Contains(out, "does not point at "+pushedCommit+" after publishing; the Release was deleted and the tag kept") {
		t.Fatalf("output = %q, want the error about the deleted Release", out)
	}
}

// A publish that fails may have been applied: the Release is deleted by id and
// the script fails without checking the tag or touching Latest.
func TestReleaseScriptDeletesTheReleaseWhenPublishingFails(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, fail: "draft=false", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if n := len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/4242")); n != 1 {
		t.Fatalf("gh calls = %q, want the Release deleted by id", calls)
	}
	if e := withPrefix(calls, "release edit v"+mainVersion+" "); len(e) != 0 {
		t.Fatalf("gh calls = %q, want no release edit of v%s", calls, mainVersion)
	}
	if !strings.Contains(out, "Could not publish v"+mainVersion+"; the Release was deleted and the tag kept") {
		t.Fatalf("output = %q, want the error about the failed publish", out)
	}
}

// In the pass of the version of main, the same failed check stops the script.
func TestReleaseScriptMainLatestCheckFailureFails(t *testing.T) {
	var out string
	ok, _ := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, fail: "compare/v" + mainVersion + "...main", output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if !strings.Contains(out, "Could not check that v"+mainVersion+" is in main.") {
		t.Fatalf("output = %q, want the error of the pass of the version of main", out)
	}
}

// assertUnpublishedNotDeleted checks that the draft was published, then turned
// back into a draft by id, and that no Release was deleted or edited after that.
func assertUnpublishedNotDeleted(t *testing.T, calls []string) {
	t.Helper()
	publish, unpublish := -1, -1
	for i, c := range calls {
		switch c {
		case "api -X PATCH repos/owner/repo/releases/4242 -F draft=false -f make_latest=false":
			publish = i
		case "api -X PATCH repos/owner/repo/releases/4242 -F draft=true":
			unpublish = i
		}
	}
	if publish < 0 || unpublish < publish {
		t.Fatalf("gh calls = %q, want the draft published and then turned back into a draft by id", calls)
	}
	if d := withPrefix(calls, "api -X DELETE "); len(d) != 0 {
		t.Fatalf("deleted a Release that could not be checked: %q", d)
	}
	for _, c := range calls[unpublish+1:] {
		if strings.HasPrefix(c, "release edit ") || strings.HasPrefix(c, "api -X PATCH ") {
			t.Fatalf("gh calls = %q, want nothing changed after turning the Release back into a draft", calls)
		}
	}
}

// If the tag cannot be read it cannot be confirmed: the draft is deleted and
// never published.
func TestReleaseScriptDeletesTheDraftWhenTheTagCannotBeRead(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{releases: "v0.1.0", tags: backfillTag, fail: "commits/v" + mainVersion})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if n := len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/4242")); n != 1 {
		t.Fatalf("gh calls = %q, want the draft deleted", calls)
	}
	if p := publications(calls); len(p) != 0 {
		t.Fatalf("published without a verified tag: %q", p)
	}
}

func TestReleaseScriptDeletesTheBackfillDraftWhenItsTagMoved(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{moved: otherCommit})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if got := created(calls); len(got) != 1 || !creates(got[0], "v0.1.0") {
		t.Fatalf("create calls = %q, want only the back-fill, then the failure", got)
	}
	if len(withPrefix(calls, "api -X DELETE repos/owner/repo/releases/")) != 1 || len(publications(calls)) != 0 {
		t.Fatalf("gh calls = %q, want the draft of v0.1.0 deleted and nothing published", calls)
	}
}

// Latest is only given to a version whose tag is in main, but a newest Release
// outside main does not stop the publication: it is a warning, the version of
// main is published, and Latest is not moved to the one outside main.
func TestReleaseScriptDoesNotMarkAVersionOutsideMainAsLatest(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{
		releases: "v0.1.0 v9.0.0", tags: backfillTag + " v9.0.0=" + otherCommit,
		latest: "v0.1.0", offMain: "v9.0.0",
	})
	if !ok {
		t.Fatal("release.sh failed, want the version of main published")
	}
	assertPublished(t, calls, "v"+mainVersion, pushedCommit)
	if e := withPrefix(calls, "release edit "); len(e) != 0 {
		t.Fatalf("release edit calls = %q, want none", e)
	}
	if n := len(withPrefix(calls, "api repos/owner/repo/compare/v9.0.0...main")); n == 0 {
		t.Fatalf("gh calls = %q, want v9.0.0 compared with main", calls)
	}
}

// The tag of a withdrawn back-fill is not looked at: a draft of it does not stop
// the run, and a published v0.1.0 never becomes the latest.
func TestReleaseScriptIgnoresTheTagOfAWithdrawnBackfill(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{withdrawn: "true", drafts: "v0.1.0"})
	if !ok {
		t.Fatal("release.sh failed, a draft of the withdrawn back-fill must not stop it")
	}
	assertPublished(t, calls, "v"+mainVersion, pushedCommit)

	// v0.1.0 is the highest published version, and still not the latest.
	ok, calls = runReleaseScript(t, scriptRun{
		withdrawn: "true", releases: "v0.0.5 v0.1.0", latest: "v0.0.5", versionFile: versionFile(t, "0.0.5\n"),
		tags: backfillTag + " v0.0.5=" + pushedCommit,
	})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if e := withPrefix(calls, "release edit "); len(e) != 0 {
		t.Fatalf("release edit calls = %q, want none: the withdrawn v0.1.0 is not a candidate", e)
	}
}

// An old draft of another version fails the run before anything is published.
func TestReleaseScriptStopsOnAForgottenDraft(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{drafts: "v0.0.5", releases: "v0.1.0", tags: backfillTag})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if c := created(calls); len(c) != 0 {
		t.Fatalf("published despite the draft: %q", c)
	}
}

// The back-fill withdrawn: only the version of main is released and v0.1.0 is
// not looked at.
func TestReleaseScriptWithdrawnBackfillReleasesOnlyTheVersion(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{withdrawn: "true", tags: backfillTag})
	if !ok {
		t.Fatal("release.sh failed")
	}
	if got := created(calls); len(got) != 1 || !creates(got[0], "v"+mainVersion) {
		t.Fatalf("create calls = %q, want only v%s", got, mainVersion)
	}
	if v := withPrefix(calls, "release view v0.1.0 "); len(v) != 0 {
		t.Fatalf("looked up the withdrawn back-fill: %q", v)
	}
}

// The withdrawn back-fill whose Release was deleted and whose tag stays: with
// VERSION at the back-filled version nothing is published, and the error says
// the version is withdrawn.
func TestReleaseScriptWithdrawnBackfillWithItsTagAndVersion(t *testing.T) {
	var out string
	ok, calls := runReleaseScript(t, scriptRun{withdrawn: "true", tags: backfillTag, versionFile: versionFile(t, "0.1.0\n"), output: &out})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if !strings.Contains(out, "that version is withdrawn") {
		t.Fatalf("output = %q, want the error about the withdrawn version", out)
	}
	if c := created(calls); len(c) != 0 {
		t.Fatalf("published despite the withdrawn version: %q", c)
	}
	if p := publications(calls); len(p) != 0 {
		t.Fatalf("published: %q", p)
	}
}

// With the back-fill withdrawn, a VERSION equal to the back-filled version is an
// error: that version was withdrawn.
func TestReleaseScriptWithdrawnBackfillVersionIsAnError(t *testing.T) {
	ok, calls := runReleaseScript(t, scriptRun{withdrawn: "true", versionFile: versionFile(t, "0.1.0\n")})
	if ok {
		t.Fatal("release.sh succeeded, want a failure")
	}
	if c := created(calls); len(c) != 0 {
		t.Fatalf("published despite the withdrawn version: %q", c)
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
		{"BACKFILL_VERSION and BACKFILL_COMMIT both empty", scriptRun{emptyBackfillVersion: true, emptyBackfillCommit: true}},
		{"only BACKFILL_VERSION empty", scriptRun{emptyBackfillVersion: true}},
		{"only BACKFILL_COMMIT empty", scriptRun{emptyBackfillCommit: true}},
		{"BACKFILL_WITHDRAWN is not true or false", scriptRun{withdrawn: "yes"}},
		{"BACKFILL_WITHDRAWN with another case", scriptRun{withdrawn: "True"}},
		{"withdrawn back-fill with its version in VERSION", scriptRun{withdrawn: "true", versionFile: versionFile(t, "0.1.0\n")}},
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
