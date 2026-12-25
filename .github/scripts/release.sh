#!/usr/bin/env bash
# Publishes the GitHub Releases for a push to main, so nobody has to run anything
# by hand. The Release workflow runs it on every push to main.
#
# First the back-fill: BACKFILL_VERSION on BACKFILL_COMMIT, a commit of main that
# was released before this workflow existed (v0.1.0). Its rules:
#   - if its Release exists, nothing is published, and its tag must point at
#     BACKFILL_COMMIT;
#   - if its tag exists without a Release (an interrupted publication), the
#     Release is created on it, as long as the tag points at BACKFILL_COMMIT; a
#     tag on another commit is an error, as it is for the version of main;
#   - otherwise BACKFILL_COMMIT must be an ancestor of main.
# The back-fill is withdrawn with BACKFILL_WITHDRAWN=true ("false" by default;
# any other value is an error): the step is skipped, v0.1.0 is not looked at, and
# if VERSION is the back-filled version that is an error, because that version
# was withdrawn. BACKFILL_VERSION and BACKFILL_COMMIT are always set. The tag of
# a withdrawn back-fill is not counted as a draft nor as a published version, so
# it cannot stop a run and it can never become the latest. The flag only stops
# the script from publishing the back-fill: a v0.1.0 Release that is already
# public stays until it is deleted by hand (its tag kept).
# Then the version in internal/version/VERSION on the pushed commit, with the same
# steps. A version whose Release exists is left alone, and its tag must be in the
# history of the pushed commit. A push that keeps the version does nothing.
#
# A Release is published with that version's section of CHANGELOG.md. The tag is
# created on the commit through the API. The Release is created as a draft, with
# its id read from the answer of the create (never from the tag), and the tag is
# read again: if it does not name the commit, the draft is deleted by its id and
# the script fails, so nothing is published without being verified. Only then is
# the draft published, and the tag is read once more; if it moved meanwhile, that
# Release is deleted by its id too; if it cannot be read, that Release is turned
# back into a draft by its id, to be checked by hand, and only a draft that GitHub
# shows as such counts. A publish that fails, or a tag that moved, gets the
# Release deleted by its id. Each way has three tries and falls back to the other
# one, so nothing unverified stays public. The tag is always kept.
#
# Latest: a Release is always created and published with make_latest=false. Only
# ensure_latest marks the latest, and only a version whose tag is in main (if the
# newest published version has its tag outside main it is only a warning: the
# latest is not changed and the publication goes on; in the back-fill pass, a
# failed check of that is a warning too when the pass of the version of main
# follows, so it never blocks that version, whose pass checks the latest again;
# with no pass after it, it is an error), after a Release is published and
# also when it already exists (a retried run): the newest published version is
# made the latest if it is not. A newer latest (a vMAJOR.MINOR.PATCH tag) is
# never demoted, and a retried run of an older version never takes Latest from a
# newer one. The state is read again after each change, up to three times, and
# the script fails if the latest still is not the newest version.
#
# Recovering an interrupted run, in two cases:
#   - the run was cut off with the tag created and no Release: retrying that same
#     run completes it. For the back-fill the next push completes it as well; for
#     the version of main it does not, because the tag names a commit other than
#     the pushed one and the run fails on purpose.
#   - a draft was left: any draft with a vMAJOR.MINOR.PATCH tag stops the run
#     (except the one of a withdrawn back-fill).
#     The safe way out is to delete it and rerun the original run, which checks
#     the tag again; publish it by hand only after checking that its tag names
#     the commit of that Release: BACKFILL_COMMIT for the back-fill, the pushed
#     commit for the version of main (the error of the run names it).
#
# A Release counts as missing only when GitHub answers "release not found"; any
# other error from the lookup stops the script. A Release that exists as a draft
# is an error, before anything else is touched (both tags, the back-fill
# one unless it is withdrawn and the one of VERSION, are looked up before the
# first pass): it has to be published or
# deleted by hand. Any draft with a vMAJOR.MINOR.PATCH tag is an error too, even
# of another version, so no old draft stays forgotten (the draft of a withdrawn
# back-fill is the one exception). If VERSION is the back-filled version, the back-fill is that
# release and the second step is skipped; if the back-fill is withdrawn, it is an
# error.
#
# Inputs, all from the environment: REPO (owner/name), REF (the pushed ref),
# PUSHED_COMMIT, BACKFILL_VERSION, BACKFILL_COMMIT, BACKFILL_WITHDRAWN (optional,
# false by default), and GH_TOKEN for gh.
# VERSION_FILE and CHANGELOG_FILE override internal/version/VERSION and
# CHANGELOG.md, for the tests.
# It fails instead of publishing when the ref is not main, a version is not
# MAJOR.MINOR.PATCH, a commit is not a full SHA, the back-fill commit is not on
# main, a tag exists on another commit, a GitHub lookup fails, or CHANGELOG.md has
# no non-empty section for the version.
set -euo pipefail
# In the C locale [:space:] is exactly the six ASCII whitespace characters, the
# same ones releaseVersion trims, whatever locale the runner has.
export LC_ALL=C

if [ "$REF" != refs/heads/main ]; then
  echo "::error::Releases are only published from main."
  exit 1
fi

# Only the surrounding ASCII whitespace (space, \t, \n, \v, \f, \r) is trimmed,
# as releaseVersion does, so a VERSION with spaces or lines inside, or with a
# Unicode space such as U+00A0, is rejected below. A NUL byte is rejected before
# the file is read: bash drops it silently, and the file would pass as another.
version_file="${VERSION_FILE:-internal/version/VERSION}"
if [ "$(wc -c < "$version_file")" -ne "$(tr -d '\000' < "$version_file" | wc -c)" ]; then
  echo "::error::VERSION contains a NUL byte."
  exit 1
fi
version="$(< "$version_file")"
version="${version#"${version%%[![:space:]]*}"}"
version="${version%"${version##*[![:space:]]}"}"
changelog="${CHANGELOG_FILE:-CHANGELOG.md}"

semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
check_release() {
  if ! [[ $1 =~ $semver ]]; then
    echo "::error::The version is not MAJOR.MINOR.PATCH."
    exit 1
  fi
  if ! [[ $2 =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::The commit is not a full 40-character SHA."
    exit 1
  fi
}
# Everything is checked before anything is published. The back-fill values are
# always checked, withdrawn or not.
check_release "${BACKFILL_VERSION:-}" "${BACKFILL_COMMIT:-}"
check_release "$version" "$PUSHED_COMMIT"
withdrawn="${BACKFILL_WITHDRAWN-false}"
case "$withdrawn" in
  true | false) ;;
  *)
    echo "::error::BACKFILL_WITHDRAWN must be true or false."
    exit 1
    ;;
esac
if [ "$withdrawn" = true ] && [ "$version" = "$BACKFILL_VERSION" ]; then
  echo "::error::VERSION is $version, the version of the withdrawn back-fill; that version is withdrawn."
  exit 1
fi
# The tag of a withdrawn back-fill is out of the drafts and the published
# versions: it cannot stop a run and it cannot become the latest. The version is
# checked above, so it is safe in a jq expression.
skipped_tag="none"
if [ "$withdrawn" = true ]; then
  skipped_tag="v$BACKFILL_VERSION"
fi

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT

# The published versions, one per line, without the v: no drafts or prereleases,
# and only tags of the form vMAJOR.MINOR.PATCH, so a tag that is not a release of
# this script (1.0.0 without the v, v2, latest) never decides the latest.
published_versions() {
  gh api "repos/$REPO/releases?per_page=100" --paginate --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name | select(. != "'"$skipped_tag"'") | select(test("^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$")) | ltrimstr("v")'
}

# ensure_latest VERSION: the newest published version, VERSION included, is the
# latest Release; if it is not, it is made so. Each round reads the releases and
# the latest again, so a change made by another publisher in between is seen. It
# fails if three rounds do not leave the newest version as the latest.
#
# A newer latest is never demoted, but only a vMAJOR.MINOR.PATCH tag counts: a
# latest such as 1.0.0 (no v) is not a release of this script. A repository with
# no latest Release answers HTTP 404, which counts as none; any other failure of
# that lookup stops the script.
ensure_latest() {
  local round published highest current out mainstatus
  for round in 1 2 3 4; do
    published="$(published_versions)"
    # shellcheck disable=SC2086 # one version per line, split on purpose
    highest="$(printf '%s\n' "$1" $published | sort -V | tail -n 1)"
    current=""
    if out="$(gh api "repos/$REPO/releases/latest" --jq .tag_name 2>&1)"; then
      current="$out"
    else
      case "$out" in
        *"HTTP 404"*) ;;
        *)
          echo "::error::Could not read the latest Release: ${out%%$'\n'*}"
          exit 1
          ;;
      esac
    fi
    if [[ $current == v* ]] && [[ ${current#v} =~ $semver ]] && [ "${current#v}" != "$highest" ] \
       && [ "$(printf '%s\n' "${current#v}" "$highest" | sort -V | tail -n 1)" = "${current#v}" ]; then
      echo "::notice::$current is newer than v$highest and stays the latest."
      return 0
    fi
    if [ "$current" = "v$highest" ]; then
      return 0
    fi
    # The fourth round only checks: three edits is all it takes to give up.
    if [ "$round" -eq 4 ]; then
      break
    fi
    # Only a Release whose tag is in main can be the latest.
    if ! mainstatus="$(gh api "repos/$REPO/compare/v$highest...main" --jq .status)"; then
      if [ "${2:-main}" = backfill ] && [ "$main_pass_follows" = true ]; then
        echo "::warning::Could not check that v$highest is in main; the back-fill pass leaves the latest as it is and the pass of the version of main checks it again."
        return 0
      fi
      echo "::error::Could not check that v$highest is in main."
      exit 1
    fi
    case "$mainstatus" in
      identical | ahead) ;;
      *)
        echo "::warning::v$highest is the newest published version but its tag is not in main; the latest is not changed."
        return 0
        ;;
    esac
    echo "Marking v$highest as the latest Release."
    gh release edit "v$highest" --repo "$REPO" --latest
    echo "::notice::v$highest is the newest published version; marked as the latest (round $round)."
  done
  echo "::error::v$highest is the newest published version but the latest is still '${current:-none}' after three attempts."
  exit 1
}

# release KIND VERSION COMMIT: KIND is "backfill" or "main".
release() {
  local kind="$1" version="$2" commit="$3"
  local tag="v$version" tagged status tag_refs tag_exists bound out first_line release_exists release_id

  # A failed lookup is not a missing Release: only "release not found" is.
  echo "Looking up the Release of $tag ($kind, commit $commit)."
  release_exists=false
  if out="$(gh release view "$tag" --repo "$REPO" --json isDraft --jq .isDraft 2>&1)"; then
    # A draft is not published: it is not treated as the Release, and Latest is
    # not touched.
    if [ "$out" = true ]; then
      echo "::error::$tag exists as a draft Release. Publish or delete it, then rerun."
      exit 1
    fi
    release_exists=true
  else
    case "$out" in
      *"release not found"*) ;;
      *)
        first_line="${out%%$'\n'*}"
        echo "::error::Could not look up the Release of $tag: $first_line"
        exit 1
        ;;
    esac
  fi

  if [ "$release_exists" = true ]; then
    tagged="$(gh api "repos/$REPO/commits/$tag" --jq .sha)"
    if [ "$kind" = backfill ]; then
      if [ "$tagged" != "$commit" ]; then
        echo "::error::$tag is published but does not point at $commit."
        exit 1
      fi
    else
      status="$(gh api "repos/$REPO/compare/$tag...$commit" --jq .status)"
      case "$status" in
        identical|ahead) ;;
        *)
          echo "::error::$tag is published but is not in the history of $commit."
          exit 1
          ;;
      esac
    fi
    echo "::notice::$tag is already published."
    ensure_latest "$version" "$kind"
    return 0
  fi

  # Any lookup that fails stops the script, so only a tag GitHub confirms is
  # missing lets it create one.
  tag_refs="$(gh api "repos/$REPO/git/matching-refs/tags/$tag" --jq "[.[] | select(.ref == \"refs/tags/$tag\")] | length")"
  case "$tag_refs" in
    0) tag_exists=false ;;
    1) tag_exists=true ;;
    *)
      echo "::error::Could not tell whether $tag exists."
      exit 1
      ;;
  esac

  # A tag without a Release must point at the same commit: for the back-fill it
  # is an interrupted publication, and the Release is created on it below.
  if [ "$tag_exists" = true ]; then
    tagged="$(gh api "repos/$REPO/commits/$tag" --jq .sha)"
    if [ "$tagged" != "$commit" ]; then
      echo "::error::$tag already exists on another commit."
      exit 1
    fi
  fi

  if [ "$kind" = backfill ]; then
    status="$(gh api "repos/$REPO/compare/$commit...main" --jq .status)"
    case "$status" in
      identical|ahead) ;;
      *)
        echo "::error::The commit to back-fill is not on main."
        exit 1
        ;;
    esac
  fi

  echo "Writing the notes of $tag from $changelog."
  go run ./cmd/release-notes -version "$version" -changelog "$changelog" > "$notes"

  # The tag is created on the commit here. The Release is created as a draft on
  # that tag, so nothing is public until the tag is verified.
  if [ "$tag_exists" = false ]; then
    echo "Creating the tag $tag on $commit."
    gh api --method POST "repos/$REPO/git/refs" -f ref="refs/tags/$tag" -f sha="$commit" > /dev/null
  fi
  # The id comes from the answer of the create, so the cleanup never depends on
  # reading the tag.
  echo "Creating the draft Release of $tag."
  release_id="$(gh api -X POST "repos/$REPO/releases" -f tag_name="$tag" -f name="$tag" -F body=@"$notes" -F draft=true -f make_latest=false --jq .id)"

  # Read the tag: if it does not name the commit (or cannot be read), the draft is
  # deleted by id, the tag is kept, and nothing was published.
  bound=""
  bound="$(gh api "repos/$REPO/commits/$tag" --jq .sha)" || bound=""
  if [ "$bound" != "$commit" ]; then
    gh api -X DELETE "repos/$REPO/releases/$release_id" > /dev/null
    echo "::error::$tag does not point at $commit; the draft Release was deleted and the tag kept."
    exit 1
  fi
  # A publish that fails may or may not have been applied, so the Release is
  # taken out by id either way and the script fails; the tag is kept.
  echo "Publishing the Release of $tag."
  if ! gh api -X PATCH "repos/$REPO/releases/$release_id" -F draft=false -f make_latest=false > /dev/null; then
    withdraw_release "$tag" "$commit" "$release_id" delete "Could not publish $tag"
    exit 1
  fi

  # Read it again once published. A tag moved in between makes the Release
  # describe another commit, so it is deleted by id and the tag kept. If the tag
  # cannot be read the check could not be made: nothing says the Release is wrong,
  # so it is not deleted, but it is turned back into a draft by id, so nothing
  # unverified stays public. That draft stops the next runs until it is checked
  # and published or deleted by hand. If it cannot be turned back into a draft,
  # it is deleted by id.
  if ! bound="$(gh api "repos/$REPO/commits/$tag" --jq .sha)"; then
    withdraw_release "$tag" "$commit" "$release_id" draft "Could not verify $tag after publishing"
    exit 1
  fi
  if [ "$bound" != "$commit" ]; then
    withdraw_release "$tag" "$commit" "$release_id" delete "$tag does not point at $commit after publishing"
    exit 1
  fi
  echo "::notice::Published $tag on $commit."

  # The Release is created not latest. Whatever the order of the runs, the newest
  # published version ends up as the latest, and nothing else marks it.
  ensure_latest "$version" "$kind"
}

# withdraw_release TAG COMMIT ID FIRST WHY: takes a Release that could not be
# confirmed out of view, by id, and keeps the tag. FIRST says what is tried first:
# "draft" turns it back into a draft (when nothing says it is wrong, so it can be
# checked by hand), "delete" deletes it (when it is wrong, or its state is not
# known). The other way is the fallback. A draft counts only once GitHub shows it
# as a draft, and a delete answered with HTTP 404 counts as done. Each way gets
# up to three tries.
try_draft() {
  local state
  for _ in 1 2 3; do
    if gh api -X PATCH "repos/$REPO/releases/$1" -F draft=true > /dev/null \
       && state="$(gh api "repos/$REPO/releases/$1" --jq .draft)" && [ "$state" = true ]; then
      return 0
    fi
  done
  return 1
}
try_delete() {
  local out
  for _ in 1 2 3; do
    if out="$(gh api -X DELETE "repos/$REPO/releases/$1" 2>&1)"; then
      return 0
    fi
    # A 404 means the Release is already gone: an earlier try deleted it and
    # its answer was lost.
    case "$out" in
      *"HTTP 404"*) return 0 ;;
    esac
    printf '%s\n' "$out" >&2
  done
  return 1
}
withdraw_release() {
  local tag="$1" commit="$2" id="$3" first="$4" why="$5" done_as=""
  if [ "$first" = draft ]; then
    if try_draft "$id"; then done_as=draft; elif try_delete "$id"; then done_as=deleted; fi
  else
    if try_delete "$id"; then done_as=deleted; elif try_draft "$id"; then done_as=draft; fi
  fi
  case "$done_as" in
    draft) echo "::error::$why; the Release was turned back into a draft and the tag kept. Check that $tag points at $commit, then publish or delete the draft." ;;
    deleted) echo "::error::$why; the Release was deleted and the tag kept. Check that $tag points at $commit, then rerun." ;;
    *) echo "::error::$why, and the Release could be neither turned back into a draft nor deleted: it may still be public. Delete it by hand, check that $tag points at $commit, then rerun." ;;
  esac
}

# A draft is found before anything is published or marked as the latest, so the
# back-fill pass cannot change Latest while the version of main is a draft.
refuse_draft() {
  local out
  # Any draft with a version tag, of this or another version, is an error: an
  # old draft must not stay forgotten.
  if [ "$1" = any ]; then
    out="$(gh api "repos/$REPO/releases?per_page=100" --paginate --jq '.[] | select(.draft) | .tag_name | select(. != "'"$skipped_tag"'") | select(test("^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$"))')"
    if [ -n "$out" ]; then
      echo "::error::There is a draft Release (${out%%$'\n'*}). Publish or delete it, then rerun."
      exit 1
    fi
    return 0
  fi
  if out="$(gh release view "v$1" --repo "$REPO" --json isDraft --jq .isDraft 2>&1)"; then
    if [ "$out" = true ]; then
      echo "::error::v$1 exists as a draft Release. Publish or delete it, then rerun."
      exit 1
    fi
  else
    case "$out" in
      *"release not found"*) ;;
      *)
        echo "::error::Could not look up the Release of v$1: ${out%%$'\n'*}"
        exit 1
        ;;
    esac
  fi
}
echo "Checking that no Release is a draft."
refuse_draft any
if [ "$withdrawn" = false ]; then
  refuse_draft "$BACKFILL_VERSION"
fi
refuse_draft "$version"

# When VERSION is the back-filled version, that release is the back-fill: a
# second pass would read its tag on another commit and fail every push.
main_pass_follows=true
if [ "$withdrawn" = false ] && [ "$version" = "$BACKFILL_VERSION" ]; then
  main_pass_follows=false
fi

if [ "$withdrawn" = false ]; then
  release backfill "$BACKFILL_VERSION" "$BACKFILL_COMMIT"
else
  echo "::notice::The back-fill is withdrawn (BACKFILL_WITHDRAWN=true)."
fi
if [ "$main_pass_follows" = false ]; then
  echo "::notice::VERSION is the back-filled version; nothing else to release."
else
  release main "$version" "$PUSHED_COMMIT"
fi
