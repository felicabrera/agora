#!/usr/bin/env bash
# Publishes the GitHub Releases for a push to main, so nobody has to run anything
# by hand. The Release workflow runs it on every push to main.
#
# First the back-fill: BACKFILL_VERSION on BACKFILL_COMMIT, a commit of main that
# was released before this workflow existed (v0.1.0). Its rules:
#   - if its Release exists, nothing is published, and its tag must point at
#     BACKFILL_COMMIT;
#   - if its tag exists without a Release, the back-fill is withdrawn (deleting
#     the Release and keeping the tag withdraws it) and nothing is published;
#   - otherwise BACKFILL_COMMIT must be an ancestor of main.
# Then the version in internal/version/VERSION on the pushed commit, with the same
# steps. A version whose Release exists is left alone, and its tag must be in the
# history of the pushed commit. A push that keeps the version does nothing.
#
# A Release is published with that version's section of CHANGELOG.md. The tag is
# created on the commit through the API and the Release is published with
# --verify-tag, so it can only use that tag. The tag is read again once the
# Release exists: if it names another commit, the Release is deleted (the tag is
# kept) and the script fails.
#
# Latest: a Release is always created with --latest=false, after its tag is
# verified. Only ensure_latest marks the latest, after a Release is published and
# also when it already exists (a retried run): the newest published version is
# made the latest if it is not. A newer latest (a vMAJOR.MINOR.PATCH tag) is
# never demoted, and a retried run of an older version never takes Latest from a
# newer one. The state is read again after each change, up to three times, and
# the script fails if the latest still is not the newest version.
#
# If the step of main creates the tag and stops before creating the Release, a
# later push with the same VERSION fails on purpose: the tag names a commit other
# than the pushed one. Recover by retrying the original run or by hand.
#
# A Release counts as missing only when GitHub answers "release not found"; any
# other error from the lookup stops the script. If VERSION is the back-filled
# version, the back-fill is that release and the second step is skipped.
#
# Inputs, all from the environment: REPO (owner/name), REF (the pushed ref),
# PUSHED_COMMIT, BACKFILL_VERSION, BACKFILL_COMMIT, and GH_TOKEN for gh.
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
# Everything is checked before anything is published.
check_release "$BACKFILL_VERSION" "$BACKFILL_COMMIT"
check_release "$version" "$PUSHED_COMMIT"

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT

# The published versions, one per line, without the v: no drafts or prereleases,
# and only tags of the form vMAJOR.MINOR.PATCH, so a tag that is not a release of
# this script (1.0.0 without the v, v2, latest) never decides the latest.
published_versions() {
  gh api "repos/$REPO/releases?per_page=100" --paginate --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name | select(test("^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$")) | ltrimstr("v")'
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
  local round published highest current out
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
    gh release edit "v$highest" --repo "$REPO" --latest
    echo "::notice::v$highest is the newest published version; marked as the latest (round $round)."
  done
  echo "::error::v$highest is the newest published version but the latest is still '${current:-none}' after three attempts."
  exit 1
}

# release KIND VERSION COMMIT: KIND is "backfill" or "main".
release() {
  local kind="$1" version="$2" commit="$3"
  local tag="v$version" tagged status tag_refs tag_exists bound out first_line release_exists

  # A failed lookup is not a missing Release: only "release not found" is.
  release_exists=false
  if out="$(gh release view "$tag" --repo "$REPO" 2>&1)"; then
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
    ensure_latest "$version"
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

  if [ "$kind" = backfill ] && [ "$tag_exists" = true ]; then
    echo "::notice::$tag exists without a Release; the back-fill is withdrawn and nothing is published."
    return 0
  fi

  # A tag created by hand must point at the same commit.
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

  go run ./cmd/release-notes -version "$version" -changelog "$changelog" > "$notes"

  # The tag is created on the commit here, and --verify-tag makes the Release use
  # that tag instead of creating one, so there is no --target to be ignored.
  if [ "$tag_exists" = false ]; then
    gh api --method POST "repos/$REPO/git/refs" -f ref="refs/tags/$tag" -f sha="$commit" > /dev/null
  fi
  gh release create "$tag" --repo "$REPO" --verify-tag --title "$tag" \
    --notes-file "$notes" --latest=false

  # Read the tag again: if it was moved while publishing, the Release describes
  # another commit. Delete the Release and keep the tag.
  bound=""
  bound="$(gh api "repos/$REPO/commits/$tag" --jq .sha)" || bound=""
  if [ "$bound" != "$commit" ]; then
    gh release delete "$tag" --repo "$REPO" --yes
    echo "::error::$tag does not point at $commit after publishing; the Release was deleted and the tag kept."
    exit 1
  fi
  echo "::notice::Published $tag on $commit."

  # The Release is created not latest. Whatever the order of the runs, the newest
  # published version ends up as the latest, and nothing else marks it.
  ensure_latest "$version"
}

release backfill "$BACKFILL_VERSION" "$BACKFILL_COMMIT"
# When VERSION is the back-filled version, that release is the back-fill: a
# second pass would read its tag on another commit and fail every push.
if [ "$version" = "$BACKFILL_VERSION" ]; then
  echo "::notice::VERSION is the back-filled version; nothing else to release."
else
  release main "$version" "$PUSHED_COMMIT"
fi
