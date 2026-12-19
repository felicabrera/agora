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
# Latest: a Release is published as the latest unless a newer version is already
# published. After a Release is published, and also when it already exists (a
# retried run), the newest published version is made the latest if it is not, so
# a retried run of an older version never takes it from a newer one and a run
# that stopped before fixing Latest is completed by the next one.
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
# Unicode space such as U+00A0, is rejected below.
version="$(< "${VERSION_FILE:-internal/version/VERSION}")"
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
# latest Release; if it is not, it is made so. A repository with no latest
# Release answers 404, which counts as none.
ensure_latest() {
  local published highest current
  published="$(published_versions)"
  # shellcheck disable=SC2086 # one version per line, split on purpose
  highest="$(printf '%s\n' "$1" $published | sort -V | tail -n 1)"
  current=""
  current="$(gh api "repos/$REPO/releases/latest" --jq .tag_name 2>/dev/null)" || current=""
  # Never demote a newer latest: a Release this run did not see (another
  # publisher) may have been marked latest after the list above.
  if [[ ${current#v} =~ $semver ]] && [ "${current#v}" != "$highest" ] \
     && [ "$(printf '%s\n' "${current#v}" "$highest" | sort -V | tail -n 1)" = "${current#v}" ]; then
    echo "::notice::$current is newer than v$highest and stays the latest."
    return 0
  fi
  if [ "$current" != "v$highest" ]; then
    gh release edit "v$highest" --repo "$REPO" --latest
    echo "::notice::v$highest is the newest published version and is now the latest."
  fi
}

# release KIND VERSION COMMIT: KIND is "backfill" or "main".
release() {
  local kind="$1" version="$2" commit="$3"
  local tag="v$version" tagged status tag_refs tag_exists published highest latest bound out first_line release_exists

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

  # A retried run of an older version must not take Latest from a newer one.
  latest=true
  published="$(published_versions)"
  # shellcheck disable=SC2086 # one version per line, split on purpose
  highest="$(printf '%s\n' "$version" $published | sort -V | tail -n 1)"
  if [ "$highest" != "$version" ]; then
    latest=false
  fi

  # The tag is created on the commit here, and --verify-tag makes the Release use
  # that tag instead of creating one, so there is no --target to be ignored.
  if [ "$tag_exists" = false ]; then
    gh api --method POST "repos/$REPO/git/refs" -f ref="refs/tags/$tag" -f sha="$commit" > /dev/null
  fi
  gh release create "$tag" --repo "$REPO" --verify-tag --title "$tag" \
    --notes-file "$notes" --latest="$latest"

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

  # A newer version may have been published while this one was. Whatever the
  # order of the runs, the newest published version ends up as the latest.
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
