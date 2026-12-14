#!/usr/bin/env bash
# Publishes the GitHub Release for a push, so nobody has to run anything by hand.
# The Release workflow runs it on every push to main and to development.
#
# On main: the version in internal/version/VERSION is released. If its Release
# does not exist yet, the pushed commit is tagged vX.Y.Z and the Release is
# published with that version's section of CHANGELOG.md. A push that keeps the
# version finds the Release already published and does nothing.
#
# On development: back-fills BACKFILL_VERSION on BACKFILL_COMMIT, a commit of
# main that was released before this workflow existed (v0.1.0). It only checks
# that the Release exists once it has been published, so it runs once.
#
# Inputs, all from the environment: REPO (owner/name), REF (the pushed ref),
# PUSHED_COMMIT, BACKFILL_VERSION, BACKFILL_COMMIT, and GH_TOKEN for gh.
# It fails instead of publishing when the version is not MAJOR.MINOR.PATCH, the
# commit is not a full SHA, a back-filled commit is not on main, the tag exists
# on another commit, or CHANGELOG.md has no non-empty section for the version.
set -euo pipefail

case "$REF" in
  refs/heads/main)
    version="$(tr -d '[:space:]' < internal/version/VERSION)"
    commit="$PUSHED_COMMIT"
    ;;
  refs/heads/development)
    version="$BACKFILL_VERSION"
    commit="$BACKFILL_COMMIT"
    ;;
  *)
    echo "::error::Releases are only published from main and development."
    exit 1
    ;;
esac

if ! printf '%s' "$version" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'; then
  echo "::error::The version is not MAJOR.MINOR.PATCH."
  exit 1
fi
if ! printf '%s' "$commit" | grep -Eqx '[0-9a-f]{40}'; then
  echo "::error::The commit is not a full 40-character SHA."
  exit 1
fi

tag="v$version"
if gh release view "$tag" --repo "$REPO" > /dev/null 2>&1; then
  echo "::notice::$tag is already published; nothing to do."
  exit 0
fi

if [ "$REF" = refs/heads/development ]; then
  status="$(gh api "repos/$REPO/compare/$commit...main" --jq .status)"
  case "$status" in
    identical|ahead) ;;
    *)
      echo "::error::The commit to back-fill is not on main."
      exit 1
      ;;
  esac
fi

# A tag created by hand must point at the same commit.
if tagged="$(gh api "repos/$REPO/commits/$tag" --jq .sha 2> /dev/null)" && [ "$tagged" != "$commit" ]; then
  echo "::error::$tag already exists on another commit."
  exit 1
fi

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT
go run ./cmd/release-notes -version "$version" -changelog CHANGELOG.md > "$notes"

# The release of main is the latest. A back-filled one is the latest only when
# it is the first Release of the repository.
latest=true
if [ "$REF" = refs/heads/development ] && [ "$(gh api "repos/$REPO/releases?per_page=1" --jq length)" != 0 ]; then
  latest=false
fi

gh release create "$tag" --repo "$REPO" --target "$commit" --title "$tag" \
  --notes-file "$notes" --latest="$latest"
echo "::notice::Published $tag on $commit."
