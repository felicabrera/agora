#!/usr/bin/env bash
# Post-deploy check: polls a URL until it answers as expected, or fails.
#
#   check-deploy.sh version <label> <url> <commit> [--public]
#       The body must be a /health response reporting "status":"ok" and the
#       first 12 hex digits of <commit> as "version": the commit just built is
#       the one answering, not a container left over from an earlier deploy.
#   check-deploy.sh up <label> <url> [--public]
#       The URL must answer 200.
#
# The label is what the log shows instead of the URL, because an origin URL
# carries the internal topology (addresses and ports come from secrets).
#
# --public marks a URL that goes through Cloudflare. Bot Fight Mode can answer
# an automated client with a challenge instead of passing the request to the
# origin; Cloudflare flags those responses with the cf-mitigated: challenge
# header. A challenge says nothing about the deploy, so it is reported as a
# warning and the check passes: the origin check has already verified the
# commit. Any other wrong answer still fails.
#
# Needs only bash and curl.
set -euo pipefail

ATTEMPTS=${CHECK_ATTEMPTS:-20}
DELAY=${CHECK_DELAY:-3}

usage() {
  echo "usage: $0 version <label> <url> <commit> [--public] | up <label> <url> [--public]" >&2
  exit 2
}

command -v curl >/dev/null || { echo "curl is not installed on this runner" >&2; exit 1; }

mode=${1:-}
case "$mode" in
  version) [[ $# -eq 4 || ( $# -eq 5 && $5 == --public ) ]] || usage
    label=$2 url=$3 commit=$4 public=${5:-} ;;
  up) [[ $# -eq 3 || ( $# -eq 4 && $4 == --public ) ]] || usage
    label=$2 url=$3 commit="" public=${4:-} ;;
  *) usage ;;
esac

if [[ $mode == version ]]; then
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "$label: the commit is not a full hash" >&2; exit 2; }
  want="${commit:0:12}"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

last=""
for ((i = 1; i <= ATTEMPTS; i++)); do
  # No --fail: the status and headers of an error answer are what tell a
  # Cloudflare challenge apart from a broken deploy.
  # curl's own error text is not logged: it names the host and port.
  : >"$work/headers"
  rc=0
  code=$(curl -s -m 10 -o "$work/body" -D "$work/headers" -w '%{http_code}' \
    -H 'Cache-Control: no-cache' "$url") || rc=$?

  if [[ $public == --public ]] && grep -qi '^cf-mitigated:[[:space:]]*challenge' "$work/headers"; then
    echo "::warning::$label: Cloudflare answered with a challenge (HTTP $code), so the public path could not be verified automatically. The deploy itself was checked at the origin."
    exit 0
  fi

  if [[ $code == 200 ]]; then
    if [[ $mode == up ]]; then
      echo "$label: OK (HTTP 200)"
      exit 0
    fi
    body=$(head -c 4096 "$work/body")
    if [[ $body == *'"status":"ok"'* && $body == *"\"version\":\"$want\""* ]]; then
      echo "$label: OK, serving $want"
      exit 0
    fi
    last="HTTP 200 but not serving $want: $(head -c 200 "$work/body" | tr -d '\r\n')"
  elif ((rc != 0)); then
    last="no answer (curl exit $rc)"
  else
    last="HTTP $code"
  fi
  echo "$label: attempt $i/$ATTEMPTS, $last"
  ((i < ATTEMPTS)) && sleep "$DELAY"
done

echo "::error::$label: not healthy after $ATTEMPTS attempts ($last)"
exit 1
