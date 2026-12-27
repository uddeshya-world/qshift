#!/usr/bin/env bash
# Entry script for the qshift audit-2027 composite action.
# Inputs arrive as environment variables set by action.yml:
#   INPUT_DOMAINS_FILE, INPUT_FAIL_ON, INPUT_HTML_OUT, QSHIFT_IMAGE
# Tests set QSHIFT_CMD to a fake qshift so no Docker is needed.
set -euo pipefail

PROBE_TMP=".qshift-probe.$$.json"
MD_TMP=".qshift-summary.$$.md"

fail() {
  echo "::error::$*"
  exit 1
}

# Runs qshift. This is the only place that knows how it is started.
run_qshift() {
  if [ -n "${QSHIFT_CMD:-}" ]; then
    # shellcheck disable=SC2086 # QSHIFT_CMD is a test hook; word splitting is intended.
    $QSHIFT_CMD "$@"
    return
  fi
  docker run --rm \
    -v "$PWD:/work" -w /work \
    --user "$(id -u):$(id -g)" \
    "${QSHIFT_IMAGE:?QSHIFT_IMAGE is not set}" "$@"
}

# A safe path is relative, has no empty or ".." segment, and no control characters.
check_rel_path() {
  local name=$1 value=$2
  [ -n "$value" ] || fail "$name must not be empty"
  case "$value" in
    /*) fail "$name must be a relative path inside the workspace: $value" ;;
    *[[:cntrl:]]*) fail "$name contains control characters" ;;
  esac
  case "/$value/" in
    */../* | *//*) fail "$name must not contain '..' or empty segments: $value" ;;
  esac
}

DOMAINS_FILE=${INPUT_DOMAINS_FILE:-}
FAIL_ON=${INPUT_FAIL_ON:-fail}
HTML_OUT=${INPUT_HTML_OUT:-qshift-scorecard.html}

case "$FAIL_ON" in
  fail | warn | none) ;;
  *) fail "fail-on must be one of fail, warn, none (got: $FAIL_ON)" ;;
esac
check_rel_path domains-file "$DOMAINS_FILE"
check_rel_path html-out "$HTML_OUT"

command -v jq >/dev/null 2>&1 || fail "jq is required on the runner but was not found"

cd "${GITHUB_WORKSPACE:-$PWD}"
[ -f "$DOMAINS_FILE" ] || fail "domains-file not found in workspace: $DOMAINS_FILE"
mkdir -p "$(dirname "$HTML_OUT")"

trap 'rm -f "$PROBE_TMP" "$MD_TMP"' EXIT

set +e
run_qshift audit-2027 --domains "$DOMAINS_FILE" -o "$HTML_OUT" \
  --json "$PROBE_TMP" --md "$MD_TMP" -q
QSHIFT_RC=$?
set -e

if [ ! -s "$PROBE_TMP" ]; then
  fail "qshift wrote no probe results (exit code $QSHIFT_RC)"
fi
case "$QSHIFT_RC" in
  0 | 1 | 2) ;;
  *) fail "qshift failed with exit code $QSHIFT_RC" ;;
esac

COUNT_LINE=$(jq -r '.summary | [.mar2027Fail, .mar2027Warn, .mar2027Pass, .mar2027Unknown, .errors] | map(. // 0) | @tsv' "$PROBE_TMP") ||
  fail "could not read summary from probe results"
read -r FAIL WARN PASS UNKNOWN ERRORS <<<"$COUNT_LINE"
for n in "$FAIL" "$WARN" "$PASS" "$UNKNOWN" "$ERRORS"; do
  case "$n" in '' | *[!0-9]*) fail "probe summary has a non-numeric count" ;; esac
done

if [ "$QSHIFT_RC" -eq 1 ]; then
  echo "::warning::qshift could not probe $ERRORS target(s); results for the rest are included"
fi

COUNTS=$(jq -cn --argjson f "$FAIL" --argjson w "$WARN" --argjson p "$PASS" \
  --argjson u "$UNKNOWN" --argjson e "$ERRORS" \
  '{fail:$f,warn:$w,pass:$p,unknown:$u,errors:$e}')

if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -s "$MD_TMP" ]; then
  cat "$MD_TMP" >>"$GITHUB_STEP_SUMMARY"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  # Both values are single-line, so name=value is safe.
  {
    echo "scorecard-path=$HTML_OUT"
    echo "verdict-counts=$COUNTS"
  } >>"$GITHUB_OUTPUT"
fi

case "$FAIL_ON" in
  fail) BAD=$FAIL ;;
  warn) BAD=$((FAIL + WARN)) ;;
  none) BAD=0 ;;
esac
if [ "$BAD" -gt 0 ]; then
  fail "fail-on=$FAIL_ON: $FAIL endpoint(s) FAIL and $WARN endpoint(s) WARN against the 2027 P-256 CA cutoff"
fi
echo "qshift audit-2027: fail=$FAIL warn=$WARN pass=$PASS unknown=$UNKNOWN errors=$ERRORS"
