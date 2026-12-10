#!/usr/bin/env bash
# Shared by the end-to-end scripts that keep the outputs of paid agent cases (job-f5w). Sourced, not run.
#
# A saved case (OUT/<case>/) is reused only when it was made by the same build and the same case definition. With
# each case's outputs the script stores stamp.txt: one line per input, "<kind>:<name> <sha256>":
#   bin:<file>  a binary the case runs (the test driver, the core sidecar, the helper bridges, the window)
#   def:<file>  the case's own text: the script itself and the assert files it uses, without comment-only lines
# On reuse the stamp is compared with the current inputs. A mismatch, or a saved case without a stamp (made before
# stamps existed), says why and runs the case again; the old outputs are moved aside by fresh_state, never deleted.
# PARTNERIT_E2E_REUSE=any reuses a stale case anyway, with a WARNING line (for iterating on assertions on purpose).
# PARTNERIT_E2E_FRESH=1 (every case) or a list of case names runs those cases again whatever the stamp says.
# Limits: a def hash covers the whole script and assert file, not one case's block, so an edit to code anywhere in
# them makes every saved case of that script stale; edits to comment-only lines do not. Inputs the script does not
# name (the CLI's own version, for one) are not stamped.
#
# Usage in a script, after OUT, FRESH and the builds are set up:
#   source "$APP/tests/e2e_cache.sh"
#   e2e_cache_init --bin "$DRIVER" "$CORE" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_x_assert.py"
# then `needs <case>` (true: run the case) and `fresh_state <dir>` (moves old outputs aside, writes the stamp).
# E2E_DONE names the file whose presence means "the case finished" (default summary.json).

E2E_STAMP=""

# The hash of a file; for shell and Python files without the lines that only hold a comment.
e2e_hash() {
  case "$1" in
    *.sh|*.py) grep -v '^[[:space:]]*#' "$1" 2> /dev/null | sha256sum | cut -d' ' -f1 ;;
    *) sha256sum "$1" 2> /dev/null | cut -d' ' -f1 ;;
  esac
}

e2e_cache_init() {
  local kind="" f h
  E2E_STAMP=""
  for f in "$@"; do
    case "$f" in
      --bin) kind=bin; continue ;;
      --def) kind=def; continue ;;
    esac
    if [ -e "$f" ]; then h="$(e2e_hash "$f")"; else h=missing; fi
    E2E_STAMP+="$kind:$(basename "$f") $h"$'\n'
  done
}

fresh() { [ "${FRESH:-}" = 1 ] || [[ " ${FRESH:-} " == *" $1 "* ]]; }

# Prints why the saved case in directory $1 is stale; prints nothing when it matches.
e2e_stale_reason() {
  local d="$1" line name why=""
  [ -f "$d/stamp.txt" ] || { echo "it has no stamp.txt (made before the stamps existed)"; return; }
  [ "$(cat "$d/stamp.txt")" = "${E2E_STAMP%$'\n'}" ] && return
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    grep -qxF -- "$line" "$d/stamp.txt" && continue
    name="${line%% *}"
    case "$name" in
      bin:*) why+="the binary ${name#bin:} changed, " ;;
      def:*) why+="the case definition ${name#def:} changed, " ;;
    esac
  done <<< "$E2E_STAMP"
  [ -n "$why" ] || why="the set of stamped inputs changed, "
  echo "${why%, }"
}

# True when the case has to run: nothing saved, forced fresh, or saved outputs that are stale (unless REUSE=any).
needs() {
  local c="$1" d="$OUT/$1" why
  [ -f "$d/${E2E_DONE:-summary.json}" ] || return 0
  fresh "$c" && return 0
  why="$(e2e_stale_reason "$d")"
  [ -z "$why" ] && return 1
  if [ "${PARTNERIT_E2E_REUSE:-}" = any ]; then
    echo "WARNING: $c: reusing STALE saved outputs ($why); PARTNERIT_E2E_REUSE=any is set, so results may not reflect this build"
    return 1
  fi
  echo "# $c: saved outputs are stale ($why); running the case again (old ones moved aside)"
  return 0
}

fresh_state() {
  [ -e "$1" ] && mv "$1" "$1.old-$(date +%s%N)"
  mkdir -p "$1"
  printf '%s' "$E2E_STAMP" > "$1/stamp.txt"
}
