#!/usr/bin/env bash
# End-to-end test of the restart after a change of the work mode: a release build of the window with the `ui-selftest`
# feature, no server, no container, no page logic. The window opens on the desktop for a few seconds per direction.
#
# `PARTNERIT_SELFTEST_MODE_RESTART=<target mode>` makes the process change its own mode once after start-up, through the path
# of the command `work_mode_set` (`Controller::set_work_mode`) with the real `app.restart()` (src-tauri/src/selftest.rs).
# The first process exits for the restart without a report; the process that replaces it prints a report from Rust (its
# pid, the pid it replaced, `screen` and `work_mode` of its snapshot) and exits. The script reads that report from the
# stdout file both processes share, so it does not rely on `wait` for the first pid.
#
# Directions:
#   forward  standalone -> server: the second process shows the login screen, settings.json holds the new mode, the audit
#            log of the standalone mode holds one `work_mode_changed` record (from standalone to server) whose chain
#            verifies with the Node verifier of crates/audit; the first process had a core running and left nothing, and
#            wrote nothing recorded outside <data>/standalone/.
#   reverse  server (login screen) -> standalone: the second process opens the workspace; no audit record (nobody is
#            logged in, so the device of the log is not known).
#
# Everything is in a private temporary directory per direction (configuration, data, TMPDIR with the private directory of
# the bundled core), removed at the end. Prints one PASS:/FAIL: line per assertion; exits 0 only when all pass.
# Environment: PARTNERIT_SELFTEST_TARGET (cargo target directory of the release build, default ~/.cache/partnerit-selftest-target, the
# one of e2e-window.sh), PARTNERIT_E2E_SKIP_BUILD=1 to reuse the build.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
source "$APP/tests/e2e_sidecars.sh"
source "$APP/tests/e2e_nested.sh"   # PARTNERIT_E2E_NESTED=1: the windows open on a private X display
e2e_require_bd
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")
TARGET=${PARTNERIT_SELFTEST_TARGET:-$HOME/.cache/partnerit-selftest-target}
BIN="$TARGET/release/partnerit-app"
VERIFIER="$APP/crates/audit/tests/verify_chain.mjs"
FAILS=0
PIDS=()
DIRS=()
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILS=$((FAILS+1)); }
check() { if "${@:2}"; then pass "$1"; else fail "$1"; fi; }
cleanup() {
  # Only processes this script started, by pid; the second process normally ended long before.
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -0 "$p" 2>/dev/null && kill "$p" 2>/dev/null; done
  for d in "${DIRS[@]:-}"; do [ -n "$d" ] && rm -rf "$d"; done
  e2e_nested_stop
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "${PARTNERIT_E2E_SKIP_BUILD:-0}" != 1 ]; then
  echo "# building the page"
  [ -d "$APP/ui/node_modules" ] || { echo "FAIL: $APP/ui/node_modules is missing: run 'npm ci' there (or, in a git worktree, link node_modules from the main checkout)"; exit 1; }
  (cd "$APP/ui" && "${LIM[@]}" npm run build >"${TMPDIR:-/tmp}/partnerit-mode-ui.$$.log" 2>&1) || { echo "FAIL: the page did not build"; tail -20 "${TMPDIR:-/tmp}/partnerit-mode-ui.$$.log"; exit 1; }
  echo "# building the terminal core (sidecars/build-core.sh)"
  "${LIM[@]}" "$APP/sidecars/build-core.sh" >"${TMPDIR:-/tmp}/partnerit-mode-core.$$.log" 2>&1 || { echo "FAIL: the terminal core did not build"; tail -30 "${TMPDIR:-/tmp}/partnerit-mode-core.$$.log"; exit 1; }
  rm -f "${TMPDIR:-/tmp}/partnerit-mode-core.$$.log"
  echo "# building the window (release, feature ui-selftest, target $TARGET)"
  (cd "$APP" && CARGO_TARGET_DIR="$TARGET" "${LIM[@]}" -m 6G cargo build --release -p partnerit-app --features ui-selftest >"${TMPDIR:-/tmp}/partnerit-mode-cargo.$$.log" 2>&1) \
    || { echo "FAIL: the window did not build"; tail -30 "${TMPDIR:-/tmp}/partnerit-mode-cargo.$$.log"; exit 1; }
  rm -f "${TMPDIR:-/tmp}/partnerit-mode-ui.$$.log" "${TMPDIR:-/tmp}/partnerit-mode-cargo.$$.log"
fi
[ -x "$BIN" ] || { echo "FAIL: $BIN does not exist"; exit 1; }
e2e_nested_start
command -v node >/dev/null && command -v python3 >/dev/null || { echo "FAIL: node and python3 are needed"; exit 1; }

gone() { ! kill -0 "$1" 2>/dev/null; }
nothing_of_the_run_runs() { ! pgrep -f -- "$D/t" >/dev/null; }
no_record_in_data() { ! grep -rqa work_mode_changed "$D/data"; }

# json <file> <python expression over the parsed object d>: prints the value.
json() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null; }

# run_direction <name> <start mode> <target mode>: sets D (directory), FIRST (mode-first.json) and SECOND (the report).
run_direction() {
  local name=$1 from=$2 to=$3
  D=$(mktemp -d /tmp/partnerit-m.XXXXXX)
  DIRS+=("$D")
  mkdir -p "$D/config" "$D/data" "$D/t"
  printf '{"work_mode":"%s"}\n' "$from" >"$D/config/settings.json"
  echo "# direction $name: $from -> $to (directory $D)"
  # Neither the address nor the mode may come from the environment of the caller.
  env -u PARTNERIT_SERVER_URL -u PARTNERIT_WORK_MODE TMPDIR="$D/t" PARTNERIT_SIDECAR_DIR="$APP/sidecars/bin" \
    PARTNERIT_UI_SELFTEST=1 PARTNERIT_SELFTEST_DIR="$D" PARTNERIT_SELFTEST_BROWSER=/bin/true PARTNERIT_SELFTEST_MODE_RESTART="$to" \
    "${LIM[@]}" "$BIN" >"$D/out" 2>"$D/err" &
  local first_pid=$!
  PIDS+=("$first_pid")
  SECOND=""
  # The first process exits for the restart; the report is the line of the process that replaced it.
  for _ in $(seq 1 450); do
    SECOND=$(grep -a '"mode_restart":"second"' "$D/out" 2>/dev/null | tail -1)
    [ -n "$SECOND" ] && break
    sleep 0.2
  done
  if [ -z "$SECOND" ]; then
    fail "$name: the second process reported within 90 seconds"
    echo "--- stdout"; tail -5 "$D/out"; echo "--- stderr"; tail -15 "$D/err"
    return 1
  fi
  printf '%s\n' "$SECOND" >"$D/second.json"
  SECOND="$D/second.json"
  FIRST="$D/mode-first.json"
  local pid2
  pid2=$(json "$SECOND" 'd["pid"]')
  PIDS+=("$pid2")
  for _ in $(seq 1 150); do kill -0 "$pid2" 2>/dev/null || break; sleep 0.2; done
  return 0
}

# Assertions common to both directions.
common_checks() {
  local name=$1 from=$2 to=$3 screen=$4
  local pid1 pid2 replaced
  pid1=$(json "$FIRST" 'd["pid"]'); pid2=$(json "$SECOND" 'd["pid"]'); replaced=$(json "$SECOND" 'd["replaced_pid"]')
  check "$name: the first process was in the $from mode" test "$(json "$FIRST" 'd["work_mode"]["value"]')" = "$from"
  check "$name: the second process is a different process that says it replaced the first ($pid1 -> $pid2)" \
    test -n "$pid1" -a -n "$pid2" -a "$pid1" != "$pid2" -a "$replaced" = "$pid1"
  check "$name: the first process is gone" gone "$pid1"
  check "$name: the second process is gone after its report" gone "$pid2"
  check "$name: the second process reports screen $screen" test "$(json "$SECOND" 'd["screen"]')" = "$screen"
  check "$name: the second process reports work_mode $to from the file" \
    test "$(json "$SECOND" 'd["work_mode"]["value"] + "/" + d["work_mode"]["source"] + "/" + str(d["work_mode"]["editable"])')" = "$to/file/True"
  check "$name: settings.json holds work_mode $to" test "$(json "$D/config/settings.json" 'd["work_mode"]')" = "$to"
  check "$name: the second process ended cleanly (report ok, no core process, no socket, no ssh)" \
    test "$(json "$SECOND" 'd["ok"] and d["cleanup"]["core_processes"] == 0 and not d["cleanup"]["socket_present"]')" = "True"
  check "$name: no process of this run is left" nothing_of_the_run_runs
  check "$name: no socket of the private core directory is left" test -z "$(find "$D/t" -type s 2>/dev/null)"
  check "$name: the first process wrote nothing to the configuration directory besides settings.json" \
    test "$(json "$FIRST" 'd["config_entries"]')" = "['settings.json']"
}

# ---- forward: standalone -> server
if run_direction forward standalone server; then
  common_checks forward standalone server login
  check "forward: the first process had a core running before the restart (it ended with the first process)" test "$(json "$FIRST" 'd["core_processes"] > 0')" = "True"
  check "forward: the second process had no core running and no socket at its report" \
    test "$(json "$SECOND" 'd["core_at_report"]["processes"] == 0 and not d["core_at_report"]["socket_present"]')" = "True"
  check "forward: the first process had recorded nothing outside <data>/standalone/" test "$(json "$FIRST" 'd["data_entries"]')" = "['standalone']"
  LOG="$D/data/standalone/audit/device-standalone.jsonl"
  check "forward: the audit log of the standalone mode exists" test -f "$LOG"
  check "forward: it holds one work_mode_changed record, from standalone to server" python3 - "$LOG" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
hits = [r for r in recs if r.get("kind") == "work_mode_changed"]
sys.exit(0 if len(hits) == 1 and hits[0]["data"] == {"from": "standalone", "to": "server"} else 1)
PY
  if [ -f "$LOG" ] && node "$VERIFIER" "$LOG" | grep -q '^OK'; then pass "forward: the chain of that log verifies (Node verifier of crates/audit)"; else fail "forward: the chain of that log does not verify"; fi
fi

# ---- reverse: server (login screen) -> standalone
if run_direction reverse server standalone; then
  common_checks reverse server standalone workspace
  check "reverse: no work_mode_changed record anywhere (nobody was logged in)" no_record_in_data
fi

echo "# $FAILS failure(s)"
[ "$FAILS" = 0 ]
