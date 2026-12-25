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
# Each window links a core of its own: its directories are under the run's directory (`<dir>/core`, the data in
# `<dir>/data`), and the window of a self-test stops it at its end.
#
# Directions:
#   forward  standalone -> server: the first window sends the change to its core, which records `work_mode_changed` in
#            the audit log of the standalone mode, ends what it runs and stops; the second process shows the login
#            screen (no server address, so it starts no core), settings.json holds the new mode, the record (from
#            standalone to server) is there once and its chain verifies with the Node verifier of crates/audit; the first
#            process had a core running and nothing recorded outside <data>/standalone/ (the files directly in <data>
#            are the core's own).
#   reverse  server (login screen, no core) -> standalone: the second process starts its core and opens the workspace;
#            no audit record (no core ran in the server mode).
#
# Everything is in a private temporary directory per direction (configuration, the core's directories, data, TMPDIR),
# removed at the end. Prints one PASS:/FAIL: line per assertion; exits 0 only when all pass.
# Environment: PARTNERIT_SELFTEST_TARGET (cargo target directory of the release build, default partnerit-app/target/selftest of this checkout, the
# one of e2e-window.sh), PARTNERIT_E2E_SKIP_BUILD=1 to reuse the build.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
source "$APP/tests/e2e_sidecars.sh"
source "$APP/tests/e2e_nested.sh"   # PARTNERIT_E2E_NESTED=1: the windows open on a private X display
e2e_require_bd
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")
# In the checkout: a target shared by worktrees served one checkout the crates of another (job-rchh).
TARGET=${PARTNERIT_SELFTEST_TARGET:-$APP/target/selftest}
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
  # A core a failed run left (the windows stop theirs).
  for d in "${DIRS[@]:-}"; do [ -n "$d" ] && [ -e "$d/core/s/core.lock" ] && "$TARGET/release/partnerit-core" stop --state-dir "$d/core/s" >/dev/null 2>&1; done
  for d in "${DIRS[@]:-}"; do [ -n "$d" ] && rm -rf "$d"; done
  e2e_nested_stop
}
source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
signals_install cleanup

if [ "${PARTNERIT_E2E_SKIP_BUILD:-0}" != 1 ]; then
  echo "# building the page"
  [ -d "$APP/ui/node_modules" ] || { echo "FAIL: $APP/ui/node_modules is missing: run 'npm ci' there (or, in a git worktree, link node_modules from the main checkout)"; exit 1; }
  fg_run in_dir "$APP/ui" "${LIM[@]}" npm run build >"${TMPDIR:-/tmp}/partnerit-mode-ui.$$.log" 2>&1 || { echo "FAIL: the page did not build"; tail -20 "${TMPDIR:-/tmp}/partnerit-mode-ui.$$.log"; exit 1; }
  echo "# building the terminal core (sidecars/build-core.sh)"
  fg_run "${LIM[@]}" -m 6G "$APP/sidecars/build-core.sh" >"${TMPDIR:-/tmp}/partnerit-mode-core.$$.log" 2>&1 || { echo "FAIL: the terminal core did not build"; tail -30 "${TMPDIR:-/tmp}/partnerit-mode-core.$$.log"; exit 1; }
  rm -f "${TMPDIR:-/tmp}/partnerit-mode-core.$$.log"
  echo "# building the window (release, feature ui-selftest, target $TARGET)"
  fg_run in_dir "$APP" env CARGO_TARGET_DIR="$TARGET" "${LIM[@]}" -m 6G cargo build --release -p partnerit-app --features ui-selftest >"${TMPDIR:-/tmp}/partnerit-mode-cargo.$$.log" 2>&1 \
    || { echo "FAIL: the window did not build"; tail -30 "${TMPDIR:-/tmp}/partnerit-mode-cargo.$$.log"; exit 1; }
  rm -f "${TMPDIR:-/tmp}/partnerit-mode-ui.$$.log" "${TMPDIR:-/tmp}/partnerit-mode-cargo.$$.log"
fi
[ -x "$BIN" ] || { echo "FAIL: $BIN does not exist"; exit 1; }
e2e_nested_start
command -v node >/dev/null && command -v python3 >/dev/null || { echo "FAIL: node and python3 are needed"; exit 1; }

gone() { ! kill -0 "$1" 2>/dev/null; }
nothing_of_the_run_runs() { ! pgrep -f -- "$D/" >/dev/null; }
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
    PARTNERIT_UI_SELFTEST=1 PARTNERIT_SELFTEST_DIR="$D" PARTNERIT_SELFTEST_MODE_RESTART="$to" \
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
  check "$name: the second process ended cleanly (report ok, its core stopped, no socket)" \
    test "$(json "$SECOND" 'd["ok"] and d["cleanup"]["core_processes"] == 0 and not d["cleanup"]["socket_present"]')" = "True"
  check "$name: no process of this run is left" nothing_of_the_run_runs
  check "$name: no socket of the run's core is left" test -z "$(find "$D/core" "$D/t" -type s 2>/dev/null)"
  check "$name: the first process wrote nothing to the configuration directory besides settings.json" \
    test "$(json "$FIRST" 'd["config_entries"]')" = "['settings.json']"
}

# ---- forward: standalone -> server
if run_direction forward standalone server; then
  common_checks forward standalone server login
  check "forward: the first process had a core running before the change (the core stopped on the change)" test "$(json "$FIRST" 'd["core_processes"] > 0')" = "True"
  check "forward: the second process had no core running and no socket at its report" \
    test "$(json "$SECOND" 'd["core_at_report"]["processes"] == 0 and not d["core_at_report"]["socket_present"]')" = "True"
  # The files directly in <data> are the core's own (its instance, the authorised windows, the key changes, their locks).
  # `test-ssh-home` is made only by a core with the test driver, the build of this test.
  check "forward: the first process had recorded nothing outside <data>/standalone/" test "$(json "$FIRST" '[e for e in d["data_entries"] if not e.startswith(("instance", "authorized_windows", "window_key_changes")) and e != "test-ssh-home"]')" = "['standalone']"
  LOG="$D/data/standalone/audit/device-standalone.jsonl"
  check "forward: the audit log of the standalone mode exists" test -f "$LOG"
  check "forward: it holds one work_mode_changed record, from standalone to server, naming the core" python3 - "$LOG" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
hits = [r for r in recs if r.get("kind") == "work_mode_changed"]
sys.exit(0 if len(hits) == 1 and {k: hits[0]["data"].get(k) for k in ("from", "to")} == {"from": "standalone", "to": "server"} and "core" in hits[0]["data"].get("context", {}) else 1)
PY
  if [ -f "$LOG" ] && node "$VERIFIER" "$LOG" | grep -q '^OK'; then pass "forward: the chain of that log verifies (Node verifier of crates/audit)"; else fail "forward: the chain of that log does not verify"; fi
fi

# ---- reverse: server (login screen) -> standalone
if run_direction reverse server standalone; then
  common_checks reverse server standalone workspace
  check "reverse: no work_mode_changed record anywhere (no core ran in the server mode)" no_record_in_data
fi

echo "# $FAILS failure(s)"
[ "$FAILS" = 0 ]
