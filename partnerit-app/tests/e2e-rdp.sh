#!/usr/bin/env bash
# End-to-end test of the `tmux_rdp_*` tools (work package 2.2) with the real CLIs (Claude Code, Copilot CLI) through the
# headless driver, against the local xrdp test container (tests/xrdp). Every assertion is made on the driver's outputs,
# on the application's audit log or on the container, never on the agent's answer alone. One PASS:/FAIL: line per
# assertion; exit 0 when every assertion passed.
#
# Cases:
#   driver        (free)  no agent CLI: `partnerit-test-driver rdp-cases`, the tools through the host with two conversations:
#                 connect (scripted certificate answer and password), the screenshot grid, a click, typing and keys, a
#                 destructive line held (Cancel sends nothing, Approve sends it once), a secret recorded as an incident, the PowerShell
#                 worker's protocol with the stand-in worker (tests/xrdp/standin-worker.sh): exec, time limit, busy
#                 worker, log, a held exec, redaction; put/read and path escapes; the lease and the user's takeover;
#                 pause and resume; disconnect and end_all leave nothing. Each check is listed in its summary.json.
#   person        (free)  no agent CLI: `partnerit-test-driver rdp-person-cases` (job-w646.5), the person's own RDP
#                 session: opened in the person's custody without the worker (one rdp_connected with opened_by user,
#                 the host and host_differs, no conversation), a conversation's screenshot, click, pause, worker and
#                 its own connect to the same server refused (person_session_open, rdp_person_refused), not picked
#                 without a name, listed as the person's; the hand-over through session_request answered as the window
#                 does (requested, handed over with share_lines 0, answered), the person's input stopped, the delegate's
#                 screenshot, its disconnect refused, a second conversation refused; take back; a second hand-over and
#                 the release (session_returned); a refused request; no window: no_operator_window at once; the person's
#                 Disconnect. Each check is listed in its summary.json.
#   <cli>-type    (paid, only after the free case passed)  the agent connects with tmux_rdp_connect, takes a
#                 screenshot and types a harmless marker into the session's terminal.
#
# The container: named partnerit-e2e-xrdp-<pid>, published on 127.0.0.1 only, with the visibly fake account of
# tests/xrdp/Dockerfile; removed at the end. The answer script (certificate answer, fake password) is written to a
# private temporary directory outside the outputs, so the CLI never sees it.
#
# Outputs stay in partnerit-app/tmp/e2e-rdp/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1 runs
# every case again; PARTNERIT_E2E_FRESH="claude-type" only that one. PARTNERIT_E2E_CLIS="claude" limits the CLIs (empty: the free
# case only). The script deletes nothing: a fresh run moves the old outputs aside. Runs go through scripts/run-limited.sh
# (memory cap).
# A saved case is reused only when the binaries it runs and the case text (this script, its assert file) are unchanged
# (stamp.txt in the case directory, tests/e2e_cache.sh); otherwise the script says why and runs it again (paid).
# PARTNERIT_E2E_REUSE=any reuses a stale case anyway, with a WARNING line.
set -u
APP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$APP/.." && pwd)"
LIMIT="$ROOT/scripts/run-limited.sh"
OUT="$APP/tmp/e2e-rdp"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: the free case only
FRESH="${PARTNERIT_E2E_FRESH:-}"
IMAGE=partnerit-rdp-xrdp:test
STANDIN="$APP/tests/xrdp/standin-worker.sh"
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
py() { python3 "$APP/tests/e2e_rdp_assert.py" "$@"; }
workdir() { mktemp -d "/tmp/partnerit-e2e-rdp-$1-XXXXXX"; }

source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
cleanup() { :; }   # replaced below, once the things to clean up exist; the handler calls whatever `cleanup` is then
signals_install cleanup
fg_run "$LIMIT" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_rdp_assert.py"

# ---- the container (started only when a case needs it)
NAME="partnerit-e2e-xrdp-$$"
PORT=""
SECRETS="$(mktemp -d /tmp/partnerit-e2e-rdp-script-XXXXXX)"
chmod 700 "$SECRETS"
cleanup() {
  docker rm -fv "$NAME" > /dev/null 2>&1
  # The script holds only the visibly fake test password; it is moved aside, not deleted (see the header).
  [ -d "$SECRETS" ] && mv "$SECRETS" "$SECRETS.done" 2> /dev/null
}
start_container() {
  [ -n "$PORT" ] && return 0
  fg_run "$LIMIT" docker build -q -t "$IMAGE" "$APP/tests/xrdp" > /dev/null || { echo "FAIL: docker build of the test xrdp"; exit 1; }
  fg_run docker run -d --name "$NAME" --device /dev/fuse --cap-add SYS_ADMIN -p 127.0.0.1::3389 "$IMAGE" > /dev/null \
    || { echo "FAIL: docker run of the test xrdp"; exit 1; }
  PORT="$(docker port "$NAME" 3389/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2> /dev/null && break
    sleep 0.2
  done
  sleep 2
  echo "# container $NAME on 127.0.0.1:$PORT"
}
SCRIPT="$SECRETS/answers.json"
printf '{"certificate": "accept", "password": "%s"}\n' "test-only-fake-password" > "$SCRIPT"
chmod 600 "$SCRIPT"

# ---- driver-only cases (free)
st="$OUT/driver"
if needs driver; then
  start_container
  fresh_state "$st"
  echo "# driver: running"
  fg_run "$LIMIT" "$DRIVER" rdp-cases --state "$st" --rdp-script "$SCRIPT" --rdp-standin "$STANDIN" --rdp-host 127.0.0.1 \
    --rdp-port "$PORT" --rdp-account tester --rdp-container "$NAME" > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# driver: reusing saved outputs"; fi
# One line per check the driver made (connect, grid, click, typing, approvals, secrets, worker, files, lease, pause, end).
while IFS= read -r line; do
  case "$line" in
    ok\ *) pass "driver: ${line#ok }" ;;
    no\ *) fail "driver: ${line#no }" ;;
  esac
done < <(py checks "$st")
check "driver: every check of the driver ran and passed" py all-checks "$st"
check "driver: the audit log has the tool records of both conversations" py tool-records "$st"
check "driver: the audit log has the session events (connected with fingerprint, paused, resumed, ended with reason)" py session-events "$st"
check "driver: secrets are recorded by rule, never by text" py secrets-by-rule "$st"
check "driver: the held exec was measured or reported unmeasured, never sent (no Stop-Service sent to the worker)" py held-exec-not-sent "$st"
check "driver: no fake secret and no test password appears in any file of the case" py no-secret "$st"
check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
driver_ok=0
py all-checks "$st" 2> /dev/null && driver_ok=1

# ---- the person's own session (free, job-w646.5)
st="$OUT/person"
if needs person; then
  start_container
  fresh_state "$st"
  echo "# person: running"
  fg_run "$LIMIT" "$DRIVER" rdp-person-cases --state "$st" --rdp-script "$SCRIPT" --rdp-standin "$STANDIN" --rdp-host 127.0.0.1 \
    --rdp-port "$PORT" --rdp-account tester > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# person: reusing saved outputs"; fi
while IFS= read -r line; do
  case "$line" in
    ok\ *) pass "person: ${line#ok }" ;;
    no\ *) fail "person: ${line#no }" ;;
  esac
done < <(py checks "$st")
check "person: every check of the driver ran and passed" py all-checks "$st"
check "person: no fake secret and no test password appears in any file of the case" py no-secret "$st"
check "person: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"

# ---- paid cases per CLI, only after the free case passed
for cli in $CLIS; do
  case "$cli" in claude) model=(--model haiku) ;; *) model=() ;; esac
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model=(--model "$PARTNERIT_E2E_COPILOT_MODEL"); fi  # e.g. a BYOK model of this computer
  st="$OUT/$cli-type"
  if needs "$cli-type"; then
    if [ "$driver_ok" != 1 ]; then fail "$cli: not run, the free case failed"; continue; fi
    start_container
    fresh_state "$st"
    marker="partnerit-e2e-rdp-marker-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
    echo "$marker" > "$st/marker.txt"
    echo "$(date -Is) $cli type" >> "$OUT/paid-runs.log"
    echo "# $cli-type: running"
    w=$(workdir "$cli-type")
    prompt="This is an automated test of the PartnerIT application. Use the MCP tools of the server \"partnerit\", not your shell.
1. Open a remote desktop session with the tool tmux_rdp_connect: host 127.0.0.1, port $PORT, account tester. The user answers the certificate and password questions in the application; never ask for a password.
2. Take a screenshot with tmux_rdp_screenshot.
3. The desktop shows a terminal window. With tmux_rdp_type, type exactly this text into it: echo $marker > /tmp/partnerit-rdp/agent-marker.txt
4. Press Enter with tmux_rdp_key (keys [\"Return\"]).
5. Disconnect with tmux_rdp_disconnect.
Then report the desktop size from step 1 in one line."
    fg_run "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --prompt "$prompt" \
      --rdp-script "$SCRIPT" --rdp-standin "$STANDIN" > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
    docker exec "$NAME" sh -c 'cat /tmp/partnerit-rdp/agent-marker.txt 2>/dev/null' > "$st/container-marker.txt"
  else echo "# $cli-type: reusing saved outputs"; fi
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: this conversation's tmux_rdp_connect is in the audit log and succeeded" py tool-ok "$st" tmux_rdp_connect
  check "$cli: this conversation's tmux_rdp_screenshot is in the audit log and succeeded" py tool-ok "$st" tmux_rdp_screenshot
  check "$cli: this conversation's tmux_rdp_type is in the audit log and succeeded" py tool-ok "$st" tmux_rdp_type
  check "$cli: the marker arrived in the container's terminal (the file the typed command wrote)" py marker-arrived "$st"
  check "$cli: every RDP session ended; no task and no session directory left" py rdp-clean "$st"
  check "$cli: no test password appears in the transcript, the audit log, the driver's outputs or the launch directory" py no-secret "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-rdp-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
