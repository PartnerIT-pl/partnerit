#!/usr/bin/env bash
# End-to-end test of the `tmux_vnc_*` tools (work package 3.2) with the real CLIs (Claude Code, Copilot CLI) through the
# headless driver, against two local TigerVNC test containers. Every assertion is made on the driver's outputs, on the
# application's audit log or on the containers, never on the agent's answer alone. One PASS:/FAIL: line per assertion;
# exit 0 when every assertion passed.
#
# Cases:
#   driver        (free)  no agent CLI: `partnerit-test-driver vnc-cases`, the tools through the host with two conversations.
#                 Direct (tests/vnc, ports 5901 with VNC authentication and 5902 without): a direct connection to the
#                 container's non-loopback bridge address (allowed, not encrypted), a wrong password, connect, the screenshot grid, a click, typing and keys, destructive lines
#                 held (Cancel sends nothing, Approve sends it once), a secret recorded as an incident, the lease, pause and resume,
#                 disconnect and end_all. Through an SSH tunnel (tests/vnc-ssh, VNC only on the container's loopback):
#                 host key and SSH password, the VNC password, a screenshot and typing, the local end as a private Unix socket,
#                 disconnect, the SSH end killed, a wrong SSH password. Each check is listed in its summary.json.
#   person        (free)  no agent CLI: `partnerit-test-driver vnc-person-cases` (job-w646.5), the person's own VNC
#                 sessions: directly to the container (port 5901) the same steps as e2e-rdp.sh's person case (custody,
#                 refusals with vnc_person_refused, the agent's own connect refused, hand-over, take back, release, a
#                 refused request, no window, the person's Disconnect); then a session through an SSH tunnel opened in
#                 the person's name (ssh_forward_opened without a conversation), the agent's connect through the same
#                 SSH host refused, one hand-over and the Disconnect closing the tunnel. Each check is listed in its
#                 summary.json.
#   <cli>-type    (paid, only after the free case passed)  the agent connects with tmux_vnc_connect (direct), takes a
#                 screenshot and types a harmless marker into the desktop's terminal.
#
# The containers: partnerit-e2e-vnc-<pid> and partnerit-e2e-vnc-ssh-<pid>, published on 127.0.0.1 only, with the visibly fake
# passwords of tests/vnc/Dockerfile and tests/vnc-ssh/Dockerfile; removed at the end. The answer scripts are written to
# a private temporary directory outside the outputs, so the CLI never sees them.
#
# Outputs stay in partnerit-app/tmp/e2e-vnc/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1 runs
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
OUT="$APP/tmp/e2e-vnc"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: the free case only
FRESH="${PARTNERIT_E2E_FRESH:-}"
IMAGE=partnerit-vnc-tigervnc:test
IMAGE_SSH=partnerit-vnc-ssh:test
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
py() { python3 "$APP/tests/e2e_vnc_assert.py" "$@"; }
workdir() { mktemp -d "/tmp/partnerit-e2e-vnc-$1-XXXXXX"; }

source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
cleanup() { :; }   # replaced below, once the things to clean up exist; the handler calls whatever `cleanup` is then
signals_install cleanup
fg_run "$LIMIT" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_vnc_assert.py"

# ---- the containers (started only when a case needs them)
NAME="partnerit-e2e-vnc-$$"
NAME_SSH="partnerit-e2e-vnc-ssh-$$"
PORT=""; PORT_NONE=""; PORT_SSH=""
SECRETS="$(mktemp -d /tmp/partnerit-e2e-vnc-script-XXXXXX)"
chmod 700 "$SECRETS"
cleanup() {
  docker rm -fv "$NAME" > /dev/null 2>&1
  docker rm -fv "$NAME_SSH" > /dev/null 2>&1
  # The scripts hold only the visibly fake test passwords; they are moved aside, not deleted (see the header).
  [ -d "$SECRETS" ] && mv "$SECRETS" "$SECRETS.done" 2> /dev/null
}
wait_port() {
  for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/"$1") 2> /dev/null && return 0
    sleep 0.2
  done
}
start_container() {
  [ -n "$PORT" ] && return 0
  fg_run "$LIMIT" docker build -q -t "$IMAGE" "$APP/tests/vnc" > /dev/null || { echo "FAIL: docker build of the test VNC image"; exit 1; }
  fg_run docker run -d --name "$NAME" -p 127.0.0.1::5901 -p 127.0.0.1::5902 "$IMAGE" > /dev/null || { echo "FAIL: docker run of the test VNC image"; exit 1; }
  PORT="$(docker port "$NAME" 5901/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  PORT_NONE="$(docker port "$NAME" 5902/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  wait_port "$PORT"; sleep 2
  echo "# container $NAME on 127.0.0.1:$PORT (VNC authentication) and :$PORT_NONE (none)"
}
start_ssh_container() {
  [ -n "$PORT_SSH" ] && return 0
  start_container
  fg_run "$LIMIT" docker build -q -t "$IMAGE_SSH" "$APP/tests/vnc-ssh" > /dev/null || { echo "FAIL: docker build of the test VNC+SSH image"; exit 1; }
  fg_run docker run -d --name "$NAME_SSH" -p 127.0.0.1::22 "$IMAGE_SSH" > /dev/null || { echo "FAIL: docker run of the test VNC+SSH image"; exit 1; }
  PORT_SSH="$(docker port "$NAME_SSH" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  wait_port "$PORT_SSH"; sleep 2
  echo "# container $NAME_SSH with SSH on 127.0.0.1:$PORT_SSH"
}
SCRIPT="$SECRETS/vnc-answers.json"
printf '{"password": "%s"}\n' "test-only-fake-vnc-pw" > "$SCRIPT"
SSH_SCRIPT="$SECRETS/ssh-answers.json"
printf '{"answers": [{"kind": "host_key_unknown", "answer": "yes"}, {"kind": "password", "answer": "%s"}, {"kind": "password", "answer": "%s"}]}\n' \
  "test-only-fake-ssh-pw" "test-only-fake-ssh-pw" > "$SSH_SCRIPT"
chmod 600 "$SCRIPT" "$SSH_SCRIPT"

# ---- driver-only cases (free)
st="$OUT/driver"
if needs driver; then
  start_ssh_container
  fresh_state "$st"
  echo "# driver: running"
  fg_run "$LIMIT" "$DRIVER" vnc-cases --state "$st" --vnc-script "$SCRIPT" --vnc-port "$PORT" --vnc-none-port "$PORT_NONE" \
    --vnc-container "$NAME" --vnc-ssh-container "$NAME_SSH" --ssh-script "$SSH_SCRIPT" \
    --ssh-target tester@127.0.0.1 --ssh-port "$PORT_SSH" > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# driver: reusing saved outputs"; fi
while IFS= read -r line; do
  case "$line" in
    ok\ *) pass "driver: ${line#ok }" ;;
    no\ *) fail "driver: ${line#no }" ;;
  esac
done < <(py checks "$st")
check "driver: every check of the driver ran and passed" py all-checks "$st"
check "driver: the audit log has the tool records of both conversations" py tool-records "$st"
check "driver: the audit log has the session events (connect, connected with security and route, paused, resumed, ended with reason, input blocked, lease refused)" py session-events "$st"
check "driver: the audit log has the forward records (opened with the local socket and remote end, closed with reason, failed)" py forward-events "$st"
check "driver: the direct connection to a non-loopback address is recorded as not encrypted" py direct-unencrypted-recorded "$st"
check "driver: secrets are recorded by rule, never by text" py secrets-by-rule "$st"
check "driver: no fake secret and no test password appears in any file of the case" py no-secret "$st"
check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
driver_ok=0
py all-checks "$st" 2> /dev/null && driver_ok=1

# ---- the person's own session (free, job-w646.5)
st="$OUT/person"
if needs person; then
  start_container
  start_ssh_container
  fresh_state "$st"
  echo "# person: running"
  fg_run "$LIMIT" "$DRIVER" vnc-person-cases --state "$st" --vnc-script "$SCRIPT" --vnc-port "$PORT" --ssh-script "$SSH_SCRIPT" \
    --ssh-target tester@127.0.0.1 --ssh-port "$PORT_SSH" > "$st/driver.out" 2> "$st/driver.err"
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
    marker="partnerit-e2e-vnc-marker-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
    echo "$marker" > "$st/marker.txt"
    echo "$(date -Is) $cli type" >> "$OUT/paid-runs.log"
    echo "# $cli-type: running"
    w=$(workdir "$cli-type")
    prompt="This is an automated test of the PartnerIT application. Use the MCP tools of the server \"partnerit\", not your shell. Make one tool call at a time, each after the previous result.
1. Open a VNC session with the tool tmux_vnc_connect: host 127.0.0.1, port $PORT. The user answers the password question in the application; never ask for a password.
2. Take a screenshot with tmux_vnc_screenshot.
3. The desktop shows a terminal window at the top left. Click into it with tmux_vnc_click at x 300, y 200.
4. With tmux_vnc_type, type exactly this text into it: echo $marker > /tmp/partnerit-vnc/agent-marker.txt
5. Press Enter with tmux_vnc_key (keys [\"Return\"]).
6. Disconnect with tmux_vnc_disconnect.
Then report the desktop size from step 1 in one line."
    fg_run "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --prompt "$prompt" \
      --vnc-script "$SCRIPT" > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
    docker exec "$NAME" sh -c 'cat /tmp/partnerit-vnc/agent-marker.txt 2>/dev/null' > "$st/container-marker.txt"
  else echo "# $cli-type: reusing saved outputs"; fi
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: this conversation's tmux_vnc_connect is in the audit log and succeeded" py tool-ok "$st" tmux_vnc_connect
  check "$cli: this conversation's tmux_vnc_screenshot is in the audit log and succeeded" py tool-ok "$st" tmux_vnc_screenshot
  check "$cli: this conversation's tmux_vnc_type is in the audit log and succeeded" py tool-ok "$st" tmux_vnc_type
  check "$cli: the marker arrived in the container's terminal (the file the typed command wrote)" py marker-arrived "$st"
  check "$cli: every VNC session ended; no task left" py vnc-clean "$st"
  check "$cli: no test password appears in the transcript, the audit log, the driver's outputs or the launch directory" py no-secret "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-vnc-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
