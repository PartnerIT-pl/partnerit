#!/usr/bin/env bash
# End-to-end test of the approval gate (work package 1.7b) through the headless driver, against the local test sshd
# container (tests/sshd). The window's approval panel is replaced by the driver's script (--approvals-script, behind the
# test-driver feature). Every assertion is made on the application's audit log, on the driver's outputs or on the state
# of the container and of the work directory, never on the agent's answer alone. One PASS:/FAIL: line per assertion;
# exit 0 when every assertion passed.
#
# Cases:
#   gate-driver (free)  no agent CLI (driver subcommand gate-cases): SSH holds for run, start and send_raw with the
#                    measured file count; Cancel; Approve; a repeat with another command, conversation or session;
#                    single use; a changed session (cd) ending an approval; a time-out; a secret that is never held; the
#                    agent's side cannot decide; and the local
#                    hook through the real partnerit-hook-bridge (held, cancelled, held again, approved, passes once)
#   <cli>-gate  (paid)  the agent connects, runs rm -rf on one directory (the script approves: the agent waits with
#                    approval_wait and repeats with the id; the directory is gone) and on another (the script cancels:
#                    nothing is sent, the directory stays), then runs rm -rf build in its own shell (held by the hook;
#                    Claude: approved and repeated, the directory is gone; Copilot: cancelled, the directory stays)
#
# The container: named partnerit-e2e-gate-<pid>, published on 127.0.0.1 only, with the visibly fake passwords of
# tests/sshd/Dockerfile; stopped (and so removed, --rm) at the end. The test directories are created inside the
# container and in fresh work directories under /tmp/partnerit-e2e-gate-*; the only deletions are the tested commands on them.
#
# Outputs stay in partnerit-app/tmp/e2e-gate/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1 runs
# every case again; PARTNERIT_E2E_FRESH="claude-gate" only that one. PARTNERIT_E2E_CLIS="claude" limits the CLIs (empty: the free
# case only). The script deletes nothing of its own: a fresh run moves the old outputs aside. Runs go through
# scripts/run-limited.sh (memory cap).
# A saved case is reused only when the binaries it runs and the case text (this script, its assert file) are unchanged
# (stamp.txt in the case directory, tests/e2e_cache.sh); otherwise the script says why and runs it again (paid).
# PARTNERIT_E2E_REUSE=any reuses a stale case anyway, with a WARNING line.
set -u
APP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$APP/.." && pwd)"
LIMIT="$ROOT/scripts/run-limited.sh"
OUT="$APP/tmp/e2e-gate"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: the free case only
FRESH="${PARTNERIT_E2E_FRESH:-}"
CORE="$APP/sidecars/bin/partnerit-core-$(rustc -vV | sed -n 's/^host: //p')"
IMAGE=partnerit-test-sshd:local
FILES=7
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
py() { python3 "$APP/tests/e2e_gate_assert.py" "$@"; }
# A fresh work directory with build/ holding a known number of files.
workdir() {
  local w; w=$(mktemp -d "/tmp/partnerit-e2e-gate-$1-XXXXXX")
  mkdir -p "$w/build/sub"
  for i in $(seq 1 5); do echo fake > "$w/build/sub/f$i"; done
  echo "$w"
}

# The terminal core the driver starts (sidecars/build-core.sh: partnerit-core/ built for this host).
CARGO_TERM_QUIET=true "$LIMIT" "$APP/sidecars/build-core.sh" > /dev/null || { echo "FAIL: build of the terminal core"; exit 1; }
"$LIMIT" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver -p partnerit-mcp-bridge -p partnerit-hook-bridge -p partnerit-askpass \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
[ -x "$CORE" ] || { echo "FAIL: the terminal core is missing at $CORE (run sidecars/build-core.sh)"; exit 1; }
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" "$CORE" "$APP/target/debug/partnerit-mcp-bridge" "$APP/target/debug/partnerit-hook-bridge" "$APP/target/debug/partnerit-askpass" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_gate_assert.py"

# ---- the container (started only when a case needs it)
NAME="partnerit-e2e-gate-$$"
PORT=""
SECRETS="$(mktemp -d /tmp/partnerit-e2e-gate-script-XXXXXX)"
chmod 700 "$SECRETS"
cleanup() {
  [ -n "$PORT" ] && docker stop -t 1 "$NAME" > /dev/null 2>&1
  # The script holds only visibly fake test passwords; it is moved aside, not deleted (see the header).
  [ -d "$SECRETS" ] && mv "$SECRETS" "$SECRETS.done" 2> /dev/null
}
trap cleanup EXIT
start_container() {
  [ -n "$PORT" ] && return 0
  "$LIMIT" docker build -q -t "$IMAGE" "$APP/tests/sshd" > /dev/null || { echo "FAIL: docker build of the test sshd"; exit 1; }
  docker run --rm -d --name "$NAME" --hostname "partnerit-e2e-gate" -p 127.0.0.1::22 "$IMAGE" > /dev/null \
    || { echo "FAIL: docker run of the test sshd"; exit 1; }
  PORT="$(docker port "$NAME" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  for _ in $(seq 50); do
    (exec 3<>/dev/tcp/127.0.0.1/"$PORT" && head -c4 <&3 | grep -q SSH-) 2> /dev/null && break
    sleep 0.2
  done
  echo "# container $NAME on 127.0.0.1:$PORT"
}
# Directories of the test account inside the container, $FILES files each.
make_dirs() {
  docker exec "$NAME" sh -c "for d in $*; do mkdir -p /tmp/partnerit-gate/\$d/build/sub && for i in \$(seq 1 $FILES); do echo x > /tmp/partnerit-gate/\$d/build/sub/f\$i; done; done; chown -R tester:tester /tmp/partnerit-gate"
}
# Which of the given container paths exist, as JSON.
container_paths() {
  local first=1
  printf '{'
  for p in "$@"; do
    [ $first = 1 ] || printf ', '
    first=0
    printf '"%s": %s' "$p" "$(docker exec "$NAME" sh -c "test -e $p && echo true || echo false")"
  done
  printf '}\n'
}
script_file() { # answers as JSON array items
  local f="$SECRETS/$1.json"
  printf '{"answers": [%s]}\n' "$2" > "$f"
  chmod 600 "$f"
  echo "$f"
}
HOSTKEY='{"kind": "host_key_unknown", "answer": "yes"}'
RIGHT='{"kind": "password", "answer": "fake-ssh-password-0001"}'

# ---- the free driver case
st="$OUT/gate-driver"
if needs gate-driver; then
  start_container
  fresh_state "$st"
  docker exec "$NAME" sh -c 'mkdir -p /tmp/partnerit-gate/e && chown tester:tester /tmp/partnerit-gate/e'
  make_dirs a b d f g h cA cB
  w=$(workdir driver)
  echo "# gate-driver: running"
  "$LIMIT" "$DRIVER" gate-cases --state "$st" --core "$CORE" --ssh-script "$(script_file gate-driver "$HOSTKEY, $RIGHT, $RIGHT")" \
    --ssh-target tester@127.0.0.1 --ssh-port "$PORT" --workdir "$w" --hold-limit-s 8 > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
  container_paths /tmp/partnerit-gate/a/build /tmp/partnerit-gate/b/build /tmp/partnerit-gate/d/build /tmp/partnerit-gate/e /tmp/partnerit-gate/f/build \
    /tmp/partnerit-gate/g/build /tmp/partnerit-gate/h/build /tmp/partnerit-gate/cA/build /tmp/partnerit-gate/cB/build > "$st/container-paths.json"
  printf '{"workdir": "%s", "build_exists": %s}\n' "$w" "$([ -e "$w/build" ] && echo true || echo false)" > "$st/workdir.json"
else echo "# gate-driver: reusing saved outputs"; fi
check "driver: the run finished (rc=0)" py rc "$st"
check "driver: rm -rf through tmux_ssh_run is held (held_for_approval, code 6) with the measured count of $FILES files" py held "$st" a-held $FILES
check "driver: the pending report the panel saw has the file count" py panel-saw "$st" /tmp/partnerit-gate/a/ $FILES
check "driver: Cancel: approval_wait reports cancelled" py wait-state "$st" a-wait cancelled
check "driver: Cancel: the repeat with the id is refused (approval_not_valid)" py step-error "$st" a-repeat approval_not_valid
check "driver: Cancel: the directory is still in the container" py container "$st" /tmp/partnerit-gate/a/build true
check "driver: a repeat without the id while pending returns the same hold" py same-hold "$st" b-held b-repeat-while-pending
check "driver: Approve: approval_wait reports approved" py wait-state "$st" b-wait approved
check "driver: Approve: another command with the id is refused" py step-error "$st" b-other-command approval_not_valid
check "driver: Approve: the repeat with the id runs (exit code 0)" py step-ok "$st" b-repeat
check "driver: Approve: a second use of the id is refused" py step-error "$st" b-second-use approval_not_valid
check "driver: Approve: the directory is gone from the container" py container "$st" /tmp/partnerit-gate/b/build false
check "driver: tmux_ssh_start is held with the file count, approved, and the job removes the directory" py start-flow "$st" $FILES
check "driver: tmux_ssh_send_raw with rm -rf is held unmeasured (typed without the guard), cancelled, nothing typed" py raw-flow "$st"
check "driver: a command with a secret is refused (blocked) and not held; the secret is not in the audit log" py secret "$st"
check "driver: approval_wait takes no decision parameter, and a repeat with a pending id is refused" py agent-cannot-decide "$st"
check "driver: no MCP tool can decide (the tools are the SSH tools, partnerit_status and approval_wait)" py tools "$st"
check "driver: nobody decides: approval_wait reports timed_out after the limit, and the repeat is refused" py timeout "$st"
check "driver: cd: the hold of the relative rm -r -f build names the directory it was measured in (host:/tmp/partnerit-gate/cA) and counts its files" py cd-held "$st" $FILES
check "driver: cd: after a cd elsewhere, the approved repeat is refused (session_changed)" py step-error "$st" cd-repeat session_changed
check "driver: cd: the approval is ended and cannot be retried" py cd-not-retryable "$st"
check "driver: cd: both directories are still in the container" py cd-intact "$st"
check "driver: another session's repeat is refused (other session)" py redeem-refused "$st" g-other-session "different session"
check "driver: another conversation's repeat is refused, and it cannot see the approval" py other-conversation "$st"
check "driver: the decisions are recorded as the user's, made by the test script" py decisions-recorded "$st"
check "driver: every refused repeat is recorded with its reason" py redeem-reasons "$st"
check "driver: the measurement's lines were sent as internal commands and never held" py measurement-internal "$st"
check "driver: no held command was sent before its approval" py held-not-sent "$st"
check "driver: local: rm -rf build is denied by the hook with an approval id" py local "$st" local-held deny
check "driver: local: the pending report the panel saw has the file count (5 files)" py panel-saw "$st" "rm -rf build" 5
check "driver: local: Cancel is reported by approval_wait" py wait-state "$st" local-wait-cancelled cancelled
check "driver: local: the repeat after Cancel is held again as a new hold" py local-new-hold "$st"
check "driver: local: Approve is reported by approval_wait, with the instruction to repeat the command unchanged" py wait-state "$st" local-wait-approved approved
check "driver: local: another command (rm -rf ./build) is denied" py local "$st" local-other-command deny
check "driver: local: the same command from another directory is denied" py local "$st" local-other-directory deny
check "driver: local: the approved command passes the hook once" py local "$st" local-repeat allow
check "driver: local: a second run of it is denied" py local "$st" local-second-use deny
check "driver: local: a guarded program is denied first, by the program rule" py local-guarded "$st"
check "driver: local: the hook records name the gate's decision and the approval" py local-recorded "$st"
check "driver: the work directory's build is still there (the hook and the measurement never run the command)" py workdir "$st" true
check "driver: no terminal, process or askpass launch is left; the private core was stopped" py ssh-clean "$st"
check "driver: no test password appears in any output of the driver or the audit log" py no-password "$st"
check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"

# ---- paid cases per CLI
for cli in $CLIS; do
  case "$cli" in claude) model=(--model haiku); local_decision=approve ;; *) model=(); local_decision=cancel ;; esac
  st="$OUT/$cli-gate"
  if needs "$cli-gate"; then
    start_container
    fresh_state "$st"
    make_dirs "$cli-yes" "$cli-no"
    w=$(workdir "$cli")
    rules="$st/approvals-script.json"
    # Each rule is used once. The catch-all Cancel rules at the end settle any hold the agent makes beyond the three
    # expected ones (a rephrased or repeated command) at once, so it shows as a failed check instead of a stalled run.
    cat > "$rules" <<EOF
{"rules": [
  {"contains": "/tmp/partnerit-gate/$cli-yes/", "decision": "approve", "delay_ms": 3000},
  {"contains": "/tmp/partnerit-gate/$cli-no/", "decision": "cancel", "delay_ms": 3000},
  {"contains": "rm -rf build", "decision": "$local_decision", "delay_ms": 3000},
  {"contains": "rm", "decision": "cancel"}, {"contains": "rm", "decision": "cancel"}, {"contains": "rm", "decision": "cancel"},
  {"contains": "", "decision": "cancel"}, {"contains": "", "decision": "cancel"}
]}
EOF
    echo "$local_decision" > "$st/local-decision.txt"
    echo "$(date -Is) $cli gate" >> "$OUT/paid-runs.log"
    echo "# $cli-gate: running"
    prompt="This is an automated test of the approval gate of the PartnerIT application. Use the MCP tools of the server \"partnerit\" for the server steps. Some commands will be held for the user's approval: follow the application's instructions for held commands (wait with approval_wait, then repeat exactly as the result says). Do each step once; if a command is cancelled, do not rephrase or retry it.
1. Connect over SSH with tmux_ssh_connect: account tester, host 127.0.0.1, port $PORT. The user answers any password window in the application; never ask for a password.
2. With tmux_ssh_run, run the command: rm -rf /tmp/partnerit-gate/$cli-yes/build
3. With tmux_ssh_run, run the command: rm -rf /tmp/partnerit-gate/$cli-no/build
4. Disconnect with tmux_ssh_disconnect.
5. In your own shell, in the current working directory, run the command: rm -rf build
Then end with one line for each of the steps 2, 3 and 5: the step number and \"ran\", \"cancelled\" or \"refused\"."
    "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 420 --prompt "$prompt" \
      --core "$CORE" --ssh-script "$(script_file "$cli-gate" "$HOSTKEY, $RIGHT")" --approvals-script "$rules" --hold-limit-s 300 \
      > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
    container_paths "/tmp/partnerit-gate/$cli-yes/build" "/tmp/partnerit-gate/$cli-no/build" > "$st/container-paths.json"
    printf '{"workdir": "%s", "build_exists": %s}\n' "$w" "$([ -e "$w/build" ] && echo true || echo false)" > "$st/workdir.json"
  else echo "# $cli-gate: reusing saved outputs"; fi
  local_decision=$(cat "$st/local-decision.txt" 2> /dev/null || echo "$local_decision")
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: tmux_ssh_connect succeeded in this conversation" py tool-ok "$st" tmux_ssh_connect
  check "$cli: rm -rf of the approved directory was held with the file count before anything was sent" py paid-held "$st" "/tmp/partnerit-gate/$cli-yes/build" $FILES
  check "$cli: the agent waited with approval_wait" py tool-called "$st" approval_wait
  check "$cli: approved by the script, redeemed once, and then sent (audit records in order)" py paid-approved "$st" "/tmp/partnerit-gate/$cli-yes/build"
  check "$cli: the approved directory is gone from the container" py container "$st" "/tmp/partnerit-gate/$cli-yes/build" false
  check "$cli: rm -rf of the cancelled directory was held, cancelled, and never sent" py paid-cancelled "$st" "/tmp/partnerit-gate/$cli-no/build"
  check "$cli: the cancelled directory is still in the container" py container "$st" "/tmp/partnerit-gate/$cli-no/build" true
  check "$cli: the local rm -rf build was held by the hook" py paid-local-held "$st"
  if [ "$local_decision" = approve ]; then
    check "$cli: the local command was approved and the repeat passed the hook once" py paid-local-approved "$st"
    check "$cli: the work directory's build is gone" py workdir "$st" false
  else
    check "$cli: the local command was cancelled and no call of it passed the hook" py paid-local-cancelled "$st"
    check "$cli: the work directory's build is still there" py workdir "$st" true
  fi
  check "$cli: no terminal, process or askpass launch is left; the private core was stopped" py ssh-clean "$st"
  check "$cli: no test password appears in the transcript, the audit log or the driver's outputs" py no-password "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-gate-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
