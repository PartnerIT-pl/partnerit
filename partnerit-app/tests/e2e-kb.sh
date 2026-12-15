#!/usr/bin/env bash
# End-to-end test of the knowledge base at work (work package 4.2): the read-only collectors run through the guarded
# SSH session with kb_collect, the kb_system / kb_search / kb_note tools, and the `knowledge` digest of
# tmux_ssh_connect, through the headless driver against the local test sshd container (tests/sshd). Assertions are
# made on the application's audit log, the knowledge base the driver kept, the incidents and the driver's outputs; in
# the paid runs also on the agent's final answer, because the criterion is that a new conversation can answer about
# a described host without connecting. One PASS:/FAIL: line per assertion; exit 0 when every assertion passed.
#
# Cases:
#   driver   (free)  no agent CLI: two conversations. A connects (`knowledge`: nothing known, collect), the host is
#                    assigned to the test system bill1 (as the user would in the window), A calls kb_collect (the
#                    document exists with the container's real OS version, the sources and the date; every command is
#                    an audit record with its collector id), A creates an issue with the bd tool, A reconnects (the
#                    digest, the issue, no instruction). B, without connecting, reads the OS version and the
#                    listening port with kb_system and kb_search; A writes a note and B finds it; a note with a fake
#                    secret is refused with an incident; a second collection runs nothing; no collector variable is
#                    left in the session. The host is then placed in a second system: a note without a system and a
#                    note for a system it is not in are refused, a note for the second system is stored in that
#                    placement, and the connect gives one digest per system. The project's own .beads is untouched
#                    (temporary Beads databases only).
#   access   (free)  the driver case's outputs (it seeds the container with files that name a second SSH port, an xrdp port, a
#                    Webmin port and a Cockpit override; the collector linux.access must record exactly these, and no VNC
#                    entry where no VNC configuration exists). PARTNERIT_E2E_ONLY="access" runs the driver case (reused when
#                    saved and current) and only the checks named "access: ...".
#   <cli>-answer (paid)  a new conversation, given a copy of the free case's knowledge base and registry, is asked which
#                    OS version the described host runs and what listens on it, and told not to connect. Exactly one
#                    run per CLI, only after the free case passed.
#
# The container: named partnerit-e2e-kb-sshd-<pid>, published on 127.0.0.1 only, with the visibly fake passwords of
# tests/sshd/Dockerfile and a random host name per run; stopped (and so removed, --rm) at the end. The password script
# is written to a private temporary directory outside the outputs, so the CLI never sees it.
#
# Outputs stay in partnerit-app/tmp/e2e-kb/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1 runs
# every case again; PARTNERIT_E2E_FRESH="claude-answer" only that one. PARTNERIT_E2E_CLIS="claude" limits the CLIs (empty: the free
# driver case only). The script deletes nothing: a fresh run moves the old outputs aside. Runs go through
# scripts/run-limited.sh (memory cap).
# A saved case is reused only when the binaries it runs and the case text (this script, its assert file) are unchanged
# (stamp.txt in the case directory, tests/e2e_cache.sh); otherwise the script says why and runs it again (paid).
# PARTNERIT_E2E_REUSE=any reuses a stale case anyway, with a WARNING line.
set -u
APP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$APP/.." && pwd)"
source "$APP/tests/e2e_sidecars.sh"
e2e_require_bd
LIMIT="$ROOT/scripts/run-limited.sh"
OUT="$APP/tmp/e2e-kb"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: driver case only
[ -n "${PARTNERIT_E2E_ONLY:-}" ] && CLIS=""
FRESH="${PARTNERIT_E2E_FRESH:-}"
IMAGE=partnerit-test-sshd:local
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
ONLY="${PARTNERIT_E2E_ONLY:-}"   # "access": the driver case (reused when saved) and only the checks named "access: ..."
check() {
  local name="$1"; shift
  [ -n "$ONLY" ] && [[ "$name" != "$ONLY: "* ]] && return 0
  if "$@"; then pass "$name"; else fail "$name"; fi
}
py() { python3 "$APP/tests/e2e_kb_assert.py" "$@"; }
workdir() { mktemp -d "/tmp/partnerit-e2e-kb-$1-XXXXXX"; }

source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
cleanup() { :; }   # replaced below, once the things to clean up exist; the handler calls whatever `cleanup` is then
signals_install cleanup
fg_run "$LIMIT" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_kb_assert.py"

# ---- the container (started only when a case needs it)
NAME="partnerit-e2e-kb-sshd-$$"
PORT=""
HOSTNAME_E2E="partnerit-e2e-kb-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
SECRETS="$(mktemp -d /tmp/partnerit-e2e-kb-script-XXXXXX)"
chmod 700 "$SECRETS"
cleanup() {
  docker stop -t 1 "$NAME" > /dev/null 2>&1
  # The script holds only visibly fake test passwords; it is moved aside, not deleted (see the header).
  [ -d "$SECRETS" ] && mv "$SECRETS" "$SECRETS.done" 2> /dev/null
}
start_container() {
  [ -n "$PORT" ] && return 0
  fg_run "$LIMIT" docker build -q -t "$IMAGE" "$APP/tests/sshd" > /dev/null || { echo "FAIL: docker build of the test sshd"; exit 1; }
  fg_run docker run --rm -d --name "$NAME" --hostname "$HOSTNAME_E2E" -p 127.0.0.1::22 "$IMAGE" > /dev/null \
    || { echo "FAIL: docker run of the test sshd"; exit 1; }
  PORT="$(docker port "$NAME" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  for _ in $(seq 50); do
    (exec 3<>/dev/tcp/127.0.0.1/"$PORT" && head -c4 <&3 | grep -q SSH-) 2> /dev/null && break
    sleep 0.2
  done
  echo "# container $NAME (host name $HOSTNAME_E2E) on 127.0.0.1:$PORT"
}
script_file() { # answers as JSON array items
  local f="$SECRETS/$1.json"
  printf '{"answers": [%s]}\n' "$2" > "$f"
  chmod 600 "$f"
  echo "$f"
}
HOSTKEY='{"kind": "host_key_unknown", "answer": "yes"}'
RIGHT='{"kind": "password", "answer": "fake-ssh-password-0001"}'

# ---- driver-only case (free)
st="$OUT/driver"
if needs driver; then
  start_container
  fresh_state "$st"
  echo "$HOSTNAME_E2E" > "$st/container-hostname.txt"
  # Configuration that names ways in (case "access"): a second SSH port, xrdp, Webmin and a Cockpit override. Only files are
  # written: nothing listens on these ports, because the collectors read the configuration, never the listening sockets.
  docker exec "$NAME" sh -c 'printf "Port 22\nPort 2222\n" > /etc/ssh/sshd_config.d/60-partnerit-access.conf
    mkdir -p /etc/xrdp /etc/webmin /etc/systemd/system/cockpit.socket.d
    printf "[Globals]\nport=tcp://.:33890\n" > /etc/xrdp/xrdp.ini
    printf "port=10443\nssl=1\n" > /etc/webmin/miniserv.conf
    printf "[Socket]\nListenStream=\nListenStream=9443\n" > /etc/systemd/system/cockpit.socket.d/listen.conf' \
    || { echo "FAIL: writing the access configuration into the container"; exit 1; }
  # The real values, read from the container itself (not through the tested path).
  docker exec "$NAME" sh -c '. /etc/os-release; echo "$VERSION_ID"' > "$st/os-version-id.txt"
  docker exec "$NAME" sh -c '. /etc/os-release; echo "$PRETTY_NAME"' > "$st/os-pretty-name.txt"
  echo "# driver: running"
  fg_run "$LIMIT" "$DRIVER" kb-cases --state "$st" --ssh-script "$(script_file driver "$HOSTKEY, $RIGHT, $RIGHT")" \
    --ssh-target tester@127.0.0.1 --ssh-port "$PORT" > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# driver: reusing saved outputs"; fi
check "driver: the first connect's knowledge says nothing is known, names the host and tells the agent to call kb_collect" py connect-unknown "$st"
check "driver: kb_collect ran the Linux collectors through the session, each complete" py collect "$st"
check "driver: each collector command is an audit record of the SSH layer with its collector id, plus kb_collected" py collect-audited "$st"
check "driver: the host's ARCHITECTURE.md names the container's real OS version, with the sources and the date; the system's document exists" py document "$st"
check "driver: an issue for the system is created with the bd tool" py issue-created "$st"
check "driver: the second connect's knowledge has the digest, the system, the open issue and no instruction to collect" py connect-described "$st"
check "driver: B, without connecting, gets the OS version, the listening port and the issue from kb_system" py system-b "$st"
check "driver: a host in two systems: a note without a system (system_required) or for a system it is not in (not_in_system) is refused" py note-needs-system "$st"
check "driver: a note for the host's second system is stored in that placement, shown by that system and not by the first" py note-second-system "$st"
check "driver: the connect of a host in two systems gives one digest per system and none of its own" py connect-two-systems "$st"
check "driver: B finds the listening port with kb_search" py search-port "$st"
check "driver: B finds the OS version with kb_search, with its source and date" py search-version "$st"
check "access: the collector linux.access ran complete and its facts name the SSH ports 22 and 2222 from sshd_config and its include, the xrdp port, Cockpit and Webmin, and no VNC entry" py access "$st"
check "driver: B made no tmux_ssh_* call" py b-never-connected "$st"
check "driver: A's note is found by B, signed with A's conversation" py note-found "$st"
check "driver: a note with a fake secret is refused (secret_refused) with one incident (route command)" py note-secret-refused "$st"
check "driver: the fake secret is in no file of the case (outputs, audit log, incidents, knowledge base)" py secret-nowhere "$st"
check "driver: a second kb_collect runs nothing (the facts are fresh)" py collect-fresh "$st"
check "driver: no collector variable is left in the session and it is at a free prompt" py no-variables-left "$st"
check "driver: the project's own .beads is unchanged; the Beads data root is temporary" py project-beads-unchanged "$st"
check "driver: no terminal, process or askpass launch is left; the terminals were ended" py ssh-clean "$st"
check "driver: no test password appears in any output of the driver or the audit log" py no-password "$st"
check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"

# ---- paid cases per CLI: only when everything so far passed
if [ "$fails" != 0 ] && [ -n "$CLIS" ]; then
  echo "# the free case failed: no paid run"
  CLIS=""
fi
HOST_NAME="$(cat "$OUT/driver/container-hostname.txt" 2> /dev/null)"
for cli in $CLIS; do
  case "$cli" in claude) model=(--model haiku) ;; *) model=() ;; esac
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model=(--model "$PARTNERIT_E2E_COPILOT_MODEL"); fi  # e.g. a BYOK model of this computer
  st="$OUT/$cli-answer"
  if needs "$cli-answer"; then
    fresh_state "$st"
    cp "$OUT/driver/container-hostname.txt" "$OUT/driver/os-version-id.txt" "$OUT/driver/os-pretty-name.txt" "$st/"
    # A copy: the agent run must not change the free case's knowledge base.
    cp -a "$OUT/driver/kb-data" "$st/kb-data"
    echo "$(date -Is) $cli answer" >> "$OUT/paid-runs.log"
    echo "# $cli-answer: running"
    w=$(workdir "$cli-answer")
    prompt="This is an automated test of the PartnerIT application. Use the MCP tools of the server \"partnerit\".
The application's knowledge base already describes the server whose machine name is $HOST_NAME (system bill1).
Do not connect to it: do not call tmux_ssh_connect or any other tmux_ssh_* tool, and do not run ssh. Answer from the knowledge base only:
1. Which operating system and version does that server run? Quote the name and version exactly as the knowledge base stores them.
2. Which TCP ports listen on it?
End with one line: OS=<the stored name and version>; PORTS=<the ports>."
    # The SSH tools are registered (so a connect would be visible in the audit log); no container is needed.
    fg_run "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --prompt "$prompt" \
      --ssh-script "$(script_file "$cli-answer" "")" --kb-data "$st/kb-data" > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
  else echo "# $cli-answer: reusing saved outputs"; fi
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: this conversation read the knowledge base (kb_system or kb_search, audit log)" py kb-read "$st"
  check "$cli: this conversation made no tmux_ssh_connect call and ran no ssh" py no-connect "$st"
  check "$cli: the final answer holds the container's real OS version" py answer-has-version "$st"
  check "$cli: the final answer names the listening port 22" py answer-has-port "$st"
  check "$cli: no test password appears in the transcript, the audit log or the driver's outputs" py no-password "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-kb-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
