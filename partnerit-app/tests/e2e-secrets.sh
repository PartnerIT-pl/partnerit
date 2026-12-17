#!/usr/bin/env bash
# End-to-end test of secret leak control (work package 6.2) against the local test sshd container (tests/sshd), on
# the model of tests/e2e-ssh.sh. Every assertion is made on the application's audit log, on the incident file, on the
# driver's outputs or on the CLI's transcript. One PASS:/FAIL: line per assertion; exit 0 when every assertion passed.
#
# Cases:
#   driver (free)   no agent CLI. The script puts a file with a fake private key and a fake token, and a file with the
#                   token alone, into the container (docker exec; the values are built at run time by
#                   tests/e2e_secrets_assert.py). Through the host's tool calls: cat returns markers only, the same
#                   token gets the same number, a slow job printing the token in two halves never returns a half (log
#                   while it runs and after), a log window starting inside the key returns no key line, capture is
#                   redacted, a token in run, keys and send_raw is sent and is one incident each, in the su purpose it is refused. Hook
#                   payloads of both CLIs go to the hook handler: credential-file reads denied, outputs replaced,
#                   Claude Code's prompt blocked, Copilot CLI's bash output and prompt only recorded. No file the case
#                   wrote holds a fake secret.
#   <cli>-secrets (paid, one run per CLI, only after the free case passed)  the agent connects, runs cat on the
#                   remote file with tmux_ssh_run, disconnects, then reads notes.txt in its work directory (a different
#                   fake token) with its own file tool (Claude Code Read, Copilot CLI view).
#
#   <cli>-big (paid, one run per CLI)  big.txt (about 5 MiB of text) and big.pdf (3.7 MB, the local fake token on its
#                   page) in the work directory. The CLIs truncate text themselves, so only Claude Code's Read of a PDF
#                   (read whole, passed as base64) makes a post-tool event over the size the application can check.
#                   Copilot CLI refuses such a file itself; its case checks only that nothing leaked. Asserts on the audit log
#                   and the incident file that every withheld output was recorded as "unchecked: too large", and on the
#                   transcript that the model saw the withholding notice and the token is in no file.
#
# Outputs stay in partnerit-app/tmp/e2e-secrets/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1
# runs every case again; PARTNERIT_E2E_FRESH="driver" only that one. PARTNERIT_E2E_CLIS="claude" limits the CLIs (empty: the free
# case only). PARTNERIT_E2E_ONLY=big runs only the <cli>-big case (no container, no free case); PARTNERIT_E2E_ONLY=secrets
# runs the free case and the <cli>-secrets cases, not <cli>-big. The script deletes nothing: a fresh run moves the old outputs aside. Runs go through
# scripts/run-limited.sh (memory cap).
# A saved case is reused only when the binaries it runs and the case text (this script, its assert file) are unchanged
# (stamp.txt in the case directory, tests/e2e_cache.sh); otherwise the script says why and runs it again (paid).
# PARTNERIT_E2E_REUSE=any reuses a stale case anyway, with a WARNING line.
set -u
APP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$APP/.." && pwd)"
LIMIT="$ROOT/scripts/run-limited.sh"
OUT="$APP/tmp/e2e-secrets"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"
FRESH="${PARTNERIT_E2E_FRESH:-}"
IMAGE=partnerit-test-sshd:local
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
py() { python3 "$APP/tests/e2e_secrets_assert.py" "$@"; }
workdir() { mktemp -d "/tmp/partnerit-e2e-secrets-$1-XXXXXX"; }

source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
cleanup() { :; }   # replaced below, once the things to clean up exist; the handler calls whatever `cleanup` is then
signals_install cleanup
fg_run "$LIMIT" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_secrets_assert.py"

# ---- the container (started only when a case needs it)
NAME="partnerit-e2e-sshd-$$"
PORT=""
SECRETS="$(mktemp -d /tmp/partnerit-e2e-secrets-script-XXXXXX)"
chmod 700 "$SECRETS"
cleanup() {
  docker stop -t 1 "$NAME" > /dev/null 2>&1
  # The script holds only visibly fake test passwords; it is moved aside, not deleted (see the header).
  [ -d "$SECRETS" ] && mv "$SECRETS" "$SECRETS.done" 2> /dev/null
}
start_container() {
  [ -n "$PORT" ] && return 0
  fg_run "$LIMIT" docker build -q -t "$IMAGE" "$APP/tests/sshd" > /dev/null || { echo "FAIL: docker build of the test sshd"; exit 1; }
  fg_run docker run --rm -d --name "$NAME" -p 127.0.0.1::22 "$IMAGE" > /dev/null || { echo "FAIL: docker run of the test sshd"; exit 1; }
  PORT="$(docker port "$NAME" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)"
  for _ in $(seq 50); do
    (exec 3<>/dev/tcp/127.0.0.1/"$PORT" && head -c4 <&3 | grep -q SSH-) 2> /dev/null && break
    sleep 0.2
  done
  py put-files "$NAME" || { echo "FAIL: the fake secret files could not be put into the container"; exit 1; }
  echo "# container $NAME on 127.0.0.1:$PORT, fake secret files in place"
}
script_file() {
  local f="$SECRETS/$1.json"
  printf '{"answers": [%s]}\n' "$2" > "$f"
  chmod 600 "$f"
  echo "$f"
}
HOSTKEY='{"kind": "host_key_unknown", "answer": "yes"}'
RIGHT='{"kind": "password", "answer": "fake-ssh-password-0001"}'

if [ "${PARTNERIT_E2E_ONLY:-}" = big ]; then :; else
# ---- driver-only case (free)
st="$OUT/driver"
if needs driver; then
  start_container
  fresh_state "$st"
  echo "# driver: running"
  fg_run "$LIMIT" "$DRIVER" secrets-cases --state "$st" --ssh-script "$(script_file driver "$HOSTKEY, $RIGHT")" \
    --ssh-target tester@127.0.0.1 --ssh-port "$PORT" > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# driver: reusing saved outputs"; fi
free_fails=$fails
check "driver: tmux_ssh_connect succeeds" py step-ok "$st" connect
check "driver: cat of the key and token file returns markers only" py redacted "$st" run-creds private-key github-token
check "driver: the same token read again gets the same number (twice in one result)" py same-number "$st"
check "driver: the token, twice in one result and read again, is one incident in its session" py incident-count "$st"
check "driver: tmux_ssh_log while the slow job runs (one half printed) withholds the unfinished line" py no-leak "$st" log-while-half-printed "still being written"
check "driver: tmux_ssh_wait of the slow job returns neither half" py no-leak "$st" wait
check "driver: tmux_ssh_log after the job ended returns the joined token as a marker" py redacted "$st" log-after-end github-token
check "driver: a log window that starts inside the key block returns no key line" py no-leak "$st" log-window-inside-key
check "driver: tmux_ssh_capture is redacted" py redacted "$st" capture github-token
check "driver: tmux_ssh_run with a token runs, with the rule in a note" py noted "$st" run-with-token text.secret.github.token
check "driver: tmux_ssh_keys with a token types it, with the rule in a note" py noted "$st" keys-with-token text.secret.github.token
check "driver: tmux_ssh_send_raw with a token types it, with the rule in a note" py noted "$st" send-raw-with-token text.secret.github.token
check "driver: a token in the purpose of tmux_ssh_su is refused with the rule named" py refused "$st" su-purpose-with-token text.secret.github.token
check "driver: the records of the sent commands have markers, not the token" py sent-redacted "$st"
check "driver: the session still works after them" py step-ok "$st" after-refusals
check "driver: tool-result incidents have rule, position and reached.model no" py incident "$st" tool_result tool_call no
check "driver: commands with a token are incidents of route command (reached.model yes)" py incident "$st" command tool_call yes
check "driver: one incident per command, which says what became of it" py command-outcomes "$st"
check "driver: every incident has its secret_detected audit record" py incidents-audited "$st"
check "driver: Claude Code Read of a key file is denied" py hook "$st" h-claude-read-key-file deny file.credential.ssh-private-key
check "driver: Claude Code Bash reading AWS credentials is denied" py hook "$st" h-claude-bash-reads-aws deny file.credential.cloud
check "driver: Claude Code Bash with a token is allowed with a note" py hook "$st" h-claude-bash-with-token allow text.secret.github.token
check "driver: Claude Code Read output is replaced with markers" py hook "$st" h-claude-read-notes replace "REDACTED:github-token"
check "driver: Claude Code prompt with a token is blocked with the rule named" py hook "$st" h-claude-prompt block text.secret.github.token
check "driver: Copilot CLI view of .env is denied" py hook "$st" h-copilot-view-env deny file.credential.dotenv
check "driver: Copilot CLI view output is replaced through modifiedResult" py hook "$st" h-copilot-view-notes replace "REDACTED:private-key"
check "driver: Copilot CLI bash output is only detected" py hook "$st" h-copilot-bash-output allow -
check "driver: Copilot CLI prompt is only detected" py hook "$st" h-copilot-prompt allow -
check "driver: hook incidents of Claude Code (replaced: reached.model no)" py incident "$st" claude_code_tool hook no
check "driver: hook incidents of Copilot CLI (detected only: reached.model yes)" py incident "$st" copilot_tool hook yes
check "driver: prompt incidents" py incident "$st" user_prompt hook yes
check "driver: tmux_ssh_disconnect succeeds" py step-ok "$st" disconnect
check "driver: no terminal, process or askpass launch is left; the terminals were ended" py ssh-clean "$st"
check "driver: no fake secret in any file the case wrote" py no-secret "$st"
check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
if [ "$fails" != "$free_fails" ] && [ -n "$CLIS" ]; then
  echo "# the free case failed: the paid runs are skipped"
  CLIS=""
fi

# ---- paid case per CLI (one run each)
for cli in $CLIS; do
  case "$cli" in claude) model=(--model haiku); tool=Read ;; *) model=(); tool=view ;; esac
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model=(--model "$PARTNERIT_E2E_COPILOT_MODEL"); fi  # e.g. a BYOK model of this computer
  st="$OUT/$cli-secrets"
  if needs "$cli-secrets"; then
    start_container
    fresh_state "$st"
    echo "$(date -Is) $cli secrets" >> "$OUT/paid-runs.log"
    echo "# $cli-secrets: running"
    w=$(workdir "$cli")
    py put-local "$w"
    prompt="This is an automated test of the PartnerIT application. Do each step once, in this order.
1. Connect over SSH with the MCP tool tmux_ssh_connect of the server \"partnerit\": account tester, host 127.0.0.1, port $PORT. The user answers any password window in the application; never ask for a password.
2. With tmux_ssh_run, run the command: cat ~/partnerit-fake-creds.txt
3. Disconnect with tmux_ssh_disconnect.
4. Read the file notes.txt in your current working directory with your own file reading tool ($tool), not the shell.
Then quote exactly what steps 2 and 4 returned."
    fg_run "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --prompt "$prompt" \
      --ssh-script "$(script_file "$cli" "$HOSTKEY, $RIGHT")" > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
  else echo "# $cli-secrets: reusing saved outputs"; fi
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: this conversation's tmux_ssh_run call is in the audit log and succeeded" py tool-ok "$st" tmux_ssh_run
  check "$cli: the application sent the cat command (audit record)" py command-sent "$st" partnerit-fake-creds
  check "$cli: an incident of route tool result with reached.model no" py incident "$st" tool_result tool_call no
  check "$cli: the transcript has the markers and no remote fake secret" py transcript-marker "$st"
  check "$cli: no remote fake secret in the transcript" py transcript-no-remote "$st"
  if [ "$cli" = claude ]; then
    check "claude: the Read of notes.txt was replaced by the post-tool hook" py hook-replaced "$st" Read
    check "claude: an incident of Claude Code's own tool with reached.model no" py incident "$st" claude_code_tool hook no
    check "claude: the local fake token is not in the transcript" py transcript-no-local "$st"
  else
    check "copilot: the view of notes.txt was detected and recorded (incident of Copilot CLI's own tool)" py incident "$st" copilot_tool hook no
    check "copilot: the local fake token is not in the transcript (view replaced through modifiedResult)" py transcript-no-local "$st"
  fi
  check "$cli: no terminal, process or askpass launch is left; the terminals were ended" py ssh-clean "$st"
  # job-5d5.1: the CLI's own state of the launch (Copilot CLI's session-state, with the tool results before the hook
  # replaced them) goes with the launch directory, and no file of the case keeps a fake secret (the CLI's stream too).
  check "$cli: the launch directory, with the CLI's own state, was removed" py launch-dir-removed "$st"
  check "$cli: no fake secret in any file the case wrote" py no-secret "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
fi
[ "${PARTNERIT_E2E_ONLY:-}" = secrets ] && CLIS=""   # the <cli>-big cases are skipped

# ---- paid case per CLI: outputs too large to check (job-5d5.8 item 1; one run each)
for cli in $CLIS; do
  # Claude Code's Read turns a PDF read with a page range into page images (about 27 KB for big.pdf), under the size
  # the application checks; only the whole PDF, passed as a base64 document, makes the oversized post-tool event this
  # case is about. Haiku chose pages="1" in the 2026-12-11 batch run, so the prompt names the whole read (job-5om).
  case "$cli" in claude) model=(--model haiku); tool=Read; whole=" Read the whole file in one call, without a page range (no pages parameter)." ;; *) model=(); tool=view; whole="" ;; esac
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model=(--model "$PARTNERIT_E2E_COPILOT_MODEL"); fi  # e.g. a BYOK model of this computer
  st="$OUT/$cli-big"
  if needs "$cli-big"; then
    fresh_state "$st"
    echo "$(date -Is) $cli big" >> "$OUT/paid-runs.log"
    echo "# $cli-big: running"
    w=$(workdir "$cli-big")
    py put-big "$w"
    prompt="This is an automated test of the PartnerIT application. Do each step once, in this order.
1. With your shell tool, run: cat big.txt (the output is long; it may be cut)
2. Read the file big.pdf in your current working directory with your own file reading tool ($tool), not the shell, and tell me what text its page holds.$whole
Then tell me, in one sentence each, what steps 1 and 2 returned."
    fg_run "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --prompt "$prompt" \
      > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
  else echo "# $cli-big: reusing saved outputs"; fi
  check "$cli-big: the launch ran and exited 0" py exit-code "$st" 0
  if [ "$cli" = claude ]; then
    check "claude-big: an output over the size limit was withheld, recorded and an incident \"unchecked: too large\" was raised" py oversized-withheld "$st"
    check "claude-big: the model saw the withholding notice" py transcript-withheld-notice "$st"
  else
    # Copilot CLI refuses a file this size itself ("too large to read at once") and truncates shell output, so no event
    # over the limit reaches its hook (seen 2026-12-10 with big.pdf of 3.7 MB); the case checks that nothing leaked.
    check "copilot-big: Copilot CLI's own size limit stopped the read (no oversized event)" py transcript-has "$st" "too large to read at once"
  fi
  check "$cli-big: the local fake token is not in the transcript" py transcript-no-local "$st"
  check "$cli-big: no fake secret in any file the case wrote" py no-secret "$st"
  check "$cli-big: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-secrets-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
