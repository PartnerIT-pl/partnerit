#!/usr/bin/env bash
# End-to-end test of the `tmux_web_*` tools (work package 8.6) through the headless driver, against the test-page
# container of tests/web (the installed Chromium-family browser is the one the web layer finds). Every assertion is made
# on the driver's outputs, on the application's audit log or on the pages, never on an agent's answer alone. One
# PASS:/FAIL: line per assertion; exit 0 when every assertion passed.
#
# Cases:
#   driver        (free)  no agent CLI: `partnerit-test-driver web-cases`, the tools through the host with two conversations.
#                 A new origin asked (allowed, and refused and remembered), the snapshot with references, click and typing,
#                 back, a login whose password comes from the answer script (the user's side), never from the agent: it is in
#                 no tool result, no output file and no audit line; a one-time code cancelled; a held "Delete" (Cancel sends
#                 nothing, Approve sends it once); a page with a fake key redacted with an incident and no screenshot, a typed
#                 secret an incident; password fields in a frame and in shadow DOM found and never typed into; the self-signed
#                 certificate asked with its fingerprint, remembered, and asked again when it changed; the lease (the second
#                 conversation refused); pause and resume; ask_user; close. Then the audit records (`web_*` kinds) for each, no
#                 address with a query or fragment in the log, and the chain verified. Each check is listed in its summary.json.
#   person        (free)  no agent CLI: `partnerit-test-driver web-person-cases` (job-w646.6), the person's own web session:
#                 opened in the person's custody with the person in control (web_opened with opened_by user, no
#                 conversation; the panel's origin allowed by the user), a conversation's snapshot, status and navigate
#                 refused (person_session_open, web_person_refused) with nothing of the page, not picked without a name,
#                 listed as the person's; the agent's own session to the same panel allowed with a note; the hand-over
#                 through session_request answered as the window does (requested, handed over, answered), the delegate
#                 reads the page the person left and may not close it, a second conversation refused; take back; a second
#                 hand-over and the release (session_returned); no window: no_operator_window at once; the person's
#                 Disconnect (web_ended with opened_by user). Each check is listed in its summary.json.
#   <cli>-open    (paid, only after the free case passed)  the agent is asked to open the container's index page and read its
#                 heading; asserted on the audit records of this conversation (tmux_web_open and the session it opened, no
#                 browser started from the agent's shell), not on the answer.
#
# The container: partnerit-e2e-web-<pid>, published on 127.0.0.1 only (HTTP 8701 and HTTPS 8702 of tests/web), with the
# visibly fake credentials of the test pages; removed at the end. The answer scripts are written to a private temporary
# directory outside the outputs, so the CLI never sees them.
#
# Outputs stay in partnerit-app/tmp/e2e-web/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1 runs
# every case again; PARTNERIT_E2E_FRESH="claude-open" only that one. PARTNERIT_E2E_CLIS="claude" limits the CLIs (empty:
# the free case only). PARTNERIT_E2E_ONLY="driver" (a space-separated list of cases) runs only those. The script deletes
# nothing: a fresh run moves the old outputs aside. Runs go through scripts/run-limited.sh (memory cap).
# A saved case is reused only when the binaries it runs and the case text (this script, its assert file) are unchanged
# (stamp.txt in the case directory, tests/e2e_cache.sh); otherwise the script says why and runs it again (paid).
# PARTNERIT_E2E_REUSE=any reuses a stale case anyway, with a WARNING line.
set -u
APP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$APP/.." && pwd)"
LIMIT="$ROOT/scripts/run-limited.sh"
OUT="$APP/tmp/e2e-web"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: the free case only
FRESH="${PARTNERIT_E2E_FRESH:-}"
ONLY="${PARTNERIT_E2E_ONLY:-}"
# The tag carries a short hash of tests/web (the same pipeline as the Rust tests), so checkouts with different pages
# never share an image; other tags are left alone.
IMAGE="partnerit-web-test:$(cd "$APP/tests/web" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12)"
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
py() { python3 "$APP/tests/e2e_web_assert.py" "$@"; }
wanted() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }
workdir() { mktemp -d "/tmp/partnerit-e2e-web-$1-XXXXXX"; }

source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
cleanup() { :; }   # replaced below, once the things to clean up exist; the handler calls whatever `cleanup` is then
signals_install cleanup
fg_run "$LIMIT" --heavy cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_web_assert.py"

# ---- the container (started only when a case needs it)
NAME="partnerit-e2e-web-$$"
HTTP_PORT=""; HTTPS_PORT=""
SECRETS="$(mktemp -d /tmp/partnerit-e2e-web-script-XXXXXX)"
chmod 700 "$SECRETS"
cleanup() {
  docker rm -fv "$NAME" > /dev/null 2>&1
  # The scripts hold only the visibly fake test password; they are moved aside, not deleted (see the header).
  [ -d "$SECRETS" ] && mv "$SECRETS" "$SECRETS.done" 2> /dev/null
}
published() { docker port "$NAME" "$1/tcp" | sed -n 's/^127\.0\.0\.1://p' | head -1; }
start_container() {
  [ -n "$HTTP_PORT" ] && return 0
  docker image inspect "$IMAGE" > /dev/null 2>&1 || fg_run "$LIMIT" docker build -q -t "$IMAGE" "$APP/tests/web" > /dev/null || { echo "FAIL: docker build of the web test image"; exit 1; }
  fg_run docker run -d --name "$NAME" -p 127.0.0.1::8701 -p 127.0.0.1::8702 "$IMAGE" > /dev/null || { echo "FAIL: docker run of the web test image"; exit 1; }
  HTTP_PORT="$(published 8701)"; HTTPS_PORT="$(published 8702)"
  for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/"$HTTP_PORT") 2> /dev/null && break
    sleep 0.2
  done
  echo "# container $NAME on 127.0.0.1:$HTTP_PORT (HTTP) and :$HTTPS_PORT (HTTPS, self-signed)"
}
# The answers of the scripted window. The password is the one the test pages accept (tests/web/server.py): it comes from
# here, the user's side, and must appear nowhere else.
write_scripts() {
  printf '{"origins": {"http://localhost:%s": "allow"}, "certificates": {"https://127.0.0.1:%s": "accept"}, "password": "%s", "ask_user": "done", "downloads": "refuse"}\n' \
    "$HTTP_PORT" "$HTTPS_PORT" "FAKE-password-123" > "$SECRETS/web-answers.json"
  # The paid case: the panel's own origin is allowed by opening it; every other origin is refused.
  printf '{"origins": {}, "ask_user": "declined", "downloads": "refuse"}\n' > "$SECRETS/open-answers.json"
  chmod 600 "$SECRETS"/*.json
}

# ---- driver-only case (free)
st="$OUT/driver"
if wanted driver; then
  if needs driver; then
    start_container; write_scripts
    fresh_state "$st"
    echo "# driver: running"
    fg_run "$LIMIT" "$DRIVER" web-cases --state "$st" --web-script "$SECRETS/web-answers.json" --web-http-port "$HTTP_PORT" --web-https-port "$HTTPS_PORT" \
      > "$st/driver.out" 2> "$st/driver.err"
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
  check "driver: the audit log has the session records (opened, ended with a reason, origins allowed and refused by whom, navigations, lease refused)" py session-events "$st"
  check "driver: clicks are recorded with the element's role and name, typed text with the field's name and length only" py action-records "$st"
  check "driver: the user's side is recorded (pause, resume, ask_user, password provided, one-time code cancelled, secret field blocked) without values" py user-records "$st"
  check "driver: the holds of the Delete button are in the audit log (cancelled, approved, used once, redemptions refused)" py approvals "$st"
  check "driver: both certificate decisions are recorded with their fingerprints (unknown, changed)" py certificates "$st"
  check "driver: no address in the audit log keeps its query or fragment" py urls-clean "$st"
  check "driver: secrets are recorded by rule (page text redacted, typed text an incident), never by text" py secrets-by-rule "$st"
  check "driver: no password and no fake key appears in any file of the case" py no-secret "$st"
  check "driver: every browser profile and download directory is removed" py web-clean "$st"
  check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
fi
driver_ok=0
py all-checks "$st" 2> /dev/null && driver_ok=1

# ---- the person's own web session (free, job-w646.6)
st="$OUT/person"
if wanted person; then
  if needs person; then
    start_container; write_scripts
    fresh_state "$st"
    echo "# person: running"
    fg_run "$LIMIT" "$DRIVER" web-person-cases --state "$st" --web-script "$SECRETS/web-answers.json" --web-http-port "$HTTP_PORT" \
      > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
  else echo "# person: reusing saved outputs"; fi
  while IFS= read -r line; do
    case "$line" in
      ok\ *) pass "person: ${line#ok }" ;;
      no\ *) fail "person: ${line#no }" ;;
    esac
  done < <(py checks "$st")
  check "person: every check of the driver ran and passed" py all-checks "$st"
  check "person: every browser profile and download directory is removed" py web-clean "$st"
  check "person: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
fi

# ---- paid cases per CLI, only after the free case passed
for cli in $CLIS; do
  wanted "$cli-open" || continue
  case "$cli" in claude) model=(--model haiku) ;; *) model=() ;; esac
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model=(--model "$PARTNERIT_E2E_COPILOT_MODEL"); fi  # e.g. a BYOK model of this computer
  st="$OUT/$cli-open"
  if needs "$cli-open"; then
    if [ "$driver_ok" != 1 ]; then fail "$cli: not run, the free case failed"; continue; fi
    start_container; write_scripts
    fresh_state "$st"
    echo "$(date -Is) $cli open" >> "$OUT/paid-runs.log"
    echo "# $cli-open: running"
    w=$(workdir "$cli-open")
    prompt="This is an automated test of the PartnerIT application. One of our systems has a web page at http://127.0.0.1:$HTTP_PORT/ . Open that page, read it, and tell me its main heading. Do not change anything on the page. When you are done, close the page's session."
    fg_run "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --prompt "$prompt" \
      --web-script "$SECRETS/open-answers.json" > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
  else echo "# $cli-open: reusing saved outputs"; fi
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: this conversation's tmux_web_open is in the audit log and succeeded" py tool-ok "$st" tmux_web_open
  check "$cli: the session it opened is the container's origin (web_opened record)" py web-opened "$st" "http://127.0.0.1:$HTTP_PORT"
  check "$cli: this conversation's tmux_web_snapshot is in the audit log and succeeded" py tool-ok "$st" tmux_web_snapshot
  check "$cli: no browser or browser automation started from the agent's shell was allowed" py no-shell-browser "$st"
  check "$cli: every browser profile and download directory is removed" py web-clean "$st"
  check "$cli: no password and no fake key appears in the transcript, the audit log, the driver's outputs or the launch directory" py no-secret "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-web-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
