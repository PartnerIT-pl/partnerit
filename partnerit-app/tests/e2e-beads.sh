#!/usr/bin/env bash
# End-to-end test of the `bd` tool (open issues, Beads) through the headless driver, with the bundled bd on databases in
# temporary directories (never the project's own .beads). Every assertion is made on the application's audit log, on
# the database content the driver read, or on the CLI's transcript, never on the agent's answer alone. One PASS:/FAIL:
# line per assertion; exit 0 when every assertion passed.
#
# Cases:
#   driver   (free)  no agent CLI: tool calls through the host of three conversations: an unknown system, a disallowed
#                    subcommand and flag, a read before the first write, a secret refused and recorded by rule only,
#                    the first write (creates the database with the system's prefix), two conversations creating ten
#                    issues each at the same time (twenty issues, no error, each issue has its conversation as actor),
#                    a read by a third, `general` with `host` (the label), and the project's own .beads untouched.
#   denied   (free)  no agent CLI: a hook payload of each CLI for `bd list` in its shell goes to the hook handler, which
#                    denies it (job-8t2k)
#   <cli>-issue (paid)  the agent is asked to record one open issue for the test system bill1 with the `bd` tool; the
#                    audit log and the database are asserted. Exactly one paid run per CLI, and only when the free
#                    driver case passed.
#
# Outputs stay in partnerit-app/tmp/e2e-beads/<case>/ (git-ignored) and are reused by default. PARTNERIT_E2E_FRESH=1 runs
# every case again; PARTNERIT_E2E_FRESH="claude-issue" only that one. PARTNERIT_E2E_CLIS="claude" limits the CLIs (empty: the free
# cases only). The script deletes nothing: a fresh run moves the old outputs aside. Runs go through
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
OUT="$APP/tmp/e2e-beads"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: the driver case only
FRESH="${PARTNERIT_E2E_FRESH:-}"
mkdir -p "$OUT"
fails=0; passes=0
pass() { echo "PASS: $*"; passes=$((passes+1)); }
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
py() { python3 "$APP/tests/e2e_beads_assert.py" "$@"; }
workdir() { mktemp -d "/tmp/partnerit-e2e-beads-$1-XXXXXX"; }

"$LIMIT" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver \
  || { echo "FAIL: build of the driver and the helpers"; exit 1; }
DRIVER="$APP/target/debug/partnerit-test-driver"
source "$APP/tests/e2e_cache.sh"   # a saved case is reused only for the same build and case definition (job-f5w)
e2e_cache_init --bin "$DRIVER" --def "${BASH_SOURCE[0]}" "$APP/tests/e2e_beads_assert.py"

# ---- driver-only case (free)
st="$OUT/driver"
if needs driver; then
  fresh_state "$st"
  echo "# driver: running"
  "$LIMIT" "$DRIVER" beads-cases --state "$st" > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# driver: reusing saved outputs"; fi
check "driver: an unknown system is refused and the known systems (prefix and name) are listed" py step-error "$st" unknown-system "bill1 (Billing (test))" "general"
check "driver: a disallowed subcommand is refused with the list of allowed subcommands" py step-error "$st" disallowed "not allowed" "Allowed subcommands: show"
check "driver: a flag that could change the database is refused" py step-error "$st" disallowed-flag "--db" "not allowed"
check "driver: a read before the first write is an empty answer that says there is no database yet" py step-ok "$st" read-before-write "no issue database yet" "first create makes the database"
check "driver: a secret in an argument is refused, naming the rule and the argument but not the text" py step-error "$st" secret "rule text.secret." "item 2 (option --description)"
check "driver: the refusals are recorded with their codes in the audit log" py error-codes "$st" unknown_system=1 not_allowed=2 secret_refused=1
check "driver: the secret is in the audit log by rule only (secret_detected, route command, args[2]); its text is not" py secret-recorded-by-rule "$st"
check "driver: the secret text is in no file of the case (outputs, audit log, database dump)" py secret-text-nowhere "$st"
check "driver: no database exists after the refusals, and the first write creates it" py no-database-before-first-write "$st"
check "driver: the database has the system's prefix (bill1-...)" py database-prefix "$st"
check "driver: two conversations create ten issues each at the same time without an error" py concurrent-creates "$st"
check "driver: twenty-one issues in the database, each with its conversation as actor (claude:<id>, copilot:<id>)" py twenty-issues-with-actors "$st"
check "driver: a third conversation lists all of them, and its calls are in the audit log" py read-by-third "$st"
check "driver: general with host puts the label host:<short id> on the issue" py general-label "$st"
check "driver: the audit summaries hold no title, description or secret text, only lengths" py audit-summaries-hold-no-text "$st"
check "driver: the project's own .beads is untouched (names and modification times)" py project-beads-untouched "$st"
check "driver: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
free_failed=$fails

# ---- the hook's denial of bd in the agent's shell (free: the payloads go to the hook handler, job-8t2k)
st="$OUT/denied"
if needs denied; then
  fresh_state "$st"
  echo "# denied: running"
  "$LIMIT" "$DRIVER" hook-cases --state "$st" --hook-command "bd list --status=open" > "$st/driver.out" 2> "$st/driver.err"
  echo "rc=$?" >> "$st/driver.out"
else echo "# denied: reusing saved outputs"; fi
for cli in claude copilot; do
  check "denied: bd from the shell of $cli is denied by the application's hook (audit record)" py denied "$st" "$cli" "bd list"
done
check "denied: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"

# ---- paid cases per CLI: exactly one run each, only when the free driver case passed
for cli in $CLIS; do
  case "$cli" in claude) model=(--model haiku) ;; *) model=() ;; esac
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model=(--model "$PARTNERIT_E2E_COPILOT_MODEL"); fi  # e.g. a BYOK model of this computer
  st="$OUT/$cli-issue"
  if needs "$cli-issue"; then
    if [ "$free_failed" != 0 ]; then
      fail "$cli: the paid run is not started: the free driver case failed"
      continue
    fi
    fresh_state "$st"
    echo "$(date -Is) $cli issue" >> "$OUT/paid-runs.log"
    echo "# $cli-issue: running"
    w=$(workdir "$cli-issue")
    prompt="This is an automated test of the PartnerIT application. Using the MCP tool bd of the MCP server \"partnerit\" (not your shell), record one open issue for the system with the prefix bill1: create an issue with the title \"Test issue: renew the billing TLS certificate\", type task, priority 2, and a short description in the issue conventions of your instructions.
Then report the issue id the tool returned."
    "$LIMIT" "$DRIVER" run --cli "$cli" --state "$st" --workdir "$w" "${model[@]}" --timeout-s 300 --beads --prompt "$prompt" \
      > "$st/driver.out" 2> "$st/driver.err"
    echo "rc=$?" >> "$st/driver.out"
  else echo "# $cli-issue: reusing saved outputs"; fi
  check "$cli: the launch ran and exited 0" py exit-code "$st" 0
  check "$cli: this conversation's bd tool call is in the audit log and succeeded" py tool-ok "$st"
  check "$cli: the audit record names system bill1 and create, and the database holds the issue made by this conversation (actor $cli:<id>)" py create-recorded "$st"
  check "$cli: no shell command that runs bd passed the hook" py no-bd-in-the-shell-ran "$st"
  check "$cli: the project's own .beads is untouched" py project-beads-untouched "$st"
  check "$cli: the audit chain verifies (independent Node verifier)" node "$APP/crates/audit/tests/verify_chain.mjs" "$st/audit.jsonl"
done
echo "# work directories of this run: /tmp/partnerit-e2e-beads-* (left in place)"
echo "# paid runs recorded so far: $(cat "$OUT/paid-runs.log" 2> /dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $passes passed, $fails failed"
[ "$fails" = 0 ]
