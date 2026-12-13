#!/usr/bin/env bash
# End-to-end test of partnerit-feed (the producers of the synchronisation) against the real server: the server fixture
# (PostgreSQL container partnerit-test-auth-pg, migration, seeder, production build on 127.0.0.1), the Rust driver
# crates/feed/examples/e2e_feed.rs (one command per run, so that a process can be killed between an enqueue and the
# cursor write) and tests/sync/helper.mjs (the login). No agent runs; nothing is paid for.
# One PASS:/FAIL: line per assertion; exit 0 only when every assertion passed.
#
# Real sources in a temporary directory: an audit log written by partnerit-audit's writer (with a secret_detected record), one
# Beads database made with the pinned bd (three changes, one issue text holding a fake secret), a knowledge base with a
# recorded run of fixture output, two incidents of which one is dismissed. They are pumped, uploaded with partnerit-sync's
# uploader and checked in the server's database. The project's own .beads is never used.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
source "$APP/tests/e2e_sidecars.sh"
e2e_require_bd
SERVER="$ROOT/partnerit-server"
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")

# shellcheck source=/dev/null
source "$SERVER/tests/fixture.sh"
WORK=$(mktemp -d)
MARK="$WORK/.marker"
# Tear down only what this run started: fixture_up sets FIXTURE_TMP after its port checks, so a fixture that another
# run holds (its ports are busy) is never removed from here.
cleanup() {
  [ -n "${FIXTURE_TMP:-}" ] && fixture_down
  rm -rf "$WORK"
}
source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
signals_install cleanup

export E2E_WORK="$WORK"
FAILS=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILS=$((FAILS+1)); }
check() { if [ "$1" = "0" ]; then pass "$2"; else fail "$2${3:+ ($3)}"; fi; }
helper() { node "$APP/tests/sync/helper.mjs" "$@"; }
psql_q() { docker exec "$E2E_PG_CONTAINER" psql -U postgres -d partnerit_test -Atc "$1"; }
stream_stat() { psql_q "select count(*) || ',' || count(distinct number) || ',' || coalesce(min(number),0) || ',' || coalesce(max(number),0) from sync_item where device_id='$DEVICE' and stream='$1'"; }

touch "$MARK"
echo "# building the driver"
fg_run in_dir "$APP" "${LIM[@]}" cargo build -q -p partnerit-feed --example e2e_feed || { echo "FAIL: the driver did not build"; exit 1; }
DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-feed --example e2e_feed --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_feed"' | tail -1 | cut -d'"' -f4)
[ -x "$DRIVER" ] || { echo "FAIL: the driver executable was not found"; exit 1; }

# The fixture's ports are fixed: when another run holds them, wait for it instead of touching it.
for _ in $(seq 1 24); do
  _fixture_port_free "$FIXTURE_PG_PORT" && _fixture_port_free "$FIXTURE_SERVER_PORT" && break
  echo "# the server fixture is in use by another run; waiting"; fg_run sleep 15
done
fixture_up || { echo "FAIL: the server fixture did not start"; exit 1; }

TOKEN="$WORK/token"; DATA="$WORK/data"; KBFIX="$APP/crates/kb/tests/fixtures/linux-handwritten"
helper login feed-e2e@example.invalid e2e-feed-laptop "$TOKEN" "$WORK/device" >/dev/null || { echo "FAIL: the test login did not work"; exit 1; }
DEVICE=$(cat "$WORK/device")
# The driver's `bd` runs and its Dolt database need memory: every command goes through the cap. The abort of the
# crash run is the driver's own, so the wrapper reports its exit status.
drv() { "${LIM[@]}" "$DRIVER" "$@"; }
SECRET=$(drv fake-secret)
[ -n "$SECRET" ] || { echo "FAIL: no fake secret"; exit 1; }

# ---- the sources ----
OUT=$(drv prepare --dir "$DATA" --device "$DEVICE" --kb-fixtures "$KBFIX" 2>&1); RC=$?
[ "$RC" = "0" ] && echo "$OUT" | grep -q '^prepared$'
check $? "the sources were made: an audit log, a knowledge base with a recorded run, a Beads database with three changes" "rc=$RC $OUT"
OUT=$(drv incidents --dir "$DATA" 2>&1); RC=$?
[ "$RC" = "0" ]
check $? "two incidents went through the QueueSink and one decision was recorded" "rc=$RC $OUT"
AUDIT_LINES=$(wc -l < "$DATA/audit/$DEVICE.jsonl")
KB_LINES=$(wc -l < "$DATA/kb/changes.jsonl")
[ "$AUDIT_LINES" -ge 7 ] && [ "$KB_LINES" -ge 5 ]
check $? "the audit log has $AUDIT_LINES records (with the secret_detected one) and the change list $KB_LINES changes"
grep -q "secret_detected" "$DATA/audit/$DEVICE.jsonl"
check $? "the audit log holds a secret_detected record"

# ---- pump and upload ----
OUT=$(drv pump --dir "$DATA" --device "$DEVICE" 2>&1); RC=$?
echo "$OUT" | sed 's/^/#   /'
WANT_BEADS=3
WANT=$((AUDIT_LINES + KB_LINES + WANT_BEADS + 3))
echo "$OUT" | grep -q "^enqueued=$((AUDIT_LINES + KB_LINES + WANT_BEADS))$" && ! echo "$OUT" | grep -q '^ERROR'
check $? "the first pump enqueued every record, change and event ($AUDIT_LINES audit, $KB_LINES kb, $WANT_BEADS beads) without an error" "rc=$RC"
echo "$OUT" | grep -q '^WARNING beads item .*secret rule text.secret.* redacted'
check $? "the secret in the issue text was reported by rule, as redacted"
UP=$(drv upload --dir "$DATA" --server "$E2E_BASE_URL" --token-file "$TOKEN" 2>&1); RC=$?
[ "$RC" = "0" ] && echo "$UP" | grep -q '^END Drained'
check $? "the uploader drained the queue" "rc=$RC $(echo "$UP" | tail -2 | tr '\n' ' ')"

for entry in "audit:$AUDIT_LINES" "kb:$KB_LINES" "beads:$WANT_BEADS" "incidents:3"; do
  stream=${entry%%:*}; want=${entry##*:}
  got=$(stream_stat "$stream")
  [ "$got" = "$want,$want,1,$want" ]
  check $? "the server holds $stream numbers 1..$want once each" "count,distinct,min,max=$got"
done
bad=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and stream='audit' and object::int <> number")
[ "$bad" = "0" ]
check $? "audit: the stored items are in the order of the log (record number = item number)" "out of place=$bad"
bad=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and stream='beads' and (object::int <> number or kind <> 'event' or subject <> 'system:0a1b2c3d-0000-4000-8000-000000000001')")
[ "$bad" = "0" ]
check $? "beads: the three events are in journal order, with the database's identity" "wrong=$bad"
bad=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and stream='kb' and (subject is null or object is null)")
[ "$bad" = "0" ]
check $? "kb: every change is indexed by its system and its fact or document" "unindexed=$bad"
kinds=$(psql_q "select string_agg(kind || ':' || subject, ',' order by number) from sync_item where device_id='$DEVICE' and stream='incidents'")
[ "$kinds" = "incident:inc-e2e-1,incident:inc-e2e-2,incident_state:inc-e2e-2" ]
check $? "incidents: two incidents and the decision about the second, by incident id" "$kinds"
FLAGS=$(psql_q "select coalesce(string_agg(kind || ':' || stream, ','), '') from sync_flag where device_id='$DEVICE'")
[ -z "$FLAGS" ]
check $? "the audit items produced no chain break, and the server flagged nothing (no conflict, no secret)" "flags=$FLAGS"
REJ=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and rejected_rule is not null")
[ "$REJ" = "0" ]
check $? "the server refused no item" "rejected=$REJ"
N=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and payload::text like '%$SECRET%'")
[ "$N" = "0" ]
check $? "no stored payload contains the fake secret" "found in $N"
LEFT=$(grep -rl --binary-files=text -F "$SECRET" "$DATA/queue" "$DATA/feed" "$DATA/audit" 2>/dev/null | wc -l)
[ "$LEFT" = "0" ]
check $? "the fake secret is not in the queue file, the cursor file or the audit log either" "files=$LEFT"
psql_q "select payload::text from sync_item where device_id='$DEVICE' and stream='beads' and number=1" | grep -q 'REDACTED:'
check $? "beads: the issue text reached the server with the marker in place of the secret"

# ---- a second pump and upload add nothing ----
BEFORE=$(psql_q "select count(*) from sync_item where device_id='$DEVICE'")
OUT=$(drv pump --dir "$DATA" --device "$DEVICE" 2>&1)
echo "$OUT" | grep -q '^enqueued=0$'
check $? "a second pump enqueued nothing" "$OUT"
drv upload --dir "$DATA" --server "$E2E_BASE_URL" --token-file "$TOKEN" >/dev/null 2>&1
AFTER=$(psql_q "select count(*) from sync_item where device_id='$DEVICE'")
[ "$BEFORE" = "$AFTER" ] && [ "$AFTER" = "$WANT" ]
check $? "a second upload added nothing ($AFTER items)" "before=$BEFORE after=$AFTER want=$WANT"

# ---- a kill between an enqueue and the cursor write ----
drv append --dir "$DATA" --device "$DEVICE" >/dev/null 2>&1; RC=$?
[ "$RC" = "0" ]
check $? "one more audit record, kb note and Beads issue were made" "rc=$RC"
CUR_BEFORE=$(python3 -c "import json,sys; print(json.load(open('$DATA/feed/feed-cursor.json'))['audit']['queued'])")
OUT=$(drv pump --dir "$DATA" --device "$DEVICE" --crash-at audit 2>&1); RC=$?
echo "$OUT" | grep -q '^CRASH after the enqueue of Audit'
check $? "the process ended between the audit enqueue and the cursor write" "rc=$RC"
[ "$RC" != "0" ]
check $? "the process did not exit normally (abort)" "rc=$RC"
CUR_AFTER=$(python3 -c "import json,sys; print(json.load(open('$DATA/feed/feed-cursor.json'))['audit']['queued'])")
STATUS=$(drv status --dir "$DATA")
echo "$STATUS" | grep -q "^audit queued=$((AUDIT_LINES + 1)) "
check $? "the item was in the queue while the cursor still said the old number" "cursor=$CUR_AFTER (was $CUR_BEFORE) $(echo "$STATUS" | head -1)"
[ "$CUR_AFTER" = "$CUR_BEFORE" ]
check $? "the cursor file was not changed by the killed run" "cursor=$CUR_AFTER"
OUT=$(drv pump --dir "$DATA" --device "$DEVICE" 2>&1); RC=$?
echo "$OUT" | sed 's/^/#   /'
echo "$OUT" | grep -q '^WARNING audit: 1 items were already in the queue' && echo "$OUT" | grep -q '^enqueued=2$' && ! echo "$OUT" | grep -q '^ERROR'
check $? "after the restart the repeated audit record was recognised, not enqueued again (2 new items: the note and the issue)" "rc=$RC"
drv upload --dir "$DATA" --server "$E2E_BASE_URL" --token-file "$TOKEN" >/dev/null 2>&1
for entry in "audit:$((AUDIT_LINES + 1))" "kb:$((KB_LINES + 1))" "beads:$((WANT_BEADS + 1))" "incidents:3"; do
  stream=${entry%%:*}; want=${entry##*:}
  got=$(stream_stat "$stream")
  [ "$got" = "$want,$want,1,$want" ]
  check $? "after the kill the server holds $stream numbers 1..$want once each" "count,distinct,min,max=$got"
done
D=$(psql_q "select count(*) - count(distinct object) from sync_item where device_id='$DEVICE' and stream='audit'")
[ "$D" = "0" ]
check $? "no audit record is stored twice (every record number appears once)" "repeats=$D"
FLAGS=$(psql_q "select coalesce(string_agg(kind || ':' || stream, ','), '') from sync_flag where device_id='$DEVICE'")
[ -z "$FLAGS" ]
check $? "still no chain break and no flag after the kill and the restart" "flags=$FLAGS"
N=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and payload::text like '%$SECRET%'")
[ "$N" = "0" ]
check $? "still no stored payload contains the fake secret" "found in $N"

# ---- the project's own .beads was not used ----
CHANGED=$(find "$ROOT/.beads" -type f -newer "$MARK" -not -path '*/noms/*' -not -name last-touched -not -name '*.lock' -not -path '*/temptf*' 2>/dev/null | wc -l)
[ "$CHANGED" = "0" ]
check $? "the project's own .beads has no file changed during the run (the owner's tools may touch its volatile storage)" "changed=$CHANGED"

echo "# $FAILS failed"
[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -15 "$FIXTURE_TMP/server.log"; }
exit $((FAILS>0))
