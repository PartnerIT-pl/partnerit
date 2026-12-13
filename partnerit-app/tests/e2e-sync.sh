#!/usr/bin/env bash
# End-to-end test of partnerit-sync against the real server: the server fixture (PostgreSQL container partnerit-test-auth-pg, migration,
# seeder, production build on 127.0.0.1), the Rust driver crates/sync/examples/e2e_sync.rs (one command per run, so that
# processes can be killed and started) and tests/sync/helper.mjs (the browser login and the administrator).
# One PASS:/FAIL: line per assertion; exit 0 only when every assertion passed.
#
# 1000 items over three streams are uploaded through: a kill of the uploader in the middle, a batch sent twice, and a
# stop and start of the server. The queue and the token live in a temporary directory; everything is removed at the end.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
SERVER="$ROOT/partnerit-server"
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")

# shellcheck source=/dev/null
source "$SERVER/tests/fixture.sh"
WORK=$(mktemp -d)
UPLOADER_PID=""
HOLD_PID=""
cleanup() {
  [ -n "$UPLOADER_PID" ] && kill -9 "$UPLOADER_PID" 2>/dev/null
  [ -n "$HOLD_PID" ] && kill -9 "$HOLD_PID" 2>/dev/null
  fixture_down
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
rows() { psql_q "select count(*) from sync_item where device_id='$DEVICE'"; }

echo "# building the driver"
fg_run in_dir "$APP" "${LIM[@]}" cargo build -q -p partnerit-sync --example e2e_sync || { echo "FAIL: the driver did not build"; exit 1; }
DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-sync --example e2e_sync --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_sync"' | tail -1 | cut -d'"' -f4)
[ -x "$DRIVER" ] || { echo "FAIL: the driver executable was not found"; exit 1; }

fixture_up || { echo "FAIL: the server fixture did not start"; exit 1; }

TOKEN="$WORK/token"; QUEUE="$WORK/queue"
helper login sync-e2e@example.invalid e2e-sync-laptop "$TOKEN" "$WORK/device" >/dev/null || { echo "FAIL: the test login did not work"; exit 1; }
DEVICE=$(cat "$WORK/device")
# The driver is small and runs without the memory cap: through the wrapper a background pid would be the wrapper's,
# not the driver's, and a kill would leave the driver (and its queue lock) alive. Only the build is capped.
drv() { "$DRIVER" "$@"; }

# ---- the queue: production, durability, one writer ----
drv produce --dir "$QUEUE" --device "$DEVICE" --audit 400 --beads 300 --incidents 300 >/dev/null
STATUS=$(drv status --dir "$QUEUE")
echo "$STATUS" | grep -q '^audit queued=400 acked=0 pending=400' && echo "$STATUS" | grep -q '^beads queued=300' && echo "$STATUS" | grep -q '^incidents queued=300'
check $? "1000 items over three streams are in the queue with their numbers (audit 400, beads 300, incidents 300)" "$STATUS"
"$DRIVER" hold --dir "$QUEUE" --seconds 120 >/dev/null & HOLD_PID=$!
sleep 1
LOCK_OUT=$(drv lock-test --dir "$QUEUE"); LOCK_RC=$?
[ "$LOCK_RC" = "4" ] && echo "$LOCK_OUT" | grep -q 'in use by another process'
check $? "a second process on the same queue is refused with a clear error" "rc=$LOCK_RC $LOCK_OUT"
kill -9 "$HOLD_PID" 2>/dev/null; wait "$HOLD_PID" 2>/dev/null; HOLD_PID=""
LOCK_OUT=$(drv lock-test --dir "$QUEUE"); LOCK_RC=$?
[ "$LOCK_RC" = "0" ]
check $? "after the holder was killed the queue can be opened again (the lock goes with the process)" "rc=$LOCK_RC $LOCK_OUT"

# ---- (b) one batch sent twice ----
DOUBLE=$(drv double-send --dir "$QUEUE" --server "$E2E_BASE_URL" --token-file "$TOKEN" --stream incidents --count 20)
echo "$DOUBLE" | grep -q '^first acked=20 stored=20 duplicate=0$' && echo "$DOUBLE" | grep -q '^second acked=20 stored=0 duplicate=20$'
check $? "(b) a batch sent twice: the second answer says all 20 items are already stored" "$DOUBLE"
[ "$(rows)" = "20" ]
check $? "(b) the server holds the 20 items once" "rows=$(rows)"

# ---- (a) the uploader is killed in the middle and restarted ----
"$DRIVER" upload --dir "$QUEUE" --server "$E2E_BASE_URL" --token-file "$TOKEN" --throttle-ms 300 --batch 20 >"$WORK/upload1.log" 2>&1 &
UPLOADER_PID=$!
for _ in $(seq 1 120); do [ "$(rows)" -ge 150 ] && break; sleep 0.25; done
kill -9 "$UPLOADER_PID" 2>/dev/null; wait "$UPLOADER_PID" 2>/dev/null; UPLOADER_PID=""
AFTER_KILL=$(rows)
[ "$AFTER_KILL" -ge 150 ] && [ "$AFTER_KILL" -lt 1000 ]
check $? "(a) the uploader was killed in the middle of the upload" "server rows=$AFTER_KILL"
STATUS=$(drv status --dir "$QUEUE")
echo "$STATUS" | grep -q '^audit queued=400' && echo "$STATUS" | grep -q '^beads queued=300' && echo "$STATUS" | grep -q '^incidents queued=300'
check $? "(a) the queue file survived the kill with all 1000 items" "$STATUS"

# ---- (c) the server is stopped and started while the restarted uploader works ----
"$DRIVER" upload --dir "$QUEUE" --server "$E2E_BASE_URL" --token-file "$TOKEN" --throttle-ms 300 --batch 20 >"$WORK/upload2.log" 2>&1 &
UPLOADER_PID=$!
for _ in $(seq 1 120); do [ "$(rows)" -ge "$((AFTER_KILL + 100))" ] && break; sleep 0.25; done
fixture_stop_server || FAILS=$((FAILS+1))
sleep 4
fixture_start_server || { echo "FAIL: the server did not start again"; exit 1; }
for _ in $(seq 1 600); do kill -0 "$UPLOADER_PID" 2>/dev/null || break; sleep 0.5; done
if kill -0 "$UPLOADER_PID" 2>/dev/null; then
  fail "(a)(c) the restarted uploader finished"; kill -9 "$UPLOADER_PID"
else
  wait "$UPLOADER_PID"; RC=$?; UPLOADER_PID=""
  [ "$RC" = "0" ] && grep -q '^END Drained' "$WORK/upload2.log"
  check $? "(a)(c) the restarted uploader resumed and ended with the queue drained" "rc=$RC $(tail -2 "$WORK/upload2.log" | tr '\n' ' ')"
fi
grep -q '^EVENT Offline' "$WORK/upload2.log" && grep -q '^EVENT Online' "$WORK/upload2.log"
check $? "(c) the uploader reported the server as offline and then online again" "$(grep -c '^EVENT' "$WORK/upload2.log") events"

# ---- exactly once and in order ----
for entry in audit:400 beads:300 incidents:300; do
  stream=${entry%%:*}; want=${entry##*:}
  got=$(psql_q "select count(*) || ',' || count(distinct number) || ',' || coalesce(min(number),0) || ',' || coalesce(max(number),0) from sync_item where device_id='$DEVICE' and stream='$stream'")
  [ "$got" = "$want,$want,1,$want" ]
  check $? "the server holds $stream numbers 1..$want exactly once" "count,distinct,min,max=$got"
  mismatched=$(psql_q "select count(*) from sync_item where device_id='$DEVICE' and stream='$stream' and coalesce(payload->>'i', payload->>'seq')::int <> number")
  [ "$mismatched" = "0" ]
  check $? "$stream: every stored payload belongs to its number" "mismatched=$mismatched"
  disorder=$(psql_q "select count(*) from (select id, lag(id) over (order by number) as prev_id from sync_item where device_id='$DEVICE' and stream='$stream') t where prev_id > id")
  [ "$disorder" = "0" ]
  check $? "$stream: the items were stored in number order" "out of order=$disorder"
done
[ "$(rows)" = "1000" ]
check $? "1000 items in all arrived on the server" "rows=$(rows)"
BREAKS=$(psql_q "select count(*) from sync_flag where device_id='$DEVICE'")
[ "$BREAKS" = "0" ]
check $? "the audit chain made by the queue's producer is accepted by the server (no flags)" "flags=$BREAKS"
SNAP=$(psql_q "select number from sync_item where device_id='$DEVICE' and stream='beads' and kind='snapshot'")
[ "$SNAP" = "100" ]
check $? "the beads snapshot item is marked on the server" "snapshot at $SNAP"
STATUS=$(drv status --dir "$QUEUE")
# One line per stream; the number of streams grows with the application, so the lines are counted, not assumed.
STREAMS=$(echo "$STATUS" | grep -c 'pending=')
[ "$STREAMS" -ge 5 ] && [ "$(echo "$STATUS" | grep -c 'pending=0 ')" = "$STREAMS" ]
check $? "the queue shows everything acknowledged (pending=0 on every stream)" "$(echo "$STATUS" | tr '\n' ';')"

# ---- a revoked device: the uploader stops with the typed event and keeps its items ----
drv produce --dir "$QUEUE" --device "$DEVICE" --incidents 5 >/dev/null
helper revoke "$DEVICE" >/dev/null
OUT=$(drv upload --dir "$QUEUE" --server "$E2E_BASE_URL" --token-file "$TOKEN" --batch 20 2>&1); RC=$?
[ "$RC" = "3" ] && echo "$OUT" | grep -q '^EVENT Halted(DeviceRevoked)' && echo "$OUT" | grep -q '^END Halted(DeviceRevoked)'
check $? "after the device was revoked the uploader stopped with the typed event Halted(DeviceRevoked)" "rc=$RC $(echo "$OUT" | tr '\n' ' ')"
STATUS=$(drv status --dir "$QUEUE")
echo "$STATUS" | grep -q '^incidents queued=305 acked=300 pending=5'
check $? "the 5 items made after the revocation are still in the queue" "$(echo "$STATUS" | tr '\n' ';')"
[ "$(rows)" = "1000" ]
check $? "nothing more was stored on the server for the revoked device" "rows=$(rows)"

echo "# $FAILS failed"
[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -15 "$FIXTURE_TMP/server.log"; echo "--- upload logs"; tail -5 "$WORK/upload1.log" "$WORK/upload2.log"; }
exit $((FAILS>0))
