#!/usr/bin/env bash
# Two-sided end-to-end test of the registry of systems: station A and station B are two real processes of the driver
# crates/feed/examples/e2e_registry.rs, each with its own registry, knowledge base, queue and login, against the real
# server (the fixture of partnerit-server/tests/fixture.sh: PostgreSQL container partnerit-test-auth-pg, migration,
# production build on 127.0.0.1). A names a system, records a host and its facts and uploads them; B records the same
# machine (same made-up fingerprint) and puts its host in a system of its own ("Operations"), finds A's system on the
# server (the candidate says the host is not in it yet), attaches the host to it as a second placement, adds a fact and a
# note for the placement in A's system, and uploads. The server's registry answer and the descriptions of both systems
# are then checked (the host under both systems, "also in", no collision, the fact in both, the note in A's system only).
# No agent runs; nothing is paid for. One PASS:/FAIL: line per assertion; exit 0 only when every assertion passed.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
SERVER="$ROOT/partnerit-server"
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")

# shellcheck source=/dev/null
source "$SERVER/tests/fixture.sh"
WORK=$(mktemp -d)
cleanup() {
  [ -n "${FIXTURE_TMP:-}" ] && fixture_down
  rm -rf "$WORK"
}
source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
signals_install cleanup

export E2E_WORK="$WORK"   # the helper keeps the test users' TOTP secrets there
FAILS=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILS=$((FAILS+1)); }
check() { if [ "$1" = "0" ]; then pass "$2"; else fail "$2${3:+ ($3)}"; fi; }
helper() { node "$APP/tests/sync/helper.mjs" "$@"; }
psql_q() { docker exec "$E2E_PG_CONTAINER" psql -U postgres -d partnerit_test -Atc "$1"; }
val() { echo "$1" | grep -m1 "^$2=" | cut -d= -f2-; }

echo "# building the driver"
fg_run in_dir "$APP" "${LIM[@]}" cargo build -q -p partnerit-feed --example e2e_registry || { echo "FAIL: the driver did not build"; exit 1; }
DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-feed --example e2e_registry --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_registry"' | tail -1 | cut -d'"' -f4)
[ -x "$DRIVER" ] || { echo "FAIL: the driver executable was not found"; exit 1; }

for _ in $(seq 1 24); do
  _fixture_port_free "$FIXTURE_PG_PORT" && _fixture_port_free "$FIXTURE_SERVER_PORT" && break
  echo "# the server fixture is in use by another run; waiting"; fg_run sleep 15
done
fixture_up || { echo "FAIL: the server fixture did not start"; exit 1; }

helper login registry-a@example.invalid registry-station-a "$WORK/token-a" "$WORK/device-a" >/dev/null || { echo "FAIL: the login of station A did not work"; exit 1; }
helper login registry-b@example.invalid registry-station-b "$WORK/token-b" "$WORK/device-b" >/dev/null || { echo "FAIL: the login of station B did not work"; exit 1; }
DEV_A=$(cat "$WORK/device-a"); DEV_B=$(cat "$WORK/device-b")
drv() { "${LIM[@]}" "$DRIVER" "$@"; }

# ---- station A ----
A=$(drv station-a --dir "$WORK/a" --server "$E2E_BASE_URL" --token-file "$WORK/token-a" --kb-fixtures "$APP/crates/kb/tests/fixtures/linux-handwritten" 2>&1); RC=$?
echo "$A" | sed 's/^/#   A: /'
SYSTEM=$(val "$A" system); HOST_A=$(val "$A" host); FACTS_A=$(val "$A" facts)
[ "$RC" = "0" ] && [ -n "$SYSTEM" ] && [ "${FACTS_A:-0}" -gt 0 ] && [ "$(val "$A" upload)" = "drained" ] && ! echo "$A" | grep -q '^error='
check $? "station A named the system, read $FACTS_A facts of the host and uploaded its registry and knowledge base" "rc=$RC"
REG=$(psql_q "select count(*) from sync_item where device_id='$DEV_A' and stream='registry' and rejected_rule is null")
[ "${REG:-0}" -ge 3 ]
check $? "the server stored A's registry changes ($REG items)"
ROW=$(psql_q "select name || '|' || prefix || '|' || array_to_string(areas, ',') from registry_system where system_id='$SYSTEM'")
[ "$ROW" = "Billing|bil|finance" ]
check $? "the server's registry has A's system with its name, prefix and groups" "$ROW"

# ---- station B ----
B=$(drv station-b --dir "$WORK/b" --server "$E2E_BASE_URL" --token-file "$WORK/token-b" --kb-fixtures "$APP/crates/kb/tests/fixtures/linux-handwritten" 2>&1); RC=$?
echo "$B" | sed 's/^/#   B: /'
HOST_B=$(val "$B" host); OWN=$(val "$B" own_system)
[ "$RC" = "0" ] && [ "$(val "$B" lookup)" = "known" ] && echo "$B" | grep -q "^candidate=$SYSTEM name=Billing prefix=bil areas=finance$"
check $? "station B, asking with the fingerprint of the machine, got A's system with its name" "rc=$RC"
echo "$B" | grep -q "^candidate_placed=false candidate_collision=false$"
check $? "before the attach the candidate says B's host is not in A's system yet (placed false), and the system is no collision"
[ -n "$HOST_B" ] && [ "$HOST_B" != "$HOST_A" ] && [ -n "$OWN" ] && [ "$OWN" != "$SYSTEM" ] && [ "$(val "$B" systems)" = "$OWN,$SYSTEM" ]
check $? "B's own host record (another id than A's) has both systems, its own first and then A's, with the same identifier as on the server" "a=$HOST_A b=$HOST_B systems=$(val "$B" systems)"
echo "$B" | grep -q "^created=true facts_added=$FACTS_A notes_added=1 secrets=0$" && [ "$(val "$B" facts)" = "$FACTS_A" ]
check $? "B imported A's $FACTS_A facts and the system's note" "$(echo "$B" | grep '^created=')"
DOC=$(val "$B" document)
[ -f "$DOC" ] && grep -q "Billing" "$DOC" && grep -q "Invoices are printed at night" "$DOC"
check $? "B's regenerated system document names the system and holds A's note" "$DOC"
HDOC=$(val "$B" host_document)
[ -f "$HDOC" ] && grep -q "web01" "$HDOC"
check $? "B's host document was regenerated from the imported facts" "$HDOC"
[ "$(val "$B" second_attach_unchanged)" = "true" ]
check $? "attaching a second time changed nothing (registry, knowledge base and document)"
echo "$B" | grep -q "^note_in_a_system_document=true note_in_own_system_document=false$" && echo "$B" | grep -q "^note_counts a=1 own=0$"
check $? "B's note for the placement in A's system is in that system's document and its placement only, not in B's own system"
[ "$(val "$B" upload)" = "drained" ] && ! echo "$B" | grep -q '^error='
check $? "B uploaded its registry (the adoption) without an error"

# ---- what the server knows now ----
DL=$(psql_q "select count(*) from registry_download where device_id='$DEV_B' and system_id='$SYSTEM'")
[ "$DL" = "2" ]
check $? "the server recorded B's downloads (one per attach)" "downloads=$DL"
ADOPT=$(psql_q "select count(*) from sync_item where device_id='$DEV_B' and stream='registry' and kind='system_adopted' and subject='$SYSTEM'")
[ "$ADOPT" = "1" ]
check $? "B's adoption reached the server as system_adopted" "items=$ADOPT"
OWN_CHANGES=$(val "$B" own_fact_changes)
FACT_ITEMS=$(psql_q "select count(*) from sync_item where device_id='$DEV_B' and stream='kb' and kind in ('fact_added','fact_superseded','fact_gone')")
NOTE_ITEMS=$(psql_q "select count(*) from sync_item where device_id='$DEV_B' and stream='kb' and kind='note_added'")
[ "${OWN_CHANGES:-0}" -gt 0 ] && [ "$FACT_ITEMS" = "$OWN_CHANGES" ] && [ "$NOTE_ITEMS" = "1" ]
check $? "B uploaded only what it recorded itself (its own fact changes and its one note); the imported facts and notes were not echoed" "facts=$FACT_ITEMS/$OWN_CHANGES notes=$NOTE_ITEMS"
ROW=$(psql_q "select name || '|' || created_device_id || '|' || adopted from registry_system where system_id='$SYSTEM'")
[ "$ROW" = "Billing|$DEV_A|false" ]
check $? "the server keeps A as the creator after B's adoption" "$ROW"
HOSTS=$(psql_q "select count(*) from registry_placement where system_id='$SYSTEM'")
PLACED_B=$(psql_q "select system_id from registry_placement where host_id='$HOST_B'" | LC_ALL=C sort | paste -sd,)
[ "$HOSTS" = "2" ] && [ "$PLACED_B" = "$(printf '%s\n' "$SYSTEM" "$OWN" | LC_ALL=C sort | paste -sd,)" ]
check $? "the server holds both stations' host records in A's system, and B's record in both of B's systems" "hosts=$HOSTS placed_b=$PLACED_B"

# ---- the server's registry answer and the descriptions of both systems ----
helper registry > "$WORK/registry.json"
helper describe "$WORK/token-a" "$SYSTEM" > "$WORK/desc-a.json"
helper describe "$WORK/token-a" "$OWN" > "$WORK/desc-own.json"
inspect() { REG="$WORK/registry.json" DA="$WORK/desc-a.json" DO="$WORK/desc-own.json" S="$SYSTEM" O="$OWN" HA="$HOST_A" HB="$HOST_B" PN="Station B sees the night job on this host" node -e "$1"; }
inspect '
const fs = require("fs"), e = process.env, j = (f) => JSON.parse(fs.readFileSync(e[f], "utf8"));
const items = j("REG").items, row = (id) => items.find((r) => r.system_id === id);
const order = (h) => (h?.system_ids ?? []).join();
const ok = row(e.S) && row(e.O) && order(row(e.S).hosts.find((h) => h.host_id === e.HB)) === e.O + "," + e.S && order(row(e.O).hosts.find((h) => h.host_id === e.HB)) === e.O + "," + e.S && row(e.S).hosts.some((h) => h.host_id === e.HA);
process.exit(ok ? 0 : 1)'
check $? "the server's registry answer lists B's host under both systems, each with both system identifiers in the order they were added (A's host stays in A's system)"
inspect '
const fs = require("fs"), e = process.env, items = JSON.parse(fs.readFileSync(e.REG, "utf8")).items;
const row = (id) => items.find((r) => r.system_id === id);
const also = (r, other) => (r.shared ?? []).some((c) => c.other_system_id === other && [e.HA, e.HB].includes(c.host_id) && [e.HA, e.HB].includes(c.other_host_id) && c.host_id !== c.other_host_id);
const ok = row(e.S).collision === null && row(e.O).collision === null && also(row(e.S), e.O) && also(row(e.O), e.S);
if (!ok) console.error(JSON.stringify([row(e.S).collision, row(e.S).shared, row(e.O).collision, row(e.O).shared]));
process.exit(ok ? 0 : 1)'
check $? "the registry answer says \"also in\" for the machine in both systems (with both host identifiers) and reports no collision" "$(jq -c '[.items[]|{shared,collision}]' "$WORK/registry.json" 2>/dev/null | cut -c1-400)"
inspect '
const fs = require("fs"), e = process.env, d = (f) => JSON.parse(fs.readFileSync(e[f], "utf8"));
const own = (x) => x.facts.items.filter((f) => f.host_id === e.HB && JSON.stringify(f.value).includes("web-station-b"));
const ok = own(d("DA")).length > 0 && own(d("DO")).length > 0 && d("DA").hosts.some((h) => h.host_id === e.HB) && d("DO").hosts.some((h) => h.host_id === e.HB);
process.exit(ok ? 0 : 1)'
check $? "the fact B recorded on its host appears in the description of both systems"
inspect '
const fs = require("fs"), e = process.env, d = (f) => JSON.parse(fs.readFileSync(e[f], "utf8"));
const has = (x, text) => x.notes.some((n) => n.text === text);
const placed = d("DA").notes.find((n) => n.text === e.PN);
const ok = placed && placed.document_id === "host:" + e.HB && !has(d("DO"), e.PN) && has(d("DA"), "Invoices are printed at night") && !has(d("DO"), "Invoices are printed at night");
process.exit(ok ? 0 : 1)'
check $? "the note B made for the placement is in A's system description only; A's own note is not in B's other system"

echo "# $FAILS failed"
[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -15 "$FIXTURE_TMP/server.log"; }
exit $((FAILS>0))
