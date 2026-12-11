#!/usr/bin/env bash
# Single sign-on by delegation: runs tests/e2e-delegation.mjs against the fixture of tests/fixture.sh with its own container
# (partnerit-test-delegation-pg, removed at the end). The server runs with a 20 s limit on the delegating core's ticket age
# so that the "stale ticket" case does not need a two-minute wait.
set -uo pipefail
cd "$(dirname "$0")/.."
export FIXTURE_PG=partnerit-test-delegation-pg FIXTURE_PG_PORT=54892 FIXTURE_SERVER_PORT=38492
export FIXTURE_LOCK=${XDG_RUNTIME_DIR:-/tmp}/partnerit-test-delegation.lock
export DELEGATION_MAX_TICKET_AGE_SECONDS=20
source tests/fixture.sh
trap fixture_down EXIT
fixture_up || exit 1
node tests/e2e-delegation.mjs
rc=$?
# The grants' sessions that expired without a redemption are removed by the clean-up that runs when the server starts.
psql_() { docker exec "$FIXTURE_PG" psql -U postgres -d partnerit_test -Atc "$1"; }
open_sessions=$(psql_ "select count(*) from device_delegation d join session s on s.id = d.session_id")
psql_ "update session set expires_at = now() - interval '1 minute' where id in (select session_id from device_delegation)" >/dev/null
fixture_stop_server && fixture_start_server
left=$open_sessions
for _ in $(seq 1 20); do left=$(psql_ "select count(*) from device_delegation d join session s on s.id = d.session_id"); [ "$left" = 0 ] && break; sleep 0.5; done
if [ "$open_sessions" -gt 0 ] && [ "$left" = 0 ]; then echo "PASS: the clean-up at start removed $open_sessions expired grant sessions"; else echo "FAIL: grant sessions before the clean-up: $open_sessions, after: $left"; rc=1; fi
tail -5 "$FIXTURE_TMP/server.log"
exit $rc
