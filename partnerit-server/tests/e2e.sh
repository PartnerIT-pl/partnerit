#!/usr/bin/env bash
# End-to-end test of partnerit-server: a PostgreSQL container, the migration step, a production build of the server
# bound to 127.0.0.1, the flows over HTTP (tests/e2e.mjs), and removal of everything at the end, also after a failure.
# Every PASS/FAIL line states the observed behaviour. Exit code 0 only when every assertion passed.
#
# The container is named partnerit-test-server-pg and published on 127.0.0.1 only. Builds and servers run through
# scripts/run-limited.sh (memory cap) when it exists.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$(cd .. && pwd)
PG=partnerit-test-server-pg
PG_PORT=54872
SERVER_PORT=38418
B="http://127.0.0.1:$SERVER_PORT"
TMP=$(mktemp -d)   # outside the repository; holds the server log and the test administrator's TOTP secret
FAILS=0
SERVER_PID=""

LIM=()
# The Nuxt build is a heavy build: with the wrapper it also waits for the workstation's heavy-build lock (`--heavy`).
# When this script itself runs under `run-limited.sh --heavy`, the wrapper sees that the outer run holds the lock and
# does not wait for it again (PARTNERIT_HEAVY_LOCK_HELD).
HEAVY=()
if [ -x "$ROOT/scripts/run-limited.sh" ]; then
  LIM=("$ROOT/scripts/run-limited.sh")
  HEAVY=("$ROOT/scripts/run-limited.sh" --heavy)
fi
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILS=$((FAILS+1)); }

# SIGINT, SIGTERM and SIGHUP clean up at once, also while the lock is awaited or a build runs (job-4lj.130). Until this run
# holds the lock the cleanup removes only its own temporary directory: the container below may be another run's.
source "$ROOT/partnerit-app/tests/lib/signals.sh"
cleanup() { rm -rf "$TMP"; }
signals_install cleanup

# One run at a time on the workstation, across checkouts and worktrees: the container name and the ports are fixed, and
# the clean-up of a second run would remove the first run's database. A second run waits for the first to finish.
if command -v flock >/dev/null 2>&1; then
  exec 9>"${PARTNERIT_SERVER_TEST_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/partnerit-test-server.lock}"
  if ! flock -n 9; then
    echo "# another run of the server test holds the lock; waiting for it to finish"
    fg_run flock -w "${PARTNERIT_SERVER_TEST_LOCK_WAIT:-3600}" 9 || { echo "FAIL: another run of the server test still holds the lock"; rm -rf "$TMP"; exit 1; }
  fi
fi

cleanup() {   # replaces the early one: this run now holds the lock, so the container and the server are its own
  [ -n "$SERVER_PID" ] && kill -- -"$SERVER_PID" 2>/dev/null
  docker rm -fv "$PG" >/dev/null 2>&1
  rm -rf "$TMP"
}

port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
port_free "$PG_PORT" || { echo "FAIL: port $PG_PORT is in use"; exit 1; }
port_free "$SERVER_PORT" || { echo "FAIL: port $SERVER_PORT is in use"; exit 1; }

# Values that exist only for this test run: fake database password, random secret kept in memory.
export DATABASE_URL="postgres://postgres:test-only-fake-pg-password@127.0.0.1:$PG_PORT/partnerit_test"
export AUTH_SECRET; AUTH_SECRET=$(head -c 32 /dev/urandom | base64)
export BASE_URL="$B"
unset NODE_ENV   # the production build must not depend on it (rate limiter, secret check)

echo "# starting PostgreSQL ($PG, 127.0.0.1:$PG_PORT)"
docker rm -fv "$PG" >/dev/null 2>&1
fg_run docker run -d --name "$PG" -p "127.0.0.1:$PG_PORT:5432" -e POSTGRES_PASSWORD=test-only-fake-pg-password -e POSTGRES_DB=partnerit_test postgres:17-alpine >/dev/null || { echo "FAIL: PostgreSQL did not start"; exit 1; }
# Over TCP, not the Unix socket: see the same wait in tests/fixture.sh (the image's temporary initialisation server).
# Readiness is a real query over TCP: pg_isready can pass in the gap before the image's restart after its
# initialisation, and the migration then fails. The limit is PARTNERIT_PG_WAIT seconds (default 90).
PG_WAIT=${PARTNERIT_PG_WAIT:-90}
for _ in $(seq 1 $((PG_WAIT * 2))); do docker exec "$PG" psql -h 127.0.0.1 -U postgres -d partnerit_test -tAc 'select 1' 2>/dev/null | grep -qx 1 && PG_UP=1 && break; sleep 0.5; done
[ -n "${PG_UP:-}" ] || { echo "FAIL: PostgreSQL did not answer a query within $PG_WAIT s"; exit 1; }

echo "# building the server"
fg_run "${HEAVY[@]}" npx nuxt build >"$TMP/build.log" 2>&1 || { echo "FAIL: build"; tail -30 "$TMP/build.log"; exit 1; }

# The production server, started through the memory cap. TRUST_PROXY lets the test play the reverse proxy: it sends a
# different X-Forwarded-For per simulated client, so the rate limiter treats the clients separately.
cat >"$TMP/serve.sh" <<SERVE
#!/usr/bin/env bash
cd "$PWD"
exec env NITRO_HOST=127.0.0.1 NITRO_PORT=$SERVER_PORT TRUST_PROXY=true REFRESH_REUSE_SECONDS=3 DELEGATION_MAX_TICKET_AGE_SECONDS=20 ${LIM[*]:-} node .output/server/index.mjs
SERVE
chmod +x "$TMP/serve.sh"

# --- empty database: the server must refuse to start and say what to do ---
fg_run timeout 90 "$TMP/serve.sh" >"$TMP/empty.log" 2>&1
RC=$?
if [ $RC -ne 0 ] && [ $RC -ne 124 ] && grep -q 'npm run migrate' "$TMP/empty.log"; then
  pass "starting the server against an empty database fails (exit code $RC) with the message: $(grep -m1 'npm run migrate' "$TMP/empty.log" | cut -c1-150)"
else
  fail "starting against an empty database did not fail with the migration message (exit code $RC)"; tail -5 "$TMP/empty.log"
fi

echo "# migrating"
fg_run "${LIM[@]}" npm run migrate >"$TMP/migrate.log" 2>&1 || { echo "FAIL: migration"; cat "$TMP/migrate.log"; exit 1; }
fg_run "${LIM[@]}" npx tsx tests/seed.ts "$TMP/admin-totp" >"$TMP/seed.log" 2>&1 || { echo "FAIL: seeding"; cat "$TMP/seed.log"; exit 1; }

echo "# starting the production build on $B"
setsid "$TMP/serve.sh" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 60); do curl -s "$B/api/health" 2>/dev/null | grep -q '"status":"ok"' && break; sleep 0.5; done
curl -s "$B/api/health" | grep -q '"status":"ok"' || { echo "FAIL: the server did not become healthy"; tail -20 "$TMP/server.log"; exit 1; }

E2E_BASE_URL="$B" E2E_PG_CONTAINER="$PG" E2E_ADMIN_TOTP_FILE="$TMP/admin-totp" E2E_REUSE_SECONDS=3 fg_run "${LIM[@]}" node tests/e2e.mjs
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The interface language rules (Accept-Language parsing, precedence of the stored choice) that need no server.
fg_run "${LIM[@]}" npx tsx tests/locale-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# Query-string parsing of the manager API (inclusive end of a date-only `to`, page bounds); needs no server.
fg_run "${LIM[@]}" npx tsx tests/params-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The error codes of the manager and administration API and the page's map from a code to a text; needs no server.
fg_run "${LIM[@]}" npx tsx tests/refusal-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The order of the hosts of a system in a registry lookup (most recently seen first, ties by host id).
fg_run "${LIM[@]}" npx tsx tests/registry-order-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The clone marks of the registry hosts (same key, another machine name; unreadable clones are only counted).
fg_run "${LIM[@]}" npx tsx tests/duplicates-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The labels a device reports at registration (host, account), without a server.
fg_run "${LIM[@]}" npx tsx tests/device-labels-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# Synchronisation intake: checks that need no server (tokens, secret rules, validation), then the HTTP scenarios.
fg_run "${LIM[@]}" npx tsx tests/sync-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# Read models of the manager's views: the folding rules without a server, then the manager API over uploads of all four
# streams. This scenario runs before the intake scenario below because it counts everything in the database.
fg_run "${LIM[@]}" npx tsx tests/models-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# The registry fold against the database, in transactions that are rolled back (nothing stays).
fg_run "${LIM[@]}" npx tsx tests/registry-fold.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/workspace-limits-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/request-limits-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/deletion-authority-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/access-deletion-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Clusters and cloud accounts: the items the application writes (recorded by its feed crate), folded, filtered by scope, related by evidence.
fg_run "${LIM[@]}" npx tsx tests/clusters-fold.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# No quantity limit on notes and scopes: whole in the models and whole when another core reads them.
fg_run "${LIM[@]}" npx tsx tests/limits-check.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# How the pages read the facts of clusters and accounts (keys into tables), without a server.
fg_run "${LIM[@]}" npx tsx tests/target-facts-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# The pages' components: invisible characters, a sign-out that failed, the query of the sign-in page, the texts of incidents.
fg_run "${LIM[@]}" npx tsx tests/pages-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Agents' facts: the fold and the fact list over them, also in rolled-back transactions.
fg_run "${LIM[@]}" npx tsx tests/agent-facts-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/isolation-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Text the models cut is cut at whole characters: a label cut inside a surrogate pair is folded, and a rebuild replays it.
fg_run "${LIM[@]}" npx tsx tests/text-cut-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# The routes of the authentication library a session reaches: the TOTP secret and new backup codes stay closed, and the setup still works.
fg_run "${LIM[@]}" npx tsx tests/auth-routes-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Revoking a window key withdraws the open delegation codes of its user.
fg_run "${LIM[@]}" npx tsx tests/window-key-revoke-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# A core retires the copies of its refresh token: a copy is refused and ends nothing, the core's own login goes on.
fg_run "${LIM[@]}" npx tsx tests/retire-tokens-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# A device's key is registered once, and a login on the device needs its proof from then on.
fg_run "${LIM[@]}" npx tsx tests/device-key-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# A batch is stored only while its device and user are still allowed, checked inside the write.
fg_run "${LIM[@]}" npx tsx tests/batch-revocation-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# The author of a note or an agent's fact is the account whose device brought it.
fg_run "${LIM[@]}" npx tsx tests/author-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/record-owner-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Deleting an account folds again only what it owned, with the rows of a full rebuild.
fg_run "${LIM[@]}" npx tsx tests/release-records-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/first-reporter-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/fact-value-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/key-cache-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Access entries: the check of a fact of the family access.*, the person's and an agent's fact of one key, and the entries on the read side.
fg_run "${LIM[@]}" npx tsx tests/access-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# The server's lists of the family access.* are the application's (crates/kb/src/access.rs).
fg_run "${LIM[@]}" npx tsx tests/access-drift-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Resetting an invitation: the old password, sessions and tokens of the account stop working.
fg_run "${LIM[@]}" npx tsx tests/invitation-reset-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/revocation-floor-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# The request guard and the bound on client-chosen times in the shared models.
fg_run "${LIM[@]}" npx tsx tests/request-guard-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
fg_run "${LIM[@]}" npx tsx tests/future-time-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
# Unfinished device registrations: the cap per client address and the global one, in a rolled-back transaction.
fg_run "${LIM[@]}" npx tsx tests/pending-devices-unit.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))
E2E_BASE_URL="$B" E2E_PG_CONTAINER="$PG" E2E_ADMIN_TOTP_FILE="$TMP/admin-totp" fg_run "${LIM[@]}" node tests/e2e-manager.mjs
[ $? -eq 0 ] || FAILS=$((FAILS+1))

E2E_BASE_URL="$B" E2E_ADMIN_TOTP_FILE="$TMP/admin-totp" fg_run "${LIM[@]}" node tests/e2e-sync.mjs
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The registry of systems: upload, the device lookup and download, the manager's registry views (it runs a rebuild).
E2E_BASE_URL="$B" E2E_ADMIN_TOTP_FILE="$TMP/admin-totp" fg_run "${LIM[@]}" node tests/e2e-registry.mjs
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# Single sign-on by delegation: the endpoint, its refusals, the withdrawal of open codes (the server runs with a 20 s age limit).
E2E_BASE_URL="$B" E2E_PG_CONTAINER="$PG" E2E_ADMIN_TOTP_FILE="$TMP/admin-totp" fg_run "${LIM[@]}" node tests/e2e-delegation.mjs
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The models the intake built, item by item, over every scenario above, against a rebuild from the stored items alone.
fg_run "${LIM[@]}" npx tsx tests/models-check.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# The context of an incident (excerpt, subject, tool) through the database: intake, visibility, carry-over. Runs last: it adds its own device's items.
fg_run "${LIM[@]}" npx tsx tests/incident-context-check.ts
[ $? -eq 0 ] || FAILS=$((FAILS+1))

# No scenario above may leave a stack trace in the server log (an unhandled error in a handler or a body reader).
if grep -qE '^\s+at |Unhandled|UnhandledPromiseRejection' "$TMP/server.log"; then
  fail "the server log holds a stack trace or an unhandled error"; grep -n -B3 -A8 -E '^\s+at |Unhandled' "$TMP/server.log" | head -40
else
  pass "the server log holds no stack trace and no unhandled error"
fi

# A request to an API path no route answers must not reach the page renderer (it logs a router warning, VUE_ROUTER_R0004).
if grep -q 'VUE_ROUTER_R0004' "$TMP/server.log"; then
  fail "the server log holds a router warning: an API request reached the page renderer"; grep -n 'VUE_ROUTER_R0004' "$TMP/server.log" | head -5
else
  pass "no API request reached the page renderer (no router warning in the server log)"
fi

[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -15 "$TMP/server.log"; }
exit $((FAILS>0))
