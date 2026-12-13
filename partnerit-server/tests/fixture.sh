#!/usr/bin/env bash
# A server fixture for tests of other components: a PostgreSQL container, the migration step, the test seeder and the
# production build of the server on 127.0.0.1 (the same steps as tests/e2e.sh). Source this file:
#
#   source partnerit-server/tests/fixture.sh
#   trap fixture_down EXIT
#   fixture_up || exit 1            # exports E2E_BASE_URL, E2E_PG_CONTAINER, E2E_ADMIN_TOTP_FILE, FIXTURE_TMP
#   fixture_stop_server; fixture_start_server   # to test behaviour without the server
#
# Running it as a program removes a container that an interrupted run left behind:  tests/fixture.sh down
#
# Containers are named partnerit-test-auth-* and published on 127.0.0.1 only; the database password is visibly fake. The
# existing .output build is reused when no server source is newer than it. Builds and servers run through
# scripts/run-limited.sh (memory cap) when it exists; exit code 137 there means the cap killed the process.
#
# Signals (job-4lj.130): the long steps of fixture_up run through `fg_run`, so a script that sources
# partnerit-app/tests/lib/signals.sh before this file (and installs its handlers) is stopped by SIGTERM at once, also
# during the build. Without that library `fg_run` runs the command in the foreground, as before.
declare -F fg_run >/dev/null || fg_run() { "$@"; }
declare -F in_dir >/dev/null || in_dir() { cd "$1" && shift && "$@"; }
FIXTURE_SERVER_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FIXTURE_ROOT=$(cd "$FIXTURE_SERVER_DIR/.." && pwd)
FIXTURE_PG=${FIXTURE_PG:-partnerit-test-auth-pg}
FIXTURE_PG_PORT=${FIXTURE_PG_PORT:-54881}
FIXTURE_SERVER_PORT=${FIXTURE_SERVER_PORT:-38481}
FIXTURE_PG_WAIT=${FIXTURE_PG_WAIT:-90}   # seconds to wait for PostgreSQL to answer a query
FIXTURE_TMP=""
FIXTURE_SERVER_PID=""
# One run at a time: the container name and the ports are fixed, so a second run waits for the first (up to
# FIXTURE_LOCK_WAIT seconds) instead of failing on a busy port, and fixture_down removes only what this shell started.
# Before this lock a run that found the ports busy removed the other run's PostgreSQL container in its cleanup trap.
FIXTURE_LOCK=${FIXTURE_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/partnerit-test-auth-fixture.lock}
FIXTURE_LOCK_WAIT=${FIXTURE_LOCK_WAIT:-900}
FIXTURE_LOCK_FD=""
FIXTURE_OWNED=""
FIXTURE_LIM=()
# The Nuxt build is a heavy build: with the wrapper it also waits for the workstation's heavy-build lock (`--heavy`).
FIXTURE_HEAVY=()
if [ -x "$FIXTURE_ROOT/scripts/run-limited.sh" ]; then
  FIXTURE_LIM=("$FIXTURE_ROOT/scripts/run-limited.sh")
  FIXTURE_HEAVY=("$FIXTURE_ROOT/scripts/run-limited.sh" --heavy)
fi

_fixture_port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

fixture_stop_server() {
  [ -n "$FIXTURE_SERVER_PID" ] && kill -- -"$FIXTURE_SERVER_PID" 2>/dev/null
  FIXTURE_SERVER_PID=""
  for _ in $(seq 1 40); do _fixture_port_free "$FIXTURE_SERVER_PORT" && return 0; sleep 0.25; done
  echo "fixture: the server did not release port $FIXTURE_SERVER_PORT" >&2
  return 1
}

fixture_start_server() {
  _fixture_port_free "$FIXTURE_SERVER_PORT" || { echo "fixture: port $FIXTURE_SERVER_PORT is in use" >&2; return 1; }
  # The server does not inherit the lock: a server left behind by a killed run must not hold it.
  if [ -n "$FIXTURE_LOCK_FD" ]; then
    setsid "$FIXTURE_TMP/serve.sh" >>"$FIXTURE_TMP/server.log" 2>&1 {FIXTURE_LOCK_FD}>&- &
  else
    setsid "$FIXTURE_TMP/serve.sh" >>"$FIXTURE_TMP/server.log" 2>&1 &
  fi
  FIXTURE_SERVER_PID=$!
  for _ in $(seq 1 80); do curl -s "$E2E_BASE_URL/api/health" 2>/dev/null | grep -q '"status":"ok"' && return 0; sleep 0.5; done
  echo "fixture: the server did not become healthy" >&2
  tail -20 "$FIXTURE_TMP/server.log" >&2
  return 1
}

fixture_down() {
  # Nothing of this shell is up (fixture_up was not called, or it failed before it owned the fixture): leave the
  # container and the ports alone, they may be another run's.
  if [ -n "$FIXTURE_OWNED" ]; then
    fixture_stop_server >/dev/null 2>&1
    docker rm -fv "$FIXTURE_PG" >/dev/null 2>&1
    [ -n "$FIXTURE_TMP" ] && rm -rf "$FIXTURE_TMP"
    FIXTURE_TMP=""
    FIXTURE_OWNED=""
  fi
  if [ -n "$FIXTURE_LOCK_FD" ]; then
    exec {FIXTURE_LOCK_FD}>&-
    FIXTURE_LOCK_FD=""
  fi
  return 0
}

fixture_up() {
  # A fresh checkout or git worktree has no dependencies; without them the build fails with an unrelated message.
  if [ ! -d "$FIXTURE_SERVER_DIR/node_modules" ]; then
    echo "fixture: $FIXTURE_SERVER_DIR/node_modules is missing: run 'npm ci' there (or, in a git worktree, link node_modules from the main checkout)" >&2
    return 1
  fi
  if command -v flock >/dev/null 2>&1; then
    # Checked first: a failed redirection of a bare `exec` would end a non-interactive shell.
    : >>"$FIXTURE_LOCK" 2>/dev/null || { echo "fixture: cannot write the lock $FIXTURE_LOCK" >&2; return 1; }
    exec {FIXTURE_LOCK_FD}>"$FIXTURE_LOCK" || { echo "fixture: cannot open the lock $FIXTURE_LOCK" >&2; FIXTURE_LOCK_FD=""; return 1; }
    if ! flock -n "$FIXTURE_LOCK_FD"; then
      echo "# another test run uses the server fixture; waiting up to $FIXTURE_LOCK_WAIT s"
      fg_run flock -w "$FIXTURE_LOCK_WAIT" "$FIXTURE_LOCK_FD" || { echo "fixture: another test run still holds the fixture" >&2; return 1; }
    fi
  fi
  _fixture_port_free "$FIXTURE_PG_PORT" || { echo "fixture: port $FIXTURE_PG_PORT is in use" >&2; return 1; }
  _fixture_port_free "$FIXTURE_SERVER_PORT" || { echo "fixture: port $FIXTURE_SERVER_PORT is in use" >&2; return 1; }
  FIXTURE_OWNED=1
  FIXTURE_TMP=$(mktemp -d)   # outside the repository: the server log, the launcher and the administrator's TOTP secret
  export E2E_BASE_URL="http://127.0.0.1:$FIXTURE_SERVER_PORT"
  export E2E_PG_CONTAINER="$FIXTURE_PG"
  export E2E_ADMIN_TOTP_FILE="$FIXTURE_TMP/admin-totp"
  # Values that exist only for this run. AUTH_SECRET stays the same across a stop and start of the server: it decrypts
  # the signing keys stored in the database.
  export DATABASE_URL="postgres://postgres:test-only-fake-pg-password@127.0.0.1:$FIXTURE_PG_PORT/partnerit_test"
  export AUTH_SECRET; AUTH_SECRET=$(head -c 32 /dev/urandom | base64)
  export BASE_URL="$E2E_BASE_URL"
  unset NODE_ENV

  echo "# starting PostgreSQL ($FIXTURE_PG, 127.0.0.1:$FIXTURE_PG_PORT)"
  docker rm -fv "$FIXTURE_PG" >/dev/null 2>&1
  fg_run docker run -d --name "$FIXTURE_PG" -p "127.0.0.1:$FIXTURE_PG_PORT:5432" -e POSTGRES_PASSWORD=test-only-fake-pg-password -e POSTGRES_DB=partnerit_test postgres:17-alpine >/dev/null || { echo "fixture: PostgreSQL did not start" >&2; return 1; }
  # Readiness is a real query over TCP (`-h 127.0.0.1`), not pg_isready and not the Unix socket: the image first runs a
  # temporary server for its initialisation, which listens on the socket only and is then restarted, and pg_isready
  # can pass in the gap before that restart ("migration failed ... CREATE SCHEMA", seen twice under load). A query that
  # returns a row over TCP can only be answered by the final server. The limit is FIXTURE_PG_WAIT seconds (default 90:
  # a loaded workstation needed more than the former 30).
  local waited=0
  until docker exec "$FIXTURE_PG" psql -h 127.0.0.1 -U postgres -d partnerit_test -tAc 'select 1' 2>/dev/null | grep -qx 1; do
    waited=$((waited + 1))
    if [ "$waited" -gt $((FIXTURE_PG_WAIT * 2)) ]; then
      echo "fixture: PostgreSQL did not answer a query within $FIXTURE_PG_WAIT s (FIXTURE_PG_WAIT)" >&2
      docker logs --tail 20 "$FIXTURE_PG" >&2 2>&1
      return 1
    fi
    sleep 0.5
  done

  local stale=""
  if [ -f "$FIXTURE_SERVER_DIR/.output/server/index.mjs" ]; then
    stale=$(cd "$FIXTURE_SERVER_DIR" && find . \( -path ./node_modules -o -path ./.output -o -path ./.nuxt -o -path ./tests \) -prune -o -type f -newer .output/server/index.mjs -print -quit)
  else
    stale="no build"
  fi
  if [ -n "$stale" ]; then
    echo "# building the server ($stale)"
    fg_run in_dir "$FIXTURE_SERVER_DIR" "${FIXTURE_HEAVY[@]}" npx nuxt build >"$FIXTURE_TMP/build.log" 2>&1 || { echo "fixture: build failed" >&2; tail -30 "$FIXTURE_TMP/build.log" >&2; return 1; }
  else
    echo "# reusing the current server build"
  fi

  echo "# migrating and seeding"
  fg_run in_dir "$FIXTURE_SERVER_DIR" "${FIXTURE_LIM[@]}" npm run migrate >"$FIXTURE_TMP/migrate.log" 2>&1 || { echo "fixture: migration failed" >&2; cat "$FIXTURE_TMP/migrate.log" >&2; return 1; }
  fg_run in_dir "$FIXTURE_SERVER_DIR" "${FIXTURE_LIM[@]}" npx tsx tests/seed.ts "$E2E_ADMIN_TOTP_FILE" >"$FIXTURE_TMP/seed.log" 2>&1 || { echo "fixture: seeding failed" >&2; cat "$FIXTURE_TMP/seed.log" >&2; return 1; }

  # TRUST_PROXY lets a test play the reverse proxy: it sends a different X-Forwarded-For per simulated browser, so the
  # rate limiter treats them separately. The application's own requests come from the socket address.
  cat >"$FIXTURE_TMP/serve.sh" <<SERVE
#!/usr/bin/env bash
cd "$FIXTURE_SERVER_DIR"
exec env NITRO_HOST=127.0.0.1 NITRO_PORT=$FIXTURE_SERVER_PORT TRUST_PROXY=true ${FIXTURE_LIM[*]:-} node .output/server/index.mjs
SERVE
  chmod +x "$FIXTURE_TMP/serve.sh"
  echo "# starting the production build on $E2E_BASE_URL"
  fixture_start_server
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  case "${1:-}" in
    down) docker rm -fv "$FIXTURE_PG" >/dev/null 2>&1; echo "removed $FIXTURE_PG (if it existed)" ;;
    *) echo "usage: source tests/fixture.sh   or   tests/fixture.sh down" >&2; exit 2 ;;
  esac
fi
