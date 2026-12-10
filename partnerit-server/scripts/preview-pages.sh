#!/usr/bin/env bash
# Preview of the server's pages with realistic data: a throwaway PostgreSQL container, the migration step, the server
# bound to 127.0.0.1 in English and in Polish, and the data of tests/preview-data.mjs loaded through the real
# endpoints. Everything is removed when the preview stops. Nothing here is for production.
#
#   npm run preview:pages                 production build, English on :38493 and Polish on :38494; stops with Ctrl-C
#   npm run preview:pages -- --dev        `nuxt dev` instead of the build (one language: PREVIEW_LANG, English by default)
#   npm run preview:pages -- rebuild      rebuild and restart the servers of a running preview (the data stays)
#   npm run preview:pages -- stop         stop a preview that runs in another terminal
#   npm run preview:pages -- code <name>  address, fake password and current code of a preview account (admin, manager,
#                                         operatorA, operatorB, lead, banned)
#
# The container is named partnerit-preview-pg and published on 127.0.0.1 only. Builds and servers run through
# scripts/run-limited.sh (memory cap; the build also waits for the workstation's heavy-build lock).
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$(cd .. && pwd)
PG=partnerit-preview-pg
PG_PORT=54893
PORT_EN=38493
PORT_PL=38494
DIR="$PWD/tmp/preview"   # git-ignored: the state of the running preview, the server logs
STATE="$DIR/state.json"

LIM=()
HEAVY=()
if [ -x "$ROOT/scripts/run-limited.sh" ]; then
  LIM=("$ROOT/scripts/run-limited.sh")
  HEAVY=("$ROOT/scripts/run-limited.sh" --heavy)
fi

case "${1:-}" in
  code)
    [ -f "$STATE" ] || { echo "no preview is running"; exit 1; }
    PREVIEW_STATE_FILE="$STATE" exec node tests/preview-data.mjs code "${2:-}"
    ;;
  stop|rebuild)
    [ -f "$DIR/pid" ] && kill -0 "$(cat "$DIR/pid")" 2>/dev/null || { echo "no preview is running"; exit 1; }
    [ "$1" = stop ] && kill -TERM "$(cat "$DIR/pid")" || kill -USR1 "$(cat "$DIR/pid")"
    exit 0
    ;;
esac
DEV=0
[ "${1:-}" = --dev ] && DEV=1

mkdir -p "$DIR"
[ -f "$DIR/pid" ] && kill -0 "$(cat "$DIR/pid")" 2>/dev/null && { echo "a preview is already running (npm run preview:pages -- stop)"; exit 1; }
echo $$ >"$DIR/pid"

SERVERS=()
stop_servers() {
  for pid in "${SERVERS[@]}"; do kill -- -"$pid" 2>/dev/null; done
  SERVERS=()
}
cleanup() {
  trap - EXIT INT TERM
  stop_servers
  docker stop "$PG" >/dev/null 2>&1   # started with --rm: stopping removes it
  rm -f "$DIR/pid" "$STATE" "$DIR/admin-totp"
  echo "# preview stopped"
}
trap cleanup EXIT
trap 'exit 0' INT TERM

port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
for port in "$PG_PORT" "$PORT_EN" "$PORT_PL"; do port_free "$port" || { echo "port $port is in use"; exit 1; }; done

# Values that exist only for this preview: a fake database password and a random secret kept in memory.
export DATABASE_URL="postgres://postgres:preview-only-fake-pg-password@127.0.0.1:$PG_PORT/partnerit_preview"
export AUTH_SECRET; AUTH_SECRET=$(head -c 32 /dev/urandom | base64)
unset NODE_ENV

echo "# starting PostgreSQL ($PG, 127.0.0.1:$PG_PORT)"
docker stop "$PG" >/dev/null 2>&1
docker run -d --rm --name "$PG" -p "127.0.0.1:$PG_PORT:5432" -e POSTGRES_PASSWORD=preview-only-fake-pg-password -e POSTGRES_DB=partnerit_preview postgres:17-alpine >/dev/null || { echo "PostgreSQL did not start"; exit 1; }
# Over TCP, not the Unix socket: see the same wait in tests/fixture.sh (the image's temporary initialisation server).
for _ in $(seq 1 60); do docker exec "$PG" pg_isready -h 127.0.0.1 -U postgres -d partnerit_preview >/dev/null 2>&1 && break; sleep 0.5; done
docker exec "$PG" pg_isready -h 127.0.0.1 -U postgres -d partnerit_preview >/dev/null 2>&1 || { echo "PostgreSQL is not ready"; exit 1; }

build() {
  [ "$DEV" = 1 ] && return 0
  echo "# building the server"
  "${HEAVY[@]}" npx nuxt build >"$DIR/build.log" 2>&1 || { echo "the build failed"; tail -30 "$DIR/build.log"; return 1; }
}

# One server process per language: the interface language comes from LANG of the process (app/plugins/locale.ts).
# TRUST_PROXY lets the data loader and the screenshot script name a different client address per sign-in, so that the
# rate limiter does not count them as one visitor.
start_server() { # <port> <LANG> <log>
  local port=$1 lang=$2 log=$3
  if [ "$DEV" = 1 ]; then
    BASE_URL="http://127.0.0.1:$port" LANG="$lang" TRUST_PROXY=true setsid "${LIM[@]}" npx nuxt dev --host 127.0.0.1 --port "$port" >"$log" 2>&1 &
  else
    BASE_URL="http://127.0.0.1:$port" LANG="$lang" NITRO_HOST=127.0.0.1 NITRO_PORT="$port" TRUST_PROXY=true setsid "${LIM[@]}" node .output/server/index.mjs >"$log" 2>&1 &
  fi
  SERVERS+=($!)
  for _ in $(seq 1 240); do curl -s "http://127.0.0.1:$port/api/health" 2>/dev/null | grep -Eq '"status": ?"ok"' && return 0; sleep 0.5; done
  echo "the server on port $port did not become healthy"; tail -20 "$log"; return 1
}
start_servers() {
  if [ "$DEV" = 1 ]; then
    start_server "$PORT_EN" "${PREVIEW_LANG:-en_US.UTF-8}" "$DIR/server-en.log" || return 1
  else
    start_server "$PORT_EN" en_US.UTF-8 "$DIR/server-en.log" || return 1
    start_server "$PORT_PL" pl_PL.UTF-8 "$DIR/server-pl.log" || return 1
  fi
}

build || exit 1
echo "# migrating and creating the first administrator"
"${LIM[@]}" npm run migrate >"$DIR/migrate.log" 2>&1 || { echo "the migration failed"; cat "$DIR/migrate.log"; exit 1; }
BASE_URL="http://127.0.0.1:$PORT_EN" "${LIM[@]}" npx tsx tests/seed.ts "$DIR/admin-totp" >"$DIR/seed.log" 2>&1 || { echo "seeding failed"; cat "$DIR/seed.log"; exit 1; }
start_servers || exit 1
echo "# loading the preview data"
PREVIEW_BASE_URL="http://127.0.0.1:$PORT_EN" PREVIEW_ADMIN_TOTP_FILE="$DIR/admin-totp" PREVIEW_STATE_FILE="$STATE" "${LIM[@]}" node tests/preview-data.mjs load || exit 1

ready() {
  echo "# ready: http://127.0.0.1:$PORT_EN (English)$([ "$DEV" = 1 ] || echo ", http://127.0.0.1:$PORT_PL (Polish)")"
  echo "# sign-in details of a preview account: npm run preview:pages -- code manager"
}
ready

# Wait until the preview is stopped; `rebuild` (SIGUSR1) builds again and restarts the servers on the same database.
REBUILD=0
trap 'REBUILD=1' USR1
while :; do
  sleep 1 &
  wait $!
  if [ "$REBUILD" = 1 ]; then
    REBUILD=0
    if build; then stop_servers; sleep 1; start_servers && ready; fi
  fi
done
