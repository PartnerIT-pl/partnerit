#!/usr/bin/env bash
# End-to-end tests of the jumphost: a window on a computer that has no route to the managed machines, a jumphost that has,
# and the cases of the features that cross the two (plan: "Remote cores and the jumphost", paragraph "Test plan").
# Prints one PASS:/FAIL: line per assertion and exits 0 only when all pass. Each case also leaves a result object
# (case, passed, failed, the assertions) in $WORK/<case>.json, printed at the end of the case.
#
# The test bed (every container and network is named partnerit-jh-*, published on 127.0.0.1 only where the host needs it,
# and removed at the end and before the start, also after a failure; the passwords are visibly fake):
#   network partnerit-jh-targets (internal: no route in or out)
#       partnerit-jh-sshd   the SSH target          (tests/sshd, account tester)           port 22
#       partnerit-jh-xrdp   the RDP target          (tests/xrdp)                           port 3389
#       partnerit-jh-vnc    the VNC target          (tests/vnc, authenticated screen)      port 5901
#       partnerit-jh-web    the web test pages      (tests/web)                            ports 8701 (HTTP) and 8702 (HTTPS)
#       partnerit-jh-server the test PartnerIT server (the released image) and partnerit-jh-db, its PostgreSQL   port 3000
#   network partnerit-jh-front (the window's side)
#       partnerit-jh-core   the jumphost (tests/jumphost/Dockerfile.core): account operator (key and fake password),
#                           sshd on 127.0.0.1:<random> of the host, Chromium, Xvnc, tmux; ALSO on the targets network
#       partnerit-jh-client the window's computer (tests/jumphost/Dockerfile.client); on the front network ONLY
#
# Cases (a package that builds a feature adds its case here and runs only it):
#   no-route   (9.14a)  from the client a direct TCP connect to each target and to the server fails, to the jumphost
#                       succeeds; from the jumphost every one of them succeeds.
#   Later cases plug in at the marked places: the program `partnerit-core`, the helpers and `bd` are copied into
#   $CORE_BIN on the jumphost (`docker cp`), the headless window client (9.14c) into $CLIENT_BIN on the client; a case
#   uses `jh_exec`/`client_exec` and the published SSH port of the jumphost ($CORE_SSH_PORT).
#
# PARTNERIT_E2E_ONLY="no-route" (a space-separated list of case names) runs only those cases; without it every case runs.
# PARTNERIT_E2E_KEEP=1 leaves the containers and networks up after the run (for debugging; remove them with
# `tests/e2e-jumphost.sh down`). Run it through scripts/run-limited.sh. `tests/e2e-jumphost.sh down` removes every
# partnerit-jh-* container and network.
set -uo pipefail
APP=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")
ONLY="${PARTNERIT_E2E_ONLY:-}"
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }

NET_TARGETS=partnerit-jh-targets
NET_FRONT=partnerit-jh-front
C_SSHD=partnerit-jh-sshd
C_XRDP=partnerit-jh-xrdp
C_VNC=partnerit-jh-vnc
C_WEB=partnerit-jh-web
C_DB=partnerit-jh-db
C_SERVER=partnerit-jh-server
C_CORE=partnerit-jh-core
C_CLIENT=partnerit-jh-client
CORE_BIN=/opt/partnerit/bin     # on the jumphost
CLIENT_BIN=/opt/partnerit/bin   # on the client

# One run at a time: the names are fixed.
LOCK=${PARTNERIT_JH_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/partnerit-e2e-jumphost.lock}

jh_down() {
  local c
  for c in $(docker ps -aq --filter 'name=^partnerit-jh-'); do docker rm -f "$c" >/dev/null 2>&1; done
  for c in $(docker network ls -q --filter 'name=^partnerit-jh-'); do docker network rm "$c" >/dev/null 2>&1; done
}

if [ "${1:-}" = down ]; then jh_down; echo "# every partnerit-jh-* container and network removed"; exit 0; fi

WORK=$(mktemp -d)
cleanup() {
  [ "${PARTNERIT_E2E_KEEP:-0}" = 1 ] || jh_down
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

: >>"$LOCK" 2>/dev/null && exec {LOCK_FD}>"$LOCK" && {
  flock -n "$LOCK_FD" || { echo "# another jumphost run is in progress; waiting"; flock -w 900 "$LOCK_FD" || { echo "FAIL: another run holds the test bed"; exit 1; }; }
}

FAILS=0
PASSES=0
CASE_NAME=""
CASE_PASS=0
CASE_FAIL=0
CASE_LINES=()
pass() { echo "PASS: $*"; CASE_PASS=$((CASE_PASS+1)); CASE_LINES+=("PASS: $*"); }
fail() { echo "FAIL: $*"; CASE_FAIL=$((CASE_FAIL+1)); CASE_LINES+=("FAIL: $*"); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }

# run_case <name> <function>: the function makes the assertions; a result object is written and printed.
run_case() {
  local name=$1 fn=$2
  if ! want "$name"; then echo "# case $name skipped (PARTNERIT_E2E_ONLY)"; return; fi
  CASE_NAME=$name CASE_PASS=0 CASE_FAIL=0 CASE_LINES=()
  echo "# case $name"
  "$fn"
  PASSES=$((PASSES+CASE_PASS)); FAILS=$((FAILS+CASE_FAIL))
  python3 - "$name" "$CASE_PASS" "$CASE_FAIL" "${CASE_LINES[@]}" >"$WORK/$name.json" <<'PY'
import json, sys
name, passed, failed, *lines = sys.argv[1:]
print(json.dumps({"case": name, "passed": int(passed), "failed": int(failed), "assertions": lines}))
PY
  cat "$WORK/$name.json"
}

# ---- helpers for the cases
jh_exec() { docker exec "$C_CORE" "$@"; }
client_exec() { docker exec "$C_CLIENT" "$@"; }
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
# tcp_ok <executing container> <ip> <port> [seconds]: a TCP connect that succeeds within the time.
tcp_ok() { docker exec "$1" timeout "${4:-4}" bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }
# tcp_blocked: the same connect, which must not succeed (a timeout, a refusal or an unreachable network).
tcp_blocked() { ! tcp_ok "$@"; }
wait_tcp() { # wait_tcp <container> <ip> <port>
  local _
  for _ in $(seq 60); do tcp_ok "$1" "$2" "$3" 2 && return 0; sleep 1; done
  return 1
}

# ---- the test bed
build() { "${LIM[@]}" docker build -q "$@" >/dev/null; }
bed_up() {
  jh_down
  echo "# images"
  build -t partnerit-test-sshd:local "$APP/tests/sshd" || { echo "FAIL: docker build of the test sshd"; return 1; }
  build -t partnerit-rdp-xrdp:test "$APP/tests/xrdp" || { echo "FAIL: docker build of the test xrdp"; return 1; }
  build -t partnerit-vnc-tigervnc:test "$APP/tests/vnc" || { echo "FAIL: docker build of the test VNC server"; return 1; }
  local webimg="partnerit-web-test:$(cd "$APP/tests/web" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12)"
  docker image inspect "$webimg" >/dev/null 2>&1 || build -t "$webimg" "$APP/tests/web" || { echo "FAIL: docker build of the test pages"; return 1; }
  build -t partnerit-jh-core:test -f "$APP/tests/jumphost/Dockerfile.core" "$APP/tests/jumphost" || { echo "FAIL: docker build of the jumphost"; return 1; }
  build -t partnerit-jh-client:test -f "$APP/tests/jumphost/Dockerfile.client" "$APP/tests/jumphost" || { echo "FAIL: docker build of the client"; return 1; }
  local server_image=${PARTNERIT_JH_SERVER_IMAGE:-ghcr.io/partnerit-pl/partnerit-server:latest}
  docker image inspect "$server_image" >/dev/null 2>&1 || { echo "FAIL: the server image $server_image is missing (docker build -t $server_image partnerit-server, or set PARTNERIT_JH_SERVER_IMAGE)"; return 1; }

  echo "# networks and containers"
  docker network create --internal "$NET_TARGETS" >/dev/null || return 1
  docker network create "$NET_FRONT" >/dev/null || return 1
  docker run -d --name "$C_SSHD" --network "$NET_TARGETS" --hostname partnerit-jh-sshd partnerit-test-sshd:local >/dev/null || return 1
  docker run -d --name "$C_XRDP" --network "$NET_TARGETS" --device /dev/fuse --cap-add SYS_ADMIN partnerit-rdp-xrdp:test >/dev/null || return 1
  docker run -d --name "$C_VNC" --network "$NET_TARGETS" partnerit-vnc-tigervnc:test >/dev/null || return 1
  docker run -d --name "$C_WEB" --network "$NET_TARGETS" "$webimg" >/dev/null || return 1
  docker run -d --name "$C_DB" --network "$NET_TARGETS" -e POSTGRES_PASSWORD=test-only-fake-pg-password -e POSTGRES_USER=partnerit -e POSTGRES_DB=partnerit \
    postgres:17-alpine >/dev/null || return 1
  local db_url="postgres://partnerit:test-only-fake-pg-password@$C_DB:5432/partnerit"
  local waited=0
  until docker exec "$C_DB" psql -h 127.0.0.1 -U partnerit -d partnerit -tAc 'select 1' 2>/dev/null | grep -qx 1; do
    waited=$((waited+1)); [ $waited -gt 120 ] && { echo "FAIL: the test database did not answer"; return 1; }; sleep 0.5
  done
  docker run --rm --network "$NET_TARGETS" -e DATABASE_URL="$db_url" "$server_image" node scripts/migrate.mjs >"$WORK/migrate.log" 2>&1 \
    || { echo "FAIL: the migration of the test server"; tail -10 "$WORK/migrate.log"; return 1; }
  docker run -d --name "$C_SERVER" --network "$NET_TARGETS" -e DATABASE_URL="$db_url" -e AUTH_SECRET="$(head -c 32 /dev/urandom | base64)" \
    -e BASE_URL="http://$C_SERVER:3000" "$server_image" >/dev/null || return 1

  # The jumphost: the key of the operator is made here, in the work directory, and only its public half goes in.
  ssh-keygen -q -t ed25519 -N '' -C partnerit-jh-test -f "$WORK/operator-key" || return 1
  docker run -d --name "$C_CORE" --network "$NET_FRONT" -p 127.0.0.1::22 --hostname partnerit-jh-core \
    -e "AUTHORIZED_KEY=$(cat "$WORK/operator-key.pub")" partnerit-jh-core:test >/dev/null || return 1
  docker network connect "$NET_TARGETS" "$C_CORE" || return 1
  # The client: the front network only. cap NET_ADMIN is for `tc netem` in the link-quality case.
  docker run -d --name "$C_CLIENT" --network "$NET_FRONT" --cap-add NET_ADMIN --hostname partnerit-jh-client partnerit-jh-client:test >/dev/null || return 1

  CORE_SSH_PORT=$(docker port "$C_CORE" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  IP_SSHD=$(ip_of "$C_SSHD" "$NET_TARGETS"); IP_XRDP=$(ip_of "$C_XRDP" "$NET_TARGETS"); IP_VNC=$(ip_of "$C_VNC" "$NET_TARGETS")
  IP_WEB=$(ip_of "$C_WEB" "$NET_TARGETS"); IP_SERVER=$(ip_of "$C_SERVER" "$NET_TARGETS")
  IP_CORE_FRONT=$(ip_of "$C_CORE" "$NET_FRONT")
  echo "# jumphost $C_CORE: ssh on 127.0.0.1:$CORE_SSH_PORT, $IP_CORE_FRONT on the front network; targets sshd $IP_SSHD xrdp $IP_XRDP vnc $IP_VNC web $IP_WEB server $IP_SERVER"
  # The services are up when the jumphost, which reaches them, sees their ports open.
  local p
  for p in "$IP_SSHD 22" "$IP_XRDP 3389" "$IP_VNC 5901" "$IP_WEB 8701" "$IP_WEB 8702" "$IP_SERVER 3000"; do
    # shellcheck disable=SC2086
    wait_tcp "$C_CORE" $p || { echo "FAIL: the target at $p did not open its port"; return 1; }
  done
  wait_tcp "$C_CLIENT" "$IP_CORE_FRONT" 22 || { echo "FAIL: the client does not reach the jumphost's sshd"; return 1; }
}

# ---- cases
case_no_route() {
  local t name ip port
  # The jumphost is the one machine on both networks: the client's only way to a target is through it.
  check "the client is on the front network only" bash -c "[ \"\$(docker inspect -f '{{len .NetworkSettings.Networks}}' $C_CLIENT)\" = 1 ] && [ -n \"\$(docker inspect -f '{{(index .NetworkSettings.Networks \"$NET_FRONT\").IPAddress}}' $C_CLIENT)\" ]"
  check "the jumphost is on both networks" bash -c "[ \"\$(docker inspect -f '{{len .NetworkSettings.Networks}}' $C_CORE)\" = 2 ]"
  check "the client reaches the jumphost's sshd (the connect test works)" tcp_ok "$C_CLIENT" "$IP_CORE_FRONT" 22
  for t in "sshd $IP_SSHD 22" "xrdp $IP_XRDP 3389" "vnc $IP_VNC 5901" "web-http $IP_WEB 8701" "web-https $IP_WEB 8702" "server $IP_SERVER 3000"; do
    # shellcheck disable=SC2086
    set -- $t; name=$1 ip=$2 port=$3
    check "client -> $name ($ip:$port): no route" tcp_blocked "$C_CLIENT" "$ip" "$port"
    check "jumphost -> $name ($ip:$port): connects" tcp_ok "$C_CORE" "$ip" "$port"
  done
}

bed_up || { echo "FAIL: the test bed did not come up"; docker ps -a --filter 'name=^partnerit-jh-' --format '#   {{.Names}} {{.Status}}'; exit 1; }

run_case no-route case_no_route

echo "# done: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
