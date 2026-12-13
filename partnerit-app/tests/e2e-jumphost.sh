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
#       partnerit-jh-core   the jumphost (tests/jumphost/Dockerfile.core): systemd as its first process (a private cgroup
#                           namespace and CAP_SYS_ADMIN, never --privileged), sshd on 127.0.0.1:<random> of the host,
#                           the front listener's port 7443 on 127.0.0.1:<random>, Chromium, Xvnc, tmux; the accounts
#                           operator (key and fake password) and second (both WSS on, in the front's group), nowss (in
#                           the group, WSS switch not set) and outsider (not in the group); ALSO on the targets network
#       partnerit-jh-client the window's computer (tests/jumphost/Dockerfile.client); on the front network ONLY
#
# The programs: the cases that need them build `partnerit-core` and the headless window client `partnerit-test-window`
# (tests/window-client, only with its test-driver feature) from the working tree and copy them into $CORE_BIN on the
# jumphost and $CLIENT_BIN on the client (`docker cp`); the front listener's units, polkit rule and sysusers file come
# from partnerit-core/packaging and are installed as the package installs them (disabled). The binaries run in Debian
# stable containers, so they must not need a newer glibc than Debian's; the bed says so when they do.
#
# Cases (a package that builds a feature adds its case here and runs only it):
#   no-route   (9.14a)  from the client a direct TCP connect to each target and to the server fails, to the jumphost
#                       succeeds; from the jumphost every one of them succeeds.
#   client     (9.14c)  inside the jumphost, the headless window client of operator attaches to or starts the account's
#                       core, pairs by itself over the local transport, runs a command in a terminal and reads its
#                       output; a second link is not a pairing and reaches the same core.
#   wss        (9.8b)   from the client, through the front listener (the package's unit, enabled for the case): pairing
#                       with the code `partnerit-core pair` printed on the jumphost, the front starting the account's
#                       core through the template unit and the polkit rule, a command in a terminal, a second link
#                       with the pinned authority; refused: an unpaired key, a wrong code five times (and the spent
#                       code after them), an account outside the front's group and an unknown one, a core whose WSS
#                       switch is not set, the front stopped.
#   wss-accounts (9.8b) two accounts behind one front: each link reaches the core of the account its server name
#                       names (the welcome and `id -un` in its terminal), never another account's core; one account's
#                       pinned authority does not open the other's core and one account's code does not pair with it.
#   ssh        (9.7)    from the client, over the system `ssh` to the jumphost (by key: `ssh -T operator@jumphost
#                       partnerit-core stdio`): the window pairs by itself in its SSH login (`partnerit-core stdio
#                       --pair-for <key>` sends the code), runs a command in a terminal and links again without pairing; a window that
#                       may not pair is refused; the core is the account's, started detached, it outlives the SSH login
#                       (lingering on) and no `stdio` process is left; two simultaneous first starts make one core; a
#                       core whose SSH switch is off refuses the link; the window's `ssh` has agent forwarding off; a
#                       terminal of the core logs in to the SSH target with a key that lives on the jumphost.
#   ssh-password (9.7)  from the client, over the system `ssh` by the operator's (visibly fake) password, through the
#                       real askpass helper `partnerit-askpass` and the window client's askpass endpoint: the first
#                       pairing asks the password once (one SSH login), a link after a break and a first link of a
#                       paired key ask it once each and do not pair; the password is in no report, no file and no
#                       journal on the jumphost or the client.
#   Later cases use `jh_exec`/`client_exec`, `jh_as <account>`, the published SSH port of the jumphost
#   ($CORE_SSH_PORT) and of its front ($CORE_WSS_PORT).
#
# PARTNERIT_E2E_ONLY="no-route" (a space-separated list of case names) runs only those cases; without it every case runs.
# PARTNERIT_E2E_KEEP=1 leaves the containers and networks up after the run (for debugging; remove them with
# `tests/e2e-jumphost.sh down`). Run it through scripts/run-limited.sh. `tests/e2e-jumphost.sh down` removes every
# partnerit-jh-* container and network.
set -uo pipefail
APP=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
LIM=()
HEAVY=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh") && HEAVY=("$ROOT/scripts/run-limited.sh" --heavy)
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
  for c in $(docker ps -aq --filter 'name=^partnerit-jh-'); do docker rm -fv "$c" >/dev/null 2>&1; done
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
# check <name> <command…>: one assertion; returns 1 when it failed, so a caller can print what it saw (`|| show`).
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; return 1; fi; }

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
# jh_as <account> <command…>: a command of that account on the jumphost, in its home, as a login would run it.
jh_as() { local a=$1; shift; docker exec -u "$a" -w "/home/$a" -e "HOME=/home/$a" -e "USER=$a" -e "LOGNAME=$a" "$C_CORE" "$@"; }
# window <args…>: the headless window client in the client container, as its account window.
window() { docker exec -u window -w /home/window -e HOME=/home/window "$C_CLIENT" "$CLIENT_BIN/partnerit-test-window" "$@"; }
# jget <json> <path>: one value of the client's report; a path is dot-separated keys and list indexes (steps.0.ok).
# Strings print bare, everything else as JSON; a missing value prints nothing.
jget() {
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    v = json.loads(sys.argv[1])
    for k in sys.argv[2].split("."):
        v = v[int(k)] if isinstance(v, list) else v[k]
except Exception:
    sys.exit(0)
print(v if isinstance(v, str) else json.dumps(v))
PY
}
# is <expected> <json> <path>: the value at the path is the expected text.
is() { [ "$(jget "$2" "$3")" = "$1" ]; }
# has <text> <json> <path>: the value at the path contains the text.
has() { [[ "$(jget "$2" "$3")" == *"$1"* ]]; }
# show <json>: the report on one line, for the log of a failed assertion.
show() { printf '#   %s\n' "$(printf '%s' "$1" | tr -d '\r' | cut -c1-1500)"; }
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
  # systemd is its first process: its own cgroup namespace, /run and /run/lock in memory, and CAP_SYS_ADMIN, which
  # systemd needs to write its cgroup tree and the front's unit needs for its sandboxing.
  docker run -d --name "$C_CORE" --network "$NET_FRONT" -p 127.0.0.1::22 -p 127.0.0.1::7443 --hostname partnerit-jh-core \
    --cgroupns=private --cap-add SYS_ADMIN --tmpfs /run --tmpfs /run/lock \
    -e "AUTHORIZED_KEY=$(cat "$WORK/operator-key.pub")" partnerit-jh-core:test >/dev/null || return 1
  docker network connect "$NET_TARGETS" "$C_CORE" || return 1
  # Until systemd's bus is up, systemctl answers nothing; then it waits for the start-up to finish.
  local state="" _
  for _ in $(seq 60); do
    state=$(jh_exec timeout 60 systemctl is-system-running --wait 2>/dev/null)
    case "$state" in running|degraded) break ;; esac
    sleep 1
  done
  case "$state" in
    running) ;;
    degraded) echo "# the jumphost's systemd is degraded:"; jh_exec systemctl --failed --no-legend | sed 's/^/#   /' ;;
    *) echo "FAIL: systemd on the jumphost did not start (state: ${state:-none})"; docker logs "$C_CORE" 2>&1 | tail -5; return 1 ;;
  esac
  # The client: the front network only. cap NET_ADMIN is for `tc netem` in the link-quality case.
  docker run -d --name "$C_CLIENT" --network "$NET_FRONT" --cap-add NET_ADMIN --hostname partnerit-jh-client partnerit-jh-client:test >/dev/null || return 1

  CORE_SSH_PORT=$(docker port "$C_CORE" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  CORE_WSS_PORT=$(docker port "$C_CORE" 7443/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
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

# ---- the programs
# build_programs: the core and the headless window client from the working tree (a heavy build, one at a time on this
# workstation); sets CORE_PROGRAM and WINDOW_PROGRAM to the built executables.
build_programs() {
  echo "# building partnerit-core and partnerit-test-window"
  (cd "$APP" && "${HEAVY[@]}" cargo build -q -p partnerit-core -p partnerit-askpass -p partnerit-test-window --features partnerit-test-window/test-driver \
    --message-format=json >"$WORK/cargo-build.json" 2>"$WORK/cargo-build.log") \
    || { echo "FAIL: the build of partnerit-core and partnerit-test-window"; tail -20 "$WORK/cargo-build.log"; return 1; }
  CORE_PROGRAM=$(grep -o '"executable":"[^"]*/partnerit-core"' "$WORK/cargo-build.json" | tail -1 | cut -d'"' -f4)
  WINDOW_PROGRAM=$(grep -o '"executable":"[^"]*/partnerit-test-window"' "$WORK/cargo-build.json" | tail -1 | cut -d'"' -f4)
  ASKPASS_PROGRAM=$(grep -o '"executable":"[^"]*/partnerit-askpass"' "$WORK/cargo-build.json" | tail -1 | cut -d'"' -f4)
  [ -x "$CORE_PROGRAM" ] && [ -x "$WINDOW_PROGRAM" ] && [ -x "$ASKPASS_PROGRAM" ] || { echo "FAIL: the built programs were not found"; return 1; }
}

# install_programs: the programs into both containers, and the front listener's files as the package installs them:
# the units and the polkit rule in place, the front's user made, the units disabled.
install_programs() {
  local p
  docker cp "$CORE_PROGRAM" "$C_CORE:$CORE_BIN/partnerit-core" >/dev/null || return 1
  docker cp "$WINDOW_PROGRAM" "$C_CORE:$CORE_BIN/partnerit-test-window" >/dev/null || return 1
  docker cp "$WINDOW_PROGRAM" "$C_CLIENT:$CLIENT_BIN/partnerit-test-window" >/dev/null || return 1
  docker cp "$ASKPASS_PROGRAM" "$C_CLIENT:$CLIENT_BIN/partnerit-askpass" >/dev/null || return 1
  jh_exec chown root:root "$CORE_BIN/partnerit-core" "$CORE_BIN/partnerit-test-window" || return 1
  jh_exec chmod 755 "$CORE_BIN/partnerit-core" "$CORE_BIN/partnerit-test-window" || return 1
  client_exec chmod 755 "$CLIENT_BIN/partnerit-test-window" "$CLIENT_BIN/partnerit-askpass" || return 1
  # The containers run Debian stable; a program built against a newer glibc does not start there.
  for p in "jh_exec $CORE_BIN/partnerit-core --version" "client_exec $CLIENT_BIN/partnerit-test-window --help"; do
    # shellcheck disable=SC2086
    $p >/dev/null 2>"$WORK/start.err" || {
      echo "FAIL: the built program does not start in the container ($p):"; sed 's/^/#   /' "$WORK/start.err"
      echo "#   (a program built on a system with a newer glibc than Debian stable's needs a build on an older one)"
      return 1
    }
  done
  local pkg="$ROOT/partnerit-core/packaging"
  docker cp "$pkg/partnerit-core-front.service" "$C_CORE:/usr/lib/systemd/system/partnerit-core-front.service" >/dev/null || return 1
  docker cp "$pkg/partnerit-core@.service" "$C_CORE:/usr/lib/systemd/system/partnerit-core@.service" >/dev/null || return 1
  docker cp "$pkg/partnerit-core-front.rules" "$C_CORE:/usr/share/polkit-1/rules.d/50-partnerit-core-front.rules" >/dev/null || return 1
  docker cp "$pkg/partnerit-core-front.sysusers" "$C_CORE:/usr/lib/sysusers.d/partnerit-core-front.conf" >/dev/null || return 1
  jh_exec chown root:root /usr/lib/systemd/system/partnerit-core-front.service /usr/lib/systemd/system/partnerit-core@.service \
    /usr/share/polkit-1/rules.d/50-partnerit-core-front.rules /usr/lib/sysusers.d/partnerit-core-front.conf || return 1
  jh_exec systemd-sysusers partnerit-core-front.conf || return 1
  jh_exec systemctl daemon-reload || return 1
  # polkitd reads its rules when it starts: restart it so the new rule counts (it may not be running yet).
  jh_exec systemctl try-restart polkit.service || true
}

# front_up: the front listener enabled and listening, as the administrator enables it.
front_up() {
  jh_exec systemctl enable --now partnerit-core-front.service >/dev/null 2>&1 || true
  wait_tcp "$C_CLIENT" "$IP_CORE_FRONT" 7443
}

# issue_code <account>: a new pairing code of the account's core, as `partnerit-core pair` prints it on the jumphost.
issue_code() { jh_as "$1" partnerit-core pair 2>/dev/null | head -1; }

# stop_core <account>: the account's core stopped (it may not run).
stop_core() { jh_as "$1" partnerit-core stop >/dev/null 2>&1 || true; }

# unit_journal <unit>: what a unit logged since the bed came up.
unit_journal() { jh_exec journalctl -q -o cat -u "$1" --no-pager 2>/dev/null; }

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

# client: the headless window client of operator on the jumphost itself, over the local transport.
case_client() {
  local key=/home/operator/test-window.key out again started
  stop_core operator
  jh_as operator rm -f "$key"
  out=$(jh_as operator partnerit-test-window --key "$key" local --run 'echo local-$((6*7)); id -un')
  check "local: the client links and its steps succeed" is true "$out" ok || show "$out"
  check "local: the transport is local" is local "$out" link.transport
  check "local: the client started the account's core" is true "$out" link.started
  check "local: the client paired by itself (the code file next to the socket)" is true "$out" link.paired
  check "local: the core is operator's" is operator "$out" link.core.account
  check "local: the terminal ran the command (its output)" has local-42 "$out" steps.0.result.output
  check "local: the terminal runs as the account" has operator "$out" steps.0.result.output
  check "local: the command exited 0" is 0 "$out" steps.0.result.exit_code
  started=$(jget "$out" link.pid)
  again=$(jh_as operator partnerit-test-window --key "$key" local --run 'echo again-$((7*6))')
  check "local again: links without pairing" bash -c '[ "$1" = true ] && [ "$2" = false ]' _ "$(jget "$again" ok)" "$(jget "$again" link.paired)" || show "$again"
  check "local again: attaches to the running core (same pid, not started)" bash -c '[ "$1" = "$2" ] && [ "$3" = false ]' _ "$(jget "$again" link.pid)" "$started" "$(jget "$again" link.started)"
  check "local again: the terminal's output" has again-42 "$again" steps.0.result.output
  check "partnerit-core start finds the same core" bash -c '[[ "$1" == *"pid $2"* && "$1" == *running* ]]' _ "$(jh_as operator partnerit-core start 2>&1)" "$started"
  stop_core operator
}

# wss_pair <key> <account> <code> <pin> [steps…]: the client pairs over WSS through the front.
wss_pair() { local key=$1 account=$2 code=$3 pin=$4; shift 4; window --key "$key" wss-pair --host "$C_CORE" --account "$account" --code "$code" --pin "$pin" "$@"; }
# wss_link <key> <account> <pin> [steps…]: the client links over WSS with the pinned authority.
wss_link() { local key=$1 account=$2 pin=$3; shift 3; window --key "$key" wss --host "$C_CORE" --account "$account" --pin "$pin" "$@"; }

# wss: pairing, linking and the refusals over WSS through the front listener.
case_wss() {
  local out code i wrong=0000-0000-0000-0000
  client_exec sh -c 'rm -f /home/window/*.key /home/window/*.pin'
  check "the front listener starts (the package's unit, enabled)" front_up
  check "the front runs as its own user partnerit-front" bash -c "[ \"\$(docker exec $C_CORE ps -o user= -p \"\$(docker exec $C_CORE systemctl show -p MainPID --value partnerit-core-front.service)\")\" = partnerit-front ]"
  # The account's core is not running: the front starts it.
  stop_core operator
  jh_exec systemctl stop partnerit-core@operator.service >/dev/null 2>&1
  code=$(issue_code operator)
  check "partnerit-core pair printed a code" bash -c '[[ "$1" =~ ^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$ ]]' _ "$code"

  out=$(wss_pair w1.key operator "$code" operator.pin --run 'echo wss-$((6*7)); id -un')
  check "wss: the client pairs with the typed code and links" is true "$out" ok || show "$out"
  check "wss: the transport is wss" is wss "$out" link.transport
  check "wss: the handshake paired the key" is true "$out" link.paired
  check "wss: the server name is <account>.<jumphost>" is "operator.$C_CORE" "$out" link.server_name
  check "wss: the core is operator's" is operator "$out" link.core.account
  check "wss: the terminal ran the command" has wss-42 "$out" steps.0.result.output
  check "wss: the terminal runs as operator" has operator "$out" steps.0.result.output
  check "wss: the front started the core through the template unit (polkit)" bash -c "[ \"\$(docker exec $C_CORE systemctl is-active partnerit-core@operator.service)\" = active ]"
  check "wss: the window pinned the core's authority" client_exec test -s /home/window/operator.pin

  out=$(wss_link w1.key operator operator.pin --run 'echo pinned-$((6*7))')
  check "wss again: links with the pinned authority, no pairing" bash -c '[ "$1" = true ] && [ "$2" = false ]' _ "$(jget "$out" ok)" "$(jget "$out" link.paired)" || show "$out"
  check "wss again: the terminal's output" has pinned-42 "$out" steps.0.result.output

  # Refusals.
  out=$(wss_link w2.key operator operator.pin)
  check "refused: an unpaired key with the right authority (window_key_not_accepted)" is window_key_not_accepted "$out" error.code || show "$out"
  code=$(issue_code operator)
  for i in 1 2 3 4 5; do
    out=$(wss_pair w3.key operator "$wrong" w3.pin)
    check "refused: wrong pairing code, attempt $i (wrong_pairing_code)" is wrong_pairing_code "$out" error.code || show "$out"
  done
  out=$(wss_pair w3.key operator "$code" w3.pin)
  check "refused: the right code after five wrong attempts (spent: no_pairing_code)" is no_pairing_code "$out" error.code || show "$out"
  check "refused: no pin was written for a failed pairing" bash -c "! docker exec $C_CLIENT test -e /home/window/w3.pin"

  out=$(wss_pair w4.key outsider "$wrong" w4.pin)
  check "refused: an account outside the front's group" is false "$out" ok
  check "the front logged the account outside its group" bash -c "docker exec $C_CORE journalctl -q -o cat -u partnerit-core-front.service --no-pager | grep -q 'the account \"outsider\" is not in the front'"
  out=$(wss_pair w4.key nosuchaccount "$wrong" w4.pin)
  check "refused: an unknown account" is false "$out" ok
  check "the front logged the unknown account" bash -c "docker exec $C_CORE journalctl -q -o cat -u partnerit-core-front.service --no-pager | grep -q 'no account \"nosuchaccount\"'"

  code=$(issue_code nowss)
  out=$(wss_pair w5.key nowss "$code" w5.pin)
  check "refused: a core whose WSS switch is not set" is false "$out" ok || show "$out"
  check "the core of nowss refused the handed connection (its WSS switch is off)" bash -c "docker exec $C_CORE journalctl -q -o cat -u partnerit-core@nowss.service --no-pager | grep -q \"this core's WSS switch is off\""

  jh_exec systemctl stop partnerit-core-front.service
  check "the front stopped: its port is closed" tcp_blocked "$C_CLIENT" "$IP_CORE_FRONT" 7443 2
  out=$(wss_link w1.key operator operator.pin)
  check "refused: the front stopped (the paired window cannot link)" is false "$out" ok
  check "the front starts again" front_up
  out=$(wss_link w1.key operator operator.pin --run 'echo back-$((6*7))')
  check "the paired window links again once the front is back" has back-42 "$out" steps.0.result.output || show "$out"
}

# wss-accounts: two accounts behind one front.
case_wss_accounts() {
  local out a b code
  client_exec sh -c 'rm -f /home/window/a*.key /home/window/a*.pin'
  check "the front listener runs" front_up
  for a in operator second; do stop_core "$a"; jh_exec systemctl stop "partnerit-core@$a.service" >/dev/null 2>&1; done
  for a in operator second; do
    code=$(issue_code "$a")
    out=$(wss_pair a1.key "$a" "$code" "a-$a.pin" --run 'echo "user=$(id -un)"')
    check "$a: the window pairs with $a's core" is true "$out" ok || show "$out"
    check "$a: the welcome names $a's core" is "$a" "$out" link.core.account
    check "$a: the terminal runs as $a" has "user=$a" "$out" steps.0.result.output
  done
  check "two cores run, one per account, each as its account" bash -c "for a in operator second; do [ \"\$(docker exec $C_CORE ps -o user= -p \"\$(docker exec $C_CORE systemctl show -p MainPID --value partnerit-core@\$a.service)\")\" = \$a ] || exit 1; done"
  check "the two accounts' cores pinned different authorities" bash -c "! docker exec $C_CLIENT cmp -s /home/window/a-operator.pin /home/window/a-second.pin"
  # Links alternate between the accounts; each reaches its own core while both are linked to the front.
  for a in operator second operator second; do
    out=$(wss_link a1.key "$a" "a-$a.pin" --run 'echo "user=$(id -un)"')
    check "link to $a reaches $a's core" bash -c '[ "$1" = "$2" ] && [[ "$3" == *"user=$2"* ]]' _ "$(jget "$out" link.core.account)" "$a" "$(jget "$out" steps.0.result.output)" || show "$out"
  done
  for a in operator:second second:operator; do
    b=${a#*:} a=${a%:*}
    out=$(wss_link a1.key "$b" "a-$a.pin")
    check "$a's pinned authority does not open $b's core (untrusted_certificate)" is untrusted_certificate "$out" error.code || show "$out"
  done
  code=$(issue_code operator)
  issue_code second >/dev/null
  out=$(wss_pair a2.key second "$code" a2.pin)
  check "operator's code does not pair with second's core (wrong_pairing_code)" is wrong_pairing_code "$out" error.code || show "$out"
}

# window_ssh <key> [options…]: the client links the jumphost's core over the system `ssh` by the operator's key.
window_ssh() {
  local key=$1; shift
  window --key "$key" ssh --destination "operator@$IP_CORE_FRONT" \
    --option IdentityFile=/home/window/jh-key --option IdentitiesOnly=yes --option BatchMode=yes \
    --option StrictHostKeyChecking=accept-new --option UserKnownHostsFile=/home/window/known_hosts "$@"
}
# stdio_left: the number of `partnerit-core stdio` processes on the jumphost.
stdio_left() { docker exec "$C_CORE" sh -c 'pgrep -fc "[p]artnerit-core stdio" || true'; }
# stdio_gone: no `partnerit-core stdio` process is left within ten seconds.
stdio_gone() { local _; for _ in $(seq 20); do [ "$(stdio_left)" = 0 ] && return 0; sleep 0.5; done; return 1; }
# serving <account>: the number of `partnerit-core serve` processes of the account.
serving() { docker exec "$C_CORE" sh -c "pgrep -u $1 -fc 'partnerit-core serve' || true"; }
# eq <expected> <actual>: the two texts are equal.
eq() { [ "$1" = "$2" ]; }

# ssh: the window's link over the system ssh (9.7).
case_ssh() {
  local out again inst second ua ub i held pub
  client_exec sh -c 'rm -f /home/window/s*.key /home/window/known_hosts'
  # The operator's key reaches the client the way a person's key is on a workstation.
  docker cp "$WORK/operator-key" "$C_CLIENT:/home/window/jh-key" >/dev/null || return 1
  client_exec chown window:window /home/window/jh-key && client_exec chmod 600 /home/window/jh-key
  jh_exec loginctl enable-linger operator >/dev/null 2>&1
  stop_core operator

  out=$(window_ssh s1.key --run 'echo ssh-$((6*7)); id -un')
  check "ssh: the link opens and its steps succeed" is true "$out" ok || show "$out"
  check "ssh: the transport is ssh (stated by stdio)" is ssh "$out" link.transport
  check "ssh: the window paired by itself over its SSH login" is true "$out" link.paired
  check "ssh: the core is operator's" is operator "$out" link.core.account
  check "ssh: the terminal ran the command" has ssh-42 "$out" steps.0.result.output
  check "ssh: the terminal runs as the account" has operator "$out" steps.0.result.output
  check "ssh: the core says it outlives the SSH login (lingering on)" is true "$out" link.outlives_logout
  inst=$(jget "$out" link.core.instance)
  check "ssh: stdio started one core of the account" eq 1 "$(serving operator)"
  check "ssh: no stdio process is left after the link ended" stdio_gone
  check "ssh: the core outlives the SSH login" eq 1 "$(serving operator)"

  again=$(window_ssh s1.key --no-pairing --run 'echo again-$((7*6))')
  check "ssh again: links without pairing" bash -c '[ "$1" = true ] && [ "$2" = false ]' _ "$(jget "$again" ok)" "$(jget "$again" link.paired)" || show "$again"
  check "ssh again: the same core instance (attached, not started)" bash -c '[ -n "$1" ] && [ "$1" = "$2" ]' _ "$inst" "$(jget "$again" link.core.instance)"
  check "ssh again: the terminal's output" has again-42 "$again" steps.0.result.output

  out=$(window_ssh s9.key --no-pairing)
  check "ssh: a window that may not pair is refused (window_key_not_accepted)" is window_key_not_accepted "$out" error.code || show "$out"

  # Agent forwarding is off in the command the window runs; the process list of the client shows it.
  window_ssh s1.key --no-pairing --run 'true' --hold 6 >/dev/null &
  held=$!
  for i in $(seq 20); do client_exec pgrep -f 'ssh -T' >/dev/null && break; sleep 0.5; done
  out=$(client_exec pgrep -af 'ssh -T')
  check "ssh: the window's ssh has agent forwarding off" bash -c '[[ "$1" == *"ForwardAgent=no"* && "$1" != *"ForwardAgent=yes"* && "$1" != *" -A "* ]]' _ "$out" || show "$out"
  check "ssh: the window's ssh forwards nothing else (X11, ports, control master)" bash -c '[[ "$1" == *"ForwardX11=no"* && "$1" == *"ClearAllForwardings=yes"* && "$1" == *"ControlPath=none"* ]]' _ "$out"
  check "ssh: the window's ssh runs partnerit-core stdio" bash -c '[[ "$1" == *"partnerit-core stdio"* ]]' _ "$out"
  wait "$held"

  # A key that lives on the jumphost: a terminal of the core logs in to the SSH target with it. The target's sshd
  # takes keys only in this container, for this test.
  jh_as operator sh -c 'test -f ~/.ssh/target-key || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/target-key' || return 1
  pub=$(jh_as operator cat /home/operator/.ssh/target-key.pub)
  docker exec "$C_SSHD" sh -c "sed -i 's/^PubkeyAuthentication no/PubkeyAuthentication yes/' /etc/ssh/sshd_config.d/partnerit-test.conf && kill -HUP 1"
  docker exec -u tester "$C_SSHD" sh -c "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '$pub' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
  out=$(window_ssh s1.key --no-pairing --run "ssh -i ~/.ssh/target-key -o BatchMode=yes -o StrictHostKeyChecking=accept-new tester@$IP_SSHD uptime")
  check "ssh: a terminal of the core runs uptime on the target with a key that lives on the jumphost" has "load average" "$out" steps.0.result.output || show "$out"

  # Two first starts at the same moment make one core, and both links reach it.
  second=$(window_ssh s2.key --run 'true')
  check "ssh: a second window pairs over its own login" is true "$second" link.paired || show "$second"
  stop_core operator
  check "ssh: the core is stopped before the simultaneous starts" eq 0 "$(serving operator)"
  window_ssh s1.key --no-pairing >"$WORK/ssh-a.json" 2>&1 &
  local pa=$!
  window_ssh s2.key --no-pairing >"$WORK/ssh-b.json" 2>&1 &
  local pb=$!
  wait "$pa"; wait "$pb"
  ua=$(jget "$(cat "$WORK/ssh-a.json")" link.core.instance); ub=$(jget "$(cat "$WORK/ssh-b.json")" link.core.instance)
  check "ssh: both simultaneous starts linked the same core" bash -c '[ -n "$1" ] && [ "$1" = "$2" ]' _ "$ua" "$ub" || { show "$(cat "$WORK/ssh-a.json")"; show "$(cat "$WORK/ssh-b.json")"; }
  check "ssh: one core serves the account" eq 1 "$(serving operator)"

  # The SSH switch is the core's: with it off, the link is refused with the reason.
  stop_core operator
  jh_as operator sh -c "printf 'wss = true\nssh = false\n' > ~/.config/partnerit-core/core.toml"
  out=$(window_ssh s1.key --no-pairing)
  check "ssh: a core whose SSH switch is off refuses the link (transport_off)" is transport_off "$out" error.code || show "$out"
  stop_core operator
  jh_as operator sh -c "printf 'wss = true\n' > ~/.config/partnerit-core/core.toml"
  out=$(window_ssh s1.key --no-pairing --run 'echo on-$((6*7))')
  check "ssh: with the switch back on the paired window links again" has on-42 "$out" steps.0.result.output || show "$out"
  stop_core operator
}

# The operator's password in the jumphost image (tests/jumphost/Dockerfile.core): a visibly fake test value.
SSH_PASSWORD=fake-operator-password-0003
# window_ssh_password <key> [options…]: the client links the jumphost's core over the system `ssh` by the operator's
# password. `ssh` asks through the real askpass helper; the window client answers a password question from its
# environment (the variable is passed by name, so the value is on no command line).
window_ssh_password() {
  local key=$1; shift
  PARTNERIT_TEST_SSH_PASSWORD="$SSH_PASSWORD" docker exec -u window -w /home/window -e HOME=/home/window -e PARTNERIT_TEST_SSH_PASSWORD "$C_CLIENT" \
    "$CLIENT_BIN/partnerit-test-window" --key "$key" ssh --destination "operator@$IP_CORE_FRONT" \
    --option PreferredAuthentications=password --option PubkeyAuthentication=no --option NumberOfPasswordPrompts=1 \
    --option StrictHostKeyChecking=accept-new --option UserKnownHostsFile=/home/window/known_hosts-pw \
    --askpass "$CLIENT_BIN/partnerit-askpass" --askpass-answer password:PARTNERIT_TEST_SSH_PASSWORD "$@"
}
# asked <json>: the kinds of the questions `ssh` asked through the askpass endpoint, space-separated.
asked() { python3 -c 'import json,sys; print(" ".join(q["kind"] for q in json.loads(sys.argv[1]).get("askpass", [])))' "$1" 2>/dev/null; }
# nowhere <container> <dirs…>: no file under the directories and no journal line of the container holds the password.
nowhere() {
  local c=$1; shift
  ! docker exec "$c" grep -rqsF -- "$SSH_PASSWORD" "$@" && ! docker exec "$c" sh -c 'journalctl -q -o cat --no-pager 2>/dev/null' | grep -qF -- "$SSH_PASSWORD"
}

# ssh-password: the first link of a window by password asks the person once (9.7, job-4lj.97).
case_ssh_password() {
  local out again first
  client_exec sh -c 'rm -f /home/window/p*.key /home/window/known_hosts-pw'
  stop_core operator

  out=$(window_ssh_password p1.key --run 'echo pw-$((6*7))')
  check "ssh-password: the link opens by password and its steps succeed" is true "$out" ok || show "$out"
  check "ssh-password: the window paired in its SSH login" is true "$out" link.paired
  check "ssh-password: the transport is ssh" is ssh "$out" link.transport
  check "ssh-password: the terminal ran the command" has pw-42 "$out" steps.0.result.output
  check "ssh-password: the first pairing asked the password once" eq password "$(asked "$out")" || show "$out"

  again=$(window_ssh_password p1.key --no-pairing --run 'echo again-$((7*6))')
  check "ssh-password again: links without pairing" bash -c '[ "$1" = true ] && [ "$2" = false ]' _ "$(jget "$again" ok)" "$(jget "$again" link.paired)" || show "$again"
  check "ssh-password again: asked the password once" eq password "$(asked "$again")"

  first=$(window_ssh_password p1.key --run 'true')
  check "ssh-password: a first link of a paired key does not pair again" bash -c '[ "$1" = true ] && [ "$2" = false ]' _ "$(jget "$first" ok)" "$(jget "$first" link.paired)" || show "$first"
  check "ssh-password: a first link of a paired key asked the password once" eq password "$(asked "$first")"

  check "ssh-password: no report carries the password" bash -c '[[ "$1" != *"$2"* ]]' _ "$out$again$first" "$SSH_PASSWORD"
  check "ssh-password: no file or journal line on the jumphost holds the password (the core's data and audit included)" nowhere "$C_CORE" /home/operator /run/user /tmp /var/log
  check "ssh-password: no file or journal line on the client holds the password" nowhere "$C_CLIENT" /home/window /tmp
  stop_core operator
}

bed_up || { echo "FAIL: the test bed did not come up"; docker ps -a --filter 'name=^partnerit-jh-' --format '#   {{.Names}} {{.Status}}'; exit 1; }
if want client || want wss || want wss-accounts || want ssh || want ssh-password; then
  { build_programs && install_programs; } || { echo "FAIL: the programs could not be installed"; exit 1; }
fi

run_case no-route case_no_route
run_case client case_client
run_case wss case_wss
run_case wss-accounts case_wss_accounts
run_case ssh case_ssh
run_case ssh-password case_ssh_password

echo "# done: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
