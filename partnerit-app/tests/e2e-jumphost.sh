#!/usr/bin/env bash
# End-to-end tests of the jumphost: a window on a computer that has no route to the managed machines, a jumphost that has,
# and the cases of the features that cross the two (plan: "Remote cores and the jumphost", paragraph "Test plan").
# Prints one PASS:/FAIL: line per assertion and exits 0 only when all pass. Each case also leaves a result object
# (case, passed, failed, the assertions) in $WORK/<case>.json, printed at the end of the case.
#
# The test bed (every container and network is named partnerit-jh-<run>-*, <run> being the process id of the run; the names below omit it, published on 127.0.0.1 only where the host needs it,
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
#                       with the pinned authority; refused: an unpaired key, a wrong code five times (the right
#                       code pairs after them: over WSS a wrong one spends nothing), an account outside the front's group and an unknown one, a core whose WSS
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
#   x11        (9.7b)   X11 forwarding over the SSH link, for the person's terminals: a test X server (Xvfb with `-auth` and
#                       `-noreset`) on the client; an X program started in the person's terminal of the jumphost is
#                       listed on it, with untrusted forwarding (`ForwardX11=yes`, `ForwardX11Trusted=no`,
#                       `ForwardX11Timeout=0`) and with trusted (`-Y`); with forwarding off the terminal has no
#                       forwarded display; on a server without the SECURITY extension untrusted forwarding brings no
#                       display (the welcome's `x11` is false) and trusted works; the account's core keeps no DISPLAY.
#   ssh-password (9.7)  from the client, over the system `ssh` by the operator's (visibly fake) password, through the
#                       window client in askpass mode and its askpass endpoint: the first
#                       pairing asks the password once (one SSH login), a link after a break and a first link of a
#                       paired key ask it once each and do not pair; the password is in no report, no file and no
#                       journal on the jumphost or the client.
#   Cases that cross features (9.14b). They use a core built with its `test-driver` feature (`use_core td`) where they drive
#   tools through the window link (`test_tool_call`, `test_agent_start`), and a stand-in agent
#   (tests/jumphost/stand-in-claude.py: a launch of the core with its real hook and MCP bridges, no model call) that
#   makes tool calls from a spool directory, so it works while no window is attached:
#   no-window    the window's link breaks; the agent works on; a held `rm -rf`, a password question (`su`, a new connect)
#                and `tmux_web_ask_user` are refused at once with `no_operator_window` and nothing ran; the held approval is
#                cancelled; the next window lists the refused steps (`core_refused_steps`) and attaches to the agent's
#                terminal with its history (`terminal.attach {history}`); "end all" ends the SSH session, the web session and
#                the launch while the services stay; the audit holds the records and not the target's password.
#   core-killed  SIGKILL of the core: none of the programs it started (terminals, the agent, its bridge, `ssh`) is alive.
#   negative     an unpaired key is refused on the local transport, over the system `ssh` and through `partnerit-core stdio`
#                run from a shell on the jumphost (a shim `ssh`); `PARTNERIT_CORE_SSH=0` on a core started directly refuses
#                `stdio` (`transport_off`); a hello of another version is refused with both versions (`version_mismatch`).
#   display      over the SSH link: a display session, a GTK program in it (tests/jumphost/gtk-button.py), the window's view
#                streams frames to the client, a click through `tmux_display_click` lands in the program.
#   web          over the SSH link: a web session on the test page in the jumphost's browser, its snapshot, and the client's
#                only connection is the link; a sign-in round-trip keeps its cookies (job-h4x9).
#   web-local    (9.19b) over the SSH link, a web session with `placement: local`: its browser runs on the client (the
#                headless window client's `--web-local`, in a client container with Chromium, partnerit-jh-client-web),
#                the jumphost runs none; the snapshot has the test page's heading; a capture of the client's network
#                interface for the whole case holds no packet that is not of the SSH link to the jumphost; the audit
#                records the session as local; with the window gone, a call is refused at once with
#                `web_window_detached`. Not covered: the person's headed browser and its files (the window's own code).
#   agent        a real `claude -p` (paid, one short Haiku run) uses the tools of the jumphost's core: a window that plays
#                the person starts an agent launch on the core, whose CLI end on the jumphost is
#                tests/jumphost/relayed-claude.py; Claude Code runs on this workstation, where it is signed in, with the
#                core's arguments, and the core's MCP and hook commands run unchanged on the jumphost over `ssh`
#                (tests/jumphost/workstation-claude.py; no credential goes into a container). The agent connects to the
#                SSH target and runs `uptime` there; the jumphost core's audit holds both tool calls under the launch's
#                conversation, finished `ok`, and the launch as guarded; the token file was consumed on the jumphost.
#                Skipped when `claude` is not on this computer's PATH. The run is logged in tmp/e2e-jumphost/paid-runs.log.
#   sso          single sign-on over the real SSH link: the window's own core (in the client container) is signed in
#                interactively against a test server built from the working tree; the window client opens a second
#                link, over the system `ssh`, to the account's core on the jumphost and signs it in by delegation
#                (`auth.challenge`, the window's signature, `auth.delegate`, `auth.complete_delegated`); the jumphost
#                core's audit records the services login with the method `delegated`, the server records the
#                delegation, and no password, TOTP secret, code, refresh token or ticket (but the core's own
#                `ticket.json`) is in a report, a file or a journal of the jumphost or the client. Over WSS: not
#                covered (the delegation steps open their second link over SSH only).
#   direct       (w646.12) the direct connections through the jumphost core, from the client over the system `ssh`: an agent's
#                connect puts the target in the core's registry; access entries (`kb_access_set` of an ssh and a vnc entry,
#                `host_access`, `access_check` answered by the jumphost core, `access_probe_defaults {auto}` once and then
#                skipped); the person's own SSH session (`user_ssh_open`, `terminal_input`, output back), an agent's connect
#                refused with `person_session_open`, a `session_request` question (kind `session_handover`) refused and then
#                granted by a window, the agent's command in the session, `session_take_back` and the agent's next call refused;
#                the person's VNC session straight to the VNC target (`direct (not encrypted)`); `web_open_external` refused
#                (`not_local_core`); the audit records and no test password anywhere.
#   Later cases use `jh_exec`/`client_exec`, `jh_as <account>`, the published SSH port of the jumphost
#   ($CORE_SSH_PORT) and of its front ($CORE_WSS_PORT).
#
# PARTNERIT_E2E_ONLY="no-route" (a space-separated list of case names) runs only those cases; without it every case runs.
# PARTNERIT_E2E_KEEP=1 leaves the containers and networks up after the run (for debugging; remove them with
# `tests/e2e-jumphost.sh down`). Run it through scripts/run-limited.sh. `tests/e2e-jumphost.sh down` removes every
# partnerit-jh-* container and network of every run.
set -uo pipefail
APP=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
LIM=()
HEAVY=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh") && HEAVY=("$ROOT/scripts/run-limited.sh" --heavy)
ONLY="${PARTNERIT_E2E_ONLY:-}"
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }

# Every run names its containers and networks after itself (job-4lj.132): partnerit-jh-<run>-<name>, <run> being the
# process id, so two runs at once (two checkouts) never remove or reuse each other's bed. Published ports are chosen by
# docker. The image tags are shared: they are built from the checkout's files and only read by a run.
RUN=${PARTNERIT_JH_RUN:-$$}
NET_TARGETS=partnerit-jh-$RUN-targets
NET_FRONT=partnerit-jh-$RUN-front
C_SSHD=partnerit-jh-$RUN-sshd
C_XRDP=partnerit-jh-$RUN-xrdp
C_VNC=partnerit-jh-$RUN-vnc
C_WEB=partnerit-jh-$RUN-web
C_DB=partnerit-jh-$RUN-db
C_SERVER=partnerit-jh-$RUN-server
C_CORE=partnerit-jh-$RUN-core
C_CLIENT=partnerit-jh-$RUN-client
CORE_BIN=/opt/partnerit/bin     # on the jumphost
CLIENT_BIN=/opt/partnerit/bin   # on the client

jh_down() { jh_remove "partnerit-jh-$RUN-"; }   # this run's containers and networks only
# jh_remove <name prefix>: every container and network whose name starts with it.
jh_remove() {
  local c
  for c in $(docker ps -aq --filter "name=^$1"); do docker rm -fv "$c" >/dev/null 2>&1; done
  for c in $(docker network ls -q --filter "name=^$1"); do docker network rm "$c" >/dev/null 2>&1; done
}

if [ "${1:-}" = down ]; then jh_remove partnerit-jh-; echo "# every partnerit-jh-* container and network removed"; exit 0; fi

WORK=$(mktemp -d)
# A trap runs only between two commands: a signal that arrives while a child runs in the foreground waits for the child
# to finish (a docker build or a cargo build takes minutes). So the long steps go through `fg_run`, which runs the
# command in the background and waits for it with `wait`, which a trapped signal interrupts at once.
kill_tree() { # kill_tree <pid>: the process and all its descendants
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -TERM "$1" 2>/dev/null
  return 0
}
fg_run() {
  "$@" &
  wait $!
}
in_dir() { cd "$1" && shift && "$@"; }   # in_dir <directory> <command…>: for fg_run, whose background copy keeps its own directory
CLEANED=0
cleanup() {
  [ "$CLEANED" = 1 ] && return   # the signal handler runs it, and the EXIT trap after it must not run it again
  CLEANED=1
  trap '' INT TERM HUP
  local c
  for c in $(pgrep -P $$ 2>/dev/null); do kill_tree "$c"; done
  [ "${PARTNERIT_E2E_KEEP:-0}" = 1 ] || jh_down
  rm -rf "$WORK"
}
trap cleanup EXIT
# After the cleanup the script exits with 128 plus the signal number; the bed lock is released when the process ends.
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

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
ip_of() { # ip_of <container> <network>: fails with a message when the container has no address there
  local ip
  ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1" 2>/dev/null)
  [ -n "$ip" ] || { echo "FAIL: container $1 has no IP address on network $2 (removed, or never started)" >&2; return 1; }
  printf '%s\n' "$ip"
}
# tcp_ok <executing container> <ip> <port> [seconds]: a TCP connect that succeeds within the time.
tcp_ok() { docker exec "$1" timeout "${4:-4}" bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }
# tcp_blocked: the same connect, which must not succeed (a timeout, a refusal or an unreachable network).
tcp_blocked() { ! tcp_ok "$@"; }
wait_tcp() { # wait_tcp <container> <ip> <port>
  local _
  [ $# -ge 3 ] && [ -n "$2" ] || { echo "FAIL: wait_tcp <container> <ip> <port> called with an empty IP address or port (the target container is gone)" >&2; return 1; }
  for _ in $(seq 60); do tcp_ok "$1" "$2" "$3" 2 && return 0; sleep 1; done
  return 1
}

# ---- the test bed
build() { fg_run "${LIM[@]}" docker build -q "$@" >/dev/null; }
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
# build_programs: the core and the headless window client from the working tree (a
# heavy build, one at a time on this workstation); sets CORE_PROGRAM (the core as a release has it: no test-driver
# feature) and WINDOW_PROGRAM to copies of the built executables.
build_programs() {
  echo "# building partnerit-core and partnerit-test-window"
  fg_run in_dir "$APP" "${HEAVY[@]}" cargo build -q -p partnerit-core \
    -p partnerit-test-window --features partnerit-test-window/test-driver \
    --message-format=json >"$WORK/cargo-build.json" 2>"$WORK/cargo-build.log" \
    || { echo "FAIL: the build of partnerit-core and partnerit-test-window"; tail -20 "$WORK/cargo-build.log"; return 1; }
  built() { grep -o "\"executable\":\"[^\"]*/$1\"" "$WORK/cargo-build.json" | tail -1 | cut -d'"' -f4; }
  # The copies matter: a second build (build_td_core) replaces target/debug/partnerit-core.
  mkdir -p "$WORK/programs"
  local name
  for name in partnerit-core partnerit-test-window; do
    cp "$(built "$name")" "$WORK/programs/$name" 2>/dev/null || { echo "FAIL: the built program $name was not found"; return 1; }
  done
  CORE_PROGRAM=$WORK/programs/partnerit-core
  WINDOW_PROGRAM=$WORK/programs/partnerit-test-window
  [ -x "$CORE_PROGRAM" ] && [ -x "$WINDOW_PROGRAM" ] || { echo "FAIL: the built programs were not found"; return 1; }
}

# build_td_core: the core with its test-driver feature (partnerit-core/src/test_driver.rs: `test_tool_call`,
# `test_agent_start`, the states and the isolated `ssh`), for the cases that drive the tools through a window link or
# start agent launches. A separate build from the release-like core of the other cases; sets TD_CORE_PROGRAM.
build_td_core() {
  echo "# building partnerit-core with its test-driver feature"
  fg_run in_dir "$APP" "${HEAVY[@]}" cargo build -q -p partnerit-core --features partnerit-core/test-driver \
    --message-format=json >"$WORK/cargo-build-td.json" 2>"$WORK/cargo-build-td.log" \
    || { echo "FAIL: the build of partnerit-core with the test-driver feature"; tail -20 "$WORK/cargo-build-td.log"; return 1; }
  cp "$(grep -o '"executable":"[^"]*/partnerit-core"' "$WORK/cargo-build-td.json" | tail -1 | cut -d'"' -f4)" "$WORK/programs/partnerit-core-td" 2>/dev/null \
    || { echo "FAIL: the built partnerit-core with the test-driver feature was not found"; return 1; }
  TD_CORE_PROGRAM=$WORK/programs/partnerit-core-td
}

# install_programs: the programs into both containers, and the front listener's files as the package installs them:
# the units and the polkit rule in place, the front's user made, the units disabled.
install_programs() {
  local p
  docker cp "$CORE_PROGRAM" "$C_CORE:$CORE_BIN/partnerit-core" >/dev/null || return 1
  docker cp "$WINDOW_PROGRAM" "$C_CORE:$CORE_BIN/partnerit-test-window" >/dev/null || return 1
  docker cp "$WINDOW_PROGRAM" "$C_CLIENT:$CLIENT_BIN/partnerit-test-window" >/dev/null || return 1
  # The core's agent launches run the core itself as the bridges (`partnerit-core mcp-bridge`, `hook-bridge`).
  jh_exec chown root:root "$CORE_BIN/partnerit-core" "$CORE_BIN/partnerit-test-window" || return 1
  jh_exec chmod 755 "$CORE_BIN/partnerit-core" "$CORE_BIN/partnerit-test-window" || return 1
  client_exec chmod 755 "$CLIENT_BIN/partnerit-test-window" || return 1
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
  docker cp "$pkg/partnerit-core-account@.service" "$C_CORE:/usr/lib/systemd/system/partnerit-core-account@.service" >/dev/null || return 1
  # The account check both units ask PAM for (PAMName=partnerit-core), as the .deb installs it.
  jh_exec mkdir -p /usr/lib/pam.d || return 1
  docker cp "$pkg/pam/debian" "$C_CORE:/usr/lib/pam.d/partnerit-core" >/dev/null || return 1
  docker cp "$pkg/partnerit-core-front.rules" "$C_CORE:/usr/share/polkit-1/rules.d/50-partnerit-core-front.rules" >/dev/null || return 1
  docker cp "$pkg/partnerit-core-front.sysusers" "$C_CORE:/usr/lib/sysusers.d/partnerit-core-front.conf" >/dev/null || return 1
  jh_exec chown root:root /usr/lib/systemd/system/partnerit-core-front.service /usr/lib/systemd/system/partnerit-core@.service \
    /usr/lib/systemd/system/partnerit-core-account@.service /usr/lib/pam.d/partnerit-core \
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
  check "refused: no pin was written for a failed pairing" bash -c "! docker exec $C_CLIENT test -e /home/window/w3.pin"
  # Over WSS anybody who reaches the port can send a wrong code, so it counts against its address and leaves the code valid.
  out=$(wss_pair w3.key operator "$code" w3.pin)
  check "wss: the right code pairs after five wrong attempts" is true "$out" link.paired || show "$out"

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
  check "ssh: the window's ssh runs partnerit-core stdio (found by the remote command's search)" bash -c '[[ "$1" == *"command -v partnerit-core"* && "$1" == *" stdio'"'"'"* ]]' _ "$out"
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

# The test X server of the x11 case on the client: Xvfb on :90 with an auth file (`-auth`) and `-noreset` (without it the
# server resets when its last client leaves and drops the untrusted cookie `ssh` generated), and one on :91 without the
# SECURITY extension (as Xvnc is built), where untrusted forwarding cannot be set up.
X11_AUTH=/home/window/xauth-test
x11_server() { # x11_server <display number> [extra Xvfb options…]
  local n=$1; shift
  client_exec sh -c "rm -f /tmp/.X11-unix/X$n /tmp/.X$n-lock"
  docker exec -u window -d "$C_CLIENT" Xvfb ":$n" -auth "$X11_AUTH" -noreset -nolisten tcp -screen 0 800x600x24 "$@"
  local _
  for _ in $(seq 40); do client_exec test -S "/tmp/.X11-unix/X$n" && return 0; sleep 0.25; done
  return 1
}
# x11_tree <display number>: the windows of a test X server, as `xwininfo` lists them (empty when it does not answer).
x11_tree() { docker exec -u window -e "DISPLAY=:$1" -e "XAUTHORITY=$X11_AUTH" "$C_CLIENT" xwininfo -root -tree 2>/dev/null; }
# window_x11 <display number> <key> <x11 mode> [options…]: the window client linking over the system `ssh` with the
# person's X server named in its environment, as a window on a workstation has it.
window_x11() {
  local n=$1 key=$2 mode=$3; shift 3
  docker exec -u window -w /home/window -e HOME=/home/window -e "DISPLAY=:$n" -e "XAUTHORITY=$X11_AUTH" "$C_CLIENT" "$CLIENT_BIN/partnerit-test-window" \
    --key "$key" ssh --destination "operator@$IP_CORE_FRONT" \
    --option IdentityFile=/home/window/jh-key --option IdentitiesOnly=yes --option BatchMode=yes \
    --option StrictHostKeyChecking=accept-new --option UserKnownHostsFile=/home/window/known_hosts --x11 "$mode" "$@"
}
# x11_program <display number> <key> <mode> <title> [options…]: an X program (`xterm`, titled <title>) run in the person's
# terminal of the link; the window client's report on standard output, and whether the test X server listed the program
# while it ran in the file $WORK/x11-listed (`yes` or `no`).
x11_program() {
  local n=$1 key=$2 mode=$3 title=$4; shift 4
  local pid i
  echo no >"$WORK/x11-listed"
  window_x11 "$n" "$key" "$mode" "$@" --run "echo D=[\$DISPLAY]; xterm -fa 'DejaVu Sans Mono' -T $title -e sleep 9; echo ran" >"$WORK/x11-report.json" 2>&1 &
  pid=$!
  for i in $(seq 50); do
    if x11_tree "$n" | grep -q "$title"; then echo yes >"$WORK/x11-listed"; break; fi
    sleep 0.5
  done
  wait "$pid"
  cat "$WORK/x11-report.json"
}

# x11 (9.7b): X11 forwarding over the SSH link for the person's terminals. A program started in the person's terminal of
# the jumphost opens its window on the client's test X server (untrusted and trusted forwarding); with forwarding off the
# terminal has none of it; untrusted forwarding to an X server without the SECURITY extension brings no display and the
# window is told (the welcome's `x11`), trusted forwarding to the same server works.
case_x11() {
  local out args
  client_ssh_ready || return 1
  stop_core operator
  client_exec sh -c 'rm -f /home/window/x1*.key /home/window/known_hosts'
  client_exec su -s /bin/sh window -c "rm -f $X11_AUTH && touch $X11_AUTH && xauth -f $X11_AUTH add :90 . \$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n') && xauth -f $X11_AUTH add :91 . \$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
    || { fail "x11: the test X servers' cookies could not be made"; return 1; }
  x11_server 90 || { fail "x11: the test X server :90 did not start"; return 1; }
  x11_server 91 -extension SECURITY || { fail "x11: the test X server :91 did not start"; return 1; }
  check "x11: the test X server :90 has the SECURITY extension and :91 has not" bash -c '
    docker exec -u window -e DISPLAY=:90 -e XAUTHORITY="$1" "$2" xdpyinfo 2>/dev/null | grep -q SECURITY &&
    ! docker exec -u window -e DISPLAY=:91 -e XAUTHORITY="$1" "$2" xdpyinfo 2>/dev/null | grep -q SECURITY' _ "$X11_AUTH" "$C_CLIENT"

  # Untrusted: the first link also pairs. The program of the person's terminal is listed on the client's X server.
  out=$(x11_program 90 x1.key untrusted untrusted-probe)
  check "x11 untrusted: the link opens and the terminal ran the program" is true "$out" ok || show "$out"
  check "x11 untrusted: the core says a display arrived (welcome x11)" is true "$out" link.x11 || show "$out"
  check "x11 untrusted: the person's terminal has the forwarded DISPLAY" bash -c '[[ "$1" == *"D=[localhost:"* ]]' _ "$(jget "$out" steps.0.result.output)" || show "$out"
  check "x11 untrusted: an X program of the person's terminal is listed on the client's test X server" eq yes "$(cat "$WORK/x11-listed")"

  # The command the window ran: the explicit trust options (and no -Y).
  args=$(window_x11 90 x1.key untrusted --no-pairing --run true --hold 5 >/dev/null 2>&1 & for _ in $(seq 20); do client_exec pgrep -af 'ssh -T' && break; sleep 0.5; done; wait)
  check "x11 untrusted: ssh runs with ForwardX11=yes, ForwardX11Trusted=no and ForwardX11Timeout=0" bash -c '[[ "$1" == *"ForwardX11=yes"* && "$1" == *"ForwardX11Trusted=no"* && "$1" == *"ForwardX11Timeout=0"* && "$1" == *"stdio --x11"* && "$1" != *"ForwardX11Trusted=yes"* ]]' _ "$args" || show "$args"

  # Trusted (-Y).
  out=$(x11_program 90 x1.key trusted trusted-probe --no-pairing)
  check "x11 trusted: a display arrived" is true "$out" link.x11 || show "$out"
  check "x11 trusted: an X program of the person's terminal is listed on the client's test X server" eq yes "$(cat "$WORK/x11-listed")"

  # Off: nothing is forwarded; the terminal does not get the display of the link (the core has none for it).
  out=$(x11_program 90 x1.key off off-probe --no-pairing)
  check "x11 off: the core holds no display for the link" is false "$out" link.x11 || show "$out"
  check "x11 off: the terminal has no forwarded DISPLAY" bash -c '[[ "$1" == *"D=["* && "$1" != *"D=[localhost:"* ]]' _ "$(jget "$out" steps.0.result.output)" || show "$out"
  check "x11 off: nothing was listed on the client's test X server" eq no "$(cat "$WORK/x11-listed")"

  # An X server without the SECURITY extension: untrusted forwarding brings no display (the window is told), trusted works.
  out=$(x11_program 91 x1.key untrusted nosec-probe --no-pairing)
  check "x11 no SECURITY extension: untrusted forwarding brought no display and the welcome says so" is false "$out" link.x11 || show "$out"
  check "x11 no SECURITY extension: nothing was listed" eq no "$(cat "$WORK/x11-listed")"
  out=$(x11_program 91 x1.key trusted nosec-trusted-probe --no-pairing)
  check "x11 no SECURITY extension: trusted forwarding brings a display" is true "$out" link.x11 || show "$out"
  check "x11 no SECURITY extension: ... and the program is listed" eq yes "$(cat "$WORK/x11-listed")"

  # The core that the logins started has no DISPLAY of any login: the display belongs to the link.
  check "x11: the account's core holds no DISPLAY of a login" bash -c '! docker exec "$1" sh -c "tr \"\\0\" \"\\n\" < /proc/\$(pgrep -u operator -f \"partnerit-core serve\" | head -1)/environ | grep -q \"^DISPLAY=\""' _ "$C_CORE"
  client_exec pkill Xvfb >/dev/null 2>&1
  stop_core operator
}

# The operator's password in the jumphost image (tests/jumphost/Dockerfile.core): a visibly fake test value.
SSH_PASSWORD=fake-operator-password-0003
# window_ssh_password <key> [options…]: the client links the jumphost's core over the system `ssh` by the operator's
# password. `ssh` asks through the window client in askpass mode; the window client answers a password question from its
# environment (the variable is passed by name, so the value is on no command line).
window_ssh_password() {
  local key=$1; shift
  PARTNERIT_TEST_SSH_PASSWORD="$SSH_PASSWORD" docker exec -u window -w /home/window -e HOME=/home/window -e PARTNERIT_TEST_SSH_PASSWORD "$C_CLIENT" \
    "$CLIENT_BIN/partnerit-test-window" --key "$key" ssh --destination "operator@$IP_CORE_FRONT" \
    --option PreferredAuthentications=password --option PubkeyAuthentication=no --option NumberOfPasswordPrompts=1 \
    --option StrictHostKeyChecking=accept-new --option UserKnownHostsFile=/home/window/known_hosts-pw \
    --askpass --askpass-answer password:PARTNERIT_TEST_SSH_PASSWORD "$@"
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

# ---- cases that cross features (9.14b)

# use_core release|td: the build the jumphost's `partnerit-core` is. The accounts' cores are stopped first (a program that
# runs cannot be replaced), and a core started later is the new one.
use_core() {
  local file
  case $1 in td) file=$TD_CORE_PROGRAM ;; *) file=$CORE_PROGRAM ;; esac
  stop_core operator; stop_core second
  jh_exec systemctl stop partnerit-core@operator.service partnerit-core@second.service >/dev/null 2>&1
  docker cp "$file" "$C_CORE:$CORE_BIN/partnerit-core" >/dev/null || return 1
  jh_exec chown root:root "$CORE_BIN/partnerit-core" && jh_exec chmod 755 "$CORE_BIN/partnerit-core"
}

# The fake password of the SSH target's account (tests/sshd): the window client answers the core's password question
# from the environment by name, so the value is on no command line of the client.
TARGET_PASSWORD=fake-ssh-password-0001
# jhwin <args…>: the headless window client, as operator on the jumphost itself (the local transport), with the target's
# password in the environment under PARTNERIT_TEST_TARGET_PASSWORD.
jhwin() {
  PARTNERIT_TEST_TARGET_PASSWORD="$TARGET_PASSWORD" docker exec -u operator -w /home/operator -e HOME=/home/operator -e USER=operator -e LOGNAME=operator \
    -e PARTNERIT_TEST_TARGET_PASSWORD "$C_CORE" "$CORE_BIN/partnerit-test-window" "$@"
}
# The scripted answers of a window that plays the person: accepts a new host key, types the target's password, allows the
# test pages' origin, dismisses notices.
CLIENT_PERSON=(--answer web_origin=allow)
PERSON=(--answer host_key=yes --answer ssh_password=text:PARTNERIT_TEST_TARGET_PASSWORD --answer ssh_notice=dismiss --answer web_origin=allow)

# stand_in_up: the stand-in agent (tests/jumphost/stand-in-claude.py) first on the account's search path, and its spool
# directory empty.
stand_in_up() {
  docker cp "$APP/tests/jumphost/stand-in-claude.py" "$C_CORE:/usr/local/bin/claude" >/dev/null || return 1
  jh_exec chmod 755 /usr/local/bin/claude || return 1
  jh_as operator rm -rf /home/operator/standin
}
# agent_call <name> <tool> <arguments json>: the stand-in agent calls the tool through its MCP bridge, with or without a
# window attached; prints its reply `{"is_error": …, "text": …}` (the text is the tool's JSON text, parsed as `result`).
agent_call() {
  local name=$1 tool=$2 args=${3:-\{\}} i reply=""
  printf '{"tool":"%s","arguments":%s}' "$tool" "$args" |
    docker exec -i -u operator "$C_CORE" sh -c "mkdir -p ~/standin && cat > ~/standin/$name.tmp && mv ~/standin/$name.tmp ~/standin/$name.req" || return 1
  for i in $(seq 240); do
    reply=$(docker exec -u operator "$C_CORE" sh -c "cat ~/standin/$name.res 2>/dev/null")
    [ -n "$reply" ] && break
    sleep 0.5
  done
  python3 - "$reply" <<'PY'
import json, sys
try:
    r = json.loads(sys.argv[1])
except ValueError:
    print(json.dumps({"is_error": True, "text": "no reply of the stand-in agent", "result": None}))
    sys.exit(0)
try:
    r["result"] = json.loads(r["text"])
except ValueError:
    # A pending answer (held, still running, waiting for the user; job-mltw): a headline, the JSON object, a next step.
    t = r["text"]
    s, e = t.find("\n{"), t.rfind("\n}")
    try:
        r["result"] = json.loads(t[s + 1:e + 2]) if 0 <= s < e else None
    except ValueError:
        r["result"] = None
print(json.dumps(r))
PY
}
# stand_in_say <name> <n>: the stand-in prints n lines in its terminal, more than a screen, so what scrolled off is history.
stand_in_say() { agent_call "$1" "__say" "{\"lines\": $2}" >/dev/null; }
# operator_audit: every audit record of the operator's core on the jumphost, one JSON object per line.
operator_audit() { jh_as operator sh -c 'cat ~/.local/share/partnerit-core/*/audit/*.jsonl ~/.local/share/partnerit-core/audit/*.jsonl 2>/dev/null'; }
# audit_count <kind>: the number of records of the kind.
audit_count() { operator_audit | python3 -c 'import json,sys
n=0
for l in sys.stdin:
    try:
        n += json.loads(l).get("kind") == sys.argv[1]
    except ValueError:
        pass
print(n)' "$1"; }
# alive <pid…>: how many of the processes still exist (a zombie counts as gone).
alive() {
  local n=0 p st
  for p in "$@"; do
    st=$(jh_exec sh -c "ps -o stat= -p $p 2>/dev/null"); st=${st// /}
    [ -n "$st" ] && [[ "$st" != Z* ]] && n=$((n+1))
  done
  echo "$n"
}
# descendants <pid>: the process ids below a process on the jumphost, one per line.
descendants() { jh_exec sh -c 'walk() { for c in $(pgrep -P "$1"); do echo "$c"; walk "$c"; done; }; walk '"$1"; }
# core_pid <account>: the pid of the account's running core, or nothing.
core_pid() { jh_exec sh -c "pgrep -u $1 -f 'partnerit-core serve' | head -1"; }
# wait_core_window <attached|none>: the stand-in's `tmux_ssh_sessions` says what the core knows of its window.
operator_window_is() {
  local want=$1 i r
  for i in $(seq 30); do
    r=$(agent_call "w-$RANDOM" tmux_ssh_sessions '{}')
    [ "$(jget "$r" result.operator_window)" = "$want" ] && return 0
    sleep 0.5
  done
  return 1
}
# agent_state <key file>: the state of the agent launches, read through a window that links without pairing.
agent_state() { jhwin --key "/home/operator/$1" local --no-pairing --call test_agent_state null; }

# no-window: the window goes away; the agent works on; steps that need the person are refused at once.
case_no_window() {
  local w1 pid out r held approval before audit_before
  use_core td || return 1
  stand_in_up || return 1
  jh_as operator sh -c 'rm -f ~/nw*.key; rm -rf ~/.local/share/partnerit-core/leftover-check' >/dev/null 2>&1
  # A window that plays the person starts the stand-in agent and stays while the agent connects to the target.
  jhwin --key /home/operator/nw1.key local "${PERSON[@]}" \
    --call test_agent_start '{"request":{"cli":"claude","directory":"","cols":120,"rows":30}}' --hold 120 >"$WORK/nw1.json" 2>&1 &
  w1=$!
  r=$(agent_call c1 tmux_ssh_connect "{\"target\":\"tester@$IP_SSHD\"}")
  check "with a window: the agent's SSH connect succeeds (the window typed the password)" is false "$r" is_error || show "$r"
  check "with a window: the core says a window is attached" is attached "$r" result.operator_window || show "$r"
  r=$(agent_call c2 tmux_ssh_run '{"command":"mkdir -p /tmp/pit && touch /tmp/pit/a /tmp/pit/b"}')
  check "with a window: a harmless command runs" is false "$r" is_error || show "$r"
  r=$(agent_call c3 tmux_ssh_run '{"command":"rm -rf /tmp/pit"}')
  check "with a window: rm -rf is held for the person's approval" is held_for_approval "$r" result.error || show "$r"
  approval=$(jget "$r" result.approval)
  r=$(agent_call c5 tmux_web_open "{\"url\":\"http://$IP_WEB:8701/\",\"purpose\":\"read the test pages\"}")
  check "with a window: a web session on the test page opens (the window allowed its origin)" is false "$r" is_error || show "$r"
  stand_in_say c4 60
  # The window goes away without a word: its process is killed, its link breaks.
  jh_exec pkill -f 'partnerit-test-window --key /home/operator/nw1.key'
  wait "$w1" 2>/dev/null
  check "the window's link broke and the core saw no window" operator_window_is none
  r=$(agent_call d0 approval_wait "{\"approval\":\"$approval\"}")
  check "the approval that was held is cancelled when the window detaches" is cancelled "$r" result.state || show "$r"

  # Nothing waits for the person now: each step is refused at once, and what it would have done did not happen.
  before=$(date +%s)
  r=$(agent_call d1 tmux_ssh_run '{"command":"rm -rf /tmp/pit"}')
  check "no window: a held rm -rf is refused at once (no_operator_window)" is no_operator_window "$r" result.error || show "$r"
  check "no window: the refusal says nothing ran and gives the measured impact" bash -c '[[ "$1" == *"NOTHING ran"* && -n "$2" ]]' _ "$(jget "$r" result.message)" "$(jget "$r" result.impact)" || show "$r"
  r=$(agent_call d2 tmux_ssh_run '{"command":"ls /tmp/pit"}')
  check "no window: the files the refused rm -rf would have removed are still there" bash -c '[ "$1" = false ] && [ "$2" = 0 ]' _ "$(jget "$r" is_error)" "$(jget "$r" result.exit_code)" || show "$r"
  r=$(agent_call d3 tmux_ssh_su '{"account":"root"}')
  check "no window: a password question (su) is refused at once (no_operator_window)" is no_operator_window "$r" result.error || show "$r"
  r=$(agent_call d4 tmux_ssh_connect "{\"target\":\"tester@$IP_SSHD\",\"twin\":true}")
  check "no window: a second connect, which would ask a password, is refused at once (no_operator_window)" is no_operator_window "$r" result.error || show "$r"
  r=$(agent_call d5 tmux_web_ask_user '{"message":"Log in, please"}')
  check "no window: tmux_web_ask_user is refused at once with no_operator_window" bash -c '[[ "$1" == *no_operator_window* ]]' _ "$(jget "$r" text)" || show "$r"
  check "no window: the three refusals did not wait for a person" bash -c '[ $(( $(date +%s) - $1 )) -lt 60 ]' _ "$before"
  r=$(agent_call d6 tmux_ssh_run '{"command":"uptime"}')
  check "no window: the agent still works (uptime of the target)" has "load average" "$r" text || show "$r"
  stand_in_say d7 20

  # The next window sees the refused steps and the history of the agent's terminal.
  out=$(agent_state nw1.key)
  local terminal; terminal=$(jget "$out" steps.0.result.result.agents.0.terminal)
  check "the next window links without pairing and reads the agent's launch" bash -c '[ -n "$1" ]' _ "$terminal" || show "$out"
  out=$(jhwin --key /home/operator/nw1.key local --no-pairing --call core_refused_steps null --attach "$terminal" --history 500 --wait 2)
  check "reattached: the core says the window is attached again" is attached "$out" steps.0.result.result.operator_window || show "$out"
  r=$(python3 - "$out" <<'PY'
import json, sys
steps = json.loads(sys.argv[1])["steps"][0]["result"]["result"]["steps"]
print(" ".join(s["kind"] for s in steps))
PY
)
  check "reattached: the refused steps are listed (the held approval, su, the new connect, the page question)" bash -c '[[ "$1" == *approval*su_password*ssh_password* && "$1" == *web_ask_user* ]]' _ "$r" || show "$out"
  check "reattached: the list names the refused rm -rf and holds no secret" bash -c '[[ "$1" == *"rm -rf /tmp/pit"* && "$1" != *"$2"* ]]' _ "$(jget "$out" steps.0.result.result.steps | tr -d '\n')" "$TARGET_PASSWORD" || show "$out"
  check "reattached: the terminal's history has what scrolled off (the first call)" has "PARTNERIT-CALL: tmux_ssh_connect" "$out" steps.1.result.output || show "$out"
  check "reattached: the terminal shows the latest line too" has "PARTNERIT-SAY: 19" "$out" steps.1.result.output || show "$out"
  check "the audit holds the refused steps (operator_step_refused)" bash -c '[ "$1" -ge 4 ]' _ "$(audit_count operator_step_refused)"
  check "the target's password is in no audit record" bash -c '! docker exec -u operator "$1" sh -c "grep -rqsF -- \"$2\" ~/.local/share/partnerit-core"' _ "$C_CORE" "$TARGET_PASSWORD"

  # End all: every session and launch ends, the services stay.
  out=$(jhwin --key /home/operator/nw1.key local --no-pairing --call core_end_all null --call tools_status null --call test_agent_state null --call test_ssh_state null)
  check "end all: the call succeeded" is true "$out" ok || show "$out"
  check "end all: it ended the SSH session and the agent launch" bash -c '[ "$1" -ge 1 ] && [ "$2" -ge 1 ]' _ "$(jget "$out" steps.0.result.result.ssh)" "$(jget "$out" steps.0.result.result.agents)" || show "$out"
  check "end all: the services stay (tools_status ready)" is ready "$out" steps.1.result.result.state || show "$out"
  check "end all: no agent launch is left" is "[]" "$out" steps.2.result.result.alive || show "$out"
  check "end all: no SSH session is left" is 0 "$out" steps.3.result.result.sessions || show "$out"
  check "end all: no stand-in process is left" bash -c '! docker exec "$1" pgrep -u operator -f "/usr/local/bin/claude" >/dev/null' _ "$C_CORE"
  check "the audit holds core_ended_all" bash -c '[ "$1" -ge 1 ]' _ "$(audit_count core_ended_all)"
  stop_core operator
}

# core-killed: a SIGKILL of the core leaves nothing of what it started.
case_core_killed() {
  local w1 r pid before gone name list n
  use_core td || return 1
  stand_in_up || return 1
  jh_as operator rm -f /home/operator/ck.key
  # A window plays the person: the stand-in agent connects to the target (an `ssh` process of the core), a terminal of
  # the core runs a long `sleep`, and a second program runs on the target through the core's SSH session.
  jhwin --key /home/operator/ck.key local "${PERSON[@]}" \
    --call test_agent_start '{"request":{"cli":"claude","directory":"","cols":120,"rows":30}}' \
    --call terminal_open '{"request":{"argv":["sleep","3600"],"cols":80,"rows":24}}' --hold 90 >"$WORK/ck.json" 2>&1 &
  w1=$!
  r=$(agent_call k1 tmux_ssh_connect "{\"target\":\"tester@$IP_SSHD\"}")
  check "the agent's SSH session is up" is false "$r" is_error || show "$r"
  r=$(agent_call k2 tmux_ssh_run '{"command":"uptime"}')
  check "a command runs on the target" has "load average" "$r" text || show "$r"
  pid=$(core_pid operator)
  check "the account's core runs" bash -c '[ -n "$1" ]' _ "$pid"
  list=$(descendants "$pid" | tr '\n' ' ')
  n=$(wc -w <<<"$list")
  check "the core has started programs (terminals, the stand-in, its bridge, ssh): $n" bash -c '[ "$1" -ge 4 ]' _ "$n"
  check "among them are a sleep, an ssh and the stand-in agent" bash -c '[[ "$1" == *sleep* && "$1" == *ssh* && "$1" == *claude* ]]' _ \
    "$(for p in $list; do docker exec "$C_CORE" sh -c "tr '\\0' ' ' </proc/$p/cmdline 2>/dev/null; echo"; done)"
  # The kill: no chance to clean up.
  jh_exec kill -9 "$pid"
  for _ in $(seq 20); do [ "$(alive $pid)" = 0 ] && break; sleep 0.5; done
  check "the core is dead" eq 0 "$(alive "$pid")"
  # shellcheck disable=SC2086
  for _ in $(seq 20); do [ "$(alive $list)" = 0 ] && break; sleep 0.5; done
  # shellcheck disable=SC2086
  gone=$(alive $list)
  check "nothing the core started survives (within ten seconds, $n programs)" eq 0 "$gone" || {
    for p in $list; do docker exec "$C_CORE" sh -c "ps -o pid=,stat=,user=,cmd= -p $p 2>/dev/null"; done | sed 's/^/#   left: /' | cut -c1-200
  }
  check "no ssh process of the operator is left" bash -c '! docker exec "$1" pgrep -u operator -x ssh >/dev/null' _ "$C_CORE"
  jh_exec pkill -f 'partnerit-test-window --key /home/operator/ck.key'
  wait "$w1" 2>/dev/null
  # The next start of the core on the same data directory works and finds nothing left to clean.
  out=$(jhwin --key /home/operator/ck.key local --no-pairing --call test_agent_state null)
  check "a new core starts on the same directory and has no agent running" is "[]" "$out" steps.0.result.result.alive || show "$out"
  stop_core operator
}

# shim_ssh: a stand-in `ssh` in a directory on the jumphost that runs the remote command at once, locally: the window
# client's `ssh` link then runs `partnerit-core stdio` as a process in an agent's shell on the jumphost would.
shim_ssh() {
  docker exec -i -u operator "$C_CORE" sh -c 'mkdir -p ~/shim && cat > ~/shim/ssh && chmod 755 ~/shim/ssh' <<'SH'
#!/bin/sh
# Takes what `ssh -T -o … -- <destination> <command>` takes and runs the command here, with this account's own streams.
while [ $# -gt 0 ]; do
  case $1 in
    -o) shift 2 ;;
    --) shift; shift; break ;;
    *) shift ;;
  esac
done
exec sh -c "$*"
SH
}
# window_shim <key> [options…]: the window client on the jumphost links through the shim, as an agent's shell would.
window_shim() {
  local key=$1; shift
  docker exec -u operator -w /home/operator -e HOME=/home/operator -e USER=operator -e LOGNAME=operator \
    -e "PATH=/home/operator/shim:$CORE_BIN:/usr/local/bin:/usr/bin:/bin" "$C_CORE" "$CORE_BIN/partnerit-test-window" \
    --key "/home/operator/$key" ssh --destination operator@localhost --option BatchMode=yes "$@"
}

# client_ssh_ready: the operator's key on the client, as a person's key is on a workstation, and lingering on for operator.
client_ssh_ready() {
  docker cp "$WORK/operator-key" "$C_CLIENT:/home/window/jh-key" >/dev/null || return 1
  client_exec chown window:window /home/window/jh-key && client_exec chmod 600 /home/window/jh-key
  jh_exec loginctl enable-linger operator >/dev/null 2>&1
  return 0
}

# negative: links that must be refused.
case_negative() {
  local out ver
  use_core release || return 1
  shim_ssh || return 1
  jh_as operator sh -c 'rm -f ~/ng*.key; mkdir -p ~/.config/partnerit-core && printf "wss = true\n" > ~/.config/partnerit-core/core.toml'
  stop_core operator
  # An unpaired key on the local transport (the core starts, no pairing is offered).
  out=$(jhwin --key /home/operator/ng1.key local --no-pairing)
  check "local: an unpaired window key is refused (window_key_not_accepted)" is window_key_not_accepted "$out" error.code || show "$out"
  check "local: the refusal names no pairing code" bash -c '[[ "$1" != *"pairing_code"* ]]' _ "$out"
  # The same key pairs by itself where the transport is local and the account's own: not a way around the refusal above.
  out=$(jhwin --key /home/operator/ng1.key local)
  check "local: the same key then pairs by itself (the account's own socket)" is true "$out" link.paired || show "$out"

  # An unpaired key over SSH: by the system ssh from the client, and through `partnerit-core stdio` run from a shell on the jumphost.
  client_exec sh -c 'rm -f /home/window/ng*.key /home/window/known_hosts'
  client_ssh_ready || return 1
  out=$(window_ssh ng2.key --no-pairing)
  check "ssh from the client: an unpaired key is refused (window_key_not_accepted)" is window_key_not_accepted "$out" error.code || show "$out"
  out=$(window_shim ng3.key --no-pairing)
  check "stdio from a shell on the jumphost: an unpaired key is refused (window_key_not_accepted)" is window_key_not_accepted "$out" error.code || show "$out"
  out=$(window_shim ng1.key --no-pairing --run 'echo shim-$((6*7))')
  check "stdio from a shell on the jumphost: a paired key links (the shim is a faithful stdio)" has shim-42 "$out" steps.0.result.output || show "$out"

  # A window of another version of the protocol is refused with both versions.
  # (Not under /tmp: systemd mounts a tmpfs there that hides what `docker cp` writes.)
  ver=$(docker cp "$APP/tests/jumphost/raw-hello.py" "$C_CORE:$CORE_BIN/raw-hello.py" >/dev/null && jh_as operator python3 "$CORE_BIN/raw-hello.py" 0.0.0)
  check "another version: the core refuses the hello with version_mismatch" is version_mismatch "$ver" message.code || show "$ver"
  check "another version: the refusal names both versions" bash -c '[ "$1" = 0.0.0 ] && [ -n "$2" ] && [ "$2" != 0.0.0 ]' _ "$(jget "$ver" message.versions.window)" "$(jget "$ver" message.versions.core)" || show "$ver"
  check "another version: the refusal is the first message after the transport statement" bash -c '[[ "$1" == *refused ]]' _ "$(python3 -c 'import json,sys; print(" ".join(json.loads(sys.argv[1])["seen"]))' "$ver")" || show "$ver"

  # PARTNERIT_CORE_SSH=0 on a core started directly: stdio is refused with the reason.
  stop_core operator
  jh_as operator sh -c 'PARTNERIT_CORE_SSH=0 setsid nohup partnerit-core serve >/tmp/serve-no-ssh.log 2>&1 </dev/null &'
  for _ in $(seq 40); do [ -n "$(core_pid operator)" ] && break; sleep 0.5; done
  sleep 1
  out=$(window_shim ng1.key --no-pairing)
  check "PARTNERIT_CORE_SSH=0: the core refuses stdio (transport_off)" is transport_off "$out" error.code || show "$out"
  check "PARTNERIT_CORE_SSH=0: the local transport still works" has local "$(jhwin --key /home/operator/ng1.key local --no-pairing --run 'echo local-$((6*7))')" steps.0.result.output
  stop_core operator
  check "PARTNERIT_CORE_SSH=0: the directly started core is gone" eq "" "$(core_pid operator)"
}


# tool_text <json report> <step>: the text a test_tool_call step returned.
tool_text() { jget "$1" "steps.$2.result.result.text"; }

# display: a GTK program in the core's display session over the SSH link: the window's view of it streams frames, and a
# click through the core's tool reaches the program.
case_display() {
  local out session frames
  use_core td || return 1
  client_ssh_ready || return 1
  client_exec sh -c 'rm -rf /home/window/dp*.key /home/window/known_hosts /home/window/display-frames'
  docker cp "$APP/tests/jumphost/gtk-button.py" "$C_CORE:/usr/local/bin/gtk-button.py" >/dev/null || return 1
  jh_exec chmod 755 /usr/local/bin/gtk-button.py
  jh_as operator rm -f /home/operator/gtk-clicked
  stop_core operator
  out=$(window_ssh dp1.key --call test_tool_call '{"tool":"tmux_display_open"}')
  check "display: the session opens over the SSH link (an Xvnc of the core)" is false "$out" steps.0.result.result.is_error || show "$out"
  session=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("session",""))' "$(tool_text "$out" 0)" 2>/dev/null)
  check "display: the session has a name and a desktop size" bash -c '[ -n "$1" ] && [[ "$2" == *desktop* ]]' _ "$session" "$(tool_text "$out" 0)" || show "$out"
  out=$(window_ssh dp1.key --no-pairing \
    --call test_tool_call '{"tool":"tmux_display_run","args":{"command":"python3 /usr/local/bin/gtk-button.py /home/operator/gtk-clicked"}}' \
    --hold 4 --view "{\"session\":\"$session\",\"kind\":\"display\"}" --frames 2 --save /home/window/display-frames \
    --call test_tool_call '{"tool":"tmux_display_click","args":{"x":100,"y":100,"label":"Press me"}}' --hold 2 \
    --call test_tool_call '{"tool":"tmux_display_screenshot"}')
  check "display: the GTK program was started in the session" is false "$out" steps.0.result.result.is_error || show "$out"
  check "display: the window's view of the session streams frames over the link" bash -c '[ "$1" -ge 2 ]' _ "$(jget "$out" steps.2.result.frames)" || show "$out"
  frames=$(client_exec sh -c 'ls /home/window/display-frames | wc -l; du -sk /home/window/display-frames | cut -f1' | tr '\n' ' ')
  check "display: the frames reached the client (files, kilobytes: $frames)" bash -c 'set -- $1; [ "$1" -ge 2 ] && [ "$2" -ge 1 ]' _ "$frames"
  check "display: the click through the display session landed in the GTK program" jh_as operator test -s /home/operator/gtk-clicked
  check "display: a screenshot of the session was taken" is false "$out" steps.5.result.result.is_error || show "$out"
  # The program's window is 300x200: the core sized the display to it by itself (the minimum is 320x200).
  check "display: the core sized the display to the program's window" bash -c 'printf %s "$1" | grep -Eq "desktop\"?: *\"320x200\""' _ "$(tool_text "$out" 5)" || show "$out"
  stop_core operator
}

# web (the browser on the jumphost): a page of the managed network opens over the link and its snapshot comes back; the
# client sees no connection but the link. The other placement, the browser on the operator's computer
# (PARTNERIT_CORE_WEB_LOCAL), cannot be driven here: the headless window client has no browser of its own.
case_web() {
  local out peers w
  use_core td || return 1
  client_ssh_ready || return 1
  client_exec sh -c 'rm -f /home/window/wb*.key /home/window/known_hosts'
  stop_core operator
  window_ssh wb1.key "${CLIENT_PERSON[@]}" \
    --call test_tool_call "{\"tool\":\"tmux_web_open\",\"args\":{\"url\":\"http://$IP_WEB:8701/table\",\"purpose\":\"read the test pages\"}}" \
    --call test_tool_call '{"tool":"tmux_web_snapshot"}' \
    --call test_tool_call "{\"tool\":\"tmux_web_navigate\",\"args\":{\"url\":\"http://$IP_WEB:8701/sso/start\"}}" \
    --call test_tool_call '{"tool":"tmux_web_snapshot"}' --hold 12 >"$WORK/web.json" 2>&1 &
  w=$!
  sleep 10
  peers=$(client_exec ss -Htn state established | awk '{print $4}' | sort -u | tr '\n' ' ')
  wait "$w"
  out=$(cat "$WORK/web.json")
  check "web: the page opens through the core on the jumphost" is false "$out" steps.0.result.result.is_error || show "$out"
  check "web: the snapshot has the page's heading" has "Virtual machines" "$out" steps.1.result.result.text || show "$out"
  # job-h4x9: a sign-in round-trip (tests/web /sso/*) keeps its cookies in the jumphost's browser; its sign-in stand-in, like
  # a real single sign-on page, gives a user agent that names a headless browser no cookie.
  check "web: the sign-in round-trip opens" is false "$out" steps.2.result.result.is_error || show "$out"
  check "web: cookies survive the sign-in round-trip and navigator.cookieEnabled is true" \
    has "Cookie check: round=1 app=yes idp=yes js=yes enabled=true headless=no" "$out" steps.3.result.result.text || show "$out"
  check "web: the client's only connection is the SSH link to the jumphost ($peers)" bash -c '[ -n "$1" ]; for p in $1; do [ "$p" = "$2:22" ] || exit 1; done' _ "$peers" "$IP_CORE_FRONT"
  check "web: the audit holds the page's web_open record" bash -c '[ "$1" -ge 1 ]' _ "$(audit_count web_opened)"
  stop_core operator
}

# web-local: the browser of a web session on the client, every connection through the core. A second client container
# with Chromium (the client's image and the browser) on the front network only, its interface captured for the whole
# case by a tcpdump container in its network namespace.
C_CLIENT_WEB=partnerit-jh-$RUN-client-web
C_CAPTURE=partnerit-jh-$RUN-capture
# web_window <key> [options…]: the window client in the Chromium client, linked over the system `ssh`.
web_window() {
  local key=$1; shift
  docker exec -u window -w /home/window -e HOME=/home/window "$C_CLIENT_WEB" "$CLIENT_BIN/partnerit-test-window" \
    --key "$key" ssh --destination "operator@$IP_CORE_FRONT" \
    --option IdentityFile=/home/window/jh-key --option IdentitiesOnly=yes --option BatchMode=yes \
    --option StrictHostKeyChecking=accept-new --option UserKnownHostsFile=/home/window/known_hosts "$@"
}
# How long the browser of web-local sits idle after the page has loaded, in seconds; the hosts it asks the relay for in that
# time are asserted on.
WEB_LOCAL_IDLE=30
# The hosts web-local accepts besides the approved test pages' host, with the reason (Chromium 156 of the test image, Debian
# trixie; measured, see job-4lj.126). Chromium 159 asks for neither. Both are refused quietly by the relay rule's
# BACKGROUND_HOSTS (crates/web-tools/src/relay_rule.rs); a host is added here only after it is shown that no switch or
# preference of that Chromium stops it.
#  - accounts.google.com: `ListAccounts` of the sign-in's cookie manager at start, repeated while it fails. The feature that
#    skips it without a Google cookie (SkipListAccountsWithoutGaiaCookies) exists from Chromium 159; `signin.allowed`,
#    `--allow-browser-signin=false` and the BrowserSignin policy do not stop it in 156.
#  - update.googleapis.com: the component updater's check, started by the registration of the on-device model manifest
#    component. `--disable-component-update`, `--disable-background-networking`, the ComponentUpdatesEnabled policy and its
#    preference do not stop it in 156 (its binary has no "update checks are disabled" gate; 159 has it).
WEB_LOCAL_TOLERATED_156="accounts.google.com update.googleapis.com"
case_web_local() {
  local out w on_client on_core foreign packets mac asked strangers
  use_core td || return 1
  echo "# web-local: the client image with Chromium"
  printf 'FROM partnerit-jh-client:test\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium fonts-dejavu-core && rm -rf /var/lib/apt/lists/*\n' \
    | build -t partnerit-jh-client-web:test - || { fail "web-local: the client image with Chromium could not be built"; return 1; }
  docker rm -fv "$C_CLIENT_WEB" "$C_CAPTURE" >/dev/null 2>&1
  docker run -d --name "$C_CLIENT_WEB" --network "$NET_FRONT" --hostname partnerit-jh-client-web --shm-size 256m partnerit-jh-client-web:test >/dev/null || return 1
  docker cp "$WINDOW_PROGRAM" "$C_CLIENT_WEB:$CLIENT_BIN/partnerit-test-window" >/dev/null || return 1
  docker cp "$WORK/operator-key" "$C_CLIENT_WEB:/home/window/jh-key" >/dev/null || return 1
  docker exec "$C_CLIENT_WEB" sh -c "chmod 755 $CLIENT_BIN/partnerit-test-window && chown window:window /home/window/jh-key && chmod 600 /home/window/jh-key" || return 1
  jh_exec loginctl enable-linger operator >/dev/null 2>&1
  mkdir -p "$WORK/capture" && chmod 777 "$WORK/capture"
  docker run -d --name "$C_CAPTURE" --network "container:$C_CLIENT_WEB" --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK/capture:/cap" \
    partnerit-spike-tcpdump:local tcpdump -i eth0 -n -U -w /cap/client.pcap >/dev/null || return 1
  sleep 2
  stop_core operator
  web_window wl1.key --web-local /home/window/web-local "${CLIENT_PERSON[@]}" \
    --call test_tool_call "{\"tool\":\"tmux_web_open\",\"args\":{\"url\":\"http://$IP_WEB:8701/table\",\"purpose\":\"read the test pages\",\"placement\":\"local\"}}" \
    --call test_tool_call '{"tool":"tmux_web_snapshot"}' --hold "$((WEB_LOCAL_IDLE + 4))" >"$WORK/web-local.json" 2>&1 &
  w=$!
  on_client=0
  for _ in $(seq 60); do
    on_client=$(docker exec "$C_CLIENT_WEB" sh -c 'pgrep -c chromium || true')
    [ "${on_client:-0}" -gt 0 ] && break
    sleep 1
  done
  on_core=$(jh_exec sh -c 'pgrep -u operator -c chromium || true')
  wait "$w"
  out=$(cat "$WORK/web-local.json")
  check "web-local: the session opens with its browser on the client" is false "$out" steps.0.result.result.is_error || show "$out"
  check "web-local: the session's placement is local" bash -c '[[ "$1" == *placement*local* ]]' _ "$(jget "$out" steps.0.result.result.text)" || show "$out"
  check "web-local: Chromium runs on the client ($on_client processes)" bash -c '[ "${1:-0}" -gt 0 ]' _ "$on_client"
  check "web-local: no browser of the operator runs on the jumphost ($on_core)" eq 0 "${on_core:-0}"
  check "web-local: the snapshot has the page's heading" has "Virtual machines" "$out" steps.1.result.result.text \
    || { show "$(jget "$out" steps.1.result.result.text | grep -E '^- ' | head -5)"; show "$(operator_audit | grep -E 'web_relay|web_host' | tail -3)"; }
  check "web-local: the audit records the local session" bash -c '[[ "$1" == *\"placement\":\"local\"* ]]' _ "$(operator_audit | grep web_opened)"
  # Every host the browser asked the relay for, as the core's test-driver build records it before the rule decides
  # (`web_relay_asked`): the approved pages' host, and nothing else but the tolerated Chromium 156 hosts.
  asked=$(operator_audit | python3 -c 'import json,sys
seen = set()
for l in sys.stdin:
    try:
        r = json.loads(l)
    except ValueError:
        continue
    if r.get("kind") != "web_relay_asked":
        continue
    d = r.get("data") or r
    seen.add("%s:%s" % (d.get("host"), d.get("port")))
print(" ".join(sorted(seen)))')
  strangers=$(for h in $asked; do case "$h" in "$IP_WEB:8701") ;; *) case " $WEB_LOCAL_TOLERATED_156 " in *" ${h%:*} "*) ;; *) echo "$h" ;; esac ;; esac; done)
  check "web-local: the browser asked the relay for the approved page and only the hosts Chromium 156 cannot be stopped from asking, after ${WEB_LOCAL_IDLE} s idle (asked: $asked)" bash -c '[[ " $1 " == *" $2:8701 "* ]] && [ -z "$3" ]' _ "$asked" "$IP_WEB" "$strangers" || show "strangers: $strangers"
  # The window is gone: the session waits, and a call through another window, which hosts no browser, is refused at once.
  out=$(web_window wl2.key --call test_tool_call '{"tool":"tmux_web_snapshot"}')
  check "web-local: with its window gone, a call is refused with web_window_detached" bash -c '[[ "$1" == *web_window_detached* ]]' _ "$out" || show "$out"
  docker stop -t 5 "$C_CAPTURE" >/dev/null 2>&1
  # The frames the client sent or that were sent to it: the network's own link-local multicast from other machines
  # (the workstation's bridge announces itself with MLD, router solicitations and mDNS) is not the client's traffic.
  mac=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET_FRONT\").MacAddress}}" "$C_CLIENT_WEB")
  docker run --rm -v "$WORK/capture:/cap" partnerit-spike-tcpdump:local tcpdump -n -r /cap/client.pcap "(ip or ip6) and ether host $mac" >"$WORK/capture/client.txt" 2>/dev/null
  packets=$(wc -l <"$WORK/capture/client.txt")
  foreign=$(awk -v link="$IP_CORE_FRONT.22" '{ src=$3; dst=$5; sub(/:$/, "", dst); if (src != link && dst != link) print }' "$WORK/capture/client.txt" | head -5)
  check "web-local: the capture of the client holds the link's packets ($packets)" bash -c '[ "$1" -gt 0 ]' _ "$packets"
  check "web-local: every packet to or from the client ($mac) is of the SSH link to the jumphost" eq "" "$foreign" || printf '#   %s\n' "$foreign"
  docker rm -fv "$C_CAPTURE" "$C_CLIENT_WEB" >/dev/null 2>&1
  stop_core operator
}

# agent: a real `claude -p` uses the tools of the jumphost's core. Claude Code is signed in only on this workstation and no
# credential may go into a container, so its CLI process runs here (tests/jumphost/workstation-claude.py says how and
# why that differs from the product), with the launch the core prepared: the core starts its launch as usual, the CLI
# it starts on the jumphost is tests/jumphost/relayed-claude.py (which records the core's arguments and keeps the launch
# alive), and the core's MCP and hook commands run unchanged on the jumphost over `ssh` with the bed's key. The test
# asserts on the jumphost core's audit, not on the agent's answer.
PAID_LOG="$APP/tmp/e2e-jumphost/paid-runs.log"
# jh_ssh: the ssh command, from this workstation, to the operator's account on the jumphost, one word per line (the
# bed's own key; no user configuration, no agent forwarding, the jumphost's host key not kept).
jh_ssh() {
  printf '%s\n' ssh -F /dev/null -T -p "$CORE_SSH_PORT" -i "$WORK/operator-key" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o ForwardAgent=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR operator@127.0.0.1
}
# audit_records <kind> [conversation]: the operator core's audit records of the kind (of that conversation), one JSON
# object per line.
audit_records() { operator_audit | python3 -c 'import json,sys
for l in sys.stdin:
    try:
        r = json.loads(l)
    except ValueError:
        continue
    if r.get("kind") == sys.argv[1] and (len(sys.argv) < 3 or r.get("conversation") == sys.argv[2]):
        print(json.dumps(r))' "$@"; }
# launch_arg <option>: the value the core gave its CLI for the option.
launch_arg() { python3 -c 'import json,sys; a=json.load(open(sys.argv[1]))["argv"]; print(a[a.index(sys.argv[2])+1])' "$WORK/agent/argv.json" "$1"; }
case_agent() {
  local w1 launch launch_dir conv prompt res started finished file ssh_cmd
  if ! command -v claude >/dev/null 2>&1; then
    echo "# SKIPPED: the agent case needs Claude Code (claude) signed in on this computer; it is not on the PATH"
    return 0
  fi
  use_core td || return 1
  docker cp "$APP/tests/jumphost/relayed-claude.py" "$C_CORE:/usr/local/bin/claude" >/dev/null || return 1
  jh_exec chmod 755 /usr/local/bin/claude || return 1
  jh_as operator sh -c 'rm -rf ~/relay ~/ag*.key' >/dev/null 2>&1
  rm -rf "$WORK/agent" && mkdir -p "$WORK/agent/files" "$WORK/agent/cwd"
  stop_core operator
  prompt="Use only the PartnerIT MCP tools. First call tmux_ssh_connect with target tester@$IP_SSHD. Then call tmux_ssh_run in that session with the command uptime. Answer with the output line of uptime and nothing else."
  # A window that plays the person (it accepts the target's host key and types its password) starts the launch on the
  # core and stays attached while the agent works.
  jhwin --key /home/operator/ag1.key local "${PERSON[@]}" \
    --call test_agent_start "$(python3 -c 'import json,sys; print(json.dumps({"request":{"cli":"claude","directory":"","cols":120,"rows":30},"prompt":sys.argv[1]}))' "$prompt")" \
    --hold 240 >"$WORK/ag1.json" 2>&1 &
  w1=$!
  for _ in $(seq 60); do jh_as operator test -s /home/operator/relay/argv.json && break; sleep 0.5; done
  launch=$(jh_as operator cat /home/operator/relay/argv.json 2>/dev/null)
  check "agent: the core started its launch, and the launch's CLI on the jumphost got the core's arguments" \
    bash -c '[[ "$1" == *--mcp-config* && "$1" == *--settings* && "$1" == *tmux_ssh_connect* ]]' _ "$launch" \
    || { show "$launch"; kill "$w1" 2>/dev/null; wait "$w1" 2>/dev/null; show "$(cat "$WORK/ag1.json")"; return 1; }
  printf '%s' "$launch" >"$WORK/agent/argv.json"
  launch_dir=$(dirname "$(launch_arg --mcp-config)")
  # The three launch files the arguments name; the token and the hook key stay in the launch directory.
  for file in mcp.json settings.json instructions.md; do
    jh_as operator cat "$launch_dir/$file" >"$WORK/agent/files/$file" \
      || { fail "agent: the launch file $file could not be read"; kill "$w1" 2>/dev/null; return 1; }
  done
  mkdir -p "$(dirname "$PAID_LOG")" && echo "$(date -Is) claude agent (e2e-jumphost)" >>"$PAID_LOG"
  mapfile -t ssh_cmd < <(jh_ssh)
  echo "# agent: a paid claude -p run (haiku) on this workstation, its MCP server and hooks on the jumphost"
  fg_run "${LIM[@]}" python3 "$APP/tests/jumphost/workstation-claude.py" --launch "$WORK/agent/argv.json" --files "$WORK/agent/files" \
    --workdir "$WORK/agent/cwd" --out "$WORK/agent/result.json" --model haiku --max-turns 8 --max-budget-usd 0.50 --timeout 300 \
    -- "${ssh_cmd[@]}" >/dev/null 2>"$WORK/agent/runner.err"
  res=$(cat "$WORK/agent/result.json" 2>/dev/null)
  check "agent: claude -p finished without an error" is false "$res" is_error \
    || { show "$res"; show "$(cat "$WORK/agent/runner.err" "$WORK/agent/result.json.stderr" 2>/dev/null)"; }
  echo "# agent: turns $(jget "$res" num_turns), cost USD $(jget "$res" total_cost_usd)"
  # The bridge on the jumphost read the one-time token and removed its file; the launch (its hook key) still lives.
  check "agent: the launch's token was consumed on the jumphost (the MCP bridge ran there)" \
    bash -c 'docker exec -u operator "$1" sh -c "! test -e \"$2/mcp.token\" && test -e \"$2/hook.key\""' _ "$C_CORE" "$launch_dir"
  check "agent: no launch credential was copied to the workstation" bash -c '! ls "$1" | grep -qE "token|key"' _ "$WORK/agent/files"
  # The launch ends as a CLI would end, then the window goes.
  jh_as operator touch /home/operator/relay/stop
  sleep 2
  kill "$w1" 2>/dev/null; wait "$w1" 2>/dev/null

  conv=$(audit_records agent_launched | python3 -c 'import json,sys
for l in sys.stdin:
    r = json.loads(l)
    if r["data"].get("cli") == "claude":
        print(r.get("conversation", "")); break')
  check "agent: the audit records the launch (agent_launched, cli claude) with its conversation" bash -c '[ -n "$1" ]' _ "$conv" \
    || show "$(operator_audit | tail -5)"
  check "agent: the launch ran guarded (its session-start hook and MCP initialisation reached the core)" \
    bash -c '[[ "$1" == *"\"guarded\": true"* || "$1" == *"\"guarded\":true"* ]]' _ "$(audit_records agent_launched "$conv")"
  started=$(audit_records tool_call_started "$conv")
  finished=$(audit_records tool_call_finished "$conv")
  echo "# agent: the jumphost core's audit records of the launch's tool calls:"
  printf '%s\n%s\n' "$started" "$finished" | grep -v '^$' | sed 's/^/#   /'
  check "agent: the core recorded the agent's tmux_ssh_connect (tool_call_started, the launch's conversation)" \
    python3 -c 'import json,sys; sys.exit(0 if any(json.loads(l)["data"]["tool"] == "tmux_ssh_connect" for l in sys.argv[1].splitlines()) else 1)' "$started"
  check "agent: the core recorded the agent's tmux_ssh_run of uptime (tool_call_started, the launch's conversation)" \
    python3 -c 'import json,sys
ok = any(r["data"]["tool"] == "tmux_ssh_run" and "uptime" in r["data"].get("arguments_summary", "") for r in map(json.loads, sys.argv[1].splitlines()))
sys.exit(0 if ok else 1)' "$started"
  check "agent: both calls finished ok (tool_call_finished, status ok)" python3 -c 'import json,sys
done = {r["data"]["tool"] for r in map(json.loads, sys.argv[1].splitlines()) if r["data"]["outcome"].get("status") == "ok"}
sys.exit(0 if {"tmux_ssh_connect", "tmux_ssh_run"} <= done else 1)' "$finished"
  check "agent: the agent's answer has the target's uptime (load average)" has "load average" "$res" result || show "$res"
  check "agent: the target's password is in no audit record" bash -c '! docker exec -u operator "$1" sh -c "grep -rqsF -- \"$2\" ~/.local/share/partnerit-core"' _ "$C_CORE" "$TARGET_PASSWORD"
  stop_core operator
}

# ---- sso (9.14b): single sign-on over a real SSH link
#
# The window's own core (in the client container, started by the window client over the local transport) is signed in
# interactively against a test server built from the working tree (the released image is older than the delegation, so
# the case builds its own and removes it). The core of the account operator on the jumphost is signed in without
# typing: the window client opens a second link to it over the system `ssh`, takes its challenge, signs the delegation
# with the window's key, has the signed-in core delegate and hands the code to the jumphost core. The person's part of
# the interactive login (the server's two HTTP steps) is `tests/auth/helper.mjs login-view`, run in a container on the
# front network, the one place besides the cores where the server's name resolves. The server joins the front network
# for this case only and leaves it again, so the other cases keep their picture of the bed.
#
# The cores talk only to an https server (http is for loopback addresses): the server serves TLS itself, with a certificate
# of an authority made for the run, which both cores' computers trust while the case runs.
SSO_SERVER=partnerit-jh-$RUN-sso-server
SSO_IMAGE=partnerit-jh-sso-server:run-$RUN
SSO_DB_NAME=partnerit_sso
SSO_URL="https://$SSO_SERVER:3000"
SSO_EMAIL=alice@example.invalid
# The visibly fake password of the test account (partnerit-server/tests/lib/fake.mjs, USER_PASSWORD).
SSO_USER_PASSWORD=test-only-fake-user-password-9

# sso_helper <helper command…>: tests/auth/helper.mjs in a node container on the front network (the repository
# read-only, $WORK/sso as its work directory).
sso_helper() {
  docker run --rm --network "$NET_FRONT" --user "$(id -u):$(id -g)" -v "$ROOT:/repo:ro" -v "$WORK/sso:/work" \
    -e NODE_EXTRA_CA_CERTS=/work/ca.pem -e E2E_BASE_URL="$SSO_URL" -e E2E_WORK=/work -e E2E_ADMIN_TOTP_FILE=/work/admin-totp \
    --entrypoint node "$SSO_IMAGE" /repo/partnerit-app/tests/auth/helper.mjs "$@"
}

# sso_certificates: the run's authority and the server's certificate, and the authority in the trust stores of the client and
# the jumphost.
sso_certificates() {
  local d=$WORK/sso c
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=PartnerIT test authority" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout "$d/ca.key" -out "$d/ca.pem" 2>/dev/null || return 1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$SSO_SERVER" -keyout "$d/server.key" -out "$d/server.csr" 2>/dev/null || return 1
  openssl x509 -req -in "$d/server.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial -days 2 -out "$d/server.pem" \
    -extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$SSO_SERVER") 2>/dev/null || return 1
  for c in "$C_CLIENT" "$C_CORE"; do
    docker cp "$d/ca.pem" "$c:/usr/local/share/ca-certificates/partnerit-test.crt" >/dev/null && docker exec "$c" update-ca-certificates >/dev/null 2>&1 || return 1
  done
}

# sso_up: the server, its account and the cores' configuration; leaves SSO_AUTH_SECRET set for the seeder only.
sso_up() {
  local secret db_ip waited
  mkdir -p "$WORK/sso" && chmod 777 "$WORK/sso" || return 1
  [ -d "$ROOT/partnerit-server/node_modules" ] || { echo "FAIL: sso: $ROOT/partnerit-server/node_modules is missing (npm ci there, or link it from the main checkout in a worktree)"; return 1; }
  sso_certificates || { echo "FAIL: sso: the test certificates"; return 1; }
  echo "# sso: building the server image from the working tree"
  fg_run "${LIM[@]}" docker build -q -t "$SSO_IMAGE" "$ROOT/partnerit-server" >/dev/null || { echo "FAIL: sso: docker build of the server"; return 1; }
  docker exec "$C_DB" psql -h 127.0.0.1 -U partnerit -d partnerit -qc "create database $SSO_DB_NAME" || return 1
  secret=$(head -c 32 /dev/urandom | base64)
  docker run --rm --network "$NET_TARGETS" -e DATABASE_URL="postgres://partnerit:test-only-fake-pg-password@$C_DB:5432/$SSO_DB_NAME" "$SSO_IMAGE" node scripts/migrate.mjs >"$WORK/sso-migrate.log" 2>&1 \
    || { echo "FAIL: sso: the migration"; tail -5 "$WORK/sso-migrate.log"; return 1; }
  # The test administrator, as tests/fixture.sh seeds it, from this computer into the database over the targets network.
  db_ip=$(ip_of "$C_DB" "$NET_TARGETS")
  fg_run in_dir "$ROOT/partnerit-server" env -u NODE_ENV DATABASE_URL="postgres://partnerit:test-only-fake-pg-password@$db_ip:5432/$SSO_DB_NAME" AUTH_SECRET="$secret" BASE_URL="$SSO_URL" \
    "${LIM[@]}" npx tsx tests/seed.ts "$WORK/sso/admin-totp" >"$WORK/sso-seed.log" 2>&1 || { echo "FAIL: sso: seeding the administrator"; tail -5 "$WORK/sso-seed.log"; return 1; }
  # TRUST_PROXY: the helper plays several browsers with their own addresses, as tests/fixture.sh does.
  docker run -d --name "$SSO_SERVER" --network "$NET_TARGETS" -e DATABASE_URL="postgres://partnerit:test-only-fake-pg-password@$C_DB:5432/$SSO_DB_NAME" \
    -e AUTH_SECRET="$secret" -e BASE_URL="$SSO_URL" -e TRUST_PROXY=true \
    -e NITRO_SSL_CERT="$(cat "$WORK/sso/server.pem")" -e NITRO_SSL_KEY="$(cat "$WORK/sso/server.key")" "$SSO_IMAGE" >/dev/null || return 1
  docker network connect "$NET_FRONT" "$SSO_SERVER" || return 1
  waited=0
  until client_exec curl -s "$SSO_URL/api/health" 2>/dev/null | grep -q '"status":"ok"'; do
    waited=$((waited+1)); [ $waited -gt 120 ] && { echo "FAIL: sso: the server did not become healthy"; docker logs "$SSO_SERVER" 2>&1 | tail -5; return 1; }; sleep 0.5
  done
  sso_helper ensure-user "$SSO_EMAIL" manager,operator >/dev/null || { echo "FAIL: sso: the test account was not created"; return 1; }

  # The cores: the server in each account's file (a core started on demand has a cleared environment).
  docker cp "$CORE_PROGRAM" "$C_CLIENT:$CLIENT_BIN/partnerit-core" >/dev/null || return 1
  client_exec chmod 755 "$CLIENT_BIN/partnerit-core" || return 1
  client_exec sh -c "rm -rf /home/window/.local/share/partnerit-core /home/window/.local/state/partnerit-core /home/window/sso*.key /home/window/known_hosts; mkdir -p /home/window/.config/partnerit-core && printf 'server = \"$SSO_URL\"\n' > /home/window/.config/partnerit-core/core.toml && chown -R window:window /home/window/.config"
  docker cp "$WORK/operator-key" "$C_CLIENT:/home/window/jh-key" >/dev/null || return 1
  client_exec chown window:window /home/window/jh-key && client_exec chmod 600 /home/window/jh-key
  jh_exec loginctl enable-linger operator >/dev/null 2>&1
  stop_core operator
  SSO_OPERATOR_TOML=$(jh_as operator sh -c 'cat ~/.config/partnerit-core/core.toml 2>/dev/null')
  jh_as operator sh -c "printf '%s\nserver = \"$SSO_URL\"\n' '$SSO_OPERATOR_TOML' > ~/.config/partnerit-core/core.toml" || return 1
}

# sso_down: everything the case set up, also after a failure.
sso_down() {
  client_exec su -s /bin/sh window -c "$CLIENT_BIN/partnerit-core stop" >/dev/null 2>&1 || true
  stop_core operator
  client_exec rm -rf /home/window/.config/partnerit-core /home/window/.local/share/partnerit-core /home/window/.local/state/partnerit-core "$CLIENT_BIN/partnerit-core" /home/window/sso-url /home/window/sso-redirect
  if [ -n "${SSO_OPERATOR_TOML+x}" ]; then
    jh_as operator sh -c "printf '%s\n' '$SSO_OPERATOR_TOML' > ~/.config/partnerit-core/core.toml"
    jh_as operator sh -c 'rm -rf ~/.local/share/partnerit-core ~/.local/state/partnerit-core'
  fi
  unset SSO_OPERATOR_TOML
  local c
  for c in "$C_CLIENT" "$C_CORE"; do
    docker exec "$c" sh -c 'rm -f /usr/local/share/ca-certificates/partnerit-test.crt && update-ca-certificates --fresh' >/dev/null 2>&1
  done
  docker rm -fv "$SSO_SERVER" >/dev/null 2>&1
  docker exec "$C_DB" psql -h 127.0.0.1 -U partnerit -d partnerit -qc "drop database if exists $SSO_DB_NAME" >/dev/null 2>&1
  [ "${PARTNERIT_E2E_KEEP:-0}" = 1 ] || docker rmi "$SSO_IMAGE" >/dev/null 2>&1
}

# sso_absent <container> <needle> <dirs…>: the text is in no file under the directories (the core's own `ticket.json`
# is the one file allowed to hold a ticket, so it is not searched for tickets) and in no journal line of the container.
sso_absent() {
  local c=$1 needle=$2; shift 2
  ! docker exec "$c" grep -rqsF -- "$needle" "$@" && ! docker exec "$c" sh -c 'journalctl -q -o cat --no-pager 2>/dev/null' | grep -qF -- "$needle"
}
# sso_no_ticket <container> <dirs…>: no file other than `ticket.json` and no journal line holds a ticket (a JWT).
sso_no_ticket() {
  local c=$1; shift
  local shape='eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.'
  ! docker exec "$c" grep -rqsE --exclude=ticket.json -- "$shape" "$@" && ! docker exec "$c" sh -c 'journalctl -q -o cat --no-pager 2>/dev/null' | grep -qE -- "$shape"
}
# sso_login_methods <audit text>: the methods of the login records, space-separated.
sso_login_methods() {
  python3 -c 'import json,sys
for l in sys.stdin:
    try:
        r = json.loads(l)
    except ValueError:
        continue
    if r.get("kind") == "login":
        print(r.get("data", {}).get("method"), end=" ")' <<<"$1"
}
# client_audit: every audit record of the window's own core, one JSON object per line.
client_audit() { client_exec su -s /bin/sh window -c 'cat ~/.local/share/partnerit-core/*/audit/*.jsonl ~/.local/share/partnerit-core/audit/*.jsonl 2>/dev/null'; }

case_sso() {
  sso_up && sso_checks
  sso_down
}

sso_checks() {
  local pid i report after owner refresh code methods totp
  local target_opts=(--target-option IdentityFile=/home/window/jh-key --target-option IdentitiesOnly=yes --target-option BatchMode=yes
    --target-option StrictHostKeyChecking=accept-new --target-option UserKnownHostsFile=/home/window/known_hosts)
  window --key /home/window/sso.key local --core "$CLIENT_BIN/partnerit-core" \
    --sso-begin /home/window/sso-url --sso-complete /home/window/sso-redirect --sso-delegate --target-ssh "operator@$IP_CORE_FRONT" "${target_opts[@]}" >"$WORK/sso-report.json" 2>&1 &
  pid=$!
  # The person's part: the authorization URL the core answered, the server's login steps, the redirect back.
  for i in $(seq 120); do docker cp "$C_CLIENT:/home/window/sso-url" "$WORK/sso/url" >/dev/null 2>&1 && break; sleep 1; done
  if [ -s "$WORK/sso/url" ]; then
    sso_helper login-view "$(cat "$WORK/sso/url")" "$SSO_EMAIL" /work/redirect >"$WORK/sso/login-view.json" 2>&1
    docker cp "$WORK/sso/redirect" "$C_CLIENT:/home/window/sso-redirect.tmp" >/dev/null 2>&1 \
      && client_exec sh -c 'chown window:window /home/window/sso-redirect.tmp && mv /home/window/sso-redirect.tmp /home/window/sso-redirect'
  fi
  wait "$pid"
  report=$(cat "$WORK/sso-report.json")

  check "sso: the window's core signs in interactively with the window's key in the authorization request" is valid "$report" steps.1.result.state || show "$report"
  check "sso: the delegation steps ran over a second link, an SSH link to the jumphost core" is true "$report" ok || show "$report"
  check "sso: the jumphost core is signed in without typing" is valid "$report" steps.2.result.target_state || show "$report"
  check "sso: the jumphost core belongs to the user of the window's core" bash -c '[ -n "$1" ] && [ "$1" = "$2" ]' _ "$(jget "$report" steps.1.result.owner)" "$(jget "$report" steps.2.result.target_owner)" || show "$report"
  check "sso: the two cores have devices of their own" bash -c '[ -n "$1" ] && [ -n "$2" ] && [ "$1" != "$2" ]' _ "$(jget "$report" steps.2.result.source_device)" "$(jget "$report" steps.2.result.target_device)"
  check "sso: the jumphost core's services started after the delegated login" is true "$report" steps.2.result.target_services_ready

  after=$(window_ssh sso.key --no-pairing --call auth.status '{}')
  check "sso: a later link to the jumphost core finds it signed in" is valid "$after" steps.0.result.result.state || show "$after"
  methods=$(sso_login_methods "$(operator_audit)")
  check "sso: the jumphost core's audit records the services login with the method delegated" bash -c '[[ " $1" == *" delegated "* && "$1" != *"interactive"* && "$1" != *"stored"* ]]' _ "$methods" || echo "#   methods: $methods"
  methods=$(sso_login_methods "$(client_audit)")
  check "sso: the window's own core records its login as interactive" bash -c '[[ " $1" == *" interactive "* ]]' _ "$methods" || echo "#   methods: $methods"
  check "sso: the server holds the device_delegated record from the window's core to the jumphost core" bash -c '[ "$(printf %s "$1" | python3 -c "import json,sys; r=json.load(sys.stdin); print(r[0][\"kind\"] if r else \"\")")" = device_delegated ]' _ \
    "$(sso_helper delegations "$(jget "$report" steps.2.result.source_device)" "$(jget "$report" steps.2.result.target_device)")"

  # What must not be left anywhere: the account's password and TOTP secret, the authorization code of the redirect, the
  # refresh token of the jumphost core (it lives in the window and in the core's memory only) and a ticket outside the
  # core's own ticket file.
  refresh=$(jget "$(window_ssh sso.key --no-pairing --call auth.refresh_token '{}')" steps.0.result.result.refresh_token)
  code=$(python3 -c 'import sys,urllib.parse as u; print(u.parse_qs(u.urlparse(open(sys.argv[1]).read().strip()).query).get("code", [""])[0])' "$WORK/sso/redirect" 2>/dev/null)
  totp=$(cat "$WORK/sso/$SSO_EMAIL.totp" 2>/dev/null)
  check "sso: the test makes a refresh token and a code to look for" bash -c '[ -n "$1" ] && [ -n "$2" ] && [ -n "$3" ]' _ "$refresh" "$code" "$totp"
  check "sso: the redirect file with the code is gone from the client" bash -c '! docker exec "$1" test -e /home/window/sso-redirect' _ "$C_CLIENT"
  local needle
  for needle in "$SSO_USER_PASSWORD" "$totp" "$code" "$refresh"; do
    [ -n "$needle" ] || continue
    check "sso: a password, secret, code or token is in no report" bash -c '[[ "$1" != *"$2"* ]]' _ "$report$after" "$needle"
    check "sso: ... and in no file or journal line on the jumphost" sso_absent "$C_CORE" "$needle" /home/operator /run/user /tmp /var/log
    check "sso: ... and in no file or journal line on the client" sso_absent "$C_CLIENT" "$needle" /home/window /tmp
  done
  check "sso: no ticket outside ticket.json on the jumphost" sso_no_ticket "$C_CORE" /home/operator /run/user /tmp /var/log
  check "sso: no ticket outside ticket.json on the client" sso_no_ticket "$C_CLIENT" /home/window /tmp
  check "sso: no ticket in a report" bash -c '! grep -qE "eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\." <<<"$1"' _ "$report$after"
}

# direct (job-w646.12): the direct connections through a core on another machine. A window on the client, over the
# system `ssh`, drives the jumphost core's services: the target becomes a host of the core's registry, access entries
# of that host, the person's own SSH session to the target and its hand-over to an agent (the stand-in agent's
# `session_request`, answered by a scripted window), the person's VNC session straight to the VNC target (owner's
# decision 5), and the refusal of the browser that only the window's own core may open. The audit read on the jumphost
# holds the records. A core has one window at a time (a new link replaces the old), so the steps that need a window to
# be attached while the agent works run in a window that holds (`direct_hold`), the others in short windows.
VNC_PASSWORD=test-only-fake-vnc-pw   # the test image's (tests/vnc/Dockerfile); visibly fake
# direct_window [options…]: the client's window over the system `ssh`, with both fake target passwords in its
# environment under the names the scripted answers read (never on a command line of the window).
direct_window() {
  PARTNERIT_TEST_TARGET_PASSWORD="$TARGET_PASSWORD" PARTNERIT_TEST_VNC_PASSWORD="$VNC_PASSWORD" \
    docker exec -u window -w /home/window -e HOME=/home/window -e PARTNERIT_TEST_TARGET_PASSWORD -e PARTNERIT_TEST_VNC_PASSWORD \
    "$C_CLIENT" "$CLIENT_BIN/partnerit-test-window" --key /home/window/dc.key ssh --destination "operator@$IP_CORE_FRONT" \
    --option IdentityFile=/home/window/jh-key --option IdentitiesOnly=yes --option BatchMode=yes \
    --option StrictHostKeyChecking=accept-new --option UserKnownHostsFile=/home/window/known_hosts "$@"
}
# The scripted answers of the person: the target's host key and password, the notices, the VNC password.
DIRECT_PERSON=(--answer host_key=yes --answer ssh_password=text:PARTNERIT_TEST_TARGET_PASSWORD --answer ssh_notice=dismiss --answer vnc_password=text:PARTNERIT_TEST_VNC_PASSWORD)
DIRECT_HOLD_PID=
# direct_hold <report file> <hand-over answer> [steps…]: a window that stays 120 seconds in the background, answers
# the hand-over questions with the given choice and waits until the core says it is attached.
direct_hold() {
  local report=$1 choice=$2; shift 2
  direct_window "${DIRECT_PERSON[@]}" --answer "session_handover=$choice" "$@" --hold 120 >"$WORK/$report" 2>&1 &
  DIRECT_HOLD_PID=$!
  operator_window_is attached
}
# direct_hold_end: the holding window ends (its link breaks) and is reaped.
direct_hold_end() {
  docker exec "$C_CLIENT" pkill -f "partnerit-test-window --key /home/window/dc.key" >/dev/null 2>&1
  wait "$DIRECT_HOLD_PID" 2>/dev/null
  DIRECT_HOLD_PID=
}
case_direct() {
  local out host_id session terminal r records
  use_core td || return 1
  client_ssh_ready || return 1
  stand_in_up || return 1
  client_exec sh -c 'rm -f /home/window/dc*.key /home/window/known_hosts'
  jh_as operator sh -c 'rm -rf ~/.local/share/partnerit-core' >/dev/null 2>&1
  stop_core operator

  # A person's connect records no host (design 6.2), so the target becomes a host of the core's registry the way it does
  # in use: an agent connects to it (the window answers the host key and the password) and disconnects. The window
  # also starts the stand-in agent, whose tool calls are the agent's side of the case.
  direct_hold dch1.json refuse --call test_agent_start '{"request":{"cli":"claude","directory":"","cols":120,"rows":30}}' \
    || { fail "direct: the holding window did not attach"; show "$(cat "$WORK/dch1.json")"; return 1; }
  r=$(agent_call dc0 tmux_ssh_connect "{\"target\":\"tester@$IP_SSHD\"}")
  check "direct: an agent's connect to the target works (the host enters the core's registry)" is false "$r" is_error || show "$r"
  r=$(agent_call dc0b tmux_ssh_disconnect '{}')
  check "direct: the agent disconnects" is false "$r" is_error || show "$r"
  direct_hold_end
  out=$(direct_window --no-pairing --call registry_hosts_unassigned null)
  host_id=$(python3 - "$out" <<'PY'
import json, sys
rows = json.loads(sys.argv[1])["steps"][0]["result"]["result"]
print(rows[0]["host_id"] if rows else "")
PY
)
  check "direct: the registry of the jumphost core lists the target" bash -c '[ -n "$1" ]' _ "$host_id" || { show "$out"; return 1; }

  # The person's SSH session through the core. The window stays until the login is through (the questions need it).
  out=$(direct_window "${DIRECT_PERSON[@]}" --no-pairing \
    --call user_ssh_open "{\"address\":\"$IP_SSHD\",\"port\":22,\"account\":\"tester\",\"cols\":120,\"rows\":30}" --hold 8)
  check "direct: user_ssh_open opens the person's SSH session on the jumphost core" is true "$out" ok || show "$out"
  session=$(jget "$out" steps.0.result.result.session); terminal=$(jget "$out" steps.0.result.result.terminal)
  check "direct: the session is named user-... and has a terminal" bash -c '[[ "$1" == user-* && -n "$2" ]]' _ "$session" "$terminal" || show "$out"
  out=$(direct_window --no-pairing --call sessions_list null)
  check "direct: the person's session stays with the core when the window that opened it is gone" has "$session" "$out" steps.0.result.result || show "$out"

  # Access entries of that host, answered by the jumphost core.
  out=$(direct_window --no-pairing \
    --call kb_access_set "{\"hostId\":\"$host_id\",\"protocol\":\"ssh\",\"id\":\"22\",\"address\":\"$IP_SSHD\",\"port\":22,\"account\":\"tester\"}" \
    --call kb_access_set "{\"hostId\":\"$host_id\",\"protocol\":\"vnc\",\"id\":\"5901\",\"address\":\"$IP_VNC\",\"port\":5901}" \
    --call host_access "{\"hostId\":\"$host_id\"}" \
    --call access_check "{\"hostId\":\"$host_id\",\"protocol\":\"ssh\",\"id\":\"22\"}" \
    --call access_probe_defaults "{\"hostId\":\"$host_id\",\"auto\":true}" \
    --call access_probe_defaults "{\"hostId\":\"$host_id\",\"auto\":true}")
  check "direct: kb_access_set of an ssh entry and of a vnc entry" bash -c '[ "$1" = true ] && [ "$2" = true ]' _ "$(jget "$out" steps.0.ok)" "$(jget "$out" steps.1.ok)" || show "$out"
  r=$(python3 - "$out" <<'PY'
import json, sys
steps = json.loads(sys.argv[1])["steps"]
entries = {(e["protocol"], e["id"]): e for e in steps[2]["result"]["result"]["entries"]}
ssh, vnc = entries.get(("ssh", "22"), {}), entries.get(("vnc", "5901"), {})
print(ssh.get("address"), ssh.get("port"), ssh.get("account"), vnc.get("address"), vnc.get("port"))
PY
)
  check "direct: host_access reads both entries back ($r)" eq "$IP_SSHD 22 tester $IP_VNC 5901" "$r" || show "$out"
  check "direct: access_check of the ssh entry answers as ssh" is answers "$out" steps.3.result.result.last_check.status || show "$out"
  check "direct: last_check names the jumphost core" has partnerit-jh "$out" steps.3.result.result.last_check.core || show "$out"
  check "direct: access_probe_defaults {auto} runs the first time" is false "$out" steps.4.result.result.skipped || show "$out"
  # job-w646.19: the host answers on port 22 from the jumphost core and has an ssh entry already, so the probe finds the
  # answer and has nothing to suggest; the result must say that, not "nothing answered".
  r=$(python3 - "$out" "$IP_SSHD" <<'PY'
import json, sys
p = json.loads(sys.argv[1])["steps"][4]["result"]["result"]
ssh = [x for x in p["results"] if x["address"] == sys.argv[2] and x["port"] == 22]
print(ssh[0]["status"] if ssh else "missing", len(p["suggestions"]), p.get("outcome"))
PY
)
  check "direct: the automatic probe through the jumphost core finds the host answering on 22 (nothing new to suggest; $r)" bash -c '[ "$1" = "answers 0 known_only" ]' _ "$r" || show "$out"
  check "direct: the second automatic probe is skipped" is true "$out" steps.5.result.result.skipped || show "$out"

  # The window types into the session; the output is the target's.
  out=$(direct_window --no-pairing \
    --call terminal_input "{\"id\":\"$terminal\",\"data\":\"echo direct-marker-\$((6*7))\\n\"}" \
    --attach "$terminal" --history 200 --wait 3)
  check "direct: terminal_input reaches the person's session" is true "$out" steps.0.ok || show "$out"
  check "direct: the target's output (direct-marker-42) comes back through the core" has direct-marker-42 "$out" steps.1.result.output || show "$out"

  # The agent meets the person's session; the hand-over question travels over the link and the window refuses it.
  direct_hold dch2.json refuse --no-pairing || { fail "direct: the holding window did not attach"; return 1; }
  r=$(agent_call dc1 tmux_ssh_connect "{\"target\":\"tester@$IP_SSHD\"}")
  check "direct: an agent's connect to the host is refused (person_session_open)" has person_session_open "$r" text || show "$r"
  r=$(agent_call dc2 session_request "{\"protocol\":\"ssh\",\"session\":\"$session\",\"purpose\":\"read the logs of the target\"}")
  check "direct: the question reached the window and refuse came back" has refus "$r" text || show "$r"
  direct_hold_end
  # The next window grants it (a new link replaces the old one).
  direct_hold dch3.json grant --no-pairing || { fail "direct: the holding window did not attach"; return 1; }
  r=$(agent_call dc3 session_request "{\"protocol\":\"ssh\",\"session\":\"$session\",\"purpose\":\"read the logs of the target\"}")
  check "direct: the same request is granted by the next window" has grant "$r" text || show "$r"
  r=$(agent_call dc4 tmux_ssh_run "{\"session\":\"$session\",\"command\":\"echo delegate-ran-it\"}")
  check "direct: after the grant the agent runs a command in the person's session" has delegate-ran-it "$r" text || show "$r"
  direct_hold_end
  out=$(direct_window --no-pairing --call session_take_back "{\"kind\":\"ssh\",\"name\":\"$session\"}")
  check "direct: session_take_back returns the session to the person" is true "$out" steps.0.ok || show "$out"
  r=$(agent_call dc5 tmux_ssh_run "{\"session\":\"$session\",\"command\":\"echo after-take-back\"}")
  check "direct: after the take back the agent is refused (person_session_open, taken back)" bash -c '[[ "$1" == *person_session_open* && "$1" == *"took session"*back* ]]' _ "$(jget "$r" text)" || show "$r"

  # VNC straight from the core to the VNC target (not encrypted), and the browser that only the local core opens.
  out=$(direct_window "${DIRECT_PERSON[@]}" --no-pairing \
    --call user_vnc_open "{\"address\":\"$IP_VNC\",\"port\":5901}" \
    --call web_open_external "{\"url\":\"http://$IP_WEB:8701/\"}")
  check "direct: user_vnc_open to the VNC target through the jumphost core" is true "$out" steps.0.ok || show "$out"
  check "direct: the VNC route is direct (not encrypted)" is "direct (not encrypted)" "$out" steps.0.result.result.route || show "$out"
  check "direct: web_open_external is refused on the jumphost core (not_local_core)" bash -c '[[ "$1" == *not_local_core* ]]' _ "$out" || show "$out"

  # The audit of the jumphost core.
  records=$(operator_audit)
  for r in access_checked access_probed session_handover_requested session_handover_answered session_handed_over session_taken_back vnc_connected; do
    check "direct: the audit holds $r" bash -c 'grep -Eq "\"kind\": ?\"$1\"" <<<"$2"' _ "$r" "$records" || true
  done
  check "direct: ssh_connected is recorded with opened_by user" bash -c 'grep -E "\"kind\": ?\"ssh_connected\"" <<<"$1" | grep -Eq "\"opened_by\": ?\"user\""' _ "$records"
  check "direct: the VNC connect is recorded as direct_unencrypted" bash -c 'grep -q direct_unencrypted <<<"$1"' _ "$records"
  check "direct: access_checked and access_probed name the jumphost core" bash -c 'grep -E "\"kind\": ?\"access_(checked|probed)\"" <<<"$1" | grep -q partnerit-jh' _ "$records"
  check "direct: the hand-over was answered refused and then granted" bash -c 'grep session_handover_answered <<<"$1" | grep -q refused && grep session_handover_answered <<<"$1" | grep -q granted' _ "$records"
  check "direct: no test password in the audit of the jumphost core" bash -c '! docker exec -u operator "$1" sh -c "grep -rqsF -e \"$2\" -e \"$3\" ~/.local/share/partnerit-core"' _ "$C_CORE" "$TARGET_PASSWORD" "$VNC_PASSWORD"
  check "direct: no test password in a report of the windows" bash -c '! grep -qsF -e "$1" -e "$2" "$3"/dch1.json "$3"/dch2.json "$3"/dch3.json' _ "$TARGET_PASSWORD" "$VNC_PASSWORD" "$WORK"

  direct_window --no-pairing --call session_disconnect "{\"name\":\"$session\"}" >/dev/null 2>&1
  stop_core operator
}

bed_up || { echo "FAIL: the test bed did not come up"; docker ps -a --filter 'name=^partnerit-jh-' --format '#   {{.Names}} {{.Status}}'; exit 1; }
if want client || want wss || want wss-accounts || want ssh || want x11 || want ssh-password || want sso || want no-window || want core-killed || want negative || want display || want web || want web-local || want agent || want direct; then
  { build_programs && install_programs; } || { echo "FAIL: the programs could not be installed"; exit 1; }
fi
if want no-window || want core-killed || want display || want web || want web-local || want agent || want direct; then
  build_td_core || { echo "FAIL: the core with the test-driver feature could not be built"; exit 1; }
fi

run_case no-route case_no_route
run_case client case_client
run_case wss case_wss
run_case wss-accounts case_wss_accounts
run_case ssh case_ssh
run_case x11 case_x11
run_case ssh-password case_ssh_password
run_case sso case_sso
run_case no-window case_no_window
run_case core-killed case_core_killed
run_case negative case_negative
run_case display case_display
run_case web case_web
run_case web-local case_web_local
run_case agent case_agent
run_case direct case_direct

echo "# done: $PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]
