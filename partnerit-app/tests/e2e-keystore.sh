#!/usr/bin/env bash
# The real key store of partnerit-auth (KeyringTokenStore, keyring 4) against a real Secret Service that is not the
# owner's: gnome-keyring in a private D-Bus session, with its own runtime, data and config directories, so the owner's
# session bus, keyring daemon and keyrings are never reached. Three cases, one PASS:/FAIL: line each:
#   1. a Secret Service with an unlocked throwaway keyring: store, read, replace and delete the refresh token;
#   2. a private session bus with no Secret Service (nothing activates it): every operation fails promptly with the
#      `storage` error, which makes the application keep the token in memory for the run;
#   3. no session bus at all: the same.
# Linux only; needs dbus-run-session, gnome-keyring-daemon and the Rust toolchain. Prints a SKIP line and exits 0 when
# gnome-keyring-daemon or dbus-run-session is missing. The throwaway directory and every process started here are
# removed at the end, also after a failure.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")

if ! command -v dbus-run-session >/dev/null || ! command -v gnome-keyring-daemon >/dev/null; then
  echo "SKIP: dbus-run-session or gnome-keyring-daemon is not installed"
  exit 0
fi

T=$(mktemp -d /tmp/partnerit-keystore.XXXXXX)
cleanup() {
  # Only processes that were started with this directory in their command line (the keyring daemon's control
  # directory, the file-system helper of the private session).
  pkill -u "$(id -u)" -f -- "$T" 2>/dev/null
  rm -rf "$T"
}
source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
signals_install cleanup
echo "# building the key store test"
fg_run in_dir "$APP" "${LIM[@]}" cargo test -q -p partnerit-auth --test keyring --no-run --message-format=json >"$T/build.json" 2>/dev/null   # a failure shows below, as before
EXE=$(grep -o '"executable":"[^"]*keyring-[^"]*"' "$T/build.json" | tail -1 | cut -d'"' -f4)
[ -x "$EXE" ] || { echo "FAIL: the key store test did not build"; exit 1; }


mkdir -p "$T/run" "$T/data" "$T/config" "$T/cache"
chmod 700 "$T/run"
# Everything the daemon and the client read or write is under $T. HOME stays (the toolchain is already built).
export XDG_RUNTIME_DIR="$T/run" XDG_DATA_HOME="$T/data" XDG_CONFIG_HOME="$T/config" XDG_CACHE_HOME="$T/cache"
unset GNOME_KEYRING_CONTROL SSH_AUTH_SOCK GNOME_KEYRING_PID
OWNER_BUS=${DBUS_SESSION_BUS_ADDRESS:-}
FAILS=0
export T EXE OWNER_BUS

verdict() { # <exit code> <message>
  if [ "$1" -eq 0 ]; then echo "PASS: $2"; else echo "FAIL: $2"; FAILS=$((FAILS+1)); fi
}

# 1. a real Secret Service. `--login` reads the keyring password from stdin and creates an unlocked login keyring
# (`--unlock` alone waits for a prompt that no one can answer).
fg_run timeout 120 dbus-run-session -- bash -c '
  [ "$DBUS_SESSION_BUS_ADDRESS" != "$OWNER_BUS" ] || { echo "the private session bus is the owner bus; stopping"; exit 3; }
  echo -n "fake-throwaway-keyring-password" | gnome-keyring-daemon --foreground --login --components=secrets --control-directory="$T/run/keyring" >"$T/daemon.log" 2>&1 &
  daemon=$!
  for _ in $(seq 1 40); do [ -S "$T/run/keyring/control" ] && break; sleep 0.25; done
  "$EXE" --ignored --exact the_key_store_round_trip --test-threads=1
  rc=$?
  kill "$daemon" 2>/dev/null
  exit $rc
' >"$T/case1.log" 2>&1
RC=$?
tail -4 "$T/case1.log"
verdict $RC "case 1: store, read, replace and delete the refresh token in a real Secret Service"
[ -f "$T/data/keyrings/login.keyring" ]
verdict $? "case 1: the entries went to the throwaway keyring directory, not to the owner's keyring"

# 2. a session bus on which nothing provides org.freedesktop.secrets (the configuration lists no service directory, so
# nothing is activated).
cat >"$T/bare-bus.conf" <<'CONF'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
fg_run timeout 120 dbus-run-session --config-file="$T/bare-bus.conf" -- bash -c '
  [ "$DBUS_SESSION_BUS_ADDRESS" != "$OWNER_BUS" ] || exit 3
  "$EXE" --ignored --exact without_a_key_store_every_operation_fails_with_a_storage_error_and_does_not_hang --nocapture
' >"$T/case2.log" 2>&1
RC=$?
grep -E "the message without|test result" "$T/case2.log"
verdict $RC "case 2: a session bus without a Secret Service gives the storage error on every operation"

# 3. no session bus at all.
fg_run env -u DBUS_SESSION_BUS_ADDRESS -u DISPLAY -u WAYLAND_DISPLAY timeout 120 "$EXE" --ignored --exact without_a_key_store_every_operation_fails_with_a_storage_error_and_does_not_hang --nocapture >"$T/case3.log" 2>&1
RC=$?
grep -E "the message without|test result" "$T/case3.log"
verdict $RC "case 3: no session bus gives the storage error on every operation"

echo "# $([ $FAILS -eq 0 ] && echo all passed || echo "$FAILS failed")"
[ $FAILS -ne 0 ] && { echo "--- case logs"; tail -20 "$T"/case*.log; }
exit $((FAILS>0))
