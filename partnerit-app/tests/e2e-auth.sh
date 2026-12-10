#!/usr/bin/env bash
# End-to-end test of partnerit-auth against the real server: the server fixture (a PostgreSQL container partnerit-test-auth-pg, the
# migration step, the seeder, the production build on 127.0.0.1), the Rust driver crates/auth/examples/e2e_auth.rs (one
# phase per run), and tests/auth/helper.mjs (the "browser" and the administrator). Prints one PASS:/FAIL: line per
# assertion; exits 0 only when every assertion passed. Takes about two minutes: the ticket lifetime is set to 60 s and
# the test waits for it to run out.
#
# The key store is a file in a temporary directory; the owner's key store is not touched. The container and the server
# are removed at the end, also after a failure.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
SERVER="$ROOT/partnerit-server"
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")

# shellcheck source=/dev/null
source "$SERVER/tests/fixture.sh"
WORK=$(mktemp -d)
cleanup() { fixture_down; rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

export E2E_WORK="$WORK" E2E_HELPER="$APP/tests/auth/helper.mjs" E2E_NODE=node
FAILS=0
LOG="$WORK/output.log"

echo "# building the test driver"
(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-auth --example e2e_auth) || { echo "FAIL: the driver did not build"; exit 1; }
DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-auth --example e2e_auth --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_auth"' | tail -1 | cut -d'"' -f4)
[ -x "$DRIVER" ] || { echo "FAIL: the driver executable was not found"; exit 1; }

fixture_up || { echo "FAIL: the server fixture did not start"; exit 1; }

phase() {
  echo "# phase $1"
  "${LIM[@]}" "$DRIVER" "$1" 2>&1 | tee -a "$LOG"
  [ "${PIPESTATUS[0]}" -eq 0 ] || FAILS=$((FAILS+1))
}
helper() { "$E2E_NODE" "$E2E_HELPER" "$@"; }

helper ensure-user alice@example.invalid manager,operator >/dev/null || { echo "FAIL: could not create the test user alice"; exit 1; }
helper ensure-user erin@example.invalid operator >/dev/null || { echo "FAIL: could not create the test user erin"; exit 1; }
helper ttl 60 >/dev/null || { echo "FAIL: could not set the ticket lifetime"; exit 1; }

phase login
fixture_stop_server || FAILS=$((FAILS+1))
phase offline
fixture_start_server || { echo "FAIL: the server did not start again"; exit 1; }
phase renew-expired
phase restart-rotation
phase crash-write
phase crash-recover
phase revoke-device
phase revoke-sessions
phase logout

if grep -q '^FAIL:' "$LOG"; then FAILS=$((FAILS+1)); fi
echo "# $(grep -c '^PASS:' "$LOG") passed, $(grep -c '^FAIL:' "$LOG") failed"
[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -15 "$FIXTURE_TMP/server.log"; }
exit $((FAILS>0))
