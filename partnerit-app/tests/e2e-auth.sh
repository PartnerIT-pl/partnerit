#!/usr/bin/env bash
# End-to-end test of partnerit-auth against the real server: the server fixture (a PostgreSQL container partnerit-test-auth-pg, the
# migration step, the seeder, the production build on 127.0.0.1), the Rust driver crates/auth/examples/e2e_auth.rs (one
# phase per run), the core's driver partnerit-core/examples/e2e_login.rs (phase core-login: the login through
# partnerit-core), the core's driver partnerit-core/examples/e2e_sso.rs (phase core-sso: single sign-on by delegation
# between two cores), and tests/auth/helper.mjs (the window's login view and the administrator). Prints one PASS:/FAIL: line per
# assertion; exits 0 only when every assertion passed. Takes about five minutes: the ticket lifetime is set to 60 s and
# the test waits for it to run out.
#
# The key store is a file in a temporary directory; the owner's key store is not touched (the real key stores are
# exercised by tests/e2e-keystore.sh). The phases `tls-*` (the
# server behind a TLS terminator in the container partnerit-test-auth-tls, certificate from a throwaway CA) come after
# `logout`. The containers and the servers are removed at the end, also after a failure.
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
  docker rm -fv partnerit-test-auth-tls >/dev/null 2>&1
  [ -n "${TLS_SERVER_PID:-}" ] && kill -- -"$TLS_SERVER_PID" 2>/dev/null
  fixture_down
  rm -rf "$WORK"
}
source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
signals_install cleanup

export E2E_WORK="$WORK" E2E_HELPER="$APP/tests/auth/helper.mjs" E2E_NODE=node
FAILS=0
LOG="$WORK/output.log"

echo "# building the test driver"
fg_run in_dir "$APP" "${LIM[@]}" cargo build -q -p partnerit-auth --example e2e_auth || { echo "FAIL: the driver did not build"; exit 1; }
DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-auth --example e2e_auth --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_auth"' | tail -1 | cut -d'"' -f4)
[ -x "$DRIVER" ] || { echo "FAIL: the driver executable was not found"; exit 1; }
# The core's login (phase core-login): partnerit-core in the driver's process, with the test driver's tool calls.
CORE_DRIVER=""
if [ -z "${E2E_ONLY:-}" ] || [[ " $E2E_ONLY " == *" core-login "* ]]; then
  fg_run in_dir "$APP" "${LIM[@]}" cargo build -q -p partnerit-core --example e2e_login --features test-driver || { echo "FAIL: the core's driver did not build"; exit 1; }
  CORE_DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-core --example e2e_login --features test-driver --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_login"' | tail -1 | cut -d'"' -f4)
  [ -x "$CORE_DRIVER" ] || { echo "FAIL: the core's driver executable was not found"; exit 1; }
fi
# Single sign-on by delegation (phase core-sso): two cores in the driver's process, one interactive login.
SSO_DRIVER=""
if [ -z "${E2E_ONLY:-}" ] || [[ " $E2E_ONLY " == *" core-sso "* ]]; then
  fg_run in_dir "$APP" "${LIM[@]}" cargo build -q -p partnerit-core --example e2e_sso --features test-driver || { echo "FAIL: the single sign-on driver did not build"; exit 1; }
  SSO_DRIVER=$(cd "$APP" && "${LIM[@]}" cargo build -q -p partnerit-core --example e2e_sso --features test-driver --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*e2e_sso"' | tail -1 | cut -d'"' -f4)
  [ -x "$SSO_DRIVER" ] || { echo "FAIL: the single sign-on driver executable was not found"; exit 1; }
fi

fixture_up || { echo "FAIL: the server fixture did not start"; exit 1; }

# E2E_ONLY="core-login tls-login" runs only the named phases (those that need no earlier phase: core-login, core-sso and
# the tls-* ones; run tls-login before tls-untrusted and tls-logout).
wanted() { [ -z "${E2E_ONLY:-}" ] || [[ " $E2E_ONLY " == *" $1 "* ]]; }

phase() {
  wanted "$1" || return 0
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

# ---- the core's login (partnerit-core/examples/e2e_login.rs): auth.begin, the login view's steps (helper.mjs
# login-view), auth.complete; the owner binding; relay.open to the server only; the login gate; an expiry that ends no
# session; the refresh token handed back after a restart, a stale copy refused; MCP cannot reach auth.*; the logout.
if wanted core-login; then
  echo "# phase core-login"
  CORE_OUT="$WORK/core-login.log"
  "${LIM[@]}" "$CORE_DRIVER" 2>&1 | tee -a "$LOG" "$CORE_OUT"
  [ "${PIPESTATUS[0]}" -eq 0 ] || FAILS=$((FAILS+1))
  # An example that aborted mid-run (a panic, a kill) counts as a failure even when no check failed before it: its
  # last line, `DONE: core-login`, is missing.
  if ! grep -q '^DONE: core-login$' "$CORE_OUT"; then
    echo "FAIL: the core's login driver aborted before its last check" | tee -a "$LOG"
    FAILS=$((FAILS+1))
  fi
fi

# ---- single sign-on (partnerit-core/examples/e2e_sso.rs): core A signs in interactively with the window's key in the
# authorization request; core B is signed in by delegation (auth.challenge, the window's signature, auth.delegate,
# auth.complete_delegated) with its own device and refresh token; the server refuses a core's ticket without the window's
# signature and a key never sent at an interactive login, and records device_delegated; MCP cannot reach the commands.
if wanted core-sso; then
  echo "# phase core-sso"
  SSO_OUT="$WORK/core-sso.log"
  "${LIM[@]}" "$SSO_DRIVER" 2>&1 | tee -a "$LOG" "$SSO_OUT"
  [ "${PIPESTATUS[0]}" -eq 0 ] || FAILS=$((FAILS+1))
  if ! grep -q '^DONE: core-sso$' "$SSO_OUT"; then
    echo "FAIL: the single sign-on driver aborted before its last check" | tee -a "$LOG"
    FAILS=$((FAILS+1))
  fi
fi

# ---- TLS: the same server behind a TLS terminator in a container, with a certificate from a throwaway CA. The
# application trusts it through SSL_CERT_FILE (the platform verifier of rustls reads it on Linux; there is no other way
# to add a root in the application), the test helper through NODE_EXTRA_CA_CERTS. A second server process serves the
# same database under an https address (the issuer of the tickets is the server's address).
TLS_DIR="$WORK/tls"
TLS_PORT=${E2E_TLS_PORT:-38483}
TLS_BACKEND_PORT=${E2E_TLS_BACKEND_PORT:-38482}
TLS_CONTAINER=partnerit-test-auth-tls
TLS_URL="https://127.0.0.1:$TLS_PORT"
tls_ready=0
tls_certificates() {
  mkdir -p "$TLS_DIR" || return 1
  local name
  for name in ca other-ca; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=PartnerIT test CA $name" \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout "$TLS_DIR/$name.key" -out "$TLS_DIR/$name.pem" 2>/dev/null || return 1
  done
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=127.0.0.1" -keyout "$TLS_DIR/leaf.key" -out "$TLS_DIR/leaf.csr" 2>/dev/null || return 1
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' >"$TLS_DIR/leaf.ext"
  openssl x509 -req -in "$TLS_DIR/leaf.csr" -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca.key" -CAcreateserial -days 2 -extfile "$TLS_DIR/leaf.ext" -out "$TLS_DIR/leaf.pem" 2>/dev/null || return 1
  chmod 644 "$TLS_DIR"/*.pem "$TLS_DIR/leaf.key"
}
if command -v openssl >/dev/null 2>&1 && tls_certificates; then
  docker rm -fv "$TLS_CONTAINER" >/dev/null 2>&1
  if fg_run docker run -d --name "$TLS_CONTAINER" --network host -v "$TLS_DIR:/tls:ro" -v "$APP/tests/auth/tls-proxy.py:/tls-proxy.py:ro" python:3-alpine python /tls-proxy.py "$TLS_PORT" "$TLS_BACKEND_PORT" /tls/leaf.pem /tls/leaf.key >/dev/null; then
    TLS_SERVER_LOG="$WORK/tls-server.log"
    setsid env NITRO_HOST=127.0.0.1 NITRO_PORT="$TLS_BACKEND_PORT" BASE_URL="$TLS_URL" TRUST_PROXY=true "${LIM[@]}" bash -c "cd '$SERVER' && exec node .output/server/index.mjs" >"$TLS_SERVER_LOG" 2>&1 &
    TLS_SERVER_PID=$!
    for _ in $(seq 1 80); do
      curl -s --cacert "$TLS_DIR/ca.pem" "$TLS_URL/api/health" 2>/dev/null | grep -q '"status":"ok"' && { tls_ready=1; break; }
      sleep 0.5
    done
  fi
fi
if [ $tls_ready -eq 1 ]; then
  tls_phase() { # <phase> <variable=value>...
    local name=$1; shift
    wanted "$name" || return 0
    echo "# phase $name ($*)"
    env E2E_BASE_URL="$TLS_URL" NODE_EXTRA_CA_CERTS="$TLS_DIR/ca.pem" "$@" "${LIM[@]}" "$DRIVER" "$name" 2>&1 | tee -a "$LOG"
    [ "${PIPESTATUS[0]}" -eq 0 ] || FAILS=$((FAILS+1))
  }
  tls_phase tls-login SSL_CERT_FILE="$TLS_DIR/ca.pem"
  tls_phase tls-untrusted SSL_CERT_FILE="$TLS_DIR/other-ca.pem" E2E_TLS_CASE=wrong-ca
  tls_phase tls-untrusted E2E_TLS_CASE=no-ca
  tls_phase tls-logout SSL_CERT_FILE="$TLS_DIR/ca.pem"
else
  echo "FAIL: the TLS terminator or the https server did not start (openssl, docker or the image python:3-alpine missing?)"
  FAILS=$((FAILS+1))
  [ -f "${TLS_SERVER_LOG:-/nonexistent}" ] && tail -5 "$TLS_SERVER_LOG"
fi

if grep -q '^FAIL:' "$LOG"; then FAILS=$((FAILS+1)); fi
echo "# $(grep -c '^PASS:' "$LOG") passed, $(grep -c '^FAIL:' "$LOG") failed"
[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -15 "$FIXTURE_TMP/server.log"; }
exit $((FAILS>0))
