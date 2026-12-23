#!/usr/bin/env bash
# End-to-end test of the window through an upgrade of its packages (job-0ryh): a self-test build of the window on copies of
# the window and the core in a private directory. No server, no container, no package operation on this computer: the
# script plays the package manager (a `pacman` of its own that only answers questions, and a `sleep` under that name for
# the running transaction) and the package's scriptlet (it replaces the program files and stops the old core).
#
# Cases (ui/src/selftest-update.ts):
#   core-replaced    the core's program is replaced and the running core stopped: the window links the new core by
#                    itself, once, and never shows that the core stopped or failed.
#   update-terminal  the window's update by a command typed into a terminal (the route of Arch Linux, or without polkit):
#                    while the package manager runs the window stays; when it has ended and the core has been replaced, the
#                    window ends and its new version starts from the same path, and links the core that runs already.
#   update-outside   the window's package is upgraded without the window (a system updater): the window stays, its status
#                    says that a restart brings the new version, and `update_window_restart` does it.
# The real transactions, with the real scriptlets, are in scripts/e2e-upgrade.sh.
#
# The two update cases need an Arch Linux computer (the window asks `pacman` only where pacman's database is) and are
# SKIPPED elsewhere.
#
# Prints one PASS:/FAIL: line per assertion; exits 0 only when all pass. The build is a debug one in the checkout's own
# target directory. PARTNERIT_E2E_SKIP_BUILD=1 reuses it, PARTNERIT_E2E_ONLY="core-replaced" limits the cases,
# PARTNERIT_E2E_NESTED=1 opens the windows on a private X display. Run it through scripts/run-limited.sh.
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
source "$APP/tests/e2e_nested.sh"
LIM=("$ROOT/scripts/run-limited.sh")
TARGET=${CARGO_TARGET_DIR:-$APP/target}
WORK=$(mktemp -d /tmp/partnerit-u.XXXXXX)   # short: the core's socket is below it
FAILS=0
PIDS=()
ONLY="${PARTNERIT_E2E_ONLY:-}"
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILS=$((FAILS+1)); }
check() { if "${@:2}"; then pass "$1"; else fail "$1"; fi; }
cleanup() {
  local p d
  for p in "${PIDS[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done
  for d in "$WORK"/*/; do [ ! -e "$d/core/s/core.lock" ] || "$TARGET/debug/partnerit-core" stop --state-dir "$d/core/s" >/dev/null 2>&1; done
  if [ -n "${PARTNERIT_E2E_KEEP_WORK:-}" ]; then echo "# work directory kept: $WORK"; else rm -rf "$WORK"; fi
  e2e_nested_stop
}
source "$APP/tests/lib/signals.sh"
signals_install cleanup

if [ "${PARTNERIT_E2E_SKIP_BUILD:-0}" != 1 ]; then
  echo "# building the page and the window (debug, feature ui-selftest)"
  [ -d "$APP/ui/node_modules" ] || { echo "FAIL: $APP/ui/node_modules is missing: run 'npm ci' there (or, in a git worktree, link node_modules from the main checkout)"; exit 1; }
  fg_run in_dir "$APP/ui" "${LIM[@]}" npm run build >"$WORK/build.log" 2>&1 || { echo "FAIL: the page did not build"; tail -20 "$WORK/build.log"; exit 1; }
  [ -x "$APP/sidecars/bin/partnerit-core-x86_64-unknown-linux-gnu" ] || fg_run "${LIM[@]}" -m 6G "$APP/sidecars/build-core.sh" >"$WORK/build.log" 2>&1 || { echo "FAIL: the core did not build"; tail -20 "$WORK/build.log"; exit 1; }
  fg_run in_dir "$APP" "${LIM[@]}" -m 6G cargo build -p partnerit-app --features ui-selftest >"$WORK/build.log" 2>&1 || { echo "FAIL: the window did not build"; tail -30 "$WORK/build.log"; exit 1; }
fi
e2e_nested_start

wait_for() { # <seconds> <command...>
  local n=$1; shift
  for _ in $(seq $((n * 10))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done
  return 1
}
gone() { ! kill -0 "$1" 2>/dev/null; }

# A private installation: $D/bin has the programs, $D the window's and the core's directories.
bed() { # <case>
  D="$WORK/$1"
  mkdir -p "$D/bin" "$D/config" "$D/data" "$D/t" "$D/fake"
  cp "$TARGET/debug/partnerit-app" "$TARGET/debug/partnerit-core" "$D/bin/"
  ln -s "$APP/sidecars" "$D/bin/sidecars"
  printf '{"work_mode":"standalone"}\n' >"$D/config/settings.json"
}
window() { # <case>: starts the window, its pid in WINDOW
  env -u PARTNERIT_SERVER_URL -u PARTNERIT_WORK_MODE LANG=en_US.UTF-8 TMPDIR="$D/t" PATH="$D/fake:$PATH" \
    PARTNERIT_UI_SELFTEST=1 PARTNERIT_SELFTEST_DIR="$D" PARTNERIT_SELFTEST_CASE="$1" ${BASE:+PARTNERIT_UPDATE_TEST_BASE="$BASE"} \
    "$D/bin/partnerit-app" >"$D/out" 2>"$D/err" &
  WINDOW=$!
  PIDS+=("$WINDOW")
}
core_pid() { sed -n 's/^pid //p' "$D/core/s/core.lock"; }
replace() { cp "$D/bin/$1" "$D/bin/$1.new" && mv "$D/bin/$1.new" "$D/bin/$1"; } # as a package manager does: a new file, one rename
# Notes every core of the bed that runs, until the file $D/done is there.
watch_cores() {
  while [ ! -e "$D/done" ]; do pgrep -f "^$D/bin/partnerit-core serve" >>"$D/cores"; sleep 0.05; done
}
cores_seen() { sort -u "$D/cores" | wc -l; }
report() { # <case> <exit code>
  node "$APP/tests/window/report.mjs" "$1" "$D/out" "$2" || { FAILS=$((FAILS+1)); echo "--- stderr of the window"; tail -20 "$D/err"; }
}

if want core-replaced; then
  echo "# case core-replaced"
  bed core-replaced
  window core-replaced
  if wait_for 60 test -e "$D/signal-replace"; then
    watch_cores & WATCHER=$!
    OLD=$(core_pid)
    sleep 0.3
    replace partnerit-core
    kill -TERM "$OLD"
    wait "$WINDOW"; CODE=$?
    : >"$D/done"; wait "$WATCHER"
    report core-replaced "$CODE"
    check "core-replaced: one new core was started, after the old one ($(sort -u "$D/cores" | tr '\n' ' '))" test "$(cores_seen)" = 2
    grep -a "no link to the core" "$D/err" | sed 's/^/# /'
  else
    fail "core-replaced: the window came to the replacement"; tail -20 "$D/err"
  fi
fi

# The package database and the newest release as the window sees them: a `pacman` that answers what the window asks
# (which package owns the file, which version is installed), and a release server.
fake_system() {
  cat >"$D/fake/pacman" <<EOF
#!/bin/sh
case "\$1" in
-Qqo) case "\$2" in */partnerit-app) echo partnerit ;; */partnerit-core) echo partnerit-core ;; esac ;;
-Q) echo "\$2 \$(cat "$D/installed")-1" ;;
esac
EOF
  chmod +x "$D/fake/pacman"
  "$D/bin/partnerit-core" --version | grep -o '[0-9][0-9.]*' | head -1 >"$D/installed"
  # The transaction: a process of that name, as the kernel names it.
  mkdir -p "$D/tx"; cp "$(command -v sleep)" "$D/tx/pacman"
  mkdir -p "$D/srv/repos/PartnerIT-pl/partnerit/releases"
  python3 -I - >"$D/srv/repos/PartnerIT-pl/partnerit/releases/latest" <<'EOF'
import json
at = "%BASE%/PartnerIT-pl/partnerit/releases/download/v99.0.0/"
names = ["partnerit-99.0.0-1-x86_64.pkg.tar.zst", "partnerit-core-99.0.0-1-x86_64.pkg.tar.zst", "SHA256SUMS-linux"]
print(json.dumps({"tag_name": "v99.0.0", "html_url": "https://github.com/PartnerIT-pl/partnerit/releases/tag/v99.0.0", "draft": False, "prerelease": False, "body": "",
                  "assets": [{"name": n, "browser_download_url": at + n, "size": 1} for n in names]}))
EOF
  python3 -I -c '
import http.server, sys
root, port_file = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try: body = open(root + self.path, "rb").read().replace(b"%BASE%", base.encode())
        except OSError: self.send_error(404); return
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
base = "http://127.0.0.1:%d" % s.server_address[1]
open(port_file + ".t", "w").write(base)
import os; os.rename(port_file + ".t", port_file)
s.serve_forever()' "$D/srv" "$D/base" &
  PIDS+=("$!")
  wait_for 10 test -s "$D/base"
  BASE=$(cat "$D/base")
}
# The new version of the window: a program at the same path that notes its start and then runs the real window through
# the case `update-after`.
new_window() {
  mv "$D/bin/partnerit-app" "$D/bin/partnerit-app-real"
  cat >"$D/bin/partnerit-app.new" <<EOF
#!/bin/sh
echo \$\$ >>"$D/relaunched"
PARTNERIT_SELFTEST_CASE=update-after exec "$D/bin/partnerit-app-real" >"$D/out2" 2>"$D/err2"
EOF
  chmod +x "$D/bin/partnerit-app.new"
  mv "$D/bin/partnerit-app.new" "$D/bin/partnerit-app"
  echo 99.0.0 >"$D/installed"
}
after_relaunch() { # <case>: the second window came up at the end of the first, once
  local new
  check "$1: the old window ended" wait_for 40 gone "$WINDOW"
  wait "$WINDOW"
  check "$1: with exit code 0, by its own exit and not by the limit" test "$? $(grep -c 'did not exit within' "$D/err")" = "0 0"
  check "$1: the new version started from the installed path" wait_for 20 test -s "$D/relaunched"
  check "$1: once" test "$(wc -l <"$D/relaunched")" = 1
  new=$(head -1 "$D/relaunched"); PIDS+=("$new")
  wait_for 90 gone "$new"
  cp "$D/out" "$D/out1"; cp "$D/out2" "$D/out"
  report "$1 (the new window)" "$(grep -aq '"ok":true' "$D/out2" && echo 0 || echo 1)"
}

if [ ! -d /var/lib/pacman/local ] && { want update-terminal || want update-outside; }; then
  echo "SKIPPED: update-terminal, update-outside (no pacman database on this computer)"
  ONLY="none"
fi

if want update-terminal; then
  echo "# case update-terminal"
  bed update-terminal; fake_system
  window update-terminal
  if wait_for 60 test -e "$D/signal-typed"; then
    watch_cores & WATCHER=$!
    OLD=$(core_pid)
    "$D/tx/pacman" 600 & TX=$!; PIDS+=("$TX")
    replace partnerit-core
    new_window
    sleep 12
    check "update-terminal: the window stays while the package manager runs" kill -0 "$WINDOW"
    kill "$TX"; wait "$TX" 2>/dev/null
    sleep 3
    kill -TERM "$OLD"   # the package's own wait, a few seconds after the end (restart-cores)
    after_relaunch update-terminal
    : >"$D/done"; wait "$WATCHER"
    check "update-terminal: one new core was started, and the new window linked it ($(sort -u "$D/cores" | tr '\n' ' '))" test "$(cores_seen)" = 2
  else
    fail "update-terminal: the window came to the typed command"; tail -20 "$D/err"; tail -3 "$D/out"
  fi
fi

if want update-outside; then
  echo "# case update-outside"
  bed update-outside; fake_system
  window update-outside
  if wait_for 60 test -e "$D/signal-ready"; then
    new_window
    after_relaunch update-outside
    check "update-outside: the window restarted only when it was asked to" test -e "$D/signal-asked"
  else
    fail "update-outside: the window came up"; tail -20 "$D/err"; tail -3 "$D/out"
  fi
fi

[ "$FAILS" = 0 ] && echo "all checks passed" || echo "$FAILS checks failed"
[ "$FAILS" = 0 ]
