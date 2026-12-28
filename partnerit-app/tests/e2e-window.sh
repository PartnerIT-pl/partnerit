#!/usr/bin/env bash
# End-to-end test of the login in the application window against the real server: the server fixture (a PostgreSQL
# container partnerit-test-auth-pg and the production build on 127.0.0.1), a release build of the window with the `ui-selftest`
# feature, and one self-test process per case (ui/src/selftest.ts). The window opens on the desktop for a few seconds
# per case; nothing takes screenshots. The login runs in the window's login view, whose only route to the server is the
# core's relay: the test build fills the server's own page with the fake test account (PARTNERIT_SELFTEST_EMAIL,
# PARTNERIT_SELFTEST_PASSWORD, the TOTP secret in PARTNERIT_SELFTEST_TOTP_FILE). The window's copy of its core's refresh
# token is a file in the temporary directory and the application's configuration is in the same directory, so the
# owner's key store and configuration are not touched.
#
# Cases (see the head of ui/src/selftest.ts): login, seed, stored, ssh (below), revoke (the script revokes the user's
# tokens on the server while a terminal is open), leave, offline (server stopped, valid ticket), expired (server stopped,
# ticket past its term: the workspace opens with new work paused; takes about 70 s because the shortest ticket the server
# allows is 60 s).
#
# The ssh case runs the application's tools in the window against a local sshd container (tests/sshd; named
# partnerit-e2e-window-sshd-<pid>, published on 127.0.0.1 only, the visibly fake passwords of its Dockerfile, removed at the
# end): the password window, the approval panel, logout and a second login, through the test-only direct tool call (no
# agent). Afterwards the script checks the audit log, that the typed password is in no file of the run (the
# application's data, logs, the copy of every event sent to the page, the core's private directory), and that no ssh
# process, no password socket and no session on the container is left. The fake password reaches the application only
# through the environment of that one run (PARTNERIT_SELFTEST_SSH_PASSWORD).
#
# The agent case (work package 1.3b) starts agents from the window with "Start agent". Free part: the stand-in Claude
# Code of tests/window/stand-in, put first on the core's search path for that one run (no model call): the tools it lists through the
# real MCP bridge (the core's mcp-bridge subcommand), a guarded and a not-guarded launch, closing a tab and logging out end the launches and their
# processes; the audit log holds the launch records. Paid part, only after the free part passed: one run per CLI of
# PARTNERIT_E2E_NESTED=1 runs the windows on a private X display (Xvnc, tests/e2e_nested.sh) instead of the desktop: no window, no
# keyboard focus taken. Unset: the windows open on the current desktop.
# PARTNERIT_E2E_CLIS (default "claude copilot"; empty: free only) starts the real CLI from the window with a first prompt to
# connect to the sshd container and run uptime; the page answers the host key and types the fake password. The
# assertions read the window's audit log (the records of that run), never the agent's answer. Outputs of a paid run are
# kept in partnerit-app/tmp/e2e-window/<cli>-agent/ (git-ignored) and reused: PARTNERIT_E2E_FRESH=1 runs every paid
# case again, PARTNERIT_E2E_FRESH="claude-agent" only that one; paid runs are logged in tmp/e2e-window/paid-runs.log.
# A saved case is reused only when the window, the helpers and the case's text are unchanged (stamp.txt, tests/e2e_cache.sh);
# otherwise the script says why and runs it again. PARTNERIT_E2E_REUSE=any reuses a stale one anyway, with a WARNING line.
#
# The sessions case (work package 1.9) runs the sessions panel against the same kind of container, free (no agent, no
# model call): two conversations through the test-only direct tool call, the panel's Show, Take control, Give
# back control and Disconnect, text typed in the view of the session. Afterwards the script checks the audit log (the pause, the resume,
# the refused calls, the disconnect by the user) and the container (the file the user typed arrived, the files of the
# refused or unpaused attempts did not; nothing is left).
#
# The audit case (work package 1.8b) runs the audit view against the same kind of container, free: a connect, a command,
# a destructive command held and cancelled, and a command with a fake secret (assembled at run time from parts) that
# runs and is an incident; then the view's list, filters, expanded row, secret row, live update, the sessions panel's Audit action and
# the integrity line. Afterwards the script checks what the page counted against the log file (the rows of the session
# filter and of the kind filter, the secret rule), that the fake secret is in no file of the run, and that the head the
# integrity line showed is the head of the file's chain as the independent Node verifier of crates/audit computes it.
#
# The incidents case (work package 5.5) runs the incidents inbox against the same kind of container, free: a command with a
# fake secret (assembled at run time from parts) runs and is an incident, and a command whose output holds another one is redacted; the
# inbox lists both (the first, a value with a correct checksum, shows the sentence about a valid format under its rule;
# the second, of unknown format, shows none), a new one appears while the view is open, Confirm and Dismiss decide them with the user's name; a new
# process of the window (incidents-after) still has both, refuses a second decision, and after the logout refuses every
# command of the inbox and of the synchronisation. Afterwards the script checks the store file (states, who decided, mode
# 0600), the audit log (the decisions, the user) and that neither fake secret is in any file of the run.
#
# The sync case (work package 5.5) runs the synchronisation against the same container and the server fixture, free: after
# real activity the indicator says "up to date" with nothing waiting; the script stops the server on the window's signal,
# the indicator says offline and the waiting count grows, then the script starts it and the queue drains; a second outage
# ends the window with items waiting, and sync-after (a new process) sends them. Afterwards the script compares the
# server's database with the local audit log (the same number of records, each record once, the same newest record, no
# chain break flagged), looks for the incident with its decided state, and for the fake secret in every row received.
#
# The work-mode cases (work package job-px2) run first, each in a configuration directory of its own and without the
# server: mode-choice (a first start: PARTNERIT_WORK_MODE unset, nothing stored; the two tiles, choosing standalone), standalone
# (a start with the stored standalone mode: no login, a terminal, nothing of the synchronisation, the settings, a change
# to the server mode cancelled and then confirmed) and mode-pinned (PARTNERIT_WORK_MODE=standalone: the settings are read-only).
# After each the script reads the mode from settings.json; after standalone also the record of the change in the
# standalone audit log, and that the run wrote nothing into the data directories of the server mode. The restart itself
# is not covered here (a build with ui-selftest answers the command instead of restarting); see tests/e2e-mode.sh.
#
# The kb case (job-q45.6, job-q45.4) runs the question about a new host and the Systems view against the same kind of
# container, free, in a data directory of its own (so the container's host is new to its registry): a connect records
# the host without asking, the Systems view opens its question, which names a new system, the view lists it, shows its
# document and saves a switched-off collector; the person writes, changes and deletes a note, and adds a host by hand and
# deletes it by typing its name; last, the connect must have been announced by a notification. Afterwards
# the script reads the registry file and the settings file.
#
# The rdp case (job-yd4.8, the page) runs the RDP questions, the sessions panel's RDP row and the desktop view against
# the xrdp container of tests/xrdp (`partnerit-e2e-window-xrdp-<pid>` on 127.0.0.1, its visibly fake password), free:
# an agent's connect through the test-only direct call, the certificate and password questions answered in the page,
# the desktop drawn in a tab while the agents have control, the user's control taken, keys and a click sent, the control
# given back and the session disconnected (ui/src/selftest-rdp.ts). Afterwards the script reads the container's input
# log: F7, F8, F9 and a middle click that the user typed in the desktop view must have reached the X session, F10, typed
# while the agents had control, must not; and the fake password must be in no file of the window's data directory.
#
# The rdp-powershell case (job-w4xb) needs a Windows with PowerShell, which no container has: it runs only with
# PARTNERIT_E2E_WIN_HOST=<address of the win11 test VM> (account PARTNERIT_E2E_WIN_USER, default User; password
# PARTNERIT_E2E_WIN_PASSWORD, default the VM's test password), otherwise it is skipped with a line that says so. Free, in the
# standalone mode, in a data directory of its own (tests/window/rdp-powershell.js, given to the page from outside, so the
# case is no part of the page's sources): an agent connects over RDP through the test-only direct call, the PowerShell view of the
# session is opened once, and two commands of the agent, the second one while it runs, appear in it without it being opened again.
# Afterwards the script checks that the page was told of them by the core's `rdp-powershell` events, and that no event carried
# a command's text.
#
# The vnc case (job-rrg.2, the page) runs the VNC question, the sessions panel's VNC and tunnel rows and the VNC desktop
# view against two containers (`partnerit-e2e-window-vnc-<pid>`: the TigerVNC image of tests/vnc, a direct connection;
# `partnerit-e2e-window-vncssh-<pid>`: the VNC-over-SSH image of tests/vnc-ssh, a connection through an SSH tunnel; both
# on 127.0.0.1 with the images' visibly fake passwords), free: the direct connect with its password typed in the page,
# the desktop drawn while the agents have control, the user's control taken, a click and a typed command sent, the
# control given back, the session disconnected with its end in words; then the tunnelled connect with the tunnel's SSH
# questions, its row with the tunnel inside, and its disconnect (ui/src/selftest-vnc.ts). Afterwards the script reads
# the direct container: the file the typed command writes must hold its mark, and the q typed while the agents had
# control must not have reached the X session; and the fake passwords must be in no file of the window's data directory.
#
# The web case (job-1sj.5, the page) runs the window's side of the agents' browser against the test pages container
# (`partnerit-e2e-window-web-<pid>`: the image of tests/web on 127.0.0.1, its HTTP port; the pages hold visibly fake
# values), free: an agent opens a session on the pages, a new site (the same pages under `localhost`) is asked and allowed
# in the page, the sessions panel shows the web row, the page is drawn in a tab while the agents drive and refuses typed
# keys then (the address read-only, Back disabled), the user takes control and types the account into the login form,
# gives control back, the agent's password field is asked and answered in the page's password dialog, the agent signs
# in and the page answers "ok"; then the user takes control again and navigates: an address typed into the address bar,
# one on the container's HTTPS port (the certificate question, answered), Back, a new tab, the first tab selected, the
# second closed (with one tab left it has no close button), with the tab strip and `web_tabs` agreeing at each step; after
# Take control, Give back control and another tab while the agent presses a button, the page drawn on coming back is the
# page as it is (job-7vpp); the HTTP login dialog of a basic-auth page, answered with the fake account; the agent's
# request to the user done in the
# page, with the window's own list of a drop-down; the page's alert, confirm and prompt answered in the strip above it;
# a Delete click held in the approval panel (the site, the element's picture, the action in words), cancelled, then
# approved and run once; and Disconnect ends the session (ui/src/selftest-web.ts). It needs an installed Chromium-family browser. Afterwards the fake password
# must be in no file of the window's data directory.
#
# The direct case (job-w646, the owner's request of 2026-12-16) drives the person's direct connections in the real window
# against the four containers at once (sshd, xrdp, TigerVNC, the test pages; ui/src/selftest-direct.ts), free, in a data
# directory of its own: an agent's connect records the host; the Systems view shows its ways in and the automatic probe of
# the default ports; the person adds an SSH, an RDP, a VNC and a web way with Add... and an SSH way on a closed port, and
# Check says what answers; an address typed into the picker is connected to: Cancel during a VNC attempt that nothing
# answers and during an SSH login that asks leaves nothing and brings the form back, which then logs in (no second host);
# Connect opens the person's terminal (the window asks the password), the RDP and VNC desktops
# and the web panel (Ctrl+Shift+O and the picker for one of them); the Sessions panel lists the four as the person's; an
# agent's `session_request` shows the hand-over question, Allow hands the SSH session over, the agent's command runs in it,
# the person takes it back and the agent's next call is told so; Disconnect ends the four. Afterwards the script reads
# the audit log (the checks, the person's sessions, the whole hand-over) and looks for the fake passwords and for what is
# left on the containers.
#
# The workspaces case (job-xg9w) drives workspaces in the real window against the sshd container, free, in a data directory
# of its own (ui/src/selftest-workspaces.ts): workspaces, systems and hosts made and placed in the window; an agent (the
# stand-in Claude Code, started with "Start agent") whose tools see only its workspace; the question before it connects to
# the container, whose host belongs to another workspace; the switch on four views; a workspace deleted. At the page's
# signals the script counts the connections in the container's log: the question and the refusal must add none, Allow must
# add one. Afterwards it reads the audit log and looks for the fake password and the fake secrets.
#
# The workspace-protocols case (job-8k2v) asks the same question before an RDP, a VNC and a web connection, free, against the
# containers of tests/xrdp, tests/vnc and tests/web. A counter of connections (tests/window/counting_proxy.py) stands before
# each: none may come between the agent's call and the end of the refusal. The question before a cluster is in the cluster case.
#
# The workspaces-shared case (job-8k2v) runs two windows at once, free: two cores and two persons of one organisation, against
# the sshd container (ui/src/selftest-workspaces-shared.ts). What one changes in the tree of workspaces must arrive in the other
# without a restart; the second one deletes the workspace in which an agent of the first works. The cores read the tree every 3
# seconds (`refresh` of the login's tuning), the product does it every ten minutes.
#
# The workspace-paid case (job-8k2v) is one short paid run of Claude Code (haiku) in a workspace: the audit log must show its own
# system answered, the other one refused, and one connection outside, after the person's answer. Its outputs are kept and reused
# like those of the agent-paid cases (tmp/e2e-window/workspace-paid); it runs when claude is among PARTNERIT_E2E_CLIS.
#
# The issues case (job-37e2) drives the view Issues, free and without a container (ui/src/selftest-issues.ts): an issue of
# the person with a system and a host, commented, changed in its form, closed and opened again, one an agent makes with `bd`, HTML in
# both shown as text, the filters, the tree and its keys, and "Give to an agent" with the stand-in. Afterwards the script reads the audit log, which must hold
# no text of an issue.
#
# The cluster case (job-iwj4.7) drives the Kubernetes screens of Systems against a real API server: k3s in a local container
# (`partnerit-k3s-e2e-window-<pid>`, image rancher/k3s, unprivileged, no agent, no published port, 1500 MiB; the test downloads
# nothing, the image must be there) and a second one (`...-b`) that plays the same cluster after it was rebuilt. The test core
# gets its own HOME (PARTNERIT_SELFTEST_CORE_HOME) with a kubeconfig of one context, `prod-eu`, and a `kubectl` that is a wrapper
# over `docker exec` (PARTNERIT_SELFTEST_CORE_PATH); the wrapper appends the time and the arguments of every call to a log. The
# page (ui/src/selftest-cluster.ts) lists the context under "Not linked yet" (and says "listed" when it did), makes a system through
# its form, links the context with the part "Only these", checks and collects it, confirms the production mark the name suggested,
# has the stand-in agent send `kubectl --context prod-eu delete namespace shop` to the pre-tool hook (held; the panel names the
# cluster, its system and Production above the command; refused), is told by the script's driver that the cluster was rebuilt
# (signal "rebuild": the wrapper's container and the kubeconfig are switched) and answers the question, then unlinks and deletes the
# record. In between an agent of another workspace asks for a live check of the context: the person's question comes before any call
# to the cluster (job-8k2v). Afterwards the script checks that nothing but offline `config` calls came before "listed" (the wrapper's log and the API
# server's own audit log), that no call changed the cluster (the held command is measured with a dry run on the server) and the namespace is still there, the audit log of the window, and that
# no token or certificate authority of the kubeconfig is in a file of the window's data directory.
#
# The display-window case (job-4lj.58) runs the separate windows of display sessions (src-tauri/src/display_windows.rs),
# free and without a container: the self-test's core starts an agent's display session on this computer (its own Xvnc),
# the page shows it in a separate window and reads the real windows through the test-only selftest_display_windows (their
# labels, titles and inner sizes): the window display-<n> titled with the program, its size following the desktop and
# display_window_fit, display_move to a tab (the window is destroyed) and back, and the person's close (the window is
# destroyed, the session goes on). Afterwards the script checks that the core's display server (Xvnc) of the run is gone.
#
# The entra case (job-eblc) opens the Microsoft sign-in view of an RDP connection (src-tauri/src/entra_view.rs) against a fake
# authority in the window's process at 127.0.0.1, free and without a container; nothing goes to Microsoft (selftest-entra.ts).
#
# PARTNERIT_E2E_ONLY="sessions" (or any space-separated list of case names: mode-choice standalone mode-pinned login-cancel login-timeout
# login-refused login-address login stored ssh sessions audit incidents sync agent agent-missing agent-children kb rdp rdp-powershell vnc web direct workspaces workspace-protocols workspaces-shared workspace-paid machines issues cluster display-window entra revoke agent-revoke
# offline expired login-grace single-instance) runs only those cases; the stored login is made first when
# a case of the server mode is among them. Without it every case runs. The paid agent cases are named "agent-paid" (every CLI
# of PARTNERIT_E2E_CLIS) or "<cli>-agent" (one CLI); each adds the free "agent" case it needs, and "agent" alone is the free case.
#
# The single-instance step (job-wzb, needs no login; a "case" of its own for PARTNERIT_E2E_ONLY, but without a result object):
# the window is started with no case, so it stays open. A second start with the same PARTNERIT_SELFTEST_DIR must exit 0 and
# the first window must log the hand-over; a start with another directory (another identifier of the guard) must keep
# running. Without it two window runs at once, from two checkouts, would hand over to each other.
#
# Prints one PASS:/FAIL: line per assertion; exits 0 only when all pass. The container, the server and the work
# directory are removed at the end, also after a failure.
# Environment: PARTNERIT_SELFTEST_TARGET (cargo target directory of the release build, default partnerit-app/target/selftest of this checkout; a
# separate one, because the shared target/release has crashed the compiler), PARTNERIT_E2E_KEEP_WORK=1 to keep the work
# directory (the windows' logs <case>.err, the reports, each case's core directory with core.log), PARTNERIT_E2E_SKIP_BUILD=1 to reuse the build (refused when a source is newer than the binary; PARTNERIT_E2E_STALE_OK=1 runs it anyway).
set -uo pipefail
APP=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
source "$APP/tests/e2e_sidecars.sh"
source "$APP/tests/e2e_nested.sh"   # PARTNERIT_E2E_NESTED=1: the windows open on a private X display
e2e_require_bd
SERVER="$ROOT/partnerit-server"
LIM=()
[ -x "$ROOT/scripts/run-limited.sh" ] && LIM=("$ROOT/scripts/run-limited.sh")
# In the checkout: a target shared by worktrees served one checkout the crates of another (job-rchh).
TARGET=${PARTNERIT_SELFTEST_TARGET:-$APP/target/selftest}
BIN="$TARGET/release/partnerit-app"
OUT="$APP/tmp/e2e-window"
CLIS="${PARTNERIT_E2E_CLIS-claude copilot}"  # empty: the free agent part only
FRESH="${PARTNERIT_E2E_FRESH:-}"
ONLY="${PARTNERIT_E2E_ONLY:-}"
SEEDED=""
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }
# The paid cases (job-d41). "agent-paid" selects every CLI of PARTNERIT_E2E_CLIS, "<cli>-agent" selects that CLI; "agent" alone
# is the free case only. A paid case needs the free agent case first (the launch records and the container), so selecting a
# paid case adds "agent"; the paid run_case is named agent-paid, so it is added too. PAID_CLIS is what really runs.
PAID_CLIS=""
if [ -z "$ONLY" ]; then PAID_CLIS="$CLIS"; else
  for cli in $CLIS; do
    if want agent-paid || want "$cli-agent"; then PAID_CLIS+="${PAID_CLIS:+ }$cli"; fi
  done
  for c in $ONLY; do
    case $c in
      agent-paid | *-agent)
        if [ -z "$PAID_CLIS" ]; then
          echo "# $c selected, but no CLI is left to run: PARTNERIT_E2E_CLIS=\"$CLIS\" (add the CLI, e.g. PARTNERIT_E2E_CLIS=claude)"
        fi
        ;;
    esac
  done
  if [ -n "$PAID_CLIS" ]; then ONLY="$ONLY agent agent-paid"; fi
fi
mkdir -p "$OUT"

# shellcheck source=/dev/null
source "$SERVER/tests/fixture.sh"
WORK=$(mktemp -d)
SSHD="partnerit-e2e-window-sshd-$$"
SSHD_PORT=""
XRDP="partnerit-e2e-window-xrdp-$$"
XRDP_PORT=""
VNC="partnerit-e2e-window-vnc-$$"
VNC_PORT=""
VNCSSH="partnerit-e2e-window-vncssh-$$"
TWIN="partnerit-e2e-window-twin-$$"      # a second machine with the first one's host key (the case machines)
VNCSSH_PORT=""
WEBPAGES="partnerit-e2e-window-web-$$"
WEBPAGES_PORT=""
WEBPAGES_TLS_PORT=""
COUNTER=""                               # the pid of tests/window/counting_proxy.py while it runs
K3S="partnerit-k3s-e2e-window-$$"
K3S_B="$K3S-b"
K3S_IMAGE=rancher/k3s:v1.37.3-k3s1
K3S_DIR="$WORK/k3s"
# The cores the windows of this run started (each self-test window links a core of its own with its directories under
# its PARTNERIT_SELFTEST_DIR, and stops it at its end): one that is left, after a failed or killed run, is stopped here.
stop_cores() {
  local lock
  while IFS= read -r lock; do
    "$TARGET/release/partnerit-core" stop --state-dir "$(dirname "$lock")" >/dev/null 2>&1
  done < <(find "$1" -name core.lock 2>/dev/null)
}
cleanup() {
  stop_cores "$WORK"
  [ -n "$COUNTER" ] && kill "$COUNTER" 2>/dev/null
  fixture_down
  docker stop -t 1 "$SSHD" >/dev/null 2>&1
  docker stop -t 1 "$XRDP" >/dev/null 2>&1
  docker stop -t 1 "$VNC" >/dev/null 2>&1
  docker stop -t 1 "$VNCSSH" >/dev/null 2>&1
  docker stop -t 1 "$WEBPAGES" >/dev/null 2>&1
  docker stop -t 1 "$TWIN" >/dev/null 2>&1
  docker rm -fv "$K3S" "$K3S_B" >/dev/null 2>&1
  if [ -n "${PARTNERIT_E2E_KEEP_WORK:-}" ]; then echo "# work directory kept: $WORK"; else rm -rf "$WORK"; fi
  e2e_nested_stop
}
source "$APP/tests/lib/signals.sh"   # SIGINT, SIGTERM and SIGHUP clean up at once, also during a build (job-4lj.130)
signals_install cleanup

e2e_nested_start
export E2E_WORK="$WORK" PARTNERIT_E2E_HELPER="$APP/tests/auth/helper.mjs"
EMAIL=alice@example.invalid
FAILS=0
helper() { node "$PARTNERIT_E2E_HELPER" "$@"; }

if [ "${PARTNERIT_E2E_SKIP_BUILD:-0}" != 1 ]; then
  echo "# building the page"
  [ -d "$APP/ui/node_modules" ] || { echo "FAIL: $APP/ui/node_modules is missing: run 'npm ci' there (or, in a git worktree, link node_modules from the main checkout)"; exit 1; }
  fg_run in_dir "$APP/ui" "${LIM[@]}" npm run build >"$WORK/ui-build.log" 2>&1 || { echo "FAIL: the page did not build"; tail -20 "$WORK/ui-build.log"; exit 1; }
  echo "# building the terminal core (sidecars/build-core.sh)"
  fg_run "${LIM[@]}" -m 6G "$APP/sidecars/build-core.sh" >>"$WORK/cargo-build.log" 2>&1 || { echo "FAIL: the terminal core did not build"; tail -30 "$WORK/cargo-build.log"; exit 1; }
  echo "# building the window (release, feature ui-selftest, target $TARGET)"
  fg_run in_dir "$APP" env CARGO_TARGET_DIR="$TARGET" "${LIM[@]}" -m 6G cargo build --release -p partnerit-app --features ui-selftest >"$WORK/cargo-build.log" 2>&1 \
    || { echo "FAIL: the window did not build"; tail -30 "$WORK/cargo-build.log"; exit 1; }
  # The self-test's core: the window's build copied the plain core of sidecars/bin next to it; the self-test's tool
  # calls need the core's test driver (src/test_driver.rs, the feature test-driver). It is built into the self-test's
  # target directory only, after the window (whose build would copy the plain core over it again), so sidecars/bin and
  # every release keep the plain core.
  echo "# building the self-test's core (feature test-driver, target $TARGET)"
  # The plain core the window's build left next to the executable goes first, so the build puts the test core in its
  # place. The build needs the 6 GiB cap: at 4 GiB the linker is killed without a message.
  rm -f "$TARGET/release/partnerit-core"
  fg_run in_dir "$APP" env CARGO_TARGET_DIR="$TARGET" "${LIM[@]}" -m 6G cargo build --release -p partnerit-core --features test-driver >>"$WORK/cargo-build.log" 2>&1 \
    || { echo "FAIL: the self-test's core did not build"; tail -30 "$WORK/cargo-build.log"; exit 1; }
  grep -aqF conv-core-test "$TARGET/release/partnerit-core" 2>/dev/null \
    || { echo "FAIL: the self-test's core ($TARGET/release/partnerit-core) has no test driver after its build"; tail -30 "$WORK/cargo-build.log"; exit 1; }
else
  # job-26k: a reused build older than the sources tests the sources of an earlier day. Refuse, unless asked on purpose.
  if [ -x "$BIN" ]; then
    NEWER=$(find "$APP/src-tauri" "$APP/crates" "$APP/ui/src" "$ROOT/partnerit-core" -type f -newer "$BIN" \
      -not -path '*/target/*' -not -path '*/node_modules/*' -not -path '*/gen/*' 2>/dev/null | head -3)
    if [ -n "$NEWER" ]; then
      if [ "${PARTNERIT_E2E_STALE_OK:-0}" = 1 ]; then
        echo "WARNING: PARTNERIT_E2E_SKIP_BUILD=1 reuses $BIN, which is older than the sources (PARTNERIT_E2E_STALE_OK=1 is set); newer, for example:"
        echo "$NEWER" | sed 's/^/#   /'
      else
        echo "FAIL: PARTNERIT_E2E_SKIP_BUILD=1 would run $BIN, which is older than the sources (newer, for example:)"
        echo "$NEWER" | sed 's/^/#   /'
        echo "# build without PARTNERIT_E2E_SKIP_BUILD, or set PARTNERIT_E2E_STALE_OK=1 to run the old build on purpose"
        exit 1
      fi
    fi
  fi
fi
[ -x "$BIN" ] || { echo "FAIL: $BIN does not exist"; exit 1; }
# The marker is the test conversation's id, which the core keeps as data. The command name `test_tool_call` is not a
# usable marker: the compiler turns the comparison with that short string into integer constants, so it is not in the file.
grep -aqF conv-core-test "$TARGET/release/partnerit-core" 2>/dev/null \
  || { echo "FAIL: the core next to the self-test window ($TARGET/release/partnerit-core) has no test driver; build without PARTNERIT_E2E_SKIP_BUILD"; exit 1; }

fixture_up || { echo "FAIL: the server fixture did not start"; exit 1; }
helper ensure-user "$EMAIL" manager,operator >/dev/null || { echo "FAIL: could not create the test user"; exit 1; }
USER_ID=$(tr -d '\n' <"$WORK/$EMAIL.id")

# The application's side of the test: all of it is read only by a build with the ui-selftest feature.
# The self-test's core is the test build next to the window's executable (built above). It finds the verified bd of the
# source tree in `sidecars/bin` next to its own executable, like any core: a core is started with an environment made from
# the account alone, so PARTNERIT_SIDECAR_DIR would not reach it. `sidecars` of the target directory is a link to the
# source tree's (agent-missing points it at a bd that fails its checksum for the length of its run).
ln -sfn "$APP/sidecars" "$TARGET/release/sidecars"
export PARTNERIT_UI_SELFTEST=1 PARTNERIT_SELFTEST_DIR="$WORK/app"
# The test account the login view's test script types in: the visibly fake password of the server's tests and the TOTP
# secret file ensure-user wrote.
PARTNERIT_SELFTEST_PASSWORD=$(cd "$SERVER/tests/lib" && node --input-type=module -e "import { USER_PASSWORD } from './fake.mjs'; process.stdout.write(USER_PASSWORD)")
export PARTNERIT_SELFTEST_PASSWORD PARTNERIT_SELFTEST_TOTP_FILE="$WORK/$EMAIL.totp"
export PARTNERIT_SELFTEST_EMAIL="$EMAIL" PARTNERIT_SERVER_URL="$E2E_BASE_URL"
# The cases below test the server mode (the login). Without a work mode the window would show the choice and start no work.
export PARTNERIT_WORK_MODE=server
# The timers of the self-test core's login (the window passes them as the core's --test-login-tuning, test_driver.rs): the
# renewal every 3 seconds, so a revocation on the server is seen within the cases' waits.
export PARTNERIT_SELFTEST_TUNING="tick=1,renew=3,retry=2,leeway=0"
mkdir -p "$PARTNERIT_SELFTEST_DIR"

# run_case <case> <LANG> [background-script-function]: one process, one JSON object, PASS/FAIL lines.
run_case() {
  local name=$1 lang=$2 driver=${3:-}
  if [ -n "$ONLY" ] && [ -z "${RUN_FORCED:-}" ] && ! want "${name%-after}"; then   # RUN_FORCED=1: a preparation step of a selected case
    # The stored login is the one thing the other cases need; make it once (the work-mode cases do not need it).
    if [ "$name" = seed ] && [ -z "$SEEDED" ] && needs_login; then SEEDED=1; else echo "# case $name skipped (PARTNERIT_E2E_ONLY)"; return; fi
  fi
  local out="$WORK/$name.json"
  RUN_CODE=""
  echo "# case $name (LANG=$lang)"
  rm -f "$PARTNERIT_SELFTEST_DIR"/signal-* "$PARTNERIT_SELFTEST_DIR"/login-device "$PARTNERIT_SELFTEST_DIR"/login-go
  LANG=$lang PARTNERIT_SELFTEST_CASE=$name "${LIM[@]}" "$BIN" >"$out" 2>"$WORK/$name.err" &
  local pid=$!
  [ -n "$driver" ] && "$driver" "$pid"
  wait "$pid"
  local code=$?
  RUN_CODE=$code
  node "$APP/tests/window/report.mjs" "$name" "$out" "$code" || { FAILS=$((FAILS+1)); echo "--- stderr of the run"; tail -15 "$WORK/$name.err"; }
}

# PARTNERIT_E2E_ONLY names a case of the server mode (anything but the three work-mode cases).
needs_login() {
  local c
  for c in $ONLY; do
    case $c in mode-choice | standalone | mode-pinned | single-instance | rdp-powershell | login-cancel | login-timeout | login-refused | login-address) ;; *) return 0 ;; esac
  done
  return 1
}

# While the revoke case runs: wait until its terminal is open, then revoke the user's refresh tokens on the server.
revoke_when_ready() {
  local pid=$1
  for _ in $(seq 1 240); do
    [ -e "$PARTNERIT_SELFTEST_DIR/signal-ready" ] && break
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.25
  done
  helper revoke-sessions "$USER_ID" >/dev/null || echo "FAIL: revoke: the server did not accept the revocation"
}

# While the login-refused case runs: wait until the window holds the redirect of the second login (it wrote its device id), revoke
# that device on the server, and let the window go on.
revoke_device_when_held() {
  local pid=$1 device
  for _ in $(seq 1 480); do
    [ -e "$PARTNERIT_SELFTEST_DIR/signal-login-hold" ] && break
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.25
  done
  device=$(tr -d '\n' <"$PARTNERIT_SELFTEST_DIR/login-device" 2>/dev/null)
  if [ -n "$device" ] && helper revoke-device "$device" | grep -q '"status":200'; then printf '%s' "$device" >"$WORK/device-revoked"
  else echo "FAIL: login-refused: the server did not accept the revocation of the device '$device'"; fi
  : >"$PARTNERIT_SELFTEST_DIR/login-go"
}

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS+1)); }

# The xrdp container of the rdp case (tests/xrdp; removed when stopped).
start_xrdp() {
  fg_run "${LIM[@]}" docker build -q -t partnerit-rdp-xrdp:test "$APP/tests/xrdp" >/dev/null || { echo "FAIL: docker build of the test xrdp"; return 1; }
  fg_run docker run --rm -d --name "$XRDP" --device /dev/fuse --cap-add SYS_ADMIN -p 127.0.0.1::3389 partnerit-rdp-xrdp:test >/dev/null \
    || { echo "FAIL: docker run of the test xrdp"; return 1; }
  XRDP_PORT=$(docker port "$XRDP" 3389/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/"$XRDP_PORT") 2>/dev/null && break
    sleep 0.2
  done
  sleep 2   # xrdp accepts the connection a moment before it answers it
  echo "# container $XRDP on 127.0.0.1:$XRDP_PORT"
}

# After the rdp case: what reached the X session (the raw input log of tests/xrdp/startwm.sh: an event's line, then its
# `detail:` line with the key code or the button), and that the fake password is in no file of the data directory.
check_rdp_case() {
  local password=$1 log="$WORK/rdp-xi2.log" keys buttons
  docker exec "$XRDP" cat /tmp/partnerit-rdp/xi2.log >"$log" 2>/dev/null || { fail "rdp: the container's input log could not be read"; return; }
  # X key codes (evdev): F7 73, F8 74, F9 75, F10 76. Buttons: 2 is the middle one.
  keys=$(awk '/\(RawKeyPress\)/ { k = 1; next } k && /detail:/ { print $2; k = 0 }' "$log" | sort -un | tr '\n' ' ')
  buttons=$(awk '/\(RawButtonPress\)/ { b = 1; next } b && /detail:/ { print $2; b = 0 }' "$log" | sort -un | tr '\n' ' ')
  if [[ " $keys " == *" 73 "* && " $keys " == *" 74 "* && " $keys " == *" 75 "* ]]; then pass "rdp: F7, F8 and F9 typed in the desktop view reached the session"
  else fail "rdp: the keys typed in the desktop view did not reach the session (key codes pressed: $keys)"; fi
  if [[ " $keys " == *" 76 "* ]]; then fail "rdp: F10, typed while the agents had control, reached the session"
  else pass "rdp: F10, typed while the agents had control, did not reach the session"; fi
  if [[ " $buttons " == *" 2 "* ]]; then pass "rdp: the middle click on the desktop view reached the session"
  else fail "rdp: the middle click did not reach the session (buttons pressed: $buttons)"; fi
  if grep -rqF -- "$password" "$PARTNERIT_SELFTEST_DIR" "$WORK"/rdp.json "$WORK"/rdp.err 2>/dev/null; then fail "rdp: the test password is in a file of the window or of its run"
  else pass "rdp: the test password is in no file of the window or of its run"; fi
}

# While a case with a desktop view runs (job-7328): at each "shot-<case>-<moment>-<x>-<y>-<w>-<h>" signal of the page,
# a capture of the window as the X server shows it (ui/src/selftest-hidden.ts says why the canvas's own pixels are not
# enough). Only on an X display (PARTNERIT_E2E_NESTED=1 gives one); elsewhere check_hidden_shots says it was skipped.
hidden_shots_driver() {
  local pid=$1 f name win seen=" "
  [ -n "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ] || return 0
  while kill -0 "$pid" 2>/dev/null; do
    for f in "$PARTNERIT_SELFTEST_DIR"/signal-shot-*; do
      [ -e "$f" ] || continue
      name=${f##*/signal-shot-}
      [[ "$seen" == *" $name "* ]] && continue
      seen+="$name "
      # The largest visible window of the application (no window manager on the nested display: no frame around it).
      win=$(for w in $(xdotool search --onlyvisible --name PartnerIT 2>/dev/null); do
        eval "$(xdotool getwindowgeometry --shell "$w")"; echo "$((WIDTH*HEIGHT)) $w"; done | sort -n | tail -1 | cut -d' ' -f2)
      [ -n "$win" ] && import -window "$win" "$WORK/shot-$name.png" 2>/dev/null
    done
    sleep 0.1
  done
}

# After such a case: the canvas's place in pairs of captures compared (pixels differing by more than 19 % in a channel).
# A picture lost on the screen differed in 25 to 54 % of the canvas in the runs of 2026-12-22; a card of the window over
# the canvas that went meanwhile (the sessions panel and its questions overlap the desktop) in about 1 %. More than 5 %
# fails.
# The pairs: "<moment>-before" with "<moment>-still" for every still moment, and "back" with "fresh".
check_hidden_shots() {
  local c=$1 a b ra rb diff m
  if ! compgen -G "$WORK/shot-$c-*.png" >/dev/null; then
    echo "# $c: no screen captures of the hidden-tab steps (needs an X display: PARTNERIT_E2E_NESTED=1)"; return
  fi
  local pairs=()
  for a in "$WORK"/shot-"$c"-*-before-*.png; do
    [ -e "$a" ] || continue
    m=$(basename "$a"); m=${m#shot-$c-}; m=${m%%-before-*}
    pairs+=("$m-before $m-still")
  done
  compgen -G "$WORK/shot-$c-back-*.png" >/dev/null && pairs+=("back fresh")
  for pair in "${pairs[@]}"; do
    set -- $pair
    a=$(compgen -G "$WORK/shot-$c-$1-[0-9]*.png" | head -1); b=$(compgen -G "$WORK/shot-$c-$2-[0-9]*.png" | head -1)
    if [ -z "$a" ] || [ -z "$b" ]; then fail "$c: the screen captures \"$1\" and \"$2\" of the hidden-tab steps are missing"; continue; fi
    ra=$(basename "$a" .png | awk -F- '{n=NF; printf "%dx%d+%d+%d", $(n-1), $n, $(n-3), $(n-2)}')
    rb=$(basename "$b" .png | awk -F- '{n=NF; printf "%dx%d+%d+%d", $(n-1), $n, $(n-3), $(n-2)}')
    magick "$a" -crop "$ra" +repage "$WORK/crop-$c-$1.png" && magick "$b" -crop "$rb" +repage "$WORK/crop-$c-$2.png" || { fail "$c: the captures could not be cropped"; continue; }
    diff=$(magick compare -metric AE -fuzz 19% "$WORK/crop-$c-$1.png" "$WORK/crop-$c-$2.png" null: 2>&1 | cut -d' ' -f1)
    diff=${diff%%.*}
    local w=${rb%%x*} h=${rb#*x}; h=${h%%+*}
    if [ -n "$diff" ] && [ "$diff" -le $((w * h / 20)) ] 2>/dev/null; then pass "$c: on the screen, the picture \"$2\" matches \"$1\" ($diff pixels differ, canvas $rb)"
    else fail "$c: on the screen, the picture \"$2\" differs from \"$1\" in $diff pixels (canvas $rb; job-7328: the picture of a tab shown again is lost)"; fi
  done
  # The window's view log: one line per show after a hide, the key picture asked for and arrived; a desktop's canvas is
  # not of one colour (the test pages of the web case are mostly white, so there it may be).
  local shows good want="key_asked=true key_arrived=true"
  [ "$c" = web ] || want+=" uniform=false"
  shows=$(grep -c " view shown kind=$c " "$PARTNERIT_SELFTEST_DIR/views.log" 2>/dev/null)
  good=$(grep " view shown kind=$c " "$PARTNERIT_SELFTEST_DIR/views.log" 2>/dev/null | grep -c "$want")
  if [ "${shows:-0}" -ge 4 ] && [ "$good" = "$shows" ]; then pass "$c: the view log notes each show ($shows), each with \"$want\""
  else fail "$c: the view log notes ${shows:-0} shows, $good of them with \"$want\""; fi
}

# The two containers of the vnc case (tests/vnc, then tests/vnc-ssh, which is built on it; removed when stopped).
wait_port() {
  for _ in $(seq 150); do
    (exec 3<>/dev/tcp/127.0.0.1/"$1") 2>/dev/null && return 0
    sleep 0.2
  done
  return 1
}
start_vnc() {
  fg_run "${LIM[@]}" docker build -q -t partnerit-vnc-tigervnc:test "$APP/tests/vnc" >/dev/null || { echo "FAIL: docker build of the test VNC server"; return 1; }
  fg_run "${LIM[@]}" docker build -q -t partnerit-vnc-ssh:test "$APP/tests/vnc-ssh" >/dev/null || { echo "FAIL: docker build of the test VNC-over-SSH server"; return 1; }
  fg_run docker run --rm -d --name "$VNC" -p 127.0.0.1::5901 partnerit-vnc-tigervnc:test >/dev/null || { echo "FAIL: docker run of the test VNC server"; return 1; }
  VNC_PORT=$(docker port "$VNC" 5901/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  fg_run docker run --rm -d --name "$VNCSSH" -p 127.0.0.1::22 partnerit-vnc-ssh:test >/dev/null || { echo "FAIL: docker run of the test VNC-over-SSH server"; return 1; }
  VNCSSH_PORT=$(docker port "$VNCSSH" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  wait_port "$VNC_PORT" && wait_port "$VNCSSH_PORT" || { echo "FAIL: the VNC containers do not listen"; return 1; }
  # The desktop's terminal of the direct container is up when the session log says so.
  for _ in $(seq 100); do docker exec "$VNC" grep -q 'session start' /tmp/partnerit-vnc/session.log 2>/dev/null && break; sleep 0.2; done
  sleep 2
  echo "# containers $VNC on 127.0.0.1:$VNC_PORT and $VNCSSH on 127.0.0.1:$VNCSSH_PORT (SSH)"
}

# After the vnc case: what the user typed reached the desktop's terminal (the command wrote its file), the q typed while
# the agents had control did not reach the X session (X key code 24 in the raw input log of tests/vnc/session.sh), and
# the fake passwords are in no file of the data directory.
check_vnc_case() {
  local log="$WORK/vnc-xi2.log" typed keys p
  typed=$(docker exec -u tester "$VNC" cat /tmp/partnerit-vnc/user-typed.txt 2>/dev/null | tr -d '\r\n')
  if [ "$typed" = partnerit-vnc-typed-by-user ]; then pass "vnc: the command typed in the desktop view reached the desktop's terminal"
  else fail "vnc: the command typed in the desktop view did not reach the desktop's terminal (the file holds \"$typed\")"; fi
  if docker exec "$VNC" cat /tmp/partnerit-vnc/xi2.log >"$log" 2>/dev/null; then
    keys=$(awk '/\(RawKeyPress\)/ { k = 1; next } k && /detail:/ { print $2; k = 0 }' "$log" | sort -un | tr '\n' ' ')
    if [[ " $keys " == *" 24 "* ]]; then fail "vnc: the q typed while the agents had control reached the session"
    else pass "vnc: the q typed while the agents had control did not reach the session"; fi
  else
    fail "vnc: the container's input log could not be read"
  fi
  for p in "$@"; do
    if grep -rqF -- "$p" "$PARTNERIT_SELFTEST_DIR" "$WORK"/vnc.json "$WORK"/vnc.err 2>/dev/null; then fail "vnc: a test password is in a file of the window or of its run"; return; fi
  done
  pass "vnc: the test passwords are in no file of the window or of its run"
}

# The test pages container of the web case (tests/web; removed when stopped): its HTTP port and its HTTPS port (a
# self-signed test certificate, so the user's navigation to it brings the certificate question).
start_web_pages() {
  # The tag carries a short hash of tests/web (the same pipeline as the Rust tests); built only when missing.
  local image="partnerit-web-test:$(cd "$APP/tests/web" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-12)"
  docker image inspect "$image" >/dev/null 2>&1 || fg_run "${LIM[@]}" docker build -q -t "$image" "$APP/tests/web" >/dev/null || { echo "FAIL: docker build of the test pages"; return 1; }
  fg_run docker run --rm -d --name "$WEBPAGES" -p 127.0.0.1::8701 -p 127.0.0.1::8702 "$image" >/dev/null || { echo "FAIL: docker run of the test pages"; return 1; }
  WEBPAGES_PORT=$(docker port "$WEBPAGES" 8701/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  WEBPAGES_TLS_PORT=$(docker port "$WEBPAGES" 8702/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  wait_port "$WEBPAGES_PORT" && wait_port "$WEBPAGES_TLS_PORT" || { echo "FAIL: the test pages do not listen"; return 1; }
  echo "# container $WEBPAGES on 127.0.0.1:$WEBPAGES_PORT (HTTP) and 127.0.0.1:$WEBPAGES_TLS_PORT (HTTPS)"
}

# After the web case: the password the user typed in the page's dialog is in no file of the window or of its run.
check_web_case() {
  if grep -rqF -- "$1" "$PARTNERIT_SELFTEST_DIR" "$WORK"/web.json "$WORK"/web.err 2>/dev/null; then fail "web: the test password is in a file of the window or of its run"
  else pass "web: the test password is in no file of the window or of its run"; fi
}

# The sshd container of the ssh case, with a directory of 7 files for the held rm -rf.
start_sshd() {
  fg_run "${LIM[@]}" docker build -q -t partnerit-test-sshd:local "$APP/tests/sshd" >/dev/null || { echo "FAIL: docker build of the test sshd"; return 1; }
  fg_run docker run --rm -d --name "$SSHD" --hostname partnerit-e2e-window -p 127.0.0.1::22 partnerit-test-sshd:local >/dev/null || { echo "FAIL: docker run of the test sshd"; return 1; }
  SSHD_PORT=$(docker port "$SSHD" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
  for _ in $(seq 50); do
    (exec 3<>/dev/tcp/127.0.0.1/"$SSHD_PORT" && head -c4 <&3 | grep -q SSH-) 2>/dev/null && break
    sleep 0.2
  done
  docker exec "$SSHD" sh -c 'mkdir -p /tmp/partnerit-win/build/sub && for i in 1 2 3 4 5 6 7; do echo x > /tmp/partnerit-win/build/sub/f$i; done; chown -R tester:tester /tmp/partnerit-win'
  echo "# container $SSHD on 127.0.0.1:$SSHD_PORT"
}

# The runtime directory of the current case's core (its password socket's directory, `askpass`, is in it); it is under
# the work directory, so every search of the work directory covers it too.
core_run_dir() { echo "$PARTNERIT_SELFTEST_DIR/core/s/run"; }

# What the ssh case left and recorded.
check_ssh_case() {
  local password=$1 private
  private=$(core_run_dir)
  python3 - "$PARTNERIT_SELFTEST_DIR/data/audit" <<'PY' && pass "ssh: the audit log holds the tool calls and the approval records" || fail "ssh: the audit log holds the tool calls and the approval records"
import json, pathlib, sys
recs = [json.loads(l) for f in pathlib.Path(sys.argv[1]).glob("*.jsonl") for l in f.read_text().splitlines() if l.strip()]
kinds = [r["kind"] for r in recs]
def has(pred, what):
    if not any(pred(r) for r in recs):
        print(f"  missing: {what}"); return False
    return True
ok = all([
    has(lambda r: r["kind"] == "tool_call_started" and r["data"].get("tool") == "tmux_ssh_run" and "uptime" in r["data"].get("arguments_summary", ""), "tmux_ssh_run uptime"),
    has(lambda r: r["kind"] == "tool_call_started" and r["data"].get("tool") == "tmux_ssh_connect", "tmux_ssh_connect"),
    has(lambda r: r["kind"] == "approval_requested", "approval_requested"),
    has(lambda r: r["kind"] == "approval_cancelled", "approval_cancelled"),
    has(lambda r: r["kind"] == "approval_approved", "approval_approved"),
    has(lambda r: r["kind"] == "approval_used", "approval_used"),
    has(lambda r: r["kind"] == "approval_decision" and r["data"].get("via") == "panel" and r["data"].get("decided_by") == "user", "approval_decision via the panel"),
    has(lambda r: r["kind"] == "tool_call_finished" and r["data"].get("outcome", {}).get("code") == "held_for_approval" if isinstance(r["data"].get("outcome"), dict) else False, "a held tool call"),
])
print(f"  {len(recs)} records")
sys.exit(0 if ok else 1)
PY
  if grep -q '"ssh-prompts"' "$PARTNERIT_SELFTEST_DIR/events.jsonl" 2>/dev/null && grep -q 'host_key_unknown' "$PARTNERIT_SELFTEST_DIR/events.jsonl" \
    && grep -rqF uptime "$PARTNERIT_SELFTEST_DIR/data/audit"; then
    pass "ssh: the copy of the page's events and the audit log hold the known positives"
  else
    fail "ssh: the copy of the page's events and the audit log hold the known positives"
  fi
  local found
  found=$(grep -rlF -- "$password" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "ssh: the typed password is in no file of the run, no audit record and no event sent to the page"
  else fail "ssh: the typed password was found in: $found"; fi
  if pgrep -f -- "-p $SSHD_PORT " >/dev/null; then fail "ssh: an ssh process of the application is left"; else pass "ssh: no ssh process is left"; fi
  if [ -e "$private/askpass" ]; then fail "ssh: the password socket's directory is left ($private/askpass)"; else pass "ssh: no password socket is left"; fi
  if docker exec "$SSHD" pgrep -u tester >/dev/null; then fail "ssh: a session of the test account is left on the container"; else pass "ssh: no session is left on the container"; fi
  if docker exec "$SSHD" test -e /tmp/partnerit-win/build; then fail "ssh: the approved rm -rf did not remove the directory"; else pass "ssh: the approved rm -rf removed the directory"; fi
  if grep -qF "127.0.0.1:$SSHD_PORT" "$PARTNERIT_SELFTEST_DIR/data/systems/systems.json" 2>/dev/null; then
    pass "ssh: the registry of hosts recorded the container's host after the connect"
  else fail "ssh: the registry of hosts did not record the container's host ($PARTNERIT_SELFTEST_DIR/data/systems/systems.json)"; fi
}

# What the login case left in the audit log: one `login` (interactive) and one `logout` (the user), the user named, the
# chain verifying. The server check is separate (below): the logout is written after the tokens are gone, so the record
# is uploaded by the next login.
check_login_case() {
  local file
  file=$(audit_file)
  python3 - "$file" "$USER_ID" <<'PY' && pass "login: the audit log holds login (interactive) then logout (the user), both for the user and naming the core, with no other field" || fail "login: the audit log holds login (interactive) then logout (the user), both for the user and naming the core, with no other field"
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]).read().splitlines() if l.strip().startswith("{")]
log = [r for r in recs if r["kind"] in ("login", "logout")]
# The core adds its own name to every record (`context.core`); the rest of the data is the login's.
data = lambda r: {k: v for k, v in (r.get("data") or {}).items() if k != "context"}
ok = [(r["kind"], data(r)) for r in log] == [("login", {"method": "interactive"}), ("logout", {"reason": "user"})]
ok = ok and all((r.get("data") or {}).get("context", {}).get("core", {}).get("instance") for r in log)
ok = ok and all(r.get("user") == sys.argv[2] for r in log)
if not ok:
    print("  records:", [(r["seq"], r["kind"], r.get("user"), r.get("data")) for r in log])
sys.exit(0 if ok else 1)
PY
  if node "$APP/crates/audit/tests/verify_chain.mjs" "$file" | grep -q '^OK'; then pass "login: the log with the login and logout records verifies"; else fail "login: the log does not verify"; fi
}

# What the window logged of a run's login view (<case>): its proxy relayed requests for the server's authority through
# the core, and the view's navigation handler refused nothing.
check_login_view() {
  local err="$WORK/$1.err" authority=${E2E_BASE_URL#*://}
  authority=${authority%%/*}
  local relayed
  relayed=$(grep -c "login view proxy: [A-Z]* $authority relayed through the core" "$err" 2>/dev/null)
  # `cancelled-early` (login-cancel): Cancel comes as soon as the waiting state shows, so the view may not have sent
  # anything yet; only the second check applies.
  if [ "${2:-}" = cancelled-early ]; then :
  elif [ "${relayed:-0}" -gt 0 ]; then pass "$1: the login view's requests went to the server through the core's relay ($relayed connections)"
  else fail "$1: the window logged no request of the login view relayed through the core"; fi
  if grep -q "login view proxy: .* refused\|the login view was kept from going" "$err" 2>/dev/null; then
    fail "$1: the login view tried to reach something other than the server: $(grep -m1 "login view proxy: .* refused\|the login view was kept from going" "$err")"
  else pass "$1: the login view reached nothing but the server"; fi
}

# After login-timeout: the core refused the completion as too late (the window logs the core's refusal code), and the
# window keeps no copy of a refresh token.
check_login_timeout_case() {
  if grep -q "the core did not complete the login: login_timeout" "$WORK/login-timeout.err" 2>/dev/null; then
    pass "login-timeout: the core refused the late completion with login_timeout"
  else fail "login-timeout: the window logged no refusal login_timeout of the core ($(grep -m1 'did not complete the login' "$WORK/login-timeout.err" 2>/dev/null))"; fi
  check_token_copy login-timeout 0
}

# The window's copy of its core's refresh token after <case>: <count> files (0 after the logout, 1 with a stored login),
# each private to the account.
check_token_copy() {
  local files count mode
  files=$(find "$PARTNERIT_SELFTEST_DIR/key-store" -type f -name 'refresh-token-*' 2>/dev/null)
  count=$(printf '%s' "$files" | grep -c .)
  if [ "$count" = "$2" ]; then pass "$1: the window keeps $2 copy(ies) of its core's refresh token"
  else fail "$1: the window keeps $count copies of its core's refresh token, expected $2"; fi
  for f in $files; do
    mode=$(stat -c %a "$f")
    if [ "$mode" = 600 ]; then pass "$1: the copy of the refresh token is readable by the account only"
    else fail "$1: the copy of the refresh token has mode $mode"; fi
  done
}

# After the login case and the case that logs in again (seed): the server holds the first login and the first logout of
# the device, each once, as the numbers the local log gave them.
check_login_server() {
  local file device seqs got
  file=$(audit_file)
  device=$(basename "$file" .jsonl)
  seqs=$(python3 -c "import json,sys;r=[json.loads(l) for l in open(sys.argv[1]).read().splitlines() if l.strip().startswith('{')];print(','.join(str(next(x['seq'] for x in r if x['kind']==k)) for k in ('login','logout')))" "$file")
  for _ in $(seq 1 20); do
    got=$(psql_q "select count(*) || ',' || count(distinct kind) from sync_item where device_id='$device' and stream='audit' and kind in ('login','logout') and number in ($seqs)")
    [ "$got" = "2,2" ] && break
    sleep 0.5
  done
  if [ "$got" = "2,2" ]; then pass "login: the server holds the first login and the first logout record of the device (numbers $seqs), each once"
  else fail "login: the server holds count,kinds=$got of the records numbered $seqs (expected 2,2)"; fi
}

# What the sessions case left and recorded.
check_sessions_case() {
  local password=$1 private
  private=$(core_run_dir)
  python3 - "$PARTNERIT_SELFTEST_DIR/data/audit" <<'PY' && pass "sessions: the audit log holds the pause, the resume, the refused calls and the disconnect by the user" || fail "sessions: the audit log holds the pause, the resume, the refused calls and the disconnect by the user"
import json, pathlib, sys
recs = [json.loads(l) for f in pathlib.Path(sys.argv[1]).glob("*.jsonl") for l in f.read_text().splitlines() if l.strip()]
def has(pred, what):
    if not any(pred(r) for r in recs):
        print(f"  missing: {what}"); return False
    return True
d = lambda r: r.get("data", {})
ok = all([
    has(lambda r: r["kind"] == "ssh_session_paused" and d(r).get("by"), "ssh_session_paused with the user"),
    has(lambda r: r["kind"] == "ssh_session_resumed" and d(r).get("by"), "ssh_session_resumed with the user"),
    has(lambda r: r["kind"] == "ssh_paused_refused" and d(r).get("tool") == "tmux_ssh_run", "ssh_paused_refused of tmux_ssh_run"),
    has(lambda r: r["kind"] == "ssh_lease_refused", "ssh_lease_refused (conversation B)"),
    has(lambda r: r["kind"] == "ssh_session_disconnected_by_user" and d(r).get("by"), "ssh_session_disconnected_by_user"),
    has(lambda r: r["kind"] == "tool_call_finished" and "second-core-test" in json.dumps(r), "a tool call of the second conversation"),
])
# The pause and the resume are the user's: they name no conversation.
for r in recs:
    if r["kind"] in ("ssh_session_paused", "ssh_session_resumed", "ssh_session_disconnected_by_user") and "conv-core-test" in json.dumps(r):
        print(f"  {r['kind']} names a conversation"); ok = False
print(f"  {len(recs)} records")
sys.exit(0 if ok else 1)
PY
  if docker exec "$SSHD" test -e /tmp/partnerit-sessions-user; then pass "sessions: the text typed in the view while the agents were paused reached the session"
  else fail "sessions: the text typed in the view while the agents were paused did not reach the session"; fi
  for f in nopause paused b; do
    if docker exec "$SSHD" test -e "/tmp/partnerit-sessions-$f"; then fail "sessions: /tmp/partnerit-sessions-$f exists (text or a command that must not arrive did)"
    else pass "sessions: /tmp/partnerit-sessions-$f does not exist"; fi
  done
  local found
  found=$(grep -rlF -- "$password" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "sessions: the typed password is in no file of the run and no event sent to the page"
  else fail "sessions: the typed password was found in: $found"; fi
  if pgrep -f -- "-p $SSHD_PORT " >/dev/null; then fail "sessions: an ssh process of the application is left"; else pass "sessions: no ssh process is left"; fi
  if docker exec "$SSHD" pgrep -u tester >/dev/null; then fail "sessions: a session of the test account is left on the container"; else pass "sessions: no session is left on the container"; fi
}

# What the audit case counted in the page and what the log file says.
check_audit_case() {
  local password=$1 private stem="FaKe0ExAmPlE1q7W""9z2X" file prefix verifier
  private=$(core_run_dir)
  file=$(audit_file)
  verifier="$ROOT/partnerit-app/crates/audit/tests/verify_chain.mjs"
  python3 - "$WORK/audit.json" "$file" <<'PY' && pass "audit: the counts of the page match the log file (session filter, kind filter, the secret rule)" || fail "audit: the counts of the page match the log file (session filter, kind filter, the secret rule)"
import json, sys
text = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
a = json.loads(text)["audit"]
recs = [json.loads(l) for l in open(sys.argv[2]).read().splitlines() if l.strip()]
ok = True
def check(cond, what):
    global ok
    print(f"  {'ok' if cond else 'WRONG'}: {what}")
    ok = ok and cond
# The session key is unique to its session (job-8vg.51): the records with one of the session's keys belong to it.
in_session = lambda r: (r.get("data") or {}).get("session") == a["session"] or r.get("session") in a["session_keys"]
n = sum(1 for r in recs if r["seq"] <= a["session_max_seq"] and in_session(r))
check(n == a["session_rows"] and n > 0, f"session {a['session']}: the page listed {a['session_rows']} rows, the log has {n} up to record {a['session_max_seq']} (of {len(recs)} records; the page's unfiltered list had {a['unfiltered_rows']})")
check(a["session_rows"] < a["unfiltered_rows"], "the session filter narrowed the list")
k = sum(1 for r in recs if r["seq"] <= a["kinds_max_seq"] and r["kind"] in a["kinds"])
check(k == a["kinds_rows"] and k > 0, f"kinds {', '.join(a['kinds'])}: the page listed {a['kinds_rows']} rows, the log has {k}")
secret = [r for r in recs if r["kind"] == "secret_detected" and r["data"].get("route") == "command"]
marked = [r for r in recs if r["kind"] == "ssh_command_sent" and "[REDACTED:" in (r["data"].get("text") or "")]
check(any(r["data"].get("rule") == a["secret_rule"] for r in secret) and a["secret_route"] == "command", f"a secret_detected record of route command with the rule {a['secret_rule']} is in the log")
check(len(marked) >= 1, "the command with the secret is recorded as sent, with a marker in the value's place")
sys.exit(0 if ok else 1)
PY
  prefix="$WORK/audit-prefix.jsonl"
  python3 - "$WORK/audit.json" "$file" "$prefix" <<'PY'
import json, sys
text = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
v = json.loads(text)["audit"]["verify"]
open(sys.argv[3], "w").write("".join(open(sys.argv[2]).read().splitlines(True)[: v["last_seq"]]))
print(json.dumps(v))
PY
  local head count hash want_count want_hash
  head=$(node "$verifier" "$prefix" 2>&1)
  count=$(sed -n 's/.*count=\([0-9]*\).*/\1/p' <<<"$head")
  hash=$(sed -n 's/.*last_hash=\([0-9a-f]*\).*/\1/p' <<<"$head")
  want_count=$(python3 -c "import json,sys;print(json.loads([l for l in open(sys.argv[1]).read().splitlines() if l.startswith('{')][-1])['audit']['verify']['count'])" "$WORK/audit.json")
  want_hash=$(python3 -c "import json,sys;print(json.loads([l for l in open(sys.argv[1]).read().splitlines() if l.startswith('{')][-1])['audit']['verify']['last_hash'])" "$WORK/audit.json")
  if [ -n "$count" ] && [ "$count" = "$want_count" ] && [ -n "$want_hash" ] && [[ "$hash" == "$want_hash"* ]]; then
    pass "audit: the integrity line (count $want_count, head $want_hash) is the head of the file's chain by the independent verifier"
  else fail "audit: the integrity line says count $want_count head $want_hash; the verifier says: $head"; fi
  if node "$verifier" "$file" | grep -q '^OK'; then pass "audit: the whole log verifies after the run"; else fail "audit: the whole log does not verify"; fi
  local found
  found=$(grep -rlF -- "$stem" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "audit: the fake secret is in no file of the run: not the log, not the copy of the page's events"
  else fail "audit: the fake secret was found in: $found"; fi
  found=$(grep -rlF -- "$password" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "audit: the typed password is in no file of the run"; else fail "audit: the typed password was found in: $found"; fi
  if docker exec "$SSHD" test -d /tmp/partnerit-audit-dir; then pass "audit: the cancelled rm -rf left the directory"; else fail "audit: the cancelled rm -rf removed the directory"; fi
  if pgrep -f -- "-p $SSHD_PORT " >/dev/null; then fail "audit: an ssh process of the application is left"; else pass "audit: no ssh process is left"; fi
  if docker exec "$SSHD" pgrep -u tester >/dev/null; then fail "audit: a session of the test account is left on the container"; else pass "audit: no session is left on the container"; fi
}

# What the incidents cases left and recorded.
check_incidents_case() {
  local stem="FaKe0ExAmPlE1q7W""9z2X" token2 private store file
  token2="gh""p_IncFake0Xq7ZpL2mN8vB4cR6tY1wQ9eD5kS3Zm4T"
  private=$(core_run_dir)
  store=$(ls "$PARTNERIT_SELFTEST_DIR"/data/incidents/*.json 2>/dev/null | head -1)
  file=$(audit_file)
  python3 - "$WORK/incidents.json" "$WORK/incidents-after.json" "$store" "$file" "$USER_ID" <<'PY' && pass "incidents: the store file holds both incidents with their states and the user who decided, the audit log holds the decisions" || fail "incidents: the store file holds both incidents with their states and the user who decided, the audit log holds the decisions"
import json, os, stat, sys
def report(path):
    return json.loads([l for l in open(path).read().splitlines() if l.startswith("{")][-1])
first = report(sys.argv[1])["incidents"]
after = report(sys.argv[2])["incidents_after"]
store = json.load(open(sys.argv[3]))
recs = [json.loads(l) for l in open(sys.argv[4]).read().splitlines() if l.strip()]
user = sys.argv[5]
ok = True
def check(cond, what):
    global ok
    print(f"  {'ok' if cond else 'WRONG'}: {what}")
    ok = ok and cond
by_id = {i["id"]: i for i in store["incidents"]}
a, b = first["first"]["id"], first["second"]["id"]
check(set(by_id) == {a, b}, f"the store holds exactly the two incidents the page listed ({len(by_id)} in the file)")
check(by_id[a]["state"]["state"] == "confirmed" and by_id[a]["state"]["by"] == user, "the first is confirmed by the logged-in user")
check(by_id[b]["state"]["state"] == "dismissed" and by_id[b]["state"]["by"] == user, "the second is dismissed by the logged-in user")
check(by_id[a]["route"] == "command" and by_id[b]["route"] == "tool_result", f"the routes are command and tool_result ({by_id[a]['route']}, {by_id[b]['route']})")
check(all(i["rule"].startswith("text.secret.") or ".secret." in i["rule"] for i in by_id.values()), "every incident names a rule")
check(set(after["ids"]) == {a, b}, "the restarted window listed the same two incidents")
check(stat.S_IMODE(os.stat(sys.argv[3]).st_mode) == 0o600, "the store file is private (0600)")
decisions = {r["data"].get("incident_id"): r for r in recs if r["kind"] in ("incident_confirmed", "incident_dismissed")}
check(decisions.get(a, {}).get("kind") == "incident_confirmed" and decisions.get(b, {}).get("kind") == "incident_dismissed", "the audit log holds incident_confirmed and incident_dismissed")
check(all(r.get("user") == user and not r.get("conversation") for r in decisions.values()), "the decisions carry the user and no conversation")
check(sum(1 for r in recs if r["kind"] == "secret_detected" and r["data"].get("route") in ("command", "tool_result")) >= 2, "the audit log holds a secret_detected record for each route")
sys.exit(0 if ok else 1)
PY
  local found
  found=$(grep -rlaF -e "$stem" -e "$token2" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "incidents: neither fake secret is in any file of the run (page events, store, queue, audit log, reports)"
  else fail "incidents: a fake secret was found in: $found"; fi
  local password=$1
  found=$(grep -rlF -- "$password" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "incidents: the typed password is in no file of the run"; else fail "incidents: the typed password was found in: $found"; fi
  if pgrep -f -- "-p $SSHD_PORT " >/dev/null; then fail "incidents: an ssh process of the application is left"; else pass "incidents: no ssh process is left"; fi
}

# While the sync case runs: the window signals, the script stops and starts the server.
sync_driver() {
  local pid=$1
  waits() { for _ in $(seq 1 1800); do [ -e "$PARTNERIT_SELFTEST_DIR/signal-$1" ] && return 0; kill -0 "$pid" 2>/dev/null || return 1; sleep 0.25; done; return 1; }
  waits stop-server && { fixture_stop_server || echo "FAIL: sync: the server did not stop"; }
  waits start-server && { fixture_start_server || echo "FAIL: sync: the server did not start"; }
  waits stop-server-2 && { fixture_stop_server || echo "FAIL: sync: the server did not stop (second time)"; }
  while kill -0 "$pid" 2>/dev/null; do sleep 0.25; done   # the window ends with items waiting
  curl -s "$E2E_BASE_URL/api/health" 2>/dev/null | grep -q '"status":"ok"' || fixture_start_server || echo "FAIL: sync: the server did not start for the next run"
}

psql_q() { docker exec "$E2E_PG_CONTAINER" psql -U postgres -d partnerit_test -Atc "$1"; }

# The server's database against the local audit log, after the window was restarted in the middle of the sending.
check_sync_case() {
  local stem="FaKe0ExAmPlE1q7W""9z2X" token2="gh""p_IncFake0Xq7ZpL2mN8vB4cR6tY1wQ9eD5kS3Zm4T" file device lines last got sid
  file=$(audit_file)
  device=$(basename "$file" .jsonl)
  lines=$(grep -c . "$file")
  last=$(python3 -c "import json,sys;print(json.loads([l for l in open(sys.argv[1]).read().splitlines() if l.strip()][-1])['seq'])" "$file")
  got=$(psql_q "select count(*) || ',' || count(distinct object) || ',' || coalesce(min(number),0) || ',' || coalesce(max(number),0) || ',' || coalesce(max(object::int),0) from sync_item where device_id='$device' and stream='audit'")
  [ "$got" = "$lines,$lines,1,$lines,$last" ]
  if [ $? = 0 ]; then pass "sync: the server holds this device's $lines audit records, each once, numbers 1..$lines, the newest record $last: the local log"
  else fail "sync: the server's audit stream is count,distinct,min,max,newest=$got; the local log has $lines records, the newest $last"; fi
  got=$(psql_q "select coalesce(string_agg(kind || ':' || stream, ','), '') from sync_flag where device_id='$device'")
  [ -z "$got" ] && pass "sync: the audit chain is unbroken and the server flagged nothing" || fail "sync: the server flagged: $got"
  got=$(psql_q "select count(*) from sync_item where device_id='$device' and rejected_rule is not null")
  [ "$got" = "0" ] && pass "sync: the server refused no item" || fail "sync: the server refused $got item(s)"
  got=$(psql_q "select count(*) from sync_item where device_id='$device' and (payload::text like '%$stem%' or payload::text like '%$token2%')")
  [ "$got" = "0" ] && pass "sync: the fake secret is in no row the server received" || fail "sync: the fake secret is in $got row(s) of the server"
  sid=$(python3 -c "import json,sys;print(json.loads([l for l in open(sys.argv[1]).read().splitlines() if l.startswith('{')][-1])['sync']['incident_id'])" "$WORK/sync.json")
  got=$(psql_q "select string_agg(kind || ':' || coalesce(payload->'state'->>'state', ''), ',' order by number) from sync_item where device_id='$device' and stream='incidents' and subject='$sid'")
  [ "$got" = "incident:open,incident_state:confirmed" ] && pass "sync: the server holds the incident with its decided state (confirmed)" || fail "sync: the server holds for the incident: $got"
  if [ -f "$WORK/incidents.json" ] && want incidents; then
    got=$(psql_q "select string_agg(subject || '=' || coalesce(payload->'state'->>'state', ''), ',' order by number) from sync_item where device_id='$device' and stream='incidents' and kind='incident_state'")
    python3 - "$WORK/incidents.json" "$got" <<'PY' && pass "sync: the server holds the decisions of the incidents case too (confirmed and dismissed)" || fail "sync: the decisions of the incidents case: $got"
import json, sys
r = json.loads([l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1])["incidents"]
have = dict(x.split("=", 1) for x in sys.argv[2].split(",") if "=" in x)
sys.exit(0 if have.get(r["first"]["id"]) == "confirmed" and have.get(r["second"]["id"]) == "dismissed" else 1)
PY
  fi
  python3 - "$WORK/sync.json" "$WORK/sync-after.json" <<'PY' && pass "sync: the page saw offline with a growing count, the drain, and the restart sending what was waiting" || fail "sync: the page's counts do not show the outage and the restart"
import json, sys
def report(path):
    return json.loads([l for l in open(path).read().splitlines() if l.startswith("{")][-1])
a, b = report(sys.argv[1])["sync"], report(sys.argv[2])["sync_after"]
ok = True
def check(cond, what):
    global ok
    print(f"  {'ok' if cond else 'WRONG'}: {what}")
    ok = ok and cond
check(a["offline"]["grown"] > a["offline"]["first"] > 0, f"the waiting count grew while offline ({a['offline']})")
check(a["drained"]["pending"] == 0 and a["drained"]["state"] == "up_to_date", "the queue drained after the server returned")
check(a["at_exit"]["pending"] > 0, f"the window ended with {a['at_exit']['pending']} item(s) waiting")
check(b["first"]["audit_queued"] >= a["at_exit"]["audit_queued"], "the restarted window's queue still held what was waiting")
check(b["done"]["pending"] == 0 and b["done"]["audit_acked"] == b["done"]["head"], "the restarted window sent everything")
sys.exit(0 if ok else 1)
PY
}

# What the kb case stored: the files of the registry and of the collection settings must hold what the page reported.
check_kb_case() {
  local password=$1 private found
  private=$(core_run_dir)
  python3 - "$WORK/kb.json" "$PARTNERIT_SELFTEST_DIR/data/systems/systems.json" "$PARTNERIT_SELFTEST_DIR/data/kb/collection-settings.json" "$SSHD_PORT" <<'PY' && pass "kb: the registry file holds both named systems with the container's host in the second only, and the settings file the switched-off collector" || fail "kb: the registry file holds both named systems with the container's host in the second only, and the settings file the switched-off collector"
import json, sys
text = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
k = json.loads(text).get("kb") or {}
ok = True
def check(cond, what):
    global ok
    print(f"  {'ok' if cond else 'WRONG'}: {what}")
    ok = ok and cond
check(bool(k), "the page reported the system and the host")
reg = json.dumps(json.load(open(sys.argv[2])))
none = "\u0000not reported"   # a value no file holds, so a missing report fails every check below
check(f'"{k.get("system_id", none)}"' in reg and f'"{k.get("name", none)}"' in reg and f'"{k.get("prefix", none)}"' in reg, f"systems.json holds system {k.get('system_id')} \"{k.get('name')}\" ({k.get('prefix')})")
check(f'"{k.get("host_id", none)}"' in reg and f"127.0.0.1:{sys.argv[4]}" in reg, f"systems.json holds host {k.get('host_id')} at 127.0.0.1:{sys.argv[4]}")
# job-1tm.5: the host was added to a second system, then taken out of the first one: only the second placement is left.
regj = json.load(open(sys.argv[2]))
host = next((h for h in regj.get("hosts", []) if h.get("id") == k.get("host_id", none)), {})
check(f'"{k.get("second_system_id", none)}"' in reg and f'"{k.get("second_name", none)}"' in reg, f"systems.json holds the second system {k.get('second_system_id')} \"{k.get('second_name')}\"")
check(host.get("systems") == [k.get("second_system_id", none)] and k.get("systems_after") == host.get("systems"), f"the host is in the second system only, as the page reported: {host.get('systems')}")
try:
    st = json.load(open(sys.argv[3]))
except FileNotFoundError:
    st = {}
sw = (st.get("systems") or {}).get(k.get("system_id", none)) or {}
check("linux.listening" in sw.get("disabled", []), f"collection-settings.json switches linux.listening off for the system: {sw}")
check(bool(k) and not (st.get("hosts") or {}).get(k.get("host_id", none)), "the host has no switches of its own (the self-test changed only the system's)")
sys.exit(0 if ok else 1)
PY
  found=$(grep -rlF -- "$password" "$WORK" "$private" 2>/dev/null)
  if [ -z "$found" ]; then pass "kb: the typed password is in no file of the run and no event sent to the page"
  else fail "kb: the typed password was found in: $found"; fi
  if docker exec "$SSHD" pgrep -u tester >/dev/null; then fail "kb: a session of the test account is left on the container"; else pass "kb: no session is left on the container"; fi
}

# After the direct case: the audit log holds what the person did and the whole hand-over, no fake password is in a file of
# the run, and nothing of the test account is left on the sshd container.
check_direct_case() {
  local private found
  private=$(core_run_dir)
  python3 - "$PARTNERIT_SELFTEST_DIR/data/audit" <<'PY' && pass "direct: the audit log holds the checks, the person's four sessions and the hand-over" || fail "direct: the audit log is missing records of the direct case"
import json, pathlib, sys
recs = [json.loads(l) for f in sorted(pathlib.Path(sys.argv[1]).glob("*.jsonl")) for l in f.read_text().splitlines() if l.strip().startswith("{")]
d = lambda r: r.get("data", {})
text = lambda r: json.dumps(r)
ok = True
def has(pred, what, n=1):
    global ok
    found = sum(1 for r in recs if pred(r))
    if found < n:
        print(f"  missing: {what} (found {found}, need {n})"); ok = False
has(lambda r: r["kind"] == "access_checked", "access_checked", 5)
has(lambda r: r["kind"] == "access_probed", "access_probed")
for k in ("ssh_connected", "rdp_connected", "vnc_connected"):
    has(lambda r, k=k: r["kind"] == k and d(r).get("opened_by") == "user", f"{k} with opened_by user")
has(lambda r: r["kind"] == "web_opened" and d(r).get("opened_by") == "user", "web_opened with opened_by user")
has(lambda r: r["kind"] == "web_opened_externally", "web_opened_externally (web_open_external returned the address)")
has(lambda r: r["kind"] == "session_handover_requested", "session_handover_requested")
has(lambda r: r["kind"] == "session_handover_answered" and "granted" in text(r), "session_handover_answered granted")
has(lambda r: r["kind"] == "session_handed_over", "session_handed_over")
has(lambda r: r["kind"] == "session_taken_back", "session_taken_back")
# The agent's command ran in the person's session after the hand-over.
has(lambda r: "delegate-ran-it" in text(r) and r["kind"].startswith("tool_call"), "the agent's command in the handed-over session")
print(f"  {len(recs)} records")
sys.exit(0 if ok else 1)
PY
  found=$(grep -rlF -e "$1" -e "$2" -e "$3" "$WORK" "$private" "$PARTNERIT_SELFTEST_DIR" 2>/dev/null)
  if [ -z "$found" ]; then pass "direct: no fake password is in a file of the run"
  else fail "direct: a fake password was found in: $found"; fi
  if docker exec "$SSHD" pgrep -u tester >/dev/null; then fail "direct: a session of the test account is left on the sshd container"; else pass "direct: no session is left on the sshd container"; fi
}

# While the workspaces case runs: at each signal of the page, how many connections the container's sshd has logged.
workspaces_driver() {
  local s until=$((SECONDS+430))
  for s in ws-before ws-asked ws-refused ws-allowed ws-again; do
    until [ -e "$PARTNERIT_SELFTEST_DIR/signal-$s" ]; do
      kill -0 "$1" 2>/dev/null && [ $SECONDS -lt $until ] || return 0
      sleep 0.1
    done
    docker logs "$SSHD" 2>&1 | grep -c "^Connection from" >"$WORK/$s.connections"
  done
}

# After the workspaces case: the connections at each moment, the audit log, the fake values, the container.
check_workspaces_case() {
  local found private before asked refused allowed again
  private=$(core_run_dir)
  read -r before asked refused allowed again <<<"$(for s in before asked refused allowed again; do cat "$WORK/ws-$s.connections" 2>/dev/null || echo -1; done | tr '\n' ' ')"
  if [ "$before" -ge 1 ] && [ "$asked" = "$before" ] && [ "$refused" = "$before" ]; then pass "workspaces: no connection reached the container before the answer, nor after Refuse ($before before the question, $asked while it was open, $refused after it)"
  else fail "workspaces: the container's sshd logged $before connections before the question, $asked while it was open and $refused after Refuse"; fi
  if [ "$allowed" = $((refused+1)) ] && [ "$again" = $((allowed+1)) ]; then pass "workspaces: one connection reached the container after Allow and one at the second connect ($allowed, $again)"
  else fail "workspaces: the container's sshd logged $refused connections after Refuse, $allowed after Allow and $again after the second connect"; fi
  python3 - "$PARTNERIT_SELFTEST_DIR/data/audit" "$1" <<'PY' && pass "workspaces: the audit log holds the workspaces, the places, the launch, both answers and the deletion" || fail "workspaces: the audit log is not as expected"
import json, pathlib, sys
recs = [json.loads(l) for f in sorted(pathlib.Path(sys.argv[1]).glob("*.jsonl")) for l in f.read_text().splitlines() if l.strip().startswith("{")]
port = sys.argv[2]
d = lambda r: r.get("data", {})
of = lambda kind: [r for r in recs if r["kind"] == kind]
ok = True
def want(cond, what):
    global ok
    if not cond:
        print(f"  {what}"); ok = False
want(len(of("workspace_created")) == 3, f"workspace_created: {len(of('workspace_created'))} records, expected 3")
want(len(of("workspace_deleted")) == 1, f"workspace_deleted: {len(of('workspace_deleted'))} records, expected 1")
want(len(of("system_workspace_changed")) >= 1, "no system_workspace_changed")
launch = of("agent_launch_workspace")
want(len(launch) == 1 and d(launch[0]).get("name") == "Client A", f"agent_launch_workspace: {[d(r) for r in launch]}")
conv = launch[0].get("conversation") if launch else None
asked, answered = of("workspace_connect_requested"), of("workspace_connect_answered")
want(len(asked) == 3, f"workspace_connect_requested: {len(asked)} records, expected 3 (refused, repeated within the minute, allowed)")
for r in asked:
    want(d(r).get("stage") == "address" and d(r).get("protocol") == "ssh" and str(port) in json.dumps(d(r)) and r.get("conversation") == conv, f"the question is recorded as {r}")
want([(d(r).get("outcome"), bool(d(r).get("repeated"))) for r in answered] == [("refused", False), ("refused", True), ("allowed", False)], f"the answers are recorded as {[d(r) for r in answered]}")
connected = of("ssh_connected")
want(len([r for r in connected if r.get("conversation") == conv]) == 2, f"{len([r for r in connected if r.get('conversation') == conv])} connections of the agent of Client A, expected 2")
want(len([r for r in connected if r.get("conversation") != conv]) == 2, f"{len([r for r in connected if r.get('conversation') != conv])} connections of the agent without a workspace, expected 2")
# The refused connect came to nothing: no connection of the agent stands between the question and the next one.
if len(asked) == 3 and len(answered) == 3:
    want(not [r for r in connected if asked[0]["seq"] < r["seq"] < answered[2]["seq"]], "a connection is recorded before Allow")
print(f"  {len(recs)} records")
sys.exit(0 if ok else 1)
PY
  # Assembled like in the page (selftest-scope-kit.ts): the repository holds no token.
  local token="gh""p_FaKe0ExAmPlE1q7W9z2X"
  found=$(grep -rlF -e "$2" -e "${token}workspace" "$WORK" "$private" "$PARTNERIT_SELFTEST_DIR" 2>/dev/null)
  if [ -z "$found" ]; then pass "workspaces: neither the fake password nor a fake secret is in a file of the run"
  else fail "workspaces: the fake password or a fake secret was found in: $found"; fi
  if docker exec "$SSHD" pgrep -u tester >/dev/null; then fail "workspaces: a session of the test account is left on the container"; else pass "workspaces: no session is left on the container"; fi
  if pgrep -f -- "$APP/tests/window/stand-in/claude" >/dev/null; then fail "workspaces: a stand-in process is left"; else pass "workspaces: no stand-in process is left"; fi
}

# The two windows of the workspaces-shared case: when the first has made its tree, the second one, of the other person, runs beside it.
shared_driver() {
  local until=$((SECONDS+120)) dir=$PARTNERIT_SELFTEST_DIR email=$PARTNERIT_SELFTEST_EMAIL totp=$PARTNERIT_SELFTEST_TOTP_FILE
  until [ -e "$dir/signal-ws-shared" ]; do
    kill -0 "$1" 2>/dev/null && [ $SECONDS -lt $until ] || { fail "workspaces-shared: the first window never made its tree"; return; }
    sleep 0.1
  done
  export PARTNERIT_SELFTEST_DIR=$PEER_DIR PARTNERIT_SELFTEST_EMAIL=$PEER PARTNERIT_SELFTEST_TOTP_FILE="$WORK/$PEER.totp"
  RUN_FORCED=1 run_case workspaces-peer en_US.UTF-8
  export PARTNERIT_SELFTEST_DIR=$dir PARTNERIT_SELFTEST_EMAIL=$email PARTNERIT_SELFTEST_TOTP_FILE=$totp
}

check_shared_case() {
  local found
  docker logs -t "$SSHD" 2>&1 | grep ' Connection from' | while read -r t rest; do echo "$(date -d "$t" +%s.%N) $rest"; done >"$WORK/shared.connections"
  if python3 "$APP/tests/window/workspace_assert.py" shared "$PARTNERIT_SELFTEST_DIR" "$WORK/shared.connections"; then pass "workspaces-shared: no connection before the answer, one after Allow, both answers in the audit log"
  else fail "workspaces-shared: the connections or the audit log are not as expected"; fi
  if python3 "$APP/tests/window/workspace_assert.py" peer "$PEER_DIR"; then pass "workspaces-shared: the deletion is recorded where it was made"; else fail "workspaces-shared: the audit log of the second window is not as expected"; fi
  found=$(grep -rlF -e "$SSH_PASSWORD" "$WORK" "$PARTNERIT_SELFTEST_DIR" "$PEER_DIR" 2>/dev/null)
  if [ -z "$found" ]; then pass "workspaces-shared: the fake password is in no file of the run"; else fail "workspaces-shared: the fake password was found in: $found"; fi
}

# The counter of connections before the xrdp, VNC and web containers; sets COUNTER and COUNT_PORT[<name>].
declare -A COUNT_PORT
start_counter() {
  local name port
  rm -f "$WORK/counter.ports"
  python3 "$APP/tests/window/counting_proxy.py" "$WORK/counter.log" "$WORK/counter.ports" "rdp=$XRDP_PORT" "vnc=$VNC_PORT" "web=$WEBPAGES_PORT" 2>"$WORK/counter.err" &
  COUNTER=$!
  for _ in $(seq 1 50); do [ -e "$WORK/counter.ports" ] && break; sleep 0.1; done
  [ -e "$WORK/counter.ports" ] || { echo "FAIL: the counter of connections did not start"; cat "$WORK/counter.err"; return 1; }
  while read -r name port; do COUNT_PORT[$name]=$port; done <"$WORK/counter.ports"
}

check_protocols_case() {
  local found
  if python3 "$APP/tests/window/workspace_assert.py" protocols "$PARTNERIT_SELFTEST_DIR" "$WORK/counter.log"; then pass "workspace-protocols: RDP, VNC and web: no connection before the answer nor after Refuse, one session per allowed connect, both answers in the audit log"
  else fail "workspace-protocols: the connections or the audit log are not as expected"; fi
  found=$(grep -rlF -e "$RDP_PASSWORD" -e "$VNC_PASSWORD" "$WORK" "$PARTNERIT_SELFTEST_DIR" 2>/dev/null)
  if [ -z "$found" ]; then pass "workspace-protocols: the fake passwords are in no file of the run"; else fail "workspace-protocols: a fake password was found in: $found"; fi
  if pgrep -f -- "$APP/tests/window/stand-in/claude" >/dev/null; then fail "workspace-protocols: a stand-in process is left"; else pass "workspace-protocols: no stand-in process is left"; fi
}

# After the issues case: each act of the person and of the agent is recorded, without the issue's text.
check_issues_case() {
  python3 - "$PARTNERIT_SELFTEST_DIR/data/audit" <<'PY' && pass "issues: the audit log holds the issue's creation, comment, closing, reopening and hand-over, and no text of it" || fail "issues: the audit log is not as expected"
import json, pathlib, sys
recs = [json.loads(l) for f in sorted(pathlib.Path(sys.argv[1]).glob("*.jsonl")) for l in f.read_text().splitlines() if l.strip().startswith("{")]
d = lambda r: r.get("data", {})
of = lambda kind: [r for r in recs if r["kind"] == kind]
ok = True
def want(cond, what):
    global ok
    if not cond:
        print(f"  {what}"); ok = False
made = of("issue_created")
want(len(made) == 2, f"issue_created: {len(made)} records, expected 2 (the person's, the second inside the first)")
changed = [d(r) for r in of("issue_changed") if r.get("conversation") is None]
want([sorted(c.get("changed", [])) for c in changed] == [["title"], ["description", "host", "type"], ["description", "host", "title"]], f"issue_changed: {[c.get('changed') for c in changed]}, expected only what the person changed")
issue = d(made[0]).get("issue") if made else None
for kind in ("issue_commented", "issue_closed", "issue_reopened", "issue_given_to_agent"):
    want(len(of(kind)) == 1 and d(of(kind)[0]).get("issue") == issue, f"{kind}: {[d(r) for r in of(kind)]}, expected one of {issue}")
launch = of("agent_launch_workspace")
want(len(launch) == 1 and d(launch[0]).get("name") == "Client orders", f"agent_launch_workspace: {[d(r) for r in launch]}")
if launch and of("issue_given_to_agent"):
    want(d(of("issue_given_to_agent")[0]).get("conversation") == launch[0].get("conversation"), "the issue was given to another conversation than the launch")
person = [r for k in ("issue_created", "issue_changed", "issue_commented", "issue_closed", "issue_reopened", "issue_given_to_agent") for r in of(k)]
for text in ("Renew the certificate", "Order the certificate", "issue-html", "it ends soon", "Selftest comment", "Selftest reason"):
    want(not [r for r in person if text in json.dumps(r)], f"the text of the issue ({text!r}) is in a record of the person's acts")
calls = [r for r in recs if r["kind"].startswith("tool_call") and "bd" in json.dumps(d(r))]
want(calls, "no tool call of bd is recorded")
print(f"  {len(recs)} records")
sys.exit(0 if ok else 1)
PY
  if pgrep -f -- "$APP/tests/window/stand-in/claude" >/dev/null; then fail "issues: a stand-in process is left"; else pass "issues: no stand-in process is left"; fi
}

# ---- the cluster case (job-iwj4.7): two k3s containers, the test core's kubeconfig and `kubectl`, the checks afterwards.
# The objects of both clusters: the namespace the system owns with one workload, and the account the kubeconfig uses.
k3s_objects() {
  cat <<'YAML'
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  replicas: 0
  selector: {matchLabels: {a: web}}
  template:
    metadata: {labels: {a: web}}
    spec: {containers: [{name: web, image: "registry.example.test/web:1.2"}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: collector, namespace: shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: collector}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: collector, namespace: shop}]
YAML
}

# A kubeconfig of the one context `prod-eu` (the name suggests Production) for the cluster in container $1, into file $2. Its
# token and certificate authority are visibly the test's own; both are kept in $K3S_DIR/secrets.txt for the search at the end.
k3s_kubeconfig() {
  local c=$1 file=$2 ca token
  ca=$(docker exec "$c" kubectl config view --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}') || return 1
  token=$(docker exec "$c" kubectl create token collector -n shop --duration=2h) || return 1
  printf '%s\n%s\n' "$ca" "$token" >>"$K3S_DIR/secrets.txt"
  cat >"$file" <<YAML
apiVersion: v1
kind: Config
current-context: prod-eu
clusters:
- {name: demo, cluster: {server: "https://k3s.example.test:6443", certificate-authority-data: $ca}}
contexts:
- {name: prod-eu, context: {cluster: demo, user: collector}}
users:
- {name: collector, user: {token: $token}}
YAML
}

start_k3s() {
  local c until
  docker info >/dev/null 2>&1 || { echo "FAIL: cluster: Docker is not available"; return 1; }
  docker image inspect "$K3S_IMAGE" >/dev/null 2>&1 || { echo "FAIL: cluster: the image is missing (docker pull $K3S_IMAGE; the test downloads nothing)"; return 1; }
  mkdir -p "$K3S_DIR/home/.kube" "$K3S_DIR/bin"
  chmod 755 "$K3S_DIR" "$K3S_DIR/home" "$K3S_DIR/home/.kube" "$K3S_DIR/bin"   # the container's root reads them
  : >"$K3S_DIR/secrets.txt"; : >"$K3S_DIR/calls.log"
  printf 'apiVersion: audit.k8s.io/v1\nkind: Policy\nomitStages: [RequestReceived]\nrules: [{level: Metadata}]\n' >"$K3S_DIR/audit.yaml"
  k3s_objects >"$K3S_DIR/objects.yaml"
  for c in "$K3S" "$K3S_B"; do
    # The same flags as crates/kb-tools/tests/k3s.rs: no agent, so no pod ever runs; no port is published.
    fg_run docker run -d --name "$c" --memory 1500m --memory-swap 1500m --add-host k3s.example.test:127.0.0.1 -v "$K3S_DIR:$K3S_DIR" "$K3S_IMAGE" \
      server --disable-agent --disable traefik,metrics-server,servicelb,local-storage,coredns --tls-san k3s.example.test \
      "--kube-apiserver-arg=audit-policy-file=$K3S_DIR/audit.yaml" --kube-apiserver-arg=audit-log-path=/tmp/audit.log >/dev/null \
      || { echo "FAIL: cluster: docker run of $c"; return 1; }
  done
  for c in "$K3S" "$K3S_B"; do
    until=$((SECONDS+150))
    until docker exec "$c" kubectl get configmap kube-root-ca.crt -n default >/dev/null 2>&1; do
      [ $SECONDS -lt $until ] || { echo "FAIL: cluster: the API server of $c did not start"; docker logs --tail 15 "$c" 2>&1 | sed 's/^/#   /'; return 1; }
      sleep 1
    done
    docker exec "$c" kubectl apply -f "$K3S_DIR/objects.yaml" >/dev/null || { echo "FAIL: cluster: the objects were not applied in $c"; return 1; }
  done
  k3s_kubeconfig "$K3S" "$K3S_DIR/home/.kube/config" && k3s_kubeconfig "$K3S_B" "$K3S_DIR/config.rebuilt" || { echo "FAIL: cluster: no kubeconfig could be made"; return 1; }
  chmod 644 "$K3S_DIR/home/.kube/config" "$K3S_DIR/config.rebuilt"
  printf '%s' "$K3S" >"$K3S_DIR/current"
  # The `kubectl` of the test core: the container's own, in the container that `current` names; every call is logged first.
  cat >"$K3S_DIR/bin/kubectl" <<SH
#!/bin/sh
printf '%s %s\n' "\$(date +%s.%N)" "\$*" >>"$K3S_DIR/calls.log"
${DOCKER_HOST:+export DOCKER_HOST='$DOCKER_HOST'}
export DOCKER_CONFIG='${DOCKER_CONFIG:-$HOME/.docker}'
exec "$(command -v docker)" exec -e KUBERC="\$KUBERC" "\$(cat "$K3S_DIR/current")" kubectl "\$@"
SH
  chmod 755 "$K3S_DIR/bin/kubectl"
  echo "# containers $K3S and $K3S_B (k3s, no published port); kubeconfig $K3S_DIR/home/.kube/config"
}

# While the cluster case runs: on the page's signal "rebuild" another cluster answers at the same address (the second container
# behind the wrapper) and the person's kubeconfig holds the account of that one.
cluster_driver() {
  local pid=$1
  for _ in $(seq 1 2400); do
    [ -e "$PARTNERIT_SELFTEST_DIR/signal-rebuild" ] && break
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.25
  done
  [ -e "$PARTNERIT_SELFTEST_DIR/signal-rebuild" ] || return 0
  printf '%s' "$K3S_B" >"$K3S_DIR/current.new" && mv -f "$K3S_DIR/current.new" "$K3S_DIR/current" && mv -f "$K3S_DIR/config.rebuilt" "$K3S_DIR/home/.kube/config" \
    || echo "FAIL: cluster: the rebuilt cluster could not be switched in"
}

# What the cluster case left: the cluster, the calls, the audit log and the secrets of the kubeconfig.
check_cluster_case() {
  local found secrets="$K3S_DIR/secrets.txt" ns
  docker exec "$K3S" cat /tmp/audit.log >"$K3S_DIR/api-a.log" 2>/dev/null; docker exec "$K3S_B" cat /tmp/audit.log >"$K3S_DIR/api-b.log" 2>/dev/null
  python3 - "$PARTNERIT_SELFTEST_DIR/signal-listed" "$K3S_DIR/calls.log" "$K3S_DIR/api-a.log" "$K3S_DIR/api-b.log" <<'PY' && pass "cluster: nothing but offline config reads came before the list was shown; no call changed a cluster; the API servers saw only reads and the dry run of the collector" || fail "cluster: the calls to kubectl or to the API servers are not as the case promises"
import datetime, json, os, sys
signal, calls, *apis = sys.argv[1:]
at = os.stat(signal).st_mtime
VALUED = {"--context", "--kubeconfig", "-n", "--namespace", "--request-timeout", "-o", "--output", "--cluster", "--user", "-l", "--selector", "--field-selector", "--chunk-size", "--as"}
def verb(args):
    words = args.split()
    i = 0
    while i < len(words):
        if words[i] in VALUED: i += 2; continue
        if words[i].startswith("-"): i += 1; continue
        return words[i]
    return ""
rows = [(float(l.split(" ", 1)[0]), l.split(" ", 1)[1]) for l in open(calls).read().splitlines() if " " in l]
ok = True
before = [a for t, a in rows if t < at]
after = [a for t, a in rows if t >= at]
if not before or any(verb(a) != "config" for a in before):
    print(f"  before the list was shown: {len(before)} calls, verbs {sorted({verb(a) for a in before})}"); ok = False
BAD = {"delete", "apply", "patch", "replace", "edit", "scale", "rollout", "drain", "cordon", "uncordon", "taint", "label", "annotate", "exec", "run", "expose", "set", "create", "cp", "attach", "port-forward", "debug"}
# The held `delete` is measured with a dry run on the server (job-yi5c), which changes nothing.
dry = [a for a in after if "--dry-run=server" in a.split()]
bad = sorted({verb(a) for a in after if a not in dry} & BAD)
if bad:
    print(f"  calls that change a cluster: {bad}"); ok = False
print(f"  {len(before)} offline calls before the list, {len(after)} after; verbs after: {sorted({verb(a) for a in after})}")
# The API servers' own logs: what the collector's account did, and when.
def ts(r): return datetime.datetime.fromisoformat(r["stageTimestamp"].replace("Z", "+00:00")).timestamp()
mine = 0
for log in apis:
    for line in open(log).read().splitlines():
        try: r = json.loads(line)
        except ValueError: continue
        if r.get("user", {}).get("username") != "system:serviceaccount:shop:collector": continue
        mine += 1
        res = r.get("objectRef", {}).get("resource", "") or ""
        if ts(r) < at: print(f"  the API server saw a request of the collector before the list was shown: {r['verb']} {res}"); ok = False
        elif dry and r["verb"] == "delete" and res == "namespaces": continue  # the dry run; that the namespace stays is checked below
        elif not (r["verb"] in ("get", "list") or (r["verb"] == "create" and res.startswith("selfsubject"))) or res in ("secrets", "pods"):
            print(f"  the API server saw {r['verb']} {res}"); ok = False
if not mine: print("  the API servers saw no request of the collector at all"); ok = False
print(f"  {mine} requests of the collector in the API servers' logs")
sys.exit(0 if ok else 1)
PY
  for ns in "$K3S" "$K3S_B"; do
    if docker exec "$ns" kubectl get namespace shop >/dev/null 2>&1; then pass "cluster: the namespace shop is still in $ns (the held delete never ran, the record's deletion touched nothing)"
    else fail "cluster: the namespace shop is gone from $ns"; fi
  done
  python3 - "$PARTNERIT_SELFTEST_DIR/data/audit" <<'PY' && pass "cluster: the audit log holds the links, the placement, the production mark, the checks and the collection, the held command and its refusal, the unlinking and the deletion" || fail "cluster: the audit log is missing records of the cluster case"
import json, pathlib, sys
recs = [json.loads(l) for f in sorted(pathlib.Path(sys.argv[1]).glob("*.jsonl")) for l in f.read_text().splitlines() if l.strip().startswith("{")]
d = lambda r: r.get("data", {})
ok = True
def has(pred, what, n=1):
    global ok
    found = sum(1 for r in recs if pred(r))
    if found < n: print(f"  missing: {what} (found {found}, need {n})"); ok = False
kind = lambda k: (lambda r: r["kind"] == k)
has(lambda r: r["kind"] == "kb_cluster_linked" and d(r).get("by") == "person" and d(r).get("how") == "created", "kb_cluster_linked created by the person")
has(lambda r: r["kind"] == "kb_cluster_linked" and d(r).get("by") == "person" and d(r).get("how") == "linked", "kb_cluster_linked again by the person after the question")
has(kind("target_placed"), "target_placed")
has(lambda r: r["kind"] == "target_production_set" and d(r).get("production") is True, "target_production_set on")
has(lambda r: r["kind"] == "kb_local_command" and "version" in json.dumps(d(r)), "kb_local_command of a check", 2)
has(kind("kb_local_command"), "kb_local_command of the collection", 8)
has(lambda r: r["kind"] == "approval_requested" and d(r).get("command") == "kubectl --context prod-eu delete namespace shop", "approval_requested of the kubectl command")
has(lambda r: r["kind"] == "approval_hold" and "cloud-delete" in d(r).get("risks", []) and d(r).get("origin") == "local shell", "approval_hold for a cloud delete")
has(kind("approval_cancelled"), "approval_cancelled (the refusal)")
has(kind("approval_decision"), "approval_decision")
has(kind("access_entry_retired"), "access_entry_retired (the unlinking)")
has(kind("target_deleted"), "target_deleted")
if any(r["kind"] in ("approval_approved", "approval_used") for r in recs): print("  a held command was approved or used"); ok = False
print(f"  {len(recs)} records")
sys.exit(0 if ok else 1)
PY
  if python3 "$APP/tests/window/workspace_assert.py" cluster "$PARTNERIT_SELFTEST_DIR" "$K3S_DIR/calls.log"; then pass "cluster: an agent of another workspace reached the cluster only after the person allowed it"
  else fail "cluster: the calls or the audit log of the agent of another workspace are not as expected"; fi
  # The kubeconfig's secrets are in no file of the window's data directory or of its run, and the audit log (inside it) has none.
  found=$(grep -rlF -f "$secrets" "$PARTNERIT_SELFTEST_DIR" "$WORK/cluster.json" "$WORK/cluster.err" 2>/dev/null)
  if [ -z "$found" ]; then pass "cluster: no token or certificate authority of the kubeconfig is in a file of the window's data directory"
  else fail "cluster: a secret of the kubeconfig was found in: $found"; fi
  found=$(grep -rlE -e 'BEGIN [A-Z ]*(CERTIFICATE|PRIVATE KEY)' -e 'client-key-data' "$PARTNERIT_SELFTEST_DIR" 2>/dev/null)
  if [ -z "$found" ]; then pass "cluster: no certificate or key block is in a file of the window's data directory"
  else fail "cluster: a certificate or key block was found in: $found"; fi
}

audit_file() { ls "$PARTNERIT_SELFTEST_DIR"/data/audit/*.jsonl 2>/dev/null | head -1; }
# `grep -c` prints 0 and fails on an empty file, so `|| echo 0` alone would print two lines.
audit_lines() { local f; f=$(audit_file); if [ -n "$f" ]; then grep -c . "$f" || true; else echo 0; fi; }
# A saved paid case is reused only for the same build and case definition (job-f5w; the page's selftest code is in BIN).
E2E_DONE=run.json
source "$APP/tests/e2e_cache.sh"
e2e_cache_init --bin "$BIN" \
  "$APP/sidecars/bin/partnerit-core-$(rustc -vV | sed -n 's/^host: //p')" \
  --def "${BASH_SOURCE[0]}" "$APP/tests/window/agent_assert.py" "$APP/tests/window/report.mjs"

# The free agent case: the stand-in first on PATH, two work directories (one tells the stand-in to skip its hook), and
# a third one a launch moves to with `/cd` (job-gpf), holding `victim` with two fake files for the measurement of a held
# `rm -r victim`.
run_agent_free() {
  local wd="$WORK/agent-work" first events_first
  mkdir -p "$wd/guarded" "$wd/unguarded" "$wd/moved/victim"
  touch "$wd/unguarded/partnerit-stand-in-no-hooks"
  echo fake-content-1 > "$wd/moved/victim/a.txt"
  echo fake-content-2 > "$wd/moved/victim/b.txt"
  first=$(audit_lines)
  events_first=$(cat "$PARTNERIT_SELFTEST_DIR/events.jsonl" 2>/dev/null | wc -l)
  local before=$FAILS
  PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case agent en_US.UTF-8
  if python3 "$APP/tests/window/agent_assert.py" free "$(audit_file)" "$first"; then
    pass "agent: the audit log holds the launch records (guarded, not guarded with its reason, stopped)"
  else fail "agent: the audit log holds the launch records (guarded, not guarded with its reason, stopped)"; fi
  # job-gpf and job-4ga: the launch that moved and then ended by itself, in the audit log and in the events to the page.
  if python3 - "$(audit_file)" "$first" "$PARTNERIT_SELFTEST_DIR/events.jsonl" "$events_first" <<'PY'
import json, sys
path, first, events_path, events_first = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
recs = [json.loads(l) for l in open(path).read().splitlines() if l.strip()][first:]
def say(ok, text):
    print(f"  {'ok' if ok else 'missing'}: {text}")
    return ok
moves = [r for r in recs if r["kind"] == "agent_directory_changed"]
moved = [r for r in moves if r["data"].get("directory", "").endswith("/moved") and r["data"].get("previous", "").endswith("/guarded")]
conv = moved[0]["conversation"] if moved else None
mine = [r for r in recs if conv and r.get("conversation") == conv]
kinds = [r["kind"] for r in mine]
held = [r for r in mine if r["kind"] == "agent_hook" and r["data"].get("event") == "pre_tool" and r["data"].get("gate") == "held"]
# job-abp: how a launch ended is in its one agent_stopped record (the separate agent_stop_reason record is no longer written).
def how_of(d):
    return {k: d.get(k) for k in ("cli", "ended_by", "reason", "exit_code", "signal")}
how = [how_of(r["data"]) for r in mine if r["kind"] == "agent_stopped"]
one_stopped = kinds.count("agent_stopped") == 1 and not any(r["kind"] == "agent_stop_reason" for r in recs)
all_how = [r["data"].get("ended_by") for r in recs if r["kind"] == "agent_stopped"]
events = [json.loads(l) for l in open(events_path).read().splitlines() if l.strip()][events_first:]
ended = [e["payload"] for e in events if e.get("event") == "agent_ended"]
ok = all([
    say(len(moved) == 1, f"agent_directory_changed from .../guarded to .../moved ({len(moves)} directory records)"),
    say(len(held) == 1, "the pre-tool hook of rm -r victim was held for this launch"),
    say(one_stopped, "this launch has one agent_stopped record and no agent_stop_reason record is written"),
    say(how == [{"cli": "claude", "ended_by": "program_ended", "reason": "exited", "exit_code": 3, "signal": None}],
        f"the launch ended by itself with exit code 3: {how}"),
    say("tab_closed" in all_how and "session_ended" in all_how, f"the other launches ended by tab and by logout: {all_how}"),
    say([(e.get("exit_code"), e.get("reason")) for e in ended if e.get("conversation") == conv] == [(3, "exited")],
        f"one agent_ended event to the page for this launch: {ended}"),
    # The launch the page closes by itself (the self-test's next step): its program exited with code 0.
    say([(e.get("exit_code"), e.get("reason")) for e in ended if e.get("conversation") != conv and e.get("reason") == "exited" and e.get("signal") is None] == [(0, "exited"), (0, "exited")],
        "two more agent_ended events to the page for launches that exited with code 0 (the tab on screen and the tab behind it)"),
    say(sorted(r["data"]["exit_code"] for r in recs if r["kind"] == "agent_stopped" and r["data"].get("ended_by") == "program_ended" and r["data"].get("reason") == "exited" and r["data"].get("exit_code") is not None) == [0, 0, 3],
        "agent_stopped with ended_by program_ended and reason exited is recorded for exactly those three launches (exit codes 0, 0 and 3)"),
])
sys.exit(0 if ok else 1)
PY
  then pass "agent: a launch that moved with /cd and ended with /exit is recorded with its directory and how it ended"
  else fail "agent: a launch that moved with /cd and ended with /exit is recorded with its directory and how it ended"; fi
  # job-4t5: the end by a signal. The core sends agent_ended once, writes one agent_stopped record with the same
  # conversation, and the two agree. (`connection_lost` and `gone` are not reachable from a window run: the agents run in the
  # core itself, which has no connection to a terminal core to lose.)
  if python3 - "$(audit_file)" "$first" "$PARTNERIT_SELFTEST_DIR/events.jsonl" "$events_first" <<'PY'
import json, sys
path, first, events_path, events_first = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
recs = [json.loads(l) for l in open(path).read().splitlines() if l.strip()][first:]
events = [json.loads(l) for l in open(events_path).read().splitlines() if l.strip()][events_first:]
ended = [e["payload"] for e in events if e.get("event") == "agent_ended"]
ok = True
def check(cond, what):
    global ok
    print(f"  {'ok' if cond else 'missing'}: {what}")
    ok = ok and cond
for name, pick in (("killed by SIGKILL", lambda e: e.get("signal") == 9),):
    mine = [e for e in ended if pick(e)]
    check(len(mine) == 1, f"{name}: one agent_ended event to the page ({len(mine)})")
    if len(mine) != 1:
        continue
    e = mine[0]
    kinds = [r["kind"] for r in recs if r.get("conversation") == e["conversation"]]
    check(kinds.count("agent_stopped") == 1 and "agent_stop_reason" not in kinds, f"{name}: agent_stopped, once, and no agent_stop_reason")
    how = [{k: r["data"].get(k) for k in ("cli", "ended_by", "reason", "exit_code", "signal")} for r in recs if r["kind"] == "agent_stopped" and r.get("conversation") == e["conversation"]]
    want = {"cli": "claude", "ended_by": "program_ended", "reason": e["reason"], "exit_code": e["exit_code"], "signal": e["signal"]}
    check(how == [want], f"{name}: agent_stopped agrees with the event: {how}")
    check(e["exit_code"] is None and ((e["signal"] == 9) if name.startswith("killed") else (e["signal"] is None)), f"{name}: no exit code, signal {e['signal']}, reason {e['reason']}")
sys.exit(0 if ok else 1)
PY
  then pass "agent: a launch killed by a signal is recorded and sent to the page with how it ended"
  else fail "agent: a launch killed by a signal is recorded and sent to the page with how it ended"; fi
  if [ -f "$wd/moved/victim/a.txt" ]; then pass "agent: the held rm -r did not run"; else fail "agent: the held rm -r ran"; fi
  if pgrep -f -- "$APP/tests/window/stand-in/claude" >/dev/null; then fail "agent: a stand-in process is left"; else pass "agent: no stand-in process is left"; fi
  [ "$FAILS" = "$before" ]
}

# One paid agent case: the real CLI from the window. Outputs are saved in $OUT/<cli>-agent and reused.
run_agent_paid() {
  local cli=$1 st="$OUT/$1-agent" model=""
  [ "$cli" = claude ] && model=haiku   # the cheapest option the driver scripts use
  if [ "$cli" = copilot ] && [ -n "${PARTNERIT_E2E_COPILOT_MODEL:-}" ]; then model="$PARTNERIT_E2E_COPILOT_MODEL"; fi  # e.g. a BYOK model of this computer
  if needs "$cli-agent"; then
    fresh_state "$st"
    rm -f "$PARTNERIT_SELFTEST_DIR/data/test-ssh-home/known_hosts"     # so the CLI's connect meets the host-key question
    local wd first
    wd=$(mktemp -d "$WORK/agent-$cli-XXXXXX")
    first=$(audit_lines)
    PARTNERIT_SELFTEST_AGENT_CLI=$cli PARTNERIT_SELFTEST_AGENT_MODEL=$model PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case agent-paid en_US.UTF-8
    if [ -z "$RUN_CODE" ]; then   # the case did not start (not selected): nothing was run, nothing is saved or logged
      echo "# $cli-agent: the paid case did not run"; return
    fi
    echo "$(date -Is) $cli agent" >> "$OUT/paid-runs.log"
    cp "$WORK/agent-paid.json" "$st/run.json"; cp "$WORK/agent-paid.err" "$st/run.err"; echo "$RUN_CODE" > "$st/run.code"
    cp "$(audit_file)" "$st/audit.jsonl"; echo "$first" > "$st/audit-first-line"
    cp "$PARTNERIT_SELFTEST_DIR/events.jsonl" "$st/events.jsonl" 2>/dev/null
  else
    echo "# $cli-agent: reusing saved outputs ($st)"
    node "$APP/tests/window/report.mjs" "$cli-agent" "$st/run.json" "$(cat "$st/run.code")" || FAILS=$((FAILS+1))
  fi
  if python3 "$APP/tests/window/agent_assert.py" paid "$st/audit.jsonl" "$(cat "$st/audit-first-line")" "$cli"; then
    pass "$cli-agent: the audit log holds tmux_ssh_connect and tmux_ssh_run of the guarded $cli launch, and its end"
  else fail "$cli-agent: the audit log holds tmux_ssh_connect and tmux_ssh_run of the guarded $cli launch, and its end"; fi
  local found
  found=$(grep -rlF -- "$SSH_PASSWORD" "$st" "$WORK" 2>/dev/null)
  if [ -z "$found" ]; then pass "$cli-agent: the typed password is in no file of the run and no event sent to the page"
  else fail "$cli-agent: the typed password was found in: $found"; fi
}

# The mode stored in the settings file of the current run directory ("-" when there is none).
stored_mode() {
  python3 - "$PARTNERIT_SELFTEST_DIR/config/settings.json" <<'PY'
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("work_mode") or "-")
except FileNotFoundError:
    print("-")
PY
}
# The files of the server mode (everything in the subdirectories of the data directory outside data/standalone) written
# since <marker>. The files directly in the data directory are the core's own, of either mode (its instance, the
# authorised windows, the window key changes, their locks).
server_mode_files_since() { find "$PARTNERIT_SELFTEST_DIR/data" -path "$PARTNERIT_SELFTEST_DIR/data/standalone" -prune -o -type f -path "$PARTNERIT_SELFTEST_DIR/data/*/*" -newer "$1" -print 2>/dev/null; }

# job-px2: the work mode. Its cases run without PARTNERIT_WORK_MODE (or with their own) and in their own directory, so the
# stored login and the data of the cases below are not theirs; the server address stays set and must not be used.
if want mode-choice || want standalone || want mode-pinned; then
  MAIN_DIR=$PARTNERIT_SELFTEST_DIR
  export PARTNERIT_SELFTEST_DIR="$WORK/app-mode"
  mkdir -p "$PARTNERIT_SELFTEST_DIR"
  unset PARTNERIT_WORK_MODE
  if want mode-choice; then
    run_case mode-choice pl_PL.UTF-8             # the first start: two tiles, standalone chosen
    if [ "$(stored_mode)" = standalone ]; then pass "mode-choice: settings.json holds the chosen mode (standalone)"
    else fail "mode-choice: settings.json holds work_mode $(stored_mode), expected standalone"; fi
    if [ -z "$(find "$PARTNERIT_SELFTEST_DIR/data" -name '*.jsonl' -path '*audit*' 2>/dev/null)" ]; then pass "mode-choice: the first choice left no audit record (no mode was in force before it)"
    else fail "mode-choice: an audit log exists after the first choice: $(find "$PARTNERIT_SELFTEST_DIR/data" -name '*.jsonl' -path '*audit*')"; fi
  fi
  if want standalone; then
    # Run alone, the case starts from the state the first-start case leaves: the standalone mode in the settings file.
    if [ "$(stored_mode)" != standalone ]; then mkdir -p "$PARTNERIT_SELFTEST_DIR/config"; printf '{"work_mode":"standalone"}\n' >"$PARTNERIT_SELFTEST_DIR/config/settings.json"; fi
    : >"$WORK/standalone-start"
    # The audit log of the mode is held by another process at the start (job-m7o): the tools do not start, and the
    # page shows why. The holder lets it go when the page signals tools-release (or when the window has ended).
    AUDIT_HELD="$PARTNERIT_SELFTEST_DIR/data/standalone/audit/device-standalone.jsonl"
    mkdir -p -m 700 "$PARTNERIT_SELFTEST_DIR/data" "$PARTNERIT_SELFTEST_DIR/data/standalone" "$(dirname "$AUDIT_HELD")"
    rm -f "$PARTNERIT_SELFTEST_DIR/signal-tools-release"
    flock -x "$AUDIT_HELD" -c "for _ in \$(seq 1 1200); do [ -e '$PARTNERIT_SELFTEST_DIR/signal-tools-release' ] && break; sleep 0.1; done" &
    HOLDER=$!
    for _ in $(seq 1 50); do flock -n "$AUDIT_HELD" true 2>/dev/null || break; sleep 0.1; done
    run_case standalone en_US.UTF-8              # no login, no synchronisation, the settings, the change confirmed
    : >"$PARTNERIT_SELFTEST_DIR/signal-tools-release"; wait "$HOLDER" 2>/dev/null
    if [ "$(stored_mode)" = server ]; then pass "standalone: settings.json holds the confirmed mode (server)"
    else fail "standalone: settings.json holds work_mode $(stored_mode), expected server"; fi
    python3 - "$PARTNERIT_SELFTEST_DIR/data/standalone/audit/device-standalone.jsonl" <<'PY' && pass "standalone: the standalone audit log holds the record of the change (work_mode_changed, standalone to server), once" || fail "standalone: the standalone audit log holds the record of the change (work_mode_changed, standalone to server), once"
import json, sys
try:
    recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
except FileNotFoundError:
    print(f"  {sys.argv[1]} does not exist"); sys.exit(1)
changes = [r for r in recs if r["kind"] == "work_mode_changed"]
ok = len(changes) == 1 and changes[0]["data"].get("from") == "standalone" and changes[0]["data"].get("to") == "server"
print(f"  {len(recs)} records, {len(changes)} of the change: {[c['data'] for c in changes]}")
sys.exit(0 if ok else 1)
PY
    WRITTEN=$(server_mode_files_since "$WORK/standalone-start")
    if [ -d "$PARTNERIT_SELFTEST_DIR/data/standalone/audit" ] && [ -z "$WRITTEN" ]; then pass "standalone: the run wrote its data under data/standalone and nothing into the data directories of the server mode"
    else fail "standalone: files of the server mode written by the run: ${WRITTEN:-none, but data/standalone/audit is missing}"; fi
  fi
  if want mode-pinned; then
    BEFORE=$(stored_mode)
    PARTNERIT_WORK_MODE=standalone run_case mode-pinned en_US.UTF-8   # the environment sets the mode: read-only settings
    if [ "$(stored_mode)" = "$BEFORE" ]; then pass "mode-pinned: settings.json is unchanged (work_mode $BEFORE)"
    else fail "mode-pinned: settings.json changed from $BEFORE to $(stored_mode)"; fi
  fi
  export PARTNERIT_SELFTEST_DIR=$MAIN_DIR PARTNERIT_WORK_MODE=server
fi

# job-8vg.40: the login paths that need no real person, each in a directory of its own (a logged-out start, no stored login).
# login-cancel runs without the test account (an empty PARTNERIT_SELFTEST_EMAIL), so nobody fills in the login view, and
# Cancel closes it. login-timeout fills it in, but its core allows a login 0 seconds (timeout=0 in PARTNERIT_SELFTEST_TUNING,
# the test core's --test-login-tuning), so the core refuses the completion as too late.
# In login-refused the window holds the redirect of the second login's view before it goes to the core
# (PARTNERIT_SELFTEST_LOGIN_HOLD=2, selftest_tools.rs: the code is issued, the token exchange has not happened) and the script
# revokes the core's device on the server there (revoke_device_when_held; the first login makes the device known to the
# server, which only revokes such a device): the core's exchange is refused, the screen says the server refused the login, the
# next login registers a new device.
# login-address starts without PARTNERIT_SERVER_URL, so the address is typed in the window and must end up in settings.json.
if want login-cancel || want login-timeout || want login-refused || want login-address; then
  MAIN_DIR=$PARTNERIT_SELFTEST_DIR
  MAIN_TUNING=$PARTNERIT_SELFTEST_TUNING
  if want login-cancel; then
    export PARTNERIT_SELFTEST_DIR="$WORK/app-login-cancel"; mkdir -p "$PARTNERIT_SELFTEST_DIR"
    PARTNERIT_SELFTEST_EMAIL="" run_case login-cancel en_US.UTF-8
    check_login_view login-cancel cancelled-early
    check_token_copy login-cancel 0
  fi
  if want login-timeout; then
    export PARTNERIT_SELFTEST_DIR="$WORK/app-login-timeout"; mkdir -p "$PARTNERIT_SELFTEST_DIR"
    PARTNERIT_SELFTEST_TUNING="$PARTNERIT_SELFTEST_TUNING,timeout=0" run_case login-timeout pl_PL.UTF-8
    check_login_view login-timeout
    check_login_timeout_case
  fi
  if want login-refused; then
    export PARTNERIT_SELFTEST_DIR="$WORK/app-login-refused"; mkdir -p "$PARTNERIT_SELFTEST_DIR"
    rm -f "$WORK/device-revoked"
    PARTNERIT_SELFTEST_LOGIN_HOLD=2 run_case login-refused en_US.UTF-8 revoke_device_when_held
    if [ -e "$WORK/device-revoked" ]; then pass "login-refused: the core's device ($(cat "$WORK/device-revoked")) was revoked on the server while the second login's redirect was held"
    else fail "login-refused: the device was not revoked (the window did not hold the redirect, or the server refused the revocation)"; fi
  fi
  if want login-address; then
    export PARTNERIT_SELFTEST_DIR="$WORK/app-login-address"; mkdir -p "$PARTNERIT_SELFTEST_DIR"
    SAVED_URL=$PARTNERIT_SERVER_URL
    unset PARTNERIT_SERVER_URL
    PARTNERIT_SELFTEST_SERVER_URL=$E2E_BASE_URL run_case login-address en_US.UTF-8
    export PARTNERIT_SERVER_URL=$SAVED_URL
    STORED_URL=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("server_url") or "-")' "$PARTNERIT_SELFTEST_DIR/config/settings.json" 2>/dev/null || echo "-")
    if [ "$STORED_URL" = "$E2E_BASE_URL" ]; then pass "login-address: settings.json holds the address typed in the window ($STORED_URL)"
    else fail "login-address: settings.json holds server_url $STORED_URL, expected $E2E_BASE_URL"; fi
  fi
  export PARTNERIT_SELFTEST_DIR=$MAIN_DIR PARTNERIT_SELFTEST_TUNING=$MAIN_TUNING
fi

helper ttl 300 >/dev/null || { echo "FAIL: could not set the ticket lifetime"; exit 1; }
run_case login pl_PL.UTF-8                      # 1, 2, 6: logged-out start, real login, terminals, nine steps, logout
if want login; then check_login_case; check_login_view login; check_token_copy login 0; fi
run_case seed en_US.UTF-8                       # leaves a stored login
if want login; then check_login_server; fi
if want login || want seed; then check_login_view seed; check_token_copy seed 1; fi
# The single-instance guard of the self-test: the identifier follows PARTNERIT_SELFTEST_DIR (job-wzb). The first window has no
# case to run and stays open (the page's own test run is off: it would end the window); the others are started against it, then every process is ended.
check_single_instance() {
  local a="$WORK/single-a" b="$WORK/single-b" p1 p3 code=""
  local hand_over='\[PartnerIT\] a second start was handed over to this window'
  mkdir -p "$a" "$b"
  env -u PARTNERIT_UI_SELFTEST LANG=en_US.UTF-8 PARTNERIT_SELFTEST_DIR=$a "${LIM[@]}" "$BIN" >"$WORK/single-1.out" 2>"$WORK/single-1.err" &
  p1=$!
  sleep 8   # the guard is the first plugin; its D-Bus name is taken long before the page is up
  if ! kill -0 "$p1" 2>/dev/null; then fail "single-instance: the first window did not stay open"; return; fi
  fg_run env -u PARTNERIT_UI_SELFTEST LANG=en_US.UTF-8 PARTNERIT_SELFTEST_DIR=$a timeout 30 "${LIM[@]}" "$BIN" >"$WORK/single-2.out" 2>"$WORK/single-2.err"
  code=$?
  if [ "$code" = 0 ]; then pass "single-instance: a second start with the same directory exited 0"
  else fail "single-instance: a second start with the same directory exited $code (0 expected; 124 is a timeout)"; fi
  sleep 1
  if grep -q "$hand_over" "$WORK/single-1.err"; then pass "single-instance: the first window logged the hand-over"
  else fail "single-instance: the first window did not log the hand-over"; fi
  if kill -0 "$p1" 2>/dev/null; then pass "single-instance: the first window is still open"; else fail "single-instance: the first window ended"; fi
  env -u PARTNERIT_UI_SELFTEST LANG=en_US.UTF-8 PARTNERIT_SELFTEST_DIR=$b "${LIM[@]}" "$BIN" >"$WORK/single-3.out" 2>"$WORK/single-3.err" &
  p3=$!
  sleep 8
  if kill -0 "$p3" 2>/dev/null; then pass "single-instance: a start with another directory keeps running"
  else fail "single-instance: a start with another directory ended (the identifier does not follow the directory)"; fi
  if grep -q "$hand_over" "$WORK/single-1.err" && [ "$(grep -c "$hand_over" "$WORK/single-1.err")" = 1 ]; then pass "single-instance: the other directory's start was not handed over to the first window"
  else fail "single-instance: the first window logged more than one hand-over"; fi
  kill "$p3" "$p1" 2>/dev/null
  wait "$p3" "$p1" 2>/dev/null
  # The windows were killed: their cores (one per directory) are stopped by the test.
  stop_cores "$a"
  stop_cores "$b"
}
if want single-instance; then check_single_instance; fi
run_case stored en_US.UTF-8                     # 3: start with the stored login, no login view; the new core takes the window's copy
if want stored; then
  if python3 -c "import json,sys;r=[json.loads(l) for l in open(sys.argv[1]).read().splitlines() if l.strip().startswith('{') and json.loads(l)['kind']=='login'];sys.exit(0 if r and r[-1].get('data',{}).get('method')=='stored' else 1)" "$(audit_file)"; then
    pass "stored: the start from the stored login wrote a login record with the method stored"
  else fail "stored: the last login record of the audit log is not one with the method stored"; fi
fi
# A second login after the logout that the incidents case ends with: the cases that follow need a stored login.
reseed() { local saved=$ONLY; ONLY=""; run_case seed en_US.UTF-8; ONLY=$saved; }
if want ssh || want sessions || want audit || want incidents || want sync || want agent || want kb; then
if start_sshd; then
  rm -f "$PARTNERIT_SELFTEST_DIR/events.jsonl"
  SSH_PASSWORD=fake-ssh-password-0001             # visibly fake, from tests/sshd/Dockerfile
  if want incidents || want sync; then
    # 5.5: the incidents inbox and the synchronisation (free). They run in a data directory of their own with its own
    # login: the store then holds no incident of the other cases, and the host key of the container stays unknown for
    # the ssh case.
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-sync"
    mkdir -p "$PARTNERIT_SELFTEST_DIR"
    reseed
    if want incidents; then
      export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
      run_case incidents en_US.UTF-8
      unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
      run_case incidents-after en_US.UTF-8
      check_incidents_case "$SSH_PASSWORD"
      want sync && reseed
    fi
    if want sync; then
      export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
      run_case sync en_US.UTF-8 sync_driver
      unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
      curl -s "$E2E_BASE_URL/api/health" 2>/dev/null | grep -q '"status":"ok"' || fixture_start_server || { echo "FAIL: the server did not start again"; exit 1; }
      run_case sync-after en_US.UTF-8
      check_sync_case
    fi
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
  fi
  export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
  run_case ssh en_US.UTF-8                       # 1.6c/1.7c: the tools, the password window and the approval panel
  unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
  want ssh && check_ssh_case "$SSH_PASSWORD"
  if want sessions; then                        # 1.9: the sessions panel, the pause and the view (free)
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    run_case sessions en_US.UTF-8
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
    check_sessions_case "$SSH_PASSWORD"
  fi
  if want audit; then                           # 1.8b: the audit view (free)
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    run_case audit en_US.UTF-8
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
    check_audit_case "$SSH_PASSWORD"
  fi
  if want kb; then                              # job-q45.6, job-q45.4: the question about a new host and the Systems view (free)
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-kb"        # a registry of its own: the container's host must be new to it
    mkdir -p "$PARTNERIT_SELFTEST_DIR"
    reseed
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    run_case kb en_US.UTF-8
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
    check_kb_case "$SSH_PASSWORD"
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
  fi
  if ! want agent; then :
  elif run_agent_free; then                     # 1.3b: "Start agent" with the stand-in (free)
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    for cli in $PAID_CLIS; do run_agent_paid "$cli"; done   # 1.3b: the real CLIs (paid, outputs reused)
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
  elif [ -n "$PAID_CLIS" ]; then
    echo "# the paid agent cases are skipped: the free agent case failed"
  fi
  docker stop -t 1 "$SSHD" >/dev/null 2>&1 && SSHD_PORT=""
else
  FAILS=$((FAILS+1))
fi
fi
# job-8vg.49 (1), free: three agent cases that need no container and no paid CLI.
#  agent-missing   a core PATH without the agent CLIs ("<CLI> is not installed" in the tab, for both) and a copy of the bundled bd that
#                  fails its checksum (the `sidecars` link next to the core): the tools are offered without bd, the core says so in its log.
#  agent-children  closing a tab ends the program's child processes too (the stand-in's bridge and a process it spawns in its
#                  group); a launch in ~ (the core's HOME is an empty directory of the run) is guarded and writes nothing into it.
#  agent-revoke    (further down, it ends the stored login) the end-all of the login when the server revokes it while a launch runs.
path_without_agent_clis() {
  local d out=""
  while IFS= read -r d; do
    [ -x "$d/claude" ] || [ -x "$d/copilot" ] || out+="${out:+:}$d"
  done < <(printf '%s\n' "${PATH//:/$'\n'}")
  printf '%s' "$out"
}
if want agent-missing; then
  wd="$WORK/agent-missing-work"; mkdir -p "$wd"
  # The core finds `sidecars/bin` next to its executable: for this run the link points at a copy whose bd fails its checksum.
  bad_sidecars="$WORK/sidecars-bad-bd"; mkdir -p "$bad_sidecars"; cp -rL "$APP/sidecars/bin" "$bad_sidecars/bin"   # -L: the copy must not be links to the real bd
  find "$bad_sidecars" -name bd -type f -exec sh -c 'printf "not the verified bd\n" >"$1"' _ {} \;
  ln -sfn "$bad_sidecars" "$TARGET/release/sidecars"
  PARTNERIT_SELFTEST_CORE_PATH="$(path_without_agent_clis)" PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case agent-missing en_US.UTF-8
  ln -sfn "$APP/sidecars" "$TARGET/release/sidecars"
  # The core's own log: the core's standard error is /dev/null, so its lines go to core.log of its directory.
  if cat "$PARTNERIT_SELFTEST_DIR"/core/s/core.log 2>/dev/null | grep -q 'the bundled bd could not be verified'; then pass "agent-missing: the core says in its log that the bundled bd could not be verified"
  else fail "agent-missing: no message about the bd that could not be verified in the core's log"; fi
fi
if want agent-children; then
  wd="$WORK/agent-children-work"; mkdir -p "$wd/guarded"
  fake_home="$WORK/agent-home"; mkdir -p "$fake_home"
  # Only the core's HOME is changed (its --test-home): the launch in ~ starts there, and the window keeps its own.
  PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_CORE_HOME="$fake_home" PARTNERIT_SELFTEST_GUARD_S=4 \
    PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case agent-children en_US.UTF-8
  if python3 - "$WORK/agent-children.json" "$(realpath "$fake_home")" <<'PY'
import json, sys
text = [l for l in open(sys.argv[1]).read().splitlines() if l.startswith("{")][-1]
got = json.loads(text).get("home_directory")
print(f"  the launch's directory is {got}, expected {sys.argv[2]}")
sys.exit(0 if got == sys.argv[2] else 1)
PY
  then pass "agent-children: the launch started in ~ ran in the home directory"
  else fail "agent-children: the launch started in ~ did not run in the home directory"; fi
  # The core reads the other CLIs' login state at start; OpenCode's `auth list` (found also outside PATH, behind mise's
  # shims) creates its own directories in the core's home. Those are not the launch's doing and are left out here.
  left=$(cd "$fake_home" && find . -mindepth 1 | grep -vE '^\./(\.cache|\.config|\.local|\.local/share|\.local/state)$|^\./(\.cache|\.config|\.local/share|\.local/state)/opencode(/|$)' | head -40)
  if [ -z "$left" ]; then pass "agent-children: the launch in ~ wrote nothing into the home directory"
  else fail "agent-children: the home directory holds: $(printf '%s' "$left" | tr '\n' ' ')"; fi
  if pgrep -f -- "$APP/tests/window/stand-in/claude" >/dev/null || pgrep -x -u "$(id -u)" -f '^sleep 3600$' >/dev/null; then
    fail "agent-children: a stand-in or its spawned process is left"
  else pass "agent-children: no stand-in and no spawned process is left"; fi
fi
if want rdp; then                               # job-yd4.8: the RDP questions, the panel row and the desktop view (free)
  if start_xrdp; then
    RDP_PASSWORD=test-only-fake-password          # visibly fake, from tests/xrdp/Dockerfile
    export PARTNERIT_SELFTEST_RDP_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_RDP_PORT=$XRDP_PORT PARTNERIT_SELFTEST_RDP_PASSWORD=$RDP_PASSWORD
    run_case rdp en_US.UTF-8 hidden_shots_driver
    unset PARTNERIT_SELFTEST_RDP_TARGET PARTNERIT_SELFTEST_RDP_PORT PARTNERIT_SELFTEST_RDP_PASSWORD
    check_rdp_case "$RDP_PASSWORD"
    check_hidden_shots rdp
    docker stop -t 1 "$XRDP" >/dev/null 2>&1 && XRDP_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want rdp-powershell; then                    # job-w4xb: an agent's new command in the open PowerShell view (free, win11)
  if [ -z "${PARTNERIT_E2E_WIN_HOST:-}" ]; then
    echo "# case rdp-powershell skipped: PARTNERIT_E2E_WIN_HOST does not name the Windows test VM"
  else
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-powershell"
    mkdir -p "$PARTNERIT_SELFTEST_DIR"
    PARTNERIT_WORK_MODE=standalone PARTNERIT_SELFTEST_SCRIPT="$APP/tests/window/rdp-powershell.js" \
      PARTNERIT_SELFTEST_RDP_TARGET="${PARTNERIT_E2E_WIN_USER:-User}@$PARTNERIT_E2E_WIN_HOST" PARTNERIT_SELFTEST_RDP_PORT=3389 \
      PARTNERIT_SELFTEST_RDP_PASSWORD="${PARTNERIT_E2E_WIN_PASSWORD:-testtest}" run_case rdp-powershell en_US.UTF-8
    if [ "$(grep -c '"event":"rdp-powershell"' "$PARTNERIT_SELFTEST_DIR/events.jsonl" 2>/dev/null)" -ge 2 ] 2>/dev/null; then pass "rdp-powershell: the core told the page of the new commands"
    else fail "rdp-powershell: the page got no rdp-powershell events"; fi
    if grep '"event":"rdp-powershell"' "$PARTNERIT_SELFTEST_DIR/events.jsonl" 2>/dev/null | grep -q 'live-'; then fail "rdp-powershell: an event carried a command's text"
    else pass "rdp-powershell: no event carried a command's text"; fi
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
  fi
fi
if want vnc; then                               # job-rrg.2: the VNC question, the panel rows and the desktop view (free)
  if start_vnc; then
    VNC_PASSWORD=test-only-fake-vnc-pw            # visibly fake, from tests/vnc/Dockerfile
    VNCSSH_PASSWORD=test-only-fake-ssh-pw         # visibly fake, from tests/vnc-ssh/Dockerfile
    # The window has no VNC target of its own yet: the SSH target carries both (ui/src/selftest-vnc.ts says how).
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$VNC_PORT
    export PARTNERIT_SELFTEST_SSH_PASSWORD="$VNC_PASSWORD $VNCSSH_PASSWORD $VNCSSH_PORT"
    run_case vnc en_US.UTF-8 hidden_shots_driver
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
    check_vnc_case "$VNC_PASSWORD" "$VNCSSH_PASSWORD"
    check_hidden_shots vnc
    docker stop -t 1 "$VNC" >/dev/null 2>&1 && VNC_PORT=""
    docker stop -t 1 "$VNCSSH" >/dev/null 2>&1 && VNCSSH_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want web; then                               # job-1sj.5: the new-site question, the web row, the page, the password (free)
  if start_web_pages; then
    # The window has one web target: it carries both addresses, HTTP first (ui/src/selftest-web.ts says how).
    export PARTNERIT_SELFTEST_WEB_URL="http://127.0.0.1:$WEBPAGES_PORT https://127.0.0.1:$WEBPAGES_TLS_PORT"
    run_case web en_US.UTF-8 hidden_shots_driver
    unset PARTNERIT_SELFTEST_WEB_URL
    check_web_case FAKE-password-123              # visibly fake, from tests/web/server.py
    check_hidden_shots web
    docker stop -t 1 "$WEBPAGES" >/dev/null 2>&1 && WEBPAGES_PORT="" WEBPAGES_TLS_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want direct; then                            # job-w646: the person's direct connections, four containers at once (free)
  if start_sshd && start_xrdp && start_vnc && start_web_pages; then
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-direct"      # a registry of its own: the container's host must be new to it
    mkdir -p "$PARTNERIT_SELFTEST_DIR"
    reseed
    SSH_PASSWORD=fake-ssh-password-0001; RDP_PASSWORD=test-only-fake-password; VNC_PASSWORD=test-only-fake-vnc-pw   # visibly fake, from the images
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    export PARTNERIT_SELFTEST_RDP_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_RDP_PORT=$XRDP_PORT PARTNERIT_SELFTEST_RDP_PASSWORD=$RDP_PASSWORD
    export PARTNERIT_SELFTEST_VNC_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_VNC_PORT=$VNC_PORT PARTNERIT_SELFTEST_VNC_PASSWORD=$VNC_PASSWORD
    export PARTNERIT_SELFTEST_WEB_URL="http://127.0.0.1:$WEBPAGES_PORT https://127.0.0.1:$WEBPAGES_TLS_PORT"
    run_case direct en_US.UTF-8
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD PARTNERIT_SELFTEST_RDP_TARGET PARTNERIT_SELFTEST_RDP_PORT PARTNERIT_SELFTEST_RDP_PASSWORD
    unset PARTNERIT_SELFTEST_VNC_TARGET PARTNERIT_SELFTEST_VNC_PORT PARTNERIT_SELFTEST_VNC_PASSWORD PARTNERIT_SELFTEST_WEB_URL
    check_direct_case "$SSH_PASSWORD" "$RDP_PASSWORD" "$VNC_PASSWORD"
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
    docker stop -t 1 "$SSHD" >/dev/null 2>&1 && SSHD_PORT=""
    docker stop -t 1 "$XRDP" >/dev/null 2>&1 && XRDP_PORT=""
    docker stop -t 1 "$VNC" >/dev/null 2>&1 && VNC_PORT=""
    docker stop -t 1 "$VNCSSH" >/dev/null 2>&1 && VNCSSH_PORT=""
    docker stop -t 1 "$WEBPAGES" >/dev/null 2>&1 && WEBPAGES_PORT="" WEBPAGES_TLS_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want workspaces; then                        # job-xg9w: workspaces and an agent that works in one (free)
  if start_sshd; then
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-workspaces"  # a registry of its own: no workspace and no host is known to it
    wd="$WORK/workspaces-agent-work"; mkdir -p "$PARTNERIT_SELFTEST_DIR" "$wd/a"
    reseed
    SSH_PASSWORD=fake-ssh-password-0001                   # visibly fake, from tests/sshd/Dockerfile
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" \
      run_case workspaces en_US.UTF-8 workspaces_driver
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
    check_workspaces_case "$SSHD_PORT" "$SSH_PASSWORD"
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
    docker stop -t 1 "$SSHD" >/dev/null 2>&1 && SSHD_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want workspace-protocols; then               # job-8k2v: the question before RDP, VNC and web (free)
  if start_xrdp && start_vnc && start_web_pages && start_counter; then
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-protocols"   # a registry of its own
    wd="$WORK/protocols-agent-work"; mkdir -p "$PARTNERIT_SELFTEST_DIR" "$wd/a"
    reseed
    RDP_PASSWORD=test-only-fake-password; VNC_PASSWORD=test-only-fake-vnc-pw   # visibly fake, from the images
    PARTNERIT_SELFTEST_RDP_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_RDP_PORT=${COUNT_PORT[rdp]} PARTNERIT_SELFTEST_RDP_PASSWORD=$RDP_PASSWORD \
      PARTNERIT_SELFTEST_VNC_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_VNC_PORT=${COUNT_PORT[vnc]} PARTNERIT_SELFTEST_VNC_PASSWORD=$VNC_PASSWORD \
      PARTNERIT_SELFTEST_WEB_URL="http://127.0.0.1:${COUNT_PORT[web]} https://127.0.0.1:$WEBPAGES_TLS_PORT" \
      PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" \
      run_case workspace-protocols en_US.UTF-8
    check_protocols_case
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
    kill "$COUNTER" 2>/dev/null; COUNTER=""
    docker stop -t 1 "$XRDP" "$VNC" "$VNCSSH" "$WEBPAGES" >/dev/null 2>&1; XRDP_PORT="" VNC_PORT="" VNCSSH_PORT="" WEBPAGES_PORT="" WEBPAGES_TLS_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want workspaces-shared; then                 # job-8k2v: one tree in two windows, each with its core and its person (free)
  PEER=bob@example.invalid
  if start_sshd && helper ensure-user "$PEER" operator >/dev/null; then
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR MAIN_TUNING=$PARTNERIT_SELFTEST_TUNING
    SSH_PASSWORD=fake-ssh-password-0001                   # visibly fake, from tests/sshd/Dockerfile
    export PARTNERIT_SELFTEST_TUNING="$PARTNERIT_SELFTEST_TUNING,refresh=3"
    PEER_DIR="$WORK/app-peer"; wd="$WORK/shared-agent-work"; mkdir -p "$PEER_DIR" "$WORK/app-shared" "$wd/a"
    export PARTNERIT_SELFTEST_DIR=$PEER_DIR PARTNERIT_SELFTEST_EMAIL=$PEER PARTNERIT_SELFTEST_TOTP_FILE="$WORK/$PEER.totp"
    reseed
    export PARTNERIT_SELFTEST_DIR="$WORK/app-shared" PARTNERIT_SELFTEST_EMAIL=$EMAIL PARTNERIT_SELFTEST_TOTP_FILE="$WORK/$EMAIL.totp"
    reseed
    export PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=$SSH_PASSWORD
    PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" \
      run_case workspaces-shared en_US.UTF-8 shared_driver
    unset PARTNERIT_SELFTEST_SSH_TARGET PARTNERIT_SELFTEST_SSH_PORT PARTNERIT_SELFTEST_SSH_PASSWORD
    check_shared_case
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR PARTNERIT_SELFTEST_TUNING=$MAIN_TUNING
    docker stop -t 1 "$SSHD" >/dev/null 2>&1 && SSHD_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want workspace-paid && [[ " $CLIS " == *" claude "* ]]; then   # job-8k2v: a real Claude Code in a workspace (paid, outputs reused)
  st="$OUT/workspace-paid"
  if ! needs workspace-paid; then
    echo "# workspace-paid: reusing saved outputs ($st)"
    node "$APP/tests/window/report.mjs" workspace-paid "$st/run.json" "$(cat "$st/run.code")" || FAILS=$((FAILS+1))
  elif start_sshd; then
    fresh_state "$st"
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-ws-paid"     # a registry of its own
    wd="$WORK/ws-paid-agent-work"; mkdir -p "$PARTNERIT_SELFTEST_DIR" "$wd"
    reseed
    PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=fake-ssh-password-0001 \
      PARTNERIT_SELFTEST_AGENT_CLI=claude PARTNERIT_SELFTEST_AGENT_MODEL=haiku PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case workspace-paid en_US.UTF-8
    echo "$(date -Is) claude workspace" >>"$OUT/paid-runs.log"
    cp "$WORK/workspace-paid.json" "$st/run.json"; cp "$WORK/workspace-paid.err" "$st/run.err"; echo "$RUN_CODE" >"$st/run.code"
    cp "$(audit_file)" "$st/audit.jsonl"
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
    docker stop -t 1 "$SSHD" >/dev/null 2>&1 && SSHD_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
  if [ -e "$st/audit.jsonl" ] && python3 "$APP/tests/window/workspace_assert.py" paid "$st/audit.jsonl"; then pass "workspace-paid: Claude Code saw its own system and not the other one, and connected outside once, after the person's answer"
  else fail "workspace-paid: the audit log is not as expected"; fi
fi
if want machines; then                          # job-vm1m, job-fo46, job-jqvx: one host key on two machines, an agent's programs (free)
  if start_sshd && docker run --rm -d --name "$TWIN" --hostname partnerit-e2e-twin -p 127.0.0.1::22 partnerit-test-sshd:local >/dev/null; then
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-machines"    # a registry of its own: no machine is known to it
    wd="$WORK/machines-agent-work"; mkdir -p "$PARTNERIT_SELFTEST_DIR" "$wd"
    printf 'import tkinter\nw = tkinter.Tk()\nw.title("partnerit")\nw.geometry("300x200")\nw.mainloop()\n' >"$wd/window.py"
    twin_port=$(docker port "$TWIN" 22/tcp | sed -n 's/^127\.0\.0\.1://p' | head -1)
    reseed
    PARTNERIT_SELFTEST_SSH_TARGET=tester@127.0.0.1 PARTNERIT_SELFTEST_SSH_PORT=$SSHD_PORT PARTNERIT_SELFTEST_SSH_PASSWORD=fake-ssh-password-0001 \
      PARTNERIT_SELFTEST_VNC_TARGET=twin PARTNERIT_SELFTEST_VNC_PORT=$twin_port PARTNERIT_SELFTEST_VNC_PASSWORD=none \
      PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case machines en_US.UTF-8
    if pgrep -f -- "$wd/window.py" >/dev/null; then fail "machines: a program of the agent is left"; else pass "machines: no program of the agent is left"; fi
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
    docker stop -t 1 "$SSHD" "$TWIN" >/dev/null 2>&1; SSHD_PORT=""
  else
    FAILS=$((FAILS+1))
  fi
fi
if want issues; then                            # job-37e2: the view Issues and "Give to an agent" (free, no container)
  MAIN_DIR=$PARTNERIT_SELFTEST_DIR
  export PARTNERIT_SELFTEST_DIR="$WORK/app-issues"        # a registry of its own: no issue is known to it
  wd="$WORK/issues-agent-work"; mkdir -p "$PARTNERIT_SELFTEST_DIR" "$wd/a"
  reseed
  PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" \
    run_case issues en_US.UTF-8
  check_issues_case
  export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
fi
if want cluster; then                           # job-iwj4.7: the Kubernetes screens against a real API server (free)
  if start_k3s; then
    MAIN_DIR=$PARTNERIT_SELFTEST_DIR
    export PARTNERIT_SELFTEST_DIR="$WORK/app-cluster"     # a registry of its own: no cluster is known to it
    wd="$WORK/cluster-agent-work"; mkdir -p "$PARTNERIT_SELFTEST_DIR" "$wd/cluster"
    reseed
    # The core's HOME holds the kubeconfig (the core reads it only then, partnerit-core/src/main.rs `kube_setup`); its search path has
    # the stand-in agent and the wrapper `kubectl` first.
    PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$K3S_DIR/bin:$PATH" PARTNERIT_SELFTEST_CORE_HOME="$K3S_DIR/home" PARTNERIT_SELFTEST_GUARD_S=4 \
      PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case cluster en_US.UTF-8 cluster_driver
    check_cluster_case
    export PARTNERIT_SELFTEST_DIR=$MAIN_DIR
    docker rm -fv "$K3S" "$K3S_B" >/dev/null 2>&1
  else
    FAILS=$((FAILS+1))
  fi
fi
if want display-window; then                    # job-4lj.58: the separate windows of display sessions (free, no container)
  xvnc_before=$(pgrep -u "$(id -u)" -x Xvnc | sort)
  run_case display-window en_US.UTF-8
  # The core's display server of the run (an Xvnc started during it; the nested display's Xvnc is older) must be gone.
  xvnc_left=$(comm -13 <(printf '%s\n' "$xvnc_before") <(pgrep -u "$(id -u)" -x Xvnc | sort) | tr '\n' ' ')
  if [ -n "${xvnc_left// /}" ]; then fail "display-window: an Xvnc started during the run is left (pid $xvnc_left)"
  else pass "display-window: no Xvnc started during the run is left"; fi
fi
if want entra; then                             # job-eblc: the Microsoft sign-in view (free, no container)
  run_case entra en_US.UTF-8
  if grep -qs -e 'FAKE-ENTRA' "$PARTNERIT_SELFTEST_DIR/window.log" "$PARTNERIT_SELFTEST_DIR/events.jsonl"; then fail "entra: a token or a code is in the window's log or events"
  else pass "entra: no token and no code in the window's log or events"; fi
fi
run_case revoke en_US.UTF-8 revoke_when_ready   # 4: revocation on the server while a terminal is open
if want revoke && want agent-revoke; then RUN_FORCED=1 run_case seed en_US.UTF-8   # the revocation ended the stored login
else run_case seed en_US.UTF-8; fi
if want agent-revoke; then                      # job-8vg.49: the server revokes the login while a launch runs (the end-all route of the gate)
  wd="$WORK/agent-revoke-work"; mkdir -p "$wd/guarded"
  PARTNERIT_SELFTEST_CORE_PATH="$APP/tests/window/stand-in:$PATH" PARTNERIT_SELFTEST_GUARD_S=4 PARTNERIT_SELFTEST_AGENT_WORKDIR="$wd" run_case agent-revoke en_US.UTF-8 revoke_when_ready
  if pgrep -f -- "$APP/tests/window/stand-in/claude" >/dev/null; then fail "agent-revoke: a stand-in process is left"; else pass "agent-revoke: no stand-in process is left"; fi
  RUN_FORCED=1 run_case seed en_US.UTF-8          # the revocation ended the stored login
fi
if want offline; then
  fixture_stop_server || FAILS=$((FAILS+1))
  run_case offline en_US.UTF-8                    # 5: server stopped, valid ticket: works offline
  fixture_start_server || { echo "FAIL: the server did not start again"; exit 1; }
fi
if want expired; then
  helper ttl 60 >/dev/null || { echo "FAIL: could not set the ticket lifetime"; exit 1; }
  # The case's own preparation: run also when PARTNERIT_E2E_ONLY names the case (without it the window would start with
  # the stored login's ticket of 300 s, which has not run out).
  RUN_FORCED=1 run_case leave en_US.UTF-8         # logout from a stored login (a clean start for the next case)
  RUN_FORCED=1 run_case seed en_US.UTF-8          # a ticket of 60 s
  fixture_stop_server || FAILS=$((FAILS+1))
  echo "# waiting for the 60 s ticket to run out"
  fg_run sleep 66
  run_case expired en_US.UTF-8                    # 5: server stopped, ticket past its term: the workspace, new work paused
fi
# job-8vg.40: the end of the offline grace. A ticket of 60 s, a window that starts with it and no server, and a grace of 4 s
# (tuning grace= of the core's login timers): when the ticket has run out new work is paused, and after the grace the login screen is shown.
if want login-grace; then
  curl -s "$E2E_BASE_URL/api/health" 2>/dev/null | grep -q '"status":"ok"' || fixture_start_server || { echo "FAIL: the server did not start again"; exit 1; }
  helper ttl 60 >/dev/null || { echo "FAIL: could not set the ticket lifetime"; exit 1; }
  RUN_FORCED=1 run_case leave en_US.UTF-8
  RUN_FORCED=1 run_case seed en_US.UTF-8          # a ticket of 60 s
  fixture_stop_server || FAILS=$((FAILS+1))
  PARTNERIT_SELFTEST_TUNING="$PARTNERIT_SELFTEST_TUNING,grace=4" run_case login-grace en_US.UTF-8
  fixture_start_server || { echo "FAIL: the server did not start again"; exit 1; }
fi

if grep -q . "$WORK/browser.log" 2>/dev/null; then echo "# the scripted browser was used $(wc -l <"$WORK/browser.log") times"; fi
echo "# paid agent runs recorded so far: $(cat "$OUT/paid-runs.log" 2>/dev/null | wc -l) ($OUT/paid-runs.log)"
echo "# $FAILS case(s) with failures"
[ $FAILS -ne 0 ] && { echo "--- last lines of the server log"; tail -10 "$FIXTURE_TMP/server.log"; }
exit $((FAILS>0))
