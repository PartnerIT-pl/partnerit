# Signal handling shared by the end-to-end scripts (job-4lj.130). Source it, define `cleanup` (it must tolerate being
# called at any point after `signals_install`, so give the variables it reads a default first), and call
# `signals_install cleanup` before the first long step. The pattern is the one of tests/e2e-jumphost.sh.
#
# A trap runs only between two commands: a signal that arrives while a child runs in the foreground waits for the child
# to finish (a docker build or a cargo build takes minutes). So the long steps go through `fg_run`, which runs the
# command in the background and waits for it with `wait`, which a trapped signal interrupts at once.
#
# On SIGINT, SIGTERM or SIGHUP the handler stops the script's children (and their descendants), runs the cleanup once
# and exits with 128 plus the signal number (130, 143, 129). On a normal exit the EXIT trap runs the cleanup once; it
# does not touch children then, as before.

kill_tree() { # kill_tree <pid>: the process and all its descendants
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
  kill -TERM "$1" 2>/dev/null
  return 0
}

fg_run() { # fg_run <command…>: the command runs in the background and the script waits for it, so a signal acts at once
  "$@" &
  wait $!
}

in_dir() { cd "$1" && shift && "$@"; }   # in_dir <directory> <command…>: for fg_run, whose background copy keeps its own directory

# The person's own core on this computer is never part of a test (job-52v5): a window under test that found it once paired
# its key with it. The windows and cores of the tests have directories of their own; this only notices when one does not.
# The hash of the core's list of windows is taken when the script starts and compared at its end. Nothing else is read.
OWN_CORE_WINDOWS="$HOME/.local/share/partnerit-core/authorized_windows"
_own_core_hash() { sha256sum "$OWN_CORE_WINDOWS" 2>/dev/null | cut -d' ' -f1; }
OWN_CORE_HASH=
_own_core_unchanged() {
  [ "$(_own_core_hash)" = "$OWN_CORE_HASH" ] && return 0
  echo "FAIL the list of windows of your own PartnerIT core changed during this test: $OWN_CORE_WINDOWS" >&2
  echo "     (unless you connected or removed a window yourself meanwhile, a window under test reached your core)" >&2
  return 1
}

SIGNALS_CLEANED=0
SIGNALS_CLEANUP=true
_signals_cleanup() { # runs the script's cleanup once: the signal handler runs it, and the EXIT trap after it must not run it again
  [ "$SIGNALS_CLEANED" = 1 ] && return 0
  SIGNALS_CLEANED=1
  trap '' INT TERM HUP
  "$SIGNALS_CLEANUP"
  _own_core_unchanged || exit 1
}
_signals_stop_children() {
  local c
  for c in $(pgrep -P $$ 2>/dev/null); do kill_tree "$c"; done
  return 0
}
signals_install() { # signals_install <cleanup function>
  SIGNALS_CLEANUP="$1"
  OWN_CORE_HASH=$(_own_core_hash)
  trap _signals_cleanup EXIT
  trap '_signals_stop_children; _signals_cleanup; exit 130' INT
  trap '_signals_stop_children; _signals_cleanup; exit 143' TERM
  trap '_signals_stop_children; _signals_cleanup; exit 129' HUP
}
