#!/usr/bin/env bash
# Runs a command with a memory cap, so that a runaway build, test or benchmark is killed alone.
#
# Why: on a workstation where all terminals share one systemd unit, exhausting RAM and swap makes systemd-oomd kill
# the whole unit, which ends every terminal and every agent session in it (this happened on 2026-12-06).
# With the cap, the kernel kills only the processes of this command; the wrapper then exits with code 137. The scope has
# OOMPolicy=kill, so every process of the command dies of SIGKILL at once: with the default policy (stop) systemd sent
# SIGTERM to the survivors and a parent that was not the one the kernel picked ended with 143 instead (job-u3k).
#
# Usage: scripts/run-limited.sh [-m <limit>] [--heavy] [--] <command> [arguments...]
#   -m <limit>   memory cap as systemd understands it (default 4G); swap is not available to the command.
#   --heavy      a heavy build (the Tauri application, Nuxt): heavy builds run one after another on this workstation
#                (owner's decision, 2026-12-08). The command first waits for a lock shared by every checkout and
#                worktree; the lock is released when the command itself ends. A cap above the default implies --heavy.
#                Nested runs do not wait for themselves: a heavy command that runs this wrapper again with --heavy
#                (for example `run-limited.sh --heavy bash partnerit-server/tests/e2e.sh`, whose own Nuxt build is
#                heavy) finds the lock held by its outer wrapper (PARTNERIT_HEAVY_LOCK_HELD, which names the holding
#                process; it counts only for a process that runs under that holder) and goes on.
# Without a systemd user manager (macOS, Windows, some containers) the command runs without a cap, with a warning.
set -u
default_limit=4G
limit="${PARTNERIT_MEMORY_LIMIT:-$default_limit}"
heavy=0
while [ $# -gt 0 ]; do
  case "$1" in
    -m) [ $# -ge 2 ] || { echo "run-limited: -m needs a value" >&2; exit 2; }; limit="$2"; shift 2 ;;
    --heavy) heavy=1; shift ;;
    --) shift; break ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "run-limited: no command given" >&2; exit 2; }

# Bytes of a size as systemd writes it (K, M, G, T; base 1024); 0 when it is not understood.
to_bytes() {
  local n="${1%[KkMmGgTt]}"
  local unit="${1#"$n"}"
  case "$n" in ''|*[!0-9]*) echo 0; return ;; esac
  case "$unit" in
    '') echo "$n" ;;
    K|k) echo $((n * 1024)) ;;
    M|m) echo $((n * 1024 * 1024)) ;;
    G|g) echo $((n * 1024 * 1024 * 1024)) ;;
    T|t) echo $((n * 1024 * 1024 * 1024 * 1024)) ;;
  esac
}
[ "$(to_bytes "$limit")" -gt "$(to_bytes "$default_limit")" ] && heavy=1

# The heavy-build lock. `flock -o` keeps the lock in the flock process and closes it for the command, so a process the
# command leaves behind (a server, a daemon) cannot hold the lock after the command has ended.
#
# Nesting: the wrapper that takes the lock tells its command which lock it holds and which process holds it
# (PARTNERIT_HEAVY_LOCK_HELD=<pid>:<lock>; the wrapper's own pid, which the `exec` below hands to flock). An inner
# --heavy run of that command would otherwise wait for its own outer run for ever (seen 2026-12-11 with e2e.sh, whose
# Nuxt build is heavy). The inner run goes on without the lock only when the lock is busy and the named holder is one
# of its own ancestors. A process left behind after its outer run ended still carries the variable, but it has been
# reparented away from that holder, so it waits for the lock like any other run: the variable alone, or the lock held
# by an unrelated heavy build, is not enough (job-osn).
holder_is_ancestor() {
  local want="$1" p="$$" next stat n=0
  case "$want" in ''|*[!0-9]*) return 1 ;; esac
  while [ "$p" -gt 1 ] && [ "$n" -lt 64 ]; do
    [ "$p" = "$want" ] && return 0
    if [ -r "/proc/$p/stat" ]; then
      read -r stat < "/proc/$p/stat" || return 1
      stat="${stat##*) }"   # the fields after the command name, which may itself hold spaces and parentheses
      set -- $stat
      next="$2"
    else
      next=$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')
    fi
    case "$next" in ''|*[!0-9]*) return 1 ;; esac
    p="$next"; n=$((n + 1))
  done
  return 1
}
pre=()
if [ "$heavy" = 1 ]; then
  if command -v flock >/dev/null 2>&1; then
    lock="${PARTNERIT_HEAVY_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/partnerit-heavy-build.lock}"
    held="${PARTNERIT_HEAVY_LOCK_HELD:-}"
    if [ "${held#*:}" = "$lock" ] && holder_is_ancestor "${held%%:*}" && ! flock -n "$lock" true 2>/dev/null; then
      : # an outer run of this wrapper holds the lock for this command
    else
      flock -n "$lock" true 2>/dev/null || echo "run-limited: another heavy build is running; waiting for it to finish" >&2
      pre=(flock -o "$lock")
      export PARTNERIT_HEAVY_LOCK_HELD="$$:$lock"
    fi
  else
    echo "run-limited: no flock here; heavy builds are not kept apart" >&2
  fi
fi

if command -v systemd-run >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  # An explicit unit name: the default name is derived from the process id, and a scope of an earlier process with
  # the same id that systemd has not collected yet makes the start fail ("was already loaded", seen 2026-12-06).
  unit="partnerit-limited-$$-$(date +%s%N)-$RANDOM"
  # OOMPolicy on a scope needs systemd 253; older ones (Ubuntu 22.04's 249 on the arm64 release runner) refuse the
  # whole command with "Unknown assignment", so there the cap stays and the policy is left at its default.
  oom=(-p OOMPolicy=kill)
  version=$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2+0}')
  [ "$version" -ge 253 ] 2>/dev/null || oom=()
  # The arguments reach the command as they are: systemd 254 and later would replace ${NAME} in them (job-toa8).
  literal=(--expand-environment=no)
  [ "$version" -ge 254 ] 2>/dev/null || literal=()
  exec ${pre[@]+"${pre[@]}"} systemd-run --user --scope --quiet --collect --unit "$unit" -p MemoryMax="$limit" -p MemorySwapMax=0 ${oom[@]+"${oom[@]}"} ${literal[@]+"${literal[@]}"} -- "$@"
fi
echo "run-limited: no systemd user manager here; running without a memory cap" >&2
exec ${pre[@]+"${pre[@]}"} "$@"
