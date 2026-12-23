#!/bin/sh
# Installed as /usr/lib/partnerit-core/restart-cores. The package's upgrade scriptlets (rpm %post, deb postinst, Arch
# post_upgrade) run it without arguments once the new program is in place; nothing else runs it so.
#
# Why (owner's decision, 2026-12-15, version_mismatch after an upgrade): an account's core is one long-lived
# `partnerit-core serve` holding the account's core.lock, and every link attaches to the running one. After
# `dnf upgrade partnerit-core` the old program kept running until somebody stopped it by hand. The upgrade therefore
# ends the running cores, which ends their terminals and agents, and the next link starts the new version.
#
# Not in the middle of the transaction (job-0ryh, 2026-12-23): the package manager often runs in a terminal of the very
# core it upgrades, and a core ends every program it started. Restarted from the scriptlet, the core killed its own
# package manager: pacman.log ended with "transaction interrupted" and the later hooks never ran. So the script has two
# halves:
#
# 1. In the scriptlet (no arguments): when a running core has the replaced program, it finds the process to wait for,
#    starts the second half outside the transaction and outside every core, prints one line and returns at once. It
#    never fails and never holds the transaction up.
#    - The process to wait for: from the package manager (the parent of the scriptlet's shell) up through the package
#      managers and helpers above it (apt-get over dpkg, yay over pacman), sudo and its like, and, in a terminal, the
#      rest of the job the person started (a script that runs more steps after pacman). Never up to a core, to the
#      window or to the person's shell. It is remembered by its pid and its start time, so a reused pid is not waited for.
#    - The second half: a transient systemd unit of the system manager when systemd runs (its own control group, so
#      neither the end of the terminal nor a restart of a core's unit reaches it); else a detached process in a session of
#      its own. It holds none of the scriptlet's streams, which package managers read to their end.
# 2. The wait (`--after ...`): until that process has ended and no package manager works (for two looks in a row, so that
#    `apt-get update && apt-get install` typed as one line is not cut in the middle), and then the restart:
#    - the front listener and the active partnerit-core@<account>.service units whose program was replaced are
#      restarted by systemd. `systemctl try-restart` does nothing for a unit that is not running, so a unit that is
#      stopped or failed stays so;
#    - a core started outside systemd (by a window's link or by `partnerit-core start`) is a `partnerit-core serve`
#      process whose program file was replaced (/proc/<pid>/exe ends in " (deleted)"). It is sent SIGTERM, which is what
#      `partnerit-core stop` sends: the core ends the programs it started and exits. It is not started again; the next
#      link starts the new version. Only processes whose program was the packaged /usr/bin/partnerit-core are touched, so
#      a core of another installation (a test core, a user's own build) is left alone.
#    Each core is marked before it is stopped (MARKS), so that it can tell its windows that this is the upgrade's restart.
#    A core that runs the new program already is left alone, so a second upgrade during the wait only adds a second wait:
#    each waits for every package manager, one restarts at a time, and the later one finds nothing left to do.
#    - Package managers that stay after their transaction (packagekitd, dnf5daemon-server, aptitude, synaptic) are waited
#      for until they hold no lock of the package database, not until they end.
#    - The limit is LIMIT seconds. After it, a core under which a package manager still works keeps running, with the old
#      program: ending it would be the defect above. Every other core is restarted. The line in the journal names the
#      cores left; `partnerit-core stop`, or `systemctl restart` for a unit, brings them to the new version later.
PROGRAM=/usr/bin/partnerit-core
SELF=/usr/lib/partnerit-core/restart-cores
RUN=/run/partnerit-core-restart
# A file per core this script stops, named after its pid: the core then tells its windows that it restarts, and they
# link it again by themselves (src/upgrade.rs). A stop a person asks for has none.
MARKS=/run/partnerit-core-upgrade
STOP_WAIT=60
LIMIT=7200
POLL=2

# Package managers and their helpers, by the name the kernel keeps (at most 15 characters).
is_manager() {
    case "$1" in
    pacman | yay | paru | pamac | pikaur | aura | trizen | dnf | dnf-3 | dnf4 | dnf5 | yum | microdnf | dnf-automatic | rpm | rpm-ostree | zypper | apt | apt-get | dpkg | nala | unattended-upgr) return 0 ;;
    esac
    is_resident "$1"
}
# The ones that may stay when the transaction is over.
is_resident() {
    case "$1" in
    packagekitd | dnf5daemon-serv | pamac-daemon | aptd | aptitude | synaptic | dselect) return 0 ;;
    esac
    return 1
}
# Programs that run another program as root, in a session or process group of its own.
is_elevator() {
    case "$1" in
    sudo | sudo-rs | doas | su | run0 | pkexec) return 0 ;;
    esac
    return 1
}

# Reads /proc/<pid>/stat into p_comm, p_state, p_ppid, p_pgrp, p_tty and p_start; fails when the process is gone or a zombie.
look() {
    p_line=
    { read -r p_line <"/proc/$1/stat"; } 2>/dev/null || [ -n "$p_line" ] || return 1
    p_comm=${p_line#*\(}
    p_comm=${p_comm%\)*}
    # shellcheck disable=SC2086 # the fields after the name are single words
    set -- ${p_line##*\) }
    [ $# -ge 20 ] || return 1
    p_state=$1 p_ppid=$2 p_pgrp=$3 p_tty=$5
    shift 19
    p_start=$1
    [ "$p_state" != Z ] && [ "$p_state" != X ]
}
alive() { look "$1" && [ "$p_start" = "$2" ]; } # <pid> <start time>
is_core() { # <pid> <name>
    case "$(readlink "/proc/$1/exe" 2>/dev/null)" in
    "$PROGRAM" | "$PROGRAM (deleted)") return 0 ;;
    '') [ "$2" = partnerit-core ] ;;
    *) return 1 ;;
    esac
}
replaced() { [ "$(readlink "/proc/$1/exe" 2>/dev/null)" = "$PROGRAM (deleted)" ]; } # <pid>
uptime_s() { read -r up_s _ </proc/uptime && echo "${up_s%%.*}"; }

have_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }
# The running units of the package whose program was replaced: "<unit> <main pid>" lines.
old_units() {
    have_systemd || return 0
    for unit in partnerit-core-front.service $(systemctl list-units --plain --no-legend --no-pager --state=active --type=service 'partnerit-core@*.service' 2>/dev/null | awk '{print $1}'); do
        systemctl is-active --quiet "$unit" 2>/dev/null || continue
        main=$(systemctl show -p MainPID "$unit" 2>/dev/null)
        main=${main#MainPID=}
        replaced "$main" && echo "$unit $main"
    done
}
unit_name() { # <unit>: as the lines for people name it
    case "$1" in
    partnerit-core-front.service) echo "the front listener" ;;
    *) n=${1#partnerit-core@} && echo "${n%.service}" ;;
    esac
}
# The pids of the running `partnerit-core serve` processes whose program was replaced (those of units included).
old_cores() {
    for dir in /proc/[0-9]*; do
        pid=${dir#/proc/}
        replaced "$pid" || continue
        # The arguments are NUL-separated; `serve` is the first one after the program.
        [ "$(tr '\0' '\n' <"$dir/cmdline" 2>/dev/null | sed -n 2p)" = serve ] && echo "$pid"
    done
}
# Every core and front listener with the replaced program, for a line people read.
names() {
    list=""
    units=$(old_units)
    while read -r unit _; do
        [ -z "$unit" ] || list="${list:+$list, }$(unit_name "$unit")"
    done <<EOF
$units
EOF
    for pid in $(old_cores); do
        case "$units " in *" $pid"[!0-9]*) continue ;; esac
        list="${list:+$list, }$(stat -c %U "/proc/$pid" 2>/dev/null || echo "pid $pid")"
    done
    echo "$list"
}

# ---------------------------------------------------------------- the scriptlet's half

# Sets target, target_start and target_kind (`process`, or `resident`) to what the restart waits for.
find_target() {
    target='' target_start='' target_kind=process
    look "$PPID" || return 0
    cur=$p_ppid # the package manager: the parent of the scriptlet's shell
    look "$cur" || return 0
    while :; do
        target=$cur target_start=$p_start
        is_resident "$p_comm" && target_kind=resident
        group=$p_pgrp tty=$p_tty parent=$p_ppid
        [ "$parent" -gt 1 ] && look "$parent" || return 0
        # The window runs pkexec in its own process group; it ends only after the update.
        [ "$p_comm" != partnerit-app ] && ! is_core "$parent" "$p_comm" || return 0
        is_manager "$p_comm" || is_elevator "$p_comm" || { [ "$tty" != 0 ] && [ "$p_pgrp" = "$group" ]; } || return 0
        cur=$parent
    done
}

schedule() {
    who=$(names)
    [ -n "$who" ] || return 0
    find_target
    set -- --after "${target:-0}" "${target_start:-0}" "$target_kind"
    started=
    if have_systemd && command -v systemd-run >/dev/null 2>&1; then
        # Through /bin/sh: under SELinux a unit's program must be one of a type systemd may start.
        systemd-run --quiet --collect --no-block --unit="partnerit-core-restart-$$" --description="Restart the PartnerIT cores after the package upgrade" \
            /bin/sh "$SELF" "$@" </dev/null >/dev/null 2>&1 && started=1
    fi
    if [ -z "$started" ]; then
        detach=
        command -v setsid >/dev/null 2>&1 && detach=setsid
        # In the background and in a session of its own: a closed terminal hangs nothing up. The scriptlet's other
        # descriptors are closed as well (dpkg and debconf pass some).
        (trap '' HUP && cd / && exec $detach /bin/sh "$SELF" "$@") </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
    fi
    echo "partnerit-core: upgraded; the running cores ($who) restart by themselves once this package operation has ended, which ends their terminals and agents"
}

# ---------------------------------------------------------------- the wait

# Whether a process holds the lock file <path> of a package database (the lock is the kernel's, not the file's existence).
locked() {
    ino=$(stat -c %i "$1" 2>/dev/null) || return 1
    while read -r _ type _ mode holder id _; do
        [ "$type" != "->" ] && [ "$mode" = WRITE ] && [ "${id##*:}" = "$ino" ] || continue
        # Inode numbers repeat between file systems: the holder must have this file open.
        for fd in "/proc/$holder/fd"/*; do
            [ "$(readlink "$fd" 2>/dev/null)" -ef "$1" ] && return 0
        done
    done </proc/locks
    return 1
}
# The pids of the package managers that work now.
managers() {
    for dir in /proc/[0-9]*; do
        look "${dir#/proc/}" || continue
        # Ubuntu keeps an unattended-upgrade process waiting for the shutdown; a working one holds the lock below.
        [ "$p_comm" != unattended-upgr ] && is_manager "$p_comm" && ! is_resident "$p_comm" && echo "${dir#/proc/}"
    done
}
busy() {
    [ -z "$(managers)" ] || return 0
    for f in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/rpm/.rpm.lock /usr/lib/sysimage/rpm/.rpm.lock /usr/share/rpm/.rpm.lock; do
        [ -e "$f" ] && locked "$f" && return 0
    done
    # pacman's lock is only a file, which a killed pacman leaves behind: it counts while the service that made it lives.
    [ "$kind" = resident ] && [ -e /var/lib/pacman/db.lck ] && alive "$wait_pid" "$wait_start"
}

# The cores that must not be ended now: the ancestors of what still works, one per line.
needed() {
    pids=$(managers)
    ! alive "$wait_pid" "$wait_start" || pids="$pids $wait_pid"
    for pid in $pids; do
        while [ "$pid" -gt 1 ] && look "$pid"; do
            echo "$pid"
            pid=$p_ppid
        done
    done
}
mark() { (umask 022 && mkdir -p "$MARKS" && : >"$MARKS/$1") 2>/dev/null || :; } # <pid>
is_needed() { printf '%s\n' "$keep" | grep -qx "$1"; }

restart() { # restarts every core with the replaced program but those in $keep, and prints one line
    done_list="" kept=""
    note() { done_list="${done_list:+$done_list, }$1"; }
    units=$(old_units)
    while read -r unit main; do
        [ -n "$unit" ] || continue
        if is_needed "$main"; then
            kept="${kept:+$kept, }$(unit_name "$unit")"
        elif mark "$main" && systemctl try-restart "$unit" >/dev/null 2>&1; then
            note "$(unit_name "$unit")"
        fi
    done <<EOF
$units
EOF
    pids=""
    for pid in $(old_cores); do
        # A unit's core was handled above.
        case "$units " in *" $pid"[!0-9]*) continue ;; esac
        owner=$(stat -c %U "/proc/$pid" 2>/dev/null || echo "pid $pid")
        if is_needed "$pid"; then
            kept="${kept:+$kept, }$owner"
        # Asked again: since the list was made the core may have ended and its number gone to another process.
        elif mark "$pid" && replaced "$pid" && kill -TERM "$pid" 2>/dev/null; then
            pids="$pids $pid"
            note "$owner (outside systemd)"
        fi
    done
    # The core ends the programs it started before it exits: wait for it, but not for ever.
    i=0
    while [ -n "$pids" ] && [ "$i" -lt "$STOP_WAIT" ]; do
        left=""
        for pid in $pids; do look "$pid" && left="$left $pid"; done
        pids=$left
        [ -z "$pids" ] || sleep 1
        i=$((i + 1))
    done
    rm -rf "$MARKS"
    [ -z "$done_list" ] || say "restarted or stopped the running cores so they run the new version: $done_list"
    [ -z "$kept" ] || say "still running the old version, because a package manager works in their terminals: $kept"
}
# To the journal: the unit's output, or syslog.
say() {
    echo "partnerit-core: $1"
    [ -n "${INVOCATION_ID:-}" ] || logger -t partnerit-core "$1" 2>/dev/null || :
}

# One wait restarts at a time (two upgrades close together). A lock whose holder is gone is taken over.
take_turn() {
    look $$ && me="$$ $p_start"
    tries=0
    until (umask 077 && mkdir "$RUN") 2>/dev/null; do
        [ -d "$RUN" ] || return 0 # no /run to write to: go on without
        read -r other other_start <"$RUN/holder" 2>/dev/null || other=''
        tries=$((tries + 1))
        if { [ -n "$other" ] && ! alive "$other" "$other_start"; } || [ "$tries" -gt $((2 * STOP_WAIT)) ]; then
            rm -rf "$RUN"
        else
            sleep 1
        fi
    done
    echo "$me" >"$RUN/holder"
    trap 'rm -rf "$RUN"' EXIT
}

wait_and_restart() { # <pid> <start time> <kind> [limit]
    wait_pid=$1 wait_start=$2 kind=$3 limit=${4:-$LIMIT} quiet=0
    begin=$(uptime_s)
    while [ "$quiet" -lt 2 ]; do
        [ $(($(uptime_s) - begin)) -lt "$limit" ] || break
        sleep "$POLL"
        if { [ "$kind" = process ] && alive "$wait_pid" "$wait_start"; } || busy; then quiet=0; else quiet=$((quiet + 1)); fi
    done
    take_turn
    keep=""
    [ "$quiet" -ge 2 ] || keep=$(needed)
    restart
}

case "${1:-}" in
'') schedule ;;
--after) shift && wait_and_restart "$@" ;;
esac
exit 0
