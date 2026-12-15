#!/bin/sh
# Installed as /usr/lib/partnerit-core/restart-cores. The package's upgrade scriptlets (rpm %post, deb postinst, Arch
# post_upgrade) run it once the new program is in place; nothing else runs it.
#
# Why (owner's decision, 2026-12-15, version_mismatch after an upgrade): an account's core is one long-lived
# `partnerit-core serve` holding the account's core.lock, and every link attaches to the running one. After
# `dnf upgrade partnerit-core` the old program kept running, so the window (the new version) was refused with
# version_mismatch until somebody stopped the core by hand. The upgrade therefore ends the running cores, which ends
# their terminals and agents, and the next link starts the new version:
#   1. the front listener, if it is active (the same program), and every active partnerit-core@<account>.service are
#      restarted by systemd. `systemctl try-restart` does nothing for a unit that is not running, so a unit that is
#      stopped or failed stays so; the glob is expanded here over the units systemd lists as active, because
#      try-restart with a glob would match loaded units only;
#   2. a core started outside systemd (by a window's link or by `partnerit-core start`) is a `partnerit-core serve`
#      process whose program file the upgrade has replaced (/proc/<pid>/exe ends in " (deleted)"). It is sent SIGTERM,
#      which is what `partnerit-core stop` sends: the core ends the programs it started and exits. It is not started
#      again; the next link starts the new version. Only processes whose program was the packaged /usr/bin/partnerit-core
#      are touched, so a core of another installation (a test core, a user's own build) is left alone.
# It never fails: a restart that does not work is no reason to fail the package transaction. It prints one line.
PROGRAM=/usr/bin/partnerit-core
WAIT=60

done_list=""
note() { done_list="${done_list:+$done_list, }$1"; }

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet partnerit-core-front.service 2>/dev/null; then
        systemctl try-restart partnerit-core-front.service >/dev/null 2>&1 && note "the front listener"
    fi
    for unit in $(systemctl list-units --plain --no-legend --no-pager --state=active --type=service 'partnerit-core@*.service' 2>/dev/null | awk '{print $1}'); do
        name=${unit#partnerit-core@}
        systemctl try-restart "$unit" >/dev/null 2>&1 && note "${name%.service}"
    done
fi

pids=""
for dir in /proc/[0-9]*; do
    pid=${dir#/proc/}
    [ "$(readlink "$dir/exe" 2>/dev/null)" = "$PROGRAM (deleted)" ] || continue
    # The arguments are NUL-separated; `serve` is the first one after the program.
    [ "$(tr '\0' '\n' <"$dir/cmdline" 2>/dev/null | sed -n 2p)" = serve ] || continue
    owner=$(stat -c %U "$dir" 2>/dev/null || echo "pid $pid")
    if kill -TERM "$pid" 2>/dev/null; then
        pids="$pids $pid"
        note "$owner (outside systemd)"
    fi
done
# The core ends the programs it started before it exits: wait for it, but not for ever.
i=0
while [ -n "$pids" ] && [ "$i" -lt "$WAIT" ]; do
    left=""
    for pid in $pids; do [ -d "/proc/$pid" ] && left="$left $pid"; done
    pids=$left
    [ -z "$pids" ] || sleep 1
    i=$((i + 1))
done

if [ -n "$done_list" ]; then
    echo "partnerit-core: upgraded; restarted or stopped the running cores so they run the new version: $done_list"
fi
exit 0
