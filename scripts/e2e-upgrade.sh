#!/usr/bin/env bash
# End-to-end test of upgrading partnerit-core from a terminal of the running core (job-0ryh), with real pacman, dnf and
# apt in containers, with and without systemd.
#
# The defect: the package's scriptlet restarted the cores in the middle of the transaction, a core ends every program it
# started, and so the package manager that ran in the core's own terminal was killed (partnerit-core/packaging/
# restart-cores.sh). Every case does what the person does: a window links the account's core (the published v0.2.10), a
# terminal of it runs the upgrade under sudo from a shell with job control that stays open afterwards.
#
#   control   the published v0.2.11 package, whose scriptlet still has the defect: the upgrade does not come to its end.
#             It proves that the test sees the defect. Without systemd, per package manager.
#   upgrade   the package of this checkout: the release binary of v0.2.11 with this checkout's scriptlets and
#             restart-cores, called 0.2.999. The upgrade command ends with 0, the next package of the same transaction and
#             a hook after the transaction ran while the old core still ran, then the old core is gone and the next link
#             starts the new version. The scriptlet printed its one line. Nothing of the wait is left.
#   units     (systemd only) the same upgrade from a terminal of a core that is partnerit-core@ada.service, with the
#             front listener active: both run the new program afterwards, with new pids; the stopped unit of a second
#             account stays stopped.
#   needrestart  (Debian, with systemd) the same with needrestart installed and set to restart services by itself, as on
#             Ubuntu: its apt hook leaves the core to the package. A control without the package's override
#             (/etc/needrestart/conf.d/partnerit-core.conf) shows that the hook would have cut the upgrade off.
#   twice     a second upgrade of the package right after the first, in one command line: neither is cut, one core at the
#             end. Without systemd.
#   limit     (Arch, without systemd) after the time limit a core under which a package manager still works is left
#             running, with the old program; another account's core is stopped.
#
# Needs docker, the network (the public packages, cached in ~/.cache/partnerit-e2e-upgrade, and the distributions'
# packages for the images) and the headless window client, which it builds. Containers are named partnerit-upgrade-* and
# removed at the end. SYS_PTRACE is given to the containers because root reads /proc/<pid>/exe of the core, which is not
# dumpable; on a computer root has it. Run it through the memory cap:
#   scripts/run-limited.sh bash scripts/e2e-upgrade.sh
# PARTNERIT_E2E_ONLY="arch fedora debian" limits the systems, PARTNERIT_E2E_CASES="control upgrade units needrestart twice limit" the
# cases; PARTNERIT_E2E_KEEP=1 keeps the working directory and the containers.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/partnerit-e2e-upgrade"
URL="https://github.com/PartnerIT-pl/partnerit/releases/download"
SYSTEMS="${PARTNERIT_E2E_ONLY:-arch fedora debian}"
CASES="${PARTNERIT_E2E_CASES:-control upgrade units needrestart twice limit}"
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-e2e-upgrade.XXXXXX")"
CLIENT="$ROOT/partnerit-app/target/debug/partnerit-test-window"
CONTAINERS=()
fail=0

say() { printf '\n== %s\n' "$*"; }
pass() { echo "  PASS  $1"; }
bad() { echo "  FAIL  $1"; fail=1; }
check() { # <description> <command...>
  local d="$1"; shift
  if "$@" >"$W/check.out" 2>&1; then pass "$d"; else bad "$d"; sed 's/^/        /' "$W/check.out" | tail -15; fi
}
want() { [[ " $CASES " == *" $1 "* ]]; }
cleanup() {
  if [ "${PARTNERIT_E2E_KEEP:-0}" = 1 ]; then echo "kept: $W ${CONTAINERS[*]:-}"; return; fi
  local c
  for c in "${CONTAINERS[@]:-}"; do [ -z "$c" ] || docker rm -fv "$c" >/dev/null 2>&1; done
  rm -rf "$W"
}
trap cleanup EXIT
command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }

# ---------------------------------------------------------------- the packages
say "the public packages of v0.2.10 and v0.2.11 (cache: $CACHE)"
for v in 0.2.10 0.2.11; do
  mkdir -p "$CACHE/v$v"
  for f in "partnerit-core-$v-1-x86_64.pkg.tar.zst" "partnerit-core-$v-1.x86_64.rpm" "partnerit-core_${v}_amd64.deb" SHA256SUMS-linux; do
    [ -s "$CACHE/v$v/$f" ] || { curl -fsSL -o "$CACHE/v$v/$f.part" "$URL/v$v/$f" && mv "$CACHE/v$v/$f.part" "$CACHE/v$v/$f"; } || { echo "cannot download $f" >&2; exit 1; }
  done
  (cd "$CACHE/v$v" && sha256sum --quiet -c --ignore-missing SHA256SUMS-linux) || { echo "the cached files of v$v do not match their checksums; delete $CACHE/v$v" >&2; exit 1; }
done

say "the headless window client"
(cd "$ROOT/partnerit-app" && "$ROOT/scripts/run-limited.sh" cargo build -q -p partnerit-test-window --features partnerit-test-window/test-driver) || { echo "the client does not build" >&2; exit 1; }

say "the package of this checkout (the v0.2.11 program, these scriptlets), as 0.2.999 and 0.2.1000"
docker image inspect partnerit-repos-tools:local >/dev/null 2>&1 || docker build -q -t partnerit-repos-tools:local "$ROOT/scripts/repos" >/dev/null || exit 1
mkdir -p "$W/src" "$W/pkgs" "$W/arch"
cp "$CACHE/v0.2.11/partnerit-core_0.2.11_amd64.deb" "$W/src/old.deb"
cp "$ROOT/partnerit-core/packaging/restart-cores.sh" "$ROOT/partnerit-core/packaging/needrestart.conf" "$ROOT/partnerit-core/packaging/debian/postinst" "$W/src/"
cp -r "$ROOT/partnerit-core/packaging" "$W/src/pkg"
python3 -I - "$ROOT/partnerit-core/Cargo.toml" >"$W/src/post.sh" <<'EOF' || exit 1
import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["package"]["metadata"]["generate-rpm"]["post_install_script"])
EOF
# partnerit-later: an unrelated package of the same transaction that is configured after the core.
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$W/src:/src:ro" -v "$W/pkgs:/out" partnerit-repos-tools:local bash -ec '
  cd /tmp; dpkg-deb -R /src/old.deb d
  install -m755 /src/restart-cores.sh d/usr/lib/partnerit-core/restart-cores
  install -Dm644 /src/needrestart.conf d/etc/needrestart/conf.d/partnerit-core.conf
  # The files of the front listener as this checkout has them: the package of Arch is made from them.
  install -Dm644 -t d/usr/lib/systemd/system /src/pkg/partnerit-core-front.service /src/pkg/partnerit-core@.service /src/pkg/partnerit-core-account@.service
  install -Dm644 /src/pkg/pam/debian d/usr/lib/pam.d/partnerit-core
  install -Dm644 /src/pkg/partnerit-core-front.rules d/usr/share/polkit-1/rules.d/50-partnerit-core-front.rules
  install -Dm644 /src/pkg/partnerit-core-front.sysusers d/usr/lib/sysusers.d/partnerit-core-front.conf
  install -m755 /src/postinst d/DEBIAN/postinst
  rm -f d/DEBIAN/md5sums
  mkdir -p l/DEBIAN
  printf "Package: partnerit-later\nVersion: 1\nArchitecture: all\nMaintainer: test\nDepends: partnerit-core (>= 0.2.11)\nDescription: test\n" >l/DEBIAN/control
  printf "#!/bin/sh\nsleep 2\ntouch /later-ran\n" >l/DEBIAN/postinst; chmod 755 l/DEBIAN/postinst
  dpkg-deb --root-owner-group -b l /out/partnerit-later_1_all.deb >/dev/null
  { echo "Name: partnerit-core"; echo "Version: %{v}"; echo "Release: 1"; echo "Summary: test"; echo "License: AGPL-3.0-only"; echo "AutoReqProv: no"
    echo "%global debug_package %{nil}"; echo "%global __os_install_post %{nil}"; echo "%description"; echo "test"
    echo "%install"; echo "cp -r /tmp/d/usr /tmp/d/etc %{buildroot}/"; echo "install -m644 /src/pkg/pam/fedora %{buildroot}/usr/lib/pam.d/partnerit-core"
    echo "%post"; cat /src/post.sh
    echo "%files"; echo "%config(noreplace) /etc/partnerit-core/core.toml"; echo "%config(noreplace) /etc/needrestart/conf.d/partnerit-core.conf"; (cd d && find usr -type f | sed "s|^|/|"); } >core.spec
  printf "Name: partnerit-later\nVersion: 1\nRelease: 1\nSummary: test\nLicense: none\nBuildArch: noarch\nRequires: partnerit-core >= 0.2.11\n%%description\ntest\n%%post\nsleep 2; touch /later-ran\n%%files\n" >later.spec
  for v in 0.2.999 0.2.1000; do
    sed -i "s/^Version: .*/Version: $v/" d/DEBIAN/control
    dpkg-deb --root-owner-group -Zxz -z1 -b d /out/partnerit-core_${v}_amd64.deb >/dev/null
    rpmbuild -bb --quiet --define "v $v" --define "_topdir /tmp/rb" --define "_dbpath /tmp/rpmdb" --define "_binary_payload w1.zstdio" core.spec >/dev/null
  done
  rpmbuild -bb --quiet --define "_topdir /tmp/rb" --define "_dbpath /tmp/rpmdb" later.spec >/dev/null
  cp /tmp/rb/RPMS/*/*.rpm /out/' || { echo "the packages were not built" >&2; exit 1; }
if [[ " $SYSTEMS " == *" arch "* ]]; then
  for v in 0.2.999 0.2.1000; do
    mkdir -p "$W/arch/$v"; cp "$W/pkgs/partnerit-core_${v}_amd64.deb" "$W/arch/$v/"
    "$ROOT/scripts/arch.sh" build "v$v" --assets "$W/arch/$v" --out "$W/pkgs" --arch x86_64 >"$W/arch.log" 2>&1 || { tail -5 "$W/arch.log" >&2; exit 1; }
  done
fi
cp "$CACHE"/v0.2.1[01]/partnerit-core* "$W/pkgs/"
chmod -R a+rX "$W/pkgs"

# ---------------------------------------------------------------- the images
image() { # <system>: the distribution with sudo, systemd and the accounts
  local setup='useradd -m ada && useradd -m second && printf "ada ALL=(ALL) NOPASSWD: ALL\n" >/etc/sudoers.d/ada && chmod 440 /etc/sudoers.d/ada'
  {
    case "$1" in
      arch) echo "FROM archlinux:latest"; echo "RUN pacman -Syu --noconfirm --needed sudo systemd procps-ng && $setup"
        # A hook after the transaction, as mkinitcpio's or systemd's.
        echo 'RUN mkdir -p /etc/pacman.d/hooks && printf "[Trigger]\nOperation = Install\nOperation = Upgrade\nType = Package\nTarget = partnerit-core\n[Action]\nWhen = PostTransaction\nExec = /bin/sh -c \"sleep 2; touch /later-ran\"\n" >/etc/pacman.d/hooks/zz-later.hook' ;;
      fedora) echo "FROM fedora:latest"; echo "RUN dnf install -y --disablerepo=updates sudo systemd procps-ng util-linux && $setup" ;;
      debian) echo "FROM debian:stable-slim"; echo "RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sudo systemd systemd-sysv dbus procps && $setup" ;;
    esac
  } | docker build -q -t "partnerit-upgrade-$1:test" - >/dev/null || { echo "cannot build the image for $1" >&2; exit 1; }
}
install_cmd() { # <system> <version>: what the person types
  case "$1" in
    arch) echo "sudo pacman -U --noconfirm /pkgs/partnerit-core-$2-1-x86_64.pkg.tar.zst" ;;
    fedora) echo "sudo dnf install -y --nogpgcheck --setopt=install_weak_deps=False --disablerepo='*' /pkgs/partnerit-core-$2-1.x86_64.rpm$([ "$2" = 0.2.10 ] || echo ' /pkgs/partnerit-later-1-1.noarch.rpm')" ;;
    debian) echo "sudo apt-get install -y --no-install-recommends /pkgs/partnerit-core_$2_amd64.deb$([ "$2" = 0.2.10 ] || echo ' /pkgs/partnerit-later_1_all.deb')" ;;
  esac
}
installed() { # <system> <container>
  case "$1" in
    arch) docker exec "$2" pacman -Q partnerit-core | awk '{sub(/-1$/, "", $2); print $2}' ;;
    fedora) docker exec "$2" rpm -q --qf '%{VERSION}\n' partnerit-core ;;
    debian) docker exec "$2" dpkg-query -W -f '${Version}\n' partnerit-core ;;
  esac
}

# ---------------------------------------------------------------- one bed
start() { # <system> <container> <init: systemd|none>: with v0.2.10 installed
  local c="$2" args=(sleep infinity) opts=(--init)
  # systemd writes the container's own cgroup tree, which docker mounts read-only (as in tests/jumphost/entrypoint-core.sh).
  [ "$3" = none ] || { args=(sh -c 'mount -o remount,rw /sys/fs/cgroup && exec /usr/lib/systemd/systemd'); opts=(--cgroupns=private --cap-add SYS_ADMIN --tmpfs /run --tmpfs /run/lock); }
  docker run -d --name "$c" --cap-add SYS_PTRACE "${opts[@]}" -v "$W/pkgs:/pkgs:ro" -v "$CLIENT:/usr/local/bin/partnerit-test-window:ro" "partnerit-upgrade-$1:test" "${args[@]}" >/dev/null || return 1
  CONTAINERS+=("$c")
  [ "$3" = none ] || for _ in $(seq 60); do
    docker exec "$c" systemctl is-system-running 2>/dev/null | grep -Eq 'running|degraded' && break; sleep 0.5
  done
  docker exec "$c" bash -c "$(install_cmd "$1" 0.2.10)" >"$W/$c.install" 2>&1 || { tail -5 "$W/$c.install"; return 1; }
}
op() { docker exec -u "${ACCOUNT:-ada}" -w "/home/${ACCOUNT:-ada}" -e "HOME=/home/${ACCOUNT:-ada}" "$@"; }
core_pid() { docker exec "$1" pgrep -o -u "${2:-ada}" -f '^[^ ]*partnerit-core serve'; }
exe_of() { docker exec "$1" readlink "/proc/$2/exe"; }
link_core() { # <container>: "<version> <pid>" of the core the account's window links
  local out
  out="$(op "$1" partnerit-test-window --key .window-key local --core /usr/bin/partnerit-core 2>/dev/null | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["link"]["core"]["version"])')" || return 1
  echo "$out $(core_pid "$1" "${ACCOUNT:-ada}")"
}
# Runs <command> in a terminal of ada's core, as a job of a shell that stays open; its exit code goes to /tmp/rc.
in_terminal() { # <container> <command>
  printf '%s\n' "set -m" "$2 >/tmp/upgrade.log 2>&1" 'echo $? >/tmp/rc' "sleep 600" | docker exec -i -u ada "$1" tee /home/ada/typed.sh >/dev/null
  op -d "$1" sh -c 'exec partnerit-test-window --key .window-key local --core /usr/bin/partnerit-core --run "exec bash ./typed.sh" >/tmp/window.json 2>/tmp/window.err'
}
wait_for() { # <seconds> <command...>
  local n="$1"; shift
  for _ in $(seq "$((n * 5))"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  return 1
}
gone() { ! docker exec "$1" test -d "/proc/$2"; }
has() { docker exec "$1" test -e "$2"; }
no_wait_left() { ! docker exec "$1" pgrep -f 'restart-cores --after' && ! has "$1" /run/partnerit-core-restart; }
log_of() { docker exec "$1" cat /tmp/upgrade.log 2>/dev/null | tail -12 | sed 's/^/        | /'; }

# The assertions every good upgrade shares: the command came to its end, while the old core <pid> still ran.
came_through() { # <system> <container> <old pid> <version>
  if wait_for 180 has "$2" /tmp/rc; then
    check "the upgrade command ended with 0" docker exec "$2" grep -qx 0 /tmp/rc
    check "the old core still ran when the command had ended" docker exec "$2" test -d "/proc/$3"
  else
    bad "the upgrade command came to its end"; log_of "$2"
  fi
  check "what follows the core in the transaction ran" has "$2" /later-ran
  check "version $4 is installed" test "$(installed "$1" "$2")" = "$4"
  check "the scriptlet said in one line what happens" test "$(docker exec "$2" grep -c 'restart by themselves once this package operation has ended' /tmp/upgrade.log)" -ge 1
  check "the old core (pid $3) is gone" wait_for 60 gone "$2" "$3"
  check "nothing of the wait is left" wait_for 30 no_wait_left "$2"
}
database_ok() { # <system> <container>
  case "$1" in
    arch) ! has "$2" /var/lib/pacman/db.lck && ! docker exec "$2" grep -q interrupted /var/log/pacman.log && docker exec "$2" grep -q 'transaction completed' /var/log/pacman.log ;;
    fedora) test "$(docker exec "$2" rpm -qa 'partnerit-core*' | wc -l)" = 1 && docker exec "$2" rpm -V --nofiles partnerit-core ;;
    debian) test -z "$(docker exec "$2" dpkg --audit)" ;;
  esac
}

# ---------------------------------------------------------------- the cases
case_control() { # <system>
  local c="partnerit-upgrade-$1-control-$$" old
  say "$1, control: the published v0.2.11 package kills its own package manager"
  start "$1" "$c" none || { bad "the bed"; return; }
  old="$(link_core "$c" | cut -d' ' -f2)"
  in_terminal "$c" "$(install_cmd "$1" 0.2.11)"
  wait_for 120 gone "$c" "$old"
  sleep 5
  if has "$c" /tmp/rc && has "$c" /later-ran; then bad "the defect shows (the upgrade came through)"; else pass "the defect shows: the command never ended$(has "$c" /later-ran || echo ', the rest of the transaction did not run')"; fi
  [ "$1" != arch ] || docker exec "$c" tail -2 /var/log/pacman.log | sed 's/^/        | /'
  docker rm -fv "$c" >/dev/null
}
case_upgrade() { # <system> <init>
  local c="partnerit-upgrade-$1-$2-$$" old now
  say "$1, upgrade from a terminal of the core ($([ "$2" = none ] && echo 'without systemd' || echo 'with systemd'))"
  start "$1" "$c" "$2" || { bad "the bed"; return; }
  now="$(link_core "$c")"; old="${now#* }"
  check "the core of v0.2.10 runs" test "${now% *}" = 0.2.10
  in_terminal "$c" "$(install_cmd "$1" 0.2.999)"
  came_through "$1" "$c" "$old" 0.2.999
  check "the package database is in order" database_ok "$1" "$c"
  now="$(link_core "$c")"
  check "the next link starts the new version ($now)" test "${now% *}" = 0.2.11 -a "$(exe_of "$c" "${now#* }")" = /usr/bin/partnerit-core
  docker rm -fv "$c" >/dev/null
}
case_units() { # <system>
  local c="partnerit-upgrade-$1-units-$$" core front now
  say "$1, units: the core and the front listener as systemd units"
  start "$1" "$c" systemd || { bad "the bed"; return; }
  docker exec "$c" bash -c 'printf "\n[front]\ngroup = \"ada\"\n" >>/etc/partnerit-core/core.toml; systemd-sysusers partnerit-core-front.conf; mkdir -p /etc/systemd/system/partnerit-core@.service.d; printf "[Service]\nExecStop=/bin/sh -c \"test -f /run/partnerit-core-upgrade/\$\$MAINPID && echo \$\$MAINPID >/home/ada/marked\"\n" >/etc/systemd/system/partnerit-core@.service.d/test.conf; systemctl daemon-reload; systemctl start partnerit-core-front.service partnerit-core@ada.service' >"$W/units.out" 2>&1 || { bad "the units start"; tail -5 "$W/units.out"; return; }
  main() { docker exec "$c" systemctl show -p MainPID --value "$1"; }
  core="$(main partnerit-core@ada.service)" front="$(main partnerit-core-front.service)"
  in_terminal "$c" "$(install_cmd "$1" 0.2.999)"
  came_through "$1" "$c" "$core" 0.2.999
  check "the old front listener (pid $front) is gone" wait_for 60 gone "$c" "$front"
  for u in partnerit-core@ada partnerit-core-front; do
    now="$(main "$u.service")"
    check "$u.service is active on the new program" bash -c "docker exec $c systemctl is-active $u.service && test '$(exe_of "$c" "$now")' = /usr/bin/partnerit-core"
  done
  # The drop-in above looks, as the account, just before systemd stops the core: a core tells its windows by this mark that
  # it restarts (partnerit-core/src/upgrade.rs). A stop by hand leaves none.
  check "the core (pid $core) could read that this is the upgrade's restart" docker exec "$c" grep -qx "$core" /home/ada/marked
  check "nothing of the marks is left" bash -c "! docker exec $c test -e /run/partnerit-core-upgrade"
  docker exec "$c" bash -c 'rm -f /home/ada/marked; systemctl stop partnerit-core@ada.service'
  check "a stop by hand has no mark" bash -c "! docker exec $c test -e /home/ada/marked"
  check "the unit that was not active stays so" bash -c "! docker exec $c systemctl is-active partnerit-core@second.service"
  check "the journal says what was restarted" bash -c "docker exec $c journalctl -o cat | grep 'restarted or stopped the running cores so they run the new version: the front listener, ada'"
  docker rm -fv "$c" >/dev/null
}
case_needrestart() { # <with the override: yes|no>
  local c="partnerit-upgrade-debian-nr$1-$$" core
  say "debian, needrestart that restarts services by itself, $([ "$1" = yes ] && echo 'with this package' || echo 'control: without the override of this package')"
  start debian "$c" systemd || { bad "the bed"; return; }
  docker exec "$c" bash -c 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends needrestart && echo "\$nrconf{restart} = q(a); open(STDOUT, q(>/tmp/needrestart.log));" >/etc/needrestart/conf.d/test.conf' >"$W/needrestart.out" 2>&1 || { bad "needrestart is installed"; tail -5 "$W/needrestart.out"; return; }
  [ "$1" = yes ] || docker exec "$c" sh -c 'echo "path-exclude=/etc/needrestart/conf.d/partnerit-core.conf" >/etc/dpkg/dpkg.cfg.d/test'
  docker exec "$c" systemctl start partnerit-core@ada.service || { bad "the unit starts"; return; }
  core="$(docker exec "$c" systemctl show -p MainPID --value partnerit-core@ada.service)"
  # Without debconf's dialog; what needrestart says goes to the file of the set-up above, as it does not reach the
  # command's redirected output.
  in_terminal "$c" "$(install_cmd debian 0.2.999 | sed 's/^sudo /&DEBIAN_FRONTEND=noninteractive /')"
  if [ "$1" = no ]; then
    wait_for 120 gone "$c" "$core"
    if has "$c" /tmp/rc; then bad "the defect shows (the upgrade came through)"; log_of "$c"; else pass "the defect shows: needrestart ended the core under the running command"; fi
  else
    came_through debian "$c" "$core" 0.2.999
    check "needrestart ran and named the core among the services it left" docker exec "$c" bash -c "grep -A9 deferred /tmp/needrestart.log | grep partnerit-core@ada"
    check "the unit runs the new program" test "$(exe_of "$c" "$(docker exec "$c" systemctl show -p MainPID --value partnerit-core@ada.service)")" = /usr/bin/partnerit-core
  fi
  docker rm -fv "$c" >/dev/null
}
case_twice() { # <system>
  local c="partnerit-upgrade-$1-twice-$$" old
  say "$1, twice: a second upgrade while the first one's wait runs"
  start "$1" "$c" none || { bad "the bed"; return; }
  old="$(link_core "$c" | cut -d' ' -f2)"
  in_terminal "$c" "$(install_cmd "$1" 0.2.999) >/tmp/first.log 2>&1; $(install_cmd "$1" 0.2.1000)"
  came_through "$1" "$c" "$old" 0.2.1000
  check "the package database is in order" database_ok "$1" "$c"
  check "one core runs after the next link" bash -c "docker exec -u ada -e HOME=/home/ada -w /home/ada $c partnerit-test-window --key .window-key local --core /usr/bin/partnerit-core >/dev/null; test \$(docker exec $c pgrep -fc '^[^ ]*partnerit-core serve') = 1"
  docker rm -fv "$c" >/dev/null
}
case_limit() {
  local c="partnerit-upgrade-arch-limit-$$" old other job start
  say "arch, limit: a package manager that does not end"
  start arch "$c" none || { bad "the bed"; return; }
  old="$(link_core "$c" | cut -d' ' -f2)"
  ACCOUNT=second link_core "$c" >/dev/null; other="$(core_pid "$c" second)"
  # The program is replaced without the scriptlet; `pacman` in the terminal is a sleep under that name.
  docker exec "$c" bash -c 'cp /usr/bin/partnerit-core /usr/bin/new && mv /usr/bin/new /usr/bin/partnerit-core && cp /usr/bin/sleep /usr/local/bin/pacman' || bad "the setup"
  in_terminal "$c" "/usr/local/bin/pacman 600"
  wait_for 20 docker exec "$c" pgrep -x pacman
  job="$(docker exec "$c" pgrep -x pacman)"
  start="$(docker exec "$c" cut -d' ' -f22 "/proc/$job/stat")"
  docker exec "$c" /bin/sh /pkgs/restart-cores --after "$job" "$start" process 6 >"$W/limit.out" 2>&1
  check "the core with the package manager still runs, and so does the package manager" docker exec "$c" test -d "/proc/$old" -a -d "/proc/$job"
  check "the other account's core is stopped" gone "$c" "$other"
  check "the line names the core that was left" grep -q 'still running the old version.*ada' "$W/limit.out"
  docker rm -fv "$c" >/dev/null
}

cp "$ROOT/partnerit-core/packaging/restart-cores.sh" "$W/pkgs/restart-cores"
for s in $SYSTEMS; do
  image "$s"
  ! want control || case_control "$s"
  ! want upgrade || { case_upgrade "$s" none; case_upgrade "$s" systemd; }
  ! want units || case_units "$s"
  ! want needrestart || [ "$s" != debian ] || { case_needrestart no; case_needrestart yes; }
  ! want twice || case_twice "$s"
  ! want limit || [ "$s" != arch ] || case_limit
done

say "result"
if [ "$fail" = 0 ]; then echo "all checks passed"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
