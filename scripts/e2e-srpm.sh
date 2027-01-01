#!/usr/bin/env bash
# Builds the source package of scripts/srpm.sh as Fedora COPR and the openSUSE Build Service do, and starts the result.
#
# Usage: scripts/e2e-srpm.sh <partnerit-<v>-1.src.rpm> --out <dir> [--on fedora,tumbleweed,leap] [--from <dir>] [--skip-build]
#   For each distribution (default fedora,tumbleweed), one after another:
#     1. an image with what the spec needs for the build (this step alone has the network);
#     2. rpmbuild --rebuild in a container without a network: the packages in <dir>/<distribution>/;
#     3. in a fresh container: the packages install, partnerit-core answers with its version, the core accepts its bd, every
#        folder has an owner, and the window draws its page under Xvfb: <dir>/<distribution>/window.png, to be looked at.
#   --from        a folder with the .rpm files of a release: they are installed first, and the built packages upgrade them
#   --skip-build  use the packages that <dir> has from an earlier run
#   A build takes about 10 GB of disk and 6 GiB of memory (PARTNERIT_BUILD_CPUS, default 3) and waits for the lock of the heavy builds
#   (scripts/run-limited.sh). Containers and images are removed at the end; PARTNERIT_E2E_KEEP=1 keeps the images of step 1 and
#   uses them again.
# Exit codes: 0 all distributions passed, 1 failed, 2 bad usage.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CPUS="${PARTNERIT_BUILD_CPUS:-3}"
help() { sed -n '2,/^# Exit codes/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
usage_error() { echo "e2e-srpm.sh: $*" >&2; help >&2; exit 2; }

srpm=""; out=""; on=fedora,tumbleweed; from=""; do_build=1
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) help; exit 0 ;;
    --out) [ $# -ge 2 ] || usage_error "--out needs a directory"; out="$2"; shift 2 ;;
    --on) [ $# -ge 2 ] || usage_error "--on needs a list"; on="$2"; shift 2 ;;
    --from) [ $# -ge 2 ] || usage_error "--from needs a directory"; from="$(cd "$2" && pwd)" || exit 2; shift 2 ;;
    --skip-build) do_build=0; shift ;;
    -*) usage_error "unknown option: $1" ;;
    *) [ -z "$srpm" ] || usage_error "more than one source package given"; srpm="$1"; shift ;;
  esac
done
[ -s "$srpm" ] && [ -n "$out" ] || usage_error "a source package and --out are needed"
srpm="$(readlink -f "$srpm")"
version="$(basename "$srpm" | sed -n 's/^partnerit-\([0-9.]*\)-1\.src\.rpm$/\1/p')"
[ -n "$version" ] || usage_error "$(basename "$srpm") is not a source package of scripts/srpm.sh"
base_of() { case "$1" in fedora) echo fedora:latest ;; tumbleweed) echo opensuse/tumbleweed:latest ;; leap) echo opensuse/leap:16.1 ;; *) return 1 ;; esac; }
for d in ${on//,/ }; do base_of "$d" >/dev/null || usage_error "unknown distribution '$d'"; done
command -v docker >/dev/null || { echo "e2e-srpm.sh: docker is required" >&2; exit 1; }
mkdir -p "$out"; out="$(cd "$out" && pwd)"
me="partnerit-srpm-e2e-$$"
keep="${PARTNERIT_E2E_KEEP:-0}"
image=""
forget() { [ -z "$image" ] || [ "$keep" = 1 ] || docker rmi -f "$image" >/dev/null 2>&1; image=""; }
trap 'docker rm -f "$me" >/dev/null 2>&1; forget' EXIT

# The base image is older than its repositories: without the update first, new libraries meet old programs.
update='set -eo pipefail
quiet() { "$@" >/tmp/quiet.log 2>&1 </dev/null || { echo "failed: $*"; tail -20 /tmp/quiet.log; exit 1; }; }
if command -v zypper >/dev/null; then
  add() { quiet zypper -q --non-interactive --no-gpg-checks install --no-recommends --allow-unsigned-rpm "$@"; }
  quiet zypper --non-interactive refresh; quiet zypper --non-interactive dup --no-recommends
else
  add() { quiet dnf -y --setopt=install_weak_deps=False install "$@"; }
  quiet dnf -y upgrade --refresh
fi
'
# The spec is read again on the distribution itself: its conditions name other packages there.
deps='cd /tmp
if command -v zypper >/dev/null; then add rpm-build brp-check-suse; else add rpm-build "dnf-command(builddep)"; fi
rpm -i --nodeps --define "_topdir /tmp/t" /in/*.src.rpm
if command -v zypper >/dev/null; then
  mapfile -t needs < <(rpmspec -q --buildrequires t/SPECS/partnerit.spec | sort -u)
  add "${needs[@]}"
else
  quiet dnf -y --setopt=install_weak_deps=False builddep --spec t/SPECS/partnerit.spec
fi
rm -r t'

build='set -eo pipefail
mkdir -p /tmp/b && cd /tmp/b
rpmbuild --rebuild --define "_topdir /tmp/b" /in/*.src.rpm
cp RPMS/*/*.rpm /out/'

try='if [ -d /from ]; then
  add /from/partnerit-[0-9]*.x86_64.rpm /from/partnerit-core-[0-9]*.x86_64.rpm
  echo "before:" $(rpm -q partnerit partnerit-core)
fi
add /out/partnerit-*.rpm
echo "installed:" $(rpm -q partnerit partnerit-core)
rpm -V partnerit partnerit-core && echo "verified: every file is as packaged"
partnerit-core --version
[ "$(partnerit-core --version)" = "partnerit-core $VERSION" ]
id partnerit-front
bd=$(echo /usr/lib/partnerit-core/sidecars/bin/*/bd); "$bd" version
grep -qaF "$(sha256sum "$bd" | cut -d" " -f1)" /usr/bin/partnerit-core && echo "bd: the one the core accepts"
unowned=$(rpm -ql partnerit partnerit-core | while read -r f; do d=$(dirname "$f"); while [ "$d" != / ]; do echo "$d"; d=$(dirname "$d"); done; done | sort -u | while read -r d; do [ ! -d "$d" ] || rpm -qf "$d" >/dev/null 2>&1 || echo "$d"; done)
[ -z "$unowned" ] || echo "folders without an owner: $unowned"
# A desktop has fonts; the container of openSUSE has none, and the page would be drawn without its text.
if command -v zypper >/dev/null; then add dejavu-fonts xorg-x11-server-Xvfb ImageMagick dbus-1-daemon procps xwininfo; else add xorg-x11-server-Xvfb ImageMagick dbus-daemon procps-ng xwininfo; fi
useradd -m tester
cat >/tmp/start.sh <<"IN"
export XDG_RUNTIME_DIR=/tmp/run DISPLAY=:7 LANG=C.UTF-8 GDK_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1
mkdir -m 700 $XDG_RUNTIME_DIR
Xvfb :7 -screen 0 1280x860x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
sleep 2
partnerit-app >/tmp/window.log 2>&1 &
app=$!
for i in $(seq 60); do sleep 1; xwininfo -root -tree 2>/dev/null | grep -q "\"PartnerIT\"" && break; done
sleep 15
kill -0 $app || { echo "the window ended:"; cat /tmp/window.log; exit 1; }
xwininfo -root -tree | grep "\"PartnerIT\""
pgrep -a WebKitWebProces | cut -c1-60
import -window root /tmp/window.png || magick import -window root /tmp/window.png
IN
# The messages of the desktop services that have no desktop here are of no interest.
runuser -u tester -- dbus-run-session -- bash /tmp/start.sh 2>/dev/null
cp /tmp/window.png /tmp/window.log /out/'

failed=0
for d in ${on//,/ }; do
  dir="$out/$d"; mkdir -p "$dir"
  if [ "$do_build" = 1 ]; then
    rm -f "$dir"/*.rpm
    image="partnerit-srpm-deps:$d"
    if [ "$keep" != 1 ] || ! docker image inspect "$image" >/dev/null 2>&1; then
      echo "== $d: the image with the build's needs"
      if ! { docker pull -q "$(base_of "$d")" && docker run --name "$me" -v "$srpm:/in/$(basename "$srpm"):ro" "$(base_of "$d")" bash -c "$update$deps" && docker commit "$me" "$image"; } >"$dir/deps.log" 2>&1; then
        echo "   failed, see $dir/deps.log"; failed=1; docker rm -f "$me" >/dev/null 2>&1; continue
      fi
      docker rm -f "$me" >/dev/null
    fi
    echo "== $d: rpmbuild --rebuild without a network (log: $dir/build.log)"
    # The container's memory is outside the wrapper's cap: it has the same limit of its own. The processors it sees set the number of jobs.
    if ! "$ROOT/scripts/run-limited.sh" -m 6G --heavy docker run --rm --name "$me" --network none --memory 6g --memory-swap 6g --cpuset-cpus "0-$((CPUS - 1))" \
      -v "$srpm:/in/$(basename "$srpm"):ro" -v "$dir:/out" "$image" bash -c "$build; chown $(id -u):$(id -g) /out/*.rpm" >"$dir/build.log" 2>&1; then
      echo "   failed: $(tail -3 "$dir/build.log")"; failed=1; forget; continue
    fi
    forget
    ( cd "$dir" && du -h -- *.rpm | sed 's/^/   /' )
  fi
  echo "== $d: installed in a fresh container"
  if docker run --rm --name "$me" --memory 3g --shm-size 512m -e VERSION="$version" -v "$dir:/out" ${from:+-v "$from:/from:ro"} "$(base_of "$d")" \
    bash -c "trap 'chown $(id -u):$(id -g) /out/window.* 2>/dev/null' EXIT; $update$try" >"$dir/run.log" 2>&1; then sed 's/^/   /' "$dir/run.log"; echo "   passed; look at $dir/window.png"
  else echo "   failed:"; tail -30 "$dir/run.log" | sed 's/^/   /'; failed=1; fi
done
exit "$failed"
