#!/usr/bin/env bash
# End-to-end test of installing partnerit-core on another computer from the window (job-uxx7, `src/core_install`):
# probe, plan and install of a published version over SSH, against fresh containers, and `partnerit-core --version` on
# the computer afterwards. Prints one PASS:/FAIL: line per case and exits 0 only when all pass.
#
# The containers (named partnerit-install-<run>-<case>, <run> being the process id; SSH published on 127.0.0.1 only;
# removed at the end and after a failure): each is a fresh image with sshd and sudo added, and the account `op` with
# the test's key and the visibly fake password below. In the part 1 cases `op` is in the sudo/wheel group, so sudo asks
# for that password (key login, sudo with a password):
#   debian    debian:12        online   route repository (apt, the partnerit-release package)
#   fedora    fedora:latest    online   route repository (dnf)
#   arch      archlinux:latest online   route repository (pacman.conf entry and key, pacman -Syu)
#   offline   debian:12        offline  route window_download: the window downloads the .deb and SHA256SUMS-linux,
#                                       checks them and sends the file over the SSH session; dpkg -i installs it.
#                                       The container has a normal bridge network with its SSH port published on
#                                       127.0.0.1, and its default route is deleted after the set-up (NET_ADMIN), so
#                                       it answers the host's connection (the bridge's subnet is on-link) and reaches
#                                       nothing else: the probe's internet check must say no.
#   release   fedora:latest    online   route release_download (the computer downloads the .rpm and its checksums)
# In the part 2 cases `op` is in no administrators' group: the plan asks (the test checks the question), and the test
# answers it:
#   user         debian:12        install user, route window_download (Debian has no curl): dpkg-deb -x into
#                                 ~/.local; then the login's PATH lacks ~/.local/bin (bare `partnerit-core` fails), and
#                                 the probe and the link's own remote command find the core there.
#   user-fedora  fedora:latest    install user, route release_download (curl; rpm2cpio or rpm2archive)
#   user-arch    archlinux:latest install user, route release_download (curl; bsdtar)
#   admin        debian:12        install elevated_login: a second login as the account `pitadmin` (sudo group, its own
#                                 visibly fake password for sudo), route repository; before it the computer has the older
#                                 package PIT_INSTALL_OLD with op's core running, which the run must stop (job-p4gc)
#   bastion      debian:12        install user through a bastion (job-j5m1): the computer sits on a docker network the
#                                 host cannot resolve; a second container (the bastion, SSH published on 127.0.0.1) is on
#                                 the same network, and the window's SSH step carries `ProxyJump=op@127.0.0.1:<port>`.
#                                 The probe, the install and the link's own check must all go through it.
#   su           debian:12        install elevated_su: `su -` with root's visibly fake password over op's own login,
#                                 route window_download (the file received by op, root's copy checked again)
#
# Usage: scripts/run-limited.sh bash partnerit-app/tests/e2e-core-install.sh
#   PARTNERIT_E2E_ONLY="debian offline"   run only these cases
#   PIT_INSTALL_VERSION=0.2.11             the published version to install (default 0.2.11)
#   PIT_INSTALL_OLD=0.2.10                 the published version `admin` updates from (default 0.2.10)
set -u
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
RUN=$$
VERSION="${PIT_INSTALL_VERSION:-0.2.11}"
OLD="${PIT_INSTALL_OLD:-0.2.10}"
# Visibly fake: the test accounts' passwords (op's, which sudo asks for in the part 1 cases; pitadmin's for its sudo;
# root's for su).
PASSWORD="fake-sudo-pw-0001"
ADMIN_PASSWORD="fake-adm-pw-0002"
ROOT_PASSWORD="fake-root-pw-0003"
WORK="$(mktemp -d /tmp/pit-install-XXXXXX)"
CASES="${PARTNERIT_E2E_ONLY:-debian fedora arch offline release user user-fedora user-arch admin bastion su}"
FAILED=0

cleanup() {
  docker ps -aq --filter "name=partnerit-install-$RUN-" | xargs -r docker rm -f >/dev/null 2>&1
  docker network rm "partnerit-install-$RUN-net" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$WORK/key" -C partnerit-install-test
cat > "$WORK/ssh_config" <<EOF
Host *
  IdentityFile $WORK/key
  IdentitiesOnly yes
  UserKnownHostsFile $WORK/known_hosts
  StrictHostKeyChecking accept-new
EOF
printf '#!/bin/sh\nexec ssh -F %s "$@"\n' "$WORK/ssh_config" > "$WORK/ssh"
chmod +x "$WORK/ssh"
PUB="$(cat "$WORK/key.pub")"

# The set-up inside a container: sshd, sudo, the accounts; then sshd in the foreground.
#   <mode> sudo: op in the sudo/wheel group; nosudo: op in no administrators' group; admin: nosudo and the account pitadmin
#   in that group (key login); su: nosudo and root's password set.
setup() { # <family> <mode>
  local family=$1 mode=$2 group
  case $family in debian) group=sudo ;; *) group=wheel ;; esac
  cat <<EOF
set -e
case $family in
  debian) export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq openssh-server sudo iproute2 >/dev/null; mkdir -p /run/sshd
    # A computer with a default release: no source but the distribution's has it.
    . /etc/os-release; echo "APT::Default-Release \"\$VERSION_CODENAME\";" > /etc/apt/apt.conf.d/99default-release ;;
  fedora) dnf install -y -q openssh-server sudo iproute >/dev/null ;;
  arch) pacman -Sy --noconfirm --needed openssh sudo iproute2 >/dev/null; echo '%wheel ALL=(ALL:ALL) ALL' > /etc/sudoers.d/wheel ;;
esac
key() { mkdir -p /home/\$1/.ssh; echo '$PUB' > /home/\$1/.ssh/authorized_keys; chown -R \$1 /home/\$1/.ssh; chmod 700 /home/\$1/.ssh; chmod 600 /home/\$1/.ssh/authorized_keys; }
if [ $mode = sudo ]; then useradd -m -s /bin/bash -G $group op; else useradd -m -s /bin/bash op; fi
echo 'op:$PASSWORD' | chpasswd
key op
if [ $mode = admin ]; then useradd -m -s /bin/bash -G $group pitadmin; echo 'pitadmin:$ADMIN_PASSWORD' | chpasswd; key pitadmin; fi
if [ $mode = su ]; then echo 'root:$ROOT_PASSWORD' | chpasswd; fi
ssh-keygen -A
touch /ready
exec /usr/sbin/sshd -D -e
EOF
}

start() { # <case> <image> <family> <mode> [extra docker args]
  local name="partnerit-install-$RUN-$1" image=$2 family=$3 mode=$4; shift 4
  docker run -d --name "$name" -p 127.0.0.1::22 "$@" "$image" sh -c "$(setup "$family" "$mode")" >/dev/null || return 1
  for _ in $(seq 1 300); do
    docker exec "$name" test -e /ready 2>/dev/null && break
    sleep 1
  done
  docker exec "$name" test -e /ready || { docker logs "$name" | tail -20; return 1; }
  sleep 1
  docker port "$name" 22/tcp | head -1 | sed 's/.*://'
}

# The package database's version of partnerit-core in the container.
package_version() { # <container>
  docker exec "$1" sh -c "dpkg-query -W -f='\${Version}' partnerit-core 2>/dev/null || rpm -q --qf '%{VERSION}' partnerit-core 2>/dev/null || pacman -Q partnerit-core 2>/dev/null | sed 's/^partnerit-core //; s/-[0-9]*\$//'"
}

# The process ids of the cores that serve in the container. By command line: the core is not dumpable, so its `exe` link
# cannot be read. (`serv[e]` keeps the search from matching its own shell.)
cores() { # <container>
  docker exec "$1" sh -c 'for p in /proc/[0-9]*; do tr "\0" " " <$p/cmdline 2>/dev/null | grep -q "partnerit-core serv[e]" && echo ${p#/proc/}; done'
}
# Prints the process id of op's core, once one serves: the one that runs, or one started here.
start_core() { # <container> <core program>
  local pid
  pid=$(cores "$1")
  if [ -z "$pid" ]; then
    docker exec -d -u op -e HOME=/home/op "$1" sh -c "exec $2 serve >/tmp/serve.log 2>&1" || return 1
    for _ in $(seq 1 100); do
      docker exec "$1" grep -q serving /tmp/serve.log 2>/dev/null && pid=$(cores "$1") && break
      sleep 0.2
    done
  fi
  [ -n "$pid" ] && echo "$pid" || { docker exec "$1" cat /tmp/serve.log >&2; return 1; }
}
# Whether that process serves no longer.
core_ended() { # <container> <pid>
  ! cores "$1" | grep -qx "$2"
}

run_case() { # <case> <image> <family> <mode> <route> <install> [extra docker args]
  local case=$1 image=$2 family=$3 mode=$4 route=$5 install=$6; shift 6
  local name="partnerit-install-$RUN-$case" port
  echo "== $case ($image, install ${install:-own rights}, route $route)"
  port=$(start "$case" "$image" "$family" "$mode" "$@") || { echo "FAIL: $case: the container did not start"; FAILED=1; return; }
  if [ "$case" = offline ]; then
    docker exec "$name" ip route del default || { echo "FAIL: $case: the default route could not be removed"; FAILED=1; return; }
    if docker exec "$name" bash -c 'timeout 5 bash -c "exec 3<>/dev/tcp/140.82.121.3/443"' 2>/dev/null; then
      echo "FAIL: $case: the container still reaches the internet"; FAILED=1; return
    fi
  fi
  local admin= host=127.0.0.1 options= via=() old_pid=
  [ "$install" = elevated_login ] && admin=pitadmin
  if [ "$case" = admin ]; then
    # An older package installed by an administrator earlier, its core running in op's account.
    curl -fsSL -o "$WORK/old.deb" "https://github.com/PartnerIT-pl/partnerit/releases/download/v$OLD/partnerit-core_${OLD}_amd64.deb" \
      && docker cp "$WORK/old.deb" "$name:/tmp/old.deb" \
      && docker exec "$name" sh -c 'apt-get update -qq && apt-get install -y -qq /tmp/old.deb >/dev/null 2>&1' \
      && old_pid=$(start_core "$name" /usr/bin/partnerit-core) \
      || { echo "FAIL: $case: the older core $OLD was not installed and started"; FAILED=1; return; }
    echo "  op's core $OLD runs as process $old_pid"
  fi
  if [ "$case" = bastion ]; then
    # The computer by its container name (only the docker network resolves it), reached through the bastion.
    local jump
    jump=$(start bastion-jump debian:12 debian nosudo --network "partnerit-install-$RUN-net") || { echo "FAIL: $case: the bastion did not start"; FAILED=1; return; }
    host=$name port=22 options="ProxyJump=op@127.0.0.1:$jump" via=(-o "ProxyJump=op@127.0.0.1:$jump")
  fi
  PIT_INSTALL_OPTIONS=$options PIT_INSTALL_HOST=$host PIT_INSTALL_PORT=$port PIT_INSTALL_USER=op PIT_INSTALL_SUDO=$PASSWORD PIT_INSTALL_VERSION=$VERSION \
    PIT_INSTALL_ROUTE=$route PIT_INSTALL_SSH="$WORK/ssh" PIT_INSTALL_INSTALL=$install PIT_INSTALL_ADMIN=$admin \
    PIT_INSTALL_ADMIN_SUDO=$ADMIN_PASSWORD PIT_INSTALL_ROOT=$ROOT_PASSWORD \
    cargo test --manifest-path "$APP/src-tauri/Cargo.toml" -p partnerit-app core_install::tests::install_on_a_container -- --ignored --nocapture \
    > "$WORK/$case.log" 2>&1
  local rc=$?
  grep -E "PIT-RESULT|PIT-LINK|PIT-QUESTION|PIT-ASKED|^outcome|panicked" "$WORK/$case.log" | head -8
  local ok=1 got pkg detail
  if [ "$install" = user ]; then
    # The core in op's home, its bd and recorded version beside it. Where the login's PATH lacks ~/.local/bin (Debian,
    # Arch) a bare `partnerit-core` must fail and the link must still find the core; Fedora's ~/.bashrc puts
    # ~/.local/bin on the PATH of non-interactive logins too, so there the bare command works as well.
    got=$(docker exec -u op "$name" sh -c '~/.local/bin/partnerit-core --version' 2>&1)
    pkg=$(docker exec -u op "$name" sh -c 'cat ~/.local/lib/partnerit-core/version' 2>&1)
    local bd bare path
    bd=$(docker exec -u op "$name" sh -c 'find ~/.local/lib/partnerit-core/sidecars -name bd -type f -perm -u+x' 2>&1)
    path=$("$WORK/ssh" -p "$port" "${via[@]}" op@"$host" 'echo $PATH' 2>&1)
    "$WORK/ssh" -p "$port" "${via[@]}" op@"$host" 'partnerit-core --version' >/dev/null 2>&1
    bare=$?
    ! docker exec "$name" test -e /usr/bin/partnerit-core || { echo "  a system-wide core is installed too"; ok=0; }
    [ -n "$bd" ] || { echo "  no executable bd below ~/.local/lib/partnerit-core/sidecars"; ok=0; }
    case ":$path:" in
      *:/home/op/.local/bin:*) ;;
      *) [ "$bare" = 127 ] || { echo "  bare partnerit-core over ssh ended with $bare, not 127 (the login's PATH: $path)"; ok=0; } ;;
    esac
    grep -q "PIT-LINK found" "$WORK/$case.log" || { echo "  the link's remote command did not find the core"; ok=0; }
    detail="bd $bd; login PATH $path; bare partnerit-core over ssh: exit $bare"
    if [ "$case" = user ] && [ $rc -eq 0 ] && [ $ok = 1 ]; then
      # An update over the installed core, as of another version: the recorded version says 0.2.1, a leftover of a
      # cancelled run lies beside it; the same way again, no question. The old core runs meanwhile (the one the link
      # above started), so `stop_old_core` has one to stop (job-p4gc).
      docker exec -u op "$name" sh -c 'echo 0.2.1 > ~/.local/lib/partnerit-core/version; mkdir -p ~/.local/lib/partnerit-core.new/stale'
      local running
      running=$(start_core "$name" /home/op/.local/bin/partnerit-core) || { echo "  the core to be updated did not start"; ok=0; }
      echo "  again: before the update op's core runs as process $running"
      PIT_INSTALL_OPTIONS=$options PIT_INSTALL_HOST=$host PIT_INSTALL_PORT=$port PIT_INSTALL_USER=op PIT_INSTALL_SUDO=$PASSWORD PIT_INSTALL_VERSION=$VERSION PIT_INSTALL_ROUTE=$route \
        PIT_INSTALL_SSH="$WORK/ssh" PIT_INSTALL_INSTALL=user PIT_INSTALL_AGAIN=1 \
        cargo test --manifest-path "$APP/src-tauri/Cargo.toml" -p partnerit-app core_install::tests::install_on_a_container -- --ignored --nocapture \
        > "$WORK/$case-again.log" 2>&1 || { echo "  the update failed"; tail -40 "$WORK/$case-again.log"; ok=0; }
      grep -E "PIT-AGAIN|PIT-RESULT|PIT-LINK|stopped [0-9]+|No core runs" "$WORK/$case-again.log" | sed 's/^/  again: /'
      { grep -q "stopped $running\$" "$WORK/$case-again.log" && core_ended "$name" "$running"; } || { echo "  stop_old_core did not stop the running core $running"; ok=0; }
      echo "  again: cores serving after the update: $(cores "$name" | grep -c .)"
      pkg=$(docker exec -u op "$name" sh -c 'cat ~/.local/lib/partnerit-core/version' 2>&1)
      local bds left
      bds=$(docker exec -u op "$name" sh -c 'find ~/.local/lib -name bd -type f | wc -l' 2>&1)
      left=$(docker exec -u op "$name" sh -c 'find ~/.local -name "*.new*"' 2>&1)
      [ "$bds" = 1 ] || { echo "  $bds copies of bd below ~/.local/lib after the update"; ok=0; }
      [ -z "$left" ] || { echo "  left after the update: $left"; ok=0; }
      detail="$detail; updated from 0.2.1 to $pkg, one bd, nothing .new left"
    fi
  else
    got=$(docker exec -u op "$name" sh -c 'partnerit-core --version' 2>&1)
    pkg=$(package_version "$name")
    detail="package $pkg"
    if [ "$case" = admin ]; then
      grep -E "stopped [0-9]+|No core runs" "$WORK/$case.log" | sed 's/^/  /'
      grep -q "stop_old_core:done" "$WORK/$case.log" || { echo "  the run has no finished stop_old_core step"; ok=0; }
      core_ended "$name" "$old_pid" || { echo "  op's old core $old_pid still runs"; ok=0; }
      detail="$detail; op's core $OLD (process $old_pid) was stopped"
    fi
  fi
  # The program must answer; the version is the package's or the recorded one (every binary up to v0.2.2 reports the
  # workspace's 0.1.0, the release stamps its version into the packages only).
  if [ $rc -eq 0 ] && [ $ok = 1 ] && [ "$pkg" = "$VERSION" ] && [ "${got#partnerit-core }" != "$got" ]; then
    echo "PASS: $case: install ${install:-own rights}, route $route, version $pkg, the program says: $got ($detail)"
  else
    echo "FAIL: $case: test exit $rc, version '$pkg', the program says: $got ($detail)"
    tail -60 "$WORK/$case.log"
    FAILED=1
  fi
  docker rm -f "$name" "partnerit-install-$RUN-bastion-jump" >/dev/null 2>&1
}

for c in $CASES; do
  case $c in
    debian) run_case debian debian:12 debian sudo repository "" ;;
    fedora) run_case fedora fedora:latest fedora sudo repository "" ;;
    arch) run_case arch archlinux:latest arch sudo repository "" ;;
    offline) run_case offline debian:12 debian sudo window_download "" --cap-add NET_ADMIN ;;
    release) run_case release fedora:latest fedora sudo release_download "" ;;
    user) run_case user debian:12 debian nosudo window_download user ;;
    user-fedora) run_case user-fedora fedora:latest fedora nosudo release_download user ;;
    user-arch) run_case user-arch archlinux:latest arch nosudo release_download user ;;
    admin) run_case admin debian:12 debian admin repository elevated_login ;;
    bastion)
      docker network create "partnerit-install-$RUN-net" >/dev/null || { echo "FAIL: bastion: the network was not created"; FAILED=1; continue; }
      run_case bastion debian:12 debian nosudo window_download user --network "partnerit-install-$RUN-net" ;;
    su) run_case su debian:12 debian su window_download elevated_su ;;
    *) echo "FAIL: unknown case $c"; FAILED=1 ;;
  esac
done
exit $FAILED
