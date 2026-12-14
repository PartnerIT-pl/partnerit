#!/usr/bin/env bash
# End-to-end test of installing partnerit-core on another computer from the window (job-uxx7, `src/core_install`):
# probe, plan and install of a published version over SSH, against fresh containers, and `partnerit-core --version` on
# the computer afterwards. Prints one PASS:/FAIL: line per case and exits 0 only when all pass.
#
# The containers (named partnerit-install-<run>-<case>, <run> being the process id; SSH published on 127.0.0.1 only;
# removed at the end and after a failure): each is a fresh image with sshd and sudo added, and the account `op` with
# the test's key and the visibly fake password below, which sudo asks for (key login, sudo with a password).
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
#
# Usage: scripts/run-limited.sh bash partnerit-app/tests/e2e-core-install.sh
#   PARTNERIT_E2E_ONLY="debian offline"   run only these cases
#   PIT_INSTALL_VERSION=0.2.2             the published version to install (default 0.2.2)
set -u
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
RUN=$$
VERSION="${PIT_INSTALL_VERSION:-0.2.2}"
# Visibly fake: the test account's password, which sudo asks for in the containers.
PASSWORD="fake-sudo-pw-0001"
WORK="$(mktemp -d /tmp/pit-install-XXXXXX)"
CASES="${PARTNERIT_E2E_ONLY:-debian fedora arch offline release}"
FAILED=0

cleanup() {
  docker ps -aq --filter "name=partnerit-install-$RUN-" | xargs -r docker rm -f >/dev/null 2>&1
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

# The set-up inside a container: sshd, sudo, the account; then sshd in the foreground.
setup() { # <family>
  local family=$1
  cat <<EOF
set -e
case $family in
  debian) export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq openssh-server sudo iproute2 >/dev/null; mkdir -p /run/sshd; useradd -m -s /bin/bash -G sudo op ;;
  fedora) dnf install -y -q openssh-server sudo iproute >/dev/null; useradd -m -G wheel op ;;
  arch) pacman -Sy --noconfirm --needed openssh sudo iproute2 >/dev/null; useradd -m -G wheel op; echo '%wheel ALL=(ALL:ALL) ALL' > /etc/sudoers.d/wheel ;;
esac
echo 'op:$PASSWORD' | chpasswd
mkdir -p /home/op/.ssh; echo '$PUB' > /home/op/.ssh/authorized_keys
chown -R op /home/op/.ssh; chmod 700 /home/op/.ssh; chmod 600 /home/op/.ssh/authorized_keys
ssh-keygen -A
touch /ready
exec /usr/sbin/sshd -D -e
EOF
}

start() { # <case> <image> <family> [extra docker args]
  local name="partnerit-install-$RUN-$1" image=$2 family=$3; shift 3
  docker run -d --name "$name" -p 127.0.0.1::22 "$@" "$image" sh -c "$(setup "$family")" >/dev/null || return 1
  for _ in $(seq 1 300); do
    docker exec "$name" test -e /ready 2>/dev/null && break
    sleep 1
  done
  docker exec "$name" test -e /ready || { docker logs "$name" | tail -20; return 1; }
  sleep 1
  docker port "$name" 22/tcp | head -1 | sed 's/.*://'
}

run_case() { # <case> <image> <family> <route> [extra docker args]
  local case=$1 image=$2 family=$3 route=$4; shift 4
  local name="partnerit-install-$RUN-$case" port
  echo "== $case ($image, route $route)"
  port=$(start "$case" "$image" "$family" "$@") || { echo "FAIL: $case: the container did not start"; FAILED=1; return; }
  if [ "$case" = offline ]; then
    docker exec "$name" ip route del default || { echo "FAIL: $case: the default route could not be removed"; FAILED=1; return; }
    if docker exec "$name" bash -c 'timeout 5 bash -c "exec 3<>/dev/tcp/140.82.121.3/443"' 2>/dev/null; then
      echo "FAIL: $case: the container still reaches the internet"; FAILED=1; return
    fi
  fi
  PIT_INSTALL_HOST=127.0.0.1 PIT_INSTALL_PORT=$port PIT_INSTALL_USER=op PIT_INSTALL_SUDO=$PASSWORD PIT_INSTALL_VERSION=$VERSION \
    PIT_INSTALL_ROUTE=$route PIT_INSTALL_SSH="$WORK/ssh" \
    cargo test --manifest-path "$APP/src-tauri/Cargo.toml" -p partnerit-app core_install::tests::install_on_a_container -- --ignored --nocapture \
    > "$WORK/$case.log" 2>&1
  local rc=$?
  # The program must answer; the version is the package's (every binary up to v0.2.2 reports the workspace's 0.1.0,
  # the release stamps its version into the packages only).
  local got pkg
  got=$(docker exec -u op "$name" sh -c 'partnerit-core --version' 2>&1)
  pkg=$(docker exec "$name" sh -c "dpkg-query -W -f='\${Version}' partnerit-core 2>/dev/null || rpm -q --qf '%{VERSION}' partnerit-core 2>/dev/null || pacman -Q partnerit-core 2>/dev/null | sed 's/^partnerit-core //; s/-[0-9]*\$//'")
  grep -E "PIT-RESULT|^outcome|panicked" "$WORK/$case.log" | head -5
  if [ $rc -eq 0 ] && [ "$pkg" = "$VERSION" ] && [ "${got#partnerit-core }" != "$got" ]; then
    echo "PASS: $case: route $route, package $pkg, the program says: $got"
  else
    echo "FAIL: $case: test exit $rc, package '$pkg', the program says: $got"
    tail -60 "$WORK/$case.log"
    FAILED=1
  fi
  docker rm -f "$name" >/dev/null 2>&1
}

for c in $CASES; do
  case $c in
    debian) run_case debian debian:12 debian repository ;;
    fedora) run_case fedora fedora:latest fedora repository ;;
    arch) run_case arch archlinux:latest arch repository ;;
    offline) run_case offline debian:12 debian window_download --cap-add NET_ADMIN ;;
    release) run_case release fedora:latest fedora release_download ;;
    *) echo "FAIL: unknown case $c"; FAILED=1 ;;
  esac
done
exit $FAILED
