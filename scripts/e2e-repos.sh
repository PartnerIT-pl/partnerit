#!/usr/bin/env bash
# End-to-end proof of the DNF and APT repositories (scripts/repos.sh) with real package managers in containers.
#
# What it does, with a throwaway GPG key ("PartnerIT Test Key <test@invalid>") generated in a temporary directory:
#   1. Real assets of the public release v0.2.0 (downloaded read-only, cached in ~/.cache/partnerit-e2e-repos) are indexed
#      with the real asset URLs. A Fedora container installs the release package and partnerit-core from the local index
#      with repo_gpgcheck=1: dnf downloads the rpm from github.com and follows its redirect. (The real rpm files of v0.2.0
#      carry no signature, so package signatures are off in this step only.)
#   2. The same debs are indexed for a local flat repository whose package URLs redirect to the real github.com assets:
#      a Debian container installs partnerit-core through apt with the signature check on.
#   3. Signed copies of the v0.2.0 rpm files are served locally: Fedora and Rocky install partnerit-core with
#      gpgcheck=1 and repo_gpgcheck=1, Debian installs it with apt. A newer fake version v0.2.999 (a re-versioned copy of the
#      core, signed with the test key, local only) is then added to the indexes; dnf upgrade and apt upgrade pick it up.
#      The indexes carry partnerit-release too: an installed older one is upgraded, and its changed settings arrive.
#   4. Negative checks: a missing key, a wrong key, a tampered index.
# Containers are named partnerit-repos-* and removed at the end. Nothing leaves the machine except the download of the
# public v0.2.0 files and of the distributions' own packages. Run it through the memory cap:
#   scripts/run-limited.sh bash scripts/e2e-repos.sh
# Environment: PARTNERIT_E2E_KEEP=1 keeps the working directory, PARTNERIT_E2E_ROCKY=0 skips the Rocky container.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPOS="$ROOT/scripts/repos.sh"
CACHE="${PARTNERIT_E2E_CACHE:-$HOME/.cache/partnerit-e2e-repos}/v0.2.0"
REAL_URL="https://github.com/PartnerIT-pl/partnerit/releases/download"
FILES="partnerit-0.2.0-1.x86_64.rpm partnerit-core-0.2.0-1.x86_64.rpm partnerit_0.2.0_amd64.deb partnerit-core_0.2.0_amd64.deb"
PASS="test-passphrase-not-secret"
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-e2e-repos.XXXXXX")"
NET=""
fail=0
CONTAINERS=()

say() { printf '\n== %s\n' "$*"; }
check() { # <description> <command...>: runs the command, prints PASS or FAIL
  local d="$1"; shift
  if "$@" >"$W/check.out" 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d"; sed 's/^/        /' "$W/check.out" | tail -15; fail=1; fi
}
cleanup() {
  local c
  for c in "${CONTAINERS[@]:-}"; do [ -z "$c" ] || docker rm -fv "$c" >/dev/null 2>&1; done
  [ -z "$NET" ] || docker network rm "$NET" >/dev/null 2>&1
  gpgconf --homedir "$W/gnupg" --kill gpg-agent >/dev/null 2>&1 || true
  if [ "${PARTNERIT_E2E_KEEP:-0}" = 1 ]; then echo "kept: $W"; else rm -rf "$W"; fi
}
trap cleanup EXIT

command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
command -v gpg >/dev/null || { echo "gpg is required on the host (to make the throwaway key)" >&2; exit 1; }

# ---------------------------------------------------------------- the files and the throwaway key
say "real v0.2.0 assets (cache: $CACHE)"
mkdir -p "$CACHE" "$W/real" "$W/pub"
for f in $FILES; do
  [ -s "$CACHE/$f" ] || curl -fsSL -o "$CACHE/$f" "$REAL_URL/v0.2.0/$f" || { echo "cannot download $f" >&2; exit 1; }
  cp "$CACHE/$f" "$W/real/"
done
ls -l "$W/real" | sed 's/^/  /'

say "throwaway signing key"
export GNUPGHOME="$W/gnupg"; mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --pinentry-mode loopback --passphrase "$PASS" --quick-generate-key "PartnerIT Test Key <test@invalid>" rsa3072 sign 1d 2>/dev/null
gpg --batch --armor --export >"$W/pub/partnerit.gpg.asc"
PARTNERIT_GPG_PRIVATE_KEY="$(gpg --batch --pinentry-mode loopback --passphrase "$PASS" --armor --export-secret-keys 2>/dev/null)"
export PARTNERIT_GPG_PRIVATE_KEY PARTNERIT_GPG_PASSPHRASE="$PASS"
export PARTNERIT_GPG_PUBLIC_KEY_FILE="$W/pub/partnerit.gpg.asc"
unset GNUPGHOME
gpg --batch --with-colons --show-keys "$W/pub/partnerit.gpg.asc" | awk -F: '/^uid/ {print "  " $10}'
# The signed checksum file of a release directory, from its final bytes: the APT index takes only .deb files it names.
sums() { "$ROOT/scripts/checksums.sh" write "$1" SHA256SUMS-linux && "$ROOT/scripts/sign-sums.sh" "$1/SHA256SUMS-linux" >/dev/null || { echo "cannot sign the checksums of $1" >&2; exit 1; }; }
sums "$W/real"

# ---------------------------------------------------------------- the web server
# Serves $W/srv. /download/v0.2.0/ can redirect to the real github.com URL (a file named redirect-v0.2.0 in srv).
cat >"$W/server.py" <<'EOF'
import http.server, os, sys
root, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k): super().__init__(*a, directory=root, **k)
    def do_GET(self):
        marker = os.path.join(root, "redirect-v0.2.0")
        if self.path.startswith("/download/v0.2.0/") and os.path.exists(marker):
            target = "https://github.com/PartnerIT-pl/partnerit/releases/download/v0.2.0/" + self.path.rsplit("/", 1)[1]
            self.send_response(302); self.send_header("Location", target); self.end_headers(); return
        super().do_GET()
    def log_message(self, fmt, *a):
        with open(log, "a") as f: f.write(fmt % a + "\n")
srv = http.server.ThreadingHTTPServer((sys.argv[4], port), H)
srv.serve_forever()
EOF
# The server runs in a container on a network of its own: the host's firewall may not let containers reach the host.
NET="partnerit-repos-net-$$"
WEB="partnerit-repos-web-$$"
BASE="http://$WEB:8080"
docker network create "$NET" >/dev/null || { echo "cannot create a docker network" >&2; exit 1; }
mkdir -p "$W/srv"
docker run -d --name "$WEB" --network "$NET" --user "$(id -u):$(id -g)" -v "$W:$W" python:3-alpine \
  python -I "$W/server.py" "$W/srv" 8080 "$W/server.log" 0.0.0.0 >/dev/null || { echo "cannot start the web server container" >&2; exit 1; }
CONTAINERS+=("$WEB")
for _ in $(seq 1 30); do docker exec "$WEB" wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 && break; sleep 0.3; done
docker exec "$WEB" wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || { echo "the local web server did not start" >&2; docker logs "$WEB" >&2; exit 1; }
echo "  local server $BASE"

# Points the server at a prepared set: pages tree, the release assets of each version, optional redirect.
serve() { # <pages> <assets v0.2.0> [assets v0.2.999] [redirect]
  rm -rf "$W/srv"; mkdir -p "$W/srv/download"
  local p="$1"
  for x in rpm partnerit-release.rpm partnerit-release.deb partnerit.gpg.asc; do ln -s "$p/$x" "$W/srv/$x"; done
  ln -s "$p/apt-index" "$W/srv/download/apt"
  ln -s "$2" "$W/srv/download/v0.2.0"
  [ -z "${3:-}" ] || ln -s "$3" "$W/srv/download/v0.2.999"
  [ -z "${4:-}" ] || : >"$W/srv/redirect-v0.2.0"
  return 0
}

start_container() { # <name> <image>
  docker rm -fv "$1" >/dev/null 2>&1
  docker run -d --name "$1" --network "$NET" "$2" sleep 3600 >/dev/null || { echo "cannot start $1 ($2)" >&2; exit 1; }
  CONTAINERS+=("$1")
}
dx() { local c="$1"; shift; docker exec "$c" bash -c "$*"; }

# ---------------------------------------------------------------- phase 0: refusals
say "0. the script refuses without a key, with a wrong key, with unsigned rpms (more refusals: scripts/test-signing.sh)"
mkdir -p "$W/empty-assets" "$W/p0"
expect_fail() { # <description> <pattern in the output> <command...>: the command must fail and print the pattern
  local d="$1" pat="$2"; shift 2
  if "$@" >"$W/ef.out" 2>&1; then echo "  FAIL  $d (it succeeded)"; sed 's/^/        /' "$W/ef.out" | tail -8; fail=1
  elif grep -q -- "$pat" "$W/ef.out"; then echo "  PASS  $d: $(grep -m1 -- "$pat" "$W/ef.out" | cut -c1-150)"
  else echo "  FAIL  $d (no '$pat' in the output)"; sed 's/^/        /' "$W/ef.out" | tail -5; fail=1; fi
}
GNUPGHOME2="$W/gnupg2"; mkdir -m 700 "$GNUPGHOME2"
GNUPGHOME="$GNUPGHOME2" gpg --batch --quiet --passphrase '' --pinentry-mode loopback --quick-generate-key "PartnerIT Other Key <other@invalid>" rsa3072 sign 1d 2>/dev/null
OTHER="$(GNUPGHOME="$GNUPGHOME2" gpg --batch --armor --pinentry-mode loopback --passphrase '' --export-secret-keys 2>/dev/null)"
gpgconf --homedir "$GNUPGHOME2" --kill gpg-agent >/dev/null 2>&1 || true
expect_fail "no private key" "PARTNERIT_GPG_PRIVATE_KEY is not set" env PARTNERIT_GPG_PRIVATE_KEY= "$REPOS" check-key
expect_fail "public key file missing" "is missing" env PARTNERIT_GPG_PUBLIC_KEY_FILE="$W/none.asc" "$REPOS" check-key
expect_fail "private key of another key pair" "is not the key committed" env PARTNERIT_GPG_PRIVATE_KEY="$OTHER" "$REPOS" check-key
expect_fail "wrong passphrase" "cannot sign" env PARTNERIT_GPG_PASSPHRASE=wrong "$REPOS" check-key
expect_fail "unsigned rpm in a release" "is not signed with the project key" "$REPOS" update v0.2.0 --assets "$W/real" --pages "$W/p0"
check "a pre-release is not added" bash -c "$REPOS update v0.2.0-rc.1 --assets $W/real --pages $W/p0 2>&1 | grep -q 'pre-release'"

# ---------------------------------------------------------------- phase 1: dnf with the real asset URLs
say "1. dnf, real v0.2.0 asset URLs (index served locally, packages from github.com)"
export PARTNERIT_PAGES_URL="$BASE"
unset PARTNERIT_RELEASES_URL
mkdir -p "$W/p1"
"$REPOS" update v0.2.0 --assets "$W/real" --pages "$W/p1" --allow-unsigned-rpms || { echo "update failed" >&2; exit 1; }
echo "  xml:base in the index: $(zcat "$W/p1"/rpm/x86_64/repodata/*primary.xml.gz | grep -o 'xml:base="[^"]*" href="[^"]*"' | head -2 | tr '\n' ' ')"
serve "$W/p1" "$W/real"
start_container partnerit-repos-fedora-$$ fedora:latest
F=partnerit-repos-fedora-$$
dx $F "dnf install -y --nogpgcheck $BASE/partnerit-release.rpm 2>&1 | tail -3; cat /etc/yum.repos.d/partnerit.repo"
echo "-- dnf repoquery --location:"
dx $F "dnf repoquery -y --location partnerit-core partnerit 2>&1 | tail -3"
echo "-- dnf install partnerit-core (repo_gpgcheck=1; the real rpm has no signature, so gpgcheck=0 here):"
dx $F "dnf install -y --setopt=partnerit.gpgcheck=0 partnerit-core 2>&1 | grep -Ei 'partnerit|key|import|Complete|error' | head -20"
check "partnerit-core installed from the real github.com asset" dx $F "rpm -q partnerit-core && test -x /usr/bin/partnerit-core"
check "repo_gpgcheck=1 is on and the metadata refresh passes it" dx $F "grep -q '^repo_gpgcheck=1' /etc/yum.repos.d/partnerit.repo && dnf makecache --refresh -y"
docker rm -fv $F >/dev/null

# ---------------------------------------------------------------- phase 2: apt, packages through a redirect to github.com
say "2. apt, flat repository; package URLs redirect to the real github.com assets"
export PARTNERIT_RELEASES_URL="$BASE/download"
mkdir -p "$W/p2"
"$REPOS" update v0.2.0 --assets "$W/real" --pages "$W/p2" --allow-unsigned-rpms || { echo "update failed" >&2; exit 1; }
serve "$W/p2" "$W/real" "" redirect
: >"$W/server.log"
start_container partnerit-repos-debian-$$ debian:stable-slim
D=partnerit-repos-debian-$$
dx $D "apt-get update -qq >/dev/null && apt-get install -y -qq curl ca-certificates >/dev/null 2>&1; curl -fsSLO $BASE/partnerit-release.deb && apt-get install -y ./partnerit-release.deb 2>&1 | tail -2; cat /etc/apt/sources.list.d/partnerit.sources"
echo "-- apt-get update; apt-get install partnerit-core:"
dx $D "apt-get update 2>&1 | grep -i partnerit; apt-get install -y partnerit-core 2>&1 | grep -Ei 'partnerit|Get:|error|warn' | head"
check "partnerit-core installed through apt, packages from github.com" dx $D "dpkg -s partnerit-core | grep -E '^(Status|Version)' && test -x /usr/bin/partnerit-core"
check "the server redirected the deb to github.com" grep -q 'GET /download/v0.2.0/partnerit-core_0.2.0_amd64.deb' "$W/server.log"
docker rm -fv $D >/dev/null

# ---------------------------------------------------------------- phase 3: signed, local, upgrade
say "3. signed rpm files, signature checks on, then an upgrade to a newer (fake) version"
export PARTNERIT_RELEASES_URL="$BASE/download"
mkdir -p "$W/a1" "$W/p3"
cp "$W"/real/* "$W/a1/"
"$REPOS" sign-rpms "$W/a1"; sums "$W/a1"
"$REPOS" update v0.2.0 --assets "$W/a1" --pages "$W/p3" || { echo "update failed" >&2; exit 1; }
serve "$W/p3" "$W/a1"
start_container partnerit-repos-fedora-$$ fedora:latest
start_container partnerit-repos-debian-$$ debian:stable-slim
[ "${PARTNERIT_E2E_ROCKY:-1}" = 0 ] || start_container partnerit-repos-rocky-$$ rockylinux:9
dx $D "apt-get update -qq >/dev/null && apt-get install -y -qq curl ca-certificates >/dev/null 2>&1; curl -fsSLO $BASE/partnerit-release.deb && apt-get install -y ./partnerit-release.deb >/dev/null 2>&1 && apt-get update 2>&1 | grep -i partnerit; apt-get install -y partnerit-core 2>&1 | grep -E '^(Get|Setting up|Selecting)' | head -4"
check "apt: partnerit-core 0.2.0 installed, signature checks on" dx $D "dpkg-query -W -f='\${Version}\n' partnerit-core | grep -x 0.2.0"
for R in fedora rocky; do
  C=partnerit-repos-$R-$$
  docker inspect "$C" >/dev/null 2>&1 || continue
  echo "-- $R: dnf install partnerit-release, then partnerit-core (gpgcheck=1, repo_gpgcheck=1)"
  dx $C "dnf install -y --nogpgcheck $BASE/partnerit-release.rpm >/dev/null 2>&1; grep -E 'gpgcheck|baseurl' /etc/yum.repos.d/partnerit.repo; dnf install -y partnerit-core 2>&1 | grep -Ei 'importing|key|partnerit-core|Complete|error' | head -12"
  dx $C "rpm -q --qf 'signature of the installed package: %{RSAHEADER:pgpsig}%{SIGPGP:pgpsig}\n' partnerit-core"
  check "$R: partnerit-core 0.2.0 installed with signature checks on" dx $C "rpm -q partnerit-core | grep 0.2.0 && rpm -q --qf '%{RSAHEADER:pgpsig}%{SIGPGP:pgpsig}' partnerit-core | grep -q 'Key ID'"
done

# An older partnerit-release, as hosts have it from before the package was in the repositories: the same script with the
# version and the metadata_expire line of 1.0.
say "3a. hosts with an older partnerit-release receive the current one from the repository"
RELV="$(sed -n 's/^RELEASE_PKG_VERSION="\(.*\)"$/\1/p' "$REPOS")"
mkdir -p "$W/oldroot/scripts" "$W/oldroot/packaging" "$W/old"
cp -r "$ROOT/scripts/repos" "$ROOT/scripts/tool-image.sh" "$W/oldroot/scripts/"
sed -e 's/^RELEASE_PKG_VERSION=.*/RELEASE_PKG_VERSION="1.0"/' -e '/^metadata_expire=/d' "$REPOS" >"$W/oldroot/scripts/repos.sh"
chmod +x "$W/oldroot/scripts/repos.sh"
"$W/oldroot/scripts/repos.sh" release-packages "$W/old" || { echo "cannot build the old partnerit-release" >&2; exit 1; }
for x in rpm deb; do cp "$W/old/partnerit-release.$x" "$W/a1/old-release.$x"; done
for R in fedora rocky; do
  C=partnerit-repos-$R-$$
  docker inspect "$C" >/dev/null 2>&1 || continue
  dx $C "dnf remove -y --noautoremove partnerit-release >/dev/null 2>&1 || rpm -e partnerit-release; rpm -i --nosignature $BASE/download/v0.2.0/old-release.rpm"
  check "$R: the old partnerit-release 1.0 is installed, without metadata_expire" dx $C "rpm -q partnerit-release | grep -- '-1.0-1' && ! grep metadata_expire /etc/yum.repos.d/partnerit.repo"
  dx $C "dnf upgrade -y --refresh 2>&1 | grep -Ei 'partnerit|error|nothing' | head -12"
  check "$R: dnf upgrade brought partnerit-release $RELV with metadata_expire" dx $C "rpm -q partnerit-release | grep -- '-$RELV-1' && grep -x metadata_expire=6h /etc/yum.repos.d/partnerit.repo"
done
dx $D "curl -fsSLO $BASE/download/v0.2.0/old-release.deb; dpkg -i old-release.deb 2>&1 | tail -1; apt-get update 2>&1 | grep -i partnerit; apt-get upgrade -y 2>&1 | grep -Ei 'partnerit|error' | head -8"
check "apt: apt upgrade brought partnerit-release $RELV" dx $D "dpkg-query -W -f='\${Version}\n' partnerit-release | grep -x '$RELV'"
rm -f "$W"/a1/old-release.*

say "3b. publish a fake newer version v0.2.999 (re-versioned copy of the core, signed with the test key, local only)"
mkdir -p "$W/a2" "$W/fake"
cp "$W/real/partnerit-core_0.2.0_amd64.deb" "$W/fake/"
cp "$W/real/partnerit-core-0.2.0-1.x86_64.rpm" "$W/fake/"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$W/fake:/fake" -v "$W/a2:/out" partnerit-repos-tools:local bash -ec '
  cd /tmp && rm -rf d && mkdir d && dpkg-deb -R /fake/partnerit-core_0.2.0_amd64.deb d
  sed -i "s/^Version: .*/Version: 0.2.999/" d/DEBIAN/control
  dpkg-deb --root-owner-group -Zxz -b d /out/partnerit-core_0.2.999_amd64.deb >/dev/null
  mkdir -p root && dpkg-deb -x /fake/partnerit-core_0.2.0_amd64.deb root
  cat >fake.spec <<SPEC
Name: partnerit-core
Version: 0.2.999
Release: 1
Summary: fake newer partnerit-core for the repository test
License: AGPL-3.0-only
AutoReqProv: no
%global debug_package %{nil}
%global __os_install_post %{nil}
%description
fake
%install
install -Dm755 /tmp/root/usr/bin/partnerit-core %{buildroot}/usr/bin/partnerit-core
%files
/usr/bin/partnerit-core
SPEC
  # The second architecture is only metadata here (the same files relabelled): no container installs it.
  for a in x86_64 aarch64; do
    rpmbuild -bb --quiet --target $a --define "_topdir /tmp/rb" --define "_dbpath /tmp/rpmdb" fake.spec >/dev/null
    cp /tmp/rb/RPMS/$a/partnerit-core-0.2.999-1.$a.rpm /out/
  done
  sed -i "s/^Architecture: .*/Architecture: arm64/" d/DEBIAN/control
  dpkg-deb --root-owner-group -Zxz -b d /out/partnerit-core_0.2.999_arm64.deb >/dev/null'
ls "$W/a2" | sed 's/^/  /'
"$REPOS" sign-rpms "$W/a2"; sums "$W/a2"
sum_release() { cat "$W"/p3/rpm/noarch/*.rpm "$W"/p3/apt-index/*.deb | sha256sum; }
before="$(sum_release)"
"$REPOS" update v0.2.999 --assets "$W/a2" --pages "$W/p3" || { echo "update failed" >&2; exit 1; }
check "a second release keeps the published partnerit-release files" test "$(sum_release)" = "$before"
sed 's/^metadata_expire=6h/metadata_expire=5h/' "$REPOS" >"$W/oldroot/scripts/repos.sh"
cp -r "$W/p3" "$W/p3c"
expect_fail "a changed partnerit-release without a new version is refused" "raise RELEASE_PKG_VERSION" "$W/oldroot/scripts/repos.sh" update v0.2.999 --assets "$W/a2" --pages "$W/p3c"
serve "$W/p3" "$W/a1" "$W/a2"
for R in fedora rocky; do
  C=partnerit-repos-$R-$$
  docker inspect "$C" >/dev/null 2>&1 || continue
  echo "-- $R: dnf upgrade"
  dx $C "dnf upgrade -y --refresh 2>&1 | grep -Ei 'partnerit|error|nothing' | head -12"
  check "$R: dnf upgrade moved partnerit-core to 0.2.999" dx $C "rpm -q partnerit-core | grep 0.2.999"
done
echo "-- debian: apt-get update; apt-get upgrade"
dx $D "apt-get update 2>&1 | grep -i partnerit; apt-get upgrade -y 2>&1 | grep -Ei 'partnerit|error' | head -8"
check "apt: apt upgrade moved partnerit-core to 0.2.999" dx $D "dpkg-query -W -f='\${Version}\n' partnerit-core | grep -x 0.2.999"
# 2 packages of v0.2.0 (window, core) + the fake core for amd64 and arm64 + partnerit-release; rpm: the same per architecture.
check "apt index lists v0.2.0, v0.2.999 and partnerit-release once, both architectures (5 stanzas)" bash -c "test \$(grep -c '^Package: ' $W/p3/apt-index/Packages) = 5 && grep -q '^Architecture: arm64' $W/p3/apt-index/Packages && grep -q '^Architecture: amd64' $W/p3/apt-index/Packages"
check "dnf x86_64 index lists v0.2.0 (2), v0.2.999 (1) and partnerit-release once" bash -c "test \$(zcat $W/p3/rpm/x86_64/repodata/*primary.xml.gz | grep -c '<name>partnerit') = 4"
check "dnf aarch64 index exists, lists the aarch64 package and is signed" bash -c "zcat $W/p3/rpm/aarch64/repodata/*primary.xml.gz | grep -q '<arch>aarch64</arch>' && test -s $W/p3/rpm/aarch64/repodata/repomd.xml.asc"

# ---------------------------------------------------------------- phase 4: tampering
say "4. a tampered index is refused (signature checks are really on)"
docker exec partnerit-repos-debian-$$ true && D=partnerit-repos-debian-$$
cp -r "$W/p3" "$W/p4"
serve "$W/p4" "$W/a1" "$W/a2"
sed -i 's/^Origin: PartnerIT/Origin: Evil/' "$W/p4/apt-index/InRelease" "$W/p4/apt-index/Release"
printf 'x' >>"$W/p4/rpm/x86_64/repodata/repomd.xml"
expect_fail "apt refuses a tampered InRelease" "BADSIG\\|not signed\\|^E:" dx $D "apt-get -o APT::Update::Error-Mode=any update 2>&1"
C=partnerit-repos-fedora-$$
expect_fail "dnf refuses a tampered repomd.xml (repo_gpgcheck): the repository is dropped, its packages cannot be installed" "GPG\\|signature\\|rror" dx $C "dnf install -y --refresh partnerit 2>&1"
rm -rf "$W/p4"

say "result"
if [ "$fail" = 0 ]; then echo "all checks passed"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
