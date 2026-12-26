#!/usr/bin/env bash
# End-to-end proof of the Arch Linux packages and the pacman repository (scripts/arch.sh) with real pacman in containers.
#
# What it does, with a throwaway GPG key ("PartnerIT Test Key <test@invalid>") generated in a temporary directory:
#   1. The .deb files of the public release v0.3.0 (downloaded read-only, cached in ~/.cache/partnerit-e2e-repos, the cache
#      of scripts/e2e-repos.sh) are repackaged by scripts/arch.sh into partnerit and partnerit-core, signed, and indexed
#      with repo-add --sign into the repository of x86_64.
#   2. The repository is served by a local web server that answers like GitHub does: every file URL redirects (302) to a
#      storage URL with another name and a query string. An archlinux container gets the pacman.conf stanza of the README
#      with SigLevel = Required. Without the key it refuses the database; after pacman-key --add and --lsign-key it installs
#      partnerit-core. A second container installs the window (partnerit) and checks that no library is missing.
#   3. A fake newer partnerit-core 0.3.999 (a re-versioned copy, signed with the test key, local only) for x86_64 and for
#      aarch64 (the second architecture is only metadata here) is added to the repositories: pacman -Sy partnerit-core
#      upgrades it. The aarch64 packages carry arch = aarch64, the database of that architecture is signed.
#   4. Negative checks: a tampered database, a tampered package, a package without signature, a package signed with another
#      key, a missing key.
#   5. The AUR recipes for the public release v0.3.0, whose checksum files the real project key signed.
# Containers are named partnerit-arch-* and removed at the end. Nothing leaves the machine except the download of the public
# v0.3.0 files and of Arch Linux's own packages. Run it through the memory cap:
#   scripts/run-limited.sh bash scripts/e2e-arch.sh
# Environment: PARTNERIT_E2E_KEEP=1 keeps the working directory, PARTNERIT_E2E_WINDOW=0 skips the install of the window.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH_SH="$ROOT/scripts/arch.sh"
AUR_SH="$ROOT/scripts/aur.sh"
CACHE="${PARTNERIT_E2E_CACHE:-$HOME/.cache/partnerit-e2e-repos}/v0.3.0"
REAL_URL="https://github.com/PartnerIT-pl/partnerit/releases/download"
FILES="partnerit_0.3.0_amd64.deb partnerit-core_0.3.0_amd64.deb"
PASS="test-passphrase-not-secret"
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-e2e-arch.XXXXXX")"
NET=""
fail=0
CONTAINERS=()

say() { printf '\n== %s\n' "$*"; }
check() { # <description> <command...>: runs the command, prints PASS or FAIL
  local d="$1"; shift
  if "$@" >"$W/check.out" 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d"; sed 's/^/        /' "$W/check.out" | tail -15; fail=1; fi
}
expect_fail() { # <description> <pattern in the output> <command...>: the command must fail and print the pattern
  local d="$1" pat="$2"; shift 2
  if "$@" >"$W/ef.out" 2>&1; then echo "  FAIL  $d (it succeeded)"; sed 's/^/        /' "$W/ef.out" | tail -8; fail=1
  elif grep -qi -- "$pat" "$W/ef.out"; then echo "  PASS  $d: $(grep -i -m1 -- "$pat" "$W/ef.out" | cut -c1-160)"
  else echo "  FAIL  $d (no '$pat' in the output)"; sed 's/^/        /' "$W/ef.out" | tail -6; fail=1; fi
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
say "real v0.3.0 .deb files (cache: $CACHE)"
mkdir -p "$CACHE" "$W/real" "$W/pub"
for f in $FILES; do
  [ -s "$CACHE/$f" ] || curl -fsSL -o "$CACHE/$f" "$REAL_URL/v0.3.0/$f" || { echo "cannot download $f" >&2; exit 1; }
  cp "$CACHE/$f" "$W/real/"
done
ls -l "$W/real" | sed 's/^/  /'

say "throwaway signing key"
export GNUPGHOME="$W/gnupg"; mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --pinentry-mode loopback --passphrase "$PASS" --quick-generate-key "PartnerIT Test Key <test@invalid>" rsa3072 sign 1d 2>/dev/null
gpg --batch --armor --export >"$W/pub/partnerit.gpg.asc"
FPR="$(gpg --batch --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')"
PARTNERIT_GPG_PRIVATE_KEY="$(gpg --batch --pinentry-mode loopback --passphrase "$PASS" --armor --export-secret-keys 2>/dev/null)"
export PARTNERIT_GPG_PRIVATE_KEY PARTNERIT_GPG_PASSPHRASE="$PASS"
export PARTNERIT_GPG_PUBLIC_KEY_FILE="$W/pub/partnerit.gpg.asc"
unset GNUPGHOME
echo "  $(gpg --batch --with-colons --show-keys "$W/pub/partnerit.gpg.asc" | awk -F: '/^uid/ {print $10}') $FPR"

# ---------------------------------------------------------------- the web server
# Serves $W/srv. A request for /download/<tag>/<file> is answered with a 302 to /storage/<token>?... (the way github.com
# redirects a release asset to its storage), and the storage URL serves the file under a name that is not the package's.
cat >"$W/server.py" <<'EOF'
import hashlib, http.server, os, sys, urllib.parse
root, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k): super().__init__(*a, directory=root, **k)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path.startswith("/download/"):
            f = os.path.realpath(os.path.join(root, u.path.lstrip("/")))
            if os.path.isfile(f):
                token = hashlib.sha1(u.path.encode()).hexdigest()
                self.send_response(302); self.send_header("Location", "/storage/" + token + "?X-Amz-Signature=fake"); self.end_headers(); return
        if u.path.startswith("/storage/"):
            token = u.path.rsplit("/", 1)[1]
            for d, _, files in os.walk(os.path.join(root, "download"), followlinks=True):
                for n in files:
                    rel = "/" + os.path.relpath(os.path.join(d, n), root)
                    if hashlib.sha1(rel.encode()).hexdigest() == token:
                        self.path = rel; return super().do_GET()
            self.send_error(404); return
        super().do_GET()
    def log_message(self, fmt, *a):
        with open(log, "a") as f: f.write(fmt % a + "\n")
srv = http.server.ThreadingHTTPServer((sys.argv[4], port), H)
srv.serve_forever()
EOF
NET="partnerit-arch-net-$$"
WEB="partnerit-arch-web-$$"
BASE="http://$WEB:8080"
docker network create "$NET" >/dev/null || { echo "cannot create a docker network" >&2; exit 1; }
mkdir -p "$W/srv/download"
docker run -d --name "$WEB" --network "$NET" --user "$(id -u):$(id -g)" -v "$W:$W" python:3-alpine \
  python -I "$W/server.py" "$W/srv" 8080 "$W/server.log" 0.0.0.0 >/dev/null || { echo "cannot start the web server container" >&2; exit 1; }
CONTAINERS+=("$WEB")
for _ in $(seq 1 30); do docker exec "$WEB" wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 && break; sleep 0.3; done
docker exec "$WEB" wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || { echo "the local web server did not start" >&2; docker logs "$WEB" >&2; exit 1; }
echo "  local server $BASE"

# <repo>/<arch>/ is what the workflow uploads to the release arch-<arch>: serve it at /download/arch-<arch>/.
serve() { # <repo dir>
  rm -rf "$W/srv/download"; mkdir -p "$W/srv/download"
  local a
  for a in x86_64 aarch64; do [ ! -d "$1/$a" ] || ln -s "$1/$a" "$W/srv/download/arch-$a"; done
}
start_container() { # <name>
  docker rm -fv "$1" >/dev/null 2>&1
  docker run -d --name "$1" --network "$NET" archlinux:latest sleep 3600 >/dev/null || { echo "cannot start $1" >&2; exit 1; }
  CONTAINERS+=("$1")
}
dx() { local c="$1"; shift; docker exec "$c" bash -c "$*"; }
# The setup of the README: the repository in pacman.conf, the key in pacman's keyring.
conf_repo() { # <container>
  dx "$1" "printf '\n[partnerit]\nSigLevel = Required\nServer = $BASE/download/arch-\$arch\n' >>/etc/pacman.conf; curl -fsSL -o /tmp/partnerit.gpg.asc $BASE/partnerit.gpg.asc 2>/dev/null || true"
}
init_keyring() { dx "$1" "pacman-key --init >/dev/null 2>&1; pacman-key --populate archlinux >/dev/null 2>&1"; }
trust_key() { # <container>: the two commands of the README
  dx "$1" "pacman-key --add /tmp/partnerit.gpg.asc >/dev/null 2>&1; pacman-key --lsign-key $FPR >/dev/null 2>&1"
}
cp "$W/pub/partnerit.gpg.asc" "$W/srv/partnerit.gpg.asc"

# ---------------------------------------------------------------- phase 0: refusals of the script
say "0. the script refuses without a key, with a wrong key, with unsigned packages"
mkdir -p "$W/empty" "$W/r0"
GNUPGHOME2="$W/gnupg2"; mkdir -m 700 "$GNUPGHOME2"
GNUPGHOME="$GNUPGHOME2" gpg --batch --quiet --passphrase '' --pinentry-mode loopback --quick-generate-key "PartnerIT Other Key <other@invalid>" rsa3072 sign 1d 2>/dev/null
OTHER="$(GNUPGHOME="$GNUPGHOME2" gpg --batch --armor --pinentry-mode loopback --passphrase '' --export-secret-keys 2>/dev/null)"
gpgconf --homedir "$GNUPGHOME2" --kill gpg-agent >/dev/null 2>&1 || true
expect_fail "no private key" "PARTNERIT_GPG_PRIVATE_KEY is not set" env PARTNERIT_GPG_PRIVATE_KEY= "$ARCH_SH" check-key
expect_fail "private key of another key pair" "is not the key committed" env PARTNERIT_GPG_PRIVATE_KEY="$OTHER" "$ARCH_SH" check-key
expect_fail "wrong passphrase" "cannot sign" env PARTNERIT_GPG_PASSPHRASE=wrong "$ARCH_SH" check-key

# ---------------------------------------------------------------- phase 1: build, sign, index
say "1. repackage the v0.3.0 .deb files, sign, repo-add --sign"
mkdir -p "$W/pk1" "$W/repo"
"$ARCH_SH" build v0.3.0 --assets "$W/real" --out "$W/pk1" || { echo "build failed" >&2; exit 1; }
expect_fail "an unsigned package is refused by update" "has no signature" "$ARCH_SH" update v0.3.0 --assets "$W/pk1" --repo "$W/r0"
check "the pre-release is not added" bash -c "$ARCH_SH update v0.4.0-rc.1 --assets $W/pk1 --repo $W/r0 2>&1 | grep -q 'pre-release'"
"$ARCH_SH" sign "$W/pk1" || { echo "sign failed" >&2; exit 1; }
expect_fail "a package signed with another key is refused" "other than the project key\\|signature is not valid" bash -c "
  mkdir -p $W/pk-other && cp $W/pk1/partnerit-core-0.3.0-1-x86_64.pkg.tar.zst $W/pk-other/ &&
  GNUPGHOME=$GNUPGHOME2 gpg --batch --quiet --detach-sign --no-armor -o $W/pk-other/partnerit-core-0.3.0-1-x86_64.pkg.tar.zst.sig $W/pk-other/partnerit-core-0.3.0-1-x86_64.pkg.tar.zst &&
  $ARCH_SH update v0.3.0 --assets $W/pk-other --repo $W/r0"
"$ARCH_SH" update v0.3.0 --assets "$W/pk1" --repo "$W/repo" || { echo "update failed" >&2; exit 1; }
echo "  files for the release arch-x86_64:"; ls -l "$W/repo/x86_64" | sed 's/^/    /'
echo "  kept: $(tr '\n' ' ' <"$W/repo/x86_64.keep")"
serve "$W/repo"

# ---------------------------------------------------------------- phase 2: pacman, signature checks on
say "2. pacman in an archlinux container, SigLevel = Required, files served through redirects"
C=partnerit-arch-core-$$
start_container "$C"
conf_repo "$C"; init_keyring "$C"
dx "$C" "curl -fsS -o /dev/null -w 'asset URL answers %{http_code}, final URL %{url_effective}\n' -L $BASE/download/arch-x86_64/partnerit.db"
echo "-- the key is not trusted yet: pacman -Sy must refuse the database"
expect_fail "unknown key: the database is refused" "signature\\|unknown trust\\|failed" dx "$C" "pacman -Sy --noconfirm partnerit-core 2>&1"
trust_key "$C"
echo "-- pacman -Sy partnerit-core (SigLevel = Required):"
dx "$C" "pacman -Sy --noconfirm partnerit-core 2>&1 | grep -Ei 'partnerit|signature|key|error|installing|resolving' | head -20"
check "partnerit-core 0.3.0 installed and runs" dx "$C" "pacman -Q partnerit-core | grep -x 'partnerit-core 0.3.0-1' && test -x /usr/bin/partnerit-core && pacman -Qi partnerit-core | grep -E '^(Name|Version|Architecture|Packager|Depends On|Validated By)'"
check "the package was validated by signature (not only by checksum)" dx "$C" "pacman -Qi partnerit-core | grep -E '^Validated By' | grep -q Signature"
check "the redirects were followed (storage URLs were requested)" grep -q 'GET /storage/' "$W/server.log"
check "the licence is installed" dx "$C" "test -s /usr/share/licenses/partnerit-core/LICENSE"

if [ "${PARTNERIT_E2E_WINDOW:-1}" != 0 ]; then
  echo "-- a second container: the window (partnerit), whose dependencies come from the official repositories"
  CW=partnerit-arch-window-$$
  start_container "$CW"; conf_repo "$CW"; init_keyring "$CW"; trust_key "$CW"
  dx "$CW" "pacman -Sy --noconfirm partnerit 2>&1 | grep -Ei 'partnerit|webkit2gtk|error|conflict' | head -8"
  check "partnerit installed" dx "$CW" "pacman -Q partnerit && test -x /usr/bin/partnerit-app && test -f /usr/share/applications/partnerit.desktop && test -f /usr/share/licenses/partnerit/LICENSE"
  check "no shared library of the window is missing (the dependency names are right)" bash -c "docker exec $CW bash -c 'ldd /usr/bin/partnerit-app | grep \"not found\"; test \$? -ne 0'"
  echo "  desktop entry installed by the package:"
  dx "$CW" "sed 's/^/    /' /usr/share/applications/partnerit.desktop"
  docker rm -fv "$CW" >/dev/null
fi

# ---------------------------------------------------------------- phase 3: an upgrade, both architectures
say "3. a newer (fake) partnerit-core 0.3.999 for x86_64 and aarch64"
mkdir -p "$W/fake" "$W/a2" "$W/pk2"
. "$ROOT/scripts/tool-image.sh"
tool_image partnerit-repos-tools:local "$ROOT/scripts/repos" || { echo "cannot build the image that makes the fake debs" >&2; exit 1; }
cp "$W/real/partnerit-core_0.3.0_amd64.deb" "$W/fake/"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$W/fake:/fake" -v "$W/a2:/out" partnerit-repos-tools:local bash -ec '
  cd /tmp && rm -rf d && mkdir d && dpkg-deb -R /fake/partnerit-core_0.3.0_amd64.deb d
  sed -i "s/^Version: .*/Version: 0.3.999/" d/DEBIAN/control
  dpkg-deb --root-owner-group -Zxz -b d /out/partnerit-core_0.3.999_amd64.deb >/dev/null
  sed -i "s/^Architecture: .*/Architecture: arm64/" d/DEBIAN/control
  dpkg-deb --root-owner-group -Zxz -b d /out/partnerit-core_0.3.999_arm64.deb >/dev/null' \
  || { echo "cannot make the fake debs" >&2; exit 1; }
"$ARCH_SH" build v0.3.999 --assets "$W/a2" --out "$W/pk2" || { echo "build failed" >&2; exit 1; }
"$ARCH_SH" sign "$W/pk2" >/dev/null || { echo "sign failed" >&2; exit 1; }
"$ARCH_SH" update v0.3.999 --assets "$W/pk2" --repo "$W/repo" || { echo "update failed" >&2; exit 1; }
echo "  kept (x86_64): $(tr '\n' ' ' <"$W/repo/x86_64.keep")"
check "the superseded core 0.3.0 is no longer kept, the window 0.3.0 still is" bash -c "! grep -q 'partnerit-core-0.3.0' $W/repo/x86_64.keep && grep -q '^partnerit-0.3.0-1-x86_64.pkg.tar.zst$' $W/repo/x86_64.keep && grep -q 'partnerit-core-0.3.999' $W/repo/x86_64.keep"
check "the aarch64 package says arch = aarch64" bash -c "docker run --rm -v $W/pk2:/p:ro archlinux:latest bash -c \"bsdtar -xOf /p/partnerit-core-0.3.999-1-aarch64.pkg.tar.zst .PKGINFO | grep -x 'arch = aarch64'\""
check "the aarch64 repository exists, its database and package are signed" bash -c "test -s $W/repo/aarch64/partnerit.db.sig && test -s $W/repo/aarch64/partnerit-core-0.3.999-1-aarch64.pkg.tar.zst.sig"
serve "$W/repo"
echo "-- pacman -Sy partnerit-core (upgrade):"
dx "$C" "pacman -Sy --noconfirm partnerit-core 2>&1 | grep -Ei 'partnerit|upgrading|error' | head"
check "pacman upgraded partnerit-core to 0.3.999" dx "$C" "pacman -Q partnerit-core | grep -x 'partnerit-core 0.3.999-1'"

# ---------------------------------------------------------------- phase 4: tampering
say "4. tampering is refused (signature checks are really on)"
cp -r "$W/repo" "$W/repo4"
serve "$W/repo4"
printf 'x' >>"$W/repo4/x86_64/partnerit.db"
expect_fail "a tampered database is refused" "signature\\|corrupt\\|invalid\\|failed" dx "$C" "pacman -Syy --noconfirm 2>&1"
cp -r "$W/repo" "$W/repo5"; serve "$W/repo5"
cp "$W/repo5/x86_64/partnerit-core-0.3.999-1-x86_64.pkg.tar.zst" "$W/pk-tampered.zst"
printf 'x' >>"$W/repo5/x86_64/partnerit-core-0.3.999-1-x86_64.pkg.tar.zst"
dx "$C" "pacman -Rdd --noconfirm partnerit-core >/dev/null 2>&1; rm -f /var/cache/pacman/pkg/partnerit-core*; pacman -Syy --noconfirm partnerit-core" >"$W/t5.out" 2>&1
if pacman_q="$(docker exec "$C" pacman -Q partnerit-core 2>&1)"; then echo "  FAIL  a tampered package was installed: $pacman_q"; fail=1
else echo "  PASS  a tampered package is refused: $(grep -i -m1 'signature\|corrupt\|invalid\|failed' "$W/t5.out" | cut -c1-160)"; fi
cp -r "$W/repo" "$W/repo6"; serve "$W/repo6"
rm -f "$W/repo6/x86_64/partnerit-core-0.3.999-1-x86_64.pkg.tar.zst.sig"
dx "$C" "pacman -Rdd --noconfirm partnerit-core >/dev/null 2>&1; rm -f /var/cache/pacman/pkg/partnerit-core*; pacman -Syy --noconfirm partnerit-core" >"$W/t6.out" 2>&1
if docker exec "$C" pacman -Q partnerit-core >/dev/null 2>&1; then echo "  FAIL  a package without signature was installed"; fail=1
else echo "  PASS  a package without signature is refused: $(grep -i -m1 'signature\|not found\|failed' "$W/t6.out" | cut -c1-160)"; fi
serve "$W/repo"
dx "$C" "pacman -Syy --noconfirm partnerit-core 2>&1 | tail -3"
check "the intact repository installs again" dx "$C" "pacman -Q partnerit-core | grep -x 'partnerit-core 0.3.999-1'"
rm -rf "$W/repo4" "$W/repo5" "$W/repo6"

# ---------------------------------------------------------------- phase 5: the AUR packages
# v0.3.0, because the recipes are written only for a release whose checksum files are signed (v0.2.10 and later) and expect the
# PAM file of partnerit-core (v0.3.0 and later); signed with
# the real project key. Other files than the genuine ones are refused: scripts/test-signing.sh.
AURV=0.3.0; AURCACHE="${CACHE%/*}/v$AURV"
say "5. the AUR packages prepared for the public release v$AURV and built from its real assets"
mkdir -p "$W/aur"
env -u PARTNERIT_GPG_PUBLIC_KEY_FILE "$AUR_SH" prepare "v$AURV" --out "$W/aur" --arches x86_64 --cache "$AURCACHE" || { echo "aur.sh failed" >&2; fail=1; }
check ".SRCINFO of partnerit-core-bin names the release asset and its checksum" bash -c "grep -q 'source_x86_64 = partnerit-core-$AURV-amd64.deb::https://github.com/PartnerIT-pl/partnerit/releases/download/v$AURV/partnerit-core_${AURV}_amd64.deb' $W/aur/partnerit-core-bin/.SRCINFO && grep -Eq 'sha256sums_x86_64 = [0-9a-f]{64}' $W/aur/partnerit-core-bin/.SRCINFO"
check "makepkg builds partnerit-core-bin from the downloaded .deb (pre-placed, so no network)" bash -c "
  mkdir -p $W/aurb && cp -r $W/aur/partnerit-core-bin/. $W/aurb/ && cp $AURCACHE/partnerit-core_${AURV}_amd64.deb $W/aurb/partnerit-core-$AURV-amd64.deb && cp $AURCACHE/LICENSE-v$AURV $W/aurb/LICENSE-$AURV &&
  docker run --rm --platform linux/amd64 --user \$(id -u):\$(id -g) -e HOME=/tmp -v $W/aurb:$W/aurb -w $W/aurb partnerit-arch-tools:local makepkg --nodeps --noconfirm --skippgpcheck >/dev/null 2>&1 &&
  ls $W/aurb/*.pkg.tar.zst"

say "result"
if [ "$fail" = 0 ]; then echo "all checks passed"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
