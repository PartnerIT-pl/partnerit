#!/usr/bin/env bash
# Local test of scripts/checksums.sh: simulates the order of the release flow on a directory of fake assets and checks that
# every asset is named in exactly one checksum file, with the bytes it has at the end (an rpm changed by its signature after
# a first checksum would fail). Needs nothing but bash and coreutils; nothing leaves the machine.
#   bash scripts/test-checksums.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUMS="$ROOT/scripts/checksums.sh"
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-test-checksums.XXXXXX")"
trap 'rm -rf "$W"' EXIT
fail=0
check() { local d="$1"; shift; if "$@" >"$W/out" 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d"; sed 's/^/        /' "$W/out"; fail=1; fi; }
expect_fail() { local d="$1"; shift; if "$@" >"$W/out" 2>&1; then echo "  FAIL  $d (it passed)"; fail=1; else echo "  PASS  $d"; fi; }
fake() { printf 'fake %s\n' "$1" >"$2/$1"; }

V=v0.2.0
# The release as the flow builds it. Local = the maintainer's machine (linux x86_64): SHA256SUMS. Workflow: one directory per system.
local_dir="$W/local"; lin="$W/wf-linux"; arm="$W/wf-linux-arm64"; mac="$W/wf-macos"; rel="$W/release"
mkdir -p "$local_dir" "$lin" "$arm" "$mac" "$rel" "$W/arch-aarch64"

for f in "partnerit_${V#v}_amd64.deb" "partnerit-${V#v}-1.x86_64.rpm" partnerit-core_0.2.0_amd64.deb "partnerit-${V#v}-1-x86_64.pkg.tar.zst" "partnerit-server-compose-$V.yml"; do fake "$f" "$local_dir"; done
echo "signature of the arch package" >"$local_dir/partnerit-${V#v}-1-x86_64.pkg.tar.zst.sig"
for f in "partnerit_${V#v}_arm64.deb" "partnerit-${V#v}-1.aarch64.rpm" "partnerit_${V#v}_aarch64.AppImage" partnerit-core_0.2.0_arm64.deb; do fake "$f" "$arm"; done
for f in "partnerit_${V#v}_aarch64.dmg" partnerit-core-0.2.0.tar.gz; do fake "$f" "$mac"; done

# 1. An rpm changes when it is signed: the checksum must be written after that.
echo "  (signing the rpm of linux-arm64 changes its bytes)"
echo "rpm signature block" >>"$arm/partnerit-${V#v}-1.aarch64.rpm"

# 2. The build jobs write their checksum files (the workflow step) and upload; the maintainer's machine writes SHA256SUMS.
"$SUMS" write "$local_dir" SHA256SUMS
"$SUMS" write "$arm" SHA256SUMS-linux-arm64
"$SUMS" write "$mac" SHA256SUMS-macos
cp "$local_dir"/* "$arm"/* "$mac"/* "$rel"/

# 3. The job arch-aarch64 repackages the arm64 .deb, signs, uploads, then merges its files into SHA256SUMS-linux-arm64.
a="$W/arch-aarch64"
fake "partnerit-${V#v}-1-aarch64.pkg.tar.zst" "$a"; fake "partnerit-core-${V#v}-1-aarch64.pkg.tar.zst" "$a"
for p in "$a"/*.pkg.tar.zst; do echo "sig" >"$p.sig"; done
cp "$a"/* "$rel"/
echo "== before the aarch64 Arch packages are added (the bug of job-m8c)"
expect_fail "the release is not fully covered yet" "$SUMS" verify "$rel" SHA256SUMS SHA256SUMS-linux-arm64 SHA256SUMS-macos
( cd "$a" && "$SUMS" merge "$rel/SHA256SUMS-linux-arm64" *.pkg.tar.zst *.pkg.tar.zst.sig )

echo "== after the merge"
check "every asset is in exactly one checksum file and sha256sum -c passes" "$SUMS" verify "$rel" SHA256SUMS SHA256SUMS-linux-arm64 SHA256SUMS-macos
check "the table of assets and files" bash -c "cd '$rel' && for f in \$(ls | grep -v '^SHA256SUMS'); do printf '%-45s %s\n' \"\$f\" \"\$(grep -l -F -- \"  \$f\" SHA256SUMS* | tr '\n' ' ')\"; done"
cat "$W/out"

echo "== merge replaces a line of the same name (a re-run of the job) and keeps the others"
( cd "$a" && echo "changed" >>"partnerit-${V#v}-1-aarch64.pkg.tar.zst" && cp "partnerit-${V#v}-1-aarch64.pkg.tar.zst" "$rel/" && "$SUMS" merge "$rel/SHA256SUMS-linux-arm64" "partnerit-${V#v}-1-aarch64.pkg.tar.zst" )
check "still exactly once, with the new bytes" "$SUMS" verify "$rel" SHA256SUMS SHA256SUMS-linux-arm64 SHA256SUMS-macos
check "no duplicate line for the repackaged file" test "$(awk -v n="partnerit-${V#v}-1-aarch64.pkg.tar.zst" 'substr($0, 67) == n' "$rel/SHA256SUMS-linux-arm64" | wc -l | tr -d " ")" = 1

echo "== merge into a missing sums file (a local arm64 host) creates it"
( cd "$a" && "$SUMS" merge "$W/new-sums" "partnerit-core-${V#v}-1-aarch64.pkg.tar.zst" )
check "the new file holds the one line" test "$(wc -l <"$W/new-sums" | tr -d ' ')" = 1

echo "== negative checks"
echo "x" >>"$rel/partnerit-core_0.2.0_arm64.deb"
expect_fail "a file that changed after its checksum is refused" "$SUMS" verify "$rel" SHA256SUMS SHA256SUMS-linux-arm64 SHA256SUMS-macos
fake "stray-asset.txt" "$rel"
expect_fail "an uncovered asset is refused" "$SUMS" verify "$rel" SHA256SUMS SHA256SUMS-linux-arm64 SHA256SUMS-macos

echo "== files handed from a build job to the job that signs them: the list travels apart from the files"
h="$W/handed"
hand() { rm -rf "$h"; cp -r "$mac" "$h"; cp "$h/SHA256SUMS-macos" "$W/list"; rm "$h"/SHA256SUMS*; "$@"; cp "$W/list" "$h/SHA256SUMS-macos"; }
hand true
check "the files of the build are accepted" "$SUMS" verify "$h" SHA256SUMS-macos
hand sh -c "echo x >>'$h/partnerit-core-0.2.0.tar.gz'"
expect_fail "a changed file is refused" "$SUMS" verify "$h" SHA256SUMS-macos
hand rm "$h/partnerit-core-0.2.0.tar.gz"
expect_fail "a missing file is refused" "$SUMS" verify "$h" SHA256SUMS-macos
hand sh -c "echo x >'$h/added.dmg'"
expect_fail "an added file is refused" "$SUMS" verify "$h" SHA256SUMS-macos
hand sh -c ": >'$W/list'"
expect_fail "an empty list is refused" "$SUMS" verify "$h" SHA256SUMS-macos

echo "== each system hands on its own kinds of files only"
kinds() { rm -rf "$W/kinds"; mkdir "$W/kinds"; for k in "$@"; do echo x >"$W/kinds/$k"; done; }
kinds partnerit_0.3.0_amd64.deb partnerit-core_0.3.0_amd64.deb partnerit-0.3.0-1.x86_64.rpm partnerit-core-0.3.0-1.x86_64.rpm partnerit_0.3.0_amd64.AppImage partnerit-0.3.0-1-x86_64.pkg.tar.zst partnerit-core-0.3.0-1-x86_64.pkg.tar.zst
check "the files of linux" "$SUMS" names "$W/kinds" linux
expect_fail "are not those of linux-arm64" "$SUMS" names "$W/kinds" linux-arm64
kinds partnerit_0.3.0-rc.1_amd64.deb partnerit-core_0.3.0~rc.1_amd64.deb partnerit-0.3.0-rc.1-1.x86_64.rpm partnerit-core-0.3.0~rc.1-1.x86_64.rpm partnerit-core-0.3.0_rc.1-1-x86_64.pkg.tar.zst partnerit-0.3.0_rc.1-1-x86_64.pkg.tar.zst
check "the files of a trial version" "$SUMS" names "$W/kinds" linux
kinds partnerit_0.3.0_arm64.deb partnerit-core_0.3.0_arm64.deb partnerit-0.3.0-1.aarch64.rpm partnerit-core-0.3.0-1.aarch64.rpm partnerit_0.3.0_aarch64.AppImage
check "the files of linux-arm64" "$SUMS" names "$W/kinds" linux-arm64
kinds PartnerIT_0.3.0_aarch64.dmg partnerit-core-v0.3.0-aarch64-apple-darwin.tar.gz
check "the files of macos" "$SUMS" names "$W/kinds" macos
echo x >"$W/kinds/partnerit-core_99.0.0_amd64.deb"
expect_fail "a .deb from macos is refused" "$SUMS" names "$W/kinds" macos
kinds PartnerIT_0.3.0_x64-setup.exe partnerit-core-v0.3.0-x86_64-pc-windows-msvc.zip
check "the files of windows" "$SUMS" names "$W/kinds" windows
ln -s /etc/hostname "$W/kinds/PartnerIT_0.3.1_x64-setup.exe"
expect_fail "a link is refused" "$SUMS" names "$W/kinds" windows
rm "$W/kinds/PartnerIT_0.3.1_x64-setup.exe"; mkdir "$W/kinds/sub"
expect_fail "a folder is refused" "$SUMS" names "$W/kinds" windows

echo "== a list made on Windows (Git Bash marks every file as binary)"
mkdir "$W/bin"; printf '#!/bin/sh\ncase "$1" in -c) exec %s "$@" ;; esac\n%s "$@" | sed "s/  / */"\n' "$(command -v sha256sum)" "$(command -v sha256sum)" >"$W/bin/sha256sum"; chmod +x "$W/bin/sha256sum"
hand true
check "is written like everywhere else" env PATH="$W/bin:$PATH" sh -c "'$SUMS' write '$h' SHA256SUMS-windows && ! grep -F ' *' '$h/SHA256SUMS-windows' && grep -q '^[0-9a-f]*  partnerit' '$h/SHA256SUMS-windows'"
rm "$h/SHA256SUMS-macos"; sed -i 's/  / */' "$h/SHA256SUMS-windows"
check "a list with the mark (releases up to v0.2.11) verifies" "$SUMS" verify "$h" SHA256SUMS-windows

[ "$fail" = 0 ] && echo "ALL PASS" || { echo "FAILED"; exit 1; }
