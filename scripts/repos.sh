#!/usr/bin/env bash
# Signs the RPM packages of a release and builds the DNF and APT repositories for it.
#
# Usage:
#   scripts/repos.sh sign-rpms <dir>
#       Signs every .rpm in <dir> with the project key (replaces an earlier signature). Run before the files are
#       uploaded to the release: the signature changes the file, so its checksum must be the final one.
#   scripts/repos.sh update <version> --assets <dir> --pages <dir> [--allow-unsigned-rpms]
#       Adds the .rpm and .deb files of <version> found in <assets> to the repositories kept in <pages> (the working
#       tree of the gh-pages branch; an empty directory starts a new repository). Only genuine files enter: every .rpm must
#       carry the project's signature, every .deb must be listed with its checksum in a SHA256SUMS* file of <assets> whose
#       signature <file>.asc is the project's (scripts/sign-sums.sh; releases from v0.2.10 on have them), and the earlier
#       state in <pages> must be the one this script signed (see "verify"). Anything else ends the update before a file is
#       written.
#         <pages>/rpm/<arch>/repodata/   DNF metadata of every released version, repomd.xml signed (repomd.xml.asc)
#         <pages>/apt-index/             APT index (Packages, Release, InRelease, Release.gpg) of every released version;
#                                        the release workflow uploads these files to the GitHub release "apt"
#         <pages>/partnerit-release.rpm, <pages>/partnerit-release.deb   configure the repositories on a user's system
#         <pages>/rpm/noarch/            the same rpm under its full name, an entry of both DNF indexes
#         <pages>/apt-index/partnerit-release_<v>_all.deb   the same deb, an entry of the APT index (uploaded with it)
#         <pages>/partnerit.gpg.asc      the public key
#       --allow-unsigned-rpms (tests only) accepts rpm files without the project's signature.
#       Pre-release versions (v0.2.0-rc.1) are not added: users on the stable channel must not upgrade to them.
#   scripts/repos.sh verify [--pages <dir>] [--assets <dir>]
#       The checks of "update" on their own, with the public key only: the indexes and the kept packages in <pages> are signed
#       by the project, and so are the .rpm and .deb files in <assets>. Changes nothing.
#   scripts/repos.sh release-packages <dir>
#       Builds partnerit-release.rpm (signed) and partnerit-release.deb in <dir>.
#   scripts/repos.sh check-key
#       Checks that the signing key is configured and matches the committed public key.
#
# Where packages live (design, owner's decision of 2026-12-11 and its reasons):
#   DNF   the index is on GitHub Pages (https://partnerit-pl.github.io/partnerit/rpm/<arch>/), the packages stay on the
#         GitHub release: every package carries <location xml:base="<release download URL>" href="<file>"/>, which dnf
#         follows (the asset URL redirects to GitHub's storage).
#   APT   apt resolves a package's Filename against the repository's base URI and cannot leave that host, so an index
#         on Pages cannot point at release assets. The whole index therefore lives on github.com too, as the assets of
#         one rolling GitHub release (tag "apt"): a flat repository "URIs: <releases>/download/  Suites: apt/" whose
#         Packages file names the debs as <tag>/<file> (the release assets, one level up from the index).
#
#   partnerit-release   is in both repositories itself, so that a system that has the repository receives a changed setting
#         or key with its ordinary upgrade. No version release carries it, so its files lie next to the indexes: the rpm on
#         Pages, the deb on the release "apt". They are built once per version of the package and then kept: a
#         signature makes every build another file, and the checksum in the index must stay that of the published one.
#
# Environment:
#   PARTNERIT_GPG_PRIVATE_KEY      the armored private signing key (a GitHub Actions secret); required, except for verify
#   PARTNERIT_GPG_PASSPHRASE       its passphrase (empty or unset for a key without one)
#   PARTNERIT_GPG_PUBLIC_KEY_FILE  the public key, default packaging/partnerit.gpg.asc (committed; it must belong to the
#                                  private key, the script compares the fingerprints)
#   PARTNERIT_PAGES_URL            default https://partnerit-pl.github.io/partnerit
#   PARTNERIT_RELEASES_URL         default https://github.com/PartnerIT-pl/partnerit/releases/download
#   PARTNERIT_APT_TAG              the rolling release that holds the APT index, default apt
#   PARTNERIT_REPOS_NO_DOCKER=1    run the tools on this machine instead of in the image scripts/repos/Dockerfile
# By default the command runs in a container built from scripts/repos/Dockerfile (Debian with createrepo-c, rpm,
# dpkg-dev, apt-utils and gnupg), so a workstation and a CI runner need only Docker. Directories named on the command
# line are mounted at the same paths. The private key goes to the container through the environment only, and only for the
# commands that sign; the container has no network.
# Exit codes: 0 done (or nothing to do for a pre-release), 1 failed or refused, 2 bad usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="partnerit-repos-tools:local"
PUBKEY_FILE="${PARTNERIT_GPG_PUBLIC_KEY_FILE:-$ROOT/packaging/partnerit.gpg.asc}"
PAGES_URL="${PARTNERIT_PAGES_URL:-https://partnerit-pl.github.io/partnerit}"
RELEASES_URL="${PARTNERIT_RELEASES_URL:-https://github.com/PartnerIT-pl/partnerit/releases/download}"
APT_TAG="${PARTNERIT_APT_TAG:-apt}"
RPM_ARCHES="x86_64 aarch64"
# The version of the partnerit-release packages. Raise it when their content changes (the key, a URL, a repository setting such as metadata_expire):
# "update" refuses a changed content under a version that is already in the repositories.
RELEASE_PKG_VERSION="1.1"
ALLOW_UNSIGNED=0

die() { echo "repos.sh: $*" >&2; exit 1; }
usage_error() { echo "repos.sh: $*" >&2; sed -n '2,/^# Where packages live/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }

# ---------------------------------------------------------------- run in the container
if [ "${PARTNERIT_REPOS_IN_CONTAINER:-}" != 1 ] && [ "${PARTNERIT_REPOS_NO_DOCKER:-}" != 1 ] && [ "${1:-}" != -h ] && [ "${1:-}" != --help ]; then
  command -v docker >/dev/null || die "docker is required (or install createrepo-c, rpm, dpkg-dev, apt-utils and gnupg and set PARTNERIT_REPOS_NO_DOCKER=1)"
  . "$ROOT/scripts/tool-image.sh"
  tool_image "$IMAGE" "$ROOT/scripts/repos" || die "cannot build the tool image"
  key=(-e PARTNERIT_GPG_PRIVATE_KEY -e PARTNERIT_GPG_PASSPHRASE)
  [ "${1:-}" != verify ] || key=()
  mounts=(-v "$ROOT:$ROOT:ro"); args=()
  for a in "$@"; do
    # A directory argument becomes an absolute path and is mounted at that path.
    if [ -d "$a" ]; then d="$(cd "$a" && pwd)"; mounts+=(-v "$d:$d"); args+=("$d"); else args+=("$a"); fi
  done
  if [ -f "$PUBKEY_FILE" ]; then d="$(cd "$(dirname "$PUBKEY_FILE")" && pwd)"; mounts+=(-v "$d:$d:ro"); fi
  exec docker run --rm --network none --memory 3g --user "$(id -u):$(id -g)" -e HOME=/tmp -e PARTNERIT_REPOS_IN_CONTAINER=1 \
    ${key[@]+"${key[@]}"} -e PARTNERIT_PAGES_URL -e PARTNERIT_RELEASES_URL -e PARTNERIT_APT_TAG \
    -e "PARTNERIT_GPG_PUBLIC_KEY_FILE=$PUBKEY_FILE" "${mounts[@]}" "$IMAGE" "$ROOT/scripts/repos.sh" "${args[@]}"
fi

for t in createrepo_c mergerepo_c rpmbuild rpmsign rpmkeys dpkg-deb apt-ftparchive gpg xz; do
  command -v "$t" >/dev/null || die "$t is missing (it is in the image scripts/repos/Dockerfile)"
done

# ---------------------------------------------------------------- the signing key
TMP="$(mktemp -d)"
export GNUPGHOME="$TMP/gnupg"
mkdir -m 700 "$GNUPGHOME"
PASSFILE="$TMP/passphrase"
FPR=""
cleanup() {
  gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# Imports the private key into a private keyring and proves that it signs. Sets FPR.
load_key() {
  local fp_pub
  [ -f "$PUBKEY_FILE" ] || die "the public key ${PUBKEY_FILE#"$ROOT"/} is missing. The owner generates the signing key and commits the public half there (see the section \"Installing from the package repositories\" of the README)"
  [ -n "${PARTNERIT_GPG_PRIVATE_KEY:-}" ] || die "PARTNERIT_GPG_PRIVATE_KEY is not set: it must hold the armored private signing key (a GitHub Actions secret, or an exported variable on the release machine)"
  ( umask 077; printf '%s' "${PARTNERIT_GPG_PASSPHRASE:-}" >"$PASSFILE" )
  printf '%s\n' "$PARTNERIT_GPG_PRIVATE_KEY" | gpg --batch --quiet --import 2>/dev/null || die "PARTNERIT_GPG_PRIVATE_KEY is not a valid armored private key"
  FPR="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^sec/ {s=1; next} s && /^fpr/ {print $10; exit}')"
  [ -n "$FPR" ] || die "no private key found in PARTNERIT_GPG_PRIVATE_KEY"
  fp_pub="$(gpg --batch --with-colons --show-keys "$PUBKEY_FILE" 2>/dev/null | awk -F: '/^pub/ {p=1; next} p && /^fpr/ {print $10; exit}')"
  [ -n "$fp_pub" ] || die "${PUBKEY_FILE#"$ROOT"/} is not a public key"
  [ "$fp_pub" = "$FPR" ] || die "the private key ($FPR) is not the key committed in ${PUBKEY_FILE#"$ROOT"/} ($fp_pub)"
  echo probe | gpg --batch --yes --pinentry-mode loopback --passphrase-file "$PASSFILE" -u "$FPR" --clearsign >/dev/null 2>&1 \
    || die "the private key cannot sign: PARTNERIT_GPG_PASSPHRASE is wrong or missing, or the key has expired"
  gpg --batch --quiet --import "$PUBKEY_FILE" 2>/dev/null || true
}

# Only the public key, for the commands that check and sign nothing. Sets FPR.
load_public_key() {
  [ -f "$PUBKEY_FILE" ] || die "the public key ${PUBKEY_FILE#"$ROOT"/} is missing"
  gpg --batch --quiet --import "$PUBKEY_FILE" 2>/dev/null || die "${PUBKEY_FILE#"$ROOT"/} is not a public key"
  FPR="$(gpg --batch --with-colons --show-keys "$PUBKEY_FILE" 2>/dev/null | awk -F: '/^pub/ {p=1; next} p && /^fpr/ {print $10; exit}')"
  [ -n "$FPR" ] || die "${PUBKEY_FILE#"$ROOT"/} is not a public key"
}

# Succeeds when <signature> is a valid detached signature of the project key over <file>.
signed_by_project() { # <signature> <file>
  local out
  [ -f "$1" ] && [ -f "$2" ] || return 1
  out="$(gpg --batch --status-fd 1 --verify "$1" "$2" 2>/dev/null)" || return 1
  # VALIDSIG names the primary key's fingerprint last.
  grep -Eq "^\[GNUPG:\] VALIDSIG .* $FPR\$" <<<"$out"
}

sha_of() { sha256sum "$1" | cut -d' ' -f1; }

gpg_sign() { gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$PASSFILE" -u "$FPR" "$@"; }

# ---------------------------------------------------------------- RPM signatures
sign_rpm_files() { # <rpm>...
  local f
  [ $# -gt 0 ] || return 0
  rpmsign --resign \
    --define "_gpg_path $GNUPGHOME" --define "_gpg_name $FPR" \
    --define "_gpg_sign_cmd_extra_args --pinentry-mode loopback --passphrase-file $PASSFILE" "$@" >/dev/null \
    || die "rpmsign failed"
  for f in "$@"; do check_rpm_signed "$f"; echo "  signed ${f##*/}"; done
}

# Fails unless the rpm carries a valid signature of the project key.
check_rpm_signed() { # <rpm>
  local db="$TMP/rpmdb" out result
  if [ ! -d "$db" ]; then
    mkdir -p "$db"
    gpg --batch --armor --export "$FPR" >"$TMP/public.asc"
    rpmkeys --dbpath "$db" --import "$TMP/public.asc" >/dev/null 2>&1 || die "cannot import the public key into a temporary rpm database"
  fi
  # The result is the text after "<file>: ", so the name of the file is no part of what is compared.
  result="$(rpmkeys --dbpath "$db" --checksig "$1" 2>"$TMP/checksig.err")" || true
  out="$result $(cat "$TMP/checksig.err")"
  result="${result#"$1: "}"
  # A signed package prints "digests signatures OK"; an unsigned one only "digests OK"; a wrong key or a bad signature NOKEY or NOT OK.
  case "$result" in
    "digests signatures OK") ;;
    *"NOT OK"*|*NOKEY*) die "${1##*/} carries a signature that is not the project key's ($out)" ;;
    *) die "${1##*/} is not signed with the project key ($out). Sign it with 'scripts/repos.sh sign-rpms <dir>' before it is uploaded to the release" ;;
  esac
}

# ---------------------------------------------------------------- .deb files of a release
# A .deb has no signature of its own that apt would check: apt trusts the checksum in the signed index. So what enters the
# index must be what the release's signed checksum files name.
VERIFIED_SUMS=""
load_verified_sums() { # <assets>: collects the lines of the checksum files that carry the project's signature, of the systems that make a .deb only
  local f
  VERIFIED_SUMS="$TMP/verified-sums"
  : >"$VERIFIED_SUMS"
  for f in "$1"/SHA256SUMS "$1"/SHA256SUMS-linux "$1"/SHA256SUMS-linux-arm64; do
    [ -f "$f" ] || continue
    if [ ! -f "$f.asc" ]; then echo "  ${f##*/} has no signature (${f##*/}.asc): it is not read" >&2; continue; fi
    signed_by_project "$f.asc" "$f" || die "${f##*/}: its signature ${f##*/}.asc is not a valid one of the project key"
    cat "$f" >>"$VERIFIED_SUMS"
  done
}

# Fails unless a signed checksum file of the release names the .deb with the checksum it has.
check_deb_signed() { # <deb>
  local name="${1##*/}" sum
  sum="$(sha_of "$1")"
  # The name starts at column 67, after 64 hex digits and two characters; it is compared whole.
  awk -v n="$name" -v s="$sum" 'substr($0, 67) == n { found = 1; if (substr($0, 1, 64) == s) ok = 1 } END { exit ok ? 0 : found ? 3 : 4 }' "$VERIFIED_SUMS" || case $? in
    3) die "$name is not the file of the release: its checksum $sum is not the one in the signed checksum file" ;;
    *) die "$name is in no signed checksum file (SHA256SUMS-linux, SHA256SUMS-linux-arm64 with their .asc) next to it, so it cannot enter the APT repository" ;;
  esac
}

check_debs_signed() { # <assets>
  local f
  load_verified_sums "$1"
  for f in "$1"/*.deb; do [ ! -e "$f" ] || check_deb_signed "$f"; done
}

# ---------------------------------------------------------------- the state of the earlier releases
# "update" merges the earlier indexes into the new ones and signs the result, so what it takes from <pages> must be what was
# signed before. Checked here: InRelease and the Packages file it names, every .deb kept next to them, repomd.xml of each
# architecture and the metadata files it names, and the signature of every rpm kept. A part that is not there yet is a new
# repository's.
# Two limits: a state signed by the project that is older than the last one passes (it lacks versions, it adds nothing), and
# after a change of the signing key the state of the old key is refused: sign it again with the new key first.
check_state() { # <pages>
  local pages="$1" apt="$1/apt-index" text="$TMP/InRelease.text" out want f arch repo name sum n
  # A link would stand for files that the checks below do not see. This script makes none there.
  f="$(find "$pages" -name .git -prune -o -type l -print -quit)"
  [ -z "$f" ] || die "the earlier state holds a symbolic link: $(printf '%q' "${f#"$pages/"}")"
  if [ -n "$(ls -A "$apt" 2>/dev/null)" ]; then
    rm -f "$text"
    # --decrypt writes the signed text only: lines outside the signature are not part of it.
    out="$(gpg --batch --yes --status-fd 1 --output "$text" --decrypt "$apt/InRelease" 2>/dev/null)" && grep -Eq "^\[GNUPG:\] VALIDSIG .* $FPR\$" <<<"$out" \
      || die "apt-index/InRelease of the earlier state has no valid signature of the project key: the repositories are not updated from it"
    want="$(awk '/^SHA256:/ {s=1; next} /^[^ ]/ {s=0} s && $3 == "Packages" {print $1}' "$text")"
    [ -f "$apt/Packages" ] && [ -n "$want" ] && [ "$(sha_of "$apt/Packages")" = "$want" ] \
      || die "apt-index/Packages of the earlier state is not the file its signed InRelease names"
    n=0
    for f in "$apt"/*.deb; do
      [ -e "$f" ] || continue
      want="$(awk -v fn="$APT_TAG/${f##*/}" 'BEGIN { RS=""; FS="\n" } { file=""; sum=""; for (i=1;i<=NF;i++) { if ($i ~ /^Filename: /) file=substr($i, 11); if ($i ~ /^SHA256: /) sum=substr($i, 9) } if (file == fn) print sum }' "$apt/Packages")"
      [ -n "$want" ] && [ "$(sha_of "$f")" = "$want" ] || die "apt-index/${f##*/} of the earlier state is not the file its signed index names"
      n=$((n + 1))
    done
    echo "  earlier state, apt: InRelease signed, Packages and $n kept package(s) match it"
  else
    echo "  earlier state, apt: none"
  fi
  # Every file there, not only what *.rpm matches: update_rpm_repo indexes this folder.
  : >"$TMP/noarch-files"
  [ ! -d "$pages/rpm/noarch" ] || find "$pages/rpm/noarch" -mindepth 1 -print0 >"$TMP/noarch-files"
  while IFS= read -r -d '' f; do
    case "${f#"$pages/rpm/noarch/"}" in
      */*|.*|*[!A-Za-z0-9._-]*) die "rpm/noarch of the earlier state holds an unexpected file: $(printf '%q' "${f##*/}")" ;;
      *.rpm) [ -f "$f" ] && [ ! -L "$f" ] || die "rpm/noarch/${f##*/} of the earlier state is not a file"; check_rpm_signed "$f" ;;
      *) die "rpm/noarch of the earlier state holds an unexpected file: ${f##*/}" ;;
    esac
  done <"$TMP/noarch-files"
  for arch in $RPM_ARCHES; do
    repo="$pages/rpm/$arch"
    [ -d "$repo/repodata" ] || { echo "  earlier state, rpm $arch: none"; continue; }
    signed_by_project "$repo/repodata/repomd.xml.asc" "$repo/repodata/repomd.xml" \
      || die "rpm/$arch/repodata/repomd.xml of the earlier state has no valid signature of the project key: the repositories are not updated from it"
    # One line "<sha256> <file>" for each metadata file (echo: the last one ends with a line end too).
    { tr '\n' ' ' <"$repo/repodata/repomd.xml"; echo; } | sed 's/<data /\n&/g' \
      | sed -n 's|^<data .*<checksum type="sha256">\([0-9a-f]*\)</checksum>.*<location href="repodata/\([^"/]*\)"/>.*|\1 \2|p' >"$TMP/repomd-files"
    grep -q ' [^ ]*primary\.xml' "$TMP/repomd-files" || die "rpm/$arch/repodata/repomd.xml of the earlier state names no package list"
    [ "$(grep -o '<data ' "$repo/repodata/repomd.xml" | wc -l)" = "$(wc -l <"$TMP/repomd-files")" ] || die "rpm/$arch/repodata/repomd.xml of the earlier state names a file this script cannot check"
    while read -r sum name; do
      [ -f "$repo/repodata/$name" ] && [ "$(sha_of "$repo/repodata/$name")" = "$sum" ] || die "rpm/$arch/repodata/$name of the earlier state is not the file its signed repomd.xml names"
    done <"$TMP/repomd-files"
    echo "  earlier state, rpm $arch: repomd.xml signed, $(wc -l <"$TMP/repomd-files") metadata file(s) match it"
  done
}

# ---------------------------------------------------------------- the partnerit-release packages
write_release_content() { # writes the files the packages install to $TMP/relpkg
  local top="$TMP/relpkg"
  mkdir -p "$top"
  gpg --batch --armor --export "$FPR" >"$top/partnerit.gpg.asc"
  gpg --batch --export "$FPR" >"$top/partnerit.gpg"

  cat >"$top/partnerit.repo" <<EOF
[partnerit]
name=PartnerIT
baseurl=$PAGES_URL/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
metadata_expire=6h
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-partnerit
EOF
  cat >"$top/partnerit.sources" <<EOF
Types: deb
URIs: $RELEASES_URL/
Suites: $APT_TAG/
Signed-By: /usr/share/keyrings/partnerit.gpg
EOF
}

build_release_packages() { # <dir>
  local out="$1" top="$TMP/relpkg" stage="$TMP/relpkg/deb" desc
  mkdir -p "$out"
  write_release_content
  desc="Configures the PartnerIT package repository, so that the system updater installs new versions of partnerit (the window) and partnerit-core."

  # RPM
  cat >"$top/partnerit-release.spec" <<EOF
Name:           partnerit-release
Version:        $RELEASE_PKG_VERSION
Release:        1
Summary:        PartnerIT package repository configuration
License:        AGPL-3.0-only
URL:            https://github.com/PartnerIT-pl/partnerit
BuildArch:      noarch
AutoReqProv:    no
%description
$desc
%install
install -Dm644 $top/partnerit.repo %{buildroot}/etc/yum.repos.d/partnerit.repo
install -Dm644 $top/partnerit.gpg.asc %{buildroot}/etc/pki/rpm-gpg/RPM-GPG-KEY-partnerit
%files
%config(noreplace) /etc/yum.repos.d/partnerit.repo
/etc/pki/rpm-gpg/RPM-GPG-KEY-partnerit
EOF
  rpmbuild -bb --quiet --define "_topdir $top/rpmbuild" --define "_dbpath $top/rpmdb" --define "_build_id_links none" \
    --define "_binary_payload w9.gzdio" --define "_buildhost partnerit" "$top/partnerit-release.spec" >/dev/null || die "rpmbuild failed"
  cp "$top/rpmbuild/RPMS/noarch/partnerit-release-$RELEASE_PKG_VERSION-1.noarch.rpm" "$out/partnerit-release.rpm"
  sign_rpm_files "$out/partnerit-release.rpm"

  # DEB
  mkdir -p "$stage/DEBIAN" "$stage/etc/apt/sources.list.d" "$stage/usr/share/keyrings"
  install -m644 "$top/partnerit.sources" "$stage/etc/apt/sources.list.d/partnerit.sources"
  install -m644 "$top/partnerit.gpg" "$stage/usr/share/keyrings/partnerit.gpg"
  echo /etc/apt/sources.list.d/partnerit.sources >"$stage/DEBIAN/conffiles"
  cat >"$stage/DEBIAN/control" <<EOF
Package: partnerit-release
Version: $RELEASE_PKG_VERSION
Architecture: all
Maintainer: PartnerIT
Section: admin
Priority: optional
Homepage: https://github.com/PartnerIT-pl/partnerit
Description: PartnerIT package repository configuration
 $desc
EOF
  dpkg-deb --root-owner-group -Zxz -b "$stage" "$out/partnerit-release.deb" >/dev/null || die "dpkg-deb failed"
  cp "$top/partnerit.gpg.asc" "$out/partnerit.gpg.asc"
  echo "  built partnerit-release.rpm and partnerit-release.deb"
}

# Puts the packages of RELEASE_PKG_VERSION into <pages>, where the indexes and the fixed download names find them. A version
# that is there already is kept as it is.
publish_release_packages() { # <pages>
  local pages="$1" rpm="$1/rpm/noarch/partnerit-release-$RELEASE_PKG_VERSION-1.noarch.rpm" sum
  local deb="$1/apt-index/partnerit-release_${RELEASE_PKG_VERSION}_all.deb" state="$1/partnerit-release.content"
  write_release_content
  sum="$RELEASE_PKG_VERSION $(cd "$TMP/relpkg" && cat partnerit.repo partnerit.sources partnerit.gpg | sha256sum | cut -d' ' -f1)"
  if [ -f "$rpm" ] && [ -f "$deb" ]; then
    [ "$(cat "$state" 2>/dev/null)" = "$sum" ] || die "the content of partnerit-release changed, but version $RELEASE_PKG_VERSION is already in the repositories: raise RELEASE_PKG_VERSION"
    echo "  partnerit-release $RELEASE_PKG_VERSION is already in the repositories"
  else
    build_release_packages "$TMP/relout"
    mkdir -p "${rpm%/*}" "${deb%/*}"
    cp "$TMP/relout/partnerit-release.rpm" "$rpm"
    cp "$TMP/relout/partnerit-release.deb" "$deb"
    echo "$sum" >"$state"
  fi
  cp "$rpm" "$pages/partnerit-release.rpm"
  cp "$deb" "$pages/partnerit-release.deb"
  cp "$TMP/relpkg/partnerit.gpg.asc" "$pages/partnerit.gpg.asc"
}

# ---------------------------------------------------------------- DNF repository
update_rpm_repo() { # <version> <assets> <pages>
  local sources version="$1" assets="$2" pages="$3" arch repo new merged list f n release="$TMP/rpm-release"
  mkdir -p "$release"
  # partnerit-release (noarch) goes into the index of every architecture; its file is on Pages.
  createrepo_c --quiet --no-database --general-compress-type gz --compress-type gz \
    --baseurl "$PAGES_URL/rpm/noarch/" -o "$release" "$pages/rpm/noarch" || die "createrepo_c failed for partnerit-release"
  for arch in $RPM_ARCHES; do
    list="$TMP/rpmlist-$arch"
    ( cd "$assets" && ls -- *."$arch".rpm 2>/dev/null ) >"$list" || true
    n="$(wc -l <"$list")"
    repo="$pages/rpm/$arch"
    if [ "$n" = 0 ]; then echo "  rpm $arch: no package in the release"; continue; fi
    [ "$ALLOW_UNSIGNED" = 1 ] || while IFS= read -r f; do check_rpm_signed "$assets/$f"; done <"$list"
    new="$TMP/rpm-new-$arch"; merged="$TMP/rpm-merged-$arch"
    rm -rf "$new" "$merged"; mkdir -p "$new" "$merged"
    # The packages are not copied to Pages: their location is the release asset (xml:base), so dnf downloads them
    # from GitHub. gz keeps the metadata readable by the oldest dnf and yum still in use.
    createrepo_c --quiet --no-database --general-compress-type gz --compress-type gz \
      --baseurl "$RELEASES_URL/$version/" --pkglist "$list" -o "$new" "$assets" || die "createrepo_c failed for $arch"
    # The new repositories first: for the same name, version and architecture their entry wins (a rerun). --all keeps the
    # older versions, which are dropped by default.
    sources=(-r "$new" -r "$release")
    [ ! -d "$repo/repodata" ] || sources+=(-r "$repo")
    mergerepo_c --all --no-database --compress-type gz -o "$merged" "${sources[@]}" || die "mergerepo_c failed for $arch"
    rm -rf "$repo/repodata"; mkdir -p "$repo"
    cp -r "$merged/repodata" "$repo/repodata"
    gpg_sign --armor --detach-sign -o "$repo/repodata/repomd.xml.asc" "$repo/repodata/repomd.xml"
    echo "  rpm $arch: $n package(s) of $version added, repodata signed"
  done
}

# ---------------------------------------------------------------- APT repository
# The Packages file lists every version: the stanzas of <version> are generated from the debs, the older ones are kept
# from the previous file. A stanza is dropped from the old file when the new one names the same Filename (a rerun).
update_apt_index() { # <version> <assets> <pages>
  local version="$1" assets="$2" pages="$3" dir="$3/apt-index" stage="$TMP/apt-stage" work="$TMP/apt-work" n f
  n="$(find "$assets" -maxdepth 1 -name '*.deb' | wc -l)"
  [ "$n" -gt 0 ] || { echo "  apt: no .deb in the release"; return 0; }
  rm -rf "$stage" "$work"; mkdir -p "$stage/$version" "$stage/$APT_TAG" "$work" "$dir"
  for f in "$assets"/*.deb; do ln -s "$f" "$stage/$version/"; done
  ln -s "$dir/partnerit-release_${RELEASE_PKG_VERSION}_all.deb" "$stage/$APT_TAG/"
  # The Filename of every stanza is <tag>/<file>, relative to the releases download URL, where the index also lives.
  ( cd "$stage" && apt-ftparchive -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false packages "$version" &&
    apt-ftparchive -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false packages "$APT_TAG" ) >"$work/new" \
    || die "apt-ftparchive packages failed"
  [ -s "$work/new" ] || die "apt-ftparchive made an empty Packages file"
  if [ -s "$dir/Packages" ]; then
    awk 'BEGIN { RS=""; FS="\n" } FNR==NR { for (i=1;i<=NF;i++) if ($i ~ /^Filename: /) { sub(/^Filename: /, "", $i); drop[$i]=1 } next }
         { keep=1; for (i=1;i<=NF;i++) if ($i ~ /^Filename: /) { fn=$i; sub(/^Filename: /, "", fn); if (fn in drop) keep=0 } if (keep) printf "%s\n\n", $0 }' \
      "$work/new" "$dir/Packages" >"$work/old" || die "cannot merge the Packages files"
  else
    : >"$work/old"
  fi
  cat "$work/old" "$work/new" >"$work/Packages"
  # Packages.xz is what apt fetches first; the plain file is kept as the state of the next update.
  xz -9e -k -c "$work/Packages" >"$work/Packages.xz"
  mkdir -p "$work/rel"
  cp "$work/Packages" "$work/Packages.xz" "$work/rel/"
  ( cd "$work/rel" && apt-ftparchive \
      -o APT::FTPArchive::Release::Origin=PartnerIT -o APT::FTPArchive::Release::Label=PartnerIT \
      -o APT::FTPArchive::Release::Suite="$APT_TAG" -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
      -o APT::FTPArchive::Release::Description="PartnerIT packages (the files are the assets of the GitHub releases)" \
      -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false release . ) >"$work/Release" || die "apt-ftparchive release failed"
  gpg_sign --clearsign -o "$work/InRelease" "$work/Release"
  gpg_sign --armor --detach-sign -o "$work/Release.gpg" "$work/Release"
  rm -f "$dir"/Packages "$dir"/Packages.xz "$dir"/Release "$dir"/InRelease "$dir"/Release.gpg
  cp "$work/Packages" "$work/Packages.xz" "$work/Release" "$work/InRelease" "$work/Release.gpg" "$dir/"
  echo "  apt: $n package(s) of $version added, index signed ($(grep -c '^Package: ' "$dir/Packages") stanza(s) in all)"
}

# ---------------------------------------------------------------- commands
cmd="${1:-}"; [ -n "$cmd" ] && shift || true
case "$cmd" in
  -h|--help|help) sed -n '2,/^# Where packages live/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
  check-key)
    load_key; echo "ok: the private key $FPR matches ${PUBKEY_FILE#"$ROOT"/} and signs" ;;
  sign-rpms)
    [ $# -eq 1 ] || usage_error "sign-rpms needs one directory"
    [ -d "$1" ] || die "$1 is not a directory"
    load_key
    shopt -s nullglob; files=("$1"/*.rpm); shopt -u nullglob
    [ ${#files[@]} -gt 0 ] || { echo "no .rpm in $1"; exit 0; }
    sign_rpm_files "${files[@]}" ;;
  release-packages)
    [ $# -eq 1 ] || usage_error "release-packages needs one directory"
    load_key; build_release_packages "$1"; rm -f "$1/partnerit.gpg.asc" ;;
  verify)
    assets=""; pages=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --assets) [ $# -ge 2 ] || usage_error "--assets needs a directory"; assets="$2"; shift 2 ;;
        --pages) [ $# -ge 2 ] || usage_error "--pages needs a directory"; pages="$2"; shift 2 ;;
        *) usage_error "unknown argument: $1" ;;
      esac
    done
    [ -n "$assets$pages" ] || usage_error "verify needs --pages or --assets"
    [ -z "$assets" ] || [ -d "$assets" ] || die "$assets is not a directory"
    [ -z "$pages" ] || [ -d "$pages" ] || die "$pages is not a directory"
    load_public_key
    [ -z "$pages" ] || check_state "$pages"
    if [ -n "$assets" ]; then
      check_debs_signed "$assets"
      for f in "$assets"/*.rpm; do [ ! -e "$f" ] || check_rpm_signed "$f"; done
      echo "  every .rpm and .deb in $assets is genuine"
    fi
    echo "ok: checked with the key $FPR" ;;
  update)
    version=""; assets=""; pages=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --assets) [ $# -ge 2 ] || usage_error "--assets needs a directory"; assets="$2"; shift 2 ;;
        --pages) [ $# -ge 2 ] || usage_error "--pages needs a directory"; pages="$2"; shift 2 ;;
        --allow-unsigned-rpms) ALLOW_UNSIGNED=1; shift ;;
        -*) usage_error "unknown option: $1" ;;
        *) [ -z "$version" ] || usage_error "more than one version given"; version="$1"; shift ;;
      esac
    done
    [ -n "$version" ] && [ -n "$assets" ] && [ -n "$pages" ] || usage_error "update needs <version>, --assets and --pages"
    [[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.]+)?$ ]] || usage_error "the version must look like v0.1.0, got '$version'"
    [ -d "$assets" ] || die "$assets is not a directory"
    [ -d "$pages" ] || die "$pages is not a directory"
    case "$version" in *-*) echo "$version is a pre-release: the repositories are not updated"; exit 0 ;; esac
    load_key
    echo "== repositories for $version (key $FPR)"
    # Everything that is merged or indexed is checked before the first file is written.
    check_state "$pages"
    check_debs_signed "$assets"
    publish_release_packages "$pages"
    update_rpm_repo "$version" "$assets" "$pages"
    update_apt_index "$version" "$assets" "$pages"
    : >"$pages/.nojekyll"
    echo "done" ;;
  "") usage_error "the command is missing" ;;
  *) usage_error "unknown command: $cmd" ;;
esac
