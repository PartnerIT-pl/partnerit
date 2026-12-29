#!/usr/bin/env bash
# Builds the Arch Linux packages of a release, signs them and builds the signed pacman repositories.
#
# Usage:
#   scripts/arch.sh build <version> --assets <dir> [--out <dir>] [--arch x86_64|aarch64]
#       Repackages the release .deb files found in <assets> (partnerit_*_<amd64|arm64>.deb, partnerit-core_*_<...>.deb) into
#       partnerit-<ver>-1-<arch>.pkg.tar.zst and partnerit-core-<ver>-1-<arch>.pkg.tar.zst in <out> (default: <assets>),
#       with the PKGBUILDs of packaging/arch. Architectures without a .deb are skipped (--arch limits the list).
#   scripts/arch.sh sign <dir>
#       Signs every .pkg.tar.zst in <dir> with the project key (a detached binary <file>.sig, which pacman looks for).
#   scripts/arch.sh update <version> --assets <dir> --repo <dir>
#       Adds the signed packages of <version> found in <assets> to the pacman repositories kept in <repo> (their
#       databases as the last update left them: an empty directory starts new ones). For each architecture
#       <repo>/<arch>/ ends up holding the files to upload to that release: partnerit.db and partnerit.files (and their
#       .sig, made by repo-add --sign), the packages and their .sig. <repo>/<arch>.keep lists the files the release
#       must keep; every other asset of it is superseded and can be deleted. Pre-release versions are not added. The
#       packages and the databases of the earlier state must carry the project's signature (<file>.sig next to each).
#   scripts/arch.sh verify --repo <dir>
#       The check of the earlier state on its own, with the public key only. Changes nothing.
#   scripts/arch.sh check-key
#       Checks that the signing key is configured and matches the committed public key.
#
# Where things live (design, owner's decision of 2026-12-11 for job-0xp, and its reasons):
#   pacman fetches <Server>/<repo>.db, <Server>/<repo>.db.sig, <Server>/<package file> and <Server>/<package file>.sig,
#   always from one directory, and the database holds file names only. A repository on GitHub therefore has to be a flat
#   set of release assets: one rolling release per architecture, tagged "arch-x86_64" and "arch-aarch64" (one database
#   holds one version of a package name, so two architectures cannot share one), served as
#       Server = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch
#   The release of a version keeps its own copy of the packages (they are also installable with pacman -U); the rolling
#   release keeps only the current version of each package, like every pacman repository: repo-add replaces the entry and the
#   workflow deletes the superseded files. The branch gh-pages keeps a copy of the databases and their signatures
#   (pacman/<arch>/), which the next update extends: one push changes them together, while an interrupted upload to the
#   rolling release can leave a database there without its signature. Running the workflow repos.yml again repairs the release.
#   The official archlinux image is x86_64 only. The packages only repackage binaries, so the aarch64 ones are built in the
#   same x86_64 container with a makepkg configuration whose CARCH is aarch64 (nothing runs the aarch64 binaries); the
#   result is an ordinary package for Arch Linux ARM.
#
# Environment (the same as scripts/repos.sh):
#   PARTNERIT_GPG_PRIVATE_KEY      the armored private signing key (a GitHub Actions secret); required for sign and update
#   PARTNERIT_GPG_PASSPHRASE       its passphrase (empty or unset for a key without one)
#   PARTNERIT_GPG_PUBLIC_KEY_FILE  the public key, default packaging/partnerit.gpg.asc (committed; it must belong to the
#                                  private key, the script compares the fingerprints)
#   PARTNERIT_ARCH_NO_DOCKER=1     run the tools on this machine (an Arch system) instead of in the image scripts/arch/Dockerfile
# By default the command runs in a container built from scripts/arch/Dockerfile (archlinux with base-devel and gnupg).
# Directories named on the command line are mounted at the same paths. The private key goes in through the environment only,
# and only for the commands that sign; the container has no network.
# Exit codes: 0 done (or nothing to do), 1 failed or refused, 2 bad usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="partnerit-arch-tools:local"
PUBKEY_FILE="${PARTNERIT_GPG_PUBLIC_KEY_FILE:-$ROOT/packaging/partnerit.gpg.asc}"
REPO_NAME="partnerit"
ARCHES="x86_64 aarch64"

die() { echo "arch.sh: $*" >&2; exit 1; }
usage_error() { echo "arch.sh: $*" >&2; sed -n '2,/^# Where things live/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }

# ---------------------------------------------------------------- run in the container
if [ "${PARTNERIT_ARCH_IN_CONTAINER:-}" != 1 ] && [ "${PARTNERIT_ARCH_NO_DOCKER:-}" != 1 ] && [ "${1:-}" != -h ] && [ "${1:-}" != --help ]; then
  command -v docker >/dev/null || die "docker is required (or run this on an Arch system with base-devel and gnupg and set PARTNERIT_ARCH_NO_DOCKER=1)"
  . "$ROOT/scripts/tool-image.sh"
  tool_image "$IMAGE" "$ROOT/scripts/arch" || die "cannot build the tool image"
  case "${1:-}" in check-key|sign|update) key=(-e PARTNERIT_GPG_PRIVATE_KEY -e PARTNERIT_GPG_PASSPHRASE) ;; *) key=() ;; esac
  mounts=(-v "$ROOT:$ROOT:ro"); args=()
  for a in "$@"; do
    # A directory argument becomes an absolute path and is mounted at that path.
    if [ -d "$a" ]; then d="$(cd "$a" && pwd)"; mounts+=(-v "$d:$d"); args+=("$d"); else args+=("$a"); fi
  done
  if [ -f "$PUBKEY_FILE" ]; then d="$(cd "$(dirname "$PUBKEY_FILE")" && pwd)"; mounts+=(-v "$d:$d:ro"); fi
  exec docker run --rm --network none --memory 3g --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp -e PARTNERIT_ARCH_IN_CONTAINER=1 \
    ${key[@]+"${key[@]}"} -e "PARTNERIT_GPG_PUBLIC_KEY_FILE=$PUBKEY_FILE" "${mounts[@]}" "$IMAGE" "$ROOT/scripts/arch.sh" "${args[@]}"
fi

for t in makepkg repo-add bsdtar gpg zstd; do
  command -v "$t" >/dev/null || die "$t is missing (it is in the image scripts/arch/Dockerfile)"
done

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

# ---------------------------------------------------------------- the signing key
# Imports the private key into a private keyring and proves that it signs. Sets FPR. (The same checks as scripts/repos.sh:
# that script cannot be sourced, and it runs in another image.)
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
  # repo-add --sign calls gpg itself, without a way to pass the passphrase: put it in the (temporary) gpg configuration.
  printf 'batch\npinentry-mode loopback\npassphrase-file %s\n' "$PASSFILE" >"$GNUPGHOME/gpg.conf"
}

# Only the public key, for the command that checks and signs nothing. Sets FPR.
load_public_key() {
  [ -f "$PUBKEY_FILE" ] || die "the public key ${PUBKEY_FILE#"$ROOT"/} is missing"
  gpg --batch --quiet --import "$PUBKEY_FILE" 2>/dev/null || die "${PUBKEY_FILE#"$ROOT"/} is not a public key"
  FPR="$(gpg --batch --with-colons --show-keys "$PUBKEY_FILE" 2>/dev/null | awk -F: '/^pub/ {p=1; next} p && /^fpr/ {print $10; exit}')"
  [ -n "$FPR" ] || die "${PUBKEY_FILE#"$ROOT"/} is not a public key"
}

# Detached binary signature <file>.sig, the form pacman looks for.
sign_file() { gpg --batch --yes --quiet -u "$FPR" --detach-sign --no-armor -o "$1.sig" "$1"; }

# Fails unless <file>.sig is a valid signature of the project key over <file>.
check_signed() { # <file>
  local out
  [ -f "$1.sig" ] || die "${1##*/} has no signature (${1##*/}.sig). Sign it with 'scripts/arch.sh sign <dir>' before it is uploaded to the release"
  out="$(gpg --batch --status-fd 1 --verify "$1.sig" "$1" 2>/dev/null)" || die "${1##*/}: the signature is not valid"
  grep -q "^\[GNUPG:\] VALIDSIG $FPR " <<<"$out" || die "${1##*/} is signed with a key other than the project key $FPR"
}

# ---------------------------------------------------------------- build
# Prints the version of the package files for a release version: a pre-release part has no hyphen in a pkgver (0.2.0_rc.1).
# A pre-release part follows the number directly (0.3.4rc.1): vercmp then sorts it before 0.3.4, while 0.3.4_rc.1 is newer than it.
pkgver_of() { local v="${1#v}"; echo "${v//-/}"; }

debarch_of() { case "$1" in x86_64) echo amd64 ;; aarch64) echo arm64 ;; esac; }

build_packages() { # <version> <assets> <out> [arch]
  local version="$1" assets="$2" out="$3" only_arch="${4:-}" arch pkg deb debs dir conf pkgver built=0 n
  pkgver="$(pkgver_of "$version")"
  mkdir -p "$out"
  for arch in $ARCHES; do
    [ -z "$only_arch" ] || [ "$only_arch" = "$arch" ] || continue
    conf="$TMP/makepkg-$arch.conf"
    # The same configuration as the system's, for the target architecture. makepkg refuses a PKGBUILD whose arch() does not
    # list CARCH; nothing is executed for the target, so building for aarch64 on x86_64 is only a matter of this label.
    # zstd level 19 instead of the default 20: a quarter of the memory for a few percent in size (the window has a 150 MB file).
    sed -e "s/^CARCH=.*/CARCH=\"$arch\"/" -e "s/^CHOST=.*/CHOST=\"$arch-unknown-linux-gnu\"/" \
        -e 's/^COMPRESSZST=.*/COMPRESSZST=(zstd -c -T0 -19 -)/' /etc/makepkg.conf >"$conf"
    for pkg in partnerit partnerit-core; do
      # The window's .deb is named partnerit_<ver>_<arch>.deb, the core's partnerit-core_<ver>_<arch>.deb.
      shopt -s nullglob; debs=("$assets/${pkg}_"*"_$(debarch_of "$arch").deb"); shopt -u nullglob
      if [ ${#debs[@]} -eq 0 ]; then echo "  $pkg $arch: no .deb in the release, skipped"; continue; fi
      [ ${#debs[@]} -eq 1 ] || die "more than one ${pkg}_*_$(debarch_of "$arch").deb in $assets"
      deb="${debs[0]}"
      dir="$TMP/build/$arch/$pkg"
      rm -rf "$dir"; mkdir -p "$dir"
      cp "$ROOT/packaging/arch/$pkg/PKGBUILD" "$dir/PKGBUILD"
      # The core's install script (restarts the running cores on an upgrade) sits next to its PKGBUILD.
      [ ! -f "$ROOT/packaging/arch/$pkg/$pkg.install" ] || cp "$ROOT/packaging/arch/$pkg/$pkg.install" "$dir/$pkg.install"
      cp "$ROOT/LICENSE" "$dir/LICENSE"
      cp "$deb" "$dir/${pkg}_${pkgver}_$(debarch_of "$arch").deb"
      ( cd "$dir" && PARTNERIT_PKGVER="$pkgver" PKGDEST="$out" PACKAGER="PartnerIT <https://github.com/PartnerIT-pl/partnerit>" \
          makepkg --config "$conf" --force --nodeps --nocheck --noconfirm --skippgpcheck >"$TMP/makepkg.log" 2>&1 ) \
        || { tail -30 "$TMP/makepkg.log" >&2; die "makepkg failed for $pkg ($arch)"; }
      n="$pkg-$pkgver-1-$arch.pkg.tar.zst"
      [ -s "$out/$n" ] || die "makepkg made no $n"
      echo "  built $n ($(du -h "$out/$n" | cut -f1))"
      built=$((built + 1))
    done
  done
  [ "$built" -gt 0 ] || echo "  no Arch package was built: there is no matching .deb in $assets"
}

# ---------------------------------------------------------------- sign and update
sign_packages() { # <dir>
  local f n=0
  shopt -s nullglob
  for f in "$1"/*.pkg.tar.zst; do rm -f "$f.sig"; sign_file "$f"; check_signed "$f"; echo "  signed ${f##*/}"; n=$((n + 1)); done
  shopt -u nullglob
  [ "$n" -gt 0 ] || echo "no .pkg.tar.zst in $1"
}

# The databases of the earlier releases are extended and signed again, so each must carry the project's signature. One that
# is not there starts a new repository. (An older database that the project signed passes: it lacks packages, it adds none.
# After a change of the signing key the databases of the old key are refused: sign the copies on gh-pages, pacman/<arch>/,
# again with the new key first.)
check_state() { # <repo>
  local arch n f
  for arch in $ARCHES; do
    for n in db files; do
      f="$1/$arch/$REPO_NAME.$n"
      if [ ! -e "$f" ]; then echo "  earlier state, pacman $arch: no $REPO_NAME.$n"; continue; fi
      [ -f "$f.sig" ] || die "$arch: the $REPO_NAME.$n of the earlier state has no signature ($REPO_NAME.$n.sig): the repository is not updated from it"
      check_signed "$f"
      echo "  earlier state, pacman $arch: $REPO_NAME.$n is signed"
    done
  done
}

update_repos() { # <version> <assets> <repo>
  local version="$1" assets="$2" repo="$3" arch dir pkgs f n name keep
  for arch in $ARCHES; do
    shopt -s nullglob; pkgs=("$assets"/*-"$arch".pkg.tar.zst); shopt -u nullglob
    if [ ${#pkgs[@]} -eq 0 ]; then echo "  pacman $arch: no package in the release"; continue; fi
    for f in "${pkgs[@]}"; do check_signed "$f"; done
    dir="$repo/$arch"; mkdir -p "$dir"
    # The state of the previous run is the released db and files (plain files named .db and .files): repo-add wants them
    # under their .tar.zst names. Everything else in <dir> is of no interest.
    for n in db files; do
      if [ -f "$dir/$REPO_NAME.$n" ] && [ ! -L "$dir/$REPO_NAME.$n" ]; then mv -f "$dir/$REPO_NAME.$n" "$dir/$REPO_NAME.$n.tar.zst"; fi
      rm -f "$dir/$REPO_NAME.$n" "$dir/$REPO_NAME.$n.sig" "$dir/$REPO_NAME.$n.tar.zst.sig"
    done
    for f in "${pkgs[@]}"; do cp -f "$f" "$f.sig" "$dir/"; done
    ( cd "$dir" && repo-add --quiet --sign --key "$FPR" "$REPO_NAME.db.tar.zst" "${pkgs[@]##*/}" ) >"$TMP/repo-add.log" 2>&1 \
      || { cat "$TMP/repo-add.log" >&2; die "repo-add failed for $arch"; }
    # GitHub release assets are plain files: the names pacman asks for (.db, .files) replace repo-add's symlinks.
    for n in db files; do
      rm -f "$dir/$REPO_NAME.$n" "$dir/$REPO_NAME.$n.sig"
      cp "$dir/$REPO_NAME.$n.tar.zst" "$dir/$REPO_NAME.$n"
      cp "$dir/$REPO_NAME.$n.tar.zst.sig" "$dir/$REPO_NAME.$n.sig"
      check_signed "$dir/$REPO_NAME.$n"
      rm -f "$dir/$REPO_NAME.$n.tar.zst" "$dir/$REPO_NAME.$n.tar.zst.sig" "$dir/$REPO_NAME.$n.tar.zst.old"
    done
    # The files the release must hold: the database, and every package file it names.
    keep="$repo/$arch.keep"
    { printf '%s\n' "$REPO_NAME.db" "$REPO_NAME.db.sig" "$REPO_NAME.files" "$REPO_NAME.files.sig"
      bsdtar -xOf "$dir/$REPO_NAME.db" --include='*/desc' | awk '/^%FILENAME%$/ {getline; print; print $0 ".sig"}'
    } | LC_ALL=C sort -u >"$keep"
    # A package the database no longer names is not kept in the upload directory either.
    for f in "$dir"/*.pkg.tar.zst "$dir"/*.pkg.tar.zst.sig; do
      [ -e "$f" ] || continue
      grep -qxF "${f##*/}" "$keep" || rm -f "$f"
    done
    name="$(bsdtar -xOf "$dir/$REPO_NAME.db" --include='*/desc' | awk '/^%NAME%$/ {getline; n = n " " $0} END {print n}')"
    echo "  pacman $arch: $version added, database and packages signed (in the database:$name)"
  done
}

# ---------------------------------------------------------------- commands
cmd="${1:-}"; [ -n "$cmd" ] && shift || true
semver_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.]+)?$'
case "$cmd" in
  -h|--help|help) sed -n '2,/^# Where things live/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
  check-key)
    load_key; echo "ok: the private key $FPR matches ${PUBKEY_FILE#"$ROOT"/} and signs" ;;
  sign)
    [ $# -eq 1 ] || usage_error "sign needs one directory"
    [ -d "$1" ] || die "$1 is not a directory"
    load_key; sign_packages "$1" ;;
  verify)
    [ $# -eq 2 ] && [ "$1" = --repo ] || usage_error "verify needs --repo <dir>"
    [ -d "$2" ] || die "$2 is not a directory"
    load_public_key; check_state "$2"; echo "ok: checked with the key $FPR" ;;
  build|update)
    version=""; assets=""; out=""; repo=""; only_arch=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --assets) [ $# -ge 2 ] || usage_error "--assets needs a directory"; assets="$2"; shift 2 ;;
        --out) [ $# -ge 2 ] || usage_error "--out needs a directory"; out="$2"; shift 2 ;;
        --repo) [ $# -ge 2 ] || usage_error "--repo needs a directory"; repo="$2"; shift 2 ;;
        --arch) [ $# -ge 2 ] || usage_error "--arch needs x86_64 or aarch64"; only_arch="$2"; shift 2 ;;
        -*) usage_error "unknown option: $1" ;;
        *) [ -z "$version" ] || usage_error "more than one version given"; version="$1"; shift ;;
      esac
    done
    [ -n "$version" ] && [ -n "$assets" ] || usage_error "$cmd needs <version> and --assets"
    [[ "$version" =~ $semver_re ]] || usage_error "the version must look like v0.1.0, got '$version'"
    [ -d "$assets" ] || die "$assets is not a directory"
    case "$only_arch" in ""|x86_64|aarch64) ;; *) usage_error "--arch must be x86_64 or aarch64" ;; esac
    if [ "$cmd" = build ]; then
      echo "== Arch packages for $version"
      build_packages "$version" "$assets" "${out:-$assets}" "$only_arch"
    else
      [ -n "$repo" ] || usage_error "update needs --repo"
      [ -d "$repo" ] || die "$repo is not a directory"
      case "$version" in *-*) echo "$version is a pre-release: the pacman repositories are not updated"; exit 0 ;; esac
      load_key
      echo "== pacman repositories for $version (key $FPR)"
      check_state "$repo"
      update_repos "$version" "$assets" "$repo"
      echo "done"
    fi ;;
  "") usage_error "the command is missing" ;;
  *) usage_error "unknown command: $cmd" ;;
esac
