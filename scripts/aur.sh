#!/usr/bin/env bash
# Prepares the AUR packages partnerit-bin and partnerit-core-bin for a released version.
#
# Usage: scripts/aur.sh prepare <version> --out <dir> [--arches x86_64,aarch64] [--cache <dir>]
#   Downloads the .deb files of the GitHub release <version> (read-only), computes their sha256 and the one of the
#   LICENSE of that tag, and writes <dir>/partnerit-bin/ and <dir>/partnerit-core-bin/ with a PKGBUILD (pkgver and the
#   checksums filled in from packaging/aur) and a .SRCINFO (makepkg --printsrcinfo, run in the archlinux image of
#   scripts/arch/Dockerfile). Each directory is then a ready AUR repository: the owner commits both files to the AUR
#   (README, "Installing on Arch Linux"). Nothing is uploaded here.
#   --arches   architectures to offer (default both; a release without an arm64 .deb needs --arches x86_64)
#   --cache    keep the downloaded files there and reuse them
# Exit codes: 0 done, 1 failed, 2 bad usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELEASES_URL="${PARTNERIT_RELEASES_URL:-https://github.com/PartnerIT-pl/partnerit/releases/download}"
RAW_URL="${PARTNERIT_RAW_URL:-https://raw.githubusercontent.com/PartnerIT-pl/partnerit}"
IMAGE="partnerit-arch-tools:local"

die() { echo "aur.sh: $*" >&2; exit 1; }
usage_error() { echo "aur.sh: $*" >&2; sed -n '2,/^# Exit codes/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }

[ "${1:-}" = prepare ] || { [ "${1:-}" = -h ] || [ "${1:-}" = --help ] && { sed -n '2,/^# Exit codes/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0; }; usage_error "the command must be 'prepare'"; }
shift
version=""; out=""; arches="x86_64,aarch64"; cache=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || usage_error "--out needs a directory"; out="$2"; shift 2 ;;
    --arches) [ $# -ge 2 ] || usage_error "--arches needs a list"; arches="$2"; shift 2 ;;
    --cache) [ $# -ge 2 ] || usage_error "--cache needs a directory"; cache="$2"; shift 2 ;;
    -*) usage_error "unknown option: $1" ;;
    *) [ -z "$version" ] || usage_error "more than one version given"; version="$1"; shift ;;
  esac
done
[ -n "$version" ] && [ -n "$out" ] || usage_error "prepare needs <version> and --out"
[[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || usage_error "the version must look like v0.1.0 (the AUR gets releases only), got '$version'"
for a in ${arches//,/ }; do case "$a" in x86_64|aarch64) ;; *) usage_error "unknown architecture '$a'" ;; esac; done
command -v docker >/dev/null || die "docker is required (makepkg --printsrcinfo runs in the archlinux image)"
command -v curl >/dev/null || die "curl is required"
pkgver="${version#v}"

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
dl="${cache:-$work/dl}"; mkdir -p "$dl" "$out"
fetch() { # <url> <file>: a download that is kept when a cache directory is given
  [ -s "$dl/$2" ] || curl -fsSL -o "$dl/$2" "$1" || die "cannot download $1"
  sha256sum "$dl/$2" | cut -d' ' -f1
}

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "aur.sh: building the tool image $IMAGE" >&2
  docker build -q -t "$IMAGE" "$ROOT/scripts/arch" >/dev/null || die "cannot build the tool image"
fi

lic_sha="$(fetch "$RAW_URL/$version/LICENSE" "LICENSE-$version")"
for pkg in partnerit-bin partnerit-core-bin; do
  name="${pkg%-bin}"
  dir="$out/$pkg"; rm -rf "$dir"; mkdir -p "$dir"
  cp "$ROOT/packaging/aur/$pkg/PKGBUILD" "$dir/PKGBUILD"
  # The core's pacman install script (restarts the running cores on an upgrade) is shared with the project's own package.
  [ "$pkg" != partnerit-core-bin ] || cp "$ROOT/packaging/arch/partnerit-core/partnerit-core.install" "$dir/partnerit-core.install"
  sed -i -e "s/^pkgver=.*/pkgver=$pkgver/" -e "s/^pkgrel=.*/pkgrel=1/" -e "s/^sha256sums=.*/sha256sums=('$lic_sha')/" "$dir/PKGBUILD"
  for a in x86_64 aarch64; do
    case "$a" in x86_64) da=amd64 ;; aarch64) da=arm64 ;; esac
    if [[ ",$arches," == *",$a,"* ]]; then
      s="$(fetch "$RELEASES_URL/$version/${name}_${pkgver}_$da.deb" "${name}_${pkgver}_$da.deb")"
      sed -i "s/^sha256sums_$a=.*/sha256sums_$a=('$s')/" "$dir/PKGBUILD"
      echo "  $pkg $a: ${s:0:16}..."
    else
      # An architecture that is not offered leaves no trace in the file.
      sed -i -e "/_$a=/d" -e "s/ '$a'//" -e "s/'$a' //" "$dir/PKGBUILD"
      sed -i "s/\"$name-\$pkgver-$da.deb\" //; s/ \"$name-\$pkgver-$da.deb\"//" "$dir/PKGBUILD"
    fi
  done
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$dir:$dir" -w "$dir" "$IMAGE" \
    bash -c 'makepkg --printsrcinfo > .SRCINFO' || die "makepkg --printsrcinfo failed for $pkg"
  echo "  $pkg: PKGBUILD and .SRCINFO in $dir"
done
