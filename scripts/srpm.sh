#!/usr/bin/env bash
# Makes the source package (src.rpm) of a released version for Fedora COPR and the openSUSE Build Service, which build
# partnerit and partnerit-core from source without a network.
#
# Usage: scripts/srpm.sh <version> --out <dir> [--cache <dir>]
#   Takes the source of the tag <version> from this checkout (the tag must be the one on GitHub) and writes to <dir>:
#     partnerit-<v>-1.src.rpm            everything below in one file: what COPR gets
#     sources/                           the same as single files: what the openSUSE Build Service gets
#       partnerit.spec                   packaging/rpm/partnerit.spec with the version filled in
#       partnerit-<v>.tar.gz             the tag
#       partnerit-<v>-crates.tar.zst     the Rust crates of Cargo.lock (cargo vendor; the ones for other systems emptied)
#       partnerit-<v>-npm.tar.zst        the npm packages of the page's lock file, as the registry has them
#       beads-<v>.tar.gz                 the source of bd at the version sidecars/manifest.json pins
#       beads-<v>-modules.tar.zst        the Go modules of its go.sum (go mod vendor), one of them replaced by
#                                        packaging/rpm/minmaxheap.go for its licence
#       _constraints                     what a worker of the openSUSE Build Service needs
#     SHA256SUMS                         the checksums of all of them
#   The crates, the npm packages and the Go modules are checked against the lock files, and the source of bd against BD_SHA256.
#   The archives are the same bytes on every run with the same tool image.
#   --cache    keep the downloads of cargo and Go there and reuse them
# The packages have the names and the paths of the .rpm files in the project's own DNF repository, so either upgrades the
# other. Nothing is uploaded here; scripts/e2e-srpm.sh builds and starts what this makes.
# Exit codes: 0 done, 1 failed, 2 bad usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_URL="${PARTNERIT_REPO_URL:-https://github.com/PartnerIT-pl/partnerit}"
IMAGE="partnerit-rpm-tools:local"
TARGETS="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
# bd: a new version in sidecars/manifest.json needs its commit and the checksum of GitHub's archive of its tag here.
BD_VERSION=1.3.4
BD_COMMIT=7ef2fd05eb0cd3bdbde051f93cfc14ccf270cdde
BD_SHA256=450284d684e9b114a59ea60afb578dbdca40b2e5307d2c349a9ec37760409c46
BD_URL="https://github.com/gastownhall/beads/archive/v$BD_VERSION/beads-$BD_VERSION.tar.gz"

die() { echo "srpm.sh: $*" >&2; exit 1; }
help() { sed -n '2,/^# Exit codes/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
usage_error() { echo "srpm.sh: $*" >&2; help >&2; exit 2; }

version=""; out=""; cache=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) help; exit 0 ;;
    --out) [ $# -ge 2 ] || usage_error "--out needs a directory"; out="$2"; shift 2 ;;
    --cache) [ $# -ge 2 ] || usage_error "--cache needs a directory"; cache="$2"; shift 2 ;;
    -*) usage_error "unknown option: $1" ;;
    *) [ -z "$version" ] || usage_error "more than one version given"; version="$1"; shift ;;
  esac
done
[ -n "$version" ] && [ -n "$out" ] || usage_error "<version> and --out are needed"
[[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || usage_error "the version must look like v0.1.0 (the stores get releases only), got '$version'"
for t in docker git curl python3; do command -v "$t" >/dev/null || die "$t is required"; done
v="${version#v}"

commit="$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$version^{commit}")" || die "this checkout has no tag $version (git fetch --tags)"
published="$(git ls-remote "$REPO_URL" "refs/tags/$version" "refs/tags/$version^{}" | tail -1 | cut -f1)"
[ "$published" = "$commit" ] || die "the tag $version here ($commit) is not the one on $REPO_URL (${published:-none})"
epoch="$(git -C "$ROOT" log -1 --format=%ct "$commit")"
pinned="$(git -C "$ROOT" show "$commit:partnerit-app/sidecars/manifest.json" | python3 -I -c 'import json, sys; print(" ".join(sorted({e["version"] for l in json.load(sys.stdin)["platforms"].values() for e in l if e["name"] == "bd"})))')"
[ "$pinned" = "$BD_VERSION" ] || die "$version pins bd $pinned, this script knows the source of $BD_VERSION: set BD_VERSION, BD_COMMIT and BD_SHA256"

mkdir -p "$out"; out="$(cd "$out" && pwd)"
[ -z "$cache" ] || { mkdir -p "$cache"; cache="$(cd "$cache" && pwd)"; }
# Beside the result, not in /tmp: the unpacked crates are hundreds of megabytes and /tmp is often memory.
work="$(mktemp -d "$out/.work.XXXXXX")"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
mkdir -p "$work/src" "$work/sources" "${cache:=$work/cache}"
src="$work/sources"

echo "srpm.sh: $version is $commit"
git -C "$ROOT" archive --format=tar.gz --prefix="partnerit-$v/" -o "$src/partnerit-$v.tar.gz" "$commit"
curl -fsSL -o "$src/beads-$BD_VERSION.tar.gz" "$BD_URL" || die "cannot download $BD_URL"
sum="$(sha256sum "$src/beads-$BD_VERSION.tar.gz" | cut -d' ' -f1)"
[ "$sum" = "$BD_SHA256" ] || die "the source of bd $BD_VERSION has the checksum $sum, expected $BD_SHA256"
cp "$ROOT/packaging/rpm/_constraints" "$src/"
sed -e "s/@VERSION@/$v/g" -e "s/@BD_VERSION@/$BD_VERSION/" -e "s/@BD_COMMIT@/$BD_COMMIT/" \
  -e "s/@CHANGELOG_DATE@/$(LC_ALL=C date -u -d "@$epoch" '+%a %b %d %Y')/" "$ROOT/packaging/rpm/partnerit.spec" >"$src/partnerit.spec"

. "$ROOT/scripts/tool-image.sh"
tool_image "$IMAGE" "$ROOT/scripts/rpm" || die "cannot build the tool image"
echo "srpm.sh: fetching the crates, the npm packages and the Go modules"
docker run --rm -i --name "partnerit-srpm-$$" --memory 4g --user "$(id -u):$(id -g)" -e HOME=/w/home \
  -e CARGO_HOME=/cache/cargo -e GOMODCACHE=/cache/go -e GOCACHE=/w/gocache -e GOFLAGS=-modcacherw -e GOTOOLCHAIN=local \
  -e V="$v" -e BD="$BD_VERSION" -e TARGETS="$TARGETS" -e SOURCE_DATE_EPOCH="$epoch" \
  -v "$work:/w" -v "$cache:/cache" -v "$ROOT/scripts/rpm/vendor.py:/vendor.py:ro" \
  -v "$ROOT/packaging/rpm/minmaxheap.go:/minmaxheap.go:ro" -w /w/src "$IMAGE" bash -euo pipefail <<'IN' || die "the source package could not be made"
mkdir -p "$HOME"
S=/w/sources
tar -xzf "$S/partnerit-$V.tar.gz"
tar -xzf "$S/beads-$BD.tar.gz"
pack() { # <archive> <path>...: the same bytes for the same files
  local archive="$1"; shift
  tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --mtime="@$SOURCE_DATE_EPOCH" --format=gnu -cf - "$@" | zstd -q -19 -T2 -o "$archive"
}
app="partnerit-$V/partnerit-app"
# The unpacked copies of an earlier run are not used, and the archives are checked before they are unpacked again.
rm -rf "$CARGO_HOME/registry/src"
cargo fetch --quiet --locked --manifest-path "$app/Cargo.toml"
python3 -I /vendor.py crates "$app/Cargo.lock" "$CARGO_HOME"/registry/cache/*
rm -rf "$CARGO_HOME/registry/src"
# The configuration that cargo prints is in the spec.
cargo vendor --quiet --locked --versioned-dirs --manifest-path "$app/Cargo.toml" "partnerit-$V/vendor/crates" >/dev/null
python3 -I /vendor.py stub "partnerit-$V/vendor/crates" "$app/Cargo.toml" $TARGETS
python3 -I /vendor.py npm "$app/ui/package-lock.json" "partnerit-$V/vendor/npm"
( cd "beads-$BD" && go mod vendor && go mod verify >/dev/null )
# The one module whose licence Fedora does not accept for code; see the file.
heap="beads-$BD/vendor/github.com/esote/minmaxheap"
[ -f "$heap/heap.go" ] || { echo "bd has no $heap any more: remove packaging/rpm/minmaxheap.go" >&2; exit 1; }
rm -r "$heap" && install -Dm644 /minmaxheap.go "$heap/heap.go"
echo "  Go modules: $(grep -c '^# ' "beads-$BD/vendor/modules.txt")"
# Nothing that is already compiled may be among the sources of the packages. (The npm packages of the page's build tools
# contain compiled programs; they run during the build and nothing of them is in the packages.)
for d in "partnerit-$V/vendor/crates" "beads-$BD/vendor"; do
  python3 -I /vendor.py compiled "$d" >&2 || { echo "compiled files among the vendored sources (above)" >&2; exit 1; }
done
pack "$S/partnerit-$V-crates.tar.zst" "partnerit-$V/vendor/crates"
pack "$S/partnerit-$V-npm.tar.zst" "partnerit-$V/vendor/npm"
pack "$S/beads-$BD-modules.tar.zst" "beads-$BD/vendor"
# Without the distribution's suffix: the store that rebuilds it adds its own.
rpmbuild -bs --quiet --define "_sourcedir $S" --define "_srcrpmdir /w" --define "_topdir /w/rpmbuild" --undefine dist "$S/partnerit.spec"
IN
srpm="partnerit-$v-1.src.rpm"
[ -s "$work/$srpm" ] || die "rpmbuild made no $srpm"
rm -rf "$out/sources"
mv "$src" "$out/sources"
mv "$work/$srpm" "$out/$srpm"
( cd "$out" && sha256sum "$srpm" sources/* >SHA256SUMS )
echo "srpm.sh: $out/$srpm ($(du -h "$out/$srpm" | cut -f1))"
