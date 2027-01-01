#!/usr/bin/env bash
# The section "bd" of THIRD_PARTY_NOTICES (job-e2k5): the copyright and licence of bd, which every package with the core
# ships, and the licence texts of the Go modules compiled into it.
#
# Usage: scripts/third-party-bd.sh [--check]
#   without an option   writes the section; run it after a new version of bd (sidecars/manifest.json and scripts/srpm.sh)
#   --check             writes nothing and fails when the section is not what would be written
# The source of bd is the one scripts/srpm.sh pins (BD_VERSION, BD_SHA256). The modules are those `go list -deps ./cmd/bd`
# names with the flags of the vendor's release. Needs docker, curl, python3 and the network; Go runs in the tool image.
# Downloads are kept in PARTNERIT_NOTICES_CACHE (default ~/.cache/partnerit-notices).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="partnerit-rpm-tools:local"
die() { echo "third-party-bd.sh: $*" >&2; exit 1; }
mode=write
case "${1:-}" in
  "") ;;
  --check) mode=check ;;
  *) echo "usage: scripts/third-party-bd.sh [--check]" >&2; exit 2 ;;
esac
for t in docker curl python3; do command -v "$t" >/dev/null || die "$t is required"; done

pin() { sed -n "s/^$1=//p" "$ROOT/scripts/srpm.sh"; }
version="$(pin BD_VERSION)"; sha="$(pin BD_SHA256)"
[ -n "$version" ] && [ -n "$sha" ] || die "scripts/srpm.sh has no BD_VERSION and BD_SHA256"
pinned="$(python3 -I -c 'import json, sys; print(" ".join(sorted({e["version"] for l in json.load(open(sys.argv[1]))["platforms"].values() for e in l if e["name"] == "bd"})))' "$ROOT/partnerit-app/sidecars/manifest.json")"
[ "$pinned" = "$version" ] || die "sidecars/manifest.json pins bd $pinned, scripts/srpm.sh the source of $version"

cache="${PARTNERIT_NOTICES_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/partnerit-notices}"
mkdir -p "$cache/go"; cache="$(cd "$cache" && pwd)"
work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
curl -fsSL -o "$work/beads.tar.gz" "https://github.com/gastownhall/beads/archive/v$version/beads-$version.tar.gz" || die "cannot download the source of bd $version"
got="$(sha256sum "$work/beads.tar.gz" | cut -d' ' -f1)"
[ "$got" = "$sha" ] || die "the source of bd $version has the checksum $got, expected $sha"

. "$ROOT/scripts/tool-image.sh"
tool_image "$IMAGE" "$ROOT/scripts/rpm" || die "cannot build the tool image"
docker run --rm --name "partnerit-notices-bd-$$" --memory 4g --user "$(id -u):$(id -g)" -e HOME=/tmp -e BD_VERSION="$version" \
  -e GOMODCACHE=/cache -e GOCACHE=/tmp/gocache -e GOFLAGS=-modcacherw -e GOTOOLCHAIN=local \
  -v "$work:/w" -v "$cache/go:/cache" -v "$ROOT:/repo:ro" "$IMAGE" \
  sh -ec 'tar -xzf /w/beads.tar.gz -C /w; python3 -I /repo/scripts/third-party-texts.py bd "/w/beads-$BD_VERSION" /repo /w/section' \
  || die "the section of bd could not be made"
python3 -I "$ROOT/scripts/third-party-texts.py" splice bd "$ROOT/THIRD_PARTY_NOTICES" "$work/section" "$mode"
