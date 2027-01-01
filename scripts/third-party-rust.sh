#!/usr/bin/env bash
# The section "Rust crates" of THIRD_PARTY_NOTICES (job-e2k5): the licence texts of the crates compiled into partnerit-app and
# partnerit-core.
#
# Usage: scripts/third-party-rust.sh [--check]
#   without an option   writes the section; run it after Cargo.lock or the features of the two programs changed
#   --check             writes nothing and fails when the section is not what would be written
# The crates are those `cargo tree` names as normal dependencies (build and test dependencies and procedural macros are not
# in the programs) for Linux and Windows. Needs docker, python3 and, for crates not yet in the cache, the network; cargo runs
# in the tool image. Downloads are kept in PARTNERIT_NOTICES_CACHE (default ~/.cache/partnerit-notices).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="partnerit-rpm-tools:local"
die() { echo "third-party-rust.sh: $*" >&2; exit 1; }
mode=write
case "${1:-}" in
  "") ;;
  --check) mode=check ;;
  *) echo "usage: scripts/third-party-rust.sh [--check]" >&2; exit 2 ;;
esac
for t in docker python3; do command -v "$t" >/dev/null || die "$t is required"; done

cache="${PARTNERIT_NOTICES_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/partnerit-notices}"
mkdir -p "$cache/cargo"; cache="$(cd "$cache" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

. "$ROOT/scripts/tool-image.sh"
tool_image "$IMAGE" "$ROOT/scripts/rpm" || die "cannot build the tool image"
docker run --rm --name "partnerit-notices-rust-$$" --memory 4g --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/cache \
  -v "$work:/w" -v "$cache/cargo:/cache" -v "$ROOT:/repo:ro" "$IMAGE" \
  python3 -I /repo/scripts/third-party-texts.py rust /repo /w/section || die "the section of the Rust crates could not be made"
python3 -I "$ROOT/scripts/third-party-texts.py" splice rust "$ROOT/THIRD_PARTY_NOTICES" "$work/section" "$mode"
