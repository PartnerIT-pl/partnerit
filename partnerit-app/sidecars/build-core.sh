#!/usr/bin/env bash
# Builds the terminal core (partnerit-core/, a member of the application's workspace; it links the library
# crates/pty) in release mode for one target triple and installs it as sidecars/bin/partnerit-core-<triple> (with `.exe` on Windows): the name Tauri's `bundle > externalBin`
# expects. The window's build (src-tauri/build.rs, through tauri-build) copies that file next to the window's executable and fails when it
# is missing, so run this before building the window.
#
# Usage: sidecars/build-core.sh [<target triple>]   (default: the host triple of rustc)
# The core's build directory is partnerit-core/target, whatever CARGO_TARGET_DIR says, so a window build with its own
# target directory never finds the core's output where tauri-build copies the sidecar.
# Supports Linux, macOS and Windows. On Windows run it from Git Bash (the shell of GitHub's Windows runners, `shell: bash`)
# with the MSVC toolchain: `sidecars/build-core.sh` builds partnerit-core-x86_64-pc-windows-msvc.exe. Cross-building
# Windows from Linux is not supported (the MSVC linker and Windows SDK are needed).
# PARTNERIT_VERSION (scripts/release.sh exports it) is compiled into the core as its version; without it the core reports its
# Cargo.toml version.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
core="$(cd "$here/../../partnerit-core" && pwd)"
die() { echo "build-core.sh: $*" >&2; exit 1; }

command -v cargo >/dev/null || die "cargo not found"
triple="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
[ -n "$triple" ] || die "cannot tell the target triple"
ext=""
case "$triple" in
  *-windows-msvc) ext=".exe" ;;
  *-windows-*) die "only the MSVC toolchain is supported on Windows ($triple)" ;;
esac

args=(build --release --locked --manifest-path "$core/Cargo.toml" --target-dir "$core/target" --bin partnerit-core)
built="$core/target/release/partnerit-core$ext"
if [ "$triple" != "$(rustc -vV | sed -n 's/^host: //p')" ]; then
  args+=(--target "$triple")
  built="$core/target/$triple/release/partnerit-core$ext"
fi
env -u CARGO_TARGET_DIR cargo "${args[@]}"

mkdir -p "$here/bin"
dest="$here/bin/partnerit-core-$triple$ext"
# Replace atomically, so a running window or test never sees a half-written file.
cp "$built" "$dest.new" && chmod 755 "$dest.new" && mv -f "$dest.new" "$dest"
echo "partnerit-core: ok -> $dest"
