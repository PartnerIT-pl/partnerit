#!/usr/bin/env bash
# Downloads the pinned bd executable for the current platform into sidecars/bin/<triple>/,
# verifying the archive and the extracted executable against sidecars/manifest.json. The terminal core is not
# downloaded: sidecars/build-core.sh builds it from partnerit-core/.
#
# Requires: bash, curl, tar (not on Windows), sha256sum (or `shasum -a 256` on macOS) and python3 (reads the JSON manifest;
# on Windows also unpacks the .zip; `python` is accepted where there is no `python3`).
# Supports Linux and macOS (x86_64, aarch64) and Windows x86_64 from Git Bash (the shell of GitHub's Windows runners).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest="$here/manifest.json"

die() { echo "fetch.sh: $*" >&2; exit 1; }

# The Python of this machine: `python3`, or `python` where there is no working `python3` (Git Bash on Windows).
py=""
for cand in python3 python; do
  if "$cand" -c 'import sys' >/dev/null 2>&1; then py="$cand"; break; fi
done
[ -n "$py" ] || die "required tool not found: python3"
for tool in curl; do
  command -v "$tool" >/dev/null || die "required tool not found: $tool"
done
if command -v sha256sum >/dev/null; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "required tool not found: sha256sum or shasum"
fi

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)                triple=x86_64-unknown-linux-gnu ;;
  Linux/aarch64|Linux/arm64)   triple=aarch64-unknown-linux-gnu ;;
  Darwin/x86_64)               triple=x86_64-apple-darwin ;;
  Darwin/arm64|Darwin/aarch64) triple=aarch64-apple-darwin ;;
  MINGW*/x86_64|MSYS*/x86_64|CYGWIN*/x86_64) triple=x86_64-pc-windows-msvc ;;
  *) die "unsupported platform: $(uname -s)/$(uname -m) (Windows on aarch64 has no pinned bd)" ;;
esac
case "$triple" in *-windows-*) ;; *) command -v tar >/dev/null || die "required tool not found: tar" ;; esac

# Prints "name<TAB>url<TAB>archive_sha256<TAB>binary_path<TAB>binary_sha256" for each entry of the platform.
entries="$("$py" -I - "$manifest" "$triple" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
for e in m["platforms"].get(sys.argv[2], []):
    print("\t".join([e["name"], e["url"], e["archive_sha256"], e["binary_path"], e["binary_sha256"]]))
PY
)"
[ -n "$entries" ] || die "no entries for $triple in the manifest"

out="$here/bin/$triple"
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

while IFS=$'\t' read -r name url archive_sha binary_path binary_sha; do
  [ "$archive_sha" != TODO ] && [ "$binary_sha" != TODO ] || die "$name: checksum not set in the manifest"
  dir="$work/$name"; mkdir -p "$dir/x"
  archive="$dir/archive"
  echo "$name: downloading $url"
  curl -fsSL "$url" -o "$archive" || die "$name: download failed"

  actual="$(sha256 "$archive")"
  [ "$actual" = "$archive_sha" ] || die "$name: archive checksum mismatch: expected $archive_sha, got $actual"

  # Archive contents are untrusted: refuse absolute paths and ".." before extracting.
  case "$url" in
    *.tar.gz)
      tar -tzf "$archive" > "$dir/list" || die "$name: cannot list the archive"
      if grep -Eq '^/|(^|/)\.\.(/|$)' "$dir/list"; then
        die "$name: archive has an absolute or '..' member path"
      fi
      tar -xzf "$archive" -C "$dir/x" --no-same-owner || die "$name: extraction failed"
      ;;
    *.zip)
      # The Windows archive: the same check of the member names, then the extraction, both by Python's zipfile (GNU tar
      # of Git Bash cannot read a zip).
      "$py" -I - "$archive" "$dir/x" <<'PYZIP' || die "$name: cannot unpack the archive (or it has an absolute or '..' member path)"
import re, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
for n in z.namelist():
    if n.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", n) or ".." in re.split(r"[\\/]", n):
        sys.exit("unsafe member path: " + n)
z.extractall(sys.argv[2])
PYZIP
      ;;
    *) die "$name: unsupported archive type: $url" ;;
  esac

  bin="$dir/x/$binary_path"
  { [ -f "$bin" ] && [ ! -L "$bin" ]; } || die "$name: $binary_path not found in the archive"
  actual="$(sha256 "$bin")"
  [ "$actual" = "$binary_sha" ] || die "$name: executable checksum mismatch: expected $binary_sha, got $actual"

  dest="$out/$(basename "$binary_path")"
  cp "$bin" "$dest.new" && chmod 755 "$dest.new" && mv -f "$dest.new" "$dest"
  echo "$name: ok -> $dest"
done <<< "$entries"
