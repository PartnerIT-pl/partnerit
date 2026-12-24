#!/usr/bin/env bash
# Writes and checks the SHA-256 checksum files of a release (SHA256SUMS, SHA256SUMS-<os>).
#
# Usage:
#   scripts/checksums.sh write <dir> <name>
#       Writes <dir>/<name> with one line per file under <dir> (recursively, names relative to <dir>, sorted), leaving out
#       every file called SHA256SUMS*. Run it when the files have their final bytes (after the rpm and Arch signatures).
#       The workflow also uses it to hand the files of a build job to the job that signs them: the build job writes the
#       list, passes it on as its output, and the next job checks what it downloaded against it (verify).
#   scripts/checksums.sh merge <sums-file> <file>...
#       For files that reach the release after <sums-file> was uploaded (the aarch64 Arch packages): run in the directory
#       of the files; adds their lines to <sums-file> (created when missing), replacing a line of the same name.
#   scripts/checksums.sh verify <dir> <name>...
#       Checks that the checksum files <name>... in <dir> verify (sha256sum -c) and that every file in <dir> except the
#       checksum files is named in exactly one of them, once: a changed, a missing and an added file all fail. Tested by
#       scripts/test-checksums.sh; usable on a downloaded release.
#   scripts/checksums.sh names <dir> <os>
#       Checks that <dir> holds only files that a build of <os> (linux, linux-arm64, macos, windows) makes, by the form of
#       their names, and no directory. The workflow asks before it signs and uploads what a build job made: each system
#       hands on its own kinds of files, so none adds or replaces a package of another system. A new kind of release file
#       gets its line here.
#
# Which file covers which asset (the format is the one of sha256sum, so users run sha256sum -c SHA256SUMS-<os>):
#   SHA256SUMS            the files built on the machine that runs scripts/release.sh --local (none in a release made by the workflow)
#   SHA256SUMS-server     the server's compose file, made by the workflow release.yml
#   SHA256SUMS-linux, SHA256SUMS-linux-arm64, SHA256SUMS-macos, SHA256SUMS-windows
#                         the files of that system built by the workflow release.yml; SHA256SUMS-linux-arm64 also holds the
#                         aarch64 Arch packages, which the workflow job arch-aarch64 adds after it made them (merge)
# The rolling releases "apt", "arch-x86_64" and "arch-aarch64" carry signed indexes of their own and get no checksum file.
# Each checksum file has a detached signature <name>.asc with the project key (scripts/sign-sums.sh); the names start with
# SHA256SUMS, so write and verify leave them out like the checksum files themselves.
set -euo pipefail

die() { echo "checksums.sh: $*" >&2; exit 1; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum -- "$@"; else shasum -a 256 -- "$@"; fi; }
sha_check() { if command -v sha256sum >/dev/null 2>&1; then sha256sum -c --quiet -- "$1"; else shasum -a 256 -c -- "$1" >/dev/null; fi; }

cmd="${1:-}"; shift || true
case "$cmd" in
  write)
    [ $# -eq 2 ] || die "usage: write <dir> <name>"
    dir="$1"; name="$2"
    [ -d "$dir" ] || die "no such directory: $dir"
    tmp="$(mktemp "${TMPDIR:-/tmp}/partnerit-sums.XXXXXX")"
    ( cd "$dir" && find . -type f ! -name 'SHA256SUMS*' | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do sha "$f"; done ) \
      | sed 's/^\([0-9a-f]\{64\}\) \*/\1  /' >"$tmp" # Git Bash on Windows marks every file as binary ("*"); the list is the same everywhere
    mv -f "$tmp" "$dir/$name"
    ;;
  merge)
    [ $# -ge 2 ] || die "usage: merge <sums-file> <file>..."
    sums="$1"; shift
    tmp="$(mktemp "${TMPDIR:-/tmp}/partnerit-sums.XXXXXX")"
    if [ -f "$sums" ]; then cp "$sums" "$tmp"; fi
    for f in "$@"; do
      [ -f "$f" ] || die "no such file: $f"
      # drop an older line of the same name, then add the new one
      # (the file name starts at column 67, after 64 hex digits and two blanks; compared whole, not as a substring)
      awk -v n="$f" 'substr($0, 67) != n' "$tmp" >"$tmp.n"
      mv -f "$tmp.n" "$tmp"
      sha "$f" >>"$tmp"
    done
    LC_ALL=C sort -k2 "$tmp" >"$sums"
    rm -f "$tmp"
    ;;
  verify)
    [ $# -ge 2 ] || die "usage: verify <dir> <name>..."
    cd "$1"; shift
    all="$(mktemp "${TMPDIR:-/tmp}/partnerit-sums.XXXXXX")"; covered="$(mktemp "${TMPDIR:-/tmp}/partnerit-sums.XXXXXX")"
    for n in "$@"; do
      [ -f "$n" ] || die "missing checksum file: $n"
      sha_check "$n" || die "$n does not verify"
      sed 's/^[0-9a-f]* [ *]//' "$n" >>"$covered" # " *": SHA256SUMS-windows of the releases up to v0.2.11
    done
    find . -type f ! -name 'SHA256SUMS*' | sed 's|^\./||' | LC_ALL=C sort >"$all"
    LC_ALL=C sort "$covered" -o "$covered"
    if ! diff -u "$all" "$covered" >&2; then
      rm -f "$all" "$covered"
      die "the checksum files do not cover every asset exactly once (diff above: - not covered, + extra or repeated)"
    fi
    echo "OK: $(wc -l <"$all" | tr -d ' ') assets, each in exactly one of: $*"
    rm -f "$all" "$covered"
    ;;
  names)
    [ $# -eq 2 ] || die "usage: names <dir> <os>"
    dir="$1"; os="$2"; v='v?[0-9]+\.[0-9]+\.[0-9]+([-~._]?[A-Za-z][0-9A-Za-z.~-]*)?(-[0-9]+)?'
    [ -d "$dir" ] || die "no such directory: $dir"
    linux() { printf '%s' "partnerit(-core)?_${v}_$1\.deb|partnerit(-core)?-${v}\.$2\.rpm|partnerit_${v}_$3\.AppImage|partnerit(-core)?-${v}-$2\.pkg\.tar\.zst"; }
    case "$os" in
      linux) allowed="$(linux amd64 x86_64 amd64)" ;;
      linux-arm64) allowed="$(linux arm64 aarch64 aarch64)" ;;
      macos) allowed="PartnerIT_${v}_[0-9a-z_]+\.dmg|partnerit-core-${v}-(x86_64|aarch64)-apple-darwin\.tar\.gz" ;;
      windows) allowed="PartnerIT_${v}_x64-setup\.exe|PartnerIT_${v}_x64_[A-Za-z-]+\.msi|partnerit-core-${v}-x86_64-pc-windows-msvc\.zip" ;;
      *) die "unknown system: $os" ;;
    esac
    n=0
    while IFS= read -r -d '' f; do
      f="${f#./}"
      [[ "$f" != *$'\n'* && "$f" =~ ^($allowed)$ && -f "$dir/$f" && ! -L "$dir/$f" ]] || die "$(printf '%q' "$f") is not a file that a build of $os makes"
      n=$((n + 1))
    done < <(cd "$dir" && find . -mindepth 1 ! -name 'SHA256SUMS*' -print0)
    echo "OK: $n file(s), each of a kind that a build of $os makes"
    ;;
  *) die "usage: checksums.sh write|merge|verify|names ..." ;;
esac
