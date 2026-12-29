#!/usr/bin/env bash
# The version fields of the manifests, kept equal to the release version (job-uw5m).
#
# Usage: scripts/versions.sh show            print every version field, one per line
#        scripts/versions.sh check           exit 1 unless every field holds the same version
#        scripts/versions.sh current         print that version (exit 1 when the fields disagree)
#        scripts/versions.sh set <x.y.z>     write the version into every field and refresh the lock files offline
#                                            (no network, no dependency change: only the workspace crates' own entries)
#
# The fields: partnerit-app/Cargo.toml [workspace.package] version (the crates use version.workspace), partnerit-core/Cargo.toml,
# partnerit-app/src-tauri/tauri.conf.json, partnerit-app/ui/package.json and partnerit-server/package.json, with the root entries
# of their package-lock.json, and the workspace crates in partnerit-app/Cargo.lock (the entries that have no `source`).
# scripts/release.sh calls `set` before it tags; CI and release.sh call `check`.
# One number for the window and the core is a release convention only: nothing at run time compares them (a window links
# a core whose link protocol is compatible, whatever its version; job-q38c).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Prints "<label> <version>" for every field.
show() {
  python3 -I - "$ROOT" <<'PY'
import json, re, sys
root = sys.argv[1]
def toml_version(path, section):
    cur = None
    for line in open(f"{root}/{path}").read().splitlines():
        m = re.match(r"\[(.+)\]\s*$", line)
        if m: cur = m.group(1); continue
        m = re.match(r'version\s*=\s*"([^"]+)"', line)
        if m and cur == section: return m.group(1)
    sys.exit(f"no version in {path} [{section}]")
print("partnerit-app/Cargo.toml", toml_version("partnerit-app/Cargo.toml", "workspace.package"))
print("partnerit-core/Cargo.toml", toml_version("partnerit-core/Cargo.toml", "package"))
print("partnerit-app/src-tauri/tauri.conf.json", json.load(open(f"{root}/partnerit-app/src-tauri/tauri.conf.json"))["version"])
for d in ("partnerit-app/ui", "partnerit-server"):
    print(f"{d}/package.json", json.load(open(f"{root}/{d}/package.json"))["version"])
    lock = json.load(open(f"{root}/{d}/package-lock.json"))
    print(f"{d}/package-lock.json", lock["version"])
    print(f'{d}/package-lock.json packages[""]', lock["packages"][""]["version"])
# Cargo.lock: the workspace crates are the [[package]] entries without a source.
name = ver = None; src = False; seen = {}
for line in open(f"{root}/partnerit-app/Cargo.lock").read().splitlines() + ["[[package]]"]:
    if line == "[[package]]":
        if name and not src: seen.setdefault(ver, []).append(name)
        name = ver = None; src = False
    elif line.startswith("name = "): name = line.split('"')[1]
    elif line.startswith('version = "'): ver = line.split('"')[1]
    elif line.startswith("source = "): src = True
for v, names in seen.items():
    print(f"partnerit-app/Cargo.lock ({len(names)} workspace crates)", v)
PY
}

# Prints the common version; fails (with the list) when the fields disagree.
current() {
  local out vers
  out="$(show)" || return 1
  vers="$(printf '%s\n' "$out" | awk '{print $NF}' | sort -u)"
  # Compared as a number: the wc of macOS pads its output with spaces.
  if [ "$(printf '%s\n' "$vers" | wc -l)" -ne 1 ]; then
    echo "versions.sh: the manifests disagree about the version:" >&2
    printf '%s\n' "$out" | sed 's/^/  /' >&2
    return 1
  fi
  echo "$vers"
}

set_version() {
  local v="$1"
  [[ "$v" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]] || { echo "versions.sh: bad version '$v' (x.y.z, no leading v)" >&2; return 2; }
  python3 -I - "$ROOT" "$v" <<'PY'
import re, sys
root, v = sys.argv[1:3]
def write(p, lines): open(p, "w").write("\n".join(lines))
def sub_first(path, pattern, repl, section=None):
    p = f"{root}/{path}"; lines = open(p).read().split("\n"); cur = None
    for i, line in enumerate(lines):
        m = re.match(r"\[(.+)\]\s*$", line)
        if m: cur = m.group(1)
        if (section is None or cur == section) and re.match(pattern, line):
            lines[i] = re.sub(pattern, repl, line, count=1); write(p, lines); return
    sys.exit(f"no version field in {path}")
sub_first("partnerit-app/Cargo.toml", r'^version = "[^"]+"', f'version = "{v}"', "workspace.package")
sub_first("partnerit-core/Cargo.toml", r'^version = "[^"]+"', f'version = "{v}"', "package")
sub_first("partnerit-app/src-tauri/tauri.conf.json", r'^(\s*)"version": "[^"]+"', rf'\1"version": "{v}"')
for d in ("partnerit-app/ui", "partnerit-server"):
    sub_first(f"{d}/package.json", r'^(\s*)"version": "[^"]+"', rf'\1"version": "{v}"')
    # package-lock.json: the top-level "version" and the root entry packages[""] (the first "version" after `"": {`).
    p = f"{root}/{d}/package-lock.json"; lines = open(p).read().split("\n"); top = done = in_root = False
    for i, line in enumerate(lines):
        if not top and re.match(r'^  "version": ', line): lines[i] = f'  "version": "{v}",'; top = True
        elif line == '    "": {': in_root = True
        elif in_root and re.match(r'^      "version": ', line): lines[i] = f'      "version": "{v}",'; done = True; break
    if not (top and done): sys.exit(f"no version fields in {d}/package-lock.json")
    write(p, lines)
PY
  # Cargo.lock: refresh the workspace crates' entries without touching any dependency or the network.
  ( cd "$ROOT/partnerit-app" && cargo update --workspace --offline >/dev/null 2>&1 ) || { echo "versions.sh: cargo update --workspace --offline failed" >&2; return 1; }
  current >/dev/null && echo "versions.sh: all manifests hold $v"
}

case "${1:-}" in
  show) show ;;
  check) v="$(current)" && echo "versions.sh: all manifests hold $v" ;;
  current) current ;;
  set) [ $# -eq 2 ] || { echo "usage: scripts/versions.sh set <x.y.z>" >&2; exit 2; }; set_version "$2" ;;
  *) echo "usage: scripts/versions.sh show|check|current|set <x.y.z>" >&2; exit 2 ;;
esac
