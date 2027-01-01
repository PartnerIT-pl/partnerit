#!/usr/bin/env python3
"""Helpers of scripts/srpm.sh for the vendored sources (run in the tool image, with the network).

  vendor.py stub <vendor dir> <manifest path> <target triple>...
      Empties the vendored crates that no build for the named targets uses (Windows, macOS, Android). `cargo` needs every
      crate of Cargo.lock to be present, not its contents. The Windows crates carry prebuilt import libraries, which a
      package built from source must not have, and they are most of the size. Compiled files in the other crates (test
      data for other systems) are removed; a build that needed one would fail.
  vendor.py crates <Cargo.lock> <dir of .crate files>...
      Checks downloaded crates against the lock file. cargo does it when it downloads one, not when it takes it from a
      cache that an earlier run filled.
  vendor.py compiled <dir>
      Lists the compiled files below a directory; exits 1 when there are any.
  vendor.py npm <package-lock.json> <dir>
      Downloads the npm packages the lock file names for Linux with glibc on x86_64 and aarch64 (build tools have a
      package per system) and checks each against the lock file's integrity value.
"""
import base64
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import urllib.request

COMPILED = {".a", ".lib", ".o", ".obj", ".so", ".dll", ".dylib", ".exe", ".syso"}


def stub(vendor, manifest, targets):
    used = set()
    for target in targets:
        out = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features", "--filter-platform", target, "--manifest-path", manifest],
            check=True, stdout=subprocess.PIPE).stdout
        meta = json.loads(out)
        nodes = {n["id"] for n in meta["resolve"]["nodes"]}
        used |= {(p["name"], p["version"]) for p in meta["packages"] if p["id"] in nodes}
    kept = emptied = removed = 0
    for crate in sorted(pathlib.Path(vendor).iterdir()):
        checksum = crate / ".cargo-checksum.json"
        package = package_of(crate / "Cargo.toml")
        if package in used:
            kept += 1
            found = list(compiled(crate))
            if found:
                sums = json.loads(checksum.read_text())
                for file in found:
                    del sums["files"][file.relative_to(crate).as_posix()]
                    file.unlink()
                checksum.write_text(json.dumps(sums))
                removed += len(found)
            continue
        for entry in crate.iterdir():
            if entry.name in ("Cargo.toml", ".cargo-checksum.json"):
                continue
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
        (crate / "src").mkdir()
        (crate / "src" / "lib.rs").write_text("")
        sums = json.loads(checksum.read_text())
        sums["files"] = {}
        checksum.write_text(json.dumps(sums))
        emptied += 1
    if not kept or used and kept < len(used) / 2:
        sys.exit("the vendored crates do not match the lock file")
    print(f"  crates: {kept} used on Linux, {emptied} emptied, {removed} compiled files removed")


def compiled(top):
    """The programs, libraries and object files below a directory, by their name or their first bytes (ELF, PE, ar)."""
    for file in sorted(pathlib.Path(top).rglob("*")):
        if file.is_symlink() or not file.is_file():
            continue
        with file.open("rb") as f:
            start = f.read(8)
        if file.suffix.lower() in COMPILED or start.startswith((b"\x7fELF", b"MZ\x90")) or start == b"!<arch>\n":
            yield file


def package_of(manifest):
    import tomllib
    package = tomllib.loads(manifest.read_text())["package"]
    return package["name"], package["version"]


def crates(lock, folders):
    import tomllib
    sums = {f"{p['name']}-{p['version']}.crate": p["checksum"] for p in tomllib.loads(pathlib.Path(lock).read_text())["package"] if "checksum" in p}
    checked = 0
    for file in sorted(f for folder in folders for f in pathlib.Path(folder).glob("*.crate")):
        if file.name in sums:
            if hashlib.sha256(file.read_bytes()).hexdigest() != sums[file.name]:
                sys.exit(f"{file.name}: the downloaded crate does not match the lock file")
            checked += 1
    if checked != len(sums):
        sys.exit(f"{checked} of the {len(sums)} crates of the lock file are in the cache of cargo")


def npm(lock, out):
    out = pathlib.Path(out)
    out.mkdir(parents=True)
    packages = {}
    for path, p in json.loads(pathlib.Path(lock).read_text())["packages"].items():
        if "resolved" not in p or p.get("link"):
            continue
        if not wanted(p.get("os"), "linux") or not (wanted(p.get("cpu"), "x64") or wanted(p.get("cpu"), "arm64")) or not wanted(p.get("libc"), "glibc"):
            continue
        name = path.rsplit("node_modules/", 1)[1].replace("/", "-").lstrip("@")
        packages[f"{name}-{p['version']}.tgz"] = (p["resolved"], p["integrity"])
    for file, (url, integrity) in sorted(packages.items()):
        algorithm, want = integrity.split()[0].split("-", 1)
        if not url.startswith("https://registry.npmjs.org/") or algorithm != "sha512":
            sys.exit(f"{file}: unexpected source {url} ({algorithm})")
        with urllib.request.urlopen(url, timeout=120) as answer:
            data = answer.read()
        if base64.b64encode(hashlib.sha512(data).digest()).decode() != want:
            sys.exit(f"{file}: the download does not match the lock file")
        (out / file).write_bytes(data)
    print(f"  npm: {len(packages)} packages")


def wanted(allowed, value):
    """The rule of the npm fields os, cpu and libc: absent, listed, or not excluded with "!"."""
    if not allowed:
        return True
    return f"!{value}" not in allowed and (value in allowed or all(a.startswith("!") for a in allowed))


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["stub", vendor, manifest, *targets] if targets:
            stub(vendor, manifest, targets)
        case ["crates", lock, *folders] if folders:
            crates(lock, folders)
        case ["compiled", top]:
            found = list(compiled(top))
            print(*found, sep="\n")
            sys.exit(1 if found else 0)
        case ["npm", lock, out]:
            npm(lock, out)
        case _:
            sys.exit(__doc__)
