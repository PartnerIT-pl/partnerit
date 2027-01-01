#!/usr/bin/env python3
"""The sections of THIRD_PARTY_NOTICES for the compiled code PartnerIT ships: bd and the Rust crates (job-e2k5).

Run by scripts/third-party-bd.sh and scripts/third-party-rust.sh inside the tool image (Go, cargo), not by hand:

  third-party-texts.py bd <source of bd> <repository> <out>      the section of bd from `go list -deps ./cmd/bd`
  third-party-texts.py rust <repository> <out>                   the section of the Rust crates from `cargo tree`
  third-party-texts.py splice <bd|rust> <THIRD_PARTY_NOTICES> <section> <write|check>

The licence texts are read from the packages themselves. A package that carries none gets the files recorded for that exact
version in packaging/third-party-{bd,rust}/licence-supplements, named <name with "/" as "__">@<version>.<file>.txt; another
version has no supplement, so the script fails until someone reads its licence again. Texts that differ only in white space
are written once. Standard library only.
"""
import json
import os
import pathlib
import re
import subprocess
import sys

# A file that holds a licence or a notice: LICENSE, LICENCE.md, LICENSE-MIT, COPYING, UNLICENSE, NOTICE.txt, UNICODE-LICENSE.
NAME = re.compile(r"^(licen[sc]es?|copying|unlicense|notice|copyright|patents)([-_.].*)?$|^.*[-_]licen[sc]e(\.\w+)?$", re.I)
NOT_A_TEXT = (".go", ".rs", ".spdx", ".json", ".yml", ".yaml", ".toml", ".sh", ".py", ".html", ".js")

RUST_TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc")
GO_TARGETS = (("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"))
# Directories of a crate whose code is not in the programs: a C library that the build does not take from the crate (the
# features of these crates leave libdbus and zlib-ng to the system or out), and the crate's tests and examples.
NOT_COMPILED = {"libdbus-sys": ("vendor",), "libz-sys": ("src/zlib-ng", "src/zlib/contrib")}
NOT_CODE = {"tests", "test", "testdata", "benches", "examples", "fuzz", "target"}

# The marker of the part that scripts/kingfisher-rules.sh rewrites to the end of the file: new sections go above it.
KINGFISHER = "======== The notices of Kingfisher"


def markers(kind):
    title, script = {"bd": ("bd", "scripts/third-party-bd.sh"), "rust": ("Rust crates", "scripts/third-party-rust.sh")}[kind]
    return (f"==== {title}: begin (written by {script}, do not edit by hand) ====", f"==== {title}: end ====")


def fail(message):
    sys.exit(f"third-party-texts: {message}")


def read_text(file):
    data = pathlib.Path(file).read_bytes()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[ \t]+$", "", text, flags=re.M).strip("\n")


def is_text_file(path):
    return bool(NAME.match(path.name)) and not path.name.lower().endswith(NOT_A_TEXT) and path.is_file()


def supplements(repository, kind, name, version):
    folder = pathlib.Path(repository) / "packaging" / f"third-party-{kind}" / "licence-supplements"
    prefix = f"{name.replace('/', '__')}@{version}."
    return [(f.name[len(prefix):-len(".txt")], read_text(f)) for f in sorted(folder.glob("*.txt")) if f.name.startswith(prefix)]


def blocks(packages):
    """The texts of [(label, [(file, text)])], each written once with the packages and files it belongs to."""
    groups = {}
    for label, files in packages:
        for file, text in files:
            key = " ".join(text.split())
            if key:
                groups.setdefault(key, (text, []))[1].append(f"{label}: {file}")
    out = []
    for text, members in groups.values():
        out += ["", "-------- The text below is in --------", *(f"  {m}" for m in members), "", text]
    return out


# ---------------------------------------------------------------- bd

def go_modules(source):
    """The modules compiled into ./cmd/bd on any shipped target: {(path, version): (module directory, package directories)}."""
    template = "{{with .Module}}{{if not .Main}}{{if .Replace}}REPLACED{{end}}\t{{.Path}}\t{{.Version}}\t{{.Dir}}\t{{$.Dir}}{{end}}{{end}}"
    modules = {}
    for goos, goarch in GO_TARGETS:
        # The flags of the vendor's release (.goreleaser.yml): CGO_ENABLED=1 and the tag gms_pure_go.
        env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="1")
        listed = subprocess.run(["go", "list", "-deps", "-tags", "gms_pure_go", "-f", template, "./cmd/bd"],
                                cwd=source, env=env, check=True, stdout=subprocess.PIPE, text=True).stdout
        for line in filter(None, listed.splitlines()):
            replaced, path, version, directory, package = line.split("\t")
            if replaced:
                fail(f"bd replaces the module {path}: its version and source would be wrong in the notices")
            modules.setdefault((path, version), (pathlib.Path(directory), set()))[1].add(pathlib.Path(package))
    return dict(sorted(modules.items()))


def go_files(module, packages):
    """Licence files of the module's root, of the compiled packages and of the directories between them."""
    folders = {module}
    for package in packages:
        while package != module and module in package.parents:
            folders.add(package)
            package = package.parent
    return sorted((f for folder in folders for f in folder.iterdir() if is_text_file(f)), key=lambda f: f.relative_to(module).as_posix())


def bd_section(source, repository):
    source = pathlib.Path(source)
    version = os.environ["BD_VERSION"]
    own = [(f.name, read_text(f)) for f in sorted(source.iterdir()) if is_text_file(f)]
    if not own:
        fail("the source of bd has no licence file")
    goroot = pathlib.Path("/usr/share/licenses/golang")
    standard = [(f.name, read_text(f)) for f in sorted(goroot.iterdir())]
    packages, rows, missing = [(f"bd {version}", own), ("Go standard library and runtime", standard)], [], []
    for (path, mversion), (module, compiled) in go_modules(source).items():
        files = [(f.relative_to(module).as_posix(), read_text(f)) for f in go_files(module, compiled)]
        added = ""
        if not any(not re.match(r"notice|patents", pathlib.PurePath(f).name, re.I) for f, _ in files):
            extra = supplements(repository, "bd", path, mversion)
            if not extra:
                missing.append(f"{path} {mversion}")
            files += extra
            added = "  (this version publishes no licence file: the one of its repository)"
        rows.append(f"  {path} {mversion}  {', '.join(f for f, _ in files)}{added}")
        packages.append((f"{path} {mversion}", files))
    if missing:
        fail("no licence file and no supplement for: " + ", ".join(missing))
    return [
        "bd (the issue tracker beads)",
        "----------------------------",
        f"Every package with the PartnerIT core contains bd {version}, the issue tracker beads (https://github.com/gastownhall/beads),",
        "MIT licence, copyright (c) 2025 Beads Contributors. The packages published by PartnerIT carry the program as its authors",
        "compiled and published it; the source packages for other build services compile it from the same source, with the module",
        "github.com/esote/minmaxheap replaced by code of PartnerIT.",
        "",
        f"bd is written in Go and contains the Go standard library and runtime and the {len(rows)} modules below: the ones compiled into",
        "it on Linux (x86_64, aarch64) or Windows (x86_64), each with the licence and notice files it carries. The source of a",
        "module is at https://proxy.golang.org/<module>/@v/<version>.zip (capital letters of the path written as \"!\" and the small",
        "letter). The texts follow the list.",
        "",
        *rows,
        *blocks(packages),
    ]


# ---------------------------------------------------------------- Rust

def rust_crates(repository):
    """The third-party crates in partnerit-app and partnerit-core on the shipped targets: normal dependencies, no proc macros."""
    workspace = pathlib.Path(repository) / "partnerit-app"
    used = set()
    for target in RUST_TARGETS:
        # The Tauri CLI builds the window with `custom-protocol`; both programs otherwise have their default features.
        tree = subprocess.run(["cargo", "tree", "--locked", "-e", "normal,no-proc-macro", "--target", target, "-p", "partnerit-app",
                               "-p", "partnerit-core", "--features", "partnerit-app/custom-protocol", "--prefix", "none", "--format", "{p}"],
                              cwd=workspace, check=True, stdout=subprocess.PIPE, text=True).stdout
        used |= {(parts[0], parts[1][1:]) for parts in (line.split() for line in tree.splitlines()) if parts}
    metadata = json.loads(subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"],
                                         cwd=workspace, check=True, stdout=subprocess.PIPE).stdout)
    known = {(p["name"], p["version"]): p for p in metadata["packages"]}
    # Path dependencies have no source: PartnerIT's own crates and its changed vnc-rs, which has a section of its own.
    return [known[key] for key in sorted(used) if known[key]["source"]]


def crate_files(crate):
    top = pathlib.Path(crate["manifest_path"]).parent
    skip = NOT_COMPILED.get(crate["name"], ())
    found = []
    for folder, folders, files in os.walk(top):
        relative = pathlib.Path(folder).relative_to(top)
        folders[:] = sorted(f for f in folders if f not in NOT_CODE and (relative / f).as_posix() not in skip)
        in_licences = relative.name.lower() in ("license", "licenses")
        found += [f for f in (pathlib.Path(folder) / n for n in files)
                  if is_text_file(f) or (in_licences and not f.name.lower().endswith(NOT_A_TEXT))]
    return [(f.relative_to(top).as_posix(), read_text(f)) for f in sorted(found, key=lambda f: f.relative_to(top).as_posix())]


def rust_section(repository):
    standard = [(f.name, read_text(f)) for f in sorted(pathlib.Path("/usr/share/licenses/rust").iterdir())
                if f.name == "COPYRIGHT" or f.name.startswith("LICENSE")]
    crates = rust_crates(repository)
    packages, rows, missing = [("Rust standard library", standard)], [], []
    for crate in crates:
        name, version = crate["name"], crate["version"]
        files = crate_files(crate)
        added = ""
        if not files:
            files = supplements(repository, "rust", name, version)
            if not files:
                missing.append(f"{name} {version}")
            added = "  (the crate carries no licence file: those of its repository)"
        licence = crate["license"] or f"see {crate['license_file']}"
        rows.append(f"  {name} {version}  {licence}  {', '.join(f for f, _ in files)}{added}")
        packages.append((f"{name} {version}", files))
    if missing:
        fail("no licence file and no supplement for: " + ", ".join(missing))
    return [
        "Rust crates",
        "-----------",
        f"The programs partnerit-app and partnerit-core contain the Rust standard library and the {len(crates)} crates below: the ones",
        "compiled into one of them on Linux (x86_64, aarch64) or Windows (x86_64), with the versions of Cargo.lock, the licence",
        "each declares and the files it carries. Each keeps its own copyright and licence. The source of a crate is at",
        "https://crates.io/crates/<name>/<version>. The texts follow the list.",
        "",
        *rows,
        *blocks(packages),
    ]


# ---------------------------------------------------------------- the file

def splice(kind, notices, section, mode):
    begin, end = markers(kind)
    text = pathlib.Path(notices).read_text(encoding="utf-8")
    wanted = f"{begin}\n\n{pathlib.Path(section).read_text(encoding='utf-8')}\n{end}"
    # The markers are whole lines.
    a, b = text.find(f"\n{begin}\n"), text.find(f"\n{end}\n")
    if mode == "check":
        if a < 0 or b < a or text[a + 1:b + 1 + len(end)] != wanted:
            fail(f"THIRD_PARTY_NOTICES is out of date: run scripts/third-party-{kind}.sh")
        print(f"the notices of {'bd' if kind == 'bd' else 'the Rust crates'} are up to date")
        return
    if a >= 0 and b > a:
        text = text[:a + 1] + wanted + text[b + 1 + len(end):]
    else:
        at = text.find(f"\n{KINGFISHER}")
        if at < 0:
            fail("THIRD_PARTY_NOTICES has no part of Kingfisher to write above")
        text = text[:at + 1] + wanted + "\n\n" + text[at + 1:]
    pathlib.Path(notices).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(wanted.encode())} bytes of {kind} into THIRD_PARTY_NOTICES")


def main(argv):
    match argv:
        case ["bd", source, repository, out]:
            pathlib.Path(out).write_text("\n".join(bd_section(source, repository)) + "\n", encoding="utf-8")
        case ["rust", repository, out]:
            pathlib.Path(out).write_text("\n".join(rust_section(repository)) + "\n", encoding="utf-8")
        case ["splice", kind, notices, section, ("write" | "check") as mode]:
            splice(kind, notices, section, mode)
        case _:
            fail(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
