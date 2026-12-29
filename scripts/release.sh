#!/usr/bin/env bash
# Builds the compiled versions of PartnerIT for a release and, with --publish, publishes them on GitHub.
#
# Usage: scripts/release.sh <version> [--only app|core|server[,...]] [--os linux|linux-arm64|windows|macos[,...]] [--publish] [--local] [--dry-run]
#   <version>   vMAJOR.MINOR.PATCH, optionally with a pre-release part (v0.1.0, v0.2.0-rc.1)
#   --only      components to build (default: app,core,server)
#                 app     the window (partnerit-app) as installers. The Linux packages carry no core: they recommend the
#                         partnerit-core package (any version: a window links a core whose link protocol is compatible,
#                         job-q38c); a release still builds app together with core, under one version number
#                         linux: .deb .rpm .AppImage and, repackaged from the .deb, .pkg.tar.zst for Arch Linux (scripts/arch.sh; x86_64 in
#                         the same job as the .deb files, aarch64 by the workflow job arch-aarch64)   macos: .dmg
#                         windows: one NSIS installer (packaging/windows/installer.nsi) with the optional component
#                         "PartnerIT core on this computer", selected by default (no .msi: see build_app)
#                 core    the partnerit-core package: the one program (it also answers ssh's questions and runs the agents' MCP and
#                         hook bridges as subcommands), the pinned bd, the default system configuration (WSS off) and the jumphost notes; it enables no service
#                         linux: .deb, .rpm and Arch .pkg.tar.zst (/usr/bin/partnerit-core, /usr/lib/partnerit-core/...)
#                         macos: a .tar.gz laid out as a tree to extract below / (usr/local, etc)   windows: a .zip with the program,
#                         and the pinned bd, for a jumphost (the layout of the installer's core component)
#                 server  the container image ghcr.io/partnerit-pl/partnerit-server:<version> (--os does not apply) and its compose
#                         file partnerit-server-compose-<version>.yml
#   --os        operating systems to build for (default: linux,linux-arm64,windows, the published ones). macos is built only when it
#               is named here: it is not published, and a release must not wait for a runner it does not need. linux is Linux x86_64 and
#               linux-arm64 is Linux aarch64 (Raspberry Pi 4/5 with a 64-bit system).
#   --publish   publish: the tag (pushed), the GitHub release, and the build of every requested system and of the image by the
#               GitHub Actions workflow .github/workflows/release.yml (needs gh and the commit pushed to origin/main). The
#               pushed tag starts that workflow, once: the script does not dispatch it. The tag's annotation carries what the
#               run builds (lines release-os, release-only, release-repos), and the script finds the run of the tag and waits
#               for it. Without --publish (a development build, no tag) the script dispatches the workflow itself. The machine that runs the script builds nothing: its checks, the tag, the
#               release, the notes and the repositories are all it does (SHA256SUMS only when --local built files here).
#               Refused when the working tree is dirty, when the commit is not on origin/main, when the version is not
#               greater than the last tag or when the manifests hold a version newer than the requested one.
#               The version step (job-uw5m): the manifests carry the release version (scripts/versions.sh lists the fields:
#               the Cargo.toml files, tauri.conf.json, the package.json files, their locks and Cargo.lock). When they hold
#               another one, --publish first runs `scripts/versions.sh set <version>` (offline), commits "Release: <version>"
#               and pushes main, so the tag's commit carries the version and is on origin/main; that needs the branch main
#               checked out and up to date with origin/main. If the tag already exists, the manifests must already match.
#               Every run refuses manifests that disagree with each other (scripts/versions.sh check). In a dry run the plan
#               says what the step would change and nothing is written.
#   --local     build the host's system on this machine (an x86_64 Linux machine builds linux, an aarch64 one linux-arm64) and
#               the image with a local docker build; the other systems still go to the workflow. Without --publish this is
#               the default, as a development build (the workflow then keeps its files as run artifacts, downloaded to
#               the output folder, and builds no image); with --publish it is the only way to build here, for example
#               when the workflow cannot (the files built here are signed here and uploaded with the release).
#   --dry-run   print the plan and the commands, run nothing
#
# Before anything is built, committed, tagged or pushed, a release with the window or the core is checked for test programs
# and test features (partnerit-app/scripts/check-release-has-no-test-driver.sh, both programs whatever --only says; it needs
# cargo). A failure ends the script.
#
# Package repositories (job-g6d, job-075): the workflow signs the rpm files it builds with the project key (repository secrets
# PARTNERIT_GPG_PRIVATE_KEY and PARTNERIT_GPG_PASSPHRASE; scripts/repos.sh); with --publish --local this script signs the ones it
# built here the same way (the key in its environment) before they are uploaded. Once the release is complete the workflow
# repos.yml (the job "repositories" of the release run; with --local, started by this script) adds the version to the DNF repository (GitHub Pages) and the APT repository (the rolling release "apt"). When
# files were built here without the key, the script reports "repositories" as a known blocker (exit code 4) and leaves the rpm
# files unsigned: sign them and run the workflow later.
# Pre-releases do not enter the repositories.
#
# Signed checksum files (job-s3lf): every checksum file of a release has a detached signature <file>.asc by the same project
# key (scripts/sign-sums.sh), which the window checks before an update trusts the file. The workflow job "sign checksums"
# signs the SHA256SUMS-<x> files once every job that writes them has finished; with --publish --local this script signs
# its own SHA256SUMS after writing it, and reports "checksum signature" as a known blocker (exit code 4) without the key.
#
# The server image is built and pushed by the workflow with its own GITHUB_TOKEN (linux/amd64 and linux/arm64, :latest only for a
# version without a pre-release part); this machine only builds it (host platform, not pushed) without --publish.
#
# Files go to dist/release/<version>/. Builds of the window run through scripts/run-limited.sh (memory cap, one heavy
# build at a time). Environment: PARTNERIT_TAURI_CLI (the command of the Tauri CLI when it is not `cargo tauri`),
# PARTNERIT_IMAGE (default ghcr.io/partnerit-pl/partnerit-server; the name of a local build and in the notes: the workflow
# always pushes to the default).
# Exit codes: 0 all done, 1 something failed or the checks refused, 2 bad usage, 4 only known blockers (see below).
set -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PA="$ROOT/partnerit-app"
REPO="PartnerIT-pl/partnerit"
IMAGE="${PARTNERIT_IMAGE:-ghcr.io/partnerit-pl/partnerit-server}"
WORKFLOW="release.yml"
LIMITED=("$ROOT/scripts/run-limited.sh" --)
HEAVY=("$ROOT/scripts/run-limited.sh" -m 6G --heavy --)

die() { echo "release.sh: $*" >&2; exit 1; }
usage_error() { echo "release.sh: $*" >&2; echo "usage: scripts/release.sh <version> [--only app|core|server[,...]] [--os linux|linux-arm64|windows|macos[,...]] [--publish] [--local] [--dry-run]" >&2; exit 2; }

# ---------------------------------------------------------------- arguments
version=""; only="app,core,server"; oses="linux,linux-arm64,windows"; publish=0; local_flag=0; dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --only) [ $# -ge 2 ] || usage_error "--only needs a value"; only="$2"; shift 2 ;;
    --only=*) only="${1#--only=}"; shift ;;
    --os) [ $# -ge 2 ] || usage_error "--os needs a value"; oses="$2"; shift 2 ;;
    --os=*) oses="${1#--os=}"; shift ;;
    --publish) publish=1; shift ;;
    --local) local_flag=1; shift ;;
    --dry-run) dry=1; shift ;;
    -h|--help) sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) usage_error "unknown option: $1" ;;
    *) [ -z "$version" ] || usage_error "more than one version given"; version="$1"; shift ;;
  esac
done
[ -n "$version" ] || usage_error "the version is missing"

semver_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
[[ "$version" =~ $semver_re ]] || usage_error "the version must look like v0.1.0 (a 'v', then MAJOR.MINOR.PATCH, optionally -pre.release): got '$version'"

# The release version is compiled into every binary (the link handshake shows it, partnerit-core --version prints it; whether a
# window and a core link is decided by their link protocol, not by the version: job-q38c): the crates read PARTNERIT_VERSION at compile time (option_env!, tracked by rustc, so cargo rebuilds when it changes)
# and fall back to their Cargo.toml version without it (the manifests hold the latest release, so a development build reports
# the same version unless it is built for another one: the override stays so that the stamp is always exactly the requested
# version, including a pre-release part). Exported here, it reaches every build below (build-core.sh, the helpers,
# the window through the Tauri CLI) without rewriting a tracked file. No leading "v".
export PARTNERIT_VERSION="${version#v}"

# The signing key (needed here for --publish --local only) stays out of the environment of the builds, which run the code
# of the dependencies; with_key gives it to the one command that signs.
export -n PARTNERIT_GPG_PRIVATE_KEY PARTNERIT_GPG_PASSPHRASE
with_key() { PARTNERIT_GPG_PRIVATE_KEY="${PARTNERIT_GPG_PRIVATE_KEY:-}" PARTNERIT_GPG_PASSPHRASE="${PARTNERIT_GPG_PASSPHRASE:-}" "$@"; }

# Checks a comma separated list against the allowed words and prints it without duplicates.
normalise_list() { # <what> <allowed words> <list>
  local what="$1" allowed="$2" list="$3" out="" item
  local IFS=,
  for item in $list; do
    case " $allowed " in *" $item "*) ;; *) usage_error "unknown $what '$item' (allowed: ${allowed// /, })" ;; esac
    case ",$out," in *",$item,"*) ;; *) out="${out:+$out,}$item" ;; esac
  done
  [ -n "$out" ] || usage_error "$what: the list is empty"
  echo "$out"
}
only="$(normalise_list component "app core server" "$only")" || exit 2
oses="$(normalise_list "operating system" "linux linux-arm64 windows macos" "$oses")" || exit 2
has() { case ",$1," in *",$2,"*) return 0 ;; esac; return 1; }

case "$(uname -s)" in
  Linux) case "$(uname -m)" in aarch64|arm64) host_os=linux-arm64 ;; *) host_os=linux ;; esac ;;
  Darwin) host_os=macos ;;
  MINGW*|MSYS*|CYGWIN*) host_os=windows ;;
  *) die "unsupported host: $(uname -s)" ;;
esac
host_triple="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"

OUT="$ROOT/dist/release/$version"
WORK=""
cleanup() { [ -z "$WORK" ] || rm -rf "$WORK"; }
trap cleanup EXIT

# The system without the architecture: linux-arm64 is built the same way as linux, only on an aarch64 machine.
os_family() { echo "${1%-arm64}"; }

# Why a component cannot be built for an operating system yet (empty when it can).
# Nothing is blocked now: the window and the core build for every system (the workflow's build jobs list what each runner
# builds). An entry would look like:  windows:app) echo "the reason" ;;
blocked_reason() { # <component> <os>
  case "$2:$1" in
    *) ;;
  esac
}

# ---------------------------------------------------------------- results
RES_NAME=(); RES_STATUS=(); RES_NOTE=()
record() { local s="$2"; [ "$dry" = 0 ] || [ "$s" != OK ] || s=PLANNED; RES_NAME+=("$1"); RES_STATUS+=("$s"); RES_NOTE+=("${3:-}"); }

# Runs a command (or, in a dry run, only prints it; paths below the repository are printed relative to it).
step() { local line="$*"; echo "  + ${line//"$ROOT"\//}"; if [ "$dry" = 0 ]; then "$@"; fi; }
step_in() { local dir="$1" line; shift; line="$*"; echo "  + (cd ${dir#"$ROOT"/} && ${line//"$ROOT"\//})"; if [ "$dry" = 0 ]; then ( cd "$dir" && "$@" ); fi; }

# ---------------------------------------------------------------- versions and tags
semver_cmp() { # prints -1, 0 or 1 for <a> compared with <b>
  local a="${1#v}" b="${2#v}" ap="" bp="" a1 a2 a3 b1 b2 b3
  case "$a" in *-*) ap="${a#*-}"; a="${a%%-*}" ;; esac
  case "$b" in *-*) bp="${b#*-}"; b="${b%%-*}" ;; esac
  IFS=. read -r a1 a2 a3 <<<"$a"; IFS=. read -r b1 b2 b3 <<<"$b"
  local x y
  for pair in "$a1 $b1" "$a2 $b2" "$a3 $b3"; do
    set -- $pair; x=$1; y=$2
    if [ "$x" -lt "$y" ]; then echo -1; return; fi
    if [ "$x" -gt "$y" ]; then echo 1; return; fi
  done
  if [ -z "$ap" ] && [ -z "$bp" ]; then echo 0
  elif [ -z "$ap" ]; then echo 1
  elif [ -z "$bp" ]; then echo -1
  elif [ "$ap" = "$bp" ]; then echo 0
  elif [[ "$ap" < "$bp" ]]; then echo -1
  else echo 1; fi
}

# The greatest release tag other than <version>; with "below", only a tag smaller than <version> (for the notes).
last_tag() { # [below]
  local best="" t
  while IFS= read -r t; do
    [[ "$t" =~ $semver_re ]] || continue
    [ "$t" != "$version" ] || continue
    if [ "${1:-}" = below ] && [ "$(semver_cmp "$t" "$version")" != -1 ]; then continue; fi
    if [ -z "$best" ] || [ "$(semver_cmp "$t" "$best")" = 1 ]; then best="$t"; fi
  done < <(git -C "$ROOT" tag --list 'v*')
  echo "$best"
}

# ---------------------------------------------------------------- the plan
# What is built here and what by the workflow. Without --publish this machine builds its own system and the image (a
# development build); with --publish it builds nothing unless --local says so. The image of a release is always made by the
# workflow: a local image build is only for the development mode.
build_here=0
{ [ "$publish" = 0 ] || [ "$local_flag" = 1 ]; } && build_here=1

# Whether the workflow run adds the version to the repositories itself (its job "repositories", input repos=true): when it
# builds every file of the release. Then nothing waits for this workstation to stay on until the end.
repos_in_workflow() { [ "$publish" = 1 ] && [ "$build_here" = 0 ]; }

local_oses=""; remote_oses=""
if has "$only" app || has "$only" core; then
  for o in ${oses//,/ }; do
    if [ "$build_here" = 1 ] && [ "$o" = "$host_os" ]; then local_oses="${local_oses:+$local_oses,}$o"; else remote_oses="${remote_oses:+$remote_oses,}$o"; fi
  done
fi
image_local=0; image_remote=0
if has "$only" server; then
  if [ "$publish" = 1 ]; then image_remote=1; else image_local=1; fi
fi
workflow_only=""
has "$only" app && workflow_only="app"
has "$only" core && workflow_only="${workflow_only:+$workflow_only,}core"

echo "PartnerIT release $version"
echo "  stamped    : PARTNERIT_VERSION=$PARTNERIT_VERSION (compiled into the window, the core and the helpers; passed to every build)"
echo "  components : $only"
if has "$only" app || has "$only" core; then
  echo "  systems    : $oses (this machine: $host_os; built here: ${local_oses:-none}; built by the workflow: ${remote_oses:-none})"
fi
if [ "$image_remote" = 1 ]; then
  echo "  image      : $IMAGE:$version by the workflow (linux/amd64, linux/arm64)$(case "$version" in *-*) echo "; no :latest for a pre-release" ;; *) echo " and :latest" ;; esac)"
elif [ "$image_local" = 1 ]; then
  echo "  image      : $IMAGE:$version built here (host platform, not pushed)"
fi
echo "  files      : ${OUT#"$ROOT"/}/"
echo "  mode       : $([ "$publish" = 1 ] && echo "PUBLISH (tag, release, workflow builds)$([ "$local_flag" = 1 ] && echo " and --local builds" )" || echo "build only")$([ "$dry" = 1 ] && echo ", dry run (nothing is run)")"
prev="$(last_tag)"
echo "  last tag   : ${prev:-none}"
manifest_version="$("$ROOT/scripts/versions.sh" current)" || die "the manifests disagree about the version (scripts/versions.sh show lists the fields; scripts/versions.sh set <x.y.z> fixes them)"
if [ "$manifest_version" = "${version#v}" ]; then echo "  manifests  : $manifest_version (the requested version)"
elif [ "$publish" = 1 ]; then
  [ "$(semver_cmp "$manifest_version" "$version")" != 1 ] || die "the manifests hold $manifest_version, newer than $version"
  echo "  manifests  : $manifest_version; the version step would set ${version#v} in them, commit \"Release: $version\" and push main before tagging"
else echo "  manifests  : $manifest_version (a development build; --publish would set ${version#v} first)"; fi
for o in ${oses//,/ }; do
  for c in app core; do
    has "$only" "$c" || continue
    r="$(blocked_reason "$c" "$o")"
    [ -z "$r" ] || echo "  blocked    : $c for $o: $r"
  done
done
echo

# ---------------------------------------------------------------- no test functions in a release
# Once for the whole release, before its first step: a release of the core alone is checked too, and nothing is committed,
# tagged or built when it fails.
if has "$only" app || has "$only" core; then
  echo "== no test program and no test feature in the released programs"
  step "$PA/scripts/check-release-has-no-test-driver.sh" || die "the released programs would contain test functions, or the check could not run (see above): nothing was built or published"
  echo
fi

# ---------------------------------------------------------------- checks before publishing
publish_commit=""
if [ "$publish" = 1 ]; then
  echo "== checks before publishing"
  if [ "$dry" = 0 ]; then
    command -v gh >/dev/null || die "gh (the GitHub CLI) is required to publish"
    gh auth status >/dev/null 2>&1 || die "gh is not logged in (run: gh auth login)"
    [ -z "$(git -C "$ROOT" status --porcelain)" ] || die "the working tree is not clean; commit or stash first"
    git -C "$ROOT" fetch --quiet origin main --tags || die "cannot fetch origin"
    if git -C "$ROOT" rev-parse -q --verify "refs/tags/$version" >/dev/null; then
      publish_commit="$(git -C "$ROOT" rev-parse "$version^{commit}")"
      [ "$manifest_version" = "${version#v}" ] || die "tag $version exists, but the manifests hold $manifest_version (the tag's commit is already fixed)"
      [ "$publish_commit" = "$(git -C "$ROOT" rev-parse HEAD)" ] || die "tag $version exists but not on HEAD; check the tag out or choose another version"
      git -C "$ROOT" ls-remote --exit-code --tags origin "$version" >/dev/null 2>&1 && die "tag $version is already on origin: this version is released"
    else
      if [ "$manifest_version" != "${version#v}" ]; then
        # The version step: the tag's commit carries the version (job-uw5m). The commit goes to main before the tag.
        [ "$(git -C "$ROOT" symbolic-ref --short -q HEAD)" = main ] || die "the version step commits to main: check main out first"
        git -C "$ROOT" merge-base --is-ancestor origin/main HEAD || die "main is behind origin/main; pull first"
        echo "  version step: manifests $manifest_version -> ${version#v}"
        "$ROOT/scripts/versions.sh" set "${version#v}" || die "the version step failed"
        git -C "$ROOT" add -u || die "git add failed"
        git -C "$ROOT" commit -q -m "Release: $version" || die "the version commit failed"
        git -C "$ROOT" push -q origin HEAD:main || die "cannot push main (the version commit stays local: ${version#v} is in the manifests)"
      fi
      publish_commit="$(git -C "$ROOT" rev-parse HEAD)"
    fi
    git -C "$ROOT" merge-base --is-ancestor "$publish_commit" origin/main || die "commit ${publish_commit:0:9} is not on origin/main; push main first"
    if [ -n "$prev" ] && [ "$(semver_cmp "$version" "$prev")" != 1 ]; then die "$version is not greater than the last tag $prev"; fi
    echo "  ok: clean tree, ${publish_commit:0:9} is on origin/main, $version > ${prev:-(no tag)}"
  else
    [ "$manifest_version" = "${version#v}" ] || echo "  would run the version step: scripts/versions.sh set ${version#v}, commit \"Release: $version\", push main"
    echo "  would check: gh login, clean tree, the commit is on origin/main, $version > ${prev:-(no tag)}, the tag is not on origin"
  fi
  echo
fi

# The build stamp (job-6flo): a window tells a core of the same version apart when it was built from another commit. The
# crates read PARTNERIT_BUILD at compile time, like PARTNERIT_VERSION. Set here, after the version step has made the commit
# that is released; every job of the workflow builds that same commit, so the programs of a release carry one stamp. On a
# workstation a changed tree adds the hash of its changes; the workflow's own steps may touch files, so not there.
PARTNERIT_BUILD="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null)"
if [ -n "$PARTNERIT_BUILD" ] && [ -z "${GITHUB_ACTIONS:-}" ] && ! git -C "$ROOT" diff --quiet HEAD; then
  PARTNERIT_BUILD="$PARTNERIT_BUILD-dirty-$(git -C "$ROOT" diff HEAD | git hash-object --stdin | cut -c1-8)"
fi
export PARTNERIT_BUILD
echo "  build stamp: PARTNERIT_BUILD=${PARTNERIT_BUILD:-(none: no git repository)}"

if [ "$dry" = 0 ]; then mkdir -p "$OUT"; WORK="$(mktemp -d)"; fi

# THIRD_PARTY_NOTICES (job-x0e4, job-zcgr): the licences of what PartnerIT contains ask for their notice in every copy. Before
# anything is built, the file of the source tree must be current (its list of JavaScript libraries is written from the lock
# files) and the Windows installer template must install and remove it; after each build, every published file is looked into
# (scripts/check-notices.sh). A release without the notices in a package fails.
step "$ROOT/scripts/check-notices.sh" --source --template || die "THIRD_PARTY_NOTICES is out of date or the Windows template does not carry it (node scripts/third-party-js.mjs write)"

check_notices() { # <file>...: the files of one build, each of which must carry THIRD_PARTY_NOTICES
  echo "  + scripts/check-notices.sh: THIRD_PARTY_NOTICES in the published files of this build"
  [ "$dry" = 0 ] || return 0
  [ "$#" -gt 0 ] || { echo "  no file of this build to look into for THIRD_PARTY_NOTICES" >&2; return 1; }
  "$ROOT/scripts/check-notices.sh" "$@"
}

# ---------------------------------------------------------------- components
core_built=""
build_core_binary() { # <triple>
  [ "$core_built" != "$1" ] || return 0
  step "${LIMITED[@]}" "$PA/sidecars/build-core.sh" "$1" || return 1
  core_built="$1"
}

# The pinned bd of the host's system; the Windows installer and the core's packages and archives carry it. The core has
# no helper programs: askpass and the MCP and hook bridges are modes and subcommands of the one program. Done once per run
# (the window and the core both need it).
extras_built=""
build_core_extras() { # <triple>
  [ "$extras_built" != "$1" ] || return 0
  step "${LIMITED[@]}" "$PA/sidecars/fetch.sh" || return 1
  extras_built="$1"
}

# The Windows core's files in <dir>: partnerit-core.exe, bd in sidecars/bin/<triple>/. This is the
# folder layout the window and the core search (sidecar.rs: next to the window's executable; the beads crate: <exe dir>/sidecars/bin/<triple>/bd.exe),
# so the installer's core component and the core's .zip put the same tree into a folder.
stage_windows_core() { # <triple> <dir>
  local triple="$1" dir="$2"
  mkdir -p "$dir/sidecars/bin/$triple" || return 1
  cp "$PA/sidecars/bin/partnerit-core-$triple.exe" "$dir/partnerit-core.exe" || return 1
  cp "$PA/sidecars/bin/$triple/bd.exe" "$dir/sidecars/bin/$triple/bd.exe" || return 1
}

tauri_cli() { # sets TAURI; fails when there is no Tauri CLI
  if [ -n "${PARTNERIT_TAURI_CLI:-}" ]; then read -r -a TAURI <<<"$PARTNERIT_TAURI_CLI"; return 0; fi
  if cargo tauri --version >/dev/null 2>&1; then TAURI=(cargo tauri); return 0; fi
  return 1
}

# Windows has no .msi (owner's decision, 2026-12-14: NSIS is required, MSI only if its optional core feature was workable).
# Tauri's WiX template installs with the WixUI_InstallDir dialogs, which have no feature selection page, so a core that the
# user can untick needs a replaced main.wxs with its own dialog sequence, a fragment with the core's components and
# GUIDs, and a WiX toolchain to check them: none of it can be tried before a Windows run. The installer is NSIS only.
bundle_targets() { # <os>
  case "$1" in linux) echo '"deb", "rpm", "appimage"' ;; macos) echo '"dmg"' ;; windows) echo '"nsis"' ;; esac
}

# The window's installers for the host's system.
build_app() { # <os>
  local os triple="$host_triple" bundle="$PA/target/release/bundle" overlay
  os="$(os_family "$1")"
  echo "== window ($1, $triple)"
  if [ "$dry" = 0 ]; then
    tauri_cli || { echo "  the Tauri CLI is missing: install it with 'cargo install tauri-cli --version ^2 --locked' or set PARTNERIT_TAURI_CLI" >&2; return 1; }
  else
    TAURI=(${PARTNERIT_TAURI_CLI:-cargo tauri})
  fi
  # npm ci when the dependencies are not installed or the lockfile changed since npm last wrote node_modules (npm records
  # the installed tree in node_modules/.package-lock.json, which is newer than package-lock.json after an install).
  if [ ! -f "$PA/ui/node_modules/.package-lock.json" ] || [ "$PA/ui/package-lock.json" -nt "$PA/ui/node_modules/.package-lock.json" ]; then
    step "${LIMITED[@]}" npm ci --prefix "$PA/ui" || return 1
  fi
  # The window's build script wants the core in sidecars/bin (the development layout: tauri-build copies it next to the
  # executable of every cargo build). The overlay below leaves it out of the package.
  build_core_binary "$triple" || return 1
  overlay="${WORK:-<tmp>}/tauri-release.json"
  # Windows (owner's decision, 2026-12-14): one NSIS installer with the optional component "PartnerIT core on this
  # computer", selected by default, the counterpart of the Linux packages that only recommend the core. The component's
  # files (the core and bd) are staged here and named to makensis by PARTNERIT_CORE_STAGE; the template that
  # offers the component is packaging/windows/installer.nsi. The product name is the one a person sees (installer file,
  # Start menu, folder); the executable keeps its name. Windows tools read the paths in the overlay and the staging
  # folder, so they are written in Windows form (cygpath: Git Bash on the runner).
  local win_top="" win_cfg="" cfg_arg="$overlay" stage_env=() root_m="$ROOT"
  if [ "$os" = windows ]; then
    [ "$triple" = x86_64-pc-windows-msvc ] || { echo "  the Windows installer is built for x86_64-pc-windows-msvc only (this machine: $triple)" >&2; return 1; }
    build_core_extras "$triple" || return 1
    local core_stage="${WORK:-<tmp>}/windows-core" stage_w
    echo "  + stage partnerit-core.exe and bd in $core_stage (the installer's core component)"
    if [ "$dry" = 0 ]; then
      stage_windows_core "$triple" "$core_stage" || return 1
      stage_w="$(cygpath -w "$core_stage")"; root_m="$(cygpath -m "$ROOT")"; cfg_arg="$(cygpath -m "$overlay")"
    else
      stage_w="$core_stage"
    fi
    stage_env=("PARTNERIT_CORE_STAGE=$stage_w")
    win_top='
  "productName": "PartnerIT",'
    win_cfg=",
    \"windows\": { \"nsis\": { \"template\": \"$root_m/packaging/windows/installer.nsi\", \"languages\": [\"English\", \"Polish\"], \"installMode\": \"currentUser\" } }"
  fi
  # The desktop entry of the .deb and .rpm (the Arch packages repackage the .deb): name, categories and the window class the
  # compositors match (packaging/desktop/partnerit.desktop.template; Tauri's own default has no categories).
  # The packages recommend the core package (owner's decision, 2026-12-14): the window alone is a full installation,
  # because its core can be on another computer (a jumphost) and the window opens the core wizard when it finds none here;
  # apt and dnf install recommendations by default, so one command still sets up a workstation. Neither names a version
  # (job-q38c, owner's decision 2026-12-21): a window links any core whose link protocol is compatible, so a pin would only
  # force upgrades the link does not need. (The rpm could not name one anyway: Tauri's rpm bundler turns each entry into a
  # bare package name, Dependency::any, and "partnerit-core = 0.2.1" became a package of that whole name in v0.2.1.)
  # Every package carries THIRD_PARTY_NOTICES (secret rules, CLI marks): on Linux in the documentation folder, from
  # where the Arch packages take it with the rest of the .deb, elsewhere as a resource (in the .app's Resources, and next to
  # the programs in the Windows install folder; the NSIS template installs and removes resources).
  # The packages that are installed also carry the hidden desktop entry that brings a Microsoft sign-in back from the browser
  # (entra_return.rs). The desktop-file-utils of the distributions refresh the desktop database for every package that puts a
  # file into /usr/share/applications (a dpkg trigger, an rpm file trigger, a pacman hook), so the packages need no scripts,
  # but they recommend that package. An AppImage installs nothing: its window asks the person to copy the address.
  local linux_cfg="" notices_cfg=""
  if [ "$os" = linux ]; then
    local notices="\"/usr/share/doc/partnerit/THIRD_PARTY_NOTICES\": \"$ROOT/THIRD_PARTY_NOTICES\""
    local package="\"desktopTemplate\": \"$ROOT/packaging/desktop/partnerit.desktop.template\", \"recommends\": [\"partnerit-core\", \"desktop-file-utils\"], \"files\": { $notices, \"/usr/share/applications/partnerit-entra.desktop\": \"$ROOT/packaging/desktop/partnerit-entra.desktop\" }"
    linux_cfg=",
    \"linux\": {
      \"deb\": { $package },
      \"rpm\": { $package },
      \"appimage\": { \"files\": { $notices } }
    }"
  else
    notices_cfg=",
    \"resources\": { \"$root_m/THIRD_PARTY_NOTICES\": \"THIRD_PARTY_NOTICES\" }"
  fi
  echo "  + write $overlay (bundling on, no sidecars, THIRD_PARTY_NOTICES added: the window's own files carry no core, version ${version#v}$([ "$os" = windows ] && echo "; the NSIS template with the core component"))"
  if [ "$dry" = 0 ]; then
    cat >"$overlay" <<EOF
{
  "version": "${version#v}",$win_top
  "bundle": {
    "active": true,
    "targets": [$(bundle_targets "$os")],
    "externalBin": []$linux_cfg$notices_cfg$win_cfg
  }
}
EOF
    rm -rf "$bundle"
  fi
  step_in "$PA/src-tauri" env -u CARGO_TARGET_DIR NO_STRIP=true APPIMAGE_EXTRACT_AND_RUN=1 ${stage_env[@]+"${stage_env[@]}"} "${HEAVY[@]}" "${TAURI[@]}" build --config "$cfg_arg" || return 1
  [ "$dry" = 0 ] || { check_notices; return 0; }
  local n=0 f copied=()
  for f in "$bundle"/deb/*.deb "$bundle"/rpm/*.rpm "$bundle"/appimage/*.AppImage "$bundle"/dmg/*.dmg "$bundle"/msi/*.msi "$bundle"/nsis/*.exe; do
    [ -f "$f" ] || continue
    cp "$f" "$OUT/" && n=$((n + 1)) && copied+=("$OUT/$(basename "$f")")
  done
  [ "$n" -gt 0 ] || { echo "  the build made no installer in $bundle" >&2; return 1; }
  echo "  $n installer file(s) copied to ${OUT#"$ROOT"/}/"
  check_notices "${copied[@]}"
}

# The partnerit-core package: .deb and .rpm on Linux, an archive on the other systems. Besides the program it carries the
# pinned bd; on Linux and macOS also the default system configuration and the jumphost notes.
build_core() { # <os>
  local os triple="$host_triple"
  os="$(os_family "$1")"
  echo "== core ($1, $triple)"
  build_core_binary "$triple" || return 1
  build_core_extras "$triple" || return 1
  if [ "$os" = linux ]; then build_core_packages; else build_core_archive "$triple"; fi
}

# Copies the pinned bd of the host's target into <dir>/release, where the package metadata of partnerit-core/Cargo.toml
# names it: release/bd-stage/bin/<triple>/bd (laid out below the private directory by the glob).
stage_core_extras() { # <dir> [<subdirectory>, default release]
  local dir="$1/${2:-release}"
  echo "  + stage bd in $dir"
  [ "$dry" = 0 ] || return 0
  mkdir -p "$dir/bd-stage/bin/$host_triple" || return 1
  cp "$PA/sidecars/bin/$host_triple/bd" "$dir/bd-stage/bin/$host_triple/bd" || return 1
}

build_core_archive() { # <triple>
  local triple="$1" stage ext="" root name
  case "$triple" in *-windows-*) ext=".exe" ;; esac
  name="partnerit-core-$version-$triple"
  if [ -n "$ext" ]; then
    echo "  + archive $name.zip (partnerit-core.exe, sidecars/bin/$triple/bd.exe, LICENSE, THIRD_PARTY_NOTICES: extract into %LOCALAPPDATA%\\Programs\\PartnerIT)"
  else
    echo "  + archive $name.tar.gz (usr/local/bin: partnerit-core; usr/local/lib/partnerit-core: bd; etc/partnerit-core/core.toml; LICENSE; THIRD_PARTY_NOTICES)"
  fi
  [ "$dry" = 0 ] || { check_notices; return 0; }
  stage="$WORK/core-$triple/$name"
  if [ -n "$ext" ]; then
    stage_windows_core "$triple" "$stage" && cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES" "$stage/" || return 1
    # Windows (Git Bash): a .zip, made by Python's zipfile (GNU tar there cannot write one, and Windows PowerShell 5.1's
    # Compress-Archive may write backslashes in the names of entries below a folder; this port writes forward slashes).
    # The archive holds one folder, <name>/, with the tree the installer's core component puts into the install folder.
    local py="" cand
    for cand in python3 python; do
      if "$cand" -c 'import sys' >/dev/null 2>&1; then py="$cand"; break; fi
    done
    [ -n "$py" ] || { echo "  python is required to write the .zip" >&2; return 1; }
    rm -f "$OUT/$name.zip"
    "$py" -I - "$(cygpath -m "$stage")" "$(cygpath -m "$OUT/$name.zip")" "$name" <<'PYZIP' || return 1
import os, sys, zipfile
src, out, root = sys.argv[1:4]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for d, dirs, files in os.walk(src):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            z.write(p, root + "/" + os.path.relpath(p, src).replace(os.sep, "/"))
PYZIP
  else
    # The tree to extract below / (sudo tar -xzf <file> -C / --strip-components=1): the places the core and the window look in.
    root="$stage/usr/local"
    mkdir -p "$root/bin" "$root/lib/partnerit-core/sidecars/bin/$triple" "$stage/etc/partnerit-core" || return 1
    cp "$PA/sidecars/bin/partnerit-core-$triple" "$root/bin/partnerit-core" || return 1
    cp "$PA/sidecars/bin/$triple/bd" "$root/lib/partnerit-core/sidecars/bin/$triple/bd" || return 1
    cp "$ROOT/partnerit-core/packaging/core.toml" "$stage/etc/partnerit-core/core.toml" && cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES" "$stage/" || return 1
    tar -C "$WORK/core-$triple" -czf "$OUT/$name.tar.gz" "$name" || return 1
  fi
  if [ -n "$ext" ]; then check_notices "$OUT/$name.zip"; else check_notices "$OUT/$name.tar.gz"; fi
}

# The core refuses a `bd` that is not the pinned one, and then has no issues at all; the .deb packages up to v0.2.8 (and the
# Arch packages made from them) carried a stripped copy. So the `bd` inside the built packages is compared with the pin.
check_packaged_bd() {
  local want got deb rpm inner="usr/lib/partnerit-core/sidecars/bin/$host_triple/bd"
  [ "$dry" = 0 ] || { echo "  + compare the bd inside the packages with the pinned one"; return 0; }
  want="$(sha256sum "$PA/sidecars/bin/$host_triple/bd" | cut -d' ' -f1)"
  deb="$(ls -t "$OUT"/partnerit-core_*.deb | head -1)"; rpm="$(ls -t "$OUT"/partnerit-core-*.rpm | head -1)"
  got="$(ar p "$deb" data.tar.xz | tar -xJO "./$inner" | sha256sum | cut -d' ' -f1)"
  [ "$got" = "$want" ] || { echo "  the bd in $deb is not the pinned one ($got, expected $want)" >&2; return 1; }
  if command -v rpm >/dev/null 2>&1; then
    got="$(rpm -qp --dump "$rpm" 2>/dev/null | awk -v f="/$inner" '$1 == f { print $4 }')"
    [ "$got" = "$want" ] || { echo "  the bd in $rpm is not the pinned one ($got, expected $want)" >&2; return 1; }
  else
    echo "  (rpm is not available: the bd in $rpm was not compared)"
  fi
  echo "  the bd in the packages is the pinned one"
}

# partnerit-core_<v>_<arch>.deb and partnerit-core-<v>-1.<arch>.rpm from the metadata in partnerit-core/Cargo.toml
# (cargo-deb and cargo-generate-rpm: cargo install cargo-deb cargo-generate-rpm --locked).
# A pre-release part is written with a tilde (0.2.0~rc.1), the way both formats sort it before 0.2.0.
build_core_packages() {
  local core="$ROOT/partnerit-core" pkgver rpmroot
  pkgver="${version#v}"; pkgver="${pkgver/-/\~}"
  if [ "$dry" = 0 ]; then
    cargo deb --version >/dev/null 2>&1 || { echo "  cargo-deb is missing: cargo install cargo-deb --locked" >&2; return 1; }
    cargo generate-rpm --version >/dev/null 2>&1 || { echo "  cargo-generate-rpm is missing: cargo install cargo-generate-rpm --locked" >&2; return 1; }
    rpmroot="$WORK/core-rpm"
  else
    rpmroot="<tmp>/core-rpm"
  fi
  # cargo-deb takes the binary from partnerit-core/target/release (build-core.sh put it there; the program is a member of
  # the application's workspace, so the target directory is named explicitly) and strips a copy.
  # `bd` is staged outside target/release for it, because cargo-deb strips whatever it takes from there.
  stage_core_extras "$core/target" deb-extras || return 1
  step_in "$core" env CARGO_TARGET_DIR="$core/target" cargo deb --no-build --deb-version "$pkgver" -o "$OUT/" || return 1
  # cargo-generate-rpm packs the file as it is: give it a stripped copy in a directory of its own.
  echo "  + strip a copy of partnerit-core into $rpmroot/release/"
  if [ "$dry" = 0 ]; then
    mkdir -p "$rpmroot/release" && cp "$core/target/release/partnerit-core" "$rpmroot/release/" || return 1
    strip -s "$rpmroot/release/partnerit-core" 2>/dev/null || echo "  (strip is not available: the .rpm carries the unstripped binary)"
  fi
  stage_core_extras "$rpmroot" || return 1
  step_in "$core" env -u CARGO_TARGET_DIR cargo generate-rpm --target-dir "$rpmroot" --auto-req disabled -s "version = \"$pkgver\"" -o "$OUT/" || return 1
  check_packaged_bd || return 1
  # shellcheck disable=SC2086
  check_notices "$OUT"/partnerit-core_"$pkgver"_*.deb "$OUT"/partnerit-core-"$pkgver"-*.rpm || return 1
  plain_names "$OUT"
}

# GitHub writes a tilde in the name of an uploaded file as a dot, and the checksum files would then name files that are not on the
# release. The files are renamed here instead; the version inside the packages keeps the tilde.
plain_names() { # <dir>
  local f name
  [ "$dry" = 0 ] || return 0
  for f in "$1"/*~*; do
    [ -f "$f" ] || continue
    name="${f##*/}"; mv -- "$f" "$1/${name//\~/.}" || return 1
  done
}

# The server's container image for the host's platform, not pushed (the development build; the image of a release is built and
# pushed by the workflow). The build context is partnerit-server/ only: nothing outside it can enter the image.
build_server() {
  echo "== server image"
  if [ "$dry" = 0 ]; then command -v docker >/dev/null || { echo "  docker is required" >&2; return 1; }; fi
  step docker build --build-arg "VERSION=$version" -t "$IMAGE:$version" "$ROOT/partnerit-server" || return 1
  if [ "$dry" = 0 ]; then "$ROOT/scripts/check-notices.sh" --image "$IMAGE:$version" || return 1; else echo "  + scripts/check-notices.sh --image $IMAGE:$version"; fi
  echo "  + copy docker-compose.release.yml to ${OUT#"$ROOT"/}/partnerit-server-compose-$version.yml, with the image tag pinned to $version"
  if [ "$dry" = 0 ]; then
    # The compose file carries the whole configuration; only the default of the image tag changes.
    sed "s|\${PARTNERIT_VERSION:-latest}|\${PARTNERIT_VERSION:-$version}|" "$ROOT/partnerit-server/docker-compose.release.yml" >"$OUT/partnerit-server-compose-$version.yml" || return 1
    grep -qF "PARTNERIT_VERSION:-$version}" "$OUT/partnerit-server-compose-$version.yml" || { echo "  the image tag was not pinned in the compose file" >&2; return 1; }
  fi
}

# ---------------------------------------------------------------- workflow for the other systems
RUN_ID=""
TAG_PUSHED=0

# A release starts the workflow by its tag alone (owner's decision, 2026-12-15: one run per release). The annotation tells the
# tag run what to build; a tag pushed by hand without these lines builds the workflow's defaults.
push_tag() { # <systems> <components>
  local list="$1" comps="$2" msg
  msg="PartnerIT $version"$'\n\n'"release-os: ${list}"$'\n'"release-only: ${comps:-none}"$'\n'"release-repos: $(repos_in_workflow && echo true || echo false)"
  echo "== tag $version (starts the workflow: systems ${list:-none}; components ${comps:-none})"
  if [ "$dry" = 0 ] && ! git -C "$ROOT" rev-parse -q --verify "refs/tags/$version" >/dev/null; then
    git -C "$ROOT" tag -a "$version" -F - "$publish_commit" <<<"$msg" || return 1
    echo "  + git tag -a $version $publish_commit (annotation: $(printf '%s' "$msg" | tail -n 3 | tr '\n' ';'))"
  elif [ "$dry" = 1 ]; then echo "  + git tag -a $version <commit> with the annotation: $(printf '%s' "$msg" | tail -n 3 | tr '\n' ';')"; fi
  local before; before="$(date -u -d '-1 minute' +%Y-%m-%dT%H:%M:%SZ)"
  step git -C "$ROOT" push origin "refs/tags/$version" || return 1
  TAG_PUSHED=1
  [ -n "$comps" ] || return 0
  [ "$dry" = 0 ] || { echo "  + find the run of the tag push; poll it until it completes; then report each system"; return 0; }
  local i
  for i in $(seq 1 45); do
    sleep 4
    RUN_ID="$(gh run list --repo "$REPO" --workflow "$WORKFLOW" --event push --limit 10 --json databaseId,headBranch,createdAt --jq "[.[] | select(.headBranch == \"$version\" and .createdAt >= \"$before\")] | last | .databaseId // empty" 2>/dev/null)"
    [ -z "$RUN_ID" ] || break
  done
  [ -n "$RUN_ID" ] || { echo "  the run of the tag push did not appear" >&2; return 1; }
  echo "  run $RUN_ID: https://github.com/$REPO/actions/runs/$RUN_ID"
}

dispatch_remote() { # <systems> <components>
  local list="$1" comps="$2" sha ref=main before
  echo "== GitHub Actions workflow (systems: ${list:-none}; components: $comps)"
  if [ "$dry" = 0 ]; then
    command -v gh >/dev/null || { echo "  gh (the GitHub CLI) is required to start the workflow" >&2; return 1; }
    git -C "$ROOT" fetch --quiet origin main || return 1
    sha="$(git -C "$ROOT" rev-parse HEAD)"
    git -C "$ROOT" merge-base --is-ancestor "$sha" origin/main || { echo "  the workflow builds from GitHub: push the commit to origin/main first" >&2; return 1; }
  else
    sha="<HEAD>"
  fi
  before="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  step gh workflow run "$WORKFLOW" --repo "$REPO" --ref "$ref" -f "version=$version" -f "sha=$sha" -f "os=${list:-$oses}" -f "only=$comps" -f "publish=$([ "$publish" = 1 ] && echo true || echo false)" -f "repos=$(repos_in_workflow && echo true || echo false)" || return 1
  [ "$dry" = 0 ] || { echo "  + gh run watch <the new run> --exit-status; then report each system"; return 0; }
  local i
  for i in $(seq 1 30); do
    sleep 4
    RUN_ID="$(gh run list --repo "$REPO" --workflow "$WORKFLOW" --event workflow_dispatch --limit 10 --json databaseId,createdAt --jq "[.[] | select(.createdAt >= \"$before\")] | last | .databaseId // empty" 2>/dev/null)"
    [ -z "$RUN_ID" ] || break
  done
  [ -n "$RUN_ID" ] || { echo "  the workflow run did not appear" >&2; return 1; }
  echo "  run $RUN_ID: https://github.com/$REPO/actions/runs/$RUN_ID"
}

watch_remote() {
  [ -n "$RUN_ID" ] || return 0
  # Polls the run's status instead of trusting `gh run watch`, which returned early once (v0.2.5) while jobs were still
  # running, so they were reported as failed. Up to 3 hours; a transient API error only costs one round.
  local n status=""
  for n in $(seq 1 360); do
    status="$(gh run view "$RUN_ID" --repo "$REPO" --json status --jq .status 2>/dev/null)"
    [ "$status" = completed ] && break
    sleep 30
  done
  [ "$status" = completed ] || { record "workflow run $RUN_ID" FAILED "still ${status:-unknown} after 3 hours; see gh run view $RUN_ID"; return 0; }
  local name conclusion what
  while IFS=$'\t' read -r name conclusion; do
    case "$name" in
      build\ *) what="window+core ${name#build }" ;;
      image\ *) what="server image (${name#image })" ;;
      publish\ *) what="signed files (${name#publish })" ;;
      sign\ *) what="checksum signatures (${name#sign })" ;;
      arch-aarch64) what="arch packages aarch64" ;;
      repositories*) what="repositories" ;;
      *) continue ;;
    esac
    case "$conclusion" in
      success) record "$what (workflow)" OK "run $RUN_ID" ;;
      skipped) ;;
      *) record "$what (workflow)" FAILED "$conclusion; see gh run view $RUN_ID --log-failed" ;;
    esac
  done < <(gh run view "$RUN_ID" --repo "$REPO" --json jobs --jq '.jobs[] | select(.name | test("^(build |image |publish |sign |arch-aarch64|repositories)")) | [.name, .conclusion] | @tsv')
  if [ "$publish" = 0 ]; then
    gh run download "$RUN_ID" --repo "$REPO" --dir "$OUT" >/dev/null 2>&1 && echo "  workflow artifacts downloaded to ${OUT#"$ROOT"/}/"
  fi
}

# ---------------------------------------------------------------- run the builds
# SHA256SUMS covers the files built on this machine, written once their bytes are final (after the rpm and Arch
# signatures, before they are uploaded). The workflow writes SHA256SUMS-<os> (and SHA256SUMS-server for the compose file) for
# what it builds (scripts/checksums.sh). When nothing was built here (a release made by the workflow alone) there is no file.
checksums() {
  [ "$dry" = 0 ] || { [ "$build_here" = 0 ] || echo "  + scripts/checksums.sh write ${OUT#"$ROOT"/} SHA256SUMS"; return 0; }
  [ -n "$(find "$OUT" -maxdepth 1 -type f 2>/dev/null | head -n 1)" ] || return 0
  "$ROOT/scripts/checksums.sh" write "$OUT" SHA256SUMS
}

# Remote systems first (they take the longest), then the local builds while the workflow runs.
start_list=""
if [ -n "$remote_oses" ]; then
  for o in ${remote_oses//,/ }; do
    n_comp=0; n_blocked=0
    for c in ${workflow_only//,/ }; do
      n_comp=$((n_comp + 1))
      r="$(blocked_reason "$c" "$o")"
      if [ -n "$r" ]; then record "$c $o" BLOCKED "$r"; n_blocked=$((n_blocked + 1)); echo "== $c ($o): blocked: $r"; fi
    done
    # A system whose components are all blocked is not started; one with a working component is (the workflow's
    # own run of release.sh reports the blocked rest the same way).
    [ "$n_blocked" -lt "$n_comp" ] && start_list="${start_list:+$start_list,}$o"
  done
fi
wf_components=""
[ -z "$start_list" ] || wf_components="$workflow_only"
[ "$image_remote" = 0 ] || wf_components="${wf_components:+$wf_components,}server"
if [ "$publish" = 1 ]; then
  # The tag goes first, so the workflow builds while this machine builds its own system (--local).
  if ! push_tag "$start_list" "$wf_components"; then record "workflow (${start_list:-image})" FAILED "could not push the tag or find its run"; fi
elif [ -n "$wf_components" ]; then
  if ! dispatch_remote "$start_list" "$wf_components"; then record "workflow (${start_list:-image})" FAILED "could not start"; fi
fi

if [ -n "$local_oses" ]; then
  for o in ${local_oses//,/ }; do
    for c in app core; do
      has "$only" "$c" || continue
      r="$(blocked_reason "$c" "$o")"
      if [ -n "$r" ]; then record "$c $o" BLOCKED "$r"; echo "== $c ($o): blocked: $r"; continue; fi
      if "build_$c" "$o"; then record "$c $o" OK; else record "$c $o" FAILED "see the output above"; fi
    done
  done
fi
# The Arch Linux packages are repackaged from the .deb files just built (scripts/arch.sh, an archlinux container). The aarch64
# ones are made by the workflow job "arch-aarch64" from the arm64 .deb files: the official archlinux image has no arm64 build.
for o in ${local_oses//,/ }; do
  [ "$(os_family "$o")" = linux ] && { has "$only" app || has "$only" core; } || continue
  if [ "$o" != linux ]; then echo "== Arch packages ($o): made by the workflow job arch-aarch64 from the arm64 .deb files"; continue; fi
  echo "== Arch packages ($o)"
  if [ "$dry" = 1 ]; then
    echo "  + scripts/arch.sh build $version --assets ${OUT#"$ROOT"/} --arch x86_64"
    check_notices
    record "arch packages $o" OK
  elif "${LIMITED[@]}" "$ROOT/scripts/arch.sh" build "$version" --assets "$OUT" --arch x86_64 && check_notices "$OUT"/*.pkg.tar.zst; then record "arch packages $o" OK
  else record "arch packages $o" FAILED "see the output above"; fi
done
if [ "$image_local" = 1 ]; then
  if build_server; then record "server image" OK "$IMAGE:$version"; else record "server image" FAILED "see the output above"; fi
fi

# ---------------------------------------------------------------- publish
notes_file=""
# The window-core link protocol of the source being released (partnerit-app/crates/link/src/handshake.rs).
link_protocol() { # PROTOCOL | MIN_PROTOCOL
  local n
  n="$(sed -n "s/^pub const $1: u32 = \([0-9][0-9]*\);.*/\1/p" "$ROOT/partnerit-app/crates/link/src/handshake.rs")"
  [ -n "$n" ] || { echo "no $1 in partnerit-app/crates/link/src/handshake.rs" >&2; return 1; }
  echo "$n"
}
make_notes() {
  notes_file="$WORK/notes.md"
  local from range missing=""
  from="$(last_tag below)"
  if [ -n "$from" ]; then range="$from..${publish_commit:-HEAD}"; else range="${publish_commit:-HEAD}"; fi
  {
    echo "PartnerIT $version"
    echo
    # The window reads this line to tell, before it updates itself, which linked cores would stop linking
    # (partnerit-app/src-tauri/src/updates.rs, protocols_in_notes): keep its form.
    echo "Link protocol: $(link_protocol PROTOCOL) (oldest accepted: $(link_protocol MIN_PROTOCOL))"
    echo
    echo "Changes since ${from:-the beginning}:"
    echo
    git -C "$ROOT" log --no-merges --pretty='- %s (%h)' "$range"
    local i
    for i in "${!RES_NAME[@]}"; do
      [ "${RES_STATUS[$i]}" = BLOCKED ] && missing="${missing}- ${RES_NAME[$i]}: ${RES_NOTE[$i]}"$'\n'
    done
    if [ -n "$missing" ]; then echo; echo "Not built in this release:"; echo; printf '%s' "$missing"; fi
    if has "$only" server; then
      echo; echo "Server image: \`$IMAGE:$version\`. Run it with partnerit-server-compose-$version.yml (attached): edit the three values marked CHANGE THIS in it, then run docker compose up -d."
    fi
  } >"$notes_file"
}

# The rpm files made here are signed before they are uploaded: the signature changes the file, so its checksum in
# SHA256SUMS and in the DNF index must be the final one. The workflow signs the ones it builds itself, with the repository
# secrets, so this machine needs the key only when --local built Linux packages here.
have_signing_key() { [ -n "${PARTNERIT_GPG_PRIVATE_KEY:-}" ]; }
builds_linux_packages() {
  { has "$only" app || has "$only" core; } && { has "$oses" linux || has "$oses" linux-arm64; }
}
builds_linux_packages_here() {
  { has "$only" app || has "$only" core; } && { has "$local_oses" linux || has "$local_oses" linux-arm64; }
}
sign_local_rpms() {
  builds_linux_packages_here || return 0
  have_signing_key || { echo "  PARTNERIT_GPG_PRIVATE_KEY is not set: the rpm files are published unsigned" >&2; return 0; }
  step with_key "$ROOT/scripts/repos.sh" sign-rpms "$OUT"
  # The Arch packages get a detached .sig each; the signature does not change the package file.
  if [ "$dry" = 1 ] || compgen -G "$OUT/*.pkg.tar.zst" >/dev/null; then step with_key "$ROOT/scripts/arch.sh" sign "$OUT"; fi
}

# SHA256SUMS of the files built here gets its detached signature SHA256SUMS.asc with the project key (job-s3lf), after it is
# written from the final bytes and before the upload. The workflow job "sign checksums" signs the SHA256SUMS-<x> files of
# the run the same way (scripts/sign-sums.sh). Without the key the file goes out unsigned and the release reports it as a
# known blocker: the window refuses to update from a checksum file without a signature.
sign_checksums() {
  if [ "$dry" = 0 ]; then
    [ -f "$OUT/SHA256SUMS" ] || return 0
    rm -f "$OUT/SHA256SUMS.asc"
  fi
  if ! have_signing_key; then
    record "checksum signature" BLOCKED "PARTNERIT_GPG_PRIVATE_KEY is not set, so SHA256SUMS was published without SHA256SUMS.asc; sign it with scripts/sign-sums.sh and upload the .asc to the release $version"
    echo "  PARTNERIT_GPG_PRIVATE_KEY is not set: SHA256SUMS is published unsigned" >&2
    return 0
  fi
  if step with_key "$ROOT/scripts/sign-sums.sh" "$OUT/SHA256SUMS"; then record "checksum signature" OK "SHA256SUMS.asc"; else record "checksum signature" FAILED "scripts/sign-sums.sh failed; see the output above"; fi
}

# Adds the version to the DNF and APT repositories: the workflow repos.yml downloads the release's rpm and deb files, signs
# the indexes and publishes them (GitHub Pages and the release "apt"). Runs after every file of the release is uploaded.
update_repositories() {
  builds_linux_packages || return 0
  if repos_in_workflow; then echo "== package repositories: updated by the job \"repositories\" of the workflow run"; return 0; fi
  case "$version" in *-*) echo "== package repositories: $version is a pre-release, they are not updated"; return 0 ;; esac
  echo "== package repositories"
  if builds_linux_packages_here && ! have_signing_key; then
    record "repositories" BLOCKED "PARTNERIT_GPG_PRIVATE_KEY is not set, so the rpm files were not signed and the DNF and APT repositories were not updated; sign them and run the workflow repos.yml for $version (README: Installing from the package repositories)"
    echo "  blocked: PARTNERIT_GPG_PRIVATE_KEY is not set" >&2
    return 0
  fi
  local before id="" i
  before="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  step gh workflow run repos.yml --repo "$REPO" --ref main -f "version=$version" || { record "repositories" FAILED "could not start repos.yml"; return 0; }
  [ "$dry" = 0 ] || { echo "  + gh run watch <the new run> --exit-status"; record "repositories" OK; return 0; }
  for i in $(seq 1 30); do
    sleep 4
    id="$(gh run list --repo "$REPO" --workflow repos.yml --event workflow_dispatch --limit 10 --json databaseId,createdAt --jq "[.[] | select(.createdAt >= \"$before\")] | last | .databaseId // empty" 2>/dev/null)"
    [ -z "$id" ] || break
  done
  [ -n "$id" ] || { record "repositories" FAILED "the repos.yml run did not appear"; return 0; }
  echo "  run $id: https://github.com/$REPO/actions/runs/$id"
  if gh run watch "$id" --repo "$REPO" --interval 15 --exit-status >/dev/null 2>&1; then record "repositories" OK "run $id"; else record "repositories" FAILED "see gh run view $id --log-failed"; fi
}

publish_all() {
  echo "== publish $version"
  local any_ok=0 i
  for i in "${!RES_STATUS[@]}"; do [ "${RES_STATUS[$i]}" = OK ] && any_ok=1; done
  # A started workflow run counts: its results come after the release exists (its jobs wait for it to upload their files).
  [ -z "$RUN_ID" ] || any_ok=1
  if [ "$dry" = 0 ] && [ "$any_ok" = 0 ]; then echo "  nothing was built successfully and no workflow run was started: not publishing" >&2; return 1; fi
  [ "$dry" = 1 ] || make_notes
  sign_local_rpms || return 1
  [ "$TAG_PUSHED" = 1 ] || { echo "  the tag $version was not pushed" >&2; return 1; }
  # Only files built on this machine (--local) are checksummed and uploaded from here. With the workflow alone, $OUT may still
  # hold files of an earlier attempt at this version (a development build's artifacts, unsigned rpm files): they must neither
  # land in SHA256SUMS (in v0.2.4 it named two rpm files by their unsigned hashes) nor be uploaded over the workflow's own files.
  [ "$build_here" = 0 ] || checksums
  [ "$build_here" = 0 ] || sign_checksums
  local assets=() f
  if [ "$dry" = 0 ]; then
    if [ "$build_here" = 1 ]; then for f in "$OUT"/*; do [ -f "$f" ] && assets+=("$f"); done; fi
  elif [ "$build_here" = 1 ]; then assets=("${OUT#"$ROOT"/}/*"); fi
  local pre=(); case "$version" in *-*) pre=(--prerelease) ;; esac
  [ "$dry" = 1 ] && [ "$build_here" = 0 ] && echo "  (no files are uploaded from this machine: the workflow attaches its files to the release)"
  # The tag run creates the release itself when it is missing at upload time (a tag pushed by hand); then the notes and
  # files from here are put on it.
  if [ "$dry" = 0 ] && gh release view "$version" --repo "$REPO" >/dev/null 2>&1; then
    step gh release edit "$version" --repo "$REPO" --title "PartnerIT $version" --notes-file "$notes_file" || return 1
    [ "${#assets[@]}" = 0 ] || step gh release upload "$version" --repo "$REPO" --clobber -- "${assets[@]}" || return 1
  else
    step gh release create "$version" --repo "$REPO" --verify-tag --title "PartnerIT $version" --notes-file "${notes_file:-<notes from git log>}" ${pre[@]+"${pre[@]}"} ${assets[@]+"${assets[@]}"} || return 1
  fi
}

published=0
if [ "$publish" = 1 ]; then
  if publish_all; then record "publish" OK "$version"; published=1; else record "publish" FAILED "see the output above"; fi
fi
if [ "$dry" = 0 ]; then
  watch_remote
  [ "$publish" = 1 ] || checksums
fi
# The repositories need every file of the release: the workflow's own uploads have finished once watch_remote returns.
[ "$published" = 0 ] || update_repositories

# ---------------------------------------------------------------- report
echo
echo "== result for $version"
failed=0; blocked_n=0
for i in "${!RES_NAME[@]}"; do
  printf '  %-30s %-8s %s\n' "${RES_NAME[$i]}" "${RES_STATUS[$i]}" "$([ "${RES_STATUS[$i]}" = BLOCKED ] && echo "(blocker, see below)" || echo "${RES_NOTE[$i]}")"
  case "${RES_STATUS[$i]}" in FAILED) failed=$((failed + 1)) ;; BLOCKED) blocked_n=$((blocked_n + 1)) ;; esac
done
if [ "$blocked_n" -gt 0 ]; then
  echo
  echo "Known blockers:"
  for i in "${!RES_NAME[@]}"; do [ "${RES_STATUS[$i]}" = BLOCKED ] && echo "  - ${RES_NAME[$i]}: ${RES_NOTE[$i]}"; done
fi
if [ "$dry" = 0 ] && [ -d "$OUT" ]; then
  echo
  echo "Files in ${OUT#"$ROOT"/}/:"
  ( cd "$OUT" && find . -type f | sort | while IFS= read -r f; do printf '  %10s  %s\n' "$(wc -c <"$f" | tr -d ' ')" "${f#./}"; done )
fi
[ "$dry" = 0 ] || { echo; echo "(dry run: nothing was built or published)"; }
[ "$failed" = 0 ] || exit 1
[ "$blocked_n" = 0 ] || exit 4
exit 0
