#!/usr/bin/env bash
# Prepares a fresh git worktree from the main checkout, so that builds, tests and end-to-end scripts run in it (job-ykas).
#
# Usage: scripts/setup-worktree.sh        (run the worktree's own copy; it prepares the worktree it lies in)
#
#   - links node_modules of partnerit-app/ui and partnerit-server to the main checkout's, unless the lockfiles differ
#     (never run `npm ci` or `npm install` through such a link: remove the link first);
#   - copies the bundled binaries of partnerit-app/sidecars/bin (a copy, not a link: build-core.sh and fetch.sh write
#     into that directory and would write into the main checkout). A file that is already here is left alone;
#   - on btrfs, makes a reflink copy of partnerit-app/target, so the first build starts from the main checkout's. The
#     sources' timestamps are renewed, so cargo never takes an artifact of the main checkout for one of these sources.
#
# Safe to run again. It refuses to run in the main checkout.
set -euo pipefail

die() { echo "setup-worktree: $*" >&2; exit 1; }
note() { echo "setup-worktree: $*"; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel)" || die "not in a git checkout"
git_dir="$(cd "$root" && cd "$(git rev-parse --git-dir)" && pwd -P)"
common_dir="$(cd "$root" && cd "$(git rev-parse --git-common-dir)" && pwd -P)"
[ "$git_dir" != "$common_dir" ] || die "$root is the main checkout; run this in a worktree (git worktree add ...)"
# The first entry of the list is the main checkout.
listing="$(git -C "$root" worktree list --porcelain)"
main="${listing%%$'\n'*}"
main="${main#worktree }"
[ -d "$main/partnerit-app" ] || die "no main checkout with partnerit-app at '$main'"

# Git must not offer what is made here for a commit. .gitignore covers it; an older branch may not.
keep_out_of_git() { # <path relative to the checkout>
  git -C "$root" check-ignore -q -- "$1" && return 0
  local exclude
  exclude="$(cd "$root" && git rev-parse --git-path info/exclude)"
  case "$exclude" in /*) ;; *) exclude="$root/$exclude" ;; esac
  mkdir -p "$(dirname "$exclude")"
  grep -qxF "/$1" "$exclude" 2>/dev/null || echo "/$1" >>"$exclude"
  note "added /$1 to $exclude"
}

link_node_modules() { # <package directory>
  local rel="$1/node_modules" dest="$root/$1/node_modules" src="$main/$1/node_modules" same=0
  cmp -s "$root/$1/package-lock.json" "$main/$1/package-lock.json" && same=1
  if [ -L "$dest" ] && [ "$same" = 0 ]; then
    rm -f "$dest"
    note "$rel: removed the link, package-lock.json differs from the main checkout's: run 'npm ci' in $1"
    return 0
  fi
  if [ -e "$dest" ] && [ ! -L "$dest" ]; then
    note "$rel: already a directory of its own, left alone"
  elif [ ! -d "$src" ]; then
    note "$rel: the main checkout has none: run 'npm ci' in $main/$1, or here"
    return 0
  elif [ "$same" = 0 ]; then
    note "$rel: not linked, package-lock.json differs from the main checkout's: run 'npm ci' in $1"
    return 0
  else
    ln -sfn "$src" "$dest"
    note "$rel -> $src"
  fi
  keep_out_of_git "$rel"
}

copy_sidecars() {
  local rel=partnerit-app/sidecars/bin src dest file name copied=0
  src="$main/$rel" dest="$root/$rel"
  if [ ! -d "$src" ]; then
    note "$rel: the main checkout has none: run partnerit-app/sidecars/fetch.sh and build-core.sh"
    return 0
  fi
  [ ! -L "$dest" ] || rm -f "$dest" # a link made by hand: a build here would write into the main checkout
  mkdir -p "$dest"
  while IFS= read -r -d '' file; do
    name="${file#"$src"/}"
    [ ! -e "$dest/$name" ] || continue
    mkdir -p "$(dirname "$dest/$name")"
    # --reflink is GNU cp's; elsewhere (macOS) a plain copy.
    cp -p --reflink=auto "$file" "$dest/$name" 2>/dev/null || cp -p "$file" "$dest/$name"
    copied=$((copied + 1))
  done < <(find "$src" -type f ! -name '*.new' -print0)
  note "$rel: $copied file(s) copied"
  [ "$copied" = 0 ] || note "$rel: the core is the main checkout's build; run partnerit-app/sidecars/build-core.sh when a test needs this worktree's"
  cmp -s "$root/partnerit-app/sidecars/manifest.json" "$main/partnerit-app/sidecars/manifest.json" \
    || note "$rel: manifest.json differs from the main checkout's: run partnerit-app/sidecars/fetch.sh"
  keep_out_of_git "$rel"
}

# The crate roots and build scripts of the workspace (partnerit-app/ and partnerit-core/).
touch_sources() {
  git -C "$root" ls-files -z -- partnerit-app partnerit-core \
    | while IFS= read -r -d '' file; do
        case "$file" in */src/lib.rs|*/src/main.rs|*/build.rs) touch -c "$root/$file" ;; esac
      done
}

copy_target() {
  local src="$main/partnerit-app/target" dest="$root/partnerit-app/target" partial="$root/partnerit-app/target.partial"
  if [ -e "$dest" ]; then note "partnerit-app/target: already here, left alone"; return 0; fi
  if [ ! -d "$src" ]; then note "partnerit-app/target: the main checkout has none, skipped"; return 0; fi
  if [ "$(stat -f -c %T "$root" 2>/dev/null)" != btrfs ]; then
    note "partnerit-app/target: not copied, a reflink copy needs btrfs; the first build compiles everything"
    return 0
  fi
  rm -rf "$partial" # left by an interrupted run of this script
  # Copied next to the place and renamed when whole, so a copy that failed is never taken for a target directory.
  if ! cp -a --reflink=always "$src" "$partial"; then
    rm -rf "$partial"
    note "partnerit-app/target: the reflink copy failed (a build running in the main checkout?); run this again later"
    return 0
  fi
  touch_sources
  mv "$partial" "$dest"
  note "partnerit-app/target: reflink copy of the main checkout's"
}

link_node_modules partnerit-app/ui
link_node_modules partnerit-server
copy_sidecars
copy_target
note "done: $root"
