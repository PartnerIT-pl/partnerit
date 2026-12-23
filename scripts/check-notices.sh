#!/usr/bin/env bash
# Checks that THIRD_PARTY_NOTICES is inside what a release publishes (job-zcgr).
#
# The licences of the libraries PartnerIT contains ask for their notice in every copy, so each published format carries the file:
#   .deb .rpm .pkg.tar.zst   usr/share/doc/<package>/THIRD_PARTY_NOTICES (the Arch packages are the .deb files repackaged)
#   .AppImage                usr/share/doc/partnerit/THIRD_PARTY_NOTICES inside its image
#   .exe (NSIS installer)    THIRD_PARTY_NOTICES in the install folder; the uninstaller removes it with the other resources
#                            (checked in the template, packaging/windows/installer.nsi: an installer cannot be asked what it removes)
#   .dmg                     PartnerIT.app/Contents/Resources/THIRD_PARTY_NOTICES
#   .zip, .tar.gz            the core archives: THIRD_PARTY_NOTICES in the folder of the archive
#   a container image        /usr/share/doc/partnerit-server/THIRD_PARTY_NOTICES (--image)
#
# Usage: scripts/check-notices.sh [--image <image>] [--template] [--source] [<file>...]
#   <file>      a published file; its kind is told by its name. An unknown kind is an error: a format added to a release
#               must be taught to this script, so that it cannot be published without the notices.
#   --image     a local container image (docker run)
#   --template  the Windows installer template: it installs THIRD_PARTY_NOTICES as a resource and its uninstaller removes
#               the resources
#   --source    the notices file of the source tree: not empty, with the section of JavaScript libraries up to date
# Exits 1 with a message for each file that lacks the notices or cannot be read; a file that cannot be read counts as a failure.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME=THIRD_PARTY_NOTICES
failed=0
checked=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

bad() { echo "check-notices: $*" >&2; failed=1; }
have() { command -v "$1" >/dev/null 2>&1; }

# Lists the paths inside an archive on stdout, one per line; fails when the archive cannot be read.
list_tar() { tar -tf "$1" 2>/dev/null; }
list_deb() { # the data member of an ar archive, whatever its compression
  local member
  member="$(ar t "$1" 2>/dev/null | grep '^data\.tar' | head -1)" || return 1
  [ -n "$member" ] || return 1
  ( cd "$tmp" && rm -f "$member" && ar x "$1" "$member" && tar -tf "$member" ) 2>/dev/null
}
list_rpm() {
  if have rpm; then rpm -qpl "$1" 2>/dev/null
  elif have bsdtar; then bsdtar -tf "$1" 2>/dev/null
  else return 1; fi
}
list_zip() {
  if have unzip; then unzip -Z1 "$1" 2>/dev/null
  elif have python3; then python3 -I -c 'import sys, zipfile; print("\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))' "$1" 2>/dev/null
  else return 1; fi
}
list_7z() { # 7-Zip reads NSIS installers and, off macOS, disk images; its program is 7z, 7zz or 7za
  local z
  for z in 7z 7zz 7za; do
    if have "$z"; then "$z" l -ba "$1" 2>/dev/null | awk '{ print $NF }'; return "${PIPESTATUS[0]}"; fi
  done
  return 1
}
list_appimage() { # the runtime of the image extracts the one file: nothing of the program inside runs
  local dir="$tmp/appimage"
  rm -rf "$dir" && mkdir -p "$dir" || return 1
  local image="$1"
  if [ ! -x "$image" ]; then cp "$1" "$tmp/image.AppImage" && chmod u+x "$tmp/image.AppImage" || return 1; image="$tmp/image.AppImage"; fi
  ( cd "$dir" && APPIMAGE_EXTRACT_AND_RUN=1 "$image" --appimage-extract "usr/share/doc/*/$NAME" >/dev/null 2>&1 ) || return 1
  ( cd "$dir" && find squashfs-root -type f -size +0 2>/dev/null )
}
list_dmg() {
  case "$(uname -s)" in
    Darwin)
      local mnt="$tmp/dmg"
      mkdir -p "$mnt" && hdiutil attach -nobrowse -readonly -noverify -mountpoint "$mnt" "$1" >/dev/null 2>&1 || return 1
      ( cd "$mnt" && find . -name "$NAME" -type f -size +0 ) 2>/dev/null
      local rc=$?
      hdiutil detach "$mnt" >/dev/null 2>&1 || true
      return $rc ;;
    *) list_7z "$1" ;;
  esac
}

# <file> <lister> <pattern>: the listing must hold a path matching the pattern.
expect() {
  local file="$1" lister="$2" pattern="$3" listing
  checked=$((checked + 1))
  if ! listing="$($lister "$file")" || [ -z "$listing" ]; then
    bad "$file: cannot read its contents ($lister); the notices could not be checked"
    return
  fi
  if printf '%s\n' "$listing" | grep -Eq "$pattern"; then echo "  $NAME is in ${file##*/}"
  else bad "$file: $NAME is missing (expected a path matching $pattern)"; fi
}

check_file() {
  local f="$1"
  [ -f "$f" ] || { bad "$f: no such file"; return; }
  f="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
  case "$f" in
    *.deb) expect "$f" list_deb "^(\./)?usr/share/doc/[^/]+/$NAME\$" ;;
    *.rpm) expect "$f" list_rpm "^(\./)?/?usr/share/doc/[^/]+/$NAME\$" ;;
    *.pkg.tar.zst) expect "$f" list_tar "^(\./)?usr/share/doc/[^/]+/$NAME\$" ;;
    *.AppImage) expect "$f" list_appimage "usr/share/doc/[^/]+/$NAME\$" ;;
    *.exe) expect "$f" list_7z "(^|[/\\\\])$NAME\$" ;;
    *.dmg) expect "$f" list_dmg "(^|/)Contents/Resources/$NAME\$" ;;
    *.zip) expect "$f" list_zip "^[^/]+/$NAME\$" ;;
    *.tar.gz) expect "$f" list_tar "^[^/]+/$NAME\$" ;;
    *) bad "$f: the kind of this file is not known to scripts/check-notices.sh, so its notices cannot be checked" ;;
  esac
}

check_image() {
  local image="$1"
  checked=$((checked + 1))
  have docker || { bad "$image: docker is required to look into the image"; return; }
  if docker run --rm --entrypoint sh "$image" -c "test -s /usr/share/doc/partnerit-server/$NAME" >/dev/null 2>&1; then echo "  $NAME is in the image $image"
  else bad "$image: /usr/share/doc/partnerit-server/$NAME is missing or empty"; fi
}

check_template() {
  local t="${PARTNERIT_NOTICES_TEMPLATE:-$ROOT/packaging/windows/installer.nsi}" # the variable is for the test of this script
  checked=$((checked + 1))
  # The installer copies every resource; the uninstaller deletes every resource: the notices are one of them (release.sh puts
  # them into the resources of the Windows bundle), so the uninstaller removes them with the program.
  awk '/^Section Uninstall/ { u = 1 } u && /\{\{#each resources\}\}/ { loop = 1 } loop && /Delete "\$INSTDIR\\\\\{\{this\.\[1\]\}\}"/ { found = 1 } END { exit !found }' "$t" \
    || bad "$t: the uninstaller does not delete the resources, so it would leave $NAME behind"
  grep -Eq '^ *File /a "/oname=\{\{this\.\[1\]\}\}"' "$t" || bad "$t: the installer does not copy the resources, so it would not install $NAME"
  grep -Eq "\"resources\".*$NAME|resources.*$NAME" "$ROOT/scripts/release.sh" || bad "scripts/release.sh does not put $NAME into the resources of the Windows and macOS bundles"
  [ "$failed" = 0 ] && echo "  the Windows installer template installs and removes the resources, among them $NAME"
}

check_source() {
  local f="$ROOT/$NAME"
  checked=$((checked + 1))
  [ -s "$f" ] || { bad "$f is missing or empty"; return; }
  have node || { bad "node is required to check that the notices of the JavaScript libraries are up to date"; return; }
  node "$ROOT/scripts/third-party-js.mjs" check || bad "the notices of the JavaScript libraries are out of date (node scripts/third-party-js.mjs write)"
  [ "$failed" = 0 ] && echo "  $NAME of the source tree is up to date"
}

files=()
while [ $# -gt 0 ]; do
  case "$1" in
    --image) [ $# -ge 2 ] || { echo "check-notices: --image needs an image" >&2; exit 2; }; check_image "$2"; shift 2 ;;
    --template) check_template; shift ;;
    --source) check_source; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --) shift; files+=("$@"); break ;;
    -*) echo "check-notices: unknown option $1" >&2; exit 2 ;;
    *) files+=("$1"); shift ;;
  esac
done
for f in ${files[@]+"${files[@]}"}; do check_file "$f"; done
[ "$checked" -gt 0 ] || { echo "check-notices: nothing to check (no file, image or --template/--source given)" >&2; exit 2; }
[ "$failed" = 0 ] || { echo "check-notices: the release must not be published: $NAME is missing, unreadable or out of date (see above)" >&2; exit 1; }
exit 0
