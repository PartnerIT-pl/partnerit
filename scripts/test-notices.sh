#!/usr/bin/env bash
# Local test of scripts/check-notices.sh and of the check of the JavaScript libraries (scripts/third-party-js.mjs check): small
# packages made here, with and without THIRD_PARTY_NOTICES, must pass and fail as they should, and the check of the source tree
# must notice a changed lock file, a new dependency and an edited list. Needs bash, tar, zstd, ar, python3 and node; nothing leaves the
# machine and nothing is published.
#   bash scripts/test-notices.sh [--released <folder>]
# With --released the check also runs over the files of an earlier release downloaded to <folder> (for example v0.2.11), and
# over copies of them from which the notices were removed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$ROOT/scripts/check-notices.sh"
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-test-notices.XXXXXX")"
trap 'rm -rf "$W"' EXIT
fail=0
pass_case() { local d="$1"; shift; if "$@" >"$W/out" 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d (it failed)"; sed 's/^/        /' "$W/out"; fail=1; fi; }
fail_case() { # <description> <text the message must hold> <command>...
  local d="$1" want="$2"; shift 2
  if "$@" >"$W/out" 2>&1; then echo "  FAIL  $d (it passed)"; fail=1
  elif grep -q -- "$want" "$W/out"; then echo "  PASS  $d"
  else echo "  FAIL  $d (failed, but not with \"$want\")"; sed 's/^/        /' "$W/out"; fail=1; fi
}

released=""
[ "${1:-}" != --released ] || released="${2:?--released needs a folder}"

# ---- the packages made here
mk="$W/pkg"; mkdir -p "$mk/with/usr/share/doc/x" "$mk/without/usr/share/doc/x" "$mk/core/partnerit-core-v0/etc"
echo "notices" >"$mk/with/usr/share/doc/x/THIRD_PARTY_NOTICES"; echo "licence" >"$mk/with/usr/share/doc/x/copyright"
echo "licence" >"$mk/without/usr/share/doc/x/copyright"
echo "notices" >"$mk/core/partnerit-core-v0/THIRD_PARTY_NOTICES"; echo "core" >"$mk/core/partnerit-core-v0/partnerit-core"

make_deb() { # <data directory> <file>
  local d="$W/deb-$RANDOM"; mkdir -p "$d"
  ( cd "$1" && tar -cJf "$d/data.tar.xz" . ) && printf 'Package: x\n' >"$d/control" && ( cd "$d" && tar -czf control.tar.gz control && echo 2.0 >debian-binary && ar rc "$2" debian-binary control.tar.gz data.tar.xz )
}
make_deb "$mk/with" "$W/with.deb"; make_deb "$mk/without" "$W/without.deb"
( cd "$mk/with" && tar --zstd -cf "$W/with.pkg.tar.zst" . ); ( cd "$mk/without" && tar --zstd -cf "$W/without.pkg.tar.zst" . )
( cd "$mk/core" && tar -czf "$W/with.tar.gz" partnerit-core-v0 && python3 -I - "$W/with.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.write("partnerit-core-v0/THIRD_PARTY_NOTICES"); z.write("partnerit-core-v0/partnerit-core")
PY
)
rm "$mk/core/partnerit-core-v0/THIRD_PARTY_NOTICES"
( cd "$mk/core" && tar -czf "$W/without.tar.gz" partnerit-core-v0 && python3 -I - "$W/without.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.write("partnerit-core-v0/partnerit-core")
PY
)

echo "check-notices.sh over packages:"
pass_case ".deb with the notices" "$CHECK" "$W/with.deb"
fail_case ".deb without them fails" "is missing (expected a path" "$CHECK" "$W/without.deb"
pass_case "Arch package with the notices" "$CHECK" "$W/with.pkg.tar.zst"
fail_case "Arch package without them fails" "is missing (expected a path" "$CHECK" "$W/without.pkg.tar.zst"
pass_case "core .tar.gz with the notices" "$CHECK" "$W/with.tar.gz"
fail_case "core .tar.gz without them fails" "is missing (expected a path" "$CHECK" "$W/without.tar.gz"
pass_case "core .zip with the notices" "$CHECK" "$W/with.zip"
fail_case "core .zip without them fails" "is missing (expected a path" "$CHECK" "$W/without.zip"
fail_case "one bad file among good ones fails the run" "is missing (expected a path" "$CHECK" "$W/with.deb" "$W/without.pkg.tar.zst" "$W/with.zip"
printf 'x' >"$W/new-format.snap"
fail_case "a kind of file the script does not know fails" "not known" "$CHECK" "$W/new-format.snap"
printf 'not an archive' >"$W/broken.deb"
fail_case "a broken .deb fails" "cannot read" "$CHECK" "$W/broken.deb"
fail_case "no file to check is an error" "nothing to check" "$CHECK"

# 7-Zip lists the NSIS installer and the disk image; a stand-in 7z prints a listing, so that the matching is tried here
# (the installers of a release are looked into with the real one, on the runner that builds them).
mkdir -p "$W/bin"
cat >"$W/bin/7z" <<'SH'
#!/bin/sh
for last; do :; done
cat "$(dirname "$0")/listing-$(basename "$last")"
SH
chmod +x "$W/bin/7z"
printf '2026-12-01 10:00:00 ....A 100 90 PartnerIT.exe\n2026-12-01 10:00:00 ....A 10 10 THIRD_PARTY_NOTICES\n' >"$W/bin/listing-with-setup.exe"
printf '2026-12-01 10:00:00 ....A 100 90 PartnerIT.exe\n' >"$W/bin/listing-without-setup.exe"
printf 'x' >"$W/with-setup.exe"; printf 'x' >"$W/without-setup.exe"
printf '2026-12-01 10:00:00 ....A 10 10 PartnerIT/PartnerIT.app/Contents/Resources/THIRD_PARTY_NOTICES\n' >"$W/bin/listing-with.dmg"
printf '2026-12-01 10:00:00 ....A 10 10 PartnerIT/PartnerIT.app/Contents/MacOS/partnerit-app\n' >"$W/bin/listing-without.dmg"
printf 'x' >"$W/with.dmg"; printf 'x' >"$W/without.dmg"
if [ "$(uname -s)" = Darwin ]; then echo "  (dmg: skipped here, macOS opens it with hdiutil)"; else
  pass_case "disk image with the notices (7z listing)" env PATH="$W/bin:$PATH" "$CHECK" "$W/with.dmg"
  fail_case "disk image without them fails" "is missing (expected a path" env PATH="$W/bin:$PATH" "$CHECK" "$W/without.dmg"
fi
pass_case "Windows installer with the notices (7z listing)" env PATH="$W/bin:$PATH" "$CHECK" "$W/with-setup.exe"
fail_case "Windows installer without them fails" "is missing (expected a path" env PATH="$W/bin:$PATH" "$CHECK" "$W/without-setup.exe"
# Without 7-Zip the installer cannot be read, and that is a failure, not a pass.
if ! command -v 7z >/dev/null && ! command -v 7zz >/dev/null && ! command -v 7za >/dev/null; then
  fail_case "an installer that cannot be read fails" "cannot read" "$CHECK" "$W/with-setup.exe"
fi

echo "check-notices.sh over the Windows installer template:"
pass_case "the template installs and removes the resources" "$CHECK" --template
sed 's/Delete "\$INSTDIR\\\\{{this.\[1\]}}"/Delete "$INSTDIR\\\\x"/' "$ROOT/packaging/windows/installer.nsi" >"$W/installer-no-removal.nsi"
cmp -s "$W/installer-no-removal.nsi" "$ROOT/packaging/windows/installer.nsi" && { echo "  FAIL  the broken template was not made"; fail=1; }
fail_case "a template whose uninstaller keeps the resources fails" "uninstaller does not delete" env PARTNERIT_NOTICES_TEMPLATE="$W/installer-no-removal.nsi" "$CHECK" --template

if [ -n "$released" ]; then
  echo "check-notices.sh over the files of $released:"
  for f in "$released"/*; do
    case "$f" in *.deb|*.rpm|*.pkg.tar.zst|*.AppImage|*.zip|*.tar.gz) pass_case "${f##*/} carries the notices" "$CHECK" "$f" ;; esac
  done
  # A copy of a released package from which the notices are removed must fail.
  for f in "$released"/*core*.zip; do
    [ -f "$f" ] || continue
    python3 -I - "$f" "$W/stripped-core.zip" <<'PY'
import sys, zipfile
src = zipfile.ZipFile(sys.argv[1])
with zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_STORED) as out:
    for item in src.infolist():
        if not item.filename.endswith("/THIRD_PARTY_NOTICES"):
            out.writestr(item, src.read(item.filename))
PY
    fail_case "${f##*/} without the notices fails" "is missing (expected a path" "$CHECK" "$W/stripped-core.zip"
  done
fi

# ---- the check of the JavaScript libraries, in a copy of the files it reads
echo "third-party-js.mjs check:"
t="$W/tree"; mkdir -p "$t/scripts" "$t/packaging/third-party-js" "$t/partnerit-app/ui" "$t/partnerit-server"
cp "$ROOT/scripts/third-party-js.mjs" "$ROOT/scripts/check-notices.sh" "$t/scripts/"
cp "$ROOT/THIRD_PARTY_NOTICES" "$t/"
cp "$ROOT/packaging/third-party-js/bundled.json" "$t/packaging/third-party-js/"
cp "$ROOT/partnerit-app/ui/package.json" "$ROOT/partnerit-app/ui/package-lock.json" "$t/partnerit-app/ui/"
cp "$ROOT/partnerit-server/package.json" "$ROOT/partnerit-server/package-lock.json" "$ROOT/partnerit-server/THIRD_PARTY_NOTICES" "$t/partnerit-server/"
js() { node "$t/scripts/third-party-js.mjs" check; }
pass_case "the files of the source tree agree" js
# a lock file that moved one library to another version
python3 - "$t/partnerit-app/ui/package-lock.json" <<'PY'
import json, sys
p = sys.argv[1]; l = json.load(open(p))
l["packages"]["node_modules/@xterm/xterm"]["version"] = "6.0.1"
json.dump(l, open(p, "w"), indent=2)
PY
fail_case "a library with another version in the lock file fails" "not the version of the lock file" js
cp "$ROOT/partnerit-app/ui/package-lock.json" "$t/partnerit-app/ui/"
# a new direct dependency
python3 - "$t/partnerit-app/ui/package.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["dependencies"]["left-pad-fake"] = "1.0.0"
json.dump(d, open(p, "w"), indent=2)
PY
fail_case "a new dependency that the record does not know fails" "left-pad-fake is new" js
cp "$ROOT/partnerit-app/ui/package.json" "$t/partnerit-app/ui/"
# an edited list: one library missing from the notices
grep -v '^  @xterm/addon-fit ' "$ROOT/THIRD_PARTY_NOTICES" >"$t/THIRD_PARTY_NOTICES"
fail_case "a library missing from the notices fails" "out of date" js
cp "$ROOT/THIRD_PARTY_NOTICES" "$t/"
grep -v '^  ufo ' "$ROOT/partnerit-server/THIRD_PARTY_NOTICES" >"$t/partnerit-server/THIRD_PARTY_NOTICES"
fail_case "a library missing from the server's notices fails" "out of date" js
cp "$ROOT/partnerit-server/THIRD_PARTY_NOTICES" "$t/partnerit-server/"
pass_case "restored files agree again" js

[ "$fail" = 0 ] && echo "all passed" || { echo "FAILED"; exit 1; }
