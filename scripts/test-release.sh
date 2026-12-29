#!/usr/bin/env bash
# Local test of the first steps of scripts/release.sh --publish: the check for test functions decides before anything is
# committed, tagged or pushed, for every component, and the signing key does not reach what the script runs. The script runs in
# a small made-up repository whose origin is a bare repository next to it, with stand-ins for gh, for the version step and
# for the checks; nothing leaves the machine.
#   bash scripts/test-release.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-test-release.XXXXXX")"
trap 'rm -rf "$W"' EXIT
fail=0
check() { local d="$1"; shift; if "$@" >"$W/out" 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d"; sed 's/^/        /' "$W/out" | tail -12; fail=1; fi; }

R="$W/repo"; export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@invalid GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@invalid
mkdir -p "$R/scripts" "$R/partnerit-app/scripts" "$R/partnerit-app/crates/link/src" "$W/bin"
cp "${PARTNERIT_TEST_RELEASE_SH:-$ROOT/scripts/release.sh}" "$R/scripts/release.sh" # the variable is for showing that the test fails with another script
printf 'pub const PROTOCOL: u32 = 2;\npub const MIN_PROTOCOL: u32 = 1;\n' >"$R/partnerit-app/crates/link/src/handshake.rs"
echo 0.9.0 >"$R/VERSION"
# The stand-ins. The one of the check notes that it ran and what it could see of the key, and fails while $W/bad exists.
cat >"$R/scripts/versions.sh" <<'EOF'
#!/bin/sh
cd "$(dirname "$0")/.."; case "$1" in current) cat VERSION ;; set) echo "$2" >VERSION ;; esac
EOF
printf '#!/bin/sh\nexit 0\n' >"$R/scripts/check-notices.sh"
cat >"$R/partnerit-app/scripts/check-release-has-no-test-driver.sh" <<EOF
#!/bin/sh
echo "ran \$*" >>"$W/log"; env | grep PARTNERIT_GPG >>"$W/log"
[ ! -e "$W/bad" ] || { echo "FAIL: the release graph turns on the test-driver feature"; exit 1; }
EOF
cat >"$W/bin/gh" <<EOF
#!/bin/sh
echo "gh \$*" >>"$W/log"
case "\$*" in
  "run list"*) echo 7 ;;
  "run view"*"--json status"*) echo completed ;;
  "run view"*"--json jobs"*) printf 'build linux\tsuccess\npublish linux\tfailure\narch-aarch64\tsuccess\nsign checksums\tsuccess\nrepositories / update\tfailure\nbuild macos\tskipped\n' ;;
esac
EOF
chmod +x "$R"/scripts/*.sh "$R"/partnerit-app/scripts/*.sh "$W/bin/gh"
echo dist >"$R/.gitignore"
git init -q --bare "$W/origin.git"
git -C "$R" init -q -b main && git -C "$R" add -A && git -C "$R" commit -qm start && git -C "$R" remote add origin "$W/origin.git" && git -C "$R" push -q origin main
start="$(git -C "$R" rev-parse HEAD)"
release() { env PATH="$W/bin:$PATH" PARTNERIT_GPG_PRIVATE_KEY=not-a-key PARTNERIT_GPG_PASSPHRASE=not-a-passphrase "$R/scripts/release.sh" "$@" >"$W/release.out" 2>&1; }
untouched() { [ -z "$(git -C "$R" status --porcelain)" ] && [ "$(git -C "$R" rev-parse HEAD)" = "$start" ] && [ "$(git -C "$W/origin.git" rev-parse main)" = "$start" ] && [ -z "$(git -C "$R" tag)$(git -C "$W/origin.git" tag)" ]; }

echo "== a release that would contain test functions"
touch "$W/bad"
for only in core app app,core,server; do
  : >"$W/log"
  release v0.9.1 --only "$only" --os linux --publish; rc=$?
  check "--only $only ends with an error that says why" sh -c "[ $rc = 1 ] && grep 'would contain test functions' '$W/release.out'"
  check "--only $only: no commit, no tag, no push and no call of gh" sh -c "! grep '^gh' '$W/log'"
  untouched || { echo "  FAIL  --only $only changed the repository or its origin"; fail=1; }
done
release v0.9.1 --only core --os linux --publish --dry-run
check "a dry run names the check" grep -q "check-release-has-no-test-driver.sh" "$W/release.out"

echo "== the systems of a release"
# macOS is not published. v0.3.4 asked for it by default, GitHub had no runner for it, and the run of a complete release was red.
release v0.9.1 --publish --dry-run
check "without --os: the published systems, not macOS" grep -qE '^  systems +: linux,linux-arm64,windows ' "$W/release.out"
check "the tag asks for the same" grep -q 'release-os: linux,linux-arm64,windows;' "$W/release.out"
release v0.9.1 --os linux,macos --publish --dry-run
check "macOS is built when it is named" grep -qE '^  systems +: linux,macos ' "$W/release.out"
check "the workflow has the same default, for a tag without an annotation and by hand" \
  sh -c "[ \$(grep -cE '(oses=|default: )\"linux,linux-arm64,windows\"' '$ROOT/.github/workflows/release.yml') = 2 ]"

echo "== the same release without them"
rm "$W/bad"; : >"$W/log"
release v0.9.1 --only app,core --os linux --publish; rc=$?
check "the check ran once" test "$(grep -c '^ran' "$W/log")" = 1
check "it did not see the signing key" sh -c "! grep PARTNERIT_GPG '$W/log'"
check "the version is committed and tagged on origin" test "$(git -C "$W/origin.git" show v0.9.1:VERSION)" = 0.9.1
check "a job that could not publish is reported as failed" sh -c "[ $rc = 1 ] && grep -E '^  signed files \(linux\) \(workflow\) +FAILED' '$W/release.out' && grep -E '^  repositories \(workflow\) +FAILED' '$W/release.out'"

[ "$fail" = 0 ] && echo "ALL PASS" || { echo "FAILED"; sed 's/^/    /' "$W/release.out" | tail -30; exit 1; }
