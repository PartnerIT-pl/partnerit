#!/usr/bin/env bash
# Local test of what the release signs: scripts/repos.sh, scripts/arch.sh, scripts/aur.sh, scripts/sign-sums.sh and
# scripts/oci-image.sh accept genuine files and refuse everything else, with a throwaway key ("PartnerIT Test Key") in a
# temporary directory and tiny made-up packages. After every refusal the repository state must be byte for byte what it was.
#   scripts/run-limited.sh bash scripts/test-signing.sh
# The parts "arch" and "sums" also run steps of the release workflows with a gh whose uploads can fail (needs python3 with yaml).
# PARTNERIT_TEST_ONLY="repos arch aur sums image" limits the parts. Needs docker and gpg; the network only to build the tool
# images and to fetch skopeo and a registry when they are missing. Containers are named partnerit-signing-*, listen on
# 127.0.0.1 and are removed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS="${PARTNERIT_TEST_SCRIPTS:-$ROOT/scripts}" # the variable is for showing that the test fails with other scripts
GH_DIR="${PARTNERIT_TEST_GITHUB:-$ROOT/.github}" # the same for the workflows
PARTS=" ${PARTNERIT_TEST_ONLY:-repos arch aur sums image} "
PASS="test-passphrase-not-secret"
V=v0.9.1
W="$(mktemp -d "${TMPDIR:-/tmp}/partnerit-test-signing.XXXXXX")"
REGISTRY=""
fail=0
cleanup() {
  [ -z "$REGISTRY" ] || docker rm -fv "$REGISTRY" >/dev/null 2>&1
  local h
  for h in "$W"/gnupg*; do gpgconf --homedir "$h" --kill all >/dev/null 2>&1; done
  rm -rf "$W"
}
trap cleanup EXIT

part() { case "$PARTS" in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }
ok() { # <description> <command...>: the command must succeed
  local d="$1"; shift
  if "$@" >"$W/out" 2>&1; then echo "  PASS  $d"; else echo "  FAIL  $d"; sed 's/^/        /' "$W/out" | tail -12; fail=1; fi
}
refused() { # <description> <pattern of the message> <command...>: the command must fail and say why
  local d="$1" pat="$2"; shift 2
  if "$@" >"$W/out" 2>&1; then echo "  FAIL  $d: it was accepted"; fail=1
  elif grep -q -- "$pat" "$W/out"; then echo "  PASS  $d: $(grep -m1 -- "$pat" "$W/out" | cut -c1-150)"
  else echo "  FAIL  $d: no '$pat' in the output"; sed 's/^/        /' "$W/out" | tail -8; fail=1; fi
}
tree() { ( cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum ); }

make_key() { # <home> <name> <passphrase>: prints the private key
  mkdir -m 700 "$1"
  gpg --homedir "$1" --batch --quiet --pinentry-mode loopback --passphrase "$3" --quick-generate-key "$2" rsa3072 sign 1d 2>/dev/null
  gpg --homedir "$1" --batch --pinentry-mode loopback --passphrase "$3" --armor --export-secret-keys 2>/dev/null
}
KEY="$(make_key "$W/gnupg" "PartnerIT Test Key <test@invalid>" "$PASS")"
OTHER="$(make_key "$W/gnupg-other" "PartnerIT Other Key <other@invalid>" "")"
mkdir "$W/pub"
gpg --homedir "$W/gnupg" --batch --armor --export >"$W/pub/key.asc"
gpg --homedir "$W/gnupg-other" --batch --armor --export >"$W/pub/other.asc"
export PARTNERIT_GPG_PUBLIC_KEY_FILE="$W/pub/key.asc" PARTNERIT_GPG_PRIVATE_KEY="$KEY" PARTNERIT_GPG_PASSPHRASE="$PASS"
as_other() { env PARTNERIT_GPG_PRIVATE_KEY="$OTHER" PARTNERIT_GPG_PASSPHRASE= PARTNERIT_GPG_PUBLIC_KEY_FILE="$W/pub/other.asc" "$@"; }
sign_other() { gpg --homedir "$W/gnupg-other" --batch --yes --quiet --armor --detach-sign -o "$1.asc" "$1"; }

# <dir> <image> <script>: runs the script in one of the tool images, with <dir> as /w
in_image() { docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$1:/w" -w /w "$2" bash -ec "$3"; }

# ---------------------------------------------------------------- the steps of the workflows
# A gh that keeps each release in a directory of $W/gh. Like the real one, upload --clobber deletes the old file before it
# stores the new one, file by file. It fails at the file named in GH_FAIL: before storing it, or after it when GH_LATE is set.
mkdir "$W/bin" "$W/gh"
printf '#!/usr/bin/env bash\nset -eu\nG=%q\n' "$W/gh" >"$W/bin/gh"
cat >>"$W/bin/gh" <<'EOF'
[ "$1" = release ] || exit 9
cmd="$2" tag="$3" dir="" names=0 pats=() files=(); shift 3
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) dir="$2"; shift 2 ;;
    --pattern) pats+=("$2"); shift 2 ;;
    --json) names=1; shift 2 ;;
    --repo|--jq|--title|--notes) shift 2 ;;
    --clobber|--yes|--latest=false|--) shift ;;
    *) files+=("$1"); shift ;;
  esac
done
[ "$cmd" = create ] || [ -d "$G/$tag" ] || { echo "release not found" >&2; exit 1; }
case "$cmd" in
  view) [ "$names" = 0 ] || ls "$G/$tag" ;;
  create) mkdir "$G/$tag" ;;
  delete-asset) rm "$G/$tag/${files[0]}" ;;
  download)
    n=0; mkdir -p "$dir"
    for p in "${pats[@]}"; do for f in "$G/$tag"/$p; do [ ! -f "$f" ] || { cp "$f" "$dir/"; n=1; }; done; done
    [ "$n" = 1 ] || { echo "no assets match" >&2; exit 1; } ;;
  upload)
    for f in "${files[@]}"; do
      b="${f##*/}"; rm -f "$G/$tag/$b"
      if [ "$b" = "${GH_FAIL:-}" ]; then [ -z "${GH_LATE:-}" ] || cp "$f" "$G/$tag/$b"; echo "HTTP 502: upload of $b failed" >&2; exit 1; fi
      cp "$f" "$G/$tag/$b"
    done ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$W/bin/gh"
# <workflow file under .github> <job, or "-" for a composite action> <pattern of the step names>: runs the matching steps in
# order, in the checkout $W/run, and stops at the first that fails.
steps() {
  rm -rf "$W/steps"; mkdir "$W/steps"
  python3 -I -c '
import re, sys, yaml
path, job, pattern, out = sys.argv[1:]
doc = yaml.safe_load(open(path))
found = [s for s in (doc["runs"] if job == "-" else doc["jobs"][job])["steps"] if re.search(pattern, s.get("name", ""))]
for n, s in enumerate(found):
    open(f"{out}/{n}", "w").write(re.sub(r"\$\{\{.*?\}\}", "test", s["run"]))
sys.exit(not found)' "$GH_DIR/$1" "$2" "$3" "$W/steps" || return 1
  local s
  for s in "$W"/steps/*; do
    ( cd "$W/run" && PATH="$W/bin:$PATH" VERSION="$V" GITHUB_REPOSITORY=test/test GITHUB_WORKSPACE="$W/run" GITHUB_OUTPUT="$W/output" bash -e "$s" ) || return 1
  done
}
checkout() { # a fresh $W/run, as actions/checkout leaves it, and an empty $GITHUB_OUTPUT
  rm -rf "$W/run"; mkdir -p "$W/run/partnerit-server"; : >"$W/output"
  cp -r "$SCRIPTS" "$W/run/scripts"; cp -r "$ROOT/packaging" "$ROOT/LICENSE" "$W/run/"
  cp "$ROOT/partnerit-server/docker-compose.release.yml" "$W/run/partnerit-server/"
}

# ---------------------------------------------------------------- the tiny packages of a release
# A .deb and an .rpm of the window and of the core for one architecture, the checksum file and its signature.
make_release() { # <dir> <version without v>
  mkdir -p "$1"
  "$SCRIPTS/repos.sh" check-key >/dev/null || { echo "the tool image or the key does not work" >&2; exit 1; }
  in_image "$1" partnerit-repos-tools:local "
    for p in partnerit partnerit-core; do
      mkdir -p /tmp/\$p/DEBIAN /tmp/\$p/usr/share/doc/\$p; echo $2 >/tmp/\$p/usr/share/doc/\$p/x
      printf 'Package: %s\nVersion: $2\nArchitecture: amd64\nMaintainer: test\nDescription: test\n' \$p >/tmp/\$p/DEBIAN/control
      dpkg-deb --root-owner-group -b /tmp/\$p /w/\${p}_$2_amd64.deb >/dev/null
      printf 'Name: %s\nVersion: $2\nRelease: 1\nSummary: test\nLicense: none\nAutoReqProv: no\n%%description\ntest\n%%files\n' \$p >/tmp/\$p.spec
      rpmbuild -bb --quiet --target x86_64 --define '_topdir /tmp/rb' --define '_dbpath /tmp/db' /tmp/\$p.spec >/dev/null 2>&1
      cp /tmp/rb/RPMS/x86_64/\$p-$2-1.x86_64.rpm /w/
    done"
  "$SCRIPTS/repos.sh" sign-rpms "$1" >/dev/null || exit 1
  "$ROOT/scripts/checksums.sh" write "$1" SHA256SUMS-linux && "$ROOT/scripts/sign-sums.sh" "$1/SHA256SUMS-linux" >/dev/null || exit 1
}

if part repos; then
  make_release "$W/r0" 0.9.0; make_release "$W/r1" 0.9.1
  repos() { "$SCRIPTS/repos.sh" "$@"; }
  # try <description> <pattern> <what to change>: a copy of the genuine release ($a) and state ($p) is changed; the update
  # must be refused and leave the changed state as it is.
  try() {
    local d="$1" pat="$2" a="$W/a" p="$W/p"
    rm -rf "$a" "$p"; cp -r "$W/r1" "$a"; cp -r "$W/pages" "$p"
    eval "$3" || { echo "  FAIL  $d: the test could not prepare it"; fail=1; return; }
    tree "$p" >"$W/before"
    refused "$d" "$pat" repos update "$V" --assets "$a" --pages "$p"
    tree "$p" | cmp -s "$W/before" - || { echo "  FAIL  $d: the refused update changed the state"; fail=1; }
  }
  mkdir "$W/pages"
  ok "a genuine release starts the repositories" repos update v0.9.0 --assets "$W/r0" --pages "$W/pages"
  ok "verify accepts the state and the release, without the private key" env -u PARTNERIT_GPG_PRIVATE_KEY "$SCRIPTS/repos.sh" verify --pages "$W/pages" --assets "$W/r0"
  cp -r "$W/pages" "$W/pages1"
  ok "the next genuine release is added to that state" repos update "$V" --assets "$W/r1" --pages "$W/pages1"
  ok "a rerun of the same release passes" repos update "$V" --assets "$W/r1" --pages "$W/pages1"
  ok "the index lists both versions and partnerit-release" test "$(grep -c '^Package: ' "$W/pages1/apt-index/Packages")" = 5

  # shellcheck disable=SC2034 # used in the text try() runs
  D=partnerit-core_0.9.1_amd64.deb
  try "a changed .deb" "is not the file of the release" 'echo x >>"$a/$D"'
  try "a .deb without a checksum file" "is in no signed checksum file" 'rm "$a"/SHA256SUMS-linux*'
  try "a .deb whose checksum file has no signature" "is in no signed checksum file" 'rm "$a/SHA256SUMS-linux.asc"'
  try "a .deb the signed checksum file does not name" "is in no signed checksum file" 'cp "$a/$D" "$a/partnerit-extra_0.9.1_amd64.deb"'
  try "a .deb named only in the list of a system that makes none" "is in no signed checksum file" 'cp "$a/$D" "$a/partnerit-core_9.0.0_amd64.deb"; (cd "$a" && sha256sum partnerit-core_9.0.0_amd64.deb >SHA256SUMS-windows); "$ROOT/scripts/sign-sums.sh" "$a/SHA256SUMS-windows" >/dev/null'
  try "a checksum file changed after its signature" "not a valid one of the project key" 'echo x >>"$a/$D" && "$ROOT/scripts/checksums.sh" write "$a" SHA256SUMS-linux'
  try "a checksum file signed with another key" "not a valid one of the project key" 'echo x >>"$a/$D" && "$ROOT/scripts/checksums.sh" write "$a" SHA256SUMS-linux && sign_other "$a/SHA256SUMS-linux"'
  try "an rpm that is not signed" "is not signed with the project key" 'in_image "$a" partnerit-repos-tools:local "rpmsign --delsign *.rpm >/dev/null"'

  try "a state whose APT index has an added package" "not the file its signed InRelease names" 'printf "Package: x\nVersion: 1\nFilename: v0.9.0/x.deb\nSHA256: %064d\n\n" 0 >>"$p/apt-index/Packages"'
  try "a state without InRelease" "InRelease of the earlier state has no valid signature" 'rm "$p/apt-index/InRelease"'
  try "a state whose InRelease was changed" "InRelease of the earlier state has no valid signature" 'sed -i "s/^Suite: .*/Suite: x/" "$p/apt-index/InRelease"'
  try "a state signed with another key" "InRelease of the earlier state has no valid signature" 'gpg --homedir "$W/gnupg-other" --batch --yes --quiet --clearsign -o "$p/apt-index/InRelease" "$p/apt-index/Release"'
  try "a checksum written outside the signed text of InRelease" "not the file its signed InRelease names" '
    echo >>"$p/apt-index/Packages"; s="$(sha256sum "$p/apt-index/Packages" | cut -c1-64)"
    { printf "SHA256:\n %s 1 Packages\n" "$s"; cat "$p/apt-index/InRelease"; printf "SHA256:\n %s 1 Packages\n" "$s"; } >"$W/ir" && mv "$W/ir" "$p/apt-index/InRelease"'
  try "a changed partnerit-release .deb that was kept" "not the file its signed index names" 'echo x >>"$(ls "$p"/apt-index/partnerit-release_*.deb)"'
  try "an added .deb next to the index" "not the file its signed index names" 'cp "$a/$D" "$p/apt-index/"'
  try "a kept partnerit-release rpm that is not signed" "is not signed with the project key" 'in_image "$p/rpm/noarch" partnerit-repos-tools:local "rpmsign --delsign *.rpm >/dev/null"'
  try "a kept unsigned rpm whose name reads like a result" "unexpected file" 'f="$(ls "$p"/rpm/noarch/*.rpm)"; cp "$f" "$p/rpm/noarch/x digests signatures OK.rpm"'
  try "a hidden rpm next to the kept one" "unexpected file" 'cp "$(ls "$p"/rpm/noarch/*.rpm)" "$p/rpm/noarch/.x.rpm"'
  try "an rpm in a folder next to the kept one" "unexpected file" 'mkdir "$p/rpm/noarch/sub"; cp "$(ls "$p"/rpm/noarch/*.rpm)" "$p/rpm/noarch/sub/"'
  try "a kept folder that is a symbolic link" "holds a symbolic link" 'mv "$p/rpm/noarch" "$p/other"; ln -s ../other "$p/rpm/noarch"'
  try "a changed repomd.xml" "repomd.xml of the earlier state has no valid signature" 'echo >>"$p/rpm/x86_64/repodata/repomd.xml"'
  try "a repomd.xml without its signature" "repomd.xml of the earlier state has no valid signature" 'rm "$p/rpm/x86_64/repodata/repomd.xml.asc"'
  try "a changed list of the DNF index" "not the file its signed repomd.xml names" 'echo x >>"$(ls "$p"/rpm/x86_64/repodata/*primary.xml.gz)"'
  try "a changed last list of the DNF index" "not the file its signed repomd.xml names" 'echo x >>"$p/rpm/x86_64/$(grep -o "repodata/[^\"]*" "$p/rpm/x86_64/repodata/repomd.xml" | tail -1)"'
fi

if part arch; then
  mkdir -p "$W/repo" "$W/pk0" "$W/pk1"
  arch() { "$SCRIPTS/arch.sh" "$@"; }
  ok "the key works in the image" arch check-key
  for n in 0 1; do
    in_image "$W/pk$n" partnerit-arch-tools:local "
      printf 'pkgname = partnerit\npkgver = 0.9.$n-1\npkgdesc = test\nsize = 1\narch = x86_64\n' >/tmp/.PKGINFO
      bsdtar -C /tmp --zstd -cf /w/partnerit-0.9.$n-1-x86_64.pkg.tar.zst .PKGINFO"
    arch sign "$W/pk$n" >/dev/null || fail=1
  done
  ok "genuine packages start the pacman repository" arch update v0.9.0 --assets "$W/pk0" --repo "$W/repo"
  ok "verify accepts its databases, without the private key" env -u PARTNERIT_GPG_PRIVATE_KEY "$SCRIPTS/arch.sh" verify --repo "$W/repo"
  tryarch() { # <description> <pattern> <what to change in $r>
    local r="$W/r"; rm -rf "$r"; cp -r "$W/repo" "$r"; eval "$3"
    tree "$r" >"$W/before"
    refused "$1" "$2" arch update "$V" --assets "$W/pk1" --repo "$r"
    tree "$r" | cmp -s "$W/before" - || { echo "  FAIL  $1: the refused update changed the state"; fail=1; }
  }
  tryarch "a changed database" "the signature is not valid" 'echo x >>"$r/x86_64/partnerit.db"'
  tryarch "a database without its signature" "has no signature" 'rm "$r/x86_64/partnerit.db.sig"'
  tryarch "a changed list of files" "the signature is not valid" 'echo x >>"$r/x86_64/partnerit.files"'
  tryarch "a database signed with another key" "signature is not valid\|other than the project key" 'gpg --homedir "$W/gnupg-other" --batch --yes --quiet --detach-sign -o "$r/x86_64/partnerit.db.sig" "$r/x86_64/partnerit.db"'

  # repos.yml when an upload to the rolling release stops in the middle. gh-pages has no copy of the databases at first.
  pacman_run() {
    checkout
    git clone --quiet --branch gh-pages "$W/pages.git" "$W/run/pages" && steps workflows/repos.yml update '[Pp]acman'
  }
  published() { # the rolling release holds a signed database that names the new package, and the package
    rm -rf "$W/rolling"; mkdir "$W/rolling"; cp -r "$W/gh/arch-x86_64" "$W/rolling/x86_64"
    arch verify --repo "$W/rolling" && test -f "$W/rolling/x86_64/partnerit.db" -a -f "$W/rolling/x86_64/partnerit-0.9.1-1-x86_64.pkg.tar.zst.sig" &&
      in_image "$W/rolling/x86_64" partnerit-arch-tools:local "bsdtar -tf partnerit.db | grep -q '^partnerit-0.9.1-1/'"
  }
  mkdir "$W/gh/$V"; cp "$W"/pk1/* "$W/gh/$V/"
  for broken in partnerit.files.sig partnerit.db partnerit.db.sig; do
    rm -rf "$W/gh/arch-x86_64" "$W/pages.git" "$W/seed"; cp -r "$W/repo/x86_64" "$W/gh/arch-x86_64"
    git init --quiet --bare "$W/pages.git"; git init --quiet --initial-branch gh-pages "$W/seed"
    git -C "$W/seed" -c user.name=test -c user.email=test@invalid -c commit.gpgsign=false commit --quiet --allow-empty -m seed
    git -C "$W/seed" push --quiet "$W/pages.git" gh-pages
    GH_FAIL="$broken" refused "the upload stops at $broken" "HTTP 502" pacman_run
    ok "running the job again after that passes" pacman_run
    ok "and the rolling release is whole" published
  done

  ok "the next genuine release is added to the genuine database" arch update "$V" --assets "$W/pk1" --repo "$W/repo"
fi

if part aur; then
  # The release and the tag's LICENSE as files: curl reads file:// URLs.
  mkdir -p "$W/rel/$V" "$W/raw/$V"; cp "$ROOT/LICENSE" "$W/raw/$V/LICENSE"
  for p in partnerit partnerit-core; do
    for a in amd64 arm64; do echo "$p $a" >"$W/rel/$V/${p}_0.9.1_$a.deb"; done
  done
  sums() { ( cd "$W/rel/$V" && sha256sum -- *_amd64.deb >SHA256SUMS-linux && sha256sum -- *_arm64.deb >SHA256SUMS-linux-arm64 ); }
  sums; "$ROOT/scripts/sign-sums.sh" "$W/rel/$V/SHA256SUMS-linux" "$W/rel/$V/SHA256SUMS-linux-arm64" >/dev/null || fail=1
  cp -r "$W/rel" "$W/rel-genuine"
  aur() { env PARTNERIT_RELEASES_URL="file://$W/rel" PARTNERIT_RAW_URL="file://$W/raw" "$SCRIPTS/aur.sh" prepare "$V" --out "$W/aur" "$@"; }
  tryaur() { rm -rf "$W/rel" "$W/aur"; cp -r "$W/rel-genuine" "$W/rel"; ( cd "$W/rel/$V" && eval "$3" ); refused "$1" "$2" aur; }
  ok "the recipes of a genuine release are written" aur
  ok "they carry the signed checksum" grep -q "sha256sums_aarch64=('$(sha256sum "$W/rel/$V/partnerit-core_0.9.1_arm64.deb" | cut -c1-64)')" "$W/aur/partnerit-core-bin/PKGBUILD"
  tryaur "a changed .deb" "is not the file of the release" 'echo x >>partnerit_0.9.1_amd64.deb'
  tryaur "a changed arm64 .deb" "is not the file of the release" 'echo x >>partnerit-core_0.9.1_arm64.deb'
  tryaur "a changed .deb with a rewritten checksum file" "not a valid one of the project key" 'echo x >>partnerit_0.9.1_amd64.deb; sums'
  tryaur "a checksum file signed with another key" "not a valid one of the project key" 'sign_other SHA256SUMS-linux'
  tryaur "a release without signatures" "has no signature for SHA256SUMS-linux" 'rm ./*.asc'
  tryaur "a .deb the list does not name" "does not list" 'sed -i /partnerit_/d SHA256SUMS-linux; "$ROOT/scripts/sign-sums.sh" "$PWD/SHA256SUMS-linux"'
  rm -rf "$W/rel" "$W/aur"; cp -r "$W/rel-genuine" "$W/rel"; mkdir "$W/cache"; echo x >"$W/cache/partnerit_0.9.1_amd64.deb"
  refused "a changed copy in the cache" "is not the file of the release" aur --cache "$W/cache"
fi

if part sums; then
  sign() { "$SCRIPTS/sign-sums.sh" "$@"; }
  mkdir "$W/made" "$W/release"
  for x in linux windows; do echo "$(printf '%064d' 1)  $x.file" >"$W/made/SHA256SUMS-$x"; done
  cp "$W"/made/* "$W/release/"
  ok "lists that are the release's are signed" sign --same-as "$W/release" "$W"/made/SHA256SUMS-linux "$W"/made/SHA256SUMS-windows
  ok "each has its signature" test -s "$W/made/SHA256SUMS-linux.asc" -a -s "$W/made/SHA256SUMS-windows.asc"
  rm "$W"/made/*.asc
  echo "$(printf '%064d' 2)  windows.file" >"$W/release/SHA256SUMS-windows"
  refused "a list that differs on the release" "is not the file that was made here" sign --same-as "$W/release" "$W"/made/SHA256SUMS-linux "$W"/made/SHA256SUMS-windows
  rm "$W/release/SHA256SUMS-windows"
  refused "a list the release does not have" "nothing is signed" sign --same-as "$W/release" "$W"/made/SHA256SUMS-linux "$W"/made/SHA256SUMS-windows
  ok "nothing was signed in either case" bash -c "! ls $W/made/*.asc 2>/dev/null"
  : >"$W/made/SHA256SUMS-macos"
  refused "an empty list" "there is nothing to sign" sign "$W/made/SHA256SUMS-macos"

  # The publish jobs of release.yml: a list is handed on only when it is on the release.
  mkdir -p "$W/gh/$V"
  no_list() { ! grep -q '^sums<<' "$W/output"; }
  publish_system() { checkout; mkdir "$W/run/files"; echo x >"$W/run/files/$OS.file"; steps actions/publish-system/action.yml - '^Attach'; }
  publish_arch() {
    checkout; mkdir "$W/run/assets"; echo x >"$W/run/assets/p.pkg.tar.zst"; echo x >"$W/run/assets/p.pkg.tar.zst.sig"
    SUMS="$ARM" steps workflows/release.yml arch-aarch64 '^Upload and add'
  }
  publish_image() { checkout; rm -rf "$W/rt"; mkdir "$W/rt"; RUNNER_TEMP="$W/rt" steps workflows/release.yml image-publish '^(Compose file|Attach)'; }
  export EVENT=test ARM OS=windows; ARM="$(printf '%064d' 3)  arm.file"
  for x in "publish_system SHA256SUMS-windows" "publish_arch SHA256SUMS-linux-arm64" "publish_image SHA256SUMS-server"; do
    f="${x#* }"; x="${x% *}"
    ok "$x uploads its files" "$x"
    ok "and hands on the list of the release" test "$(sed '1d;$d' "$W/output")" = "$(cat "$W/gh/$V/$f")"
    GH_FAIL="$f" refused "$x fails to upload" "HTTP 502" "$x"
    ok "and hands on no list" no_list
  done

  # "sign checksums" after a failure: the lists of the jobs that finished are signed.
  collect_sign() { # <result of arch-aarch64>
    checkout
    export LINUX LINUX_ARM64="$ARM" WINDOWS="" MACOS="" SERVER="" ARCH_AARCH64="$1"
    LINUX="$(cat "$W/gh/$V/SHA256SUMS-linux")"
    steps workflows/release.yml sign-checksums '^(Collect|Sign|Upload the signatures)'
  }
  signed() { [ "$(cd "$W/gh/$V" && echo *.asc)" = "$1" ]; }
  OS=linux; ok "publish linux finishes" publish_system
  echo "$ARM" >"$W/gh/$V/SHA256SUMS-linux-arm64"
  ok "arch-aarch64 failed before its upload: the signing passes" collect_sign failure
  ok "both Linux lists are signed" signed "SHA256SUMS-linux-arm64.asc SHA256SUMS-linux.asc"
  for x in gone stored; do
    late=""; [ "$x" = gone ] || late=1
    rm -f "$W/gh/$V"/*.asc
    GH_LATE="$late" GH_FAIL=SHA256SUMS-linux-arm64 refused "arch-aarch64 fails, its list is $x" "HTTP 502" publish_arch
    ok "the signing passes" collect_sign failure
    ok "only that list is left out" signed "SHA256SUMS-linux.asc"
  done
  rm -f "$W/gh/$V"/*.asc
  refused "another list on the release although arch-aarch64 finished" "is not the file that was made here" collect_sign success
  ok "nothing was signed" signed "*.asc"
fi

if part image; then
  if ! command -v skopeo >/dev/null; then
    # The version of the runner ubuntu-24.04. This image names an auth file of its own; the runner's skopeo reads the one
    # docker login writes.
    printf '#!/bin/bash\nexec docker run --rm -i --network host --user "$(id -u):$(id -g)" -e HOME=%q -e REGISTRY_AUTH_FILE= -v %q:%q quay.io/skopeo/stable:v1.13.3 "$@"\n' "$W/home" "$W" "$W" >"$W/bin/skopeo"
    chmod +x "$W/bin/skopeo"; PATH="$W/bin:$PATH"
  fi
  mkdir -p "$W/home/.docker" "$W/ctx" "$W/auth"
  printf 'FROM scratch\nCOPY f /f\n' >"$W/ctx/Dockerfile"
  B="partnerit-signing-$$"
  docker buildx create --name "$B" --driver docker-container >/dev/null || fail=1
  for n in one two; do echo "$n" >"$W/ctx/f"; docker buildx build --builder "$B" --quiet --provenance=false --output "type=oci,dest=$W/$n.tar" "$W/ctx" >/dev/null 2>&1 || fail=1; done
  docker buildx rm "$B" >/dev/null 2>&1
  # A registry that asks for a login, as ghcr.io does (user test, password test); it wants the password hashed with bcrypt.
  perl -e 'print "test:", crypt("test", q($2b$05$abcdefghijklmnopqrstuu)), "\n"' >"$W/auth/htpasswd"
  python3 -I -c 'import base64,json,sys; json.dump({"auths":{sys.argv[1]:{"auth":base64.b64encode(b"test:test").decode()}}},open(sys.argv[2],"w"))' "127.0.0.1:5079" "$W/home/.docker/config.json"
  REGISTRY="partnerit-signing-registry-$$"
  docker run -d --name "$REGISTRY" -p 127.0.0.1:5079:5000 -v "$W/auth:/auth:ro" -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=test -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd registry:2 >/dev/null || fail=1
  sleep 2
  export PARTNERIT_SKOPEO_OPTIONS=--dest-tls-verify=false
  image() { HOME="$W/home" "$ROOT/scripts/oci-image.sh" "$@"; }
  one="$(image digest "$W/one.tar")"
  ok "the digest of an archive is that of its manifest" test "$one" = "$(tar -xOf "$W/one.tar" index.json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["manifests"][0]["digest"])')"
  ok "an image is pushed by its digest" image push "$W/one.tar" "127.0.0.1:5079/t/x@$one"
  ok "the registry has it under that digest" curl -fsS -u test:test -H 'Accept: application/vnd.oci.image.manifest.v1+json' -o /dev/null "http://127.0.0.1:5079/v2/t/x/manifests/$one"
  refused "another image than the one that was built" "it is not pushed" image push "$W/two.tar" "127.0.0.1:5079/t/x@$one"
  echo broken >"$W/three.tar"
  refused "a broken archive" "is not a readable OCI archive" image push "$W/three.tar" "127.0.0.1:5079/t/x@$one"
fi

[ "$fail" = 0 ] && echo "ALL PASS" || { echo "FAILED"; exit 1; }
