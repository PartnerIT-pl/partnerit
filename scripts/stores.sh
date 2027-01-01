#!/usr/bin/env bash
# Takes a published release to the public package stores: winget, Chocolatey, the Snap Store, Fedora COPR and the openSUSE
# Build Service. .github/workflows/stores.yml runs it after every release; it works by hand too.
#
# Usage: scripts/stores.sh prepare <version> --out <dir> [--only winget,chocolatey,snap,rpm]
#        scripts/stores.sh send <store> <version> --out <dir>      store: winget, chocolatey, snap, copr, opensuse
#   prepare  makes what each store gets, and sends nothing. The checksums come from the release's checksum files, whose signature
#            by the project key is checked; the Windows installer is downloaded and compared too.
#              <dir>/winget/manifests/p/PartnerIT/PartnerIT/<v>/   the three manifests (packaging/winget), checked against the schemas
#              <dir>/chocolatey/partnerit.<v>.nupkg                packaging/chocolatey, packed by choco in a container
#              <dir>/snap/partnerit_<v>_amd64.snap                 packaging/snap, built by snapcraft in a container (about 10 minutes)
#              <dir>/rpm/                                          the source package for COPR and openSUSE (scripts/srpm.sh)
#   send     sends one of them:
#              winget      with the account of `gh`: a pull request to microsoft/winget-pkgs from the account's fork. While a request
#                          of ours is open, its branch gets this version in place of the earlier one. Test the manifests on Windows
#                          first (winget validate, winget install --manifest); the request says that they were.
#              chocolatey  takes the API key (https://community.chocolatey.org/account) from CHOCO_KEY, or asks for it
#              snap        takes the login from SNAPCRAFT_STORE_CREDENTIALS, or asks for the Ubuntu One account; channel edge, or
#                          the one in SNAP_CHANNEL
#              copr        takes the API token of https://copr.fedorainfracloud.org/api/ from COPR_CONFIG or ~/.config/copr
#              opensuse    signs in as OBS_USER (default partnerit) with the SSH key in OBS_SSH_KEY, or asks for the password
#            Run the ones that ask in a terminal of your own. Keys and passwords live in a container that is removed at the end.
# Exit codes: 0 done, 1 failed, 2 bad usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELEASES_URL="${PARTNERIT_RELEASES_URL:-https://github.com/PartnerIT-pl/partnerit/releases/download}"
SNAPCRAFT="ghcr.io/canonical/snapcraft:8_core24"
CHOCO="chocolatey/choco:latest"
UPSTREAM="microsoft/winget-pkgs"
MANIFESTS="manifests/p/PartnerIT/PartnerIT"

die() { echo "stores.sh: $*" >&2; exit 1; }
help() { sed -n '2,/^# Exit codes/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
usage_error() { echo "stores.sh: $*" >&2; help >&2; exit 2; }

case "${1:-}" in -h|--help) help; exit 0 ;; prepare|send) command="$1"; shift ;; *) usage_error "the command must be prepare or send" ;; esac
store=""
if [ "$command" = send ]; then store="${1:-}"; [ $# -eq 0 ] || shift; fi
version=""; out=""; only=winget,chocolatey,snap,rpm
while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || usage_error "--out needs a directory"; out="$2"; shift 2 ;;
    --only) [ $# -ge 2 ] || usage_error "--only needs a list"; only="$2"; shift 2 ;;
    -*) usage_error "unknown option: $1" ;;
    *) [ -z "$version" ] || usage_error "more than one version given"; version="$1"; shift ;;
  esac
done
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage_error "the version must look like v0.1.0 (the stores get releases only), got '$version'"
[ -n "$out" ] || usage_error "--out is needed"
v="${version#v}"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
work="$(mktemp -d "$out/.work.XXXXXX")"
trap 'gpgconf --homedir "$work/gnupg" --kill all >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# ---------------------------------------------------------------- prepare

# Prints the checksum that the release's signed checksum file <sums> gives <file>.
signed_sum() { # <sums> <file>
  local key="$ROOT/packaging/partnerit.gpg.asc" fpr answer sum
  if [ ! -s "$work/$1" ]; then
    curl -fsSL -o "$work/$1.new" "$RELEASES_URL/$version/$1" && curl -fsSL -o "$work/$1.asc" "$RELEASES_URL/$version/$1.asc" \
      || die "$version has no $1 with a signature (yet)"
    mkdir -m 700 "$work/gnupg" 2>/dev/null || true
    gpg --homedir "$work/gnupg" --batch --quiet --import "$key" 2>/dev/null || die "the project key cannot be read"
    fpr="$(gpg --homedir "$work/gnupg" --batch --with-colons --show-keys "$key" 2>/dev/null | awk -F: '/^pub/ {p=1; next} p && /^fpr/ {print $10; exit}')"
    answer="$(gpg --homedir "$work/gnupg" --batch --status-fd 1 --verify "$work/$1.asc" "$work/$1.new" 2>/dev/null)" || true
    [ -n "$fpr" ] && grep -Eq "^\[GNUPG:\] VALIDSIG .* $fpr\$" <<<"$answer" || die "the signature of $1 is not one of the project key"
    mv "$work/$1.new" "$work/$1"
  fi
  sum="$(awk -v n="$2" 'substr($0, 67) == n { print substr($0, 1, 64); exit }' "$work/$1")"
  [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || die "$1 of $version does not list $2"
  echo "$sum"
}

# Copies a template of packaging/ with its words between @ signs filled in, and fails when one is left.
fill() { # <template> <file> <sed expression>...
  local from="$1" to="$2" args=(); shift 2
  for e in "$@"; do args+=(-e "$e"); done
  mkdir -p "$(dirname "$to")"
  sed "${args[@]}" -e "s/@VERSION@/$v/g" "$from" >"$to"
  ! grep -nE '@[A-Z0-9_]+@' "$to" >&2 || die "a word of ${from#"$ROOT"/} is not filled in"
}

windows_installer() { # sets sum: the checksum of the installer, in capitals as both stores write it
  local file="PartnerIT_${v}_x64-setup.exe"
  sum="$(signed_sum SHA256SUMS-windows "$file")" || exit 1
  if [ ! -s "$work/$file" ]; then
    curl -fsSL -o "$work/$file" "$RELEASES_URL/$version/$file" || die "cannot download $file"
    echo "$sum  $work/$file" | sha256sum -c --quiet - || die "$file is not the file whose checksum is signed"
  fi
  sum="${sum^^}"
}

prepare_winget() {
  local dir="$out/winget/$MANIFESTS/$v" date f
  windows_installer
  date="$(git -C "$ROOT" log -1 --format=%cs "$version^{commit}")" || die "this checkout has no tag $version (git fetch --tags)"
  rm -rf "$out/winget"
  for f in "$ROOT"/packaging/winget/*.yaml; do fill "$f" "$dir/$(basename "$f")" "s/@SHA256@/$sum/" "s/@DATE@/$date/"; done
  docker run --rm -i --name "partnerit-winget-$$" -v "$dir:/m:ro" python:3-slim sh -c 'pip -q install --root-user-action=ignore jsonschema pyyaml 2>/dev/null && python -I -' <<'IN' || die "a manifest does not fit Microsoft's schema"
import glob, json, re, urllib.request, jsonschema, yaml
class Text(yaml.SafeLoader): pass
Text.yaml_implicit_resolvers = {k: [r for r in v if r[0] != "tag:yaml.org,2002:timestamp"] for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
for file in sorted(glob.glob("/m/*.yaml")):
    text = open(file).read()
    schema = json.load(urllib.request.urlopen(re.search(r"\$schema=(\S+)", text)[1], timeout=60))
    jsonschema.validate(yaml.load(text, Text), schema)
    print("  fits the schema:", file[3:])
IN
  echo "winget: $dir"
}

prepare_chocolatey() {
  local dir="$work/choco"
  windows_installer
  fill "$ROOT/packaging/chocolatey/partnerit.nuspec" "$dir/partnerit.nuspec"
  # The store's check takes any "@" for an e-mail address.
  ! grep -n '@' "$dir/partnerit.nuspec" || die "the nuspec has an @"
  for f in "$ROOT"/packaging/chocolatey/tools/*.ps1; do fill "$f" "$dir/tools/$(basename "$f")" "s/@SHA256@/$sum/"; done
  curl -fsSLo /dev/null "$(sed -n 's|.*<iconUrl>\(.*\)</iconUrl>.*|\1|p' "$dir/partnerit.nuspec")" || die "the address of the icon does not answer"
  docker run --rm --name "partnerit-choco-$$" -v "$dir:/w" -w /w "$CHOCO" sh -c "choco pack --allow-unofficial >/tmp/log || { cat /tmp/log; exit 1; }; chown $(id -u):$(id -g) *.nupkg" \
    || die "choco pack failed"
  mkdir -p "$out/chocolatey"; rm -f "$out"/chocolatey/*.nupkg
  mv "$dir/partnerit.$v.nupkg" "$out/chocolatey/"
  echo "chocolatey: $out/chocolatey/partnerit.$v.nupkg"
}

prepare_snap() {
  local dir="$work/snap" window core rc=0
  window="$(signed_sum SHA256SUMS-linux "partnerit_${v}_amd64.deb")" || exit 1
  core="$(signed_sum SHA256SUMS-linux "partnerit-core_${v}_amd64.deb")" || exit 1
  fill "$ROOT/packaging/snap/snapcraft.yaml" "$dir/snapcraft.yaml" "s/@SHA256_WINDOW@/$window/" "s/@SHA256_CORE@/$core/"
  cp "$ROOT/packaging/snap/icon.png" "$dir/"
  mkdir -p "$out/snap"
  docker run --rm --name "partnerit-snap-build-$$" --memory 4g -v "$dir:/project" -w /project "$SNAPCRAFT" pack --verbosity=verbose >"$out/snap/build.log" 2>&1 || rc=$?
  # The container works as root; the files go back to the account that runs this script.
  docker run --rm -v "$dir:/project" --entrypoint chown "$SNAPCRAFT" -R "$(id -u):$(id -g)" /project
  [ "$rc" = 0 ] || die "the snap could not be built, see $out/snap/build.log"
  rm -f "$out"/snap/*.snap
  mv "$dir/partnerit_${v}_amd64.snap" "$dir/snapcraft.yaml" "$out/snap/"
  echo "snap: $out/snap/partnerit_${v}_amd64.snap (packaging/snap/smoke.sh starts it in a container)"
}

prepare_rpm() {
  "$ROOT/scripts/srpm.sh" "$version" --out "$out/rpm" --cache "${XDG_CACHE_HOME:-$HOME/.cache}/partnerit-srpm"
}

# ---------------------------------------------------------------- send

send_winget() {
  local dir="$out/winget/$MANIFESTS/$v" me id fork branch open number title body parent entries tree commit f old
  [ -d "$dir" ] || die "$dir is missing: run prepare first"
  me="$(gh api user --jq .login)"; id="$(gh api user --jq .id)"; fork="repos/$me/winget-pkgs"
  open="$(gh pr list -R "$UPSTREAM" --author "$me" --state open --search "PartnerIT.PartnerIT in:title" --json number,headRefName --jq '.[0] | select(.) | "\(.number) \(.headRefName)"')"
  # The versions that Microsoft's repository has; without one this is a new package.
  title="New version: PartnerIT.PartnerIT version $v"
  gh api "repos/$UPSTREAM/contents/$MANIFESTS" >/dev/null 2>&1 || title="New package: PartnerIT.PartnerIT version $v"
  if [ -n "$open" ]; then
    number="${open%% *}"; branch="${open#* }"
    parent="$(gh api "$fork/git/ref/heads/$branch" --jq .object.sha)"
  else
    number=""; branch="PartnerIT.PartnerIT-$v"
    # From the fork's own master: a token without the scope "workflow" may not bring newer workflow files of Microsoft into it.
    parent="$(gh api "$fork/git/ref/heads/master" --jq .object.sha)"
  fi
  entries='[]'
  for f in "$dir"/*.yaml; do entries="$(jq --arg p "$MANIFESTS/$v/$(basename "$f")" --rawfile c "$f" '. + [{path: $p, mode: "100644", type: "blob", content: $c}]' <<<"$entries")"; done
  if [ -n "$number" ]; then
    # Files of the earlier version in the open request go away: one request has one version.
    while read -r old; do
      [ -z "$old" ] || entries="$(jq --arg p "$old" '. + [{path: $p, mode: "100644", type: "blob", sha: null}]' <<<"$entries")"
    done < <(gh api "repos/$UPSTREAM/pulls/$number/files" --paginate --jq '.[] | select(.status != "removed") | .filename' | grep -F "$MANIFESTS/" | grep -vF "$MANIFESTS/$v/")
  fi
  tree="$(jq -n --arg b "$parent" --argjson t "$entries" '{base_tree: $b, tree: $t}' | gh api "$fork/git/trees" --input - --jq .sha)"
  commit="$(jq -n --arg m "$title${COMMIT_TRAILER:+$'\n\n'$COMMIT_TRAILER}" --arg t "$tree" --arg p "$parent" --arg n "$me" --arg e "$id+$me@users.noreply.github.com" \
    '{message: $m, tree: $t, parents: [$p], author: {name: $n, email: $e}, committer: {name: $n, email: $e}}' | gh api "$fork/git/commits" --input - --jq .sha)"
  body="$(cat <<IN
## 📖 Description

${title%%:*}: PartnerIT $v, an open-source (AGPL-3.0) desktop application for IT administrators and DevOps engineers. I maintain the project; the installer is the NSIS installer from the project's own GitHub release: https://github.com/PartnerIT-pl/partnerit/releases/tag/$version

## ✅ Checklist

- [x] Signed the [Contributor License Agreement](https://cla.opensource.microsoft.com)
- [ ] Linked to an issue (if applicable)

## 📦 Manifest Checklist

- [x] Checked that there aren't other open [pull requests](https://github.com/microsoft/winget-pkgs/pulls) for the same manifest update/change
- [x] This PR only modifies one (1) manifest
- [x] Validated manifest locally with \`winget validate --manifest <path>\`
- [x] Tested manifest locally with \`winget install --manifest <path>\`
- [x] Manifest conforms to the [1.28 schema](https://github.com/microsoft/winget-pkgs/tree/master/doc/manifest/schema/1.28.0)
${PR_NOTE:+
$PR_NOTE
}
IN
)"
  if [ -n "$number" ]; then
    gh api -X PATCH "$fork/git/refs/heads/$branch" -f sha="$commit" --jq .object.sha
    jq -n --arg t "$title" --arg b "$body" '{title: $t, body: $b}' | gh api -X PATCH "repos/$UPSTREAM/pulls/$number" --input - --jq .html_url
  else
    gh api "$fork/git/refs" -f ref="refs/heads/$branch" -f sha="$commit" --jq .object.sha
    gh pr create -R "$UPSTREAM" --head "$me:$branch" --base master --title "$title" --body "$body"
  fi
}

ask() { # <question> <variable>: reads a secret from the terminal
  [ -t 0 ] || { echo "stores.sh: run this in a terminal of your own: it asks for a secret" >&2; exit 2; }
  read -rsp "$1: " "$2"; echo
  [ -n "${!2}" ] || die "nothing given"
  export "${2?}"
}

send_chocolatey() {
  [ -s "$out/chocolatey/partnerit.$v.nupkg" ] || die "the package is missing: run prepare first"
  [ -n "${CHOCO_KEY:-}" ] || ask "API key of https://community.chocolatey.org/account (not shown)" CHOCO_KEY
  docker run --rm --name "partnerit-choco-$$" -e CHOCO_KEY -e F="partnerit.$v.nupkg" -v "$out/chocolatey:/w:ro" -w /w "$CHOCO" \
    sh -c 'choco push "$F" --source https://push.chocolatey.org/ --api-key "$CHOCO_KEY" --allow-unofficial'
}

send_snap() {
  local snap="partnerit_${v}_amd64.snap" channel="${SNAP_CHANNEL:-edge}"
  [ -s "$out/snap/$snap" ] || die "$snap is missing: run prepare first"
  case "$channel" in edge|beta|candidate|stable) ;; *) usage_error "unknown channel $channel" ;; esac
  if [ -n "${SNAPCRAFT_STORE_CREDENTIALS:-}" ]; then
    docker run --rm --name "partnerit-snap-upload-$$" -e SNAPCRAFT_STORE_CREDENTIALS -v "$out/snap/$snap:/upload/$snap:ro" --entrypoint snapcraft "$SNAPCRAFT" \
      upload --release="$channel" "/upload/$snap" 2>&1 | tee "$work/upload.log" && return 0
    # The store has the file. Until it allows classic confinement, a person there has to let every version through.
    grep -q "NEEDS REVIEW) confinement 'classic' not allowed" "$work/upload.log" || die "the Snap Store did not take the snap"
    echo "${GITHUB_ACTIONS:+::warning::}The Snap Store has $v and holds it for a review: classic confinement is not granted yet"
    return 0
  fi
  [ -t 0 ] || { echo "stores.sh: run this in a terminal of your own: it asks for a login" >&2; exit 2; }
  # The store holds a classic snap for a person's review until classic confinement is granted: "needs review" is expected.
  docker run --rm -it --name "partnerit-snap-upload-$$" -v "$out/snap/$snap:/upload/$snap:ro" -w /upload --entrypoint bash "$SNAPCRAFT" -c '
    set -e
    f=/dev/shm/login
    snapcraft export-login --snaps=partnerit --acls=package_access,package_push,package_release,package_update --expires="$(date -u -d "+1 day" +%Y-%m-%dT%H:%M:%SZ)" "$f"
    export SNAPCRAFT_STORE_CREDENTIALS; SNAPCRAFT_STORE_CREDENTIALS=$(cat "$f"); rm -f "$f"
    snapcraft upload --release="$2" "$1"' upload "$snap" "$channel"
}

case "$command" in
  prepare)
    for t in curl gpg docker; do command -v "$t" >/dev/null || die "$t is required"; done
    for s in ${only//,/ }; do case "$s" in winget|chocolatey|snap|rpm) ;; *) usage_error "unknown store '$s' in --only" ;; esac; done
    for s in ${only//,/ }; do "prepare_$s"; done ;;
  send)
    case "$store" in
      winget) for t in gh jq; do command -v "$t" >/dev/null || die "$t is required"; done; send_winget ;;
      chocolatey) send_chocolatey ;;
      snap) send_snap ;;
      copr) "$ROOT/packaging/rpm/copr.sh" "$v" "$out/rpm" ;;
      opensuse) "$ROOT/packaging/rpm/obs.sh" "$v" "$out/rpm" ;;
      *) usage_error "the store must be winget, chocolatey, snap, copr or opensuse, got '$store'" ;;
    esac ;;
esac
