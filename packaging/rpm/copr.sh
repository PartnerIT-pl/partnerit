#!/usr/bin/env bash
# Sends the source package of a PartnerIT version to Fedora COPR, which builds the packages for Fedora.
#
# Usage: packaging/rpm/copr.sh X.Y.Z <folder that scripts/srpm.sh made>
#
# Before the first run, once, in the browser:
#   1. Sign in at https://copr.fedorainfracloud.org with the Fedora account.
#   2. Open https://copr.fedorainfracloud.org/api/ and save the text it shows as ~/.config/copr (chmod 600). It is an API
#      token and expires after some months: do not paste it into a chat. COPR_CONFIG with the same text does instead of the file.
# Then this script creates the project "partnerit" when the account has none, sends the src.rpm and waits for the builds.
# People install with: sudo dnf copr enable <account>/partnerit && sudo dnf install partnerit partnerit-core
set -euo pipefail

v="${1:?usage: copr.sh X.Y.Z <folder>}"; v="${v#v}"
dir="$(cd "${2:?usage: copr.sh X.Y.Z <folder>}" && pwd)"
srpm="partnerit-$v-1.src.rpm"
[ -s "$dir/$srpm" ] || { echo "No $dir/$srpm. Make it first in the repository: scripts/srpm.sh v$v --out $dir" >&2; exit 1; }
( cd "$dir" && grep " $srpm\$" SHA256SUMS | sha256sum -c - )
[ -n "${COPR_CONFIG:-}" ] || [ -s ~/.config/copr ] || { echo "No ~/.config/copr: see the steps at the top of this file." >&2; exit 1; }
export COPR_CONFIG="${COPR_CONFIG:-$(cat ~/.config/copr)}"
# The Fedora releases to build for: 45 is the one the packages were tried on.
chroots=(fedora-43-x86_64 fedora-43-aarch64 fedora-44-x86_64 fedora-44-aarch64 fedora-45-x86_64 fedora-45-aarch64)

docker run --rm -i --name partnerit-copr -e COPR_CONFIG -v "$dir:/in:ro" -e SRPM="$srpm" -e CHROOTS="${chroots[*]}" fedora:latest bash -euo pipefail <<'IN'
# One line of each setting, the last one: a text pasted twice has them twice, and copr-cli refuses that.
{ echo "[copr-cli]"; awk -F= '{ k = $1; gsub(/[ \t\r]/, "", k) } k ~ /^(login|username|token|copr_url)$/ { sub(/\r$/, ""); v[k] = $0 } END { for (k in v) print v[k] }' <<<"$COPR_CONFIG"; } >/dev/shm/copr
unset COPR_CONFIG
dnf -q -y install copr-cli >/dev/null 2>&1 </dev/null
copr() { copr-cli --config /dev/shm/copr "$@" </dev/null; }
account="$(copr whoami)"
echo "COPR account: $account"
projects="$(copr list "$account")"
if ! grep -qx 'Name: partnerit' <<<"$projects"; then
  args=()
  for c in $CHROOTS; do args+=(--chroot "$c"); done
  copr create partnerit "${args[@]}" --enable-net off --follow-fedora-branching on \
    --description "PartnerIT: terminals, remote desktops and a knowledge base for IT administrators and DevOps engineers. Built from source. Licence: AGPL-3.0-only (the libraries inside have their own free licences, listed in the packages). https://github.com/PartnerIT-pl/partnerit" \
    --instructions "sudo dnf copr enable $account/partnerit && sudo dnf install partnerit partnerit-core"
fi
copr build partnerit "/in/$SRPM"
IN
