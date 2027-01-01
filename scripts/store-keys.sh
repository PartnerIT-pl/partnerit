#!/usr/bin/env bash
# Asks for the keys of the package stores and saves them as secrets of the GitHub repository, where the workflow "Stores" reads
# them (.github/workflows/stores.yml).
#
# Usage: scripts/store-keys.sh [winget] [chocolatey] [snap] [copr] [opensuse]      without a name: all of them, one after another
#   Run it in a terminal of your own, signed in with `gh` to an account that may change the repository. What you paste is not shown,
#   not written to a disk and goes to GitHub only. An empty answer leaves a store as it is.
# Exit codes: 0 done, 1 a key was refused, 2 bad usage.
set -euo pipefail

REPO="${PARTNERIT_REPO:-PartnerIT-pl/partnerit}"
SNAPCRAFT="ghcr.io/canonical/snapcraft:8_core24"
failed=0

case "${1:-}" in -h|--help) sed -n '2,/^# Exit codes/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;; esac
[ -t 0 ] || { echo "store-keys.sh: run this in a terminal of your own" >&2; exit 2; }
for t in gh docker ssh-keygen; do command -v "$t" >/dev/null || { echo "store-keys.sh: $t is required" >&2; exit 2; }; done
tmp="$(mktemp -d /dev/shm/store-keys.XXXXXX)"
trap 'stty echo; rm -rf "$tmp"' EXIT

title() { printf '\n== %s ==\n' "$1"; }
save() { # <secret>: the value on the standard input
  gh secret set "$1" --repo "$REPO" && echo "Saved."
}
hidden() { # <question>: sets answer
  read -rsp "$1: " answer; echo
  [ -n "$answer" ] || echo "Left as it is."
}
refused() { echo "$1 Nothing was saved." >&2; failed=1; }

key_winget() {
  title "winget"
  echo "Open https://github.com/settings/tokens/new?scopes=public_repo&description=PartnerIT%20winget"
  echo "Choose how long it is valid, create the token and copy it."
  hidden "Token"; [ -n "$answer" ] || return 0
  GH_TOKEN="$answer" gh api user --jq '"The token belongs to \(.login)."' || { refused "GitHub refused the token."; return 0; }
  printf %s "$answer" | save WINGET_TOKEN
}

key_chocolatey() {
  title "Chocolatey"
  echo "Open https://community.chocolatey.org/account and show the API key."
  hidden "API key"; [ -n "$answer" ] || return 0
  printf %s "$answer" | save CHOCO_API_KEY
}

key_snap() {
  title "Snap Store"
  local yes
  read -rp "Sign in now with the e-mail and the password of the Ubuntu One account? [y/N] " yes
  [[ "$yes" == [yY] ]] || { echo "Left as it is."; return 0; }
  docker run --rm -it --name "partnerit-store-keys-$$" -v "$tmp:/keys" --entrypoint bash "$SNAPCRAFT" -c '
    snapcraft export-login --snaps=partnerit --acls=package_access,package_push,package_release,package_update --expires="$(date -u -d "+1 year" +%Y-%m-%dT%H:%M:%SZ)" /keys/snap &&
    chown "$1" /keys/snap' keys "$(id -u):$(id -g)" && [ -s "$tmp/snap" ] || { echo "The sign-in did not work. Once more:"; key_snap; return 0; }
  save SNAPCRAFT_STORE_CREDENTIALS <"$tmp/snap"
}

key_copr() {
  title "Fedora COPR"
  echo "Sign in at https://copr.fedorainfracloud.org with the Fedora account, open https://copr.fedorainfracloud.org/api/ and copy the whole text that begins with [copr-cli]."
  echo "Paste it here (it is not shown), then press Enter and Ctrl+D."
  stty -echo; answer="$(cat)"; stty echo; echo
  [ -n "$answer" ] || { echo "Left as it is."; return 0; }
  grep -q '^\[copr-cli\]' <<<"$answer" && grep -q '^token *=' <<<"$answer" || { refused "This is not the text of that page."; return 0; }
  printf '%s\n' "$answer" | save COPR_CONFIG
}

key_opensuse() {
  title "openSUSE Build Service"
  local user="${OBS_USER:-partnerit}"
  ssh-keygen -q -t ed25519 -N '' -C "partnerit-stores obs=api.opensuse.org" -f "$tmp/obs"
  echo "A new key was made for this only. Add this line as an SSH public key in the profile of the openSUSE account $user
(https://id.suse.com/if/user/#/settings , Credentials, SSH Public Key):"
  echo; cat "$tmp/obs.pub"; echo
  read -rp "Press Enter when it is added, or type n to leave openSUSE as it is: " answer
  [ -z "$answer" ] || { echo "Left as it is."; return 0; }
  echo "Trying the key..."
  docker run --rm --name "partnerit-store-keys-$$" -v "$tmp:/keys:ro" -e U="$user" opensuse/tumbleweed:latest bash -c '
    zypper -q --non-interactive install --no-recommends osc git-core openssh-common openssh-clients >/dev/null 2>&1
    install -D -m 600 /keys/obs /root/.ssh/obs; mkdir -p /root/.config/osc
    printf "[general]\napiurl = https://api.opensuse.org\n[https://api.opensuse.org]\nuser = %s\nsshkey = /root/.ssh/obs\npass =\n" "$U" >/root/.config/osc/oscrc
    chmod 600 /root/.config/osc/oscrc; osc whois </dev/null >/dev/null' || { refused "openSUSE refused the key."; return 0; }
  save OBS_SSH_KEY <"$tmp/obs"
}

[ $# -gt 0 ] || set -- winget chocolatey snap copr opensuse
for s in "$@"; do
  case "$s" in winget|chocolatey|snap|copr|opensuse) "key_$s" ;; *) echo "store-keys.sh: unknown store '$s'" >&2; exit 2 ;; esac
done
exit "$failed"
