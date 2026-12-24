#!/usr/bin/env bash
# Signs the checksum files of a release with the project key: a detached ASCII-armoured signature <file>.asc next to
# each file (job-s3lf; owner's decision, 2026-12-21). The window verifies SHA256SUMS-<system> with the public key
# compiled into it before it trusts a line of the file (partnerit-app/src-tauri/src/updates/signature.rs); people verify
# by hand with `gpg --verify SHA256SUMS-linux.asc SHA256SUMS-linux`.
#
# Usage: scripts/sign-sums.sh [--same-as <dir>] <file>...
#   Signs every <file> (replacing an older <file>.asc) and checks each new signature with the committed public key.
#   Run it on the final bytes of a checksum file: a file rewritten later (scripts/checksums.sh merge) is signed again.
#   --same-as <dir>  first compares every <file> with the one of the same name in <dir>, and signs none when one is missing
#                    there or differs. The release workflow signs the lists its own jobs made and compares them with what
#                    the release carries, so a signature never covers a list the run did not make.
#
# Environment (the same as scripts/repos.sh and scripts/arch.sh):
#   PARTNERIT_GPG_PRIVATE_KEY      the armored private signing key (a GitHub Actions secret); required
#   PARTNERIT_GPG_PASSPHRASE       its passphrase (empty or unset for a key without one)
#   PARTNERIT_GPG_PUBLIC_KEY_FILE  the public key, default packaging/partnerit.gpg.asc (the private key must belong to it)
# Needs only gpg (no container), so it runs on every runner of the release workflow and on the release machine.
# Exit codes: 0 signed, 1 failed or refused, 2 bad usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PUBKEY_FILE="${PARTNERIT_GPG_PUBLIC_KEY_FILE:-$ROOT/packaging/partnerit.gpg.asc}"

die() { echo "sign-sums.sh: $*" >&2; exit 1; }
[ $# -ge 1 ] || { echo "usage: scripts/sign-sums.sh [--same-as <dir>] <file>..." >&2; exit 2; }
case "$1" in -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;; esac
same_as=""
if [ "$1" = --same-as ]; then
  [ $# -ge 3 ] && [ -d "$2" ] || { echo "usage: scripts/sign-sums.sh [--same-as <dir>] <file>..." >&2; exit 2; }
  same_as="$2"; shift 2
fi
for f in "$@"; do
  [ -f "$f" ] || die "no such file: $f"
  [ -s "$f" ] || die "${f##*/} is empty: there is nothing to sign"
  [ -z "$same_as" ] || [ -f "$same_as/${f##*/}" ] || die "${f##*/} is not in $same_as: nothing is signed"
  [ -z "$same_as" ] || cmp -s "$f" "$same_as/${f##*/}" || die "${f##*/} in $same_as is not the file that was made here: nothing is signed"
done
command -v gpg >/dev/null || die "gpg is missing"

TMP="$(mktemp -d)"
export GNUPGHOME="$TMP/gnupg"
mkdir -m 700 "$GNUPGHOME"
PASSFILE="$TMP/passphrase"
cleanup() {
  gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# Imports the private key into a private keyring and proves that it is the committed key and signs. Sets FPR.
# (The same checks as load_key of scripts/repos.sh.)
[ -f "$PUBKEY_FILE" ] || die "the public key ${PUBKEY_FILE#"$ROOT"/} is missing"
[ -n "${PARTNERIT_GPG_PRIVATE_KEY:-}" ] || die "PARTNERIT_GPG_PRIVATE_KEY is not set: it must hold the armored private signing key (a GitHub Actions secret, or an exported variable on the release machine)"
( umask 077; printf '%s' "${PARTNERIT_GPG_PASSPHRASE:-}" >"$PASSFILE" )
printf '%s\n' "$PARTNERIT_GPG_PRIVATE_KEY" | gpg --batch --quiet --import 2>/dev/null || die "PARTNERIT_GPG_PRIVATE_KEY is not a valid armored private key"
FPR="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^sec/ {s=1; next} s && /^fpr/ {print $10; exit}')"
[ -n "$FPR" ] || die "no private key found in PARTNERIT_GPG_PRIVATE_KEY"
fp_pub="$(gpg --batch --with-colons --show-keys "$PUBKEY_FILE" 2>/dev/null | awk -F: '/^pub/ {p=1; next} p && /^fpr/ {print $10; exit}')"
[ -n "$fp_pub" ] || die "${PUBKEY_FILE#"$ROOT"/} is not a public key"
[ "$fp_pub" = "$FPR" ] || die "the private key ($FPR) is not the key committed in ${PUBKEY_FILE#"$ROOT"/} ($fp_pub)"

for f in "$@"; do
  rm -f "$f.asc"
  # Binary-document signature (the window accepts no text signature), SHA-512.
  gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$PASSFILE" -u "$FPR" --digest-algo SHA512 \
    --armor --detach-sign -o "$f.asc" "$f" || die "${f##*/}: signing failed (is PARTNERIT_GPG_PASSPHRASE right, has the key expired?)"
  # The signature must be the project key's: VALIDSIG names the primary key's fingerprint last.
  out="$(gpg --batch --status-fd 1 --verify "$f.asc" "$f" 2>/dev/null)" || die "${f##*/}: the new signature does not verify"
  grep -Eq "^\[GNUPG:\] VALIDSIG .* $fp_pub\$" <<<"$out" || die "${f##*/}: the signature is not one of the key $fp_pub"
  echo "  signed ${f##*/} (${f##*/}.asc)"
done
