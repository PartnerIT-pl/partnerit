#!/usr/bin/env bash
# Fetches the secret-detection rule catalog of Kingfisher (https://github.com/mongodb/kingfisher) into
# partnerit-app/crates/secrets/vendor/kingfisher/, on demand (for example before a major release). Not part of the
# build or of scripts/release.sh.
#
#   scripts/kingfisher-rules.sh [--ref <tag|commit>] [--dest <dir>] [--check]
#
#   --ref     the Kingfisher revision to take (default: the latest release tag); the commit it resolves to is recorded
#   --dest    where to put the files (default: partnerit-app/crates/secrets/vendor/kingfisher)
#   --check   fetch into a temporary directory, print what would change, change nothing
#
# What is written:
#   NOTICES.txt, provenance.json, LICENSE, NOTICE, data/*LICENSE*, data/*NOTICE*, data/betterleaks-words.md
#       copied unchanged. Kingfisher keeps the original source, revision and licence of every imported rule (Betterleaks: MIT,
#       Veles/OSV-SCALIBR: Apache-2.0, Kingfisher: Apache-2.0) and of its data (cl100k vocabulary: MIT, wordfreq:
#       CC-BY-SA-4.0); they are never rewritten, so the original attributions stay (owner's decision, 2026-12-16).
#   data/cl100k-base.bin.gz
#       the token vocabulary some rules' filters need, copied unchanged.
#   catalog.json
#       the rules, converted by partnerit-app/crates/secrets/tools/kingfisher_catalog.py: only the fields that decide what is
#       detected, with the source of each rule.
#   SOURCE
#       our own record: repository, commit, and the checksums of the original rule files.
# The original rule files and upstream-sources.json.gz are not kept: they hold example credentials, which push protection of
# the public repository rejects. The wordfreq word list is not kept either: no filter in the catalog uses it.
#
# Afterwards: read the printed summary (rules added, removed and changed, new licences, exclusions without a rule), run
# the secrets crate's tests, and commit the directory with THIRD_PARTY_NOTICES. The rules PartnerIT does not run are in
# partnerit-app/crates/secrets/catalog-exclusions.tsv, outside the directory, and stay. The lower part of
# THIRD_PARTY_NOTICES, which goes into the packages, is written from the notices; when a source or a licence is new, its
# upper part needs a line by hand. When the number of rules changes, so do README.md and tests/catalog.rs.
# A second run on the same release changes nothing. The script never commits.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="https://github.com/mongodb/kingfisher.git"
REF=""
DEST="$ROOT/partnerit-app/crates/secrets/vendor/kingfisher"
CHECK=0
TOOL="$ROOT/partnerit-app/crates/secrets/tools/kingfisher_catalog.py"
EXCLUSIONS="$ROOT/partnerit-app/crates/secrets/catalog-exclusions.tsv"
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF="${2:?--ref needs a value}"; shift 2 ;;
    --dest) DEST="${2:?--dest needs a value}"; shift 2 ;;
    --check) CHECK=1; shift ;;
    -h|--help) sed -n '2,/^set -euo/{/^#/p}' "$0"; exit 0 ;;
    *) echo "kingfisher-rules.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done

for tool in git python3; do command -v "$tool" >/dev/null || { echo "kingfisher-rules.sh: $tool is missing" >&2; exit 1; }; done

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
if [ -z "$REF" ]; then
  # The highest vMAJOR.MINOR.PATCH tag (pre-releases left out); the whole list is read first, so no early pipe close.
  tags="$(git ls-remote --tags --refs "$REPO" 'v*')"
  REF="$(printf '%s\n' "$tags" | sed 's|.*refs/tags/||' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1 || true)"
  [ -n "$REF" ] || { echo "kingfisher-rules.sh: no release tag found" >&2; exit 1; }
fi
echo "== Kingfisher $REF"
# Only the rules crate's files: a shallow, sparse checkout (no build, nothing of Kingfisher is run).
git -c advice.detachedHead=false clone -q --depth 1 --filter=blob:none --sparse --branch "$REF" "$REPO" "$TMP/src" 2>/dev/null \
  || { git clone -q --filter=blob:none --sparse "$REPO" "$TMP/src" && git -C "$TMP/src" checkout -q "$REF"; }
git -C "$TMP/src" sparse-checkout set crates/kingfisher-rules/generated crates/kingfisher-rules/data >/dev/null
COMMIT="$(git -C "$TMP/src" rev-parse HEAD)"
SRC="$TMP/src/crates/kingfisher-rules"
[ -d "$SRC/generated/rules" ] || { echo "kingfisher-rules.sh: $REF has no crates/kingfisher-rules/generated/rules (layout changed?)" >&2; exit 1; }

NEW="$TMP/new"; mkdir -p "$NEW/data"
cp "$SRC/generated/NOTICES.txt" "$SRC/generated/provenance.json" "$SRC/LICENSE" "$TMP/src/NOTICE" "$NEW/"
cp "$SRC"/data/*LICENSE* "$SRC"/data/*NOTICE* "$SRC/data/betterleaks-words.md" "$SRC/data/cl100k-base.bin.gz" "$NEW/data/"
python3 -I "$TOOL" convert "$SRC" "$NEW/catalog.json" "$REF" "$COMMIT"
cat >"$NEW/SOURCE" <<EOF
The rule catalog of Kingfisher, fetched by scripts/kingfisher-rules.sh of PartnerIT.

Repository: https://github.com/mongodb/kingfisher
Revision:   $REF
Commit:     $COMMIT
Fetched:    $(date -u +%Y-%m-%d)

Copied unchanged (paths under crates/kingfisher-rules/ of the repository, NOTICE from its root):
  NOTICES.txt                   licences and notices of every source of the rules and data
  provenance.json               origin and revision of every rule
  LICENSE, NOTICE               of Kingfisher itself (Apache-2.0)
  data/cl100k-base.bin.gz       token vocabulary (MIT, data/cl100k-LICENSE.txt)
  data/betterleaks-words.md, data/wordfreq-*
                                attribution of a word list that PartnerIT does not include
Changed by PartnerIT:
  catalog.json                  the rules below in another notation, reduced to the fields used for detection

The original rule files (not included: they contain example credentials), with their SHA-256:
$(cd "$SRC" && sha256sum generated/rules/*.yml | sed 's/^/  /')
EOF

python3 -I "$TOOL" compare "$DEST" "$NEW" "$EXCLUSIONS"

if [ "$CHECK" = 1 ]; then echo "== check only: nothing changed"; exit 0; fi
# With another --dest (a trial) the file of the repository stays as it is.
[ "$DEST" != "$ROOT/partnerit-app/crates/secrets/vendor/kingfisher" ] || python3 -I "$TOOL" notices "$NEW" "$ROOT/THIRD_PARTY_NOTICES"
if [ -d "$DEST" ] && diff -r -I '^Fetched: ' "$DEST" "$NEW" >/dev/null; then
  echo "== ${DEST#"$ROOT"/} already holds this release: nothing changed"; exit 0
fi
# The directory is replaced, so a file that a release no longer has does not stay. Only one this script made.
if [ -n "$(ls -A "$DEST" 2>/dev/null)" ] && [ ! -f "$DEST/SOURCE" ]; then
  echo "kingfisher-rules.sh: $DEST is not empty and has no SOURCE file: not a directory of this script, left as it is" >&2; exit 1
fi
rm -rf "$DEST"; mkdir -p "$(dirname "$DEST")"; cp -R "$NEW" "$DEST"
echo "== written to ${DEST#"$ROOT"/} (not committed); run the secrets tests, then commit the directory and THIRD_PARTY_NOTICES"
