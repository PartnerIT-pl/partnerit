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
# What is copied, unchanged: crates/kingfisher-rules/generated/ (rules/*.yml, NOTICES.txt, provenance.json,
# upstream-sources.json.gz) and the crate's LICENSE and data attribution files. Kingfisher keeps the original source,
# revision and licence of every imported rule (Betterleaks: MIT, Veles/OSV-SCALIBR: Apache-2.0, Kingfisher: Apache-2.0)
# and of the CC-BY-SA-4.0 wordfreq word list; those files are copied as they are, never rewritten, so the original
# attributions stay (owner's decision, 2026-12-16). Our own record is a separate file, SOURCE, next to them.
#
# Afterwards: read the printed summary (rules added and removed, licences named in NOTICES.txt), run the secrets crate's
# tests, and commit the directory with SOURCE in one commit. The script never commits.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="https://github.com/mongodb/kingfisher.git"
REF=""
DEST="$ROOT/partnerit-app/crates/secrets/vendor/kingfisher"
CHECK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF="${2:?--ref needs a value}"; shift 2 ;;
    --dest) DEST="${2:?--dest needs a value}"; shift 2 ;;
    --check) CHECK=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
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

NEW="$TMP/new"; mkdir -p "$NEW/generated"
cp -R "$SRC/generated/." "$NEW/generated/"
[ -f "$SRC/LICENSE" ] && cp "$SRC/LICENSE" "$NEW/LICENSE"
mkdir -p "$NEW/data"
for f in "$SRC"/data/*LICENSE* "$SRC"/data/*NOTICE* "$SRC"/data/betterleaks-words.md; do [ -f "$f" ] && cp "$f" "$NEW/data/"; done
rmdir "$NEW/data" 2>/dev/null || true
cat >"$NEW/SOURCE" <<EOF
Kingfisher rule catalog, copied unchanged by scripts/kingfisher-rules.sh.
Repository: https://github.com/mongodb/kingfisher
Revision:   $REF ($COMMIT)
Fetched:    $(date -u +%Y-%m-%d)
Licences:   see generated/NOTICES.txt (per-source attribution and licence texts, kept as Kingfisher ships them),
            generated/provenance.json (per-rule origins and revisions) and LICENSE.
EOF

python3 - "$DEST" "$NEW" <<'PY'
import sys, re, pathlib
old, new = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
def ids(root):
    out = {}
    for f in sorted((root / "generated" / "rules").glob("*.yml")) if (root / "generated" / "rules").is_dir() else []:
        for m in re.finditer(r"^\s*id:\s*(\S+)", f.read_text(encoding="utf-8"), re.M):
            out[m.group(1)] = f.name
    return out
def licences(root):
    p = root / "generated" / "NOTICES.txt"
    return sorted(set(re.findall(r"^===== (.+?) =====$", p.read_text(encoding="utf-8"), re.M))) if p.exists() else []
o, n = ids(old), ids(new)
print(f"  rules: {len(o)} now, {len(n)} after (+{len(set(n)-set(o))} -{len(set(o)-set(n))})")
for k in sorted(set(n) - set(o))[:40]: print(f"    + {k}")
for k in sorted(set(o) - set(n))[:40]: print(f"    - {k}")
lo, ln = licences(old), licences(new)
print("  sources and licences named in NOTICES.txt:")
for s in ln: print(f"    {'NEW ' if s not in lo else ''}{s}")
for s in lo:
    if s not in ln: print(f"    GONE {s}")
PY

if [ "$CHECK" = 1 ]; then echo "== check only: nothing changed"; exit 0; fi
rm -rf "$DEST"; mkdir -p "$(dirname "$DEST")"; cp -R "$NEW" "$DEST"
echo "== written to ${DEST#$ROOT/} (not committed); run the secrets tests, then commit the directory"
