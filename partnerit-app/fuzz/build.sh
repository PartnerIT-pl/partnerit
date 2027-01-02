#!/bin/bash -eu
# Builds every fuzz target into $OUT, inside the OSS-Fuzz image for Rust (gcr.io/oss-fuzz-base/base-builder-rust). One script for
# ClusterFuzzLite (.clusterfuzzlite) and OSS-Fuzz (oss-fuzz/): their build.sh files only start this one.
#
# For each target <name>: $OUT/<name>, its first inputs $OUT/<name>_seed_corpus.zip, and $OUT/<name>.dict when it has a dictionary.
cd "$(dirname "$0")/.."

# Overflows and the code's own debug assertions count as findings. A coverage build leaves them out: a branch that only an
# assertion has would count as never reached.
checks=(--debug-assertions)
if [ "${SANITIZER:-address}" = coverage ]; then
  checks=()
fi
cargo fuzz build --fuzz-dir fuzz -O "${checks[@]}"

seeds="$(mktemp -d)"
python3 fuzz/seeds.py "$seeds"
for source in fuzz/fuzz_targets/*.rs; do
  target="$(basename "$source" .rs)"
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
  # -FS: an archive of an earlier build gets exactly the files of this one.
  (cd "$seeds/$target" && zip -q -r -FS "$OUT/${target}_seed_corpus.zip" .)
  if [ -f "fuzz/dictionaries/$target.dict" ]; then
    cp "fuzz/dictionaries/$target.dict" "$OUT/"
  fi
done
