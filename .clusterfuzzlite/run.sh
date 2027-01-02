#!/bin/bash -eu
# Runs the built fuzz targets in ClusterFuzzLite's own image: run.sh <workspace> <batch|code-change|prune> <seconds>.
#
# Why not google/clusterfuzzlite/actions/run_fuzzers: in a public repository that action shows a finding to everybody. It prints the
# whole log of the fuzzer, with the stack and the input in base64, and uploads the input as an artifact of the run. Here the
# same program writes to files of the workspace; this script prints the names of the targets and the counts, and findings.py
# makes the report that only the maintainers can read (fuzzing.yml uploads it as code scanning alerts).
#
# <workspace>/build-out holds the targets (the action build_fuzzers puts them there, or a local build, see
# partnerit-app/fuzz/README.md). <workspace>/fuzz-store/corpus keeps the inputs for the next run.
# Ends with 0, with 2 when something was found, and with another code when the run itself failed.
workspace="$(realpath "$1")"
mode="$2"
seconds="$3"
image=gcr.io/oss-fuzz-base/clusterfuzzlite-run-fuzzers:v1
log="$workspace/fuzz-$mode.log"
mkdir -p "$workspace/fuzz-store"
# It starts only without the findings of an earlier run.
rm -rf "${workspace:?}/out"

status=0
docker run --rm --name "partnerit-fuzz-$mode" --memory "${FUZZ_MEMORY:-8g}" --network none \
  -v "$workspace:$workspace" -e WORKSPACE="$workspace" -e PROJECT_SRC_PATH="$workspace" -e REPOSITORY=partnerit \
  -e CFL_PLATFORM=standalone -e FILESTORE=filesystem -e FILESTORE_ROOT_DIR="$workspace/fuzz-store" \
  -e LANGUAGE=rust -e SANITIZER=address -e MODE="$mode" -e FUZZ_SECONDS="$seconds" -e REPORT_TIMEOUTS=true \
  "$image" > "$log" 2>&1 || status=$?
# The files are root's.
docker run --rm --name "partnerit-fuzz-owner" --network none -v "$workspace:$workspace" --entrypoint chown "$image" -R "$(id -u):$(id -g)" "$workspace"

echo "$mode, $seconds s:"
grep -E '^Done [0-9]+ runs in |INFO - Running fuzzer: ' "$log" | sed -E 's/^.*INFO - Running fuzzer: /  /; s/^Done/    done/' || true
if [ "$status" = 2 ]; then
  echo "Found something in:"
  for directory in "$workspace"/out/artifacts/*/; do
    echo "  $(basename "$directory")"
  done
elif [ "$status" != 0 ]; then
  # The log may hold a finding also when the run failed for another reason.
  if grep -qE 'panicked at|ERROR: (AddressSanitizer|libFuzzer)|Base64:' "$log"; then
    echo "The run failed (code $status), and its log has a finding in it, so it is not shown."
  else
    tail -n 40 "$log"
  fi
fi
exit "$status"
