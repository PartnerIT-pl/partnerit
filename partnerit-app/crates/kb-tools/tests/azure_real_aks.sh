#!/usr/bin/env bash
# One-go real-az run for the AKS test (job-n7uc): it needs a running AKS cluster in the owner's test subscription.
#   PARTNERIT_REAL_AZ_SUBSCRIPTION=<id> partnerit-app/crates/kb-tools/tests/azure_real_aks.sh
# Optional: PARTNERIT_REAL_AZ_RESOURCE_GROUP (default partnerit-test-rg), PARTNERIT_REAL_AZ_AKS_NAME (default partnerit-test-aks),
# PARTNERIT_REAL_AZ_CONFIG_DIR (default ~/.cache/partnerit-azure-test/config).
# It gets a kubeconfig of the cluster into a private scratch directory (only the address of the API server is ever read, by the test),
# runs both real tests with `az` through a recording wrapper, turns the recorded outputs into sanitised fixtures
# (tests/fixtures/azure) and deletes the scratch directory. Every az command is read-only and names the subscription.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
: "${PARTNERIT_REAL_AZ_SUBSCRIPTION:?set PARTNERIT_REAL_AZ_SUBSCRIPTION}"
sub=$PARTNERIT_REAL_AZ_SUBSCRIPTION
rg=${PARTNERIT_REAL_AZ_RESOURCE_GROUP:-partnerit-test-rg}
name=${PARTNERIT_REAL_AZ_AKS_NAME:-partnerit-test-aks}
config=${PARTNERIT_REAL_AZ_CONFIG_DIR:-$HOME/.cache/partnerit-azure-test/config}
scratch=$(mktemp -d); chmod 700 "$scratch"
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/raw"

cat > "$scratch/az" <<SH
#!/bin/sh
exec docker run --rm --user "\$(id -u):\$(id -g)" -e AZURE_CONFIG_DIR=/azure -e AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no \
  -e AZURE_CORE_COLLECT_TELEMETRY=false -v "$config:/azure" -v "$scratch:/scratch" mcr.microsoft.com/azure-cli:latest az "\$@"
SH
chmod 755 "$scratch/az"

location=${PARTNERIT_REAL_AZ_LOCATION:-$("$scratch/az" aks show --subscription "$sub" --resource-group "$rg" --name "$name" --query location --output tsv --only-show-errors | tr -d '\r\n')}
[ -n "$location" ] || { echo "no location of the cluster"; exit 1; }
echo "== kubeconfig (a client credential: kept in the scratch directory only)"
"$scratch/az" aks get-credentials --subscription "$sub" --resource-group "$rg" --name "$name" --file /scratch/kubeconfig --overwrite-existing --only-show-errors >/dev/null || exit 1
chmod 600 "$scratch/kubeconfig"

echo "== the real tests"
AZ_TEE_REAL="$scratch/az" AZ_TEE_RAW="$scratch/raw" \
PARTNERIT_REAL_AZ_PROGRAM="$here/azure_tee.sh" PARTNERIT_REAL_AZ_CONFIG_DIR="$config" PARTNERIT_REAL_AZ_KUBECONFIG="$scratch/kubeconfig" \
PARTNERIT_REAL_AZ_RESOURCE_GROUP="$rg" PARTNERIT_REAL_AZ_AKS_NAME="$name" PARTNERIT_REAL_AZ_LOCATION="$location" \
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 \
  "$root/scripts/run-limited.sh" bash -c 'cd partnerit-app && cargo test -p partnerit-kb-tools --test azure_real -- --ignored --nocapture --test-threads=1'
rc=$?

echo "== the text of a subscription that is not there (read-only, an id of zeros)"
"$scratch/az" account show --subscription 00000000-0000-4000-8000-000000000000 --output json --only-show-errors 2> "$scratch/raw/not-found.err" >/dev/null || true

echo "== fixtures"
python3 -I "$here/azure_sanitise.py" "$scratch/raw" "$here/fixtures/azure" "$sub" || rc=1
exit $rc
