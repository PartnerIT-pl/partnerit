#!/usr/bin/env bash
# Real run of the Azure Bastion tunnel (job-jh8v) against an EXISTING Bastion host and VM. It costs nothing by itself, but
# the Bastion host it needs is billed by the hour from its creation until its deletion, so it is created only with the
# owner's consent for one test and deleted right after.
#
#   PARTNERIT_REAL_AZ_SUBSCRIPTION=<id> partnerit-app/crates/kb-tools/tests/bastion_real.sh
#
# Optional: PARTNERIT_REAL_BASTION_RESOURCE_GROUP (default partnerit-test-rg), PARTNERIT_REAL_BASTION_NAME (default
# partnerit-test-bastion), PARTNERIT_REAL_BASTION_VM (default partnerit-test-vm, in the same resource group),
# PARTNERIT_REAL_BASTION_PORT (default 80), PARTNERIT_REAL_AZ_CONFIG_DIR (default ~/.cache/partnerit-azure-test/config).
#
# Preconditions (checked, never done by this script):
# - the `bastion` extension is installed in the login's directory; the person installs it with
#     ~/.cache/partnerit-azure-test/az extension add --name bastion
# - the Bastion host has the Standard SKU (or Premium) with native client support (`--enable-tunneling`);
# - the VM has no public address and serves a page that contains "PartnerIT bastion test" on the port.
#
# A setup for the owner to run, after consent (not run here; the names are the defaults above, <loc> a location where
# the subscription may create both, <size> a VM size that `az vm list-skus --location <loc> --resource-type
# virtualMachines` shows without restrictions, for example Standard_B1ls or Standard_B2ats_v2):
#   az network vnet create -g partnerit-test-rg -n partnerit-test-vnet -l <loc> --address-prefixes 10.42.0.0/16 \
#     --subnet-name vms --subnet-prefixes 10.42.1.0/24 --subscription <id>
#   az network vnet subnet create -g partnerit-test-rg --vnet-name partnerit-test-vnet -n AzureBastionSubnet \
#     --address-prefixes 10.42.2.0/26 --subscription <id>
#   az network public-ip create -g partnerit-test-rg -n partnerit-test-bastion-ip -l <loc> --sku Standard \
#     --allocation-method Static --subscription <id>
#   az vm create -g partnerit-test-rg -n partnerit-test-vm -l <loc> --image Ubuntu2404 --size <size> \
#     --vnet-name partnerit-test-vnet --subnet vms --public-ip-address "" --nsg-rule NONE \
#     --admin-username partnerit --generate-ssh-keys --custom-data cloud-init.yaml --tags purpose=partnerit-test \
#     --subscription <id>
#     (cloud-init.yaml: runcmd: mkdir -p /srv/t && echo 'PartnerIT bastion test' > /srv/t/index.html &&
#      nohup python3 -m http.server 80 -d /srv/t &)
#   az network bastion create -g partnerit-test-rg -n partnerit-test-bastion -l <loc> --sku Standard \
#     --enable-tunneling true --vnet-name partnerit-test-vnet --public-ip-address partnerit-test-bastion-ip \
#     --tags purpose=partnerit-test --subscription <id>
# Teardown right after the run (the Bastion host first: it is the expensive part):
#   az network bastion delete -g partnerit-test-rg -n partnerit-test-bastion --subscription <id>
#   az vm delete -g partnerit-test-rg -n partnerit-test-vm --yes --subscription <id>   (then its disk and NIC)
#   az network public-ip delete / az network vnet delete for the rest.
#
# The test's az is the official container with the host's network, so the tunnel's local port is reachable from the test,
# and without --only-show-errors, so the readiness lines reach the core. Every container it starts carries a label, and
# any left behind (a killed docker client does not stop its container) is stopped at the end.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
: "${PARTNERIT_REAL_AZ_SUBSCRIPTION:?set PARTNERIT_REAL_AZ_SUBSCRIPTION}"
sub=$PARTNERIT_REAL_AZ_SUBSCRIPTION
rg=${PARTNERIT_REAL_BASTION_RESOURCE_GROUP:-partnerit-test-rg}
bastion=${PARTNERIT_REAL_BASTION_NAME:-partnerit-test-bastion}
vm=${PARTNERIT_REAL_BASTION_VM:-partnerit-test-vm}
config=${PARTNERIT_REAL_AZ_CONFIG_DIR:-$HOME/.cache/partnerit-azure-test/config}
label=partnerit-bastion-real-$$
scratch=$(mktemp -d); chmod 700 "$scratch"
cleanup() {
  docker ps -q --filter "label=$label" | xargs -r docker kill >/dev/null 2>&1
  rm -rf "$scratch"
}
trap cleanup EXIT

cat > "$scratch/az" <<SH
#!/bin/sh
exec docker run --rm -i --init --network host --label "$label" --user "\$(id -u):\$(id -g)" -e AZURE_CONFIG_DIR=/azure \
  -e AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no -e AZURE_CORE_COLLECT_TELEMETRY=false \
  -e AZURE_CORE_ONLY_SHOW_ERRORS -e AZURE_CORE_NO_COLOR -e AZURE_CORE_LOGIN_EXPERIENCE_V2 \
  -v "$config:/azure" mcr.microsoft.com/azure-cli:latest az "\$@"
SH
chmod 755 "$scratch/az"

echo "== preconditions (read-only)"
"$scratch/az" extension show --name bastion --query name --output tsv --only-show-errors >/dev/null 2>&1 \
  || { echo "the az extension bastion is not installed; the person runs: ~/.cache/partnerit-azure-test/az extension add --name bastion"; exit 2; }
target=$("$scratch/az" vm show --subscription "$sub" --resource-group "$rg" --name "$vm" --query id --output tsv --only-show-errors | tr -d '\r\n')
[ -n "$target" ] || { echo "no VM $vm in $rg"; exit 2; }
sku=$("$scratch/az" network bastion show --subscription "$sub" --resource-group "$rg" --name "$bastion" --query "[sku.name, enableTunneling]" --output tsv --only-show-errors | tr -s '\r\n\t' ' ')
echo "Bastion host: $sku"

echo "== the real test"
cd "$root" || exit 1
PARTNERIT_REAL_AZ_PROGRAM="$scratch/az" PARTNERIT_REAL_AZ_CONFIG_DIR="$config" \
PARTNERIT_REAL_BASTION_NAME="$bastion" PARTNERIT_REAL_BASTION_RESOURCE_GROUP="$rg" PARTNERIT_REAL_BASTION_TARGET="$target" \
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 \
  "$root/scripts/run-limited.sh" bash -c 'cd partnerit-app && cargo test -p partnerit-kb-tools --test bastion_real -- --ignored --nocapture --test-threads=1'
rc=$?
left=$(docker ps -q --filter "label=$label" | wc -l)
[ "$left" -eq 0 ] || echo "note: $left az container(s) were still running after the test (stopped now)"
exit $rc
