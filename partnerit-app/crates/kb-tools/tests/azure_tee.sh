#!/bin/sh
# Runs the real az (AZ_TEE_REAL) and keeps what the command printed in AZ_TEE_RAW, one file per kind of command, for
# azure_sanitise.py. The output goes on to the caller unchanged. Used only by azure_real_aks.sh.
out=$(mktemp); err=$(mktemp)
"$AZ_TEE_REAL" "$@" >"$out" 2>"$err"
rc=$?
case "$1 $2" in
  "account show") n=account-show ;;
  "group list") case "$*" in *"length(@)"*) n=group-count ;; *) n=group-list ;; esac ;;
  "aks list") n=aks-list ;;
  "resource list") n=resource-list ;;
  *) n= ;;
esac
if [ -n "$n" ]; then
  if [ $rc -eq 0 ]; then cp "$out" "$AZ_TEE_RAW/$n.out"; else cp "$err" "$AZ_TEE_RAW/$n.err"; fi
fi
cat "$out"; cat "$err" >&2
rm -f "$out" "$err"
exit $rc
