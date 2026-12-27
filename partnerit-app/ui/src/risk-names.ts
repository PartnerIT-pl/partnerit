// The risks the core's guards find in a typed text (crates/classify, crates/desktop-tools/src/line.rs, and those of devices in crates/console/src) that have a name
// in the catalogues (`approvals.risk.*`). scripts/check-window-words.mjs compares the list with the Rust sources. No imports.
export const RISK_NAMES: ReadonlySet<string> = new Set([
  'rm', 'find-delete', 'git-reset', 'git-clean', 'git-push-force', 'git-push-delete', 'git-checkout', 'migrate', 'unread',
  'ps-remove', 'ps-disk', 'ps-computer', 'ps-service', 'ps-ad', 'ps-reg', 'ps-other',
  'cloud-delete', 'cloud-stop', 'cloud-evict', 'cloud-replace', 'cloud-rollback', 'cloud-unprotect', 'cloud-public', 'cloud-run-inside',
  'device-reload', 'device-reboot', 'device-switchover', 'device-power', 'device-factory-reset', 'device-erase-config', 'device-erase-storage', 'device-write-storage',
  'device-format', 'device-delete-file', 'device-key-zeroize', 'device-debug-all', 'device-boot', 'device-break', 'device-confirm',
  'line-not-known',
])
