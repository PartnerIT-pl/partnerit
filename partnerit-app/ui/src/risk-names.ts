// The risks the core's guards find in a typed text (crates/classify and crates/desktop-tools/src/line.rs) that have a name
// in the catalogues (`approvals.risk.*`). scripts/check-window-words.mjs compares the list with the Rust sources. No imports.
export const RISK_NAMES: ReadonlySet<string> = new Set([
  'rm', 'find-delete', 'git-reset', 'git-clean', 'git-push-force', 'git-push-delete', 'git-checkout', 'migrate', 'unread',
  'ps-remove', 'ps-disk', 'ps-computer', 'ps-service', 'ps-ad', 'ps-reg', 'ps-other',
  'cloud-delete', 'cloud-stop', 'cloud-evict', 'cloud-replace', 'cloud-rollback', 'cloud-unprotect', 'cloud-public', 'cloud-run-inside',
  'line-not-known',
])
