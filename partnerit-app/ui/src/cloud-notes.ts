// The codes in the notes of a held cluster or cloud command that this page has texts for: why it is not measured
// (`approvals.note.cloud_skip`) and what the count of a measured kubectl command rests on (`approvals.note.cloud_basis`). A code of a
// newer core that is not here is shown with the core's own sentence. scripts/check-launch-texts.mjs compares them with
// `CloudSkip` and `CloudBasis` in crates/gate/src/report.rs. No imports: the script loads this file as it is.
export const CLOUD_SKIPS: ReadonlySet<string> = new Set([
  'other_tool',
  'elsewhere',
  'cluster_unknown',
  'earlier_part',
  'standard_input',
  'shell_only',
  'remote_manifest',
  'unknown_option',
  'no_dry_run',
  'directory_unknown',
  'other_program',
  'other_kubeconfig',
  'remote_desktop',
  'cannot_start',
  'forbidden',
  'login',
  'dry_run_refused',
  'unreachable',
  'no_answer',
  'session_busy',
  'too_many',
  'failed',
])
export const CLOUD_BASES: ReadonlySet<string> = new Set([
  'dry_run',
  'some_missing',
  'pruned',
  'existing',
  'pods',
  'namespace',
  'namespace_unread',
])
