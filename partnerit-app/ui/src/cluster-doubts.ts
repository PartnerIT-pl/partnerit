// Why the name of the cluster or the account on a held command may be wrong. The gate sends a code
// (`Note::CloudCluster.doubt`, `ClusterDoubt` in crates/gate/src/report.rs) and whether it is about an account; the page
// says it in its own language. scripts/check-launch-texts.mjs fails when a code of the Rust source is not here.
// No imports: the script loads this file as it is.
const CODES: Record<string, [cluster: string, account: string]> = {
  current: ['current', 'current'],
  moved: ['moved', 'movedAccount'],
  ambiguous: ['ambiguous', 'ambiguousAccount'],
  earlier: ['earlier', 'earlierAccount'],
}

// The English sentences that a core up to 0.3.1 sends instead (job-rndb).
const SENTENCES: Record<string, string> = {
  'The command names no context; this is the current one, and it can change before the command runs.': 'current',
  'The context points at another server than the one that was checked, so it may be another cluster now.': 'moved',
  'It is not certain that this is still the recorded cluster.': 'ambiguous',
  'The last check of this context did not succeed, so the name is from an earlier one.': 'earlier',
  'The profile reaches another account than the one that was checked, so it may be another account now.': 'movedAccount',
  'It is not certain that this is still the recorded account.': 'ambiguousAccount',
  'The last check of this profile did not succeed, so the name is from an earlier one.': 'earlierAccount',
}

/** The key in `approvals.cluster.doubt`. A code of a newer core says at least that the name is not certain; null for a
 *  sentence that is not known, which is shown as it came. */
export function doubtKey(doubt: string, account: boolean): string | null {
  const code = CODES[doubt] ?? (/^[a-z][a-z_]*$/.test(doubt) ? CODES.ambiguous : undefined)
  return code ? code[account ? 1 : 0] : (SENTENCES[doubt] ?? null)
}
