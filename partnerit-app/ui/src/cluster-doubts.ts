// Why the name of the cluster or the account on a held command may be wrong. The gate sends it as an English sentence
// (`Note::CloudCluster.doubt`, written in crates/kb-tools/src/targets.rs and accounts.rs); the page says it in its own
// language. scripts/check-launch-texts.mjs reads the sentences from the Rust sources and fails when one is not here.
// No imports: the script loads this file as it is.
const DOUBTS: Record<string, string> = {
  'The command names no context; this is the current one, and it can change before the command runs.': 'current',
  'The context points at another server than the one that was checked, so it may be another cluster now.': 'moved',
  'It is not certain that this is still the recorded cluster.': 'ambiguous',
  'The last check of this context did not succeed, so the name is from an earlier one.': 'earlier',
  'The profile reaches another account than the one that was checked, so it may be another account now.': 'movedAccount',
  'It is not certain that this is still the recorded account.': 'ambiguousAccount',
  'The last check of this profile did not succeed, so the name is from an earlier one.': 'earlierAccount',
}

/** The key in `approvals.cluster.doubt`; null for a sentence of a newer core, which is shown as it came. */
export const doubtKey = (text: string): string | null => DOUBTS[text] ?? null
