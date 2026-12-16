// Which open incidents ask for attention now (owner's decision 9): a secret that is very probably real, or one that has
// already reached the model, a host or a disk. What is probably an example, and an output that was too large to check,
// is counted like every open incident, but does not colour the button in the top bar. No Vue here: the rule is plain
// data, and scripts/check-incident-alert.mjs goes through its cases.
import type { Incident } from './api'

/** The `secret_type` of an output that was withheld because it was too large to check: nothing was found in it. */
const UNCHECKED = 'unchecked'

export function needsAttention(i: Pick<Incident, 'state' | 'secret_type' | 'format' | 'reached'>): boolean {
  if (i.state.state !== 'open' || i.secret_type === UNCHECKED || i.format === 'invalid') return false
  return i.format === 'valid' || Object.values(i.reached).includes('yes')
}
