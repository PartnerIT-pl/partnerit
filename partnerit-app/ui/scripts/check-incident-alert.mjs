// The rule behind the colour of the Incidents button (src/incident-alert.ts), case by case. Node reads the TypeScript
// file as it is (its types are only erased).
import { needsAttention } from '../src/incident-alert.ts'

const no = { model: 'no', host: 'no', disk: 'no' }
const base = { state: { state: 'open' }, secret_type: 'github_token', format: 'unknown', reached: no }
const CASES = [
  ['very probably real, stopped in time', { format: 'valid' }, true],
  ['unknown format that reached the model', { reached: { ...no, model: 'yes' } }, true],
  ['unknown format that reached a host', { reached: { ...no, host: 'yes' } }, true],
  ['unknown format that reached a disk', { reached: { ...no, disk: 'yes' } }, true],
  ['expired, but it reached the model', { format: 'expired', reached: { ...no, model: 'yes' } }, true],
  ['unknown format that reached nothing', {}, false],
  ['unknown format, not known where it went', { reached: { model: 'unknown', host: 'no', disk: 'no' } }, false],
  ['probably an example, even where it reached the model', { format: 'invalid', reached: { ...no, model: 'yes' } }, false],
  ['an output too large to check', { secret_type: 'unchecked', reached: { ...no, host: 'yes' } }, false],
  ['a confirmed one is dealt with', { state: { state: 'confirmed', by: 'x', at: '' }, format: 'valid' }, false],
]
const wrong = CASES.filter(([, change, want]) => needsAttention({ ...base, ...change }) !== want)
for (const [what] of wrong) console.error(`incident alert: wrong for: ${what}`)
if (wrong.length) process.exit(1)
console.log(`incident alert OK: ${CASES.length} cases`)
