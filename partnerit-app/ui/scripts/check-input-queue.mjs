// The queue of a desktop view's mouse and keyboard events (src/input-queue.ts): order, one call at a time, and what becomes of
// a call the core refuses. While control changes hands nothing is said and nothing is sent again: a key may belong to a password.
import { readFileSync } from 'node:fs'
import { controlChanges, inputQueue } from '../src/input-queue.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
/** Every call has ended and none followed it. Counted, not timed: a timer of Windows can be 15 ms late. */
let running = 0
const settled = async () => {
  for (let quiet = 0; quiet < 3; ) {
    await new Promise((r) => setTimeout(r, 1))
    quiet = running ? 0 : quiet + 1
  }
}

/** A queue whose calls are refused as `refuse(n)` says of the nth one. */
function queue(refuse) {
  const seen = { calls: [], sent: 0, errors: [], stopped: false }
  const q = inputQueue({
    send: async (batch) => {
      seen.calls.push(batch.join(''))
      running++
      await new Promise((r) => setTimeout(r, 1))
      running--
      const e = refuse(seen.calls.length)
      if (e) throw e
    },
    stopped: () => seen.stopped,
    sent: (n) => (seen.sent += n),
    failed: (e) => seen.errors.push(e.code),
  })
  return { q, seen }
}
const CHANGES = { code: 'session_failed', message: 'nothing was sent', data: { kind: 'control_changes' } }

{
  const { q, seen } = queue(() => null)
  q.push(['a'])
  q.push(['b'])
  q.push(['c'])
  await settled()
  expect('events that arrive during a call go together in the next one, in order', [seen.calls, seen.sent], [['a', 'bc'], 3])
}
{
  const { q, seen } = queue((n) => (n === 1 ? CHANGES : null))
  q.push(['p', 'a'])
  q.push(['s', 's'])
  await settled()
  expect('while control changes hands the call and what waits are dropped, never sent again', seen.calls, ['pa'])
  expect('and no error is shown', seen.errors, [])
  q.push(['x'])
  await settled()
  expect('what is typed later goes out, alone', seen.calls, ['pa', 'x'])
}
{
  const { q, seen } = queue((n) => (n === 1 ? { code: 'core_not_linked', data: null } : null))
  q.push(['a'])
  q.push(['b'])
  await settled()
  expect('another refusal is shown and drops what waits', [seen.calls, seen.errors], [['a'], ['core_not_linked']])
}
for (const e of [null, undefined, 'x', {}, { data: null }, { data: { kind: 'not_paused' } }]) expect(`not control that changes: ${JSON.stringify(e)}`, controlChanges(e), false)

// The core's word for it, and the view that uses the queue.
if (!readFileSync(new URL('../../crates/web-tools/src/manager.rs', import.meta.url), 'utf8').includes('"control_changes"')) wrong.push('crates/web-tools no longer refuses an input with "control_changes"')
if (!/inputQueue</.test(readFileSync(new URL('../src/desktop-session.ts', import.meta.url), 'utf8'))) wrong.push('desktop-session.ts does not send its input through the queue')

for (const w of wrong) console.error(`input queue: ${w}`)
if (wrong.length) process.exit(1)
console.log('input queue OK: order, a dropped call while control changes hands, other refusals')
