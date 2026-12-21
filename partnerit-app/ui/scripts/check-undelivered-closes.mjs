// Runs src/undelivered-closes.ts against a stand-in core whose link goes down and up (job-byxo): an agent's tab the person
// closes while the link is down must still end the agent's launch once the link is back, so the Sessions panel does not
// list a closed agent. Needs a Node that runs TypeScript files (22.18 or later).
import { closeByPerson, resendCloses, undeliveredCloses } from '../src/undelivered-closes.ts'

let failed = 0
const check = (ok, what) => {
  if (!ok) {
    failed++
    console.error(`FAIL: ${what}`)
  }
}

/** A core as the page reaches it through the window: `terminal_close` ends the launch of an agent's terminal. */
function standInCore(id) {
  const core = { id, linked: true, launches: new Set(), calls: 0 }
  core.send = async (terminal, to) => {
    core.calls++
    // The window refuses a command for a core whose link is down; the core never hears of it.
    if (to !== id || !core.linked) throw { code: 'core_not_linked' }
    // A terminal the core no longer has is no error (crates/services/src/terminals.rs, terminal_close).
    core.launches.delete(terminal)
  }
  return core
}

{
  const core = standInCore('ssh:jump')
  core.launches.add('t-agent-1')
  core.linked = false
  await closeByPerson(core.send, 't-agent-1', core.id)
  check(core.launches.has('t-agent-1'), 'the close did not reach the core while its link was down (the stand-in is right)')
  check(undeliveredCloses(core.id).includes('t-agent-1'), 'a close that did not reach the core is kept')
  // Still down: nothing is lost.
  await resendCloses(core.send, core.id)
  check(undeliveredCloses(core.id).includes('t-agent-1'), 'a close sent again while the link is still down stays kept')
  core.linked = true
  await resendCloses(core.send, core.id)
  check(!core.launches.has('t-agent-1'), 'the agent closed during the gap has ended once the link is back (it would stay listed)')
  check(undeliveredCloses(core.id).length === 0, 'nothing is kept once the close reached the core')
  const calls = core.calls
  await resendCloses(core.send, core.id)
  check(core.calls === calls, 'a close is sent again only while it is kept')
}

{
  // Linked: one call, nothing kept.
  const core = standInCore('local')
  core.launches.add('t-agent-2')
  await closeByPerson(core.send, 't-agent-2', core.id)
  check(!core.launches.has('t-agent-2') && core.calls === 1, 'a close on a linked core ends the launch at once')
  check(undeliveredCloses(core.id).length === 0, 'a delivered close is not kept')
}

{
  // The core answered with an error of its own: the close reached it, and is not sent again.
  const core = standInCore('wss:server')
  const send = async () => {
    core.calls++
    throw { code: 'not_found' }
  }
  await closeByPerson(send, 't-shell', core.id)
  check(undeliveredCloses(core.id).length === 0, "a close the core refused itself is not kept")
}

{
  // The closes of one core are kept apart from another's, and each goes to its own core.
  const a = standInCore('ssh:a')
  const b = standInCore('ssh:b')
  a.launches.add('t-1')
  b.launches.add('t-1')
  a.linked = false
  b.linked = false
  await closeByPerson(a.send, 't-1', a.id)
  await closeByPerson(b.send, 't-1', b.id)
  a.linked = true
  await resendCloses(a.send, a.id)
  check(!a.launches.has('t-1') && b.launches.has('t-1'), "core a's link coming back ends a's agent, not b's")
  check(undeliveredCloses(b.id).includes('t-1'), "b's close stays kept until b is linked")
}

{
  // A tab that named no core (made while no core was active) is closed on the active core and not kept.
  const core = standInCore('local')
  core.linked = false
  await closeByPerson(async () => { throw { code: 'core_not_linked' } }, 't-x', null)
  check(undeliveredCloses('local').length === 0 && undeliveredCloses('null').length === 0, 'a close without a core is not kept')
}

if (failed) {
  console.error(`check-undelivered-closes: ${failed} failure(s)`)
  process.exit(1)
}
console.log('check-undelivered-closes: ok')
