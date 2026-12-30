// Runs src/session-control.ts over every kind of session and every case of who has control, as the cores send them, and
// checks the one statement a row makes (controlOf) and that the bar over the session agrees (userHasControl for a
// desktop or a page, personTypes for the person's own session). Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { controlOf, isDesktopKind, personTypes, shellOf, userHasControl, waitsForPerson } from '../src/session-control.ts'

const KINDS = ['ssh', 'rdp', 'vnc', 'web', 'console']
const AGENT = { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1' }
const ASKER = { kind: 'agent', id: 'conv-de2', cli: 'copilot', terminal: 'term-agent-2' }
const SINCE = 1_700_000_000_000
const byPerson = { by: 'Demo Admin', since_ms: SINCE }
const byAgent = { by: 'agent', since_ms: SINCE }
const person = (custody, delegate = null, request = null) => ({ custody, by: 'Demo Admin', delegate, request, requests: request ? 1 : 0, host_id: null, host_differs: false, logged_in: true })

/** The core's state word: a paused desktop or page is PAUSED, a paused SSH session keeps its shell's state. */
const row = (kind, { paused = null, holder = null, person: p = null, state }) => ({
  kind, name: 's', paused, holder, person: p, lease_left_secs: holder ? 600 : null, state: state ?? (paused && kind !== 'ssh' ? 'PAUSED' : 'READY'),
})
/** The person's own web session is in the pause from the start (crates/web-tools/src/manager/person.rs). */
const ownPause = (kind) => (kind === 'web' ? byPerson : null)

// [case, the row of a kind, who, why, the agent it names, whether agents are paused]
const CASES = [
  ['an agent drives', () => ({ holder: AGENT }), 'agent', 'held', AGENT, false],
  ['no agent holds it', () => ({}), 'free', 'free', null, false],
  ['paused by the person', () => ({ holder: AGENT, paused: byPerson }), 'you', 'paused', AGENT, true],
  ['paused by the person, held by nobody', () => ({ paused: byPerson }), 'you', 'paused', null, true],
  ['own', (k) => ({ person: person('yours'), paused: ownPause(k) }), 'you', 'own', null, false],
  ['own, requested', (k) => ({ person: person('requested', null, ASKER), paused: ownPause(k) }), 'you', 'requested', ASKER, false],
  ['handed over', () => ({ person: person('with_agent', AGENT), holder: AGENT }), 'agent', 'handedOver', AGENT, false],
  ['handed over, the lease ran out', () => ({ person: person('with_agent', AGENT) }), 'agent', 'handedOver', AGENT, false],
  ['handed over, paused by the person', () => ({ person: person('with_agent', AGENT), holder: AGENT, paused: byPerson }), 'you', 'paused', AGENT, true],
]
// Only a desktop can be paused by an agent itself (`rdp_pause`, `vnc_pause`; a page is paused by the person alone).
const AGENT_PAUSES = [
  ['paused by the agent', () => ({ holder: AGENT, paused: byAgent }), 'you', 'pausedByAgent', AGENT, true],
  ['handed over, paused by the agent', () => ({ person: person('with_agent', AGENT), holder: AGENT, paused: byAgent }), 'you', 'pausedByAgent', AGENT, true],
]

let failed = 0
let checked = 0
function expect(what, got, wanted) {
  checked++
  if (JSON.stringify(got) === JSON.stringify(wanted)) return
  failed++
  console.error(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(wanted)}`)
}

for (const kind of KINDS) {
  for (const [name, make, who, why, agent, paused] of [...CASES, ...(kind === 'rdp' || kind === 'vnc' ? AGENT_PAUSES : [])]) {
    const s = row(kind, make(kind))
    expect(`${kind}, ${name}`, controlOf(s), { who, why, agent, pausedSince: paused ? SINCE : null })
    expect(`${kind}, ${name}: waits for the person`, waitsForPerson(s), why === 'requested' || why === 'pausedByAgent')
    expect(`${kind}, ${name}, asked in the page`, waitsForPerson(s, true), true)
    expect(`${kind}, ${name}, then ended: waits for nobody`, waitsForPerson({ ...s, state: kind === 'ssh' ? 'CLOSED' : 'ENDED' }, true), false)
    if (isDesktopKind(kind)) expect(`${kind}, ${name}: the bar over the session`, userHasControl(s), who === 'you')
    if (s.person) expect(`${kind}, ${name}: whose keys reach it`, personTypes(s), who === 'you')
    // An ended session has nobody in control, whatever it was before.
    expect(`${kind}, ${name}, then ended`, controlOf({ ...s, state: kind === 'ssh' ? 'CLOSED' : 'ENDED' }), { who: 'none', why: 'ended', agent: null, pausedSince: null })
  }
  // The shell's state is a fact of an SSH session alone, and does not change who has control.
  for (const state of ['BUSY', 'BLOCKED', 'CONNECTING']) {
    if (kind !== 'ssh') continue
    const s = row(kind, { holder: AGENT, state })
    expect(`ssh ${state}: control`, controlOf(s).who, 'agent')
    expect(`ssh ${state}: shell`, shellOf(s), state)
    // No shell that the core knows: said in place of busy only, and not guessed when the core does not tell what it is.
    expect(`ssh ${state}, no shell: control`, controlOf({ ...s, no_shell: true }).who, 'agent')
    for (const [shows, said] of [['program', 'PROGRAM'], ['prompt', 'PROMPT'], ['unclear', 'UNCLEAR'], [null, 'UNCLEAR'], [undefined, 'UNCLEAR'], ['something newer', 'UNCLEAR']]) {
      expect(`ssh ${state}, no shell, ${shows}: shell`, shellOf({ ...s, no_shell: true, no_shell_shows: shows }), state === 'BUSY' ? `NO_SHELL_${said}` : state)
    }
    expect(`ssh ${state}, a shell found since: shell`, shellOf({ ...s, no_shell: false, no_shell_shows: null }), state)
  }
  if (kind !== 'ssh') expect(`${kind}: no shell`, shellOf(row(kind, { holder: AGENT })), null)
  expect(`${kind}, no shell, then ended`, shellOf({ ...row(kind, { holder: AGENT }), state: kind === 'ssh' ? 'CLOSED' : 'ENDED', no_shell: true }), null)
}
expect('a tunnel', controlOf(row('tunnel', { state: 'OPEN' })), { who: 'none', why: 'tunnel', agent: null, pausedSince: null })

for (const lang of ['en', 'pl']) {
  const { control } = JSON.parse(readFileSync(new URL(`../src/locales/${lang}.json`, import.meta.url), 'utf8')).sessions
  // The four statements are told apart by their words alone.
  const words = ['you', 'agent', 'free', 'ended'].map((k) => control[k])
  expect(`${lang}: four different statements`, new Set(words.filter(Boolean)).size, 4)
}

if (failed) process.exit(1)
console.log(`session control OK: ${checked} checks over ${KINDS.length} kinds`)
