// Words the window puts in place of a code, and the days of the audit's Time filter, checked against the core's sources
// and the calendar: src/secret-rules.ts, src/desktop-end.ts, src/audit-period.ts; and that a value
// in the generated document starts no line of its own (src/components/KbMarkdown.ts). Node reads the TypeScript files as they are.
import { countForm } from '../src/count-form.ts'
import { CALLS, callTitle } from '../src/call-titles.ts'
import { RISK_NAMES } from '../src/risk-names.ts'
import { deleteReach, deletesForAll } from '../src/system-delete.ts'
import { readFileSync } from 'node:fs'
import { dayBounds } from '../src/audit-period.ts'
import { endWords } from '../src/desktop-end.ts'
import { kindOfRule } from '../src/secret-rules.ts'
import { parseBlocks } from '../src/components/KbMarkdown.ts'

const crates = new URL('../../crates/', import.meta.url)
const read = (path) => readFileSync(new URL(path, crates), 'utf8').replace(/\r\n/g, '\n')
const catalogue = (l) => JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8'))
const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)
}

// ---- the kind of every rule of the core, and its name in both languages
const rules = ['rules.rs', 'output.rs', 'files.rs'].map((f) => read(`secrets/src/${f}`)).join('\n')
const own = [...rules.matchAll(/"((?:text\.secret|file\.credential)\.[a-z0-9.-]+)",\s*"([a-z0-9-]+)"/g), ...rules.matchAll(/id: "(text\.secret\.[a-z0-9.-]+)",\s*kind: "([a-z0-9-]+)"/g)]
if (own.length < 60) wrong.push(`only ${own.length} rules were found in the core's sources: the pattern of this check no longer fits them`)
const words = read('secrets/src/catalog/mod.rs').match(/const KINDS[^=]*= &\[([\s\S]*?)\];/)?.[1] ?? ''
const listed = [...words.matchAll(/\("([^"]+)", "([^"]+)"\)/g)]
if (listed.length < 10) wrong.push('the words of the catalogue were not found in the core')
const kinds = new Set()
for (const [, rule, kind] of own) expect(`the kind of ${rule}`, kindOfRule(rule), (kinds.add(kind), kind))
for (const [, word, kind] of listed) expect(`the kind of a catalogue rule with "${word}"`, kindOfRule(`text.secret.catalog.demo.x${word}`), (kinds.add(kind), listed.find(([, w]) => `demo.x${word}`.includes(w))[2]))
expect('a catalogue rule of the list "veles.secrets"', kindOfRule('text.secret.catalog.veles.secrets.demokey'), 'key')
expect('an unknown rule', kindOfRule('text.secret.not-a-rule'), null)
for (const l of ['en', 'pl']) for (const k of kinds) if (!catalogue(l).registry.report.secrets.kinds[k]) wrong.push(`${l}: the kind ${k} has no name`)

// ---- a value in the generated document stays on the line of its value
expect('a carriage return in a value', parseBlocks('- note a\r# not a heading\r\n\r\n## a heading'), [
  { type: 'list', items: [['note a # not a heading']] },
  { type: 'heading', depth: 2, text: 'a heading' },
])

// ---- the end of a desktop, said once
const errors = read('rdp/src/error.rs')
const ENDS = [
  ['server_ended', 'the user logged off', true, { key: 'userLogoff' }],
  ['server_ended', 'session ended by an administrator (logoff)', true, { key: 'adminLogoff' }],
  ['server_ended', 'session disconnected by an administrator', true, { key: 'adminDisconnect' }],
  ['server_ended', "the server's idle time limit elapsed", true, { key: 'idleTimeout' }],
  ["server_ended", "the server's session time limit elapsed", true, { key: 'timeLimit' }],
  ['server_ended', 'the server is shutting down', true, { key: 'shutdown' }],
  ['server_ended', 'the server is restarting', true, { key: 'restart' }],
  ['server_ended', 'the server ended the connection (no reason given)', true, null],
]
for (const [code, reason, sentence, why] of ENDS) {
  if (!errors.includes(`"${reason}"`)) wrong.push(`crates/rdp no longer says "${reason}"`)
  expect(`the end ${code}, "${reason}"`, endWords(code, reason), { sentence, why })
}
if (!errors.includes('the server stopped answering (')) wrong.push('crates/rdp no longer says "the server stopped answering"')
expect('a lost server', endWords('network_lost', 'the server stopped answering (no reply to a probe within 30 s)'), { sentence: true, why: { key: 'notAnswering' } })
expect('the server\'s own text', endWords('server_ended', 'ended by the server: licence expired'), { sentence: true, why: { text: 'licence expired' } })
expect('a failure keeps its text', endWords('failed', 'protocol error: bad tag'), { sentence: true, why: { text: 'protocol error: bad tag' } })
expect('an end by an agent', endWords('agent_disconnected', 'disconnected by the agent'), { sentence: true, why: null })
expect('a closed tunnel', endWords('tunnel_closed', 'the SSH tunnel ended'), { sentence: true, why: null })
expect('a closed forward', endWords('forward_closed', 'the kubectl port-forward ended: kubectl port-forward ended 4 times within 120 s (login_expired)'), { sentence: true, why: null })
expect('an end from this window', endWords('client_disconnected', 'disconnected by the client'), { sentence: true, why: null })
expect('a taken session', endWords('taken_over', 'another connection took over the session'), { sentence: true, why: null })
expect('a view with an unreadable message', endWords('view_message_invalid', 'the core sent a message of the view that is not valid JSON'), { sentence: true, why: null })
expect('no reason at all', endWords(null, ''), { sentence: true, why: null })
expect('a reason without a code', endWords(null, 'x'), { sentence: false, why: { text: 'x' } })
for (const l of ['en', 'pl']) for (const [, , , why] of ENDS) if (why && !catalogue(l).desktop.why[why.key]) wrong.push(`${l}: desktop.why.${why.key} is missing`)

// ---- yesterday is the calendar's day, 23 or 25 hours long when the clocks change
process.env.TZ = 'Europe/Warsaw'
const DAYS = [
  ['an ordinary day', '2026-12-16T19:00:00Z', '2026-12-14T23:00:00.000Z', '2026-12-15T22:59:59.999Z'],
  ['just after midnight', '2026-12-15T23:00:30Z', '2026-12-14T23:00:00.000Z', '2026-12-15T22:59:59.999Z'],
  ['the day summer time begins', '2026-03-30T10:00:00Z', '2026-03-28T23:00:00.000Z', '2026-03-29T21:59:59.999Z'],
  ['the day summer time ends', '2026-10-26T10:00:00Z', '2026-10-24T22:00:00.000Z', '2026-10-25T22:59:59.999Z'],
  ['over a new year', '2027-01-01T10:00:00Z', '2026-12-30T23:00:00.000Z', '2026-12-31T22:59:59.999Z'],
]
for (const [what, now, from, to] of DAYS) expect(`yesterday, ${what}`, dayBounds('yesterday', new Date(now)), { from, to })
expect('today', dayBounds('today', new Date('2026-12-16T19:00:00Z')), { from: '2026-12-15T23:00:00.000Z', to: null })

// ---- the risks of a typed text, which the panel of approvals names
const risks = new Set([read('desktop-tools/src/line.rs').match(/LINE_UNKNOWN: &str = "([^"]+)"/)?.[1]])
for (const [file, start] of [['classify/src/posix.rs', 'pub fn kind(&self)'], ['classify/src/powershell.rs', 'fn kind_name(&self)'], ['classify/src/cloud.rs', 'pub fn kind(self)']]) {
  const source = read(file)
  const at = source.indexOf(start)
  for (const [, name] of source.slice(at, source.indexOf('\n    }\n', at)).matchAll(/=> "([^"]+)"/g)) risks.add(name)
}
// The rules of devices, and those of a console's keys and answers; without the tests at the end of each file.
const devices = ['rules.rs', 'guard.rs'].flatMap((f) => [...read(`console/src/${f}`).split('#[cfg(test)]')[0].matchAll(/"(device-[a-z-]+)"/g)].map((m) => m[1]))
if (devices.length < 10) wrong.push('the rules of devices were not found in the core')
for (const name of devices) risks.add(name)
if (risks.size < 20 || risks.has(undefined)) wrong.push('the risks of the guards were not found in the core')
expect('the risks with a name', [...RISK_NAMES].sort(), [...risks].sort())
for (const l of ['en', 'pl']) for (const k of risks) if (!catalogue(l).approvals.risk[k]) wrong.push(`${l}: the risk ${k} has no name`)

// ---- the names of a held call in front of a section's title (src/call-titles.ts)
const calls = new Set()
for (const [, name] of read('ssh/src/guard.rs').matchAll(/SendKind::\w+ => "([a-z_]+)"/g)) calls.add(`ssh ${name}`)
for (const [, name] of read('console/src/manager.rs').matchAll(/transport: Transport::Console,[^}]*? tool: "([a-z_]+)"/g)) calls.add(`console ${name}`)
for (const [, name] of read('web-tools/src/manager.rs').matchAll(/\btool: "([a-z_]+)",\n/g)) if (name !== 'ask_user') calls.add(`web ${name}`)
for (const [transport, file] of [['rdp', 'rdp-tools'], ['vnc', 'vnc-tools'], ['display', 'display-tools']])
  for (const [, name] of read(`${file}/src/manager.rs`).matchAll(/(?:\.input\(who,(?: name,| Some\(&s\.name\(\)\),)?|self\.gate\(s, who,) "([a-z_]+)"/g)) if (!['move', 'scroll'].includes(name)) calls.add(`${transport} ${name}`)
expect('the held calls with a name', [...CALLS].sort(), [...calls].sort())
for (const l of ['en', 'pl']) for (const c of calls) if (!catalogue(l).approvals.call[c.replace(' ', '_')]) wrong.push(`${l}: the call ${c} has no name`)
expect('a title in words', callTitle((k) => k, 'ssh run · rm -rf'), 'approvals.call.ssh_run · rm -rf')
expect('a title without a call', callTitle((k) => k, 'git clean'), 'git clean')

// ---- a number with its noun, in Polish too
expect('the forms of a counted noun', [1, 2, 4, 5, 11, 12, 14, 21, 22, 101, 102, 112].map(countForm), ['one', 'few', 'few', 'many', 'many', 'many', 'many', 'many', 'few', 'many', 'few', 'many'])

// ---- whose records go with a deleted system (registry.ts of the server, "Who may delete for everybody")
// Whole ids, as the core names the creator; the application's state also has the first 8 characters, which equal none.
const [A, B] = ['q7Zk2mVx9RtLw4NcB8sYp1HdE6uJf3Ga', 'q7Zk2mVxT5bWn0KrC2oXs8PvD4iQe7Mh']
const me = { id: A.slice(0, 8), user_id: A, roles: ['operator'] }
for (const [what, system, account, want] of [
  ['a manager deletes for everyone', { created_by: B }, { ...me, roles: ['manager'] }, 'all'],
  ["another person's system stays for the others", { created_by: B }, me, 'mine'],
  ['a system from the server stays, whoever attached it here', { created_by: A, adopted: true }, me, 'mine'],
  ["the person's own system goes for everyone", { created_by: A, adopted: false }, me, 'all'],
  ['a core that does not say where the system came from', { created_by: A }, me, 'unknown'],
  ['a system from before the person logged in', { created_by: 'user', adopted: false }, me, 'all'],
  ['a system an agent created', { created_by: 'claude:conv-demo', added_by_agent: {} }, me, 'unknown'],
]) expect(what, deleteReach(system, account), want)
expect('who deletes the entry of a host for everyone', [{ ...me, roles: ['manager'] }, { ...me, roles: ['admin'] }, me, null].map(deletesForAll), [true, true, false, false])

for (const w of wrong) console.error(`window words: ${w}`)
if (wrong.length) process.exit(1)
console.log(`window words OK: ${own.length} rules and ${listed.length} words of the catalogue have a kind with a name, ${ENDS.length + 8} ends of a desktop, ${DAYS.length + 1} days`)
