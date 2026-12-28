// The context of an incident (agent_tool, command, subject, excerpt) end to end through the database, without the HTTP layer:
// intake with bad fields and with a secret in the excerpt, the list and the detail as a manager and as operators, the
// carry-over of incidents whose items arrived before the context was folded.
// Run by tests/e2e.sh as `npx tsx tests/incident-context-check.ts` (DATABASE_URL set); prints one PASS/FAIL line per assertion.
import { eq, sql } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { incident, readModelState } from '../server/db/schema'
import { ensureModels, MODELS_VERSION } from '../server/lib/models/rebuild'
import { incidentDetail, listIncidents } from '../server/lib/manager/incidents'
import { NotFound, type Scope } from '../server/lib/manager/common'
import { parseBatch, storeBatch } from '../server/lib/sync'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

/** JSON with the keys in order: jsonb does not keep the order a payload had. */
const canon = (value: unknown): string => JSON.stringify(value, (_k, v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v))
const sha = (n: number) => n.toString(16).padStart(64, '0')
const EXC = { text: '# notes\nFIRST=ghp_[REDACTED:github-token:1]\nend\n', marker: { start: 18, end: 43 }, first_line: 1, cut_start: false, cut_end: false }
const record = (id: string, extra: Record<string, unknown>) => ({
  v: 1, kind: 'incident', incident_id: id, id, who: { user: 'user-fake-1', conversation: 'conv-1' }, where: { system: 'sys-1', host: 'host-1', session: 'sess-1' },
  detected_at: '2026-12-17T09:00:00.000Z', route: 'claude_code_tool', rule: 'text.secret.github.token', secret_type: 'github-token', marker: '[REDACTED:github-token:1]',
  location: { origin: { kind: 'agent_hook', tool: 'Read' } }, reached: { model: 'yes', host: 'no', disk: 'unknown' }, state: { state: 'open' }, occurrences: 1, ...extra,
})
const CONSENT = { by: 'user-fake-1', at: '2026-12-17T09:05:00.000Z' }
const payloads = [
  record('inc-ctx-full', { agent_tool: 'Read', subject: { kind: 'file', text: '/w/notes.txt' }, excerpt: EXC }),
  record('inc-ctx-missing', { route: 'command', command: 'held', agent_tool: 'Bash', subject: { kind: 'command', text: 'cat notes.txt' }, excerpt_missing: 'no_range' }),
  record('inc-ctx-old', {}),
  record('inc-ctx-prompt', { route: 'user_prompt', reached: { model: 'no', host: 'no', disk: 'unknown' } }),
  // The person allowed the blocked message: the same incident again, whole, with a later number.
  record('inc-ctx-prompt', { route: 'user_prompt', sent_with_consent: CONSENT }),
  record('inc-ctx-bad', { command: 'a-later-value', agent_tool: 'x'.repeat(201), subject: { kind: 'file', text: 'y'.repeat(501) }, excerpt: { ...EXC, marker: { start: 18, end: 999 } } }),
  // A secret in the context is still refused with the whole item: the check looks at every field. Assembled here so that this file holds no token.
  record('inc-ctx-leak', { agent_tool: 'Read', excerpt: { ...EXC, text: `Authorization: ${['Bea', 'rer'].join('')} ${'f'.repeat(24)}\n`, marker: { start: 0, end: 5 } } }),
]
const who = { userId: 'user-fake-1', deviceId: 'dev-ctx-1' }
const outcome = await storeBatch(db, who, parseBatch({ v: 1, stream: 'incidents', items: payloads.map((payload, i) => ({ number: i + 1, sha256: sha(i + 1), payload })) }))
check(!outcome.gap && outcome.results.map((r) => r.status).join() === 'stored,stored,stored,stored,stored,stored,rejected', 'the incidents are stored; the one with a secret in its excerpt is refused', JSON.stringify(outcome))

const manager: Scope = { db, userId: 'user-manager', all: true }
const owner: Scope = { db, userId: 'user-fake-1', all: false }
const stranger: Scope = { db, userId: 'user-fake-2', all: false }
const detailOf = async (scope: Scope, id: string) => (await incidentDetail(scope, who.deviceId, id)).incident as Record<string, unknown>

const full = await detailOf(manager, 'inc-ctx-full')
check(canon(full.excerpt) === canon(EXC) && full.agent_tool === 'Read' && JSON.stringify(full.subject) === '{"kind":"file","text":"/w/notes.txt"}' && full.has_excerpt === true && full.excerpt_missing === null, 'the detail returns agent_tool, subject, excerpt and has_excerpt', JSON.stringify(full))
const missing = await detailOf(manager, 'inc-ctx-missing')
check(missing.excerpt === null && missing.excerpt_missing === 'no_range' && missing.has_excerpt === false && missing.agent_tool === 'Bash', 'without an excerpt the detail gives the reason', JSON.stringify(missing))
const old = await detailOf(manager, 'inc-ctx-old')
check(old.excerpt === null && old.excerpt_missing === null && old.agent_tool === null && old.subject === null && old.has_excerpt === false, 'an incident without the fields stays valid and shows none', JSON.stringify(old))
const prompt = await detailOf(manager, 'inc-ctx-prompt')
check(canon(prompt.sent_with_consent) === canon(CONSENT) && (prompt.reached as Record<string, unknown>).model === 'yes' && old.sent_with_consent === null, 'the detail says who allowed a blocked message and when; null for any other incident', JSON.stringify(prompt))
const bad = await detailOf(manager, 'inc-ctx-bad')
check(bad.rule === 'text.secret.github.token' && bad.agent_tool === null && bad.subject === null && bad.excerpt === null && bad.excerpt_missing === 'other', 'bad optional fields are dropped and the incident is kept', JSON.stringify(bad))
const leak = await detailOf(manager, 'inc-ctx-leak')
check(leak.state === 'rejected' && leak.excerpt === null && leak.agent_tool === null && !JSON.stringify(leak).includes('ffffffff'), 'the refused incident shows no context and no secret')

const list = await listIncidents(manager, {})
const row = (list.items as Array<Record<string, unknown>>).find((r) => r.incident_id === 'inc-ctx-full')
check(row?.has_excerpt === true && row.agent_tool === 'Read' && !('excerpt' in row) && !('excerpt_missing' in row) && JSON.stringify(row.subject) === '{"kind":"file","text":"/w/notes.txt"}', 'the list has the tool, the subject and has_excerpt, but not the excerpt', JSON.stringify(row))

check(canon((await detailOf(owner, 'inc-ctx-full')).excerpt) === canon(EXC), 'the operator who uploaded the incident sees its excerpt')
const commands = (list.items as Array<Record<string, unknown>>).filter((r) => String(r.incident_id).startsWith('inc-ctx-')).map((r) => `${r.incident_id}=${r.command}`).sort().join()
check(commands === 'inc-ctx-bad=null,inc-ctx-full=null,inc-ctx-leak=null,inc-ctx-missing=held,inc-ctx-old=null,inc-ctx-prompt=null' && missing.command === 'held' && old.command === null && bad.command === null,
  'the list and the detail say what became of the command; null for an older incident and an unknown value', commands)
let refusal: unknown
try { await incidentDetail(stranger, who.deviceId, 'inc-ctx-full') } catch (e) { refusal = e }
check(refusal instanceof NotFound, 'another operator gets not found for the detail, with no context in the error', String(refusal))
const strangerList = await listIncidents(stranger, {})
check(strangerList.total === 0 && !JSON.stringify(strangerList).includes('REDACTED') && !JSON.stringify(strangerList).includes('notes.txt'), 'another operator\'s list holds none of the incidents or their context')

// Incidents whose items arrived before the context was folded: the payload is still there, the rebuild at the migration step fills the column.
await db.update(incident).set({ context: null })
await db.delete(readModelState).where(eq(readModelState.name, 'sync-models'))
check((await db.select({ n: sql<number>`count(*)::int` }).from(incident).where(sql`${incident.context} is not null`))[0]!.n === 0, 'the context column is empty (as after the migration adds it)')
await ensureModels(db)
const carried = await detailOf(manager, 'inc-ctx-full')
check(canon(carried.excerpt) === canon(EXC) && carried.agent_tool === 'Read', 'the migration step\'s rebuild shows the context of incidents stored earlier', JSON.stringify(carried))

// A server that did not know `command` stored the item and folded the rest: the next version of the models gives the value.
await db.update(incident).set({ context: sql`${incident.context} - 'command'` })
await db.update(readModelState).set({ version: 17 }).where(eq(readModelState.name, 'sync-models'))
check((await detailOf(manager, 'inc-ctx-missing')).command === null && MODELS_VERSION > 17 && (await ensureModels(db)) !== null && (await detailOf(manager, 'inc-ctx-missing')).command === 'held', 'an incident stored before the server knew `command` gets it at the migration step')

// The same for a server that did not know `sent_with_consent`.
await db.update(incident).set({ context: sql`${incident.context} - 'sent_with_consent'` })
await db.update(readModelState).set({ version: 40 }).where(eq(readModelState.name, 'sync-models'))
await ensureModels(db)
check(canon((await detailOf(manager, 'inc-ctx-prompt')).sent_with_consent) === canon(CONSENT), 'a consent stored before the server knew the field is shown after the migration step')

await pool.end()
process.exit(fails > 0 ? 1 : 0)
