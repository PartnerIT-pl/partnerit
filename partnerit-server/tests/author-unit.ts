// Unit check that the author of a synchronised note or agent's fact is the person whose token brought it (server/lib/models/access.ts
// `authorOf`, used by the knowledge-base fold): an author `user:<account>` that names another account is stored as what it is,
// an item relayed by the sender, so a note or a fact written by one person never reaches the core of another as the other's
// own. A note of the sender's own account, an agent's author and a core uploading its owner's own notes (also ones it got from
// another core of the same person) keep their author. The download of a system shows the stored author, and the models of
// version 27 (items stored before) give the same rows by a rebuild. Every run happens in a transaction that is rolled back. Run as
// `npx tsx tests/author-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { ensureModelsReport } from '../server/lib/models/rebuild'
import { authorOf } from '../server/lib/models/access'
import type { ModelItem } from '../server/lib/models/util'
import { describe } from '../server/lib/registry'
import { kbAgentFact, kbNote, readModelState, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SYS = 'a0710000-0000-4000-8000-000000000001'
const HOST = 'a0710000-0000-4000-8000-0000000000a1'
const NOTES = Array.from({ length: 8 }, (_, i) => `a0710000-0000-4000-8000-0000000000b${i}`)
const FACTS = Array.from({ length: 3 }, (_, i) => `a0710000-0000-4000-8000-0000000000c${i}`)
const ALICE = 'user-of-alice-dev-1'
const BOB = 'user-of-bob-dev'

class Rollback extends Error {}
let n = 0
async function put(tx: any, device: string, kind: string, payload: Record<string, unknown>): Promise<ModelItem> {
  const [row] = await tx.insert(syncItem).values({
    deviceId: device, userId: device === 'alice-dev-1' ? ALICE : device === 'alice-dev-2' ? ALICE : BOB, stream: 'kb', number: ++n, sha256: 'c'.repeat(64), kind, subject: SYS, payload: { kind, ...payload },
  }).returning()
  return row as ModelItem
}
const note = (id: string, author: string, extra: Record<string, unknown> = {}) => ({
  seq: 1, at: '2026-12-12T10:00:00Z', system_id: SYS, document_id: `host:${HOST}`,
  note: { id, document_id: `host:${HOST}`, kind: 'observation', text: `text of ${id}`, basis: 'looked', author, created_at: '2026-12-12T10:00:00Z', refs: [], revision: 0, ...extra },
})
const agentFact = (id: string, author: string, key: string) => ({
  seq: 2, at: '2026-12-12T10:00:00Z', system_id: SYS, fact_id: id, host_id: HOST,
  fact: { id, host_id: HOST, subject: 'service', key, value: 'x', basis: 'looked', protocol: 'ssh', session: 's1', author, recorded_at: '2026-12-12T10:00:00Z' },
})

// The helper alone.
check(authorOf(`user:${ALICE}`, ALICE) === `user:${ALICE}` && authorOf('claude:conv-1', ALICE) === 'claude:conv-1' && authorOf(null, ALICE) === null, 'the sender\'s own author and an agent\'s author are kept')
check(authorOf(`user:${BOB}`, ALICE) === `relayed-by:${ALICE}` && authorOf('user:', ALICE) === `relayed-by:${ALICE}` && authorOf(`relayed-by:${BOB}`, ALICE) === `relayed-by:${ALICE}`, 'an author that names another account, or says it relayed for one, is the sender\'s relay')

const seen = { notes: {} as Record<string, string | null>, facts: {} as Record<string, string | null>, described: {} as Record<string, string | null>, uploaded: {} as Record<string, [string | null, boolean]>, describedFacts: {} as Record<string, string | null>, rebuilt: {} as Record<string, string | null> }
try {
  await db.transaction(async (tx) => {
    const items = [
      // The person's core is the first to report the host, so the host is placed in the system by its owner.
      await put(tx, 'alice-dev-1', 'fact_added', { seq: 0, at: '2026-12-12T09:00:00Z', system_id: SYS, fact_id: 'au-f0', host_id: HOST, fact: { id: 'au-f0', host_id: HOST, key: 'net.hostname', value: 'srv.example.test', collector: 'linux.identity', command: 'read', collected_at: '2026-12-12T09:00:00Z', confidence: 'read' } }),
      await put(tx, 'alice-dev-1', 'note_added', note(NOTES[0]!, `user:${ALICE}`)),
      await put(tx, 'bob-dev', 'note_added', note(NOTES[1]!, `user:${ALICE}`)),
      await put(tx, 'bob-dev', 'note_added', note(NOTES[2]!, `user:${BOB}`)),
      await put(tx, 'bob-dev', 'note_added', note(NOTES[3]!, 'claude:conv-9')),
      // A core of the same person uploads a note the person's other core wrote: the same account, the same author.
      await put(tx, 'alice-dev-2', 'note_added', note(NOTES[4]!, `user:${ALICE}`)),
      // A later version of the person's own note from the other core keeps the author; a version by another person is a note of that person's.
      await put(tx, 'alice-dev-2', 'note_edited', note(NOTES[0]!, `user:${ALICE}`, { text: 'edited by the person', revision: 1, edited_at: '2026-12-12T11:00:00Z' })),
      await put(tx, 'bob-dev', 'note_edited', note(NOTES[0]!, `user:${ALICE}`, { text: 'edited by somebody else', revision: 5, edited_at: '2026-12-12T12:00:00Z' })),
      // The identifier of the copy that a merge gives a note can be computed: another account takes it first, with the agent's author.
      await put(tx, 'bob-dev', 'note_added', note(NOTES[5]!, 'claude:conv-1', { text: 'planted' })),
      await put(tx, 'alice-dev-1', 'note_added', note(NOTES[5]!, 'claude:conv-1', { text: 'the copy' })),
      await put(tx, 'alice-dev-2', 'note_edited', note(NOTES[5]!, 'claude:conv-1', { text: 'the copy, later', revision: 1, edited_at: '2026-12-12T11:00:00Z' })),
      await put(tx, 'bob-dev', 'note_deleted', note(NOTES[5]!, 'claude:conv-1', { text: '', basis: '', deleted_at: '2026-12-12T13:00:00Z' })),
      await put(tx, 'bob-dev', 'agent_fact_added', agentFact(FACTS[0]!, `user:${ALICE}`, 'svc[nginx].role')),
      await put(tx, 'bob-dev', 'agent_fact_added', agentFact(FACTS[1]!, `user:${BOB}`, 'svc[nginx].owner')),
      await put(tx, 'bob-dev', 'agent_fact_added', agentFact(FACTS[2]!, 'claude:conv-9', 'svc[nginx].version')),
    ]
    await applyItems(tx as never, items)
    for (const r of await tx.select().from(kbNote)) seen.notes[`${r.noteId}/${r.userId}`] = r.author
    for (const r of await tx.select().from(kbAgentFact)) seen.facts[`${r.key}`] = `${r.author}|${r.person}`
    const down = await describe(tx as never, { userId: 'user-of-reader', deviceId: 'reader-dev' }, SYS, {})
    for (const x of (await describe(tx as never, { userId: BOB, deviceId: 'bob-dev' }, SYS, {})).notes) seen.uploaded[`${x.note_id}/${x.account}`] = [x.text, x.own]
    for (const x of down.notes) seen.described[`${x.note_id}/${x.account}`] = x.author
    for (const x of down.agent_facts) seen.describedFacts[x.key] = x.author

    // The models as version 28 made them hold the claim as it was written; the rebuild gives the stored items the rule.
    await tx.update(kbNote).set({ author: `user:${ALICE}` }).where(eq(kbNote.noteId, NOTES[1]!))
    await tx.update(kbAgentFact).set({ author: `user:${ALICE}` }).where(eq(kbAgentFact.key, 'svc[nginx].role'))
    await tx.insert(readModelState).values({ name: 'sync-models', version: 28 }).onConflictDoUpdate({ target: readModelState.name, set: { version: 28 } })
    const report = await ensureModelsReport(tx as never)
    check(report !== null && report.skipped === 0, 'models of version 28 are rebuilt without skipping an item', JSON.stringify(report))
    for (const r of await tx.select().from(kbNote)) seen.rebuilt[`${r.noteId}/${r.userId}`] = r.author
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
const N = (i: number, user: string) => `${NOTES[i]}/${user}`
check(seen.notes[N(0, ALICE)] === `user:${ALICE}` && seen.notes[N(4, ALICE)] === `user:${ALICE}`, 'the notes of the person\'s own cores keep their author, also one the other core uploaded', JSON.stringify(seen.notes))
check(seen.notes[N(1, BOB)] === `relayed-by:${BOB}`, 'a note that claims the author of another account is stored as the sender\'s relay', String(seen.notes[N(1, BOB)]))
check(seen.notes[N(2, BOB)] === `user:${BOB}` && seen.notes[N(3, BOB)] === 'claude:conv-9', 'the sender\'s own author and an agent\'s author are kept', JSON.stringify(seen.notes))
check(seen.facts['svc[nginx].role'] === `relayed-by:${BOB}|false` && seen.facts['svc[nginx].owner'] === `user:${BOB}|true` && seen.facts['svc[nginx].version'] === 'claude:conv-9|false', 'an agent\'s fact is stored with the same rule, and only the sender\'s own is the person\'s', JSON.stringify(seen.facts))
check(seen.described[N(0, ALICE)] === `user:${ALICE}` && seen.described[N(1, BOB)] === `relayed-by:${BOB}` && Object.keys(seen.describedFacts).length === 0, 'the download shows no note as the person\'s that another account brought, and none of the agents\' facts that another account stated about the host (they are not the first reporter\'s)', JSON.stringify([seen.described, seen.describedFacts]))
check(seen.uploaded[N(1, BOB)]?.[1] === true && seen.uploaded[N(3, BOB)]?.[1] === true && seen.uploaded[N(4, ALICE)]?.[1] === false, 'the download says which account uploaded each note, whatever author it names, and whether it is the reader\'s', JSON.stringify(seen.uploaded))
check(JSON.stringify([N(5, ALICE), N(5, BOB), N(0, ALICE), N(0, BOB)].map((k) => seen.uploaded[k])) === JSON.stringify([['the copy, later', false], [null, true], ['edited by the person', false], ['edited by somebody else', true]]),
  'an identifier that another account took first, changed or deleted keeps nobody\'s note out: each account has its own', JSON.stringify(seen.uploaded))
const sorted = (o: Record<string, unknown>) => JSON.stringify(Object.entries(o).sort(([a], [b]) => a.localeCompare(b)))
check(sorted(seen.rebuilt) === sorted(seen.notes), 'the rebuild of the models of version 28 gives the rows the intake gives', JSON.stringify([seen.rebuilt, seen.notes]))
await pool.end()
process.exit(fails ? 1 : 0)
