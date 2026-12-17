// No quantity limit on what an agent writes (owner's decision, 2026-12-17): a long note, many references, a long basis of a fact and
// a scope with many namespaces, regions and tags reach the read models whole and come back whole, also when another core reads them.
// The only bound is the item of the synchronisation queue. Run as `npx tsx tests/limits-check.ts` (DATABASE_URL set); every run
// happens in a transaction that is rolled back; one PASS/FAIL line per assertion.
import { eq } from 'drizzle-orm'
import { createDb, type Db } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { scopeOf } from '../server/lib/models/registry'
import { placementsOf } from '../server/lib/clusters'
import { describe } from '../server/lib/registry'
import type { ModelItem } from '../server/lib/models/util'
import { kbAgentFact, kbNote } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}

// The scope itself needs no database.
const many = (n: number, f: (i: number) => string) => Array.from({ length: n }, (_, i) => f(i))
const namespaces = many(60, (i) => `ns-${String(i).padStart(3, '0')}`)
const regions = many(12, (i) => `eu-west-${i + 1}`)
const tags = Object.fromEntries(many(60, (i) => [`Tag${String(i).padStart(3, '0')}`, `value-${i}`]))
const kept = scopeOf({ namespaces, regions, tags })
check(kept.namespaces.length === 60 && kept.regions.length === 12 && Object.keys(kept.tags).length === 60, 'a scope of 60 namespaces, 12 regions and 60 tags is kept whole', JSON.stringify([kept.namespaces.length, kept.regions.length, Object.keys(kept.tags).length]))
check(scopeOf({ namespaces: [...namespaces, 'Bad Name', 'ns-000'] }).namespaces.length === 60, 'a name of the wrong shape is still left out, and a repeated one counts once')

const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

class Rollback extends Error {}
async function inRollback(fn: (tx: any) => Promise<void>): Promise<void> {
  try {
    await db.transaction(async (tx) => {
      await fn(tx)
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
}

const SYSTEM = 'f01d0000-0000-4000-8000-0000000fa001'
const CLUSTER = 'f01d0000-0000-4000-8000-0000000fa002'
const HOST = 'f01d0000-0000-4000-8000-0000000fa003'
let id = 950_000_000
const item = (stream: string, number: number, kind: string, payload: Record<string, unknown>): ModelItem => ({
  id: ++id, deviceId: 'dev-limits', userId: 'user-limits', stream, number, sha256: 'a'.repeat(64), receivedAt: new Date('2026-12-17T10:00:00Z'),
  kind, subject: String(payload.host_id ?? payload.system_id), object: null, payload: stream === 'registry' ? { kind, ...payload } : payload, rejectedRule: null,
})

const text = 'A long observation about the system. '.repeat(2800) // about 100 kB
const basis = 'ran a command and read all of its output; '.repeat(1400) // about 60 kB
const refs = many(30, (i) => `service[unit-${i}]`)
const NOTE = 'f01d0000-0000-4000-8000-0000000fa0a1'
const FACT = 'f01d0000-0000-4000-8000-0000000fa0a2'
const AT = '2026-12-17T10:00:00Z'

await inRollback(async (tx) => {
  await applyItems(tx as Db, [
    item('registry', 1, 'system_created', { at: AT, system_id: SYSTEM, name: 'Limits', prefix: 'lim', area: null, created_by: 'ann' }),
    item('registry', 2, 'host_created', { at: AT, host_id: CLUSTER, machine_name: 'eks-prod', address: 'https://api.example.test:6443', fingerprints: [], kind: 'cluster' }),
    item('registry', 3, 'host_assigned', { at: AT, host_id: CLUSTER, system_id: SYSTEM }),
    item('registry', 4, 'placement_scope_set', { at: AT, host_id: CLUSTER, system_id: SYSTEM, scope: { namespaces } }),
    item('kb', 1, 'note_added', { at: AT, system_id: SYSTEM, document_id: `system:${SYSTEM}`, note_id: NOTE, note: { id: NOTE, document_id: `system:${SYSTEM}`, kind: 'observation', text, basis, author: 'claude:conv-example', created_at: AT, refs } }),
    item('kb', 2, 'agent_fact_added', { at: AT, system_id: SYSTEM, host_id: HOST, fact_id: FACT, fact: { id: FACT, host_id: HOST, key: 'service[nginx]', value: 'running', basis, protocol: 'ssh', author: 'claude:conv-example', recorded_at: AT } }),
  ])
  const [note] = await tx.select().from(kbNote).where(eq(kbNote.noteId, NOTE))
  check(note?.text === text && note?.basis === basis, `a note of ${text.length} characters with a basis of ${basis.length} is stored whole`, `${note?.text?.length} ${note?.basis?.length}`)
  check(Array.isArray(note?.refs) && note.refs.length === 30, 'with all of its 30 references', JSON.stringify(note?.refs?.length))
  const [fact] = await tx.select().from(kbAgentFact).where(eq(kbAgentFact.factId, FACT))
  check(fact?.basis === basis, 'the basis of a fact is stored whole', `${fact?.basis?.length}`)
  const placed = (await placementsOf(tx as Db, [CLUSTER])).get(CLUSTER)?.[0]
  check(placed?.scope.namespaces.length === 60, 'the 60 namespaces of a scope are stored whole', JSON.stringify(placed?.scope.namespaces.length))
  const down = await describe(tx as Db, { userId: 'user-limits', deviceId: 'dev-reader' }, SYSTEM, {})
  const sent = (down as any).notes?.find((n: any) => n.note_id === NOTE || n.id === NOTE)
  check(sent?.text === text && sent?.basis === basis && sent?.refs?.length === 30, 'and another core reads the whole note back', JSON.stringify(Object.keys(sent ?? {})))
})

await pool.end()
process.exit(fails > 0 ? 1 : 0)
