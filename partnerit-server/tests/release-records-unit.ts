// Unit check that releasing the records of a deleted account (`releaseRecordsOf`, run by the deletion of an account) leaves
// the rows a full rebuild of the read models gives: a store of several users with shared and private systems, host records
// reported by more than one of them, a core both speak for, notes that moved and a deletion that only now counts for
// everybody. Every run happens in a transaction that is rolled back. Run as `npx tsx tests/release-records-unit.ts`
// (DATABASE_URL set); one PASS/FAIL line per assertion.
import { asc, eq, like } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { MODEL_TABLES, rebuildModels, releaseRecordsOf } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { device, deletionAccepted, syncItem, user } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 1500)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const id = (n: string) => `b1530000-0000-4000-8000-0000000000${n}`
const [SHARED, PRIVATE, BOBS, DOOMED] = [id('01'), id('02'), id('03'), id('04')]
const [H_SHARED, H_PRIVATE, H_BOBS, H_CAROL] = [id('a1'), id('a2'), id('b1'), id('c1')]
const ALICE = 'user-of-rel-alice'
const BOB = 'user-of-rel-bob'
const CAROL = 'user-of-rel-carol'
const [A, B, C] = ['rel-alice', 'rel-bob', 'rel-carol']
const PERSON: Record<string, string> = { [A]: ALICE, [B]: BOB, [C]: CAROL }

class Rollback extends Error {}
let n = 0
async function put(tx: any, dev: string, stream: string, kind: string, payload: Record<string, unknown>): Promise<ModelItem> {
  const system = typeof payload.system_id === 'string' ? payload.system_id : null
  const host = typeof payload.host_id === 'string' ? payload.host_id : null
  const [row] = await tx.insert(syncItem).values({
    deviceId: dev, userId: PERSON[dev], stream, number: ++n, sha256: 'e'.repeat(64), kind, subject: stream === 'registry' ? (host ?? system) : system, object: stream === 'registry' ? (host ? system : null) : null, payload: { kind, ...payload },
  }).returning()
  return row as ModelItem
}

const at = (minute: number) => `2026-12-12T09:${String(minute).padStart(2, '0')}:00Z`
const created = (system: string, minute: number, name: string) => ({ at: at(minute), system_id: system, name, prefix: name.slice(0, 2), area: null, created_by: name })
const host = (h: string, minute: number, name: string) => ({ at: at(minute), host_id: h, machine_name: name, address: `${name}.example.test:22`, fingerprints: [{ kind: 'ssh-host-key', algorithm: 'ed25519', value: `SHA256:fake-${name}` }] })
const placed = (h: string, system: string, minute: number) => ({ at: at(minute), host_id: h, system_id: system })
const fact = (factId: string, system: string, h: string, value: string, minute: number) => ({ at: at(minute), system_id: system, fact_id: factId, host_id: h, fact: { id: factId, host_id: h, key: 'net.hostname', value, collector: 'linux.identity', command: 'read', collected_at: at(minute), confidence: 'read' } })
const note = (noteId: string, system: string, h: string, minute: number) => ({ at: at(minute), system_id: system, document_id: `host:${h}`, note_id: noteId, note: { id: noteId, document_id: `host:${h}`, kind: 'observation', text: 'fake note', basis: 'fake', author: 'claude:conv', created_at: at(minute), refs: [] } })
const reached = (h: string, instance: string, core: string, minute: number) => ({ at: at(minute), host_id: h, instance, core_host: core, account: 'ops' })
const nil = '00000000-0000-0000-0000-000000000000'

/** Every row of every model table and the stored payloads, in an order that does not depend on how they were written. */
async function snapshot(tx: any) {
  const out: Record<string, string[]> = {}
  for (const [i, table] of [...MODEL_TABLES, deletionAccepted].entries()) out[`table${i}`] = (await tx.select().from(table)).map((r: unknown) => JSON.stringify(r)).sort()
  out.items = (await tx.select().from(syncItem).where(like(syncItem.deviceId, 'rel-%')).orderBy(asc(syncItem.id))).map((r: any) => `${r.number}:${JSON.stringify(r.payload)}`)
  return out
}
/** Runs `fold` in a savepoint, reads the rows and takes it back. */
async function tried(tx: any, fold: (sp: any) => Promise<unknown>) {
  let out: Record<string, string[]> = {}
  try {
    await tx.transaction(async (sp: any) => {
      await fold(sp)
      out = await snapshot(sp)
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
  return out
}
const differ = (a: Record<string, string[]>, b: Record<string, string[]>) =>
  Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map((k) => `${k}: -${a[k]!.filter((r) => !b[k]!.includes(r)).join(' ')} +${b[k]!.filter((r) => !a[k]!.includes(r)).join(' ')}`).join('; ')

async function scenario(who: string, account: string) {
  try {
    await db.transaction(async (tx) => {
      for (const [dev, userId] of Object.entries(PERSON)) {
        await tx.insert(user).values({ id: userId, name: dev, email: `${dev}@example.test` })
        await tx.insert(device).values({ clientId: dev, name: dev, userId })
      }
      // Batch by batch, as the intake folds them.
      const upload = async (...items: Array<[string, string, string, Record<string, unknown>]>) => {
        const stored: ModelItem[] = []
        for (const item of items) stored.push(await put(tx, ...item))
        await applyItems(tx as never, stored)
      }
      await upload(
        [A, 'registry', 'system_created', created(SHARED, 0, 'billing')],
        [A, 'registry', 'system_created', created(PRIVATE, 1, 'private')],
        [A, 'registry', 'host_created', host(H_SHARED, 2, 'web01')],
        [A, 'registry', 'host_created', host(H_PRIVATE, 3, 'db01')],
        [A, 'registry', 'host_assigned', placed(H_SHARED, SHARED, 4)],
        [A, 'registry', 'host_assigned', placed(H_PRIVATE, PRIVATE, 5)],
        [A, 'registry', 'host_reached', reached(H_SHARED, 'core-shared', 'jump-alice', 6)],
        [A, 'kb', 'fact_added', fact('rel-f1', SHARED, H_SHARED, 'alice.example.test', 7)],
        [A, 'kb', 'fact_added', fact('rel-f2', nil, H_PRIVATE, 'db.example.test', 8)],
        // Alice names a system first that Bob creates.
        [A, 'kb', 'note_added', note('rel-n0', DOOMED, H_PRIVATE, 9)],
      )
      await upload(
        [B, 'registry', 'system_created', created(BOBS, 10, 'lab')],
        [B, 'registry', 'host_created', host(H_BOBS, 11, 'lab01')],
        [B, 'registry', 'host_assigned', placed(H_BOBS, BOBS, 12)],
        // Bob reports the shared system and machine after Alice.
        [B, 'registry', 'system_adopted', created(SHARED, 13, 'billing-bob')],
        [B, 'registry', 'system_renamed', { at: at(14), system_id: SHARED, name: 'Billing' }],
        [B, 'registry', 'host_created', host(H_SHARED, 15, 'web01-bob')],
        [B, 'registry', 'host_assigned', placed(H_SHARED, BOBS, 16)],
        [B, 'registry', 'production_mark_set', { at: at(17), host_id: H_SHARED, mark: 'confirmed' }],
        [B, 'registry', 'placement_scope_set', { at: at(18), host_id: H_SHARED, system_id: BOBS, scope: { namespaces: ['shop'] } }],
        [B, 'registry', 'host_reached', reached(H_BOBS, 'core-shared', 'jump-bob', 19)],
        [B, 'kb', 'fact_added', fact('rel-f3', SHARED, H_SHARED, 'bob.example.test', 20)],
        [B, 'kb', 'note_added', note('rel-n1', nil, H_SHARED, 21)],
        // Bob names Alice's private system in a note only: he is the next to report it.
        [B, 'kb', 'note_added', { ...note('rel-n2', PRIVATE, H_BOBS, 21), document_id: `system:${PRIVATE}`, note: { id: 'rel-n2', document_id: `system:${PRIVATE}`, kind: 'observation', text: 'fake note', basis: 'fake', created_at: at(21), refs: [] } }],
        [B, 'kb', 'host_placed', { at: at(22), system_id: SHARED, host_id: H_SHARED }],
        [B, 'kb', 'host_placed', { at: at(23), system_id: BOBS, from_system_id: SHARED, host_id: H_SHARED }],
        // Bob creates the system Alice only named: she is its first reporter, so his deletion is not for everybody.
        [B, 'registry', 'system_created', created(DOOMED, 24, 'doomed')],
      )
      await upload(
        [C, 'registry', 'system_adopted', created(SHARED, 25, 'billing-carol')],
        [C, 'registry', 'host_created', host(H_CAROL, 26, 'ci01')],
        [C, 'registry', 'host_assigned', placed(H_CAROL, SHARED, 27)],
        [C, 'kb', 'fact_added', fact('rel-f4', DOOMED, H_CAROL, 'ci.example.test', 28)],
      )
      await upload([B, 'registry', 'system_deleted', { at: at(30), system_id: DOOMED }])

      const before = await snapshot(tx)
      // The account goes as the server deletes one: the devices and the items stay.
      await tx.delete(user).where(eq(user.id, account))
      const released = await tried(tx, (sp) => releaseRecordsOf(sp as never, account))
      const rebuilt = await tried(tx, (sp) => rebuildModels(sp as never))
      check(differ(released, rebuilt) === '', `${who}: releasing the records of the deleted account gives the rows of a full rebuild`, differ(released, rebuilt))
      check(differ(before, rebuilt) !== '', `${who}: the deletion changes the models, so the comparison says something`)
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
}

await scenario('the first reporter of the shared records', ALICE)
await scenario('a later reporter with records of their own', BOB)
await scenario('a user who reported little first', CAROL)
await pool.end()
process.exit(fails ? 1 : 0)
