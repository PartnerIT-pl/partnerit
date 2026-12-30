// Unit check of a way into a host that a person deleted completely (server/lib/models/access-deletions.ts): what this user's
// devices sent about it goes from the rows and the stored items, whatever arrives first; another user's facts stay; a later
// statement counts; the user's other devices are told; a server that did not know the kind does it after its update. The runs
// happen in a transaction that is rolled back, but for the one with two connections, which removes what it wrote. Run as
// `npx tsx tests/access-deletion-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq, inArray, like } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { MODEL_TABLES, rebuildModels } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { describe } from '../server/lib/registry'
import { indexOf, storeBatch } from '../server/lib/sync'
import { kbAccessDeleted, kbAgentFact, kbFact, kbFactGone, syncItem, user } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 900)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SYS = 'f3000000-0000-4000-8000-000000000001'
const HOST = 'f3000000-0000-4000-8000-0000000000a1'
const OTHER = 'f3000000-0000-4000-8000-0000000000a2'
const NIL = '00000000-0000-0000-0000-000000000000'
// Two devices of Ann, one of Bob.
const [A1, A2, B] = ['dev-ad-a1', 'dev-ad-a2', 'dev-ad-b']
const PERSON: Record<string, string> = { [A1]: 'user-of-ad-ann', [A2]: 'user-of-ad-ann', [B]: 'user-of-ad-bob' }
const at = (minute: number) => `2026-12-20T10:${String(minute).padStart(2, '0')}:00.000Z`

class Rollback extends Error {}
async function inRollback<T>(fn: (tx: any) => Promise<T>): Promise<T> {
  let out: T | undefined
  try {
    await db.transaction(async (tx) => {
      out = await fn(tx)
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
  return out!
}

interface Draft { device: string; stream: 'registry' | 'kb'; kind: string; payload: Record<string, unknown> }
let n = 0
async function store(tx: any, list: Draft[]): Promise<ModelItem[]> {
  const out: ModelItem[] = []
  for (const d of list) {
    const payload = { kind: d.kind, ...d.payload }
    const ix = indexOf(d.stream, { number: ++n, sha256: 'e'.repeat(64), payload })
    const [row] = await tx.insert(syncItem).values({ deviceId: d.device, userId: PERSON[d.device], stream: d.stream, number: n, sha256: 'e'.repeat(64), ...ix, payload }).returning()
    out.push(row as ModelItem)
  }
  return out
}
const reg = (device: string, kind: string, minute: number, payload: Record<string, unknown>): Draft => ({ device, stream: 'registry', kind, payload: { at: at(minute), ...payload } })
const kb = (device: string, kind: string, minute: number, payload: Record<string, unknown>): Draft => ({ device, stream: 'kb', kind, payload: { at: at(minute), ...payload } })
const fact = (device: string, id: string, key: string, value: unknown, minute: number, host = HOST) =>
  kb(device, 'fact_added', minute, { system_id: NIL, fact_id: id, host_id: host, fact: { id, host_id: host, key, value, collector: 'connection.web', command: 'opened the panel', collected_at: at(minute), confidence: 'read' } })
const said = (device: string, id: string, key: string, value: unknown, minute: number, system = NIL, author = 'claude:conv') =>
  kb(device, 'agent_fact_added', minute, { system_id: system, fact_id: id, host_id: HOST, fact: { id, host_id: HOST, subject: 'network', key, value, basis: 'read on the page', protocol: 'web', session: null, author, recorded_at: at(minute) } })
const gone = (device: string, id: string, key: string, minute: number) => kb(device, 'fact_gone', minute, { system_id: NIL, fact_id: id, host_id: HOST, key, collector: 'connection.web', gone_at: at(minute) })
const deleted = (device: string, entry: string, minute: number, host = HOST) => kb(device, 'access_entry_deleted', minute, { system_id: NIL, document_id: `host:${host}`, host_id: host, protocol: 'web', entry, deleted_at: at(minute) })

const records: Draft[] = [
  reg(A1, 'system_created', 0, { system_id: SYS, name: 'Shared', prefix: 'shr', areas: [], created_by: 'ann' }),
  reg(A1, 'host_created', 1, { host_id: HOST, machine_name: 'switch1', address: 'switch1.example.test:22' }),
  reg(A1, 'host_assigned', 2, { host_id: HOST, system_id: SYS }),
]
const PANEL = 'https://panel.example.test'
const of: Record<string, Draft[]> = {
  // The first device: the entry in two places, a history, and another entry whose id begins the same.
  first: [
    fact(A1, 'ad-f1', 'access.web[panel].url', PANEL, 3), fact(A1, 'ad-f2', 'access.web[panel].url', `${PANEL}/new`, 4),
    said(A1, 'ad-s1', 'access.web[panel].label', 'Panel example', 5), said(A1, 'ad-s2', 'access.web[panel].product', 'Panel product', 5, SYS),
    said(A1, 'ad-s3', 'access.web[panel].retired', true, 6, NIL, `user:${PERSON[A1]}`),
    fact(A1, 'ad-k1', 'access.web[panel2].url', 'https://stays.example.test', 5), fact(A1, 'ad-k2', 'host.name', 'switch1', 5),
  ],
  mark: [deleted(A1, 'panel', 30)],
  // The second one was offline: older statements, a report after the mark that an older fact is gone, and what counts again.
  second: [
    fact(A2, 'ad-f3', 'access.web[panel].url', `${PANEL}/other`, 7), said(A2, 'ad-s4', 'access.web[panel].label', 'Panel offline', 8), gone(A2, 'ad-f3', 'access.web[panel].url', 40),
    fact(A2, 'ad-l1', 'access.web[panel].last_used', '2026-12-20', 41), said(A2, 'ad-l2', 'access.web[panel].account', 'admin', 42),
  ],
  bob: [fact(B, 'ad-b1', 'access.web[panel].url', `${PANEL}/bob`, 9), said(B, 'ad-b2', 'access.web[panel].label', 'Panel of Bob', 9)],
}

/** Every row of every model table, and the stored payloads. */
async function snapshot(tx: any) {
  const rows: string[] = []
  for (const [i, table] of MODEL_TABLES.entries()) rows.push(...(await tx.select().from(table)).map((r: unknown) => `${i}:${JSON.stringify(r)}`).sort())
  return rows.join('\n')
}
const ids = async (tx: any) => [
  ...(await tx.select({ id: kbFact.factId }).from(kbFact).where(eq(kbFact.hostId, HOST))), ...(await tx.select({ id: kbAgentFact.factId }).from(kbAgentFact).where(eq(kbAgentFact.hostId, HOST))),
].map((r: any) => r.id).sort().join(',')
const payloads = async (tx: any, users: string[]) => JSON.stringify((await tx.select({ p: syncItem.payload }).from(syncItem).where(inArray(syncItem.userId, users))).map((r: any) => r.p))

const orders: string[][] = [['first', 'second', 'bob', 'mark'], ['mark', 'bob', 'second', 'first'], ['second', 'mark', 'first', 'bob'], ['bob', 'first', 'mark', 'second']]
const seen = new Set<string>()
for (const order of orders) {
  for (const single of [false, true]) {
    await inRollback(async (tx) => {
      await applyItems(tx, await store(tx, records))
      for (const name of order) {
        const items = await store(tx, single && name === 'second' ? [...of[name]!].reverse() : of[name]!)
        if (single) for (const item of items) await applyItems(tx, [item])
        else await applyItems(tx, items)
      }
      const left = await ids(tx)
      const text = await payloads(tx, [PERSON[A1]!])
      const marksOfGone = (await tx.select().from(kbFactGone).where(eq(kbFactGone.userId, PERSON[A1]!))).length
      seen.add(`${left}|${marksOfGone}`)
      const name = `${order.join(', ')}${single ? ', one item at a time' : ''}`
      check(left === 'ad-b1,ad-b2,ad-k1,ad-k2,ad-l1,ad-l2' && marksOfGone === 0, `${name}: the user's older statements are gone, the later ones and Bob's stay`, `${left} ${marksOfGone}`)
      check(!text.includes('panel.example.test') && !text.includes('Panel ') && text.includes('stays.example.test'), `${name}: nothing of the entry is left in the user's stored items`, text)
      const before = await snapshot(tx)
      await rebuildModels(tx as never)
      check((await snapshot(tx)) === before, `${name}: a rebuild gives the same rows`)
    })
  }
}
check(seen.size === 1, 'the order of arrival makes no difference', [...seen].join(' / '))

await inRollback(async (tx) => {
  for (const u of new Set(Object.values(PERSON))) await tx.insert(user).values({ id: u, name: u, email: `${u}@example.test`, role: u === PERSON[B] ? 'admin' : 'user' })
  await applyItems(tx, await store(tx, [...records, ...of.first!, ...of.bob!]))
  // Neither a manager's mark nor one for another host or entry takes anything of Ann's.
  await applyItems(tx, await store(tx, [deleted(B, 'panel', 30), deleted(A1, 'panel', 30, OTHER), deleted(A1, 'pane_', 30), deleted(A1, 'Pan el', 30)]))
  check((await ids(tx)) === 'ad-f1,ad-f2,ad-k1,ad-k2,ad-s1,ad-s2,ad-s3', "an administrator's deletion takes only what they sent", await ids(tx))
  await applyItems(tx, await store(tx, of.mark!))
  const mine = await describe(tx, { userId: PERSON[A1]!, deviceId: A2 }, SYS, {})
  check(JSON.stringify(mine.access_deletions) === JSON.stringify([{ host_id: HOST, protocol: 'web', entry: 'panel', deleted_at: at(30) }]), "the user's other device is told of the deletion", JSON.stringify(mine.access_deletions))
  check(!JSON.stringify([mine.facts, mine.agent_facts]).includes('panel.example.test') && mine.facts.items.length === 2, 'and gets nothing of the entry')
  const bobs = await describe(tx, { userId: PERSON[B]!, deviceId: B }, SYS, {})
  check(bobs.access_deletions.length === 1 && (await describe(tx, { userId: 'user-of-ad-carol', deviceId: 'dev-ad-c' }, SYS, {})).access_deletions.length === 0, 'another user is told of their own deletions only')
  check((await describe(tx, { userId: PERSON[A1]!, deviceId: A2 }, SYS, { page: '2' })).access_deletions.length === 0, 'the first page has them')
  // A deleted host takes the mark along.
  await applyItems(tx, await store(tx, [reg(A1, 'host_unassigned', 50, { host_id: HOST, system_id: SYS }), reg(A1, 'host_deleted', 51, { host_id: HOST, deleted_by: 'ann' })]))
  check((await tx.select().from(kbAccessDeleted).where(eq(kbAccessDeleted.hostId, HOST))).length === 0, 'the deletion of the host removes the mark')
  const before = await snapshot(tx)
  await rebuildModels(tx as never)
  check((await snapshot(tx)) === before, 'a rebuild after the deletion of the host gives the same rows')
})

// A server that does not know the kind yet: it stores the item as any other, so the queue goes on, and folds nothing. The rebuild that
// follows its update does what the item says.
await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, [...records, ...of.first!]))
  await store(tx, of.mark!)
  check((await ids(tx)).includes('ad-f1'), 'a server without the rule keeps the facts')
  await rebuildModels(tx as never)
  check((await ids(tx)) === 'ad-k1,ad-k2' && !(await payloads(tx, [PERSON[A1]!])).includes('panel.example.test'), 'its update deletes them', await ids(tx))
  const answer = await storeBatch(tx as never, { userId: PERSON[A1]!, deviceId: 'dev-ad-new' }, { stream: 'kb', items: [{ number: 1, sha256: 'a'.repeat(64), payload: { kind: 'a_kind_of_tomorrow', at: at(1), system_id: NIL, document_id: `host:${HOST}` } }, { number: 2, sha256: 'b'.repeat(64), payload: fact(A1, 'ad-n1', 'host.name', 'x', 2).payload }] })
  check(answer.gap === false && answer.acked === 2 && answer.results.every((r) => r.status === 'stored'), 'an item of an unknown kind is stored and the stream goes on', JSON.stringify(answer))
})

// Two devices of the user at the same moment: neither sees the other's item when it is stored.
{
  const other = createDb(url)
  let release = () => {}
  const held = new Promise<void>((resolve) => { release = resolve })
  let folded = () => {}
  const ready = new Promise<void>((resolve) => { folded = resolve })
  const slow = db.transaction(async (tx) => {
    await applyItems(tx as never, await store(tx, [said(A2, 'ad-c1', 'access.web[race].url', PANEL, 3, SYS)]))
    folded()
    await held
  })
  await ready
  const quick = other.db.transaction(async (tx) => applyItems(tx as never, await store(tx, [deleted(A1, 'race', 30)])))
  await new Promise((resolve) => setTimeout(resolve, 500))
  release()
  await Promise.all([slow, quick])
  check((await ids(db)) === '', 'a deletion and an older fact that are stored at the same time', await ids(db))
  await db.delete(syncItem).where(like(syncItem.deviceId, 'dev-ad-%'))
  await rebuildModels(db)
  await other.pool.end()
}

await pool.end()
process.exit(fails > 0 ? 1 : 0)
