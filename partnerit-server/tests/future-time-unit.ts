// Unit check of the bound on client-chosen times in the shared models (server/lib/models/util.ts `whenBy`): the rows of
// "the latest wins" cannot be held by a time in the far future, a time in the past or a few minutes ahead is kept, and a
// rebuild repairs a row stored with such a time. Every run happens in a transaction that is rolled back. Run as
// `npx tsx tests/future-time-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { desc, eq } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { rebuildModels } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { kbAgentFact, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SYSTEM = 'f7100000-0000-4000-8000-000000000001'
const HOST = 'f7100000-0000-4000-8000-0000000000a1'
const FAR = '2999-01-01T00:00:00Z'
let n = 0
class Rollback extends Error {}

async function put(tx: any, device: string, stream: string, kind: string, payload: Record<string, unknown>): Promise<ModelItem> {
  const number = ++n
  const [row] = await tx.insert(syncItem).values({ deviceId: device, userId: `user-of-${device}`, stream, number, sha256: 'd'.repeat(64), kind, subject: SYSTEM, payload: { kind, ...payload } }).returning()
  return row as ModelItem
}
const fact = (id: string, value: string, at: string) => ({
  seq: 1, at, system_id: SYSTEM, fact_id: id, host_id: HOST,
  fact: { id, host_id: HOST, subject: 'service', key: 'svc[nginx].role', value, basis: 'systemctl status nginx', protocol: 'ssh', session: 'ai-web01', author: 'claude:conv-1', recorded_at: at },
})
// What a reader gets of the key: the latest row of any user (the rows are kept per user).
const roleOf = async (tx: any) => (await tx.select().from(kbAgentFact).where(eq(kbAgentFact.hostId, HOST)).orderBy(desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId)))[0]

try {
  await db.transaction(async (tx) => {
    const soon = (ms: number) => new Date(Date.now() + ms).toISOString()
    // An operator writes a fact dated far ahead; another operator writes the same key a moment later with an honest time.
    const evil = await put(tx, 'dev-evil', 'kb', 'agent_fact_added', fact('f7100000-0000-4000-8000-0000000000f1', 'planted', FAR))
    await applyItems(tx, [evil])
    const honest = await put(tx, 'dev-honest', 'kb', 'agent_fact_added', fact('f7100000-0000-4000-8000-0000000000f2', 'honest', soon(1000)))
    await applyItems(tx, [honest])
    check((await roleOf(tx))?.value?.v === 'honest', 'a fact dated far ahead does not hold the key: a later honest fact replaces it', JSON.stringify((await roleOf(tx))?.value))
    check((await roleOf(tx))?.recordedAt.getFullYear() < 2100, 'the stored time of an honest fact is its own')

    // Offline client: an older change arrives after a newer one and still loses by its time.
    await tx.delete(kbAgentFact)
    const newer = await put(tx, 'dev-a', 'kb', 'agent_fact_added', fact('f7100000-0000-4000-8000-0000000000f3', 'newer', '2026-12-12T11:00:00Z'))
    const older = await put(tx, 'dev-b', 'kb', 'agent_fact_added', fact('f7100000-0000-4000-8000-0000000000f4', 'older', '2026-12-12T09:00:00Z'))
    await applyItems(tx, [newer])
    await applyItems(tx, [older])
    check((await roleOf(tx))?.value?.v === 'newer' && (await roleOf(tx))?.recordedAt.toISOString() === '2026-12-12T11:00:00.000Z', 'an older change that arrives later still orders by its own time')

    // A clock a few minutes fast is kept as sent.
    await tx.delete(kbAgentFact)
    const ahead = new Date(Date.now() + 5 * 60_000)
    const fast = await put(tx, 'dev-c', 'kb', 'agent_fact_added', fact('f7100000-0000-4000-8000-0000000000f5', 'fast clock', ahead.toISOString()))
    await applyItems(tx, [fast])
    check((await roleOf(tx))?.recordedAt.getTime() === ahead.getTime(), 'a time five minutes ahead (a clock a little wrong) is kept')

    // A registry name dated far ahead does not hold the name; a rebuild repairs a row that holds it.
    await tx.delete(kbAgentFact)
    const created = await put(tx, 'dev-a', 'registry', 'system_created', { at: '2026-12-12T10:00:00Z', system_id: SYSTEM, name: 'Original', prefix: 'orig', area: null, created_by: 'ann' })
    const planted = await put(tx, 'dev-evil', 'registry', 'system_renamed', { at: FAR, system_id: SYSTEM, name: 'Planted' })
    await applyItems(tx, [created, planted])
    const [afterPlant] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SYSTEM))
    check(afterPlant?.name === 'Planted' && afterPlant.nameAt.getFullYear() < 2100, 'a rename dated far ahead is stored with the time it was received')
    const honestRename = await put(tx, 'dev-honest', 'registry', 'system_renamed', { at: soon(1000), system_id: SYSTEM, name: 'Honest' })
    await applyItems(tx, [honestRename])
    const [afterHonest] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SYSTEM))
    check(afterHonest?.name === 'Honest', 'a later honest rename replaces it', afterHonest?.name ?? '')
    // A row an earlier version stored with the far time is repaired by the rebuild (replay of the stored items).
    await tx.update(registrySystem).set({ name: 'Planted', nameAt: new Date(FAR) }).where(eq(registrySystem.systemId, SYSTEM))
    await rebuildModels(tx as never)
    const [rebuilt] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SYSTEM))
    check(rebuilt?.name === 'Honest' && rebuilt.nameAt.getFullYear() < 2100, 'a rebuild repairs a row stored with a far-future time', JSON.stringify([rebuilt?.name, rebuilt?.nameAt]))
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
await pool.end()
process.exit(fails ? 1 : 0)
