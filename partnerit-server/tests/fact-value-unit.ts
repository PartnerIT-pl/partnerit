// Unit check that the value of a stored fact is what the application writes (text, a number, yes or no, a list of texts or
// nothing), so no page meets an object where it formats text: a fact (collected or an agent's) whose value is an object or a list
// of other things is not stored, the usual values are, and the models of version 30 (which stored any JSON) lose such a fact by
// a rebuild. Every run happens in a transaction that is rolled back. Run as `npx tsx tests/fact-value-unit.ts` (DATABASE_URL set).
import { inArray } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { ensureModelsReport } from '../server/lib/models/rebuild'
import { factValue, type ModelItem } from '../server/lib/models/util'
import { kbAgentFact, kbFact, readModelState, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SYS = 'a0730000-0000-4000-8000-000000000001'
const HOST = 'a0730000-0000-4000-8000-0000000000a1'
const USER = 'user-of-fv'
const j = JSON.stringify
check(j([factValue('x'), factValue(7), factValue(false), factValue(['a', 'b']), factValue(null), factValue(undefined), factValue([])]) === j(['x', 7, false, ['a', 'b'], null, null, []]), 'text, a number, yes or no, a list of texts and nothing are values')
check(j([factValue({ toString: 1 }), factValue([1]), factValue([{}]), factValue(Number.NaN), factValue(Array(1001).fill('x'))]) === j([undefined, undefined, undefined, undefined, undefined]), 'an object, a list of other things, a number that is not finite and a very long list are not')

class Rollback extends Error {}
let n = 0
async function put(tx: any, kind: string, payload: Record<string, unknown>): Promise<ModelItem> {
  const [row] = await tx.insert(syncItem).values({ deviceId: 'fv-dev', userId: USER, stream: 'kb', number: ++n, sha256: 'f'.repeat(64), kind, subject: SYS, payload: { kind, ...payload } }).returning()
  return row as ModelItem
}
const collected = (id: string, key: string, value: unknown) => ({ at: '2026-12-12T09:00:00Z', system_id: SYS, fact_id: id, host_id: HOST, fact: { id, host_id: HOST, key, value, collector: 'linux.identity', command: 'read', collected_at: '2026-12-12T09:00:00Z', confidence: 'read' } })
const agents = (id: string, key: string, value: unknown) => ({ at: '2026-12-12T09:00:00Z', system_id: SYS, fact_id: id, host_id: HOST, fact: { id, host_id: HOST, subject: 'service', key, value, basis: 'looked', protocol: 'ssh', session: 's1', author: 'claude:conv-1', recorded_at: '2026-12-12T09:00:00Z' } })
const ids = ['fv-1', 'fv-2', 'fv-3', 'fv-4', 'fv-5', 'fv-6']
const seen: Record<string, any> = {}
try {
  await db.transaction(async (tx) => {
    await applyItems(tx as never, [
      await put(tx, 'fact_added', collected(ids[0]!, 'net.hostname', 'srv.example.test')),
      await put(tx, 'fact_added', collected(ids[1]!, 'net.listen', ['tcp/22', 'tcp/443'])),
      await put(tx, 'fact_added', collected(ids[2]!, 'k8s.cloud.record', { toString: 1 })),
      await put(tx, 'agent_fact_added', agents(ids[3]!, 'svc[nginx].role', 'proxy')),
      await put(tx, 'agent_fact_added', agents(ids[4]!, 'ns[x].workload[deploy/y].owner', { toString: 1 })),
    ])
    seen.facts = (await tx.select().from(kbFact).where(inArray(kbFact.factId, ids))).map((r: any) => r.factId).sort()
    seen.agents = (await tx.select().from(kbAgentFact).where(inArray(kbAgentFact.factId, ids))).map((r: any) => r.factId).sort()
    // The models of version 30 stored any value: put the two rows back as they were, then rebuild.
    await tx.insert(kbFact).values({ factId: ids[5]!, itemId: 1, deviceId: 'fv-dev', userId: USER, systemId: SYS, hostId: HOST, key: 'k8s.cloud.record', value: { v: { toString: 1 } }, collectedAt: new Date() }).onConflictDoNothing()
    await tx.insert(readModelState).values({ name: 'sync-models', version: 30 }).onConflictDoUpdate({ target: readModelState.name, set: { version: 30 } })
    const report = await ensureModelsReport(tx as never)
    seen.report = report
    seen.rebuilt = (await tx.select().from(kbFact).where(inArray(kbFact.factId, ids))).map((r: any) => r.factId).sort()
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
check(j(seen.facts) === j([ids[0], ids[1]]) && j(seen.agents) === j([ids[3]]), 'a collected fact with text or a list is stored; one with an object is not; an agent\'s fact with text is stored and one with an object is not', j([seen.facts, seen.agents]))
check(seen.report !== null && seen.report.skipped === 0 && j(seen.rebuilt) === j([ids[0], ids[1]]), 'the rebuild of the models of version 30 leaves no fact with an object value', j([seen.report, seen.rebuilt]))
await pool.end()
process.exit(fails ? 1 : 0)
