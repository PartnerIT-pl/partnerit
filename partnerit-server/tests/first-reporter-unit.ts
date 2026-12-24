// Unit check of what the word of a user who did not report a record first can change (server/lib/models/apply.ts, registry.ts,
// stated-by.ts): another spelling of an identifier is the same record; nobody ends another user's fact; the creation of a system
// and the right to delete it for everybody are the first reporter's; the current fact, for a manager too, is the first reporter's;
// the scope of a cloud account is decided by that user's facts; a conversation's workspace is kept per user. The rows are the
// same after a rebuild. Every run happens in a transaction that is rolled back. Run as `npx tsx tests/first-reporter-unit.ts`
// (DATABASE_URL set); one PASS/FAIL line per assertion.
import { and, eq, inArray } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { applyToModels, rebuildModels } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { describe } from '../server/lib/registry'
import { listFacts } from '../server/lib/manager/knowledge'
import { parseBatch } from '../server/lib/sync'
import { kbFact, recordOwner, registryLaunchWorkspace, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const S = 'abf00000-0000-4000-8000-00000000000a'
const S2 = 'abf00000-0000-4000-8000-00000000000b' // known to the server only through facts
const H = 'abf00000-0000-4000-8000-0000000000aa'
const C = 'abf00000-0000-4000-8000-0000000000cc' // a cloud account
const ALICE = 'user-of-fr-alice'
const BOB = 'user-of-fr-bob'

class Rollback extends Error {}
let n = 0
async function put(tx: any, who: string, stream: string, kind: string, payload: Record<string, unknown>, at?: { subject: string | null; object: string | null }): Promise<ModelItem> {
  const system = typeof payload.system_id === 'string' ? payload.system_id : null
  const host = typeof payload.host_id === 'string' ? payload.host_id : null
  const [row] = await tx.insert(syncItem).values({
    deviceId: `fr-${who}`, userId: who, stream, number: ++n, sha256: 'e'.repeat(64), kind, subject: at?.subject ?? (stream === 'registry' ? (host ?? system) : system), object: at?.object ?? null, payload: { kind, ...payload },
  }).returning()
  return row as ModelItem
}
const fact = (id: string, system: string, host: string, key: string, value: unknown, at: string) => ({
  at, system_id: system, fact_id: id, host_id: host, fact: { id, host_id: host, key, value, collector: 'linux.identity', command: `read ${key}`, collected_at: at, confidence: 'read' },
})
const agentFact = (id: string, system: string, host: string, key: string, value: unknown, at: string) => ({
  at, system_id: system, fact_id: id, host_id: host, fact: { id, system_id: system, host_id: host, key, value, subject: 'service', protocol: 'ssh', session: 's', basis: 'fake', author: 'claude:conv-1', recorded_at: at },
})
const T = (minute: number) => `2026-12-20T10:${String(minute).padStart(2, '0')}:00Z`

try {
  await db.transaction(async (tx) => {
    const r1 = 'region[eu].resource[db-prod]'
    const items = [
      await put(tx, ALICE, 'registry', 'system_created', { at: T(1), system_id: S, name: 'Alice billing', prefix: 'fr', areas: [], created_by: 'alice' }),
      await put(tx, ALICE, 'registry', 'host_created', { at: T(1), host_id: H, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [] }),
      await put(tx, ALICE, 'registry', 'host_assigned', { at: T(1), host_id: H, system_id: S }),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-f1', S, H, 'net.hostname', 'alice.example.test', T(2))),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-f2', S, H, 'os.name', 'Rocky', T(2))),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-f3', S2, H, 'net.fqdn', 'alice.example.test', T(2))),
      // A cloud account of which the system sees only what carries the tag.
      await put(tx, ALICE, 'registry', 'host_created', { at: T(1), host_id: C, machine_name: 'account', record_kind: 'cloud_account', provider: 'aws', fingerprints: [] }),
      await put(tx, ALICE, 'registry', 'host_assigned', { at: T(1), host_id: C, system_id: S }),
      await put(tx, ALICE, 'registry', 'placement_scope_set', { at: T(2), host_id: C, system_id: S, scope: { namespaces: [], regions: [], tags: { system: 'billing' } } }),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-c1', S, C, r1, 'i-1', T(2))),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-c2', S, C, `${r1}.tags`, ['system=other'], T(2))),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-c3', S, C, 'region[eu].resource[app]', 'i-2', T(2))),
      await put(tx, ALICE, 'kb', 'fact_added', fact('fr-c4', S, C, 'region[eu].resource[app].tags', ['system=billing'], T(2))),
      // Bob, with the identifier in another spelling, and by its own.
      await put(tx, BOB, 'kb', 'fact_added', fact('fr-b1', S.toUpperCase(), H, 'net.hostname', 'bob.example.test', T(30))),
      await put(tx, BOB, 'kb', 'fact_gone', { at: T(30), system_id: S, host_id: H, fact_id: 'fr-f2', gone_at: T(3) }),
      await put(tx, BOB, 'kb', 'fact_added', fact('fr-b2', S, C, `${r1}.tags`, ['system=billing'], T(30))),
      await put(tx, BOB, 'kb', 'fact_added', fact('fr-b4', S, C, 'region[eu].resource[app].tags', [], T(30))),
      await put(tx, BOB, 'kb', 'fact_added', fact('fr-b3', S, H, 'only.bob', 'a remark', T(30))),
      await put(tx, BOB, 'kb', 'note_added', { at: T(30), system_id: S, document_id: `system:${S}`, note_id: 'fr-n1', note: { id: 'fr-n1', document_id: `system:${S}`, kind: 'observation', text: 'a remark', basis: 'fake', author: 'claude:conv-b', created_at: T(30), refs: [] } }),
      await put(tx, BOB, 'registry', 'system_created', { at: '1970-01-02T00:00:00Z', system_id: S, name: 'Bob took it', prefix: 'bb', areas: ['bob'], created_by: 'bob' }),
      // Bob claims to have created a system the server knows only from Alice's facts, and deletes it.
      await put(tx, BOB, 'registry', 'system_created', { at: T(31), system_id: S2, name: 'x', prefix: 'xx', areas: [], created_by: 'bob' }),
      await put(tx, BOB, 'registry', 'system_deleted', { at: T(32), system_id: S2 }),
      // The workspace of a conversation.
      await put(tx, ALICE, 'audit', 'agent_launch_workspace', { ts: T(5), conversation: 'fr-conv', data: { workspace: 'ws-alice' } }),
      await put(tx, BOB, 'audit', 'agent_launch_workspace', { ts: '1970-01-02T00:00:00Z', conversation: 'fr-conv', data: { workspace: 'ws-bob' } }),
    ]
    const state = async () => {
      const owners = await tx.select().from(recordOwner).where(and(eq(recordOwner.kind, 'system'), inArray(recordOwner.recordId, [S, S.toUpperCase()])))
      const [sys] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, S))
      const facts = await tx.select({ id: kbFact.factId, gone: kbFact.goneAt }).from(kbFact).where(inArray(kbFact.hostId, [H, C])).orderBy(kbFact.factId)
      const launches = await tx.select({ user: registryLaunchWorkspace.userId, ws: registryLaunchWorkspace.workspaceId }).from(registryLaunchWorkspace).where(eq(registryLaunchWorkspace.conversation, 'fr-conv')).orderBy(registryLaunchWorkspace.userId)
      return { owners: owners.map((o) => [o.recordId, o.userId]), sys: { name: sys?.name, prefix: sys?.prefix, areas: sys?.areas, by: sys?.createdUserId }, facts, launches }
    }
    for (const item of items) await applyItems(tx as never, [item])
    const live = await state()
    check(JSON.stringify(live.owners) === JSON.stringify([[S, ALICE]]), 'an identifier in upper case is the same system, reported first by the same user', JSON.stringify(live.owners))
    check(live.facts.find((f) => f.id === 'fr-f2')?.gone === null, 'a report that another user\'s fact is gone changes nothing', JSON.stringify(live.facts))
    check(live.sys.name === 'Alice billing' && live.sys.prefix === 'fr' && live.sys.by === ALICE, 'a creation dated earlier by another user takes over neither the name nor the authorship', JSON.stringify(live.sys))
    check(live.facts.some((f) => f.id === 'fr-f3'), 'a deletion by a user who only claims to have created the system leaves the others\' facts', JSON.stringify(live.facts))
    check(JSON.stringify(live.launches) === JSON.stringify([{ user: ALICE, ws: 'ws-alice' }, { user: BOB, ws: 'ws-bob' }]), 'the workspace of a conversation is kept per user', JSON.stringify(live.launches))

    const d: any = await describe(tx as never, { userId: BOB, deviceId: `fr-${BOB}` }, S, {})
    const value = (key: string) => d.facts.items.find((f: any) => f.key === key)?.value
    check(value('net.hostname') === 'alice.example.test', 'the description gives the first reporter\'s value, whatever another user wrote later', String(value('net.hostname')))
    check(!d.facts.items.some((f: any) => f.key.startsWith(r1)) && value('region[eu].resource[app]') === 'i-2', 'another user\'s tags neither bring a resource into the scope nor take one out', JSON.stringify(d.facts.items.map((f: any) => f.key)))
    check(d.notes.length === 1 && d.notes[0].device?.id === `fr-${BOB}`, 'a note names the device that sent it', JSON.stringify(d.notes))

    const manager = await listFacts({ db: tx as never, userId: 'user-of-fr-manager', all: true }, S, {})
    const row = (key: string) => manager.items.find((f: any) => f.key === key) as any
    check(row('net.hostname')?.value === 'alice.example.test' && row('net.hostname')?.other_reporter === false, 'a manager sees the first reporter\'s value as the current one', JSON.stringify(row('net.hostname')))
    check(row('os.name')?.value === 'Rocky', 'and the fact somebody else reported gone')
    check(row('only.bob')?.other_reporter === true && row('only.bob')?.uploaded_by?.id === BOB, 'a key only another user stated is marked with its sender', JSON.stringify(row('only.bob')))
    // The agent's value beside a collector's may be another person's: it has a mark of its own.
    const said = (who: string, id: string, key: string, value: unknown) => put(tx, who, 'kb', 'agent_fact_added', agentFact(id, S, H, key, value, T(40)))
    for (const item of [await said(BOB, 'fr-a1', 'os.name', 'Alma'), await said(ALICE, 'fr-a2', 'only.bob', 'no'), await said(BOB, 'fr-a3', 'agent.bob', 'x')]) await applyItems(tx as never, [item])
    const beside = await listFacts({ db: tx as never, userId: 'user-of-fr-manager', all: true }, S, {})
    const marks = ['os.name', 'only.bob', 'agent.bob'].map((key) => { const f = beside.items.find((x: any) => x.key === key) as any; return [f?.conflict, f?.other_reporter, f?.agent?.other_reporter, f?.agent?.uploaded_by?.id] })
    check(JSON.stringify(marks) === JSON.stringify([[true, false, true, BOB], [true, true, false, ALICE], [false, true, true, BOB]]), 'an agent\'s value beside a collected one is marked by its own sender', JSON.stringify(marks))
    const mine = await listFacts({ db: tx as never, userId: BOB, all: false }, S, {})
    check(mine.items.every((f: any) => f.uploaded_by?.id === BOB), 'an operator still sees only their own facts')

    await rebuildModels(tx as never)
    check(JSON.stringify(await state()) === JSON.stringify(live), 'a rebuild gives the same rows', JSON.stringify(await state()))
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}

// ---- the intake ----
{
  const batch = parseBatch({ v: 1, stream: 'kb', items: [{ number: 1, sha256: 'a'.repeat(64), payload: { kind: 'fact_added', system_id: S.toUpperCase(), fact_id: 'F-1', document_id: `host:${H.toUpperCase()}`, fact: { host_id: H.toUpperCase(), value: H.toUpperCase() } } }] })
  const p = batch.items[0]!.payload as any
  check(p.system_id === S && p.fact.host_id === H && p.document_id === `host:${H}` && p.fact.value === H.toUpperCase() && p.fact_id === 'F-1', 'the intake stores identifiers in lower case and leaves the values alone', JSON.stringify(p))
}

// ---- a deadlock with another upload ----
{
  const failing = (times: number) => {
    let calls = 0
    const tx: any = { execute: async () => {}, transaction: async (f: any) => { if (++calls <= times) throw Object.assign(new Error('deadlock'), { cause: { code: '40P01' } }); return f({ transaction: async () => {} }) } }
    return { tx, calls: () => calls }
  }
  const item = { id: 1, stream: 'kb', number: 1 } as unknown as ModelItem
  const once = failing(1)
  await applyToModels(once.tx, [item])
  check(once.calls() === 2, 'a deadlock is tried again', String(once.calls()))
  const always = failing(99)
  const refused = await applyToModels(always.tx, [item]).then(() => false, () => true)
  check(refused && always.calls() === 3, 'and refuses the upload when it does not pass, so that the client sends it again', String(always.calls()))
}
await pool.end()
process.exit(fails ? 1 : 0)
