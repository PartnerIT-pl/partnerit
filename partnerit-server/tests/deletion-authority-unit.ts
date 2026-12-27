// Unit check of who may delete a system or a host record for everybody (server/lib/models/registry.ts `deletionScopes`,
// `purgeSystems`, `purgeHosts`): the creator of the record, a manager and an administrator destroy the rows of every user;
// anyone else's deletion takes away only what that user's devices sent, and the answer to the upload is the same as for any
// other item, so a window's queue does not stall on it. The result does not depend on the order of arrival, the cut of the
// batches or a rebuild. Every run happens in a transaction that is rolled back. Run as `npx tsx tests/deletion-authority-unit.ts`
// (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq, inArray, sql } from 'drizzle-orm'
import { createDb, type Db } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { rebuildModels } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { indexOf, storeBatch } from '../server/lib/sync'
import { deletedSystemsKnownTo, MAX_MERGES_FOLLOWED } from '../server/lib/models/registry'
import { describe, NotFound, SystemDeleted } from '../server/lib/registry'
import { beadsDatabase, kbAgentFact, kbFact, kbNote, registryHost, registryHostDeleted, registryPlacement, registrySystem, registrySystemDeleted, syncItem, user } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 500)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SYS = 'f2000000-0000-4000-8000-000000000001'
const HOST = 'f2000000-0000-4000-8000-0000000000a1'
const NIL = '00000000-0000-0000-0000-000000000000'
const DEVICES = { a: 'dev-da-a', b: 'dev-da-b', m: 'dev-da-m' } as const
const userOf = (device: string) => `user-of-${device}`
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

interface Draft { device: string; stream: 'registry' | 'kb' | 'beads' | 'audit'; kind: string; payload: Record<string, unknown> }
const counters = new Map<string, number>()
async function store(tx: any, list: Draft[]): Promise<ModelItem[]> {
  const out: ModelItem[] = []
  for (const d of list) {
    const key = `${d.device}/${d.stream}`
    const number = (counters.get(key) ?? 0) + 1
    counters.set(key, number)
    const payload = { kind: d.kind, ...d.payload }
    const ix = indexOf(d.stream, { number, sha256: 'e'.repeat(64), payload })
    const [row] = await tx.insert(syncItem).values({ deviceId: d.device, userId: userOf(d.device), stream: d.stream, number, sha256: 'e'.repeat(64), kind: ix.kind, subject: ix.subject, object: ix.object, payload }).returning()
    out.push(row as ModelItem)
  }
  return out
}
const reg = (device: string, kind: string, at: string, payload: Record<string, unknown>): Draft => ({ device, stream: 'registry', kind, payload: { at, ...payload } })
const kb = (device: string, kind: string, at: string, payload: Record<string, unknown>): Draft => ({ device, stream: 'kb', kind, payload: { at, ...payload } })
const factOf = (id: string, host: string, device: string) => ({ id, host_id: host, key: 'net.hostname', value: `by ${device}`, collector: 'linux.identity', command: 'hostname', collected_at: '2026-12-20T10:03:00Z', confidence: 'read' })
const noteOf = (id: string, doc: string, device: string) => ({ id, document_id: doc, kind: 'observation', text: `by ${device}`, basis: 'looked', author: 'claude:conv', created_at: '2026-12-20T10:04:00Z', refs: [] })
const agentFactOf = (id: string, host: string, device: string) => ({ id, host_id: host, subject: 'service', key: 'svc[nginx].role', value: `by ${device}`, basis: 'systemctl', protocol: 'ssh', session: 's', author: 'claude:conv', recorded_at: '2026-12-20T10:05:00Z' })

/** What the two records and their per-user rows look like now. */
async function state(tx: any) {
  const [system] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SYS))
  const [host] = await tx.select().from(registryHost).where(eq(registryHost.hostId, HOST))
  const by = (rows: any[], column: string) => rows.map((r) => r[column]).sort().join(',')
  return {
    system: !!system,
    systemTombstones: (await tx.select().from(registrySystemDeleted).where(eq(registrySystemDeleted.systemId, SYS))).length,
    host: !!host,
    placements: (await tx.select().from(registryPlacement).where(inArray(registryPlacement.systemId, [SYS]))).map((r: any) => `${r.hostId}>${r.systemId}:${r.assigned}`).sort().join(','),
    hostTombstones: (await tx.select().from(registryHostDeleted).where(eq(registryHostDeleted.hostId, HOST))).length,
    facts: by(await tx.select().from(kbFact).where(inArray(kbFact.hostId, [HOST])), 'userId'),
    agentFacts: by(await tx.select().from(kbAgentFact).where(inArray(kbAgentFact.hostId, [HOST])), 'userId'),
    notes: by(await tx.select().from(kbNote).where(inArray(kbNote.systemId, [SYS])), 'userId'),
    databases: by(await tx.select().from(beadsDatabase).where(eq(beadsDatabase.systemId, SYS)), 'userId'),
    items: (await tx.select({ d: syncItem.deviceId, s: syncItem.stream, k: syncItem.kind, p: syncItem.payload }).from(syncItem).where(inArray(syncItem.deviceId, Object.values(DEVICES))))
      .map((x: any) => JSON.stringify([x.d, x.s, x.k, x.p?.purged === true])).sort().join('|'),
  }
}

// The content of both records: the creator (a) made the system and the host record, and a and b each wrote facts, notes and an
// agent's fact about the host, and a Beads copy of the system.
const content = (): Draft[] => {
  const out: Draft[] = [
    reg(DEVICES.a, 'system_created', '2026-12-20T10:00:00Z', { system_id: SYS, name: 'Shared', prefix: 'shr', area: null, created_by: 'ann' }),
    reg(DEVICES.a, 'host_created', '2026-12-20T10:01:00Z', { host_id: HOST, machine_name: 'web01', address: 'web01.example.test:22' }),
    reg(DEVICES.a, 'host_assigned', '2026-12-20T10:02:00Z', { host_id: HOST, system_id: SYS }),
  ]
  for (const [i, device] of [DEVICES.a, DEVICES.b].entries()) {
    out.push(
      kb(device, 'fact_added', '2026-12-20T10:03:00Z', { system_id: SYS, fact_id: `da-f${i}`, host_id: HOST, fact: factOf(`da-f${i}`, HOST, device) }),
      kb(device, 'agent_fact_added', '2026-12-20T10:05:00Z', { system_id: SYS, fact_id: `da-g${i}`, host_id: HOST, fact: agentFactOf(`da-g${i}`, HOST, device) }),
      kb(device, 'note_added', '2026-12-20T10:04:00Z', { system_id: SYS, document_id: `host:${HOST}`, note_id: `da-n${i}`, note: noteOf(`da-n${i}`, `host:${HOST}`, device) }),
      { device, stream: 'beads', kind: 'event', payload: { database_id: `system:${SYS}`, kind: 'event', seq: 1, op: 'create', issue_id: `da-i${i}`, scope: 'system', prefix: 'shr', record: { issue: { title: `by ${device}` } } } },
    )
  }
  return out
}
// What the application writes before a deletion: an unassignment of each placement (crates/systems/src/lib.rs `delete_system`, person.rs `delete_host`).
const unassign = (device: string): Draft => reg(device, 'host_unassigned', '2026-12-20T10:59:59Z', { host_id: HOST, system_id: SYS })
const deleteSystem = (device: string): Draft => reg(device, 'system_deleted', '2026-12-20T11:00:00Z', { system_id: SYS, deleted_by: 'x' })
const deleteHost = (device: string): Draft => reg(device, 'host_deleted', '2026-12-20T11:00:01Z', { host_id: HOST, deleted_by: 'x' })

async function play(order: Draft[][], how: 'whole' | 'single' | 'rebuilt') {
  return inRollback(async (tx) => {
    await tx.insert(user).values({ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' })
    for (const part of order) {
      const items = await store(tx, part)
      if (how === 'single') for (const item of items) await applyItems(tx, [item])
      else await applyItems(tx, items)
    }
    if (how === 'rebuilt') await rebuildModels(tx as unknown as Db)
    return state(tx)
  })
}

try {
  // ---- a user who did not create the records deletes them ----
  const stranger = await play([content(), [unassign(DEVICES.b), deleteSystem(DEVICES.b), deleteHost(DEVICES.b)]], 'whole')
  check(stranger.system && stranger.host && stranger.systemTombstones === 1 && stranger.hostTombstones === 1,
    'the deletion of another user\'s system and host record leaves them: the system and the record are still there, the tombstones are recorded', JSON.stringify(stranger))
  check(stranger.placements === `${HOST}>${SYS}:true`, 'the unassignments that came with a stranger\'s deletion leave the host in the system for everybody else', JSON.stringify(stranger))
  check(stranger.facts === userOf(DEVICES.a) && stranger.agentFacts === userOf(DEVICES.a) && stranger.notes === userOf(DEVICES.a) && stranger.databases === userOf(DEVICES.a),
    'only the rows the deleting user\'s devices sent are taken away: the creator keeps facts, agent\'s facts, notes and the Beads copy', JSON.stringify(stranger))
  check(!stranger.items.includes('true'), 'no stored item is emptied by it')
  for (const [name, other] of [
    ['one item per batch', await play([content(), [unassign(DEVICES.b), deleteSystem(DEVICES.b), deleteHost(DEVICES.b)]], 'single')],
    ['the deletion first', await play([[unassign(DEVICES.b), deleteSystem(DEVICES.b), deleteHost(DEVICES.b)], content()], 'single')],
    ['rebuilt', await play([content(), [unassign(DEVICES.b), deleteSystem(DEVICES.b), deleteHost(DEVICES.b)]], 'rebuilt')],
  ] as const) {
    check(JSON.stringify(other) === JSON.stringify(stranger), `the result does not depend on the order, the batches nor a rebuild (${name})`, `${JSON.stringify(stranger)}\n${JSON.stringify(other)}`)
  }

  // The same for the deletion of the host record alone: its placement in the system stays.
  const hostOnly = await play([content(), [unassign(DEVICES.b), deleteHost(DEVICES.b)]], 'whole')
  check(hostOnly.placements === `${HOST}>${SYS}:true` && hostOnly.host, 'a stranger\'s deletion of a host record leaves its placement in the system', JSON.stringify(hostOnly))

  // ---- the creator, a manager ----
  for (const [who, device] of [['the creator', DEVICES.a], ['a manager', DEVICES.m]] as const) {
    const all = await play([content(), [deleteSystem(device), deleteHost(device)]], 'whole')
    check(!all.system && !all.host && all.facts === '' && all.agentFacts === '' && all.notes === '' && all.databases === '' && all.systemTombstones === 1 && all.hostTombstones === 1,
      `${who} deletes the system and the host record for everybody: every user's rows are gone`, JSON.stringify(all))
    check(all.items.includes('true'), `${who}'s deletion empties the stored items about them`)
    for (const [name, other] of [
      ['one item per batch', await play([content(), [deleteSystem(device), deleteHost(device)]], 'single')],
      ['the deletion first', await play([[deleteSystem(device), deleteHost(device)], content()], 'single')],
      ['rebuilt', await play([content(), [deleteSystem(device), deleteHost(device)]], 'rebuilt')],
    ] as const) {
      check(JSON.stringify(other) === JSON.stringify(all), `${who}: the result does not depend on the order, the batches nor a rebuild (${name})`, `${JSON.stringify(all)}\n${JSON.stringify(other)}`)
    }
  }

  // ---- a stranger first, then the creator: the later deletion is for everybody ----
  const both = await play([content(), [unassign(DEVICES.b), deleteSystem(DEVICES.b), deleteHost(DEVICES.b)], [unassign(DEVICES.a), deleteSystem(DEVICES.a), deleteHost(DEVICES.a)]], 'whole')
  check(!both.system && !both.host && both.facts === '' && both.notes === '', 'a stranger\'s deletion followed by the creator\'s still removes everything', JSON.stringify(both))

  // ---- a deletion accepted for everybody stays so when the role of its sender is taken away or the account is removed ----
  for (const how of ['the role is taken away', 'the account is removed'] as const) {
    const result = await inRollback(async (tx) => {
      await tx.insert(user).values({ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' })
      await applyItems(tx, await store(tx, content()))
      await applyItems(tx, await store(tx, [deleteSystem(DEVICES.m), deleteHost(DEVICES.m)]))
      if (how === 'the role is taken away') await tx.update(user).set({ role: 'operator' }).where(eq(user.id, userOf(DEVICES.m)))
      else await tx.delete(user).where(eq(user.id, userOf(DEVICES.m)))
      // A core that still holds the records uploads again.
      await applyItems(tx, await store(tx, [
        reg(DEVICES.a, 'host_assigned', '2026-12-20T12:00:00Z', { host_id: HOST, system_id: SYS }),
        kb(DEVICES.a, 'note_added', '2026-12-20T12:01:00Z', { system_id: SYS, document_id: `host:${HOST}`, note_id: 'da-late', note: noteOf('da-late', `host:${HOST}`, DEVICES.a) }),
      ]))
      return state(tx)
    })
    check(!result.system && !result.host && result.notes === '' && result.facts === '' && result.placements === '', `a deletion by a manager stays for everybody when ${how}`, JSON.stringify(result))
  }

  // ---- the answer to the upload does not change: the item is stored, not refused ----
  const answers = await inRollback(async (tx) => {
    const first = await store(tx, content())
    await applyItems(tx, first)
    const payload = { kind: 'system_deleted', at: '2026-12-20T11:00:00Z', system_id: SYS, deleted_by: 'x' }
    // Another device of the same user, so that the numbers start from 1 in its own stream.
    const outcome = await storeBatch(tx as unknown as Db, { userId: userOf(DEVICES.b), deviceId: 'dev-da-b-2' }, { stream: 'registry', items: [{ number: 1, sha256: 'f'.repeat(64), payload }] })
    return outcome
  })
  check(!answers.gap && answers.results.length === 1 && answers.results[0]!.status === 'stored' && answers.chainBreaks.length === 0,
    'the upload of a deletion that takes away only the sender\'s rows is answered like any stored item', JSON.stringify(answers))
  throw new Rollback()
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
// ---- whoever could read a deleted system is told that it was deleted; to anybody else it is unknown
await inRollback(async (tx) => {
  const reader = 'user-of-dev-da-r'
  const stranger = 'user-of-dev-da-s'
  await tx.insert(user).values([
    { id: userOf(DEVICES.a), name: 'Ann', email: 'da-a@example.invalid' },
    { id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' },
    { id: reader, name: 'Reader', email: 'da-r@example.invalid' },
    { id: stranger, name: 'Stranger', email: 'da-s@example.invalid' },
  ])
  const answer = async (userId: string) => {
    try {
      await describe(tx as unknown as Db, { userId, deviceId: `of-${userId}` }, SYS, {})
      return 'described'
    } catch (error) {
      if (error instanceof SystemDeleted) return `deleted ${error.systemId}`
      if (error instanceof NotFound) return 'not found'
      throw error
    }
  }
  await applyItems(tx, await store(tx, content()))
  check((await answer(reader)) === 'described', 'the reader downloads the system before it is deleted', await answer(reader))
  await applyItems(tx, await store(tx, [unassign(DEVICES.a), deleteSystem(DEVICES.a)]))
  const told = `deleted ${SYS}`
  check((await answer(reader)) === told, 'who downloaded a system is told that it was deleted', await answer(reader))
  check((await answer(userOf(DEVICES.a))) === told, 'and so is who reported it first', await answer(userOf(DEVICES.a)))
  check((await answer(userOf(DEVICES.m))) === told, 'and a manager', await answer(userOf(DEVICES.m)))
  check((await answer(stranger)) === 'not found', 'to anybody else it is a system the server does not know', await answer(stranger))

  const late = async (userId: string, stream: 'kb' | 'registry' | 'beads', payload: Record<string, unknown>) => {
    const outcome = await storeBatch(tx as unknown as Db, { userId, deviceId: `late-${stream}-${userId}` }, { stream, items: [{ number: 1, sha256: 'f'.repeat(64), payload }] })
    return outcome.gap ? 'gap' : JSON.stringify([outcome.results[0]!.status, outcome.deletedSystems.map((d) => d.systemId)])
  }
  const said = JSON.stringify(['stored', [SYS]])
  const note = { kind: 'note_added', at: '2026-12-20T12:00:00Z', system_id: SYS, document_id: `system:${SYS}`, note_id: 'da-after', note: noteOf('da-after', `system:${SYS}`, DEVICES.b) }
  check((await late(reader, 'kb', note)) === said, 'an upload about a deleted system is stored and says so', await late(userOf(DEVICES.a), 'kb', note))
  check((await late(reader, 'beads', { database_id: `system:${SYS}`, kind: 'event', seq: 2, op: 'create', issue_id: 'da-after', scope: 'system', prefix: 'shr', record: { issue: { title: 'x' } } })) === said, 'also an upload of its issues')
  check((await late(stranger, 'kb', { ...note, note_id: 'da-after-s' })) === JSON.stringify(['stored', []]), 'the upload of anybody else says nothing')
  check((await deletedSystemsKnownTo(tx, stranger, [SYS])).length === 0, 'and uploading gives no right to be told later')
})
// A stranger's deletion leaves the system, so nobody is told it is gone.
await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, content()))
  await applyItems(tx, await store(tx, [unassign(DEVICES.b), deleteSystem(DEVICES.b)]))
  check((await deletedSystemsKnownTo(tx, userOf(DEVICES.a), [SYS])).length === 0, 'a deletion that takes only the sender\'s rows is not reported as a deletion of the system')
})

// ---- what was merged into a deleted host record goes with it
const OLD = 'f2000000-0000-4000-8000-0000000000b1'
const merged = (device: string, kept: string, absorbed: string, seq: number): Draft => ({ device, stream: 'audit', kind: 'kb_host_merged', payload: { ts: '2026-12-20T10:30:00Z', seq, data: { kept, absorbed } } })
/** The record OLD, made by `maker`, with a fact of its own and one of b's. */
const old = (maker: string): Draft[] => [
  reg(maker, 'host_created', '2026-12-20T10:00:30Z', { host_id: OLD, machine_name: 'web01', address: '10.0.0.7:22' }),
  kb(maker, 'fact_added', '2026-12-20T10:03:10Z', { system_id: NIL, fact_id: 'da-old', host_id: OLD, fact: factOf('da-old', OLD, maker) }),
  kb(DEVICES.b, 'fact_added', '2026-12-20T10:03:11Z', { system_id: NIL, fact_id: 'da-old-b', host_id: OLD, fact: factOf('da-old-b', OLD, DEVICES.b) }),
]
const oldOf = async (tx: any) => ({
  record: (await tx.select().from(registryHost).where(eq(registryHost.hostId, OLD))).length,
  facts: (await tx.select().from(kbFact).where(eq(kbFact.hostId, OLD))).map((r: any) => r.userId.slice('user-of-dev-da-'.length)).sort().join(),
})
async function merge(order: Draft[][], rebuilt = false) {
  return inRollback(async (tx) => {
    await tx.insert(user).values({ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' })
    for (const part of order) await applyItems(tx, await store(tx, part))
    if (rebuilt) await rebuildModels(tx as unknown as Db)
    return JSON.stringify(await oldOf(tx))
  })
}
const gone = JSON.stringify({ record: 0, facts: '' })
const whole = JSON.stringify({ record: 1, facts: 'a,b' })
const made = [...content(), ...old(DEVICES.a)]
const link = merged(DEVICES.a, HOST, OLD, 1)
const deletion = [unassign(DEVICES.a), deleteHost(DEVICES.a)]
check(await merge([made, [link], deletion]) === gone, 'the deletion of a host takes the records that were merged into it, with what everybody uploaded about them', await merge([made, [link], deletion]))
check(await merge([made, deletion, [link]]) === gone, 'also when the record of the merge arrives after the deletion', await merge([made, deletion, [link]]))
check(await merge([made, [link], deletion], true) === gone, 'and after a rebuild')
check(await merge([made, [link], deletion, [kb(DEVICES.b, 'fact_added', '2026-12-20T12:00:00Z', { system_id: NIL, fact_id: 'da-late', host_id: OLD, fact: factOf('da-late', OLD, DEVICES.b) })]]) === gone, 'and nothing about the absorbed record comes back')
check(await merge([made, deletion]) === whole, 'a record that was not merged stays')
check(await merge([[...content(), ...old(DEVICES.b)], [merged(DEVICES.b, HOST, OLD, 1)], [unassign(DEVICES.m), deleteHost(DEVICES.m)]]) === gone, 'a merge sent by the creator of the absorbed record counts for a manager\'s deletion')
check(await merge([made, [merged(DEVICES.b, HOST, OLD, 1)], [unassign(DEVICES.m), deleteHost(DEVICES.m)]]) === whole, 'a merge that someone without a right to the absorbed record reports takes nothing when another deletes the kept one')
check(await merge([made, [merged(DEVICES.b, HOST, OLD, 1)], [deleteHost(DEVICES.b)]]) === JSON.stringify({ record: 1, facts: 'a' }), 'and their own deletion takes only what they uploaded')

// ---- merges that name each other, and long chains of them: the work grows with their number, never with the number of ways through them
const N = Number(process.env.MERGE_MESH ?? 14)
const uuid = (n: number) => `f2100000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`
/** Stores and folds `list` as the intake does, in batches of 500; the milliseconds the last fold took. */
async function folded(tx: any, list: Draft[]): Promise<number> {
  let took = 0
  for (let i = 0; i < list.length; i += 500) {
    const items = await store(tx, list.slice(i, i + 500))
    const from = performance.now()
    await applyItems(tx, items)
    took = performance.now() - from
  }
  return took
}
const deleted = (device: string, id: string): Draft => reg(device, 'host_deleted', '2026-12-20T11:00:01Z', { host_id: id, deleted_by: 'x' })
const created = (device: string, id: string): Draft => reg(device, 'host_created', '2026-12-20T10:00:00Z', { host_id: id, machine_name: 'web01' })
const recordsLeft = async (tx: any, ids: string[]) => (await tx.select().from(registryHost).where(inArray(registryHost.hostId, ids))).length
const mesh = Array.from({ length: N }, (_, i) => uuid(i))
const pairs = mesh.flatMap((kept) => mesh.filter((absorbed) => absorbed !== kept).map((absorbed) => ({ kept, absorbed })))
for (const [name, owner, left] of [['of the sender', DEVICES.b, 0], ['of somebody else', DEVICES.a, N - 1]] as const) {
  await inRollback(async (tx) => {
    await folded(tx, [...mesh.slice(1).map((id) => created(owner, id)), created(DEVICES.b, mesh[0]!), deleted(DEVICES.b, mesh[0]!)])
    const took = await folded(tx, pairs.map((p, i) => merged(DEVICES.b, p.kept, p.absorbed, i + 1)))
    check(took < 1000, `every merge among ${N} records ${name} is folded within a second`, `${Math.round(took)} ms`)
    check((await recordsLeft(tx, mesh)) === left, `and the deletion of one of them takes ${left === 0 ? 'the others too' : 'only its own record'}`, String(await recordsLeft(tx, mesh)))
  })
}

if (!process.env.MERGE_MESH) {
  const CHAIN = 5000
  const chain = Array.from({ length: CHAIN + 1 }, (_, i) => uuid(i))
  const links = chain.slice(1).map((kept, i) => merged(DEVICES.b, kept, chain[i]!, i + 1))
  const ends = [chain[0]!, chain[CHAIN / 2]!, chain[CHAIN]!]
  await inRollback(async (tx) => {
    await folded(tx, [...ends.map((id) => created(DEVICES.b, id)), kb(DEVICES.b, 'fact_added', '2026-12-20T10:03:10Z', { system_id: NIL, fact_id: 'da-chain', host_id: chain[0], fact: factOf('da-chain', chain[0]!, DEVICES.b) }), ...links])
    const took = await folded(tx, [deleted(DEVICES.b, chain[CHAIN]!)])
    const tombstones = (await tx.select({ id: registryHostDeleted.hostId }).from(registryHostDeleted)).length
    check(took < 5000 && (await recordsLeft(tx, ends)) === 0 && tombstones === CHAIN + 1 && (await tx.select().from(kbFact).where(eq(kbFact.factId, 'da-chain'))).length === 0,
      `the deletion at the end of a chain of ${CHAIN} merges takes every record of it, without a query for each`, `${Math.round(took)} ms, ${tombstones} tombstones, ${await recordsLeft(tx, ends)} records`)
    const again = await folded(tx, [kb(DEVICES.a, 'fact_added', '2026-12-20T12:00:00Z', { system_id: NIL, fact_id: 'da-chain-late', host_id: chain[0], fact: factOf('da-chain-late', chain[0]!, DEVICES.a) })])
    check(again < 5000 && (await tx.select().from(kbFact).where(eq(kbFact.factId, 'da-chain-late'))).length === 0, 'and what arrives about its first record later goes too', `${Math.round(again)} ms`)
  })
  await inRollback(async (tx) => {
    await folded(tx, [...ends.map((id) => created(DEVICES.a, id)), ...links])
    const took = await folded(tx, [deleted(DEVICES.b, chain[CHAIN]!)])
    check(took < 5000 && (await recordsLeft(tx, ends)) === 3, 'a chain over records of somebody else takes none of them, and no longer', `${Math.round(took)} ms, ${await recordsLeft(tx, ends)} records`)
  })
  // ---- a mass of forged merges must not stop a manager's deletion from reaching what was truly merged
  const target = uuid(0)
  const truly = uuid(0xa0000)
  const otherTarget = uuid(0xb0000)
  const otherTruly = uuid(0xc0000)
  const forged = MAX_MERGES_FOLLOWED + 1
  const prefix = uuid(0).slice(0, 24)
  /** `count` merges of the records from number `first` on into `kept`, stored without folding (only the reading of them matters). */
  const flood = (tx: any, device: string, kept: string, first: number, count: number) => tx.execute(sql`insert into sync_item (device_id, user_id, stream, number, sha256, kind, subject, object, payload)
    select ${device}, ${userOf(device)}, 'audit', 1000000 + n, ${'e'.repeat(64)}, 'kb_host_merged', ${prefix}::text || lpad(to_hex(n), 12, '0'), ${kept}::text, '{}'::jsonb from generate_series(${first}::int, ${first + count - 1}::int) as n`)
  /** The same records registered by `device`, which makes its user their first reporter. */
  const own = (tx: any, device: string, first: number, count: number) => tx.execute(sql`insert into record_owner (kind, record_id, user_id, item)
    select 'host', ${prefix}::text || lpad(to_hex(n), 12, '0'), ${userOf(device)}, 0 from generate_series(${first}::int, ${first + count - 1}::int) as n`)
  const flooded = async (name: string, forge: (tx: any) => Promise<unknown>, deletions: string[] = [target]) => {
    await inRollback(async (tx) => {
      await tx.insert(user).values([{ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' }])
      await folded(tx, [target, truly, otherTarget, otherTruly].map((id) => created(DEVICES.a, id)))
      await folded(tx, [merged(DEVICES.a, target, truly, 1), merged(DEVICES.a, otherTarget, otherTruly, 2)])
      await forge(tx)
      await tx.execute(sql`analyze sync_item`)
      const took = await folded(tx, deletions.map((id) => deleted(DEVICES.m, id)))
      const left = await recordsLeft(tx, deletions.length === 1 ? [target, truly] : [target, otherTarget, otherTruly])
      // Untouched: the other pair; or what the flooded record absorbed, which stays only when a manager flooded it.
      const others = await recordsLeft(tx, deletions.length === 1 ? [otherTarget, otherTruly] : [truly])
      check(took < 5000 && left === 0 && others === (deletions.length === 1 ? 2 : name.startsWith('a manager') ? 1 : 0), name, `${Math.round(took)} ms, ${left} left, ${others} others`)
      console.log(`# ${name}: ${Math.round(took)} ms`)
    })
  }
  await flooded(`${forged} merges by a stranger into a record with one true merge: the manager's deletion takes both`, (tx) => flood(tx, DEVICES.b, target, 1, forged))
  await flooded('nor when the stranger deletes that record too', async (tx) => {
    await flood(tx, DEVICES.b, target, 1, forged)
    await folded(tx, [deleted(DEVICES.b, target)])
  })
  await flooded('nor when the stranger registered the absorbed records first', async (tx) => {
    await own(tx, DEVICES.b, 1, forged)
    await flood(tx, DEVICES.b, target, 1, forged)
  })
  await flooded('nor with two accounts that share the mass', async (tx) => {
    await tx.insert(user).values({ id: userOf('dev-da-c'), name: 'Other', email: 'da-c@example.invalid' })
    const half = Math.ceil(forged / 2)
    await own(tx, DEVICES.b, 1, half)
    await flood(tx, DEVICES.b, target, 1, half)
    await own(tx, 'dev-da-c', half + 1, half)
    await flood(tx, 'dev-da-c', target, half + 1, half)
  })
  await flooded('two deletions on one page, one flooded by a stranger: both are followed', async (tx) => {
    await own(tx, DEVICES.b, 1, forged)
    await flood(tx, DEVICES.b, target, 1, forged)
  }, [target, otherTarget])
  await flooded('a manager\'s record with too many merges does not switch off the other deletion of the page', (tx) => flood(tx, DEVICES.m, target, 1, forged), [target, otherTarget])

  // Many merges that have nothing to do with the deleted record take nothing from their sender.
  await inRollback(async (tx) => {
    await tx.insert(user).values([{ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' }])
    await folded(tx, [created(DEVICES.a, target), created(DEVICES.b, truly), merged(DEVICES.b, target, truly, 1)])
    await own(tx, DEVICES.b, 1, forged)
    await flood(tx, DEVICES.b, otherTarget, 1, forged)
    await folded(tx, [deleted(DEVICES.m, target)])
    check((await recordsLeft(tx, [target, truly])) === 0, `a sender with ${forged} unrelated merges is followed for a deleted record with few`, String(await recordsLeft(tx, [target, truly])))
  })
  // More flooded records in one call than are walked alone: the true merges of the others are still followed.
  await inRollback(async (tx) => {
    await tx.insert(user).values([{ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' }])
    const hub = uuid(0xd0000)
    const many = Array.from({ length: 30 }, (_, i) => uuid(0xe0000 + i))
    await folded(tx, [...many, otherTarget, otherTruly].map((id) => created(DEVICES.a, id)))
    await folded(tx, [merged(DEVICES.a, otherTarget, otherTruly, 1)])
    await own(tx, DEVICES.b, 0xd0000, 1)
    await own(tx, DEVICES.b, 1, forged)
    await flood(tx, DEVICES.b, hub, 1, forged)
    await folded(tx, many.map((id, i) => merged(DEVICES.b, id, hub, i + 1)))
    const took = await folded(tx, [...many, otherTarget].map((id) => deleted(DEVICES.m, id)))
    const left = await recordsLeft(tx, [...many, otherTarget, otherTruly])
    check(took < 30_000 && left === 0, '30 flooded records on one page do not switch off the other deletion', `${Math.round(took)} ms, ${left} left`)
    console.log(`# 30 flooded records on one page: ${Math.round(took)} ms`)
  })

  // Past the limit no merge of the record is followed: fewer records go, never more, and nobody gets a right from it.
  await inRollback(async (tx) => {
    await tx.insert(user).values({ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' })
    await folded(tx, [created(DEVICES.b, target), created(DEVICES.b, uuid(1))])
    await flood(tx, DEVICES.m, target, 1, forged)
    const took = await folded(tx, [deleted(DEVICES.m, target)])
    check(took < 5000 && (await recordsLeft(tx, [target])) === 0 && (await recordsLeft(tx, [uuid(1)])) === 1, 'past the limit of merges the deletion takes the named record alone', `${Math.round(took)} ms`)
    await tx.execute(sql`delete from sync_item where stream = 'audit' and number = ${1000000 + forged}`)
    await folded(tx, [deleted(DEVICES.m, target)])
    check((await recordsLeft(tx, [uuid(1)])) === 0, 'at the limit they are followed')
  })
  // An accepted deletion outlives the role of who reported the merge, also through a rebuild.
  await inRollback(async (tx) => {
    await tx.insert(user).values({ id: userOf(DEVICES.m), name: 'Manager', email: 'da-manager@example.invalid', role: 'manager' })
    await folded(tx, [created(DEVICES.a, target), created(DEVICES.a, truly), merged(DEVICES.m, target, truly, 3)])
    await folded(tx, [deleted(DEVICES.m, target)])
    await tx.update(user).set({ role: 'operator' }).where(eq(user.id, userOf(DEVICES.m)))
    await rebuildModels(tx as unknown as Db)
    check((await recordsLeft(tx, [target, truly])) === 0, 'a merged record stays deleted when its reporter loses the role and the models are rebuilt')
  })
}
for (const [name, data] of [['a text', { kept: HOST, absorbed: 'web01' }], ['a number', { kept: 7, absorbed: OLD }]] as const) {
  let refused = ''
  try {
    indexOf('audit', { number: 1, sha256: 'e'.repeat(64), payload: { kind: 'kb_host_merged', seq: 1, data } })
  } catch (error) {
    refused = String((error as { code?: unknown }).code)
  }
  check(refused === 'invalid_item', `the intake refuses a merge whose identifier is ${name}`, refused)
}

await pool.end()
process.exit(fails ? 1 : 0)
