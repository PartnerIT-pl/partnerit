// Unit check that an item of the synchronisation gives its sender no right to read a system or a host record it only names: the
// first reporter of a record (the user of the item with the smallest id) has the right (`kb_system_user`, `record_owner`), the
// host is placed in a system, or taken out, only by that user, and the download of a system gives as a host's current fact the
// latest one of the host's or the system's first reporter. A person's own second core, and a second record the other user
// reports first, keep working. The models of version 29 (the right came with any item) give these rows by a rebuild. Every run
// happens in a transaction that is rolled back. Run as `npx tsx tests/record-owner-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { and, eq, inArray } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { ensureModelsReport, rebuildModels } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { describe } from '../server/lib/registry'
import { hostRecordsVisible, refNamesOf, registryVisible } from '../server/lib/manager/common'
import { documentDetail } from '../server/lib/manager/knowledge'
import { device, kbSystemUser, readModelState, recordOwner, registryAddress, registryDownload, registryFingerprint, registryHost, registryPlacement, registryProduction, registryReach, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SA = 'a0720000-0000-4000-8000-000000000001' // Alice's system
const SB = 'a0720000-0000-4000-8000-000000000002' // Bob's own system
const HA = 'a0720000-0000-4000-8000-0000000000a1' // Alice's host
const HB = 'a0720000-0000-4000-8000-0000000000b1' // Bob's own host
const ALICE = 'user-of-ro-alice-1'
const BOB = 'user-of-ro-bob'
const CAROL = 'user-of-ro-carol'
const nil = '00000000-0000-0000-0000-000000000000'
const PERSON = (device: string) => (device.startsWith('ro-alice') ? ALICE : device.startsWith('ro-carol') ? CAROL : BOB)

class Rollback extends Error {}
let n = 0
async function put(tx: any, device: string, stream: string, kind: string, payload: Record<string, unknown>): Promise<ModelItem> {
  const system = typeof payload.system_id === 'string' ? payload.system_id : null
  const host = typeof payload.host_id === 'string' ? payload.host_id : null
  const [row] = await tx.insert(syncItem).values({
    deviceId: device, userId: PERSON(device), stream, number: ++n, sha256: 'e'.repeat(64), kind, subject: stream === 'registry' ? (host ?? system) : system, object: stream === 'registry' ? (host ? system : null) : null, payload: { kind, ...payload },
  }).returning()
  return row as ModelItem
}
const factOf = (id: string, host: string, value: string, at: string) => ({ id, host_id: host, key: 'net.hostname', value, collector: 'linux.identity', command: 'read net.hostname', collected_at: at, confidence: 'read' })
const fact = (id: string, system: string, host: string, value: string, at: string) => ({ at, system_id: system, fact_id: id, host_id: host, fact: factOf(id, host, value, at) })
const note = (id: string, system: string, text: string) => ({ at: '2026-12-12T10:30:00Z', system_id: system, document_id: `system:${system}`, note_id: id, note: { id, document_id: `system:${system}`, kind: 'observation', text, basis: 'fake', author: 'claude:conv-1', created_at: '2026-12-12T10:30:00Z', refs: [] } })

/** What each user may read, as the manager's views decide it. */
async function readable(tx: any, userId: string) {
  const scope = { db: tx, userId, all: false }
  const systems = (await tx.select({ id: registrySystem.systemId }).from(registrySystem).where(and(inArray(registrySystem.systemId, [SA, SB]), registryVisible(scope)))).map((r: any) => r.id)
  const hosts = (await tx.select({ id: registryHost.hostId }).from(registryHost).where(and(inArray(registryHost.hostId, [HA, HB]), hostRecordsVisible(scope)))).map((r: any) => r.id)
  return { systems: systems.sort(), hosts: hosts.sort() }
}

const seen: Record<string, any> = {}
try {
  await db.transaction(async (tx) => {
    const items = [
      // Alice's core reports her system and host first and places the host; her second core uploads her notes and facts too.
      await put(tx, 'ro-alice-1', 'registry', 'system_created', { at: '2026-12-12T09:00:00Z', system_id: SA, name: 'Alice billing', prefix: 'ab', area: null, created_by: 'alice' }),
      await put(tx, 'ro-alice-1', 'registry', 'host_created', { at: '2026-12-12T09:01:00Z', host_id: HA, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [] }),
      await put(tx, 'ro-alice-1', 'registry', 'host_assigned', { at: '2026-12-12T09:02:00Z', host_id: HA, system_id: SA }),
      await put(tx, 'ro-alice-1', 'kb', 'fact_added', fact('ro-f1', SA, HA, 'alice.example.test', '2026-12-12T09:03:00Z')),
      // Bob reports his own system and host first.
      await put(tx, 'ro-bob', 'registry', 'system_created', { at: '2026-12-12T09:10:00Z', system_id: SB, name: 'Bob lab', prefix: 'bl', area: null, created_by: 'bob' }),
      await put(tx, 'ro-bob', 'registry', 'host_created', { at: '2026-12-12T09:11:00Z', host_id: HB, machine_name: 'lab01', address: 'lab01.example.test:22', fingerprints: [] }),
      await put(tx, 'ro-bob', 'registry', 'host_assigned', { at: '2026-12-12T09:12:00Z', host_id: HB, system_id: SB }),
      // Bob names Alice's system and host: in a note, in a placement of her host into his system, and in a later fact about it.
      await put(tx, 'ro-bob', 'kb', 'note_added', note('ro-n1', SA, 'a note of another person')),
      await put(tx, 'ro-bob', 'registry', 'host_assigned', { at: '2026-12-12T10:00:00Z', host_id: HA, system_id: SB }),
      await put(tx, 'ro-bob', 'kb', 'fact_added', fact('ro-f2', SB, HA, 'bob-says.example.test', '2026-12-12T11:00:00Z')),
      await put(tx, 'ro-bob', 'registry', 'host_unassigned', { at: '2026-12-12T12:00:00Z', host_id: HA, system_id: SA }),
      // Alice's second core: the same account, so her own items work as before.
      await put(tx, 'ro-alice-2', 'kb', 'fact_added', fact('ro-f3', SA, HA, 'alice-2.example.test', '2026-12-12T10:00:00Z')),
    ]
    await applyItems(tx as never, items)
    seen.alice = await readable(tx, ALICE)
    seen.bob = await readable(tx, BOB)
    const namesFor = async (userId: string, all = false) => {
      const refs = await refNamesOf({ db: tx as never, userId, all }, [SA, `system:${SB}`, 'a0720000-0000-4000-8000-0000000000ff', nil], [])
      return [SA, `system:${SB}`, 'a0720000-0000-4000-8000-0000000000ff', nil].map((r) => `${refs.system(r)}/${refs.systemHidden(r)}`)
    }
    seen.names = [await namesFor(BOB), await namesFor(ALICE, true)]
    const doc = await documentDetail({ db: tx as never, userId: BOB, all: false }, `system:${SA}`, {})
    const same = await documentDetail({ db: tx as never, userId: ALICE, all: true }, `system:${SA}`, {})
    seen.document = [doc.system_id, doc.system_name, doc.system_name_hidden, same.system_name, same.system_name_hidden]
    // Bob attaches Alice's system the way a core does: it downloads the description (open to every device, and logged).
    await describe(tx as never, { userId: BOB, deviceId: 'ro-bob' }, SA, {})
    seen.bobAfter = await readable(tx, BOB)
    seen.pairs = (await tx.select().from(kbSystemUser).where(inArray(kbSystemUser.systemId, [SA, SB]))).map((r: any) => `${r.systemId.slice(-1)}:${r.userId}`).sort()
    seen.owners = (await tx.select().from(recordOwner).where(inArray(recordOwner.recordId, [SA, SB, HA, HB]))).map((r: any) => `${r.kind}:${r.recordId.slice(-2)}:${r.userId}`).sort()
    seen.placements = (await tx.select().from(registryPlacement).where(inArray(registryPlacement.hostId, [HA, HB]))).map((r: any) => `${r.hostId.slice(-2)}>${r.systemId.slice(-1)}:${r.assigned}`).sort()
    const down = await describe(tx as never, { userId: 'user-of-reader', deviceId: 'reader-dev' }, SA, {})
    seen.downHosts = down.hosts.map((h: any) => h.host_id)
    seen.downValues = down.facts.items.map((f: any) => f.value)
    const mine = await describe(tx as never, { userId: ALICE, deviceId: 'ro-alice-2' }, SA, {})
    seen.own = [down.facts.items.map((f: any) => f.own), mine.facts.items.map((f: any) => f.own)]
    const downB = await describe(tx as never, { userId: 'user-of-reader', deviceId: 'reader-dev' }, SB, {})
    seen.downBHosts = downB.hosts.map((h: any) => h.host_id)

    // The models as version 29 built them: the right came with any item, a placement of anybody took effect.
    await tx.delete(recordOwner).where(inArray(recordOwner.recordId, [SA, SB, HA, HB]))
    await tx.insert(kbSystemUser).values({ systemId: SA, userId: BOB }).onConflictDoNothing()
    await tx.update(registryPlacement).set({ assigned: false }).where(eq(registryPlacement.hostId, HA))
    await tx.insert(readModelState).values({ name: 'sync-models', version: 29 }).onConflictDoUpdate({ target: readModelState.name, set: { version: 29 } })
    const report = await ensureModelsReport(tx as never)
    seen.report = report
    seen.rebuiltPairs = (await tx.select().from(kbSystemUser).where(inArray(kbSystemUser.systemId, [SA, SB]))).map((r: any) => `${r.systemId.slice(-1)}:${r.userId}`).sort()
    seen.rebuiltPlacements = (await tx.select().from(registryPlacement).where(inArray(registryPlacement.hostId, [HA, HB]))).map((r: any) => `${r.hostId.slice(-2)}>${r.systemId.slice(-1)}:${r.assigned}`).sort()
    seen.rebuiltBob = await readable(tx, BOB)
    seen.rebuiltPairsBob = (await tx.select().from(kbSystemUser).where(eq(kbSystemUser.userId, BOB))).map((r: any) => r.systemId.slice(-1)).sort()
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
const j = JSON.stringify
check(j(seen.bob) === j({ systems: [SB], hosts: [HB] }), 'a user who names another person\'s system and host (in a note, a placement, a fact, an unassignment) reads neither, only the ones they reported first', j(seen.bob))
check(j(seen.alice) === j({ systems: [SA], hosts: [HA] }), 'the first reporter, with a second core of the same account, reads the system and the host', j(seen.alice))
check(j(seen.pairs) === j([`1:${ALICE}`, `2:${BOB}`]), 'the right to read a system (kb_system_user) is the first reporter\'s alone', j(seen.pairs))
check(j(seen.placements) === j([`a1>1:true`, `b1>2:true`]), 'another user\'s placement of a host into their system, and their unassignment of it, change nothing', j(seen.placements))
check(j(seen.downHosts) === j([HA]) && j(seen.downBHosts) === j([HB]), 'the download of a system lists the hosts its first reporter placed, so another user\'s system does not list a host that is not theirs', j([seen.downHosts, seen.downBHosts]))
check(j(seen.downValues) === j(['alice-2.example.test']), 'the current fact of the host in the download is the latest of its first reporter\'s account, not a later one another user stated', j(seen.downValues))
check(j(seen.own) === j([[false], [true]]), 'a description says of a fact whether the signed-in account uploaded it, also from another core of that account', j(seen.own))
check(j(seen.names) === j([['null/true', 'Bob lab/false', 'null/true', 'null/false'], ['Alice billing/false', 'Bob lab/false', 'null/false', 'null/false']]), 'a name the caller may not read is said to be hidden, the same for a system the server does not know; a manager is told of none', j(seen.names))
check(j(seen.document) === j([SA, null, true, 'Alice billing', false]), 'a document gives the system it is of, with its name only to a caller who may read it', j(seen.document))
check(j(seen.bobAfter) === j({ systems: [SA, SB], hosts: [HA, HB] }), 'a user whose device downloaded the description of a system (the way an adopted system is attached) reads it, and the hosts its first reporter placed in it', j(seen.bobAfter))
check(seen.report !== null && seen.report.skipped === 0, 'models of version 29 are rebuilt without skipping an item', j(seen.report))
check(j(seen.rebuiltPairs) === j(seen.pairs) && j(seen.rebuiltPlacements) === j(seen.placements) && j(seen.rebuiltBob) === j(seen.bobAfter) && j(seen.rebuiltPairsBob) === j(['2']), 'the rebuild of the models of version 29 gives the rows the intake gives, and takes the stored right Bob had to the system he only named back (his download stays)', j([seen.rebuiltPairs, seen.rebuiltPlacements, seen.rebuiltBob, seen.rebuiltPairsBob]))

// The first reporter's account is deleted (its devices stay, revoked, and its items stay) and the colleague who takes over registers
// the same machines: the hosts can be moved by the colleague, in the intake and in a rebuild alike.
const taken: Record<string, any> = {}
try {
  await db.transaction(async (tx) => {
    await applyItems(tx as never, [
      await put(tx, 'ro-alice-1', 'registry', 'system_created', { at: '2026-12-12T09:00:00Z', system_id: SA, name: 'Alice billing', prefix: 'ab', area: null, created_by: 'alice' }),
      await put(tx, 'ro-alice-1', 'registry', 'system_created', { at: '2026-12-12T09:00:30Z', system_id: SB, name: 'Alice second', prefix: 'as', area: null, created_by: 'alice' }),
      await put(tx, 'ro-alice-1', 'registry', 'host_created', { at: '2026-12-12T09:01:00Z', host_id: HA, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [] }),
      await put(tx, 'ro-alice-1', 'registry', 'host_assigned', { at: '2026-12-12T09:02:00Z', host_id: HA, system_id: SA }),
    ])
    // Alice's account is deleted: her device row is kept and her user row is gone. Carol's core registers the machine again.
    await tx.insert(device).values({ clientId: 'ro-alice-1', name: 'alice-core', userId: ALICE, revokedAt: new Date(), revokedBy: 'system:user-deleted' })
    const items = [
      await put(tx, 'ro-carol', 'registry', 'host_created', { at: '2026-12-13T09:01:00Z', host_id: HA, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [] }),
      await put(tx, 'ro-carol', 'registry', 'host_unassigned', { at: '2026-12-13T09:02:00Z', host_id: HA, system_id: SA }),
      await put(tx, 'ro-carol', 'registry', 'host_assigned', { at: '2026-12-13T09:03:00Z', host_id: HA, system_id: SB }),
    ]
    await applyItems(tx as never, items)
    const placements = async () => (await tx.select().from(registryPlacement).where(eq(registryPlacement.hostId, HA))).map((r: any) => `${r.systemId.slice(-1)}:${r.assigned}`).sort()
    taken.placements = await placements()
    taken.owner = (await tx.select().from(recordOwner).where(eq(recordOwner.recordId, HA))).map((r: any) => r.userId)
    await rebuildModels(tx as never)
    taken.rebuiltPlacements = await placements()
    taken.rebuiltOwner = (await tx.select().from(recordOwner).where(eq(recordOwner.recordId, HA))).map((r: any) => r.userId)
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
check(j(taken.placements) === j(['1:false', '2:true']) && j(taken.owner) === j([CAROL]), 'when the first reporter\'s account is gone, the account that reports the host next owns it and moves it between systems', j([taken.placements, taken.owner]))
check(j(taken.rebuiltPlacements) === j(taken.placements) && j(taken.rebuiltOwner) === j(taken.owner), 'a rebuild gives the same owner and placements', j([taken.rebuiltPlacements, taken.rebuiltOwner]))

// A user who deleted a system they only attached (by a download) stops reading it; downloading it again brings it back.
const attached: Record<string, any> = {}
try {
  await db.transaction(async (tx) => {
    await applyItems(tx as never, [await put(tx, 'ro-alice-1', 'registry', 'system_created', { at: '2026-12-12T09:00:00Z', system_id: SA, name: 'Alice billing', prefix: 'ab', area: null, created_by: 'alice' })])
    await describe(tx as never, { userId: BOB, deviceId: 'ro-bob' }, SA, {})
    attached.before = await readable(tx, BOB)
    await applyItems(tx as never, [await put(tx, 'ro-bob', 'registry', 'system_deleted', { at: '2026-12-12T12:00:00Z', system_id: SA })])
    attached.after = await readable(tx, BOB)
    attached.alice = await readable(tx, ALICE)
    await tx.insert(registryDownload).values({ userId: BOB, deviceId: 'ro-bob', systemId: SA, at: new Date(Date.now() + 60_000) })
    attached.again = await readable(tx, BOB)
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
check(j(attached.before.systems) === j([SA]) && j(attached.after.systems) === j([]) && j(attached.alice.systems) === j([SA]) && j(attached.again.systems) === j([SA]),
  'a user who deletes a system they attached by a download stops reading it, its owner still does, and a later download brings it back', j(attached))

// The content of a host record: only its first reporter writes it, and a core's connections come only from the core's first reporter.
const written: Record<string, any> = {}
const print = (value: string) => [{ kind: 'ssh_host_key', algorithm: 'ed25519', value }]
try {
  await db.transaction(async (tx) => {
    const reached = (host: string, instance: string, core: string, at: string) => ({ at, host_id: host, instance, core_host: core, account: 'ops' })
    const record = async (id: string) => {
      const [h] = await tx.select().from(registryHost).where(eq(registryHost.hostId, id))
      const reach = (await tx.select().from(registryReach).where(eq(registryReach.hostId, id))).map((r: any) => `${r.instance}@${r.coreHost}`).sort()
      const addresses = (await tx.select().from(registryAddress).where(eq(registryAddress.hostId, id))).map((r: any) => r.address).sort()
      const prints = (await tx.select().from(registryFingerprint).where(eq(registryFingerprint.hostId, id))).map((r: any) => r.value).sort()
      return { name: h?.machineName, given: h?.givenName, workspace: h?.workspaceId, kind: h?.kind, seenBy: h?.lastSeenUserId, addresses, prints, reach, marks: (await tx.select().from(registryProduction).where(eq(registryProduction.hostId, id))).length }
    }
    await applyItems(tx as never, [
      await put(tx, 'ro-alice-1', 'registry', 'host_created', { at: '2026-12-12T09:01:00Z', host_id: HA, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: print('SHA256:fake-alice') }),
      await put(tx, 'ro-alice-1', 'registry', 'host_reached', reached(HA, 'core-of-alice', 'jump-alice', '2026-12-12T09:02:00Z')),
      await put(tx, 'ro-bob', 'registry', 'host_created', { at: '2026-12-12T09:11:00Z', host_id: HB, machine_name: 'lab01', address: 'lab01.example.test:22', fingerprints: [] }),
    ])
    written.before = await record(HA)
    const at = '2026-12-12T12:00:00Z'
    // One upload with every change of Alice's record, in Bob's name; then Bob speaks for Alice's core about his own host.
    await applyItems(tx as never, [
      await put(tx, 'ro-bob', 'registry', 'host_created', { at, host_id: HA, machine_name: 'other', record_kind: 'cluster', address: 'created.example.test:22', fingerprints: print('SHA256:fake-bob-1') }),
      await put(tx, 'ro-bob', 'registry', 'host_address_removed', { at, host_id: HA, address: 'web01.example.test:22' }),
      await put(tx, 'ro-bob', 'registry', 'host_address_added', { at, host_id: HA, address: 'bob.example.test:22' }),
      await put(tx, 'ro-bob', 'registry', 'host_name_set', { at, host_id: HA, machine_name: 'renamed' }),
      await put(tx, 'ro-bob', 'registry', 'host_given_name_set', { at, host_id: HA, given_name: 'renamed' }),
      await put(tx, 'ro-bob', 'registry', 'host_workspace_set', { at, host_id: HA, workspace_id: SB }),
      await put(tx, 'ro-bob', 'registry', 'host_fingerprints_added', { at, host_id: HA, fingerprints: print('SHA256:fake-bob-2') }),
      await put(tx, 'ro-bob', 'registry', 'production_mark_set', { at, host_id: HA, mark: 'confirmed' }),
      await put(tx, 'ro-bob', 'registry', 'host_assigned', { at, host_id: HA, system_id: SB }),
      await put(tx, 'ro-bob', 'registry', 'host_reached', reached(HA, 'core-of-bob', 'jump-bob', at)),
      await put(tx, 'ro-bob', 'registry', 'host_reached', reached(HA, 'core-of-alice', 'jump-bob', at)),
      await put(tx, 'ro-bob', 'registry', 'host_reached', reached(HB, 'core-of-alice', 'jump-bob', at)),
      await put(tx, 'ro-bob', 'registry', 'host_reached', reached(HB, 'core-of-bob', 'jump-bob', at)),
    ])
    written.after = await record(HA)
    written.bob = await record(HB)
    // Alice's second core, the same account: her changes are taken.
    await applyItems(tx as never, [
      await put(tx, 'ro-alice-2', 'registry', 'host_address_added', { at, host_id: HA, address: '192.0.2.10:22' }),
      await put(tx, 'ro-alice-2', 'registry', 'host_given_name_set', { at, host_id: HA, given_name: 'Billing web' }),
    ])
    written.own = await record(HA)
    await rebuildModels(tx as never)
    written.rebuilt = [await record(HA), await record(HB)]
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
check(written.before.name === 'web01' && j(written.before.reach) === j(['core-of-alice@jump-alice']) && j(written.after) === j(written.before),
  'nothing another user uploads about a host record changes it: its name, kind, addresses, fingerprints, workspace, marks and the cores that reached it stay', j([written.before, written.after]))
check(j(written.bob.reach) === j(['core-of-bob@jump-bob']), 'a user reports connections of their own core only, also about their own host', j(written.bob))
check(j(written.own.addresses) === j(['192.0.2.10:22', 'web01.example.test:22']) && written.own.given === 'Billing web', 'a second core of the first reporter\'s account changes the record', j(written.own))
check(j(written.rebuilt) === j([written.own, written.bob]), 'a rebuild gives the same records', j(written.rebuilt))
await pool.end()
process.exit(fails ? 1 : 0)
