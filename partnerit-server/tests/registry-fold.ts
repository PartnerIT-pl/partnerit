// Unit checks of the registry fold (server/lib/models/registry.ts) and of the placements against the test database: the
// same items of two devices applied in several orders give the same rows (the intake sees devices' batches in any
// order), the rules of each column, a host in several systems (one placement per pair: a stale unassign of one system
// leaves the others, and a machine placed by two stations is information, not a collision), placements derived from the
// `kb` items of old stations, the move of unplaced notes, a rebuild from `sync_item` that gives the same rows as the
// intake, and the readers over placements. Every run happens in a transaction that is rolled back, so nothing stays in
// the database. Run by tests/e2e.sh as `npx tsx tests/registry-fold.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { and, eq, inArray } from 'drizzle-orm'
import { createDb, type Db } from '../server/lib/db'
import { applyItems, earliestGone } from '../server/lib/models/apply'
import { rebuildModels } from '../server/lib/models/rebuild'
import { applyRegistry } from '../server/lib/models/registry'
import { collisionsOf, describe, listRegistry, lookup, parseLookup } from '../server/lib/registry'
import { systemDetail } from '../server/lib/manager/knowledge'
import type { ModelItem } from '../server/lib/models/util'
import { kbFact, kbFactGone, kbHost, kbNote, kbSystemUser, registryAddress, registryFingerprint, registryHost, registryPlacement, registryReach, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const S1 = 'f01d0000-0000-4000-8000-000000000001'
const S2 = 'f01d0000-0000-4000-8000-000000000002'
const S3 = 'f01d0000-0000-4000-8000-000000000003'
const H1 = 'f01d0000-0000-4000-8000-0000000000a1'
const H2 = 'f01d0000-0000-4000-8000-0000000000b2'
const H3 = 'f01d0000-0000-4000-8000-0000000000b3'
const H4 = 'f01d0000-0000-4000-8000-0000000000b4'
const H5 = 'f01d0000-0000-4000-8000-0000000000b5'
const FP = 'SHA256:Zm9sZC10ZXN0LWZpbmdlcnByaW50LW9ubHktZmFrZQ'
const systems = [S1, S2, S3]
const hosts = [H1, H2, H3, H4, H5]

let id = 900_000_000
const item = (device: string, number: number, kind: string, payload: Record<string, unknown>, extra: Partial<ModelItem> = {}): ModelItem => ({
  id: ++id, deviceId: device, userId: `user-of-${device}`, stream: 'registry', number, sha256: 'a'.repeat(64), receivedAt: new Date('2026-12-07T00:00:00Z'),
  kind, subject: (payload.host_id ?? payload.system_id) as string, object: null, payload: { kind, ...payload }, rejectedRule: null, ...extra,
})
const fp = { kind: 'ssh-host-key', algorithm: 'ED25519', value: FP }
// Device A: creates S1, records H1 and places it, renames S1, unassigns and reassigns H1.
const a = [
  item('dev-a', 1, 'system_created', { at: '2026-12-07T10:00:00Z', system_id: S1, name: 'Billing', prefix: 'bil', area: 'finance', created_by: 'ann' }),
  item('dev-a', 2, 'host_created', { at: '2026-12-07T10:01:00Z', host_id: H1, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp] }),
  item('dev-a', 3, 'host_assigned', { at: '2026-12-07T10:02:00Z', host_id: H1, system_id: S1 }),
  item('dev-a', 4, 'system_renamed', { at: '2026-12-07T12:00:00Z', system_id: S1, name: 'Billing and invoices' }),
  item('dev-a', 5, 'host_unassigned', { at: '2026-12-07T12:01:00Z', host_id: H1, system_id: S1 }),
  item('dev-a', 6, 'host_assigned', { at: '2026-12-07T12:02:00Z', host_id: H1, system_id: S1 }),
  item('dev-a', 7, 'host_address_added', { at: '2026-12-07T12:03:00Z', host_id: H1, address: '192.0.2.1:22' }),
  item('dev-a', 8, 'host_address_added', { at: '2026-12-07T09:00:00Z', host_id: H1, address: 'web01.example.test:22' }),
  item('dev-a', 9, 'host_assigned', { at: '2026-12-07T09:00:00Z', host_id: H4, system_id: S1 }),
  item('dev-a', 10, 'host_unassigned', { at: '2026-12-07T12:30:00Z', host_id: H4, system_id: S1 }),
  item('dev-a', 11, 'host_assigned', { at: '2026-12-07T12:00:00Z', host_id: H5, system_id: S1 }),
  // Cores that reached H1: core-aaaa (twice, the later one renames the computer), a label that would be refused as a
  // device label, and an instance that is not a token.
  item('dev-a', 12, 'host_reached', { at: '2026-12-07T10:30:00Z', host_id: H1, instance: 'core-aaaa', core_host: 'jump1', account: 'ann' }),
  item('dev-a', 13, 'host_reached', { at: '2026-12-07T10:31:00Z', host_id: H1, instance: 'core-evil', core_host: '<b>jump</b>', account: 'ann' }),
  item('dev-a', 14, 'host_reached', { at: '2026-12-07T10:32:00Z', host_id: H1, instance: 'not a token!', core_host: 'jump1', account: 'ann' }),
]
// Device B: adopts S1 with the name it had at 11:00 (between A's creation and rename), its own host H2 of the same
// machine, a second system S2 with the same prefix, and a host H3 (same key and name as H1) placed in S2.
const b = [
  item('dev-b', 1, 'system_adopted', { at: '2026-12-07T11:00:00Z', system_id: S1, name: 'Billing', prefix: 'bil', area: 'finance', created_by: 'bob' }),
  item('dev-b', 2, 'host_created', { at: '2026-12-07T11:01:00Z', host_id: H2, machine_name: null, address: 'web01.example.test:22', fingerprints: [fp] }),
  item('dev-b', 3, 'host_name_set', { at: '2026-12-07T11:02:00Z', host_id: H2, machine_name: 'web01' }),
  item('dev-b', 4, 'host_assigned', { at: '2026-12-07T11:03:00Z', host_id: H2, system_id: S1 }),
  item('dev-b', 5, 'system_created', { at: '2026-12-07T11:04:00Z', system_id: S2, name: 'Billing copy', prefix: 'bil', area: null, created_by: 'bob' }),
  item('dev-b', 6, 'host_created', { at: '2026-12-07T11:05:00Z', host_id: H3, machine_name: 'WEB01', address: '198.51.100.7:22', fingerprints: [fp] }),
  item('dev-b', 7, 'host_assigned', { at: '2026-12-07T11:06:00Z', host_id: H3, system_id: S2 }),
  // ignored: a stub, a refused item, a malformed fingerprint list
  item('dev-b', 8, 'system_renamed', { at: '2026-12-07T13:00:00Z', system_id: S2, withheld: { reason: 'secret', rule: 'text.secret.token' } }),
  item('dev-b', 9, 'system_renamed', { at: '2026-12-07T13:01:00Z', system_id: S2, name: 'never' }, { rejectedRule: 'bearer_value', payload: null }),
  item('dev-b', 10, 'host_fingerprints_added', { at: '2026-12-07T13:02:00Z', host_id: H3, fingerprints: [{ kind: 'password', value: 'x' }, 'junk'] }),
  // a host assigned to a system whose creation this server never received
  item('dev-b', 11, 'host_assigned', { at: '2026-12-07T13:03:00Z', host_id: H3, system_id: S3 }),
  item('dev-b', 12, 'host_assigned', { at: '2026-12-07T11:07:00Z', host_id: H3, system_id: S2 }),
  // H4: station A put it in S1 at 09:00, station B in S2 at 11:30, and A took it out of S1 at 12:30 (after B's placement).
  // The old fold forgot the placement in S2; every other placement stays now.
  item('dev-b', 13, 'host_assigned', { at: '2026-12-07T11:30:00Z', host_id: H4, system_id: S2 }),
  // H5: placed in S1 at 12:00, and an unassign of S1 that is older (09:00) arrives later: it changes nothing.
  item('dev-b', 14, 'host_unassigned', { at: '2026-12-07T09:00:00Z', host_id: H5, system_id: S1 }),
  // The same core later (its computer was renamed) and another core earlier; the older sighting of core-aaaa arrives last in some orders.
  item('dev-b', 15, 'host_reached', { at: '2026-12-07T11:50:00Z', host_id: H1, instance: 'core-aaaa', core_host: 'jump1-renamed', account: 'ann' }),
  item('dev-b', 16, 'host_reached', { at: '2026-12-07T09:30:00Z', host_id: H1, instance: 'core-bbbb', core_host: 'laptop2', account: 'bob' }),
  item('dev-b', 17, 'host_reached', { at: '2026-12-07T11:40:00Z', host_id: H3, instance: 'core-bbbb', core_host: 'laptop2', account: 'bob' }),
  item('dev-b', 18, 'host_reached', { at: '2026-12-07T09:00:00Z', host_id: H1, instance: 'core-aaaa', core_host: 'jump1-stale', account: 'ann' }),
]

class Rollback extends Error {}
async function run(order: ModelItem[][]): Promise<{ rows: string; described: string; collisions: Awaited<ReturnType<typeof collisionsOf>> }> {
  let out: { rows: string; described: string; collisions: Awaited<ReturnType<typeof collisionsOf>> } | undefined
  try {
    await db.transaction(async (tx) => {
      for (const batch of order) await applyRegistry(tx, batch)
      const rows = {
        systems: await tx.select().from(registrySystem).where(inArray(registrySystem.systemId, systems)).orderBy(registrySystem.systemId),
        hosts: await tx.select().from(registryHost).where(inArray(registryHost.hostId, hosts)).orderBy(registryHost.hostId),
        fingerprints: await tx.select().from(registryFingerprint).where(inArray(registryFingerprint.hostId, hosts)).orderBy(registryFingerprint.hostId),
        addresses: await tx.select().from(registryAddress).where(inArray(registryAddress.hostId, hosts)).orderBy(registryAddress.hostId, registryAddress.address),
        placements: await tx.select().from(registryPlacement).where(inArray(registryPlacement.hostId, hosts)).orderBy(registryPlacement.hostId, registryPlacement.systemId),
        reach: await tx.select().from(registryReach).where(inArray(registryReach.hostId, hosts)).orderBy(registryReach.hostId, registryReach.instance),
      }
      const described = JSON.stringify((await describe(tx as unknown as Db, { userId: 'user-of-manager', deviceId: 'dev-fold-reach' }, S1, {})).hosts)
      out = { rows: JSON.stringify(rows), described, collisions: await collisionsOf(tx as unknown as Db, systems, { shared: true }) }
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
  return out!
}

const forward = await run([a, b])
const orders: Array<[string, ModelItem[][]]> = [
  ['device B first', [b, a]],
  ['one item per batch, interleaved', a.flatMap((x, i) => [[x], ...(b[i] ? [[b[i]!]] : [])]).concat(b.slice(a.length).map((x) => [x]))],
  ['every item reversed', [[...b].reverse(), [...a].reverse()]],
]
for (const [name, order] of orders) {
  const other = await run(order)
  check(other.rows === forward.rows && other.described === forward.described, `the rows do not depend on the order of arrival (${name})`, `${forward.rows}\n${other.rows}`)
}

const r = JSON.parse(forward.rows) as { systems: any[]; hosts: any[]; fingerprints: any[]; addresses: any[]; placements: any[]; reach: any[] }
const s1 = r.systems.find((s) => s.systemId === S1)
const s2 = r.systems.find((s) => s.systemId === S2)
const s3 = r.systems.find((s) => s.systemId === S3)
check(s1?.name === 'Billing and invoices', 'the latest own rename wins over an adoption that carried an older name', s1?.name)
check(s1?.createdBy === 'ann' && s1.createdDeviceId === 'dev-a' && s1.adopted === false && s1.prefix === 'bil' && s1.area === 'finance', 'the creation wins over an adoption for the creator, prefix and area', JSON.stringify(s1))
check(s2?.name === 'Billing copy', 'a withheld and a refused rename change nothing', s2?.name)
check(s3 && s3.name === null && s3.prefix === null && s3.createdRank === 9, 'a system known only from an assignment exists without a name or prefix', JSON.stringify(s3))
const h1 = r.hosts.find((h) => h.hostId === H1)
const h2 = r.hosts.find((h) => h.hostId === H2)
const h3 = r.hosts.find((h) => h.hostId === H3)
check(h1?.machineName === 'web01' && h1.lastSeenDeviceId === 'dev-a', 'a host record keeps its name and the device that saw it last', JSON.stringify(h1))
check(h2?.machineName === 'web01', 'a machine name set later fills a host created without one', JSON.stringify(h2))
const placed = (host: string) => r.placements.filter((x) => x.hostId === host && x.assigned).map((x) => x.systemId).sort().join()
check(placed(H1) === S1 && r.placements.filter((x) => x.hostId === H1).length === 1, 'the latest change of a pair wins: H1 was unassigned and assigned again, so it is in S1 (one row for the pair)', JSON.stringify(r.placements))
check(placed(H3) === [S2, S3].sort().join(), 'a host assigned by one station to two systems is in both: a placement is per pair, nothing is refused because of another one', placed(H3))
check(placed(H4) === S2 && r.placements.some((x) => x.hostId === H4 && x.systemId === S1 && x.assigned === false),
  'a stale unassign of one system (H4 out of S1 after station B put it in S2) removes only that placement and leaves S2', JSON.stringify(r.placements.filter((x) => x.hostId === H4)))
check(placed(H5) === S1, 'an unassign older than the assignment of the same pair changes nothing', JSON.stringify(r.placements.filter((x) => x.hostId === H5)))
check(h1 !== undefined && !('systemId' in h1), 'the host record has no system column of its own any more', JSON.stringify(h1))
check(r.fingerprints.length === 3 && r.fingerprints.every((f) => f.kind === 'ssh-host-key' && f.value === FP), 'fingerprints are a set; one of an unknown kind is dropped', JSON.stringify(r.fingerprints))
const addr = r.addresses.find((x) => x.hostId === H1 && x.address === 'web01.example.test:22')
check(r.addresses.filter((x) => x.hostId === H1).length === 2 && new Date(addr.firstSeenAt).toISOString() === '2026-12-07T09:00:00.000Z' && new Date(addr.lastSeenAt).toISOString() === '2026-12-07T10:01:00.000Z',
  'an address keeps the earliest and the latest time it was seen', JSON.stringify(r.addresses))

const reachOf = (host: string) => r.reach.filter((x) => x.hostId === host)
check(reachOf(H1).map((x) => x.instance).join() === 'core-aaaa,core-bbbb', 'a core that connected is one row per host and core; a refused label and an instance that is no token add none', JSON.stringify(r.reach))
check(reachOf(H1).find((x) => x.instance === 'core-aaaa')?.coreHost === 'jump1-renamed' && reachOf(H3).length === 1, 'the later connection of a core wins its labels, whatever the order of arrival; a host record of another station has its own row', JSON.stringify(r.reach))
const downloaded = (JSON.parse(forward.described) as Array<{ host_id: string; reachable_from: any[] }>).find((h) => h.host_id === H1)?.reachable_from
check(JSON.stringify(downloaded) === JSON.stringify([
  { instance: 'core-aaaa', host: 'jump1-renamed', account: 'ann', last_connected_at: '2026-12-07T11:50:00.000Z' },
  { instance: 'core-bbbb', host: 'laptop2', account: 'bob', last_connected_at: '2026-12-07T09:30:00.000Z' },
]), 'the description of a system gives each host the cores it is reached from, the newest connection first', JSON.stringify(downloaded))

// S1 holds H1 and H2 (same machine, same system), H3 is in S2 and S3.
const c = forward.collisions
check(c.get(S1)?.prefix.join() === S2 && c.get(S2)?.prefix.join() === S1, 'the same prefix on two systems is a collision of both', JSON.stringify([...c]))
check([...c.values()].every((x) => x.hosts.length === 0), 'a machine in several systems is no collision: the old host list of a collision stays empty')
check(c.get(S1)?.shared.some((x) => x.host_id === H1 && x.other_system_id === S3 && x.other_host_id === H3) === true && c.get(S3)?.shared.length === 2,
  'one machine (same fingerprint, same name ignoring case) placed in two systems by two stations is reported as information ("also in"), with both host identifiers', JSON.stringify([...c]))
check(!c.get(S1)?.shared.some((x) => x.other_system_id === S1) && !c.get(S2)?.shared.some((x) => x.host_id === H3 && x.other_host_id === H3),
  'two host records of one machine in the same system, and one host record in two systems, are not reported against themselves')

// ---- placements derived from the knowledge-base items of old stations, unplaced notes, and the rebuild ----
// An old station states where a host is only through the `system_id` of its changes: a fact of a system places the host
// there (at the epoch, so any registry item beats it), `host_placed` moves it and gives its unplaced notes the system.
const NIL = '00000000-0000-0000-0000-000000000000'
const [HK1, HK2, HK3, HK4, HK7, HK8] = [1, 2, 3, 4, 7, 8].map((n) => `f01d0000-0000-4000-8000-0000000000c${n}`) as [string, string, string, string, string, string]
const FP2 = 'SHA256:Zm9sZC10ZXN0LXNlY29uZC1mYWtlLWZpbmdlcnByaW50'
interface Draft {
  device: string
  stream: 'kb' | 'registry'
  kind: string
  payload: Record<string, unknown>
}
const factOf = (id: string, host: string, key: string, value: string, at: string) => ({ id, host_id: host, key, value, collector: 'linux.identity', command: `read ${key}`, collected_at: at, confidence: 'read' })
const kb = (device: string, kind: string, system: string, at: string, body: Record<string, unknown>): Draft => ({ device, stream: 'kb', kind, payload: { at, system_id: system, ...body } })
const factAdded = (device: string, system: string, host: string, id: string, at: string): Draft =>
  kb(device, 'fact_added', system, at, { fact_id: id, host_id: host, fact: factOf(id, host, 'net.hostname', 'srv.example.test', at) })
const noteAdded = (device: string, system: string, doc: string, id: string, at: string): Draft =>
  kb(device, 'note_added', system, at, { document_id: doc, note_id: id, note: { id, document_id: doc, kind: 'observation', text: 'fake observation', basis: 'fake', author: 'ann', created_at: at, refs: [] } })
const placedFrom = (device: string, to: string, host: string, from: string, at: string): Draft => kb(device, 'host_placed', to, at, { document_id: `host:${host}`, host_id: host, from_system_id: from })
const regItem = (device: string, kind: string, at: string, body: Record<string, unknown>): Draft => ({ device, stream: 'registry', kind, payload: { at, ...body } })

// dev-old2 wrote a note about HK1 while it had no system, before dev-old placed it: another device's note is not moved.
const oldStations: Draft[] = [
  noteAdded('dev-fold-old2', NIL, `host:${HK1}`, 'fold-n3', '2026-12-08T09:00:00Z'),
  factAdded('dev-fold-old', NIL, HK1, 'fold-f1', '2026-12-08T10:00:00Z'),
  noteAdded('dev-fold-old', NIL, `host:${HK1}`, 'fold-n1', '2026-12-08T10:01:00Z'),
  placedFrom('dev-fold-old', S1, HK1, NIL, '2026-12-08T10:05:00Z'),
  noteAdded('dev-fold-old', NIL, `host:${HK1}`, 'fold-n2', '2026-12-08T10:06:00Z'),
  factAdded('dev-fold-old', S1, HK2, 'fold-f2', '2026-12-08T10:10:00Z'),
  placedFrom('dev-fold-old', S2, HK2, S1, '2026-12-08T10:20:00Z'),
  factAdded('dev-fold-old', S1, HK3, 'fold-f3', '2026-12-08T10:30:00Z'),
  placedFrom('dev-fold-old', NIL, HK3, S1, '2026-12-08T10:40:00Z'),
  // a station that knows placements: facts with the nil system, a host in two systems, placed notes, one placement taken away
  factAdded('dev-fold-new', NIL, HK4, 'fold-f4', '2026-12-08T11:00:00Z'),
  regItem('dev-fold-reg', 'host_assigned', '2026-12-08T11:01:00Z', { host_id: HK4, system_id: S1 }),
  regItem('dev-fold-reg', 'host_assigned', '2026-12-08T11:02:00Z', { host_id: HK4, system_id: S3 }),
  noteAdded('dev-fold-new', S3, `host:${HK4}`, 'fold-n4', '2026-12-08T11:03:00Z'),
  noteAdded('dev-fold-new', S1, `host:${HK4}`, 'fold-n5', '2026-12-08T11:04:00Z'),
  regItem('dev-fold-reg', 'host_unassigned', '2026-12-08T11:05:00Z', { host_id: HK4, system_id: S3 }),
]
const allKbHosts = [HK1, HK2, HK3, HK4]
const noteIds = ['fold-n1', 'fold-n2', 'fold-n3', 'fold-n4', 'fold-n5']

/** Stores the drafts as `sync_item` rows (so their ids are the ones a rebuild replays) and returns them as the models see them. */
const counters = new Map<string, number>() // item numbers keep growing, also across the calls of one transaction
async function store(tx: any, drafts: Draft[]): Promise<ModelItem[]> {
  const out: ModelItem[] = []
  for (const d of drafts) {
    const key = `${d.device}/${d.stream}`
    const number = (counters.get(key) ?? 0) + 1
    counters.set(key, number)
    const [row] = await tx.insert(syncItem).values({
      deviceId: d.device, userId: `user-of-${d.device}`, stream: d.stream, number, sha256: 'b'.repeat(64), kind: d.kind,
      subject: String(d.payload.system_id ?? d.payload.host_id), payload: { kind: d.kind, ...d.payload },
    }).returning()
    out.push(row as ModelItem)
  }
  return out
}

async function snapshot(tx: any): Promise<{ text: string; placements: any[]; notes: any[]; hosts: any[]; users: any[] }> {
  const placements = await tx.select({ hostId: registryPlacement.hostId, systemId: registryPlacement.systemId, assigned: registryPlacement.assigned })
    .from(registryPlacement).where(inArray(registryPlacement.hostId, allKbHosts)).orderBy(registryPlacement.hostId, registryPlacement.systemId)
  const notes = await tx.select({ noteId: kbNote.noteId, systemId: kbNote.systemId }).from(kbNote).where(inArray(kbNote.noteId, noteIds)).orderBy(kbNote.noteId)
  const hostRows = await tx.select({ hostId: kbHost.hostId }).from(kbHost).where(inArray(kbHost.hostId, allKbHosts)).orderBy(kbHost.hostId)
  const users = await tx.select().from(kbSystemUser).where(and(eq(kbSystemUser.userId, 'user-of-dev-fold-reg'), inArray(kbSystemUser.systemId, [S1, S3]))).orderBy(kbSystemUser.systemId)
  return { text: JSON.stringify({ placements, notes, hostRows, users }), placements, notes, hosts: hostRows, users }
}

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

// The same items applied in one batch and one item per batch (the intake sees batches of any size), then replayed by the rebuild.
const whole = await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, oldStations))
  return snapshot(tx)
})
const single = await inRollback(async (tx) => {
  for (const item of await store(tx, oldStations)) await applyItems(tx, [item])
  return snapshot(tx)
})
check(whole.text === single.text, 'the placements and the notes do not depend on how the items of a stream are cut into batches', `${whole.text}\n${single.text}`)
const rebuilt = await inRollback(async (tx) => {
  for (const item of await store(tx, oldStations)) await applyItems(tx, [item])
  const before = (await snapshot(tx)).text
  const replayed = await rebuildModels(tx as unknown as Db)
  return { before, after: (await snapshot(tx)).text, replayed }
})
check(rebuilt.before === whole.text, 'the intake of the old format item by item gives the placements of the one-batch run', rebuilt.before)
check(rebuilt.after === rebuilt.before && rebuilt.replayed >= oldStations.length,
  'a rebuild of the models from sync_item gives the same placements and notes as the intake did (data written in the old format)', `${rebuilt.before}\n${rebuilt.after}`)

const placedBy = (snap: typeof whole, host: string) => snap.placements.filter((x) => x.hostId === host).map((x) => `${x.systemId.slice(-1)}${x.assigned ? '+' : '-'}`).join()
check(placedBy(whole, HK1) === '1+', 'a host placed by an old station (host_placed out of "no system") is in that system', placedBy(whole, HK1))
check(placedBy(whole, HK2) === '1-,2+', 'a fact of a system places a host there at the epoch, and a later host_placed out of it moves the host: only that pair is unassigned', placedBy(whole, HK2))
check(placedBy(whole, HK3) === '1-', 'a host_placed to "no system" takes the host out of the system it came from, and writes no placement for the nil system', placedBy(whole, HK3))
check(placedBy(whole, HK4) === '1+,3-', 'a station that knows placements: facts carry the nil system, a host assigned to two systems and taken out of one stays in the other', placedBy(whole, HK4))
const noteSystem = (id: string) => whole.notes.find((n) => n.noteId === id)?.systemId
check(noteSystem('fold-n1') === S1, 'the unplaced note of the same device with a lower item id moves into the system of the first placement', String(noteSystem('fold-n1')))
check(noteSystem('fold-n2') === NIL, 'an unplaced note of a later item does not move (they move only once, at the first placement)', String(noteSystem('fold-n2')))
check(noteSystem('fold-n3') === NIL, 'an unplaced note of another device does not move', String(noteSystem('fold-n3')))
check(noteSystem('fold-n4') === S3 && noteSystem('fold-n5') === S1, 'a note of a placement keeps its system, also after the host left that system')
check(whole.hosts.length === 4 && whole.users.map((u) => u.systemId).join() === [S1, S3].join(),
  'every host seen in the stream has a row, and the uploader of an assignment can see the system', JSON.stringify(whole.users))

// ---- the readers over placements: a machine placed in two systems by two stations ----
// HK7 is placed in S1 and S3 by station X; station Y placed another record of the same machine (HK8) in S2. Facts have
// the nil system; each system has its own notes; a host's notes belong to the system they were written in.
const readers: Draft[] = [
  regItem('dev-fold-x', 'system_created', '2026-12-09T09:00:00Z', { system_id: S1, name: 'Fold billing', prefix: 'fz1', area: null, created_by: 'ann' }),
  regItem('dev-fold-x', 'system_created', '2026-12-09T09:01:00Z', { system_id: S3, name: 'Fold ops', prefix: 'fz3', area: null, created_by: 'ann' }),
  regItem('dev-fold-x', 'host_created', '2026-12-09T09:02:00Z', { host_id: HK7, machine_name: 'app07', address: 'app07.example.test:22', fingerprints: [{ kind: 'ssh-host-key', algorithm: 'ED25519', value: FP2 }] }),
  regItem('dev-fold-x', 'host_assigned', '2026-12-09T09:03:00Z', { host_id: HK7, system_id: S1 }),
  regItem('dev-fold-x', 'host_assigned', '2026-12-09T09:04:00Z', { host_id: HK7, system_id: S3 }),
  regItem('dev-fold-y', 'system_created', '2026-12-09T09:05:00Z', { system_id: S2, name: 'Fold copy', prefix: 'fz2', area: null, created_by: 'bob' }),
  regItem('dev-fold-y', 'host_created', '2026-12-09T09:06:00Z', { host_id: HK8, machine_name: 'APP07', address: 'app07.example.test:22', fingerprints: [{ kind: 'ssh-host-key', algorithm: 'ED25519', value: FP2 }] }),
  regItem('dev-fold-y', 'host_assigned', '2026-12-09T09:07:00Z', { host_id: HK8, system_id: S2 }),
  factAdded('dev-fold-x', NIL, HK7, 'fold-f7', '2026-12-09T09:10:00Z'),
  noteAdded('dev-fold-x', S1, `system:${S1}`, 'fold-n8', '2026-12-09T09:11:00Z'),
  noteAdded('dev-fold-x', S1, `host:${HK7}`, 'fold-n7', '2026-12-09T09:12:00Z'),
  noteAdded('dev-fold-x', S3, `host:${HK7}`, 'fold-n6', '2026-12-09T09:13:00Z'),
  kb('dev-fold-x', 'document_regenerated', S1, '2026-12-09T09:14:00Z', { document_id: `system:${S1}`, sha256: 'c'.repeat(64), bytes: 100 }),
  kb('dev-fold-x', 'document_regenerated', NIL, '2026-12-09T09:15:00Z', { document_id: `host:${HK7}`, sha256: 'd'.repeat(64), bytes: 100 }),
]
const takeOut: Draft[] = [regItem('dev-fold-x', 'host_unassigned', '2026-12-09T10:00:00Z', { host_id: HK7, system_id: S3 })]
const bringBack: Draft[] = [regItem('dev-fold-x', 'host_assigned', '2026-12-09T11:00:00Z', { host_id: HK7, system_id: S3 })]
await inRollback(async (tx) => {
  const dbx = tx as unknown as Db
  const scope = { db: dbx, userId: 'user-of-manager', all: true }
  const rowOf = async (system: string) => (await listRegistry(scope, { q: system, limit: '200' })).items.find((x: any) => x.system_id === system) as any
  await applyItems(tx, await store(tx, readers))
  const [r1, r2, r3] = [await rowOf(S1), await rowOf(S2), await rowOf(S3)]
  check(r1?.hosts.map((h: any) => h.host_id).join() === HK7 && r3?.hosts.map((h: any) => h.host_id).join() === HK7 && r2?.hosts.map((h: any) => h.host_id).join() === HK8,
    'the registry lists a host under each system it is placed in', JSON.stringify([r1?.hosts, r3?.hosts]))
  check(r1?.hosts[0].system_ids.join() === [S1, S3].join(), 'a host shows all its systems in the order they were added (system_ids)', JSON.stringify(r1?.hosts[0]))
  check(r1?.collision === null && r2?.collision === null && r3?.collision === null,
    'the same machine placed in other systems by two stations is no collision (the prefixes differ)', JSON.stringify([r1?.collision, r2?.collision, r3?.collision]))
  check(r1?.shared.some((x: any) => x.host_id === HK7 && x.other_system_id === S2 && x.other_host_id === HK8) && r2?.shared.map((x: any) => x.other_system_id).sort().join() === [S1, S3].join(),
    'it is shown as information ("also in"): each system names the other systems that hold the same machine, with both host identifiers', JSON.stringify([r1?.shared, r2?.shared]))
  check((await listRegistry(scope, { q: 'f01d0000-0000-4000-8000-00000000000', collisions: '1' })).items.filter((x: any) => [S1, S2, S3].includes(x.system_id)).length === 0,
    'the filter "only collisions" does not list systems that only share a machine')
  const d1 = await systemDetail(scope, S1, {})
  const d3 = await systemDetail(scope, S3, {})
  check(d1.hosts.map((h) => h.host_id).join() === HK7 && d3.hosts.map((h) => h.host_id).join() === HK7 && d1.facts.total === 1 && d3.facts.total === 1,
    'a system shows the host and its facts when the host is also in another system (the facts belong to the host)', JSON.stringify([d1.facts.total, d3.facts.total]))
  check(d1.system.hosts === 1 && d1.system.current_facts === 1 && d1.system.documents === 2 && d1.system.notes === 2 && d3.system.notes === 1 && d3.system.documents === 1,
    'the counts of a system: its document and the host document, its note and the host\'s note in it; never the notes the host has in the other system', JSON.stringify([d1.system, d3.system]))
  check(d1.documents.find((d) => d.document_id === `host:${HK7}`)?.notes === 1 && d3.documents.find((d) => d.document_id === `host:${HK7}`)?.notes === 1 && d3.documents.every((d) => d.document_id !== `system:${S1}`),
    'the host document shows only the notes of that system in each of them', JSON.stringify([d1.documents, d3.documents]))
  const down = await describe(dbx, { userId: 'user-of-manager', deviceId: 'dev-fold-y' }, S3, {})
  check(down.hosts.map((h) => h.host_id).join() === HK7 && down.facts.total === 1 && down.notes.map((n) => n.note_id).join() === 'fold-n6' && down.notes_total === 1,
    'the download of a system holds the host, the host\'s facts and only the notes of that system', JSON.stringify(down.notes))
  const np1 = await describe(dbx, { userId: 'user-of-manager', deviceId: 'dev-fold-y' }, S1, { notes_limit: '1' })
  const np2 = await describe(dbx, { userId: 'user-of-manager', deviceId: 'dev-fold-y' }, S1, { notes_limit: '1', notes_page: '2' })
  const np3 = await describe(dbx, { userId: 'user-of-manager', deviceId: 'dev-fold-y' }, S1, { notes_limit: '1', notes_page: '3' })
  check(np1.notes.length === 1 && np2.notes.length === 1 && np3.notes.length === 0 && np1.notes[0]!.note_id !== np2.notes[0]!.note_id && np1.notes_total === 2 && np2.notes_page === 2 && np2.notes_limit === 1,
    'the notes of a download are paged by notes_page and notes_limit, and notes_total counts them all', JSON.stringify([np1.notes.length, np2.notes.length, np3.notes.length, np1.notes_total]))
  const badNotes = await describe(dbx, { userId: 'user-of-manager', deviceId: 'dev-fold-y' }, S1, { notes_limit: '501' }).then(() => false, () => true)
  check(badNotes, 'a notes_limit above the maximum is refused')
  const found = await lookup(dbx, parseLookup({ v: 1, fingerprints: [{ kind: 'ssh-host-key', value: FP2 }], machine_name: 'app07' }))
  check(found.systems.map((s) => s.system_id).sort().join() === [S1, S2, S3].sort().join() && found.systems.every((s) => s.collision === false) &&
    found.systems.find((s) => s.system_id === S1)?.hosts.map((h) => h.host_id).join() === HK7 && found.systems.find((s) => s.system_id === S2)?.hosts.map((h) => h.host_id).join() === HK8,
    'a lookup by fingerprint lists a host record under each of its systems, none of them flagged', JSON.stringify(found.systems.map((s) => [s.system_id.slice(-1), s.collision])))

  // Taking the host out of one system removes only that placement; its notes stay with the system and show again on return.
  await applyItems(tx, await store(tx, takeOut))
  const out1 = await systemDetail(scope, S1, {})
  const out3 = await systemDetail(scope, S3, {})
  check(out1.hosts.map((h) => h.host_id).join() === HK7 && out3.hosts.length === 0 && out3.facts.total === 0 && out3.system.notes === 0 && out3.system.documents === 0,
    'after an unassign of one placement the host is still in the other system, and the system it left shows neither it, its facts nor its notes', JSON.stringify([out1.hosts.length, out3.system]))
  check((await tx.select().from(kbNote).where(eq(kbNote.noteId, 'fold-n6')))[0]?.systemId === S3, 'the notes of the placement it left are neither moved nor deleted')
  check((await describe(dbx, { userId: 'user-of-manager', deviceId: 'dev-fold-y' }, S3, {})).hosts.length === 0, 'the download of the system it left lists no host')
  await applyItems(tx, await store(tx, bringBack))
  const back3 = await systemDetail(scope, S3, {})
  check(back3.hosts.map((h) => h.host_id).join() === HK7 && back3.system.notes === 1 && back3.documents.find((d) => d.document_id === `host:${HK7}`)?.notes === 1,
    'when the host returns to the system its notes show again', JSON.stringify(back3.system))
})

// ---- a fact reported gone stays gone whichever of the fact and its fact_gone arrives first ----
{
  const HG = 'f01d0000-0000-4000-8000-0000000000d1'
  const goneDrafts = (device: string): Draft[] => [
    kb(device, 'fact_gone', S1, '2026-12-09T10:05:00Z', { fact_id: 'fold-g1', host_id: HG, gone_at: '2026-12-09T10:05:00Z' }),
    kb(`${device}-b`, 'fact_gone', S1, '2026-12-09T10:03:00Z', { fact_id: 'fold-g1', host_id: HG, gone_at: '2026-12-09T10:03:00Z' }),
    factAdded(`${device}-c`, S1, HG, 'fold-g1', '2026-12-09T10:00:00Z'),
    factAdded(`${device}-c`, S1, HG, 'fold-g2', '2026-12-09T10:01:00Z'),
  ]
  const goneState = async (tx: any) => JSON.stringify([
    (await tx.select({ id: kbFact.factId, goneAt: kbFact.goneAt }).from(kbFact).where(inArray(kbFact.factId, ['fold-g1', 'fold-g2'])).orderBy(kbFact.factId)),
    (await tx.select().from(kbFactGone).where(inArray(kbFactGone.factId, ['fold-g1', 'fold-g2'])).orderBy(kbFactGone.factId)),
  ])
  const goneFirst = await inRollback(async (tx) => {
    for (const item of await store(tx, goneDrafts('dev-gone-a'))) await applyItems(tx, [item])
    return { state: await goneState(tx), n: await tx.select().from(kbFact).where(and(eq(kbFact.factId, 'fold-g1'))) }
  })
  const factFirst = await inRollback(async (tx) => {
    for (const item of (await store(tx, goneDrafts('dev-gone-a'))).reverse()) await applyItems(tx, [item])
    return goneState(tx)
  })
  const oneBatch = await inRollback(async (tx) => {
    await applyItems(tx, await store(tx, goneDrafts('dev-gone-a')))
    return goneState(tx)
  })
  const rebuiltGone = await inRollback(async (tx) => {
    for (const item of await store(tx, goneDrafts('dev-gone-a'))) await applyItems(tx, [item])
    await rebuildModels(tx as unknown as Db)
    return goneState(tx)
  })
  check(goneFirst.n[0]?.goneAt?.toISOString() === '2026-12-09T10:03:00.000Z', 'a fact that arrives after its fact_gone is gone, from the earliest report', JSON.stringify(goneFirst.n[0]?.goneAt))
  check(goneFirst.state.includes('"fold-g2","goneAt":null'), 'a fact nobody reported gone stays current', goneFirst.state)
  check(goneFirst.state === factFirst && goneFirst.state === oneBatch && goneFirst.state === rebuiltGone,
    'the gone state does not depend on the order of the items, on the batches, nor on a rebuild', `${goneFirst.state}\n${factFirst}\n${oneBatch}\n${rebuiltGone}`)
  const earliest = earliestGone([{ factId: 'x', at: new Date('2026-12-09T10:05:00Z') }, { factId: 'x', at: new Date('2026-12-09T10:03:00Z') }, { factId: 'y', at: new Date('2026-12-09T10:01:00Z') }])
  check(earliest.get('x')?.toISOString() === '2026-12-09T10:03:00.000Z' && earliest.size === 2, 'the earliest report of a fact wins, whatever the order of the reports')
}

await pool.end()
process.exit(fails > 0 ? 1 : 0)
