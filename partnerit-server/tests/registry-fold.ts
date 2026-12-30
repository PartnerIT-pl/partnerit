// Unit checks of the registry fold (server/lib/models/registry.ts) and of the placements against the test database: the
// same items of two devices applied in several orders give the same rows (the intake sees devices' batches in any
// order), the rules of each column, a host in several systems (one placement per pair: a stale unassign of one system
// leaves the others, and a machine placed by two stations is information, not a collision), placements derived from the
// `kb` items of old stations, the move of unplaced notes, a rebuild from `sync_item` that gives the same rows as the
// intake, and the readers over placements. Every run happens in a transaction that is rolled back, so nothing stays in
// the database. Run by tests/e2e.sh as `npx tsx tests/registry-fold.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { and, eq, inArray, sql } from 'drizzle-orm'
import { createDb, type Db } from '../server/lib/db'
import { applyItems, earliestGone } from '../server/lib/models/apply'
import { rebuildModels } from '../server/lib/models/rebuild'
import { applyRegistry } from '../server/lib/models/registry'
import { collisionsOf, describe, listRegistry, lookup, parseLookup } from '../server/lib/registry'
import { applyOwners } from '../server/lib/models/apply'
import { listAudit } from '../server/lib/manager/audit'
import { incidentSummary, listIncidents } from '../server/lib/manager/incidents'
import { issueDetail, listIssues } from '../server/lib/manager/issues'
import { indexOf } from '../server/lib/sync'
import { listSystems, systemDetail } from '../server/lib/manager/knowledge'
import { downloadWorkspaces, listWorkspaces, workspaceFilter } from '../server/lib/workspaces'
import { NotFound } from '../server/lib/manager/common'
import type { ModelItem } from '../server/lib/models/util'
import {
  beadsDatabase, beadsIssue, incident, recordOwner, kbFact, kbFactGone, kbHost, kbNote, kbSystem, kbSystemUser, registryAddress, registryFingerprint, registryHost, registryHostDeleted, registryPlacement, registryReach, registrySystem,
  registrySystemDeleted, registryLaunchWorkspace, registryWorkspace, registryWorkspaceDeleted, syncItem, user,
} from '../server/db/schema'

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

// The stations of one person ("-a" and "-b" of a name) share the account: only the user who reported a host first places it in a system.
const personOf = (device: string) => `user-of-${device.replace(/^dev-(a|b)$/, 'dev').replace(/^dev-fold-(old2|old|new|reg)$/, 'dev-fold').replace(/^dev-del-(stale|new)$/, 'dev-del-a').replace(/^dev-gone-a-(b|c)$/, 'dev-gone-a')}`
let id = 900_000_000
// The received time is later than every time the fixture items carry: a time ahead of it counts as the time of receipt (server/lib/models/util.ts whenBy).
const item = (device: string, number: number, kind: string, payload: Record<string, unknown>, extra: Partial<ModelItem> = {}): ModelItem => ({
  id: ++id, deviceId: device, userId: personOf(device), stream: 'registry', number, sha256: 'a'.repeat(64), receivedAt: new Date('2027-01-01T00:00:00Z'),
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

const applyRegistryOwned = async (conn: Parameters<typeof applyRegistry>[0], items: ModelItem[]) => { await applyOwners(conn, items); await applyRegistry(conn, items) }

class Rollback extends Error {}
async function run(order: ModelItem[][]): Promise<{ rows: string; described: string; collisions: Awaited<ReturnType<typeof collisionsOf>> }> {
  let out: { rows: string; described: string; collisions: Awaited<ReturnType<typeof collisionsOf>> } | undefined
  try {
    await db.transaction(async (tx) => {
      for (const batch of order) await applyRegistryOwned(tx, batch)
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
check(s1?.createdBy === 'ann' && s1.createdDeviceId === 'dev-a' && s1.adopted === false && s1.prefix === 'bil' && JSON.stringify(s1.areas) === '["finance"]', 'the creation wins over an adoption for the creator, prefix and groups (an old item\'s single area is a one-item list)', JSON.stringify(s1))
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
      deviceId: d.device, userId: personOf(d.device), stream: d.stream, number, sha256: 'b'.repeat(64), kind: d.kind,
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
  const users = await tx.select().from(kbSystemUser).where(and(eq(kbSystemUser.userId, 'user-of-dev-fold'), inArray(kbSystemUser.systemId, [S1, S3]))).orderBy(kbSystemUser.systemId)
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

// ---- a host moved from one system to another: its notes follow, only those of the device that moved it ----
// HK9: device mv-a wrote notes in S1 (before and after the move), device mv-b wrote one in S1 too. mv-a places the host in S2
// out of S1: the earlier notes of mv-a go with it; the later one and the note of mv-b stay in S1 (mv-b's placement did not change).
const HK9 = 'f01d0000-0000-4000-8000-0000000000c9'
const moveDrafts: Draft[] = [
  noteAdded('dev-mv-b', S1, `host:${HK9}`, 'mv-n3', '2026-12-10T09:00:00Z'),
  noteAdded('dev-mv-a', S1, `host:${HK9}`, 'mv-n1', '2026-12-10T10:00:00Z'),
  noteAdded('dev-mv-a', S1, `host:${HK9}`, 'mv-n1b', '2026-12-10T10:01:00Z'),
  placedFrom('dev-mv-a', S2, HK9, S1, '2026-12-10T10:05:00Z'),
  noteAdded('dev-mv-a', S1, `host:${HK9}`, 'mv-n2', '2026-12-10T10:06:00Z'),
]
const movedNotes = async (tx: any) => (await tx.select({ id: kbNote.noteId, s: kbNote.systemId }).from(kbNote).where(inArray(kbNote.noteId, ['mv-n1', 'mv-n1b', 'mv-n2', 'mv-n3'])).orderBy(kbNote.noteId))
  .map((n: any) => `${n.id}:${n.s.slice(-1)}`).join()
const movedWhole = await inRollback(async (tx) => { await applyItems(tx, await store(tx, moveDrafts)); return movedNotes(tx) })
const movedSingle = await inRollback(async (tx) => { for (const item of await store(tx, moveDrafts)) await applyItems(tx, [item]); return movedNotes(tx) })
const movedOtherOrder = await inRollback(async (tx) => {
  const items = await store(tx, moveDrafts)
  // the uploads of the two devices arrive in the other order
  await applyItems(tx, items.filter((i) => i.deviceId === 'dev-mv-a'))
  await applyItems(tx, items.filter((i) => i.deviceId === 'dev-mv-b'))
  return movedNotes(tx)
})
const movedRebuilt = await inRollback(async (tx) => { for (const item of await store(tx, moveDrafts)) await applyItems(tx, [item]); await rebuildModels(tx as unknown as Db); return movedNotes(tx) })
check(movedWhole === 'mv-n1:2,mv-n1b:2,mv-n2:1,mv-n3:1', 'a host moved out of a system takes the earlier notes of the device that moved it; later notes and another device\'s notes stay', movedWhole)
check(movedSingle === movedWhole && movedOtherOrder === movedWhole && movedRebuilt === movedWhole, 'the notes of a moved host do not depend on batching, on the order of the devices\' uploads, or on a rebuild', `${movedSingle} ${movedOtherOrder} ${movedRebuilt}`)

// ---- the collision of a prefix applies within one workspace ----
{
  const [WX, WY] = ['f01d0000-0000-4000-8000-0000000006a1', 'f01d0000-0000-4000-8000-0000000006a2']
  const [SX, SY, SZ] = ['f01d0000-0000-4000-8000-0000000006b1', 'f01d0000-0000-4000-8000-0000000006b2', 'f01d0000-0000-4000-8000-0000000006b3']
  const base: Draft[] = [
    regItem('dev-cw', 'workspace_created', '2026-12-17T09:00:00Z', { system_id: WX, workspace_id: WX, name: 'Client X', parent_id: null, created_by: 'ann' }),
    regItem('dev-cw', 'workspace_created', '2026-12-17T09:01:00Z', { system_id: WY, workspace_id: WY, name: 'Client Y', parent_id: null, created_by: 'ann' }),
    ...[SX, SY, SZ].map((id, i) => regItem('dev-cw', 'system_created', `2026-12-17T09:0${2 + i}:00Z`, { system_id: id, name: `Same ${i}`, prefix: 'samepfx', area: null, created_by: 'ann' })),
    regItem('dev-cw', 'system_workspace_set', '2026-12-17T09:10:00Z', { system_id: SX, workspace_id: WX }),
    regItem('dev-cw', 'system_workspace_set', '2026-12-17T09:11:00Z', { system_id: SY, workspace_id: WY }),
  ]
  await inRollback(async (tx) => {
    await applyItems(tx, await store(tx, base))
    const apart = await collisionsOf(tx, [SX, SY, SZ])
    // SX in WX, SY in WY, SZ in no workspace: three workspaces, one prefix, no collision
    check(apart.size === 0 || [...apart.values()].every((x) => x.prefix.length === 0), 'the same prefix in different workspaces (and in none) is no collision', JSON.stringify([...apart]))
    await applyItems(tx, await store(tx, [regItem('dev-cw', 'system_workspace_set', '2026-12-17T09:20:00Z', { system_id: SY, workspace_id: WX })]))
    const together = await collisionsOf(tx, [SX, SY, SZ])
    check(together.get(SX)?.prefix.join() === SY && together.get(SY)?.prefix.join() === SX && !together.get(SZ)?.prefix.length, 'the same prefix in one workspace is a collision of those systems only', JSON.stringify([...together]))
    await applyItems(tx, await store(tx, [regItem('dev-cw', 'system_workspace_set', '2026-12-17T09:21:00Z', { system_id: SX, workspace_id: null }), regItem('dev-cw', 'system_workspace_set', '2026-12-17T09:22:00Z', { system_id: SY, workspace_id: null })]))
    const none = await collisionsOf(tx, [SX, SY, SZ])
    check(none.get(SX)?.prefix.sort().join() === [SY, SZ].sort().join(), '"no workspace" counts as one workspace', JSON.stringify([...none]))
  })
}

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
// An operator reads the systems they reported first; of the others they learn that there are some, and no identifier.
await inRollback(async (tx) => {
  const dbx = tx as unknown as Db
  const scope = { db: dbx, userId: 'user-of-manager', all: true }
  const rowOf = async (system: string) => (await listRegistry(scope, { q: system, limit: '200' })).items.find((x: any) => x.system_id === system) as any
  const [SX, SY] = ['f01d0000-0000-4000-8000-0000000006c1', 'f01d0000-0000-4000-8000-0000000006c2']
  await applyItems(tx, await store(tx, readers))
  await applyItems(tx, await store(tx, [
    regItem('dev-fold-y', 'system_created', '2026-12-09T09:20:00Z', { system_id: SX, name: 'Fold ops of bob', prefix: 'fz3', area: null, created_by: 'bob' }),
    regItem('dev-fold-x', 'host_assigned', '2026-12-09T09:21:00Z', { host_id: HK7, system_id: SY }),
  ]))
  const bob = { db: dbx, userId: personOf('dev-fold-y'), all: false }
  const ann = { db: dbx, userId: personOf('dev-fold-x'), all: false }
  const seen = async (who: typeof scope) => (await listRegistry(who, { limit: '200' })).items as any[]
  const his = await seen(bob)
  const text = JSON.stringify(his)
  check(his.map((x) => x.system_id).sort().join() === [S2, SX].sort().join() && ![S1, S3, SY, HK7].some((id) => text.includes(id)), 'an operator\'s registry holds no identifier of a system or a host they may not read', text)
  const [mine, twin] = [S2, SX].map((id) => his.find((x) => x.system_id === id))
  check(mine?.hosts[0]?.hidden_systems === 3 && mine.shared.length === 0 && mine.hosts[0].system_ids.join() === S2, 'the systems that hold the same machine are counted, each once', JSON.stringify(mine))
  check(twin?.collision?.hidden === 1 && twin.collision.prefix.length === 0, 'a prefix that a hidden system uses too is a collision with a number in place of the identifier', JSON.stringify(twin?.collision))
  check(((await listRegistry(bob, { collisions: '1' })).items as any[]).map((x) => x.system_id).join() === SX, 'and the filter "only collisions" finds it')
  const hers = (await seen(ann)).find((x) => x.system_id === S1)
  check(hers?.hosts[0]?.system_ids.join() === [S1, S3, SY].join() && hers.hosts[0].hidden_systems === 1 && !JSON.stringify(hers).includes(HK8), 'her own systems stay named beside the hidden one, also one the registry has no name for', JSON.stringify(hers))
  const [m2, mx] = [await rowOf(S2), await rowOf(SX)]
  check(m2?.shared.map((x: any) => x.other_system_id).sort().join() === [S1, S3, SY].sort().join() && m2.shared.every((x: any) => x.other_host_id === HK7) && m2.hosts[0].hidden_systems === 0 && mx?.collision?.prefix.join() === S3 && mx.collision.hidden === 0,
    'a manager reads every identifier', JSON.stringify([m2, mx?.collision]))
  // The page of one system, one click further: the same identifiers, by the same rule. His host is placed in her system too.
  await applyItems(tx, await store(tx, [
    factAdded('dev-fold-y', S2, HK8, 'fold-ops-f8', '2026-12-09T09:22:00Z'),
    regItem('dev-fold-y', 'host_assigned', '2026-12-09T09:23:00Z', { host_id: HK8, system_id: S3 }),
  ]))
  const page = async (who: typeof scope) => (await systemDetail(who, S2, {})).hosts.find((h) => h.host_id === HK8)
  const [opened, whole] = [await systemDetail(bob, S2, {}), await page(scope)]
  const own = opened.hosts[0]
  check(opened.hosts.length === 1 && ![S1, S3, SY, HK7].some((id) => JSON.stringify(opened).includes(id)), 'the page of a system gives an operator no identifier of a system or a host they may not read', JSON.stringify(opened.hosts))
  check(own?.hidden_systems === 3 && own.shared.length === 0 && own.system_ids.join() === S2, 'and counts those systems, one that holds both records once', JSON.stringify(own))
  check(whole?.hidden_systems === 0 && whole.system_ids.join() === [S2, S3].join() && [S1, SY].every((id) => whole.shared.some((x) => x.other_system_id === id && x.other_host_id === HK7)), 'a manager reads them there too', JSON.stringify(whole))
})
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
  const earliest = earliestGone([{ factId: 'x', userId: 'u', at: new Date('2026-12-09T10:05:00Z') }, { factId: 'x', userId: 'u', at: new Date('2026-12-09T10:03:00Z') }, { factId: 'y', userId: 'u', at: new Date('2026-12-09T10:01:00Z') }, { factId: 'x', userId: 'v', at: new Date('2026-12-09T10:00:00Z') }])
  const of = (id: string, userId: string) => earliest.find((g) => g.factId === id && g.userId === userId)?.at.toISOString()
  check(of('x', 'u') === '2026-12-09T10:03:00.000Z' && of('x', 'v') === '2026-12-09T10:00:00.000Z' && earliest.length === 3, 'the earliest report of each user about a fact wins, whatever the order of the reports')
}

// ---- a deleted system: the tombstone, the purge of every model, the emptied items, a stale re-upload, the rebuild ----
{
  const SD = 'f01d0000-0000-4000-8000-0000000000e1' // deleted
  const SK = 'f01d0000-0000-4000-8000-0000000000e2' // kept
  const SN = 'f01d0000-0000-4000-8000-0000000000e3' // a new system that takes the deleted one's prefix
  const HD1 = 'f01d0000-0000-4000-8000-0000000000e4'
  const HD2 = 'f01d0000-0000-4000-8000-0000000000e5'
  const DB_D = `system:${SD}`
  const DB_K = `system:${SK}`
  const gone = 'dev-del-b'
  // Items with the identifiers the intake stores them by (server/lib/sync.ts: indexOf).
  const put = async (tx: any, device: string, stream: string, kind: string, payload: Record<string, unknown>): Promise<ModelItem> => {
    const key = `${device}/${stream}`
    const number = (counters.get(key) ?? 0) + 1
    counters.set(key, number)
    const host = typeof payload.host_id === 'string' ? payload.host_id : null
    const system = typeof payload.system_id === 'string' ? payload.system_id : null
    const subject = stream === 'beads' ? String(payload.database_id) : stream === 'registry' ? (host ?? system) : system
    const object = stream === 'registry' ? (host ? system : null) : stream === 'kb' ? String(payload.fact_id ?? payload.document_id) : null
    const [row] = await tx.insert(syncItem).values({ deviceId: device, userId: personOf(device), stream, number, sha256: 'c'.repeat(64), kind, subject, object, payload: { kind, ...payload } }).returning()
    return row as ModelItem
  }
  const beadsEvent = (database: string, issue: string, seq: number) => ({ database_id: database, kind: 'event', seq, op: 'create', issue_id: issue, scope: 'system', prefix: 'del', record: { issue: { title: `fake ${issue}` } } })
  const content = async (tx: any, device: string) => [
    await put(tx, device, 'registry', 'system_created', { at: '2026-12-15T10:00:00Z', system_id: SD, name: 'Doomed', prefix: 'del', area: null, created_by: 'ann' }),
    await put(tx, device, 'registry', 'system_created', { at: '2026-12-15T10:00:01Z', system_id: SK, name: 'Kept', prefix: 'kept', area: null, created_by: 'ann' }),
    await put(tx, device, 'registry', 'host_created', { at: '2026-12-15T10:01:00Z', host_id: HD1, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp] }),
    await put(tx, device, 'registry', 'host_assigned', { at: '2026-12-15T10:02:00Z', host_id: HD1, system_id: SD }),
    await put(tx, device, 'registry', 'host_assigned', { at: '2026-12-15T10:02:01Z', host_id: HD1, system_id: SK }),
    await put(tx, device, 'registry', 'host_assigned', { at: '2026-12-15T10:02:02Z', host_id: HD2, system_id: SD }),
    await put(tx, device, 'kb', 'fact_added', { at: '2026-12-15T10:03:00Z', system_id: SD, fact_id: 'del-f1', host_id: HD1, fact: factOf('del-f1', HD1, 'net.hostname', 'srv.example.test', '2026-12-15T10:03:00Z') }),
    await put(tx, device, 'kb', 'note_added', { at: '2026-12-15T10:04:00Z', system_id: SD, document_id: `system:${SD}`, note_id: 'del-n1', note: { id: 'del-n1', document_id: `system:${SD}`, kind: 'observation', text: 'doomed note', basis: 'fake', author: 'ann', created_at: '2026-12-15T10:04:00Z', refs: [] } }),
    await put(tx, device, 'kb', 'note_added', { at: '2026-12-15T10:04:01Z', system_id: SK, document_id: `system:${SK}`, note_id: 'del-n2', note: { id: 'del-n2', document_id: `system:${SK}`, kind: 'observation', text: 'kept note', basis: 'fake', author: 'ann', created_at: '2026-12-15T10:04:01Z', refs: [] } }),
    await put(tx, device, 'kb', 'document_regenerated', { at: '2026-12-15T10:05:00Z', system_id: SD, document_id: `system:${SD}`, sha256: 'd'.repeat(64), bytes: 10 }),
    await put(tx, device, 'beads', 'event', beadsEvent(DB_D, 'del-1', 1)),
    await put(tx, device, 'beads', 'event', beadsEvent(DB_K, 'kept-1', 1)),
  ]
  // The deletion, by the other device, after the hosts were taken out; and what a core that still has the system uploads afterwards.
  const deletion = async (tx: any) => [
    await put(tx, gone, 'registry', 'host_unassigned', { at: '2026-12-15T11:00:00Z', host_id: HD1, system_id: SD }),
    await put(tx, gone, 'registry', 'host_unassigned', { at: '2026-12-15T11:00:01Z', host_id: HD2, system_id: SD }),
    await put(tx, gone, 'registry', 'system_deleted', { at: '2026-12-15T11:00:02Z', system_id: SD, deleted_by: 'bob' }),
  ]
  const stale = async (tx: any) => [
    await put(tx, 'dev-del-stale', 'registry', 'system_created', { at: '2026-12-15T12:00:00Z', system_id: SD, name: 'Doomed', prefix: 'del', area: null, created_by: 'carl' }),
    await put(tx, 'dev-del-stale', 'registry', 'host_assigned', { at: '2026-12-15T12:00:01Z', host_id: HD2, system_id: SD }),
    await put(tx, 'dev-del-stale', 'kb', 'note_added', { at: '2026-12-15T12:01:00Z', system_id: SD, document_id: `system:${SD}`, note_id: 'del-n3', note: { id: 'del-n3', document_id: `system:${SD}`, kind: 'observation', text: 'stale note', basis: 'fake', author: 'carl', created_at: '2026-12-15T12:01:00Z', refs: [] } }),
    await put(tx, 'dev-del-stale', 'beads', 'event', beadsEvent(DB_D, 'del-2', 1)),
  ]
  const created = async (tx: any) => [
    await put(tx, 'dev-del-new', 'registry', 'system_created', { at: '2026-12-15T13:00:00Z', system_id: SN, name: 'Doomed again', prefix: 'del', area: null, created_by: 'dora' }),
    await put(tx, 'dev-del-new', 'registry', 'host_assigned', { at: '2026-12-15T13:00:01Z', host_id: HD2, system_id: SN }),
  ]
  const ids = [SD, SK, SN]
  const state = async (tx: any) => {
    const items = await tx.select({ stream: syncItem.stream, kind: syncItem.kind, subject: syncItem.subject, object: syncItem.object, payload: syncItem.payload }).from(syncItem)
      .where(inArray(syncItem.deviceId, [gone, 'dev-del-a', 'dev-del-stale', 'dev-del-new'])).orderBy(syncItem.deviceId, syncItem.stream, syncItem.number)
    return {
      systems: (await tx.select({ id: registrySystem.systemId, name: registrySystem.name }).from(registrySystem).where(inArray(registrySystem.systemId, ids)).orderBy(registrySystem.systemId)),
      tombstones: (await tx.select({ id: registrySystemDeleted.systemId, by: registrySystemDeleted.deletedDeviceId }).from(registrySystemDeleted).where(inArray(registrySystemDeleted.systemId, ids))),
      kbSystems: (await tx.select({ id: kbSystem.systemId }).from(kbSystem).where(inArray(kbSystem.systemId, ids)).orderBy(kbSystem.systemId)),
      placements: (await tx.select({ h: registryPlacement.hostId, s: registryPlacement.systemId, a: registryPlacement.assigned }).from(registryPlacement).where(inArray(registryPlacement.systemId, ids)).orderBy(registryPlacement.hostId, registryPlacement.systemId)),
      facts: (await tx.select({ id: kbFact.factId }).from(kbFact).where(inArray(kbFact.systemId, ids))),
      notes: (await tx.select({ id: kbNote.noteId, s: kbNote.systemId }).from(kbNote).where(inArray(kbNote.systemId, ids)).orderBy(kbNote.noteId)),
      databases: (await tx.select({ id: beadsDatabase.databaseId }).from(beadsDatabase).where(inArray(beadsDatabase.systemId, ids)).orderBy(beadsDatabase.databaseId)),
      issues: (await tx.select({ id: beadsIssue.issueId }).from(beadsIssue).where(inArray(beadsIssue.systemId, ids)).orderBy(beadsIssue.issueId)),
      hosts: (await tx.select({ id: registryHost.hostId }).from(registryHost).where(inArray(registryHost.hostId, [HD1, HD2])).orderBy(registryHost.hostId)),
      items,
    }
  }
  const run2 = async (how: 'whole' | 'single' | 'deleteFirst' | 'rebuilt') =>
    inRollback(async (tx) => {
      // The deleting device's user is a manager, so the deletion is for everybody (who else may: tests/deletion-authority-unit.ts).
      await tx.insert(user).values({ id: `user-of-${gone}`, name: 'Deleting manager', email: 'deleting-manager@example.invalid', role: 'manager' })
      const a = await content(tx, 'dev-del-a')
      const d = await deletion(tx)
      const st = await stale(tx)
      const n = await created(tx)
      const batches: ModelItem[][] = how === 'whole' ? [a, [...d, ...st], n] : how === 'deleteFirst' ? [d, a, st, n] : [...a, ...d, ...st, ...n].map((x) => [x])
      for (const batch of batches) await applyItems(tx, batch)
      if (how === 'rebuilt') await rebuildModels(tx as unknown as Db)
      return { json: JSON.stringify(await state(tx)), st: await state(tx), described: await describe(tx as unknown as Db, { userId: 'user-of-manager', deviceId: 'dev-del-x' }, SD, {}).then(() => 'listed', (e) => (e instanceof NotFound ? 'not found' : String(e))) }
    })
  const whole2 = await run2('whole')
  const w = whole2.st
  check(w.systems.length === 2 && w.systems.some((x: any) => x.id === SK) && w.systems.some((x: any) => x.id === SN) && !w.systems.some((x: any) => x.id === SD), 'a deleted system is gone from the registry, also when a core uploads its creation after the deletion; the other systems stay', JSON.stringify(w.systems))
  check(w.tombstones.length === 1 && w.tombstones[0].id === SD && w.tombstones[0].by === gone, 'the deletion leaves one tombstone, with the device that deleted', JSON.stringify(w.tombstones))
  check(w.placements.length === 2 && w.placements.every((p: any) => p.s !== SD) && w.placements.some((p: any) => p.h === HD1 && p.s === SK && p.a) && w.placements.some((p: any) => p.h === HD2 && p.s === SN && p.a), 'no placement of the deleted system stays, not even a stale assignment; the host keeps its other placement and may join the new system', JSON.stringify(w.placements))
  check(w.hosts.length === 2, 'the hosts stay in the registry')
  check(w.facts.length === 0 && w.notes.length === 1 && w.notes[0].id === 'del-n2' && w.kbSystems.length === 1 && w.kbSystems[0].id === SK, 'the facts, notes and knowledge rows of the system are gone, also those uploaded after the deletion; the other system keeps its own', JSON.stringify([w.facts, w.notes, w.kbSystems]))
  check(w.databases.length === 1 && w.databases[0].id === DB_K && w.issues.length === 1 && w.issues[0].id === 'kept-1', 'the Beads databases and issues of the system are gone, also those uploaded after the deletion', JSON.stringify([w.databases, w.issues]))
  const emptied = (x: any) => JSON.stringify(x.payload) === JSON.stringify({ purged: true })
  const ofSd = w.items.filter((x: any) => (x.stream === 'kb' && x.subject === SD) || (x.stream === 'beads' && x.subject === DB_D) || (x.stream === 'registry' && x.kind !== 'system_deleted' && (x.subject === SD || x.object === SD)))
  check(ofSd.length >= 9 && ofSd.every(emptied), 'the stored items about the system, uploaded before and after the deletion, are emptied', JSON.stringify(ofSd.filter((x: any) => !emptied(x)).map((x: any) => x.kind)))
  const others = w.items.filter((x: any) => !ofSd.includes(x) && x.kind !== 'system_deleted')
  check(others.length > 0 && others.every((x: any) => !emptied(x)), 'the items about other systems and hosts are not touched')
  check(w.items.filter((x: any) => x.kind === 'system_deleted').every((x: any) => x.payload.system_id === SD && x.payload.deleted_by === 'bob'), 'the deletion item itself is kept')
  check(whole2.described === 'not found', 'the download of a deleted system is a 404', whole2.described)
  for (const how of ['single', 'deleteFirst', 'rebuilt'] as const) {
    const other = await run2(how)
    check(other.json === whole2.json, `the rows and the emptied items do not depend on the order, the batches, nor a rebuild (${how})`, `${whole2.json}\n${other.json}`)
  }
}

// ---- A host an agent added without a connection (job-68v7): it has no fingerprints until a core connects to it. ----
{
  const SA = 'f01d0000-0000-4000-8000-0000000000f1'
  const HA = 'f01d0000-0000-4000-8000-0000000000f2'
  const KEY = 'SHA256:YWRkZWQtaG9zdC1maW5nZXJwcmludC1vbmx5LWZha2U'
  const fake = { kind: 'ssh-host-key', algorithm: 'ED25519', value: KEY }
  const ask = parseLookup({ v: 1, fingerprints: [fake], machine_name: 'added01' })
  await inRollback(async (tx) => {
    const conn = tx as unknown as Db
    const hostsOf = async () => (await describe(conn, { userId: 'user-of-manager', deviceId: 'dev-added' }, SA, {})).hosts as any[]
    await applyRegistryOwned(tx, [
      item('dev-added', 1, 'system_created', { at: '2026-12-16T10:00:00Z', system_id: SA, name: 'Added by an agent', prefix: 'added', area: null, created_by: 'claude:conv-fake' }),
      item('dev-added', 2, 'host_created', { at: '2026-12-16T10:01:00Z', host_id: HA, machine_name: null, address: 'added01.example.test:22', fingerprints: [] }),
      item('dev-added', 3, 'host_assigned', { at: '2026-12-16T10:02:00Z', host_id: HA, system_id: SA }),
    ])
    const before = await hostsOf()
    check(before.length === 1 && before[0].host_id === HA && before[0].fingerprints.length === 0 && JSON.stringify(before[0].addresses).includes('added01.example.test:22'), 'a host without fingerprints is stored and listed in its system', JSON.stringify(before))
    check((await lookup(conn, ask)).systems.length === 0, 'and no lookup by a fingerprint finds it')
    await applyRegistryOwned(tx, [
      item('dev-added', 4, 'host_fingerprints_added', { at: '2026-12-16T11:00:00Z', host_id: HA, fingerprints: [fake] }),
      item('dev-added', 5, 'host_name_set', { at: '2026-12-16T11:00:00Z', host_id: HA, machine_name: 'added01' }),
    ])
    const after = await hostsOf()
    check(after.length === 1 && after[0].machine_name === 'added01' && after[0].fingerprints.length === 1, 'its first connection gives the same host the fingerprints and the name', JSON.stringify(after))
    const found = (await lookup(conn, ask)).systems as any[]
    check(JSON.stringify(found).includes(HA) && JSON.stringify(found).includes(SA), 'and the lookup finds its system from then on', JSON.stringify(found))
  })
}

// ---- What a person edits by hand (job-7qhx.27): prefix, area and the given name; an address and a name taken back ----
{
  const SE = 'f01d0000-0000-4000-8000-000000000101'
  const HE = 'f01d0000-0000-4000-8000-000000000102'
  const own = [
    item('dev-edit', 1, 'system_created', { at: '2026-12-16T10:00:00Z', system_id: SE, name: 'Edited', prefix: 'old', area: 'one', created_by: 'ann' }),
    item('dev-edit', 2, 'host_created', { at: '2026-12-16T10:01:00Z', host_id: HE, machine_name: 'wrong', address: 'wrong.example.test:22', fingerprints: [] }),
    item('dev-edit', 3, 'host_assigned', { at: '2026-12-16T10:02:00Z', host_id: HE, system_id: SE }),
    item('dev-edit', 4, 'system_prefix_set', { at: '2026-12-16T10:03:00Z', system_id: SE, prefix: 'new' }),
    item('dev-edit', 5, 'system_area_set', { at: '2026-12-16T10:04:00Z', system_id: SE, areas: ['two', 'eu'] }),
    item('dev-edit', 6, 'system_area_set', { at: '2026-12-16T10:05:00Z', system_id: SE, areas: [] }),
    item('dev-edit', 7, 'host_address_removed', { at: '2026-12-16T10:06:00Z', host_id: HE, address: 'wrong.example.test:22' }),
    item('dev-edit', 8, 'host_address_added', { at: '2026-12-16T10:06:00Z', host_id: HE, address: 'right.example.test:22' }),
    item('dev-edit', 9, 'host_name_set', { at: '2026-12-16T10:07:00Z', host_id: HE, machine_name: null }),
    item('dev-edit', 10, 'host_given_name_set', { at: '2026-12-16T10:08:00Z', host_id: HE, given_name: 'Shop front' }),
  ]
  // Another station adopted the system before the edit and uploads later, or earlier.
  const other = [item('dev-edit-b', 1, 'system_adopted', { at: '2026-12-16T09:00:00Z', system_id: SE, name: 'Edited', prefix: 'old', area: 'one', created_by: 'bob' })]
  const look = (order: ModelItem[][]) => inRollback(async (tx) => {
    for (const batch of order) await applyRegistryOwned(tx, batch)
    const [s] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SE))
    const [h] = (await describe(tx as unknown as Db, { userId: 'user-of-manager', deviceId: 'dev-edit-x' }, SE, {})).hosts as any[]
    return { s, h }
  })
  const first = await look([own, other])
  check(first.s.prefix === 'new' && first.s.areas.length === 0, 'a prefix and groups a person set stand over the creation, also when every group was removed', JSON.stringify(first.s))
  check(JSON.stringify(first.h.addresses) === '["right.example.test:22"]' && first.h.machine_name === null && first.h.given_name === 'Shop front', 'a corrected address replaces the wrong one, a name taken back is gone, the given name is shown apart', JSON.stringify(first.h))
  const set = own.filter((x) => x.kind?.startsWith('system_'))
  for (const [name, order] of [['the other station first', [other, own]], ['the edits before the creation', [[...set].reverse(), other, own.filter((x) => !set.includes(x))]]] as Array<[string, ModelItem[][]]>) {
    check(JSON.stringify(await look(order)) === JSON.stringify(first), `the edited values do not depend on the order of arrival (${name})`, JSON.stringify(await look(order)))
  }
}

// ---- Several system groups (job-hzwk): a list in the order given, the rule of each item, an old item's single area ----
{
  const SG = 'f01d0000-0000-4000-8000-000000000121'
  const SL = 'f01d0000-0000-4000-8000-000000000122'
  const many = Array.from({ length: 20 }, (_, i) => `g${i}`)
  const rows = await inRollback(async (tx) => {
    await applyRegistryOwned(tx, [
      item('dev-groups', 1, 'system_created', { at: '2026-12-22T10:00:00Z', system_id: SG, name: 'Grouped', prefix: 'grp', areas: ['retail', 'eu', 'retail', 'Not One', 5], created_by: 'ann' }),
      item('dev-groups', 2, 'system_created', { at: '2026-12-22T10:00:01Z', system_id: SL, name: 'Legacy', prefix: 'leg', area: 'finance', created_by: 'ann' }),
      item('dev-groups', 3, 'system_area_set', { at: '2026-12-22T10:01:00Z', system_id: SL, area: 'office' }),
    ])
    const a = (await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SG)))[0]
    const b = (await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SL)))[0]
    await applyRegistryOwned(tx, [item('dev-groups', 4, 'system_area_set', { at: '2026-12-22T10:02:00Z', system_id: SG, areas: many })])
    const c = (await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SG)))[0]
    // An item that names neither field changes nothing.
    await applyRegistryOwned(tx, [item('dev-groups', 5, 'system_area_set', { at: '2026-12-22T10:03:00Z', system_id: SG })])
    const d = (await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SG)))[0]
    return { a, b, c, d }
  })
  check(JSON.stringify(rows.a?.areas) === '["retail","eu"]', 'the groups keep their order, without repeats and without items that fail the rule', JSON.stringify(rows.a?.areas))
  check(JSON.stringify(rows.b?.areas) === '["office"]', 'the single area of an old application\'s items is read as a one-item list, and its later set as well', JSON.stringify(rows.b?.areas))
  check(JSON.stringify(rows.c?.areas) === JSON.stringify(many.slice(0, 16)), 'at most 16 groups are kept', JSON.stringify(rows.c?.areas))
  check(JSON.stringify(rows.d?.areas) === JSON.stringify(many.slice(0, 16)), 'a set without a list changes nothing', JSON.stringify(rows.d?.areas))
}

// ---- A deleted host record: the tombstone, the purge, changes made offline before and after it, the rebuild ----
{
  const SH = 'f01d0000-0000-4000-8000-000000000111'
  const HD = 'f01d0000-0000-4000-8000-000000000112' // deleted by its station
  const HO = 'f01d0000-0000-4000-8000-000000000113' // another station's record of the same machine
  const HN = 'f01d0000-0000-4000-8000-000000000114' // the record a later connection of the deleting station makes
  const devices = ['dev-hd-a', 'dev-hd-b', 'dev-hd-c']
  const put = async (tx: any, d: Draft): Promise<ModelItem> => {
    const [row] = await store(tx, [d])
    return row!
  }
  const gone = (device: string, host: string, factId: string, at: string) => kb(device, 'fact_gone', NIL, at, { fact_id: factId, host_id: host, gone_at: at })
  const before: Draft[] = [
    regItem('dev-hd-a', 'system_created', '2026-12-16T10:00:00Z', { system_id: SH, name: 'Host deletion', prefix: 'hdel', area: null, created_by: 'ann' }),
    regItem('dev-hd-a', 'host_created', '2026-12-16T10:01:00Z', { host_id: HD, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp] }),
    regItem('dev-hd-a', 'host_assigned', '2026-12-16T10:02:00Z', { host_id: HD, system_id: SH }),
    regItem('dev-hd-a', 'host_reached', '2026-12-16T10:02:30Z', { host_id: HD, instance: 'core-hd', core_host: 'jump1', account: 'ann' }),
    factAdded('dev-hd-a', NIL, HD, 'hd-f1', '2026-12-16T10:03:00Z'),
    factAdded('dev-hd-a', NIL, HD, 'hd-f2', '2026-12-16T10:03:01Z'),
    gone('dev-hd-a', HD, 'hd-f2', '2026-12-16T10:03:02Z'),
    noteAdded('dev-hd-a', SH, `host:${HD}`, 'hd-n1', '2026-12-16T10:04:00Z'),
    noteAdded('dev-hd-a', SH, `system:${SH}`, 'hd-n2', '2026-12-16T10:04:01Z'),
    kb('dev-hd-a', 'document_regenerated', NIL, '2026-12-16T10:05:00Z', { document_id: `host:${HD}`, sha256: 'd'.repeat(64), bytes: 10 }),
  ]
  const deletion: Draft[] = [
    regItem('dev-hd-a', 'host_unassigned', '2026-12-16T11:00:00Z', { host_id: HD, system_id: SH }),
    regItem('dev-hd-a', 'host_deleted', '2026-12-16T11:00:01Z', { host_id: HD, deleted_by: 'ann' }),
  ]
  // Station B was offline: it changed its own record of the machine, and (an attack or a fault, no station does it) the deleted one.
  const offline: Draft[] = [
    regItem('dev-hd-b', 'host_created', '2026-12-16T10:30:00Z', { host_id: HO, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp] }),
    regItem('dev-hd-b', 'host_assigned', '2026-12-16T12:00:00Z', { host_id: HO, system_id: SH }),
    factAdded('dev-hd-b', NIL, HO, 'hd-f3', '2026-12-16T12:01:00Z'),
    regItem('dev-hd-b', 'host_assigned', '2026-12-16T12:02:00Z', { host_id: HD, system_id: SH }),
    regItem('dev-hd-b', 'host_given_name_set', '2026-12-16T12:03:00Z', { host_id: HD, given_name: 'Back again' }),
    factAdded('dev-hd-b', NIL, HD, 'hd-f4', '2026-12-16T12:04:00Z'),
    gone('dev-hd-b', HD, 'hd-f5', '2026-12-16T12:05:00Z'),
  ]
  const again: Draft[] = [
    regItem('dev-hd-a', 'host_created', '2026-12-16T13:00:00Z', { host_id: HN, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp] }),
    regItem('dev-hd-a', 'host_assigned', '2026-12-16T13:00:01Z', { host_id: HN, system_id: SH }),
  ]
  const tables = async (tx: any) => {
    const of = async (table: any, column: any, list: string[]) => (await tx.select().from(table).where(inArray(column, list))).map((r: any) => JSON.stringify({ ...r, itemId: undefined, item: undefined, lastSeenItem: undefined, nameItem: undefined, createdItem: undefined, deletedItem: undefined, kindItem: undefined, endedItem: undefined, number: undefined, firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt })).sort()
    const all = [HD, HO, HN]
    return {
      hosts: await of(registryHost, registryHost.hostId, all), addresses: await of(registryAddress, registryAddress.hostId, all), fingerprints: await of(registryFingerprint, registryFingerprint.hostId, all),
      placements: await of(registryPlacement, registryPlacement.hostId, all), reach: await of(registryReach, registryReach.hostId, all), facts: await of(kbFact, kbFact.hostId, all),
      marks: await of(kbFactGone, kbFactGone.factId, ['hd-f2', 'hd-f5']), kbHosts: await of(kbHost, kbHost.hostId, all), notes: await of(kbNote, kbNote.noteId, ['hd-n1', 'hd-n2']),
      systems: await of(registrySystem, registrySystem.systemId, [SH]), kbSystems: await of(kbSystem, kbSystem.systemId, [SH]), users: await of(kbSystemUser, kbSystemUser.systemId, [SH]),
      tombstones: await of(registryHostDeleted, registryHostDeleted.hostId, all),
      items: (await tx.select({ d: syncItem.deviceId, stream: syncItem.stream, kind: syncItem.kind, payload: syncItem.payload }).from(syncItem).where(inArray(syncItem.deviceId, devices)))
        .map((x: any) => JSON.stringify([x.d, x.stream, x.kind, x.payload])).sort(),
    }
  }
  const play = (order: Draft[][], batches: 'whole' | 'single', rebuild = false) => inRollback(async (tx) => {
    for (const part of order) {
      if (batches === 'whole') await applyItems(tx, await store(tx, part))
      else for (const d of part) await applyItems(tx, [await put(tx, d)])
    }
    if (rebuild) await rebuildModels(tx as unknown as Db)
    return tables(tx)
  })
  const w = await play([before, deletion, offline, again], 'whole')
  const has = (rows: string[], id: string) => rows.some((r) => r.includes(id))
  const rowsOf = { ...w, tombstones: [], items: [] } as Record<string, string[]>
  check(Object.values(rowsOf).every((rows) => !has(rows, HD)) && w.marks.length === 0, 'a deleted host record is gone from every model, and what an offline station changed of it later does not bring it back', JSON.stringify(rowsOf))
  check(has(w.hosts, HO) && has(w.placements, HO) && has(w.facts, HO), "another station's own record of the same machine stays, with what was changed while it was offline", JSON.stringify(w.hosts))
  check(has(w.hosts, HN) && has(w.placements, HN), 'a later connection makes a new record that is not affected')
  check(w.notes.length === 1 && has(w.notes, 'hd-n2') && w.systems.length === 1, 'the system and its own note stay')
  check(w.tombstones.length === 1 && has(w.tombstones, HD), 'the deletion leaves one tombstone', JSON.stringify(w.tombstones))
  const aboutDeleted = w.items.filter((x) => x.includes(HD))
  check(aboutDeleted.length === 1 && aboutDeleted[0]!.includes('host_deleted') && w.items.filter((x) => x.includes('"purged":true')).length === 13, 'the stored items about the record are emptied, except the deletion', JSON.stringify(w.items))
  for (const [name, other] of [
    ['item by item', await play([before, deletion, offline, again], 'single')],
    // The other station's items come after the record exists: the one who reported a record first (the lower item id) is the one who places it.
    ['the offline station before the deletion', await play([before, offline, deletion, again], 'whole')],
    ['the deletion first', await play([deletion, offline, again, before], 'single')],
    ['rebuilt', await play([before, deletion, offline, again], 'whole', true)],
    ['rebuilt from the other order', await play([before, offline, deletion, again], 'single', true)],
  ] as const) {
    check(JSON.stringify(other) === JSON.stringify(w), `the rows and the emptied items do not depend on the order, the batches, nor a rebuild (${name})`, `${JSON.stringify(w)}\n${JSON.stringify(other)}`)
  }
}

// ---- versions of a person's note: the same result in every order, batch and rebuild (crates/kb/src/notes.rs has the same rule)
{
  const DOC = `system:${S1}`
  const note = (id: string, body: Record<string, unknown>) => ({ id, document_id: DOC, kind: 'observation', text: 'Base.', basis: 'fake', author: 'user:ann', created_at: '2026-12-16T10:00:00.000Z', ...body })
  const draft = (device: string, kind: string, id: string, at: string, body: Record<string, unknown> = {}) => ({ device, kind, payload: { kind, at, system_id: S1, document_id: DOC, note_id: id, note: note(id, body) } })
  const edited = (device: string, id: string, revision: number, at: string, text: string) => draft(device, 'note_edited', id, at, { revision, edited_at: at, text })
  const base = ['nv-1', 'nv-2', 'nv-3'].map((n) => draft('nv-a', 'note_added', n, '2026-12-16T10:00:00.000Z'))
  const later = [
    // nv-1: both devices changed revision 0; the second changed it once more with a clock that is behind.
    edited('nv-a', 'nv-1', 1, '2026-12-16T12:00:00.000Z', 'From one.'),
    edited('nv-b', 'nv-1', 1, '2026-12-16T09:00:00.000Z', 'From two.'),
    edited('nv-b', 'nv-1', 2, '2026-12-16T09:01:00.000Z', 'From two, again.'),
    // nv-2: deleted on one, changed later on the other.
    draft('nv-a', 'note_deleted', 'nv-2', '2026-12-16T11:00:00.000Z', { text: '', basis: '', deleted_at: '2026-12-16T11:00:00.000Z' }),
    edited('nv-b', 'nv-2', 3, '2026-12-16T13:00:00.000Z', 'Late.'),
    // nv-3: equal revisions and times: the greater text by bytes ("a" after "Z"); and another user's version of it, which is a note of that user's own.
    edited('nv-a', 'nv-3', 1, '2026-12-16T12:00:00.000Z', 'Zebra.'),
    edited('nv-b', 'nv-3', 1, '2026-12-16T12:00:00.000Z', 'apple.'),
    edited('nv-other', 'nv-3', 9, '2026-12-16T14:00:00.000Z', 'Not theirs.'),
  ]
  const play = (drafts: typeof later, how: 'whole' | 'single' | 'rebuilt') =>
    inRollback(async (tx) => {
      const counters = new Map<string, number>()
      const items: ModelItem[] = []
      for (const d of drafts) {
        const number = (counters.get(d.device) ?? 0) + 1
        counters.set(d.device, number)
        const [row] = await tx.insert(syncItem).values({ deviceId: d.device, userId: d.device === 'nv-other' ? 'user-of-bob' : 'user-of-ann', stream: 'kb', number, sha256: 'd'.repeat(64), kind: d.kind, subject: S1, object: DOC, payload: d.payload }).returning()
        items.push(row as ModelItem)
      }
      if (how === 'single') for (const i of items) await applyItems(tx, [i])
      else await applyItems(tx, items)
      if (how === 'rebuilt') await rebuildModels(tx as unknown as Db)
      const rows = await tx.select().from(kbNote).where(inArray(kbNote.noteId, ['nv-1', 'nv-2', 'nv-3'])).orderBy(kbNote.noteId, kbNote.userId)
      return rows.map((r: typeof kbNote.$inferSelect) => [r.noteId, r.text, r.deletedAt !== null, r.systemId, r.deviceId])
    })
  const expected = JSON.stringify([['nv-1', 'From two, again.', false, S1, 'nv-a'], ['nv-2', null, true, S1, 'nv-a'], ['nv-3', 'apple.', false, S1, 'nv-a'], ['nv-3', 'Not theirs.', false, S1, 'nv-other']])
  for (const [name, order] of [['as written', later], ['reversed', [...later].reverse()], ['devices swapped', [...later.filter((d) => d.device !== 'nv-a'), ...later.filter((d) => d.device === 'nv-a')]]] as const) {
    for (const how of ['whole', 'single', 'rebuilt'] as const) {
      const got = JSON.stringify(await play([...base, ...order], how))
      check(got === expected, `the versions of a note give one result (${name}, ${how})`, got)
    }
  }
}

// ---- Workspaces: the fold in every order, the tree at reading, the filters of the lists, the download and the rebuild ----
{
  const [WA, WB, WC, WD, WE] = [1, 2, 3, 4, 5].map((n) => `f01d0000-0000-4000-8000-0000000003${String(n).padStart(2, '0')}`) as [string, string, string, string, string]
  const [SW1, SW2, SW3] = [1, 2, 3].map((n) => `f01d0000-0000-4000-8000-0000000004${String(n).padStart(2, '0')}`) as [string, string, string]
  const [HW1, HW2, HW3] = [1, 2, 3].map((n) => `f01d0000-0000-4000-8000-0000000005${String(n).padStart(2, '0')}`) as [string, string, string]
  const ws = (device: string, number: number, kind: string, minute: string, payload: Record<string, unknown>) => {
    const workspace = payload.workspace_id as string | undefined
    // A `workspace_*` item also carries its identifier in `system_id`, for a server that predates workspaces.
    return item(device, number, kind, { at: `2026-12-16T${minute}:00Z`, ...(kind.startsWith('workspace_') ? { system_id: workspace } : {}), ...payload }, { subject: (workspace ?? payload.system_id ?? payload.host_id) as string })
  }
  const x = [
    ws('dev-ws-x', 1, 'workspace_created', '10:00', { workspace_id: WA, name: 'Client X', parent_id: null, created_by: 'ann' }),
    ws('dev-ws-x', 2, 'workspace_created', '10:01', { workspace_id: WB, name: 'Production', parent_id: WA, created_by: 'ann' }),
    ws('dev-ws-x', 3, 'workspace_renamed', '10:10', { workspace_id: WB, name: 'Prod' }),
    ws('dev-ws-x', 4, 'workspace_created', '10:02', { workspace_id: WC, name: 'Tests', parent_id: WA, created_by: 'ann' }),
    ws('dev-ws-x', 5, 'workspace_created', '08:00', { workspace_id: WD, name: 'Created', parent_id: null, created_by: 'ann' }),
    ws('dev-ws-x', 6, 'system_workspace_set', '10:20', { system_id: SW1, workspace_id: WB }),
    ws('dev-ws-x', 7, 'workspace_deleted', '10:50', { workspace_id: WC, moved_to: WA, deleted_by: 'ann' }),
    ws('dev-ws-x', 8, 'system_workspace_set', '10:40', { system_id: SW3, workspace_id: WC }),
    ws('dev-ws-x', 9, 'host_created', '10:03', { host_id: HW2, machine_name: 'db01', address: 'db01.example.test:22', fingerprints: [] }),
    ws('dev-ws-x', 10, 'host_assigned', '10:04', { host_id: HW2, system_id: SW1 }),
    ws('dev-ws-x', 11, 'host_workspace_set', '10:05', { host_id: HW2, workspace_id: WC }),
  ]
  const y = [
    ws('dev-ws-y', 1, 'workspace_renamed', '10:30', { workspace_id: WB, name: 'Production (EU)' }),
    ws('dev-ws-y', 2, 'workspace_moved', '10:05', { workspace_id: WC, parent_id: WB }),
    ws('dev-ws-y', 3, 'workspace_moved', '10:04', { workspace_id: WC, parent_id: null }),
    ws('dev-ws-y', 4, 'system_workspace_set', '10:15', { system_id: SW1, workspace_id: WC }),
    ws('dev-ws-y', 5, 'system_workspace_set', '10:16', { system_id: SW2, workspace_id: WC }),
    ws('dev-ws-y', 6, 'system_workspace_set', '10:17', { system_id: SW2, workspace_id: null }),
    ws('dev-ws-y', 7, 'host_workspace_set', '10:18', { host_id: HW1, workspace_id: WA }),
    ws('dev-ws-y', 8, 'workspace_deleted', '11:00', { workspace_id: WC, moved_to: WB, deleted_by: 'bob' }),
    ws('dev-ws-y', 9, 'workspace_renamed', '11:30', { workspace_id: WC, name: 'Late' }),
    ws('dev-ws-y', 10, 'workspace_renamed', '09:00', { workspace_id: WD, name: 'Orphan' }),
    ws('dev-ws-y', 11, 'workspace_renamed', '09:30', { workspace_id: WE, name: 'Never created' }),
    ws('dev-ws-y', 12, 'host_assigned', '10:06', { host_id: HW3, system_id: SW2 }),
    ws('dev-ws-y', 13, 'host_workspace_set', '10:07', { host_id: HW3, workspace_id: WA }),
    // a stub, a refused item and an item without an identifier change nothing
    ws('dev-ws-y', 14, 'workspace_renamed', '12:00', { workspace_id: WA, withheld: { reason: 'secret', rule: 'text.secret.token' } }),
    item('dev-ws-y', 15, 'workspace_moved', { at: '2026-12-16T12:01:00Z', workspace_id: WA, parent_id: WB }, { rejectedRule: 'bearer_value', payload: null }),
    ws('dev-ws-y', 16, 'workspace_renamed', '12:02', { name: 'No identifier' }),
  ]
  const wsIds = [WA, WB, WC, WD, WE]
  const dump = async (tx: any) =>
    JSON.stringify({
      workspaces: await tx.select().from(registryWorkspace).where(inArray(registryWorkspace.workspaceId, wsIds)).orderBy(registryWorkspace.workspaceId),
      deleted: await tx.select().from(registryWorkspaceDeleted).where(inArray(registryWorkspaceDeleted.workspaceId, wsIds)).orderBy(registryWorkspaceDeleted.workspaceId),
      systems: (await tx.select().from(registrySystem).where(inArray(registrySystem.systemId, [SW1, SW2, SW3])).orderBy(registrySystem.systemId))
        .map((r: typeof registrySystem.$inferSelect) => [r.systemId, r.workspaceId, r.workspaceAt, r.workspaceItem]),
      hosts: (await tx.select().from(registryHost).where(inArray(registryHost.hostId, [HW1, HW2, HW3])).orderBy(registryHost.hostId))
        .map((r: typeof registryHost.$inferSelect) => [r.hostId, r.workspaceId, r.workspaceAt, r.workspaceItem]),
    })
  const play = (order: ModelItem[][]) => inRollback(async (tx) => {
    for (const batch of order) await applyRegistryOwned(tx, batch)
    return dump(tx)
  })
  const forward = await play([x, y])
  const everything = [...x, ...y]
  const alternatives: Array<[string, ModelItem[][]]> = [
    ['device y first', [y, x]],
    ['every item reversed', [[...everything].reverse()]],
    ['one item per batch, y reversed after x', [...x, ...[...y].reverse()].map((i) => [i])],
    ['interleaved', x.flatMap((i, n) => [[i], ...(y[n] ? [[y[n]!]] : [])]).concat(y.slice(x.length).map((i) => [i]))],
  ]
  for (const [name, order] of alternatives) {
    const other = await play(order)
    check(other === forward, `the workspace rows do not depend on the order of arrival (${name})`, `${forward}\n${other}`)
  }
  const r = JSON.parse(forward) as { workspaces: any[]; deleted: any[]; systems: any[]; hosts: any[] }
  const w = (id: string) => r.workspaces.find((x) => x.workspaceId === id)
  check(w(WA)?.name === 'Client X' && w(WA).parentId === null && w(WA).createdBy === 'ann' && w(WA).createdDeviceId === 'dev-ws-x', 'a creation gives the name, the parent and the creator', JSON.stringify(w(WA)))
  check(w(WB)?.name === 'Production (EU)' && w(WB).parentId === WA, 'the later of two renames wins, and a rename does not touch the parent', JSON.stringify(w(WB)))
  check(w(WC)?.parentId === WB && w(WC).name === 'Late', 'the later move wins over an earlier move and over the creation, and a rename of a deleted workspace is stored (the tree ignores it)', JSON.stringify(w(WC)))
  check(w(WD)?.name === 'Orphan' && w(WD).createdItem !== null && w(WD).createdBy === 'ann', 'a rename that came before the creation and is later by its time keeps its name, the creation still makes the workspace', JSON.stringify(w(WD)))
  check(w(WE)?.createdItem === null && w(WE).name === 'Never created', 'a rename whose creation has not arrived makes a row that is no workspace yet (no creation)', JSON.stringify(w(WE)))
  check(r.deleted.length === 1 && r.deleted[0].workspaceId === WC && r.deleted[0].movedTo === WA && r.deleted[0].deletedDeviceId === 'dev-ws-x', 'the earliest deletion is the tombstone, with its target', JSON.stringify(r.deleted))
  const sys = (id: string) => r.systems.find((x) => x[0] === id)
  check(sys(SW1)?.[1] === WB && sys(SW2)?.[1] === null && sys(SW2)?.[3] !== null && sys(SW3)?.[1] === WC, 'the later workspace of a system wins, "none" is a value too, and a deleted workspace is stored as written', JSON.stringify(r.systems))
  const host = (id: string) => r.hosts.find((x) => x[0] === id)
  check(host(HW1)?.[1] === WA && host(HW2)?.[1] === WC && host(HW3)?.[1] === WA, 'a host record keeps the workspace it was given', JSON.stringify(r.hosts))

  // The same items stored as rows of sync_item: the intake in one batch, one item per batch, and a rebuild give one result.
  const drafts = (list: ModelItem[]): Draft[] => list.filter((i) => !i.rejectedRule).map((i) => ({ device: i.deviceId, stream: 'registry' as const, kind: i.kind!, payload: Object.fromEntries(Object.entries(i.payload as object).filter(([k]) => k !== 'kind')) }))
  const stored = await inRollback(async (tx) => {
    const rows = await store(tx, [...drafts(x), ...drafts(y)])
    await applyItems(tx, rows)
    const whole = await dump(tx)
    await rebuildModels(tx as unknown as Db)
    return { whole, rebuilt: await dump(tx) }
  })
  check(stored.rebuilt === stored.whole, 'a rebuild from sync_item gives the workspace rows the intake made')
  const comparable = (text: string) => JSON.stringify(JSON.parse(text).workspaces.map((x: any) => [x.workspaceId, x.name, x.parentId, x.createdBy]))
  check(comparable(stored.whole) === comparable(forward), 'items stored in sync_item fold to the same workspaces as items applied directly')

  // ---- the tree, the filters and the download over the folded rows ----
  const scopeOf = (tx: any) => ({ db: tx as Db, userId: 'user-of-manager', all: true })
  await inRollback(async (tx) => {
    await applyRegistryOwned(tx, [...x, ...y])
    const db = tx as Db
    check(JSON.stringify((await workspaceFilter(db, WA)).ids) === JSON.stringify([WA, WB, WC, WD].filter((i) => i !== WD).sort()),
      'the scope of a workspace is itself, the workspaces below it and the deleted ones that led into it', JSON.stringify((await workspaceFilter(db, WA)).ids))
    check(JSON.stringify((await workspaceFilter(db, WB)).ids) === JSON.stringify([WB]) && JSON.stringify((await workspaceFilter(db, WC)).ids) === JSON.stringify([WC]), 'a sub-workspace and a deleted one select their own members only (WC went to WA, not below WB)')
    const none = await workspaceFilter(db, WE)
    check(!none.known && none.ids.length === 0 && (await workspaceFilter(db, 'no-such-workspace')).ids.length === 0, 'a workspace whose creation has not arrived, and an unknown one, select nothing')

    // Systems: SW1 is in WB (below WA), SW3 was given the deleted WC (shown in WA), SW2 has none.
    const reg = (await listRegistry(scopeOf(tx), { workspace: WA, limit: '200' })) as { items: Array<{ system_id: string; workspace: string | null }> }
    const mine = reg.items.filter((i) => [SW1, SW2, SW3].includes(i.system_id))
    check(mine.map((i) => i.system_id).sort().join() === [SW1, SW3].sort().join(), 'the registry list filtered by a workspace holds the systems in it and below it, also those given a deleted workspace', JSON.stringify(mine))
    check(mine.find((i) => i.system_id === SW1)?.workspace === WB && mine.find((i) => i.system_id === SW3)?.workspace === WA, 'a system shows its effective workspace: a deleted one is replaced by the one above it', JSON.stringify(mine))
    const all = (await listRegistry(scopeOf(tx), { limit: '200' })) as { items: Array<{ system_id: string; workspace: string | null }> }
    check([SW1, SW2, SW3].every((id) => all.items.some((i) => i.system_id === id)) && all.items.find((i) => i.system_id === SW2)?.workspace === null, 'without the parameter every system is listed, one without a workspace has null')
    check(((await listRegistry(scopeOf(tx), { workspace: 'no-such-workspace' })) as { total: number }).total === 0, 'an unknown workspace lists nothing, it never means everything')
    for (const id of [SW1, SW2, SW3]) await tx.insert(kbSystem).values({ systemId: id, firstSeenAt: new Date('2026-12-16T09:00:00Z'), lastSeenAt: new Date('2026-12-16T09:00:00Z') })
    const known = (await listSystems(scopeOf(tx), { workspace: WB })) as { items: Array<{ system_id: string; workspace: string | null }> }
    check(known.items.length === 1 && known.items[0]!.system_id === SW1 && known.items[0]!.workspace === WB, 'the knowledge list filtered by a workspace holds its systems and names the workspace', JSON.stringify(known.items))
    const detail = (await systemDetail(scopeOf(tx), SW3, {})) as { system: { workspace: string | null } }
    check(detail.system.workspace === WA, 'the page of a system names its effective workspace')

    // Hosts: HW1 has no system and the workspace WA; HW2 is in SW1 (WB), its own WC is ignored; HW3 is in SW2 (no workspace), its own WA is ignored.
    const inScope = async (id: string) => {
      const f = await workspaceFilter(db, id)
      return (((await tx.execute(sql`select h from ${f.hosts} as t(h)`)) as unknown as { rows: Array<{ h: string }> }).rows.map((row) => row.h)).sort()
    }
    const hostsA = await inScope(WA)
    check(hostsA.includes(HW1) && hostsA.includes(HW2) && !hostsA.includes(HW3), 'a host is in a workspace through its systems, or by its own field only while it is in none', hostsA.join())
    const hostsC = await inScope(WC)
    check(!hostsC.includes(HW2) && !hostsC.includes(HW1), 'the own workspace of a host that is in a system is ignored')

    // Audit, incidents and issues: a record is in a workspace through its system, its host or the conversation that was started in it.
    const nums = new Map<string, number>()
    const audit = (kind: string, minute: string, fields: Record<string, unknown>, data: Record<string, unknown> = {}) => {
      const n = (nums.get('a') ?? 0) + 1
      nums.set('a', n)
      return item('dev-ws-audit', n, kind, { ts: `2026-12-16T${minute}:00Z`, seq: n, ...fields, data }, { stream: 'audit', subject: null, object: String(n) })
    }
    await applyItems(tx, [
      audit('agent_launch_workspace', '12:00', { conversation: 'conv-1' }, { workspace: WB, name: 'Prod' }),
      audit('agent_launch_workspace', '12:30', { conversation: 'conv-1' }, { workspace: WA, name: 'Client X' }), // a later start of the same conversation: the first counts
      audit('agent_launch_workspace', '12:01', { conversation: 'conv-2' }, { workspace: WD, name: 'Orphan' }),
      audit('tool_call_finished', '12:02', { conversation: 'conv-1', system: SW2 }, { tool: 'a', outcome: { status: 'ok' } }),
      audit('tool_call_finished', '12:03', { system: SW1 }, { tool: 'b' }),
      audit('tool_call_finished', '12:04', { system: `system:${SW1}` }, { tool: 'c' }),
      audit('tool_call_finished', '12:05', { host: HW1 }, { tool: 'd' }),
      audit('tool_call_finished', '12:06', { host: `host:${HW3}` }, { tool: 'e' }),
      audit('tool_call_finished', '12:07', { system: SW2 }, { tool: 'f', context: { server: 'db01.example.test' } }),
      audit('tool_call_finished', '12:08', {}, { tool: 'g' }),
    ])
    const launch = await tx.select().from(registryLaunchWorkspace).where(inArray(registryLaunchWorkspace.conversation, ['conv-1', 'conv-2']))
    check(launch.length === 2 && launch.find((l: any) => l.conversation === 'conv-1')?.workspaceId === WB, 'a conversation has the workspace of its earliest start', JSON.stringify(launch))
    const toolsOf = async (query: Record<string, string>) => ((await listAudit(scopeOf(tx), { limit: '200', ...query })) as { items: Array<{ tool: string | null; kind: string }> }).items.filter((i) => i.kind === 'tool_call_finished').map((i) => i.tool!).sort().join()
    check((await toolsOf({ workspace: WB })) === 'a,b,c', 'the audit of a workspace holds the records of its systems (bare or with the prefix) and of its conversations', await toolsOf({ workspace: WB }))
    check((await toolsOf({ workspace: WA })) === 'a,b,c,d', 'and of its host records, of the workspace and everything below it', await toolsOf({ workspace: WA }))
    check((await toolsOf({ workspace: WE })) === '' && (await toolsOf({ workspace: 'no-such-workspace' })) === '', 'an unknown workspace selects no records')
    check((await toolsOf({})).split(',').length === 7, 'without the parameter every record is listed (a record of no workspace appears only here)', await toolsOf({}))
    check((await toolsOf({ workspace: WA, system: SW1 })) === 'b', 'the workspace narrows, it does not replace the other filters')

    await tx.insert(incident).values([
      { deviceId: 'dev-ws-audit', incidentId: 'inc-1', userId: 'user-of-dev-ws-audit', receivedAt: new Date('2026-12-16T12:00:00Z'), systemRef: SW1, rule: 'r1' },
      { deviceId: 'dev-ws-audit', incidentId: 'inc-2', userId: 'user-of-dev-ws-audit', receivedAt: new Date('2026-12-16T12:00:00Z'), conversation: 'conv-1', rule: 'r2' },
      { deviceId: 'dev-ws-audit', incidentId: 'inc-3', userId: 'user-of-dev-ws-audit', receivedAt: new Date('2026-12-16T12:00:00Z'), hostRef: `host:${HW1}`, rule: 'r3' },
      { deviceId: 'dev-ws-audit', incidentId: 'inc-4', userId: 'user-of-dev-ws-audit', receivedAt: new Date('2026-12-16T12:00:00Z'), systemRef: SW2, rule: 'r4' },
    ])
    const found = async (query: Record<string, string>) => ((await listIncidents(scopeOf(tx), { limit: '200', ...query })) as { items: Array<{ incident_id: string }> }).items.map((i) => i.incident_id).sort().join()
    check((await found({ workspace: WB })) === 'inc-1,inc-2' && (await found({ workspace: WA })) === 'inc-1,inc-2,inc-3' && (await found({})) === 'inc-1,inc-2,inc-3,inc-4', 'incidents are found by system, host or conversation, as audit records are', await found({ workspace: WB }))
    check(((await incidentSummary(scopeOf(tx), { workspace: WA })) as { total: number }).total === 3, 'the summary of incidents takes the same filter')

    const issue = (id: string, systemId: string | null) => ({ deviceId: 'dev-ws-audit', databaseId: systemId ? `system:${systemId}` : 'general', issueId: id, userId: 'user-of-dev-ws-audit', systemId, title: id })
    await tx.insert(beadsIssue).values([issue('i1', SW1), issue('i2', SW2), issue('i3', null), issue('i4', SW3)])
    const issues = async (query: Record<string, string>) => ((await listIssues(scopeOf(tx), { limit: '200', ...query })) as { items: Array<{ issue_id: string }> }).items.map((i) => i.issue_id).sort().join()
    check((await issues({ workspace: WA })) === 'i1,i4' && (await issues({ workspace: WB })) === 'i1' && (await issues({})) === 'i1,i2,i3,i4', 'issues are filtered by the system of their database; the general database shows only without a filter', await issues({ workspace: WA }))

    // Records that name only an address (an SSH session, an incident by its place): they are found as the window finds them.
    const at = new Date('2026-12-16T10:00:00Z')
    await tx.insert(registryAddress).values([
      { hostId: HW1, address: 'Web01.example.test:22', firstSeenAt: at, lastSeenAt: at },
      // One address of two hosts in two workspaces, as private addresses are.
      { hostId: HW1, address: '192.168.1.10:22', firstSeenAt: at, lastSeenAt: at },
      { hostId: HW2, address: '192.168.1.10:22', firstSeenAt: at, lastSeenAt: at },
    ])
    await applyItems(tx, [
      audit('ssh_connect', '13:00', {}, { context: { server: 'web01.example.test' } }),
      audit('ssh_connect', '13:01', {}, { context: { server: '192.168.1.10:22' } }),
      audit('ssh_connect', '13:02', { system: SW2 }, { context: { server: 'web01.example.test' } }),
      audit('ssh_connect', '13:03', { conversation: 'conv-2' }, { context: { server: 'web01.example.test' } }),
      audit('ssh_connect', '13:04', {}, { context: { server: 'web01.example.test:2222' } }),
    ])
    const sessions = async (who: { db: Db; userId: string; all: boolean }, workspace: string) =>
      ((await listAudit(who, { limit: '200', workspace, kind: 'ssh_connect' })) as { items: Array<{ ts: string }> }).items.map((i) => i.ts.slice(11, 16)).sort().join()
    check((await sessions(scopeOf(tx), WA)) === '13:00,13:01', 'a record with an address alone is in the workspace of the host with that address; one that names a system or a conversation started elsewhere is not moved by its address', await sessions(scopeOf(tx), WA))
    check((await sessions(scopeOf(tx), WB)) === '13:01', 'an address of hosts in two workspaces puts the record in both', await sessions(scopeOf(tx), WB))
    const uploader = { db: tx as Db, userId: 'user-of-dev-ws-audit', all: false }
    check((await sessions(uploader, WA)) === '', 'an operator who may not read the hosts learns nothing of where they are', await sessions(uploader, WA))
    await tx.insert(recordOwner).values({ kind: 'host', recordId: HW1, userId: 'user-of-dev-ws-audit', item: 0 }).onConflictDoUpdate({ target: [recordOwner.kind, recordOwner.recordId], set: { userId: 'user-of-dev-ws-audit' } })
    check((await sessions(uploader, WA)) === '13:00,13:01', 'and finds their records by the address of a host they may read', await sessions(uploader, WA))
    await tx.insert(incident).values([
      { deviceId: 'dev-ws-audit', incidentId: 'inc-5', userId: 'user-of-dev-ws-audit', receivedAt: at, hostRef: 'https://web01.example.test:8006/', rule: 'r5' },
      { deviceId: 'dev-ws-audit', incidentId: 'inc-6', userId: 'user-of-dev-ws-audit', receivedAt: at, hostRef: 'other.example.test', rule: 'r6' },
    ])
    check((await found({ workspace: WA })) === 'inc-1,inc-2,inc-3,inc-5', 'an incident by the address of its place, whatever the port', await found({ workspace: WA }))

    // Two systems of one name are told apart by the server, over all systems, and only those the reader may read.
    await tx.update(registrySystem).set({ name: 'Shop' }).where(eq(registrySystem.systemId, SW1))
    await tx.update(registrySystem).set({ name: 'shop' }).where(eq(registrySystem.systemId, SW2))
    const marked = async (who: { db: Db; userId: string; all: boolean }) => {
      const row = ((await listAudit(who, { limit: '200', system: SW1 })) as { items: Array<{ system_name: string | null; system_namesake: boolean; system_workspace: string | null }> }).items[0]
      return JSON.stringify([row?.system_name, row?.system_namesake, row?.system_workspace])
    }
    check((await marked(scopeOf(tx))) === JSON.stringify(['Shop', true, WB]), 'a row of a system whose name another has says so, with its workspace', await marked(scopeOf(tx)))
    const listed = ((await listRegistry(scopeOf(tx), { limit: '200' })) as { items: Array<{ system_id: string; namesake: boolean }> }).items
    check(listed.find((i) => i.system_id === SW2)?.namesake === true && listed.find((i) => i.system_id === SW3)?.namesake === false, 'and so does an entry of the registry')
    await tx.insert(kbSystemUser).values({ systemId: SW1, userId: 'user-of-dev-ws-audit' }).onConflictDoNothing()
    await tx.update(registrySystem).set({ createdUserId: 'user-of-another' }).where(eq(registrySystem.systemId, SW2))
    await tx.delete(kbSystemUser).where(eq(kbSystemUser.systemId, SW2))
    check((await marked(uploader)) === JSON.stringify(['Shop', false, WB]), 'a namesake the reader may not read is not told of', await marked(uploader))

    // An issue that left with its host says where it went, to a reader who may read that system.
    const moved = (id: string, systemId: string, userId: string, deleted: boolean) => ({ deviceId: 'dev-ws-audit', databaseId: `system:${systemId}`, issueId: id, userId, systemId, title: id, deleted })
    await tx.insert(beadsIssue).values([moved('old-1', SW1, 'user-of-dev-ws-audit', true), moved('old-2', SW1, 'user-of-dev-ws-audit', true), moved('new-1', SW2, 'user-of-dev-ws-audit', false)])
    const payload = { kind: 'hosts_moved', seq: 900, data: { from: SW1, to: SW2, issues: [['old-1', 'new-1']] } }
    await tx.insert(syncItem).values({ deviceId: 'dev-ws-audit', userId: 'user-of-dev-ws-audit', stream: 'audit', number: 900, sha256: 'e'.repeat(64), ...indexOf('audit', { number: 900, sha256: 'e'.repeat(64), payload }), payload })
    const wentTo = async (who: { db: Db; userId: string; all: boolean }, id: string) => ((await issueDetail(who, 'dev-ws-audit', `system:${SW1}`, id, {})) as { moved_to: Record<string, unknown> | null }).moved_to
    const there = await wentTo(scopeOf(tx), 'old-1')
    check(there?.system_id === SW2 && there.issue_id === 'new-1' && there.database_id === `system:${SW2}` && there.available === true && there.system_name === 'shop', 'a deleted issue says the system and the issue it became', JSON.stringify(there))
    check((await wentTo(scopeOf(tx), 'old-2')) === null, 'an issue that no move names says nothing')
    check((await wentTo(uploader, 'old-1')) === null, 'nor does one that went to a system the reader may not read')
    await tx.insert(kbSystemUser).values({ systemId: SW2, userId: 'user-of-dev-ws-audit' })
    check((await wentTo(uploader, 'old-1'))?.issue_id === 'new-1', 'and says it to one who may')

    // The tree for the pages, and what a device downloads.
    const tree = (await listWorkspaces(db)) as { items: Array<{ workspace_id: string; name: string; parent_id: string | null; path: string[] }> }
    const mineTree = tree.items.filter((i) => wsIds.includes(i.workspace_id))
    check(JSON.stringify(mineTree.map((i) => [i.workspace_id, i.parent_id, i.path.join('/')])) === JSON.stringify([[WA, null, 'Client X'], [WB, WA, 'Client X/Production (EU)'], [WD, null, 'Orphan']].sort((a, b) => (a[2]! < b[2]! ? -1 : 1))),
      'the tree for the pages lists the live workspaces with their paths; a deleted one and one without a creation are not in it', JSON.stringify(mineTree))
    const down = await downloadWorkspaces(db)
    const dl = down.workspaces.filter((i) => wsIds.includes(i.workspace_id))
    check(dl.map((i) => i.workspace_id).sort().join() === [WA, WB, WD].sort().join() && down.deleted.some((d) => d.workspace_id === WC && d.moved_to === WA) && !down.truncated, 'the download has the live workspaces and the tombstones', JSON.stringify(down))
    check(dl.find((i) => i.workspace_id === WB)?.parent_at === '2026-12-16T10:01:00.000Z' && dl.find((i) => i.workspace_id === WB)?.name_at === '2026-12-16T10:30:00.000Z', 'with the time each field was last set')
    check(down.systems.some((s) => s.system_id === SW2 && s.workspace_id === null && s.at === '2026-12-16T10:17:00.000Z') && down.systems.some((s) => s.system_id === SW3 && s.workspace_id === WC), 'and the workspace of each system somebody set, "none" included, as written')
  })
}

await pool.end()
process.exit(fails > 0 ? 1 : 0)
