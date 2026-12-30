// The registry of systems and hosts as the devices and the managers read it. The models are folded from the `registry`
// stream (server/lib/models/registry.ts); facts and notes come from the knowledge-base models.
//
// A host may be placed in several systems (the `registry_placement` table: one row per host record and system; a
// placement is current when its latest change says "assigned"). Collisions are computed here, never merged in the models:
//  - prefix: another system uses the same prefix. This is the only collision;
//  - shared (information, not a collision): a fingerprint of a host placed in this system is also a fingerprint of a
//    host record placed in another system, and the machine names are equal (case ignored) or one of them is unknown.
//    Clones of one image (same key, different names) are not in `shared`: they have `duplicate_of` (below). Two host records with one fingerprint in the same
//    system are not reported either: that is what an attach on a second station makes. Under the owner's decision of
//    2026-12-10 one machine in several systems is the normal case, so the readers say "also in", not "collision".
//  - duplicate_of (job-7t6, owner's decision 2026-12-11): a clone stays a separate host, but every host record that shares
//    a fingerprint of the same kind and value with another record under a different machine name lists those records
//    (`duplicateOf`). Both names must be known and differ (`sameMachineName`, as the window decides in
//    `Registry::clones`): an unnamed record may only not be named yet. The registry has no revoked or expired
//    fingerprints, so every stored fingerprint counts. A record the caller may not read (`refNamesOf`) is counted but
//    named only as `{hidden: true}`.
// The answers for the pages (`listRegistry`, and `systemDetail` in manager/knowledge.ts) name another system, and a record in it, only to a caller who may read that system;
// the others are counted (`hidden_systems` of a host, `hidden` of a collision), so an operator learns that there is one and not which.
//
// Device answers (lookup, download) are versioned (`v: 1`) and bounded. Stored payloads passed the intake's secret
// check; nothing here adds text a client did not upload.
import { and, asc, count, desc, eq, getTableColumns, ilike, inArray, isNotNull, isNull, ne, not, notInArray, or, sql, type SQL } from 'drizzle-orm'
import { alias } from 'drizzle-orm/pg-core'
import type { Db } from './db'
import { kbAgentFact, kbFact, kbNote, kbSystem, registryAddress, registryAuthority, registryDownload, registryFingerprint, registryHost, registryPlacement, registryReach, registrySystem } from '../db/schema'
import { accessDeletionsOf } from './models/access-deletions'
import { FINGERPRINT_KINDS, FINGERPRINT_RECORD_KIND, authorityOf, deletedSystemsKnownTo, type RecordKind } from './models/registry'
import { identityOf, isProduction, outsideScope, placementsOf, recordMarks, routesOutsideScope, scopesIn, valueInScope, type Placed } from './clusters'
import { isRecord } from './models/util'
import { statedBy } from './stated-by'
import { effectiveOf, systemIn, workspaceParam } from './workspaces'
import { namesakesOf, namesOf, NotFound, readableAmong, readableSystemIds, refNamesOf, registryVisible, type Scope } from './manager/common'
import { contains, iso, known, listParams, pageOf, ParamError, text, type Query } from './manager/params'
import type { PgColumn } from 'drizzle-orm/pg-core'

/** The id the application uses for hosts without a system: not a system anybody can download. */
export const UNASSIGNED = '00000000-0000-0000-0000-000000000000'
export const LOOKUP_MAX_FINGERPRINTS = 20
export const LOOKUP_MAX_SYSTEMS = 20
export const DESCRIBE_MAX_HOSTS = 1000
export const DESCRIBE_MAX_FACTS_PAGE = 500
/** The most notes in one page of a download; the next ones come with `notes_page`, as facts come with `page`. */
export const DESCRIBE_MAX_NOTES = 500
/** The largest page of agents' facts in the download of a system. */
export const DESCRIBE_MAX_AGENT_FACTS = 500
const SYSTEM_ID = /^[0-9a-f-]{1,64}$/i

/** The deleted ways in one download names; each device keeps those it was told of. */
export const DESCRIBE_MAX_ACCESS_DELETIONS = 5000

export interface Shared {
  host_id: string
  other_system_id: string
  other_host_id: string
}

export interface Collision {
  /** Always empty since placements: a machine in several systems is no collision (see `shared`). The key stays for the pages that read it until the interface of package 1tm.5 replaces them. */
  hosts: Shared[]
  prefix: string[]
  /** Information: the same machine (another host record) is placed in another system too. Filled when asked for. */
  shared: Shared[]
}

/** The ids of the hosts with a current placement in any of the systems (a subquery). */
export const placedIn = (db: Db, systemIds: string[]) =>
  db.select({ id: registryPlacement.hostId }).from(registryPlacement).where(and(eq(registryPlacement.assigned, true), inArray(registryPlacement.systemId, systemIds)))

/** The ids of the hosts with a current placement anywhere (a subquery). */
export const placedAnywhere = (db: Db) => db.select({ id: registryPlacement.hostId }).from(registryPlacement).where(eq(registryPlacement.assigned, true))

/** The condition "this host column holds a host of the system": a current placement in it, or, for the nil system, none at all. */
export const hostInSystem = (db: Db, column: PgColumn, systemId: string): SQL =>
  systemId === UNASSIGNED ? notInArray(column, placedAnywhere(db)) : inArray(column, placedIn(db, [systemId]))

/** The collisions of the given systems (see the top of the file). Systems without one are absent from the map. */
export async function collisionsOf(db: Db, systemIds: string[], options: { shared?: boolean } = {}): Promise<Map<string, Collision>> {
  const out = new Map<string, Collision>()
  if (systemIds.length === 0) return out
  const of = (id: string) => out.get(id) ?? out.set(id, { hosts: [], prefix: [], shared: [] }).get(id)!
  if (options.shared) {
    const fa = alias(registryFingerprint, 'fa')
    const fb = alias(registryFingerprint, 'fb')
    const ha = alias(registryHost, 'ha')
    const hb = alias(registryHost, 'hb')
    const pa = alias(registryPlacement, 'pa')
    const pb = alias(registryPlacement, 'pb')
    const shared = await db
      .selectDistinct({ systemId: pa.systemId, hostId: ha.hostId, otherSystemId: pb.systemId, otherHostId: hb.hostId })
      .from(fa)
      .innerJoin(ha, eq(ha.hostId, fa.hostId))
      .innerJoin(pa, and(eq(pa.hostId, ha.hostId), eq(pa.assigned, true)))
      .innerJoin(fb, and(eq(fb.kind, fa.kind), eq(fb.value, fa.value), ne(fb.hostId, fa.hostId)))
      .innerJoin(hb, and(eq(hb.hostId, fb.hostId), eq(hb.kind, ha.kind)))
      .innerJoin(pb, and(eq(pb.hostId, hb.hostId), eq(pb.assigned, true)))
      .where(
        and(
          inArray(pa.systemId, systemIds), ne(pb.systemId, pa.systemId),
          // The name of a machine is evidence about it. The name of a cluster or an account is a label a person chose and never
          // proves or disproves anything: the same UID or account id is the same record whatever it is called.
          or(ne(ha.kind, 'host'), isNull(ha.machineName), isNull(hb.machineName), sql`lower(${ha.machineName}) = lower(${hb.machineName})`),
        ),
      )
      .orderBy(pa.systemId, ha.hostId, pb.systemId, hb.hostId)
      .limit(1000)
    for (const r of shared) of(r.systemId).shared.push({ host_id: r.hostId, other_system_id: r.otherSystemId, other_host_id: r.otherHostId })
  }
  const sa = alias(registrySystem, 'sa')
  const sb = alias(registrySystem, 'sb')
  const prefixes = await db
    .select({ systemId: sa.systemId, other: sb.systemId, workspace: sa.workspaceId, otherWorkspace: sb.workspaceId })
    .from(sa)
    .innerJoin(sb, and(eq(sb.prefix, sa.prefix), ne(sb.systemId, sa.systemId)))
    .where(inArray(sa.systemId, systemIds))
    .orderBy(sa.systemId, sb.systemId)
    .limit(1000)
  // The prefix of a system is unique within its workspace ("no workspace" is one too): the same prefix in two workspaces is no
  // collision. The workspace is the one the tree resolves (a deleted one is replaced by the first live one above it).
  const effective = await effectiveOf(db, prefixes.flatMap((r) => [r.workspace, r.otherWorkspace]))
  for (const r of prefixes) if (effective(r.workspace) === effective(r.otherWorkspace)) of(r.systemId).prefix.push(r.other)
  return out
}

/**
 * Whether two machine names are one machine: equal ignoring case, or one is the short form of the other's qualified name
 * (`web1` and `web1.example`). The same rule as `same_name` of the window's registry (crates/systems/src/lib.rs).
 */
export function sameMachineName(a: string, b: string): boolean {
  const x = a.trim().toLowerCase()
  const y = b.trim().toLowerCase()
  if (x === y) return true
  const [short, long] = x.length <= y.length ? [x, y] : [y, x]
  return short.length > 0 && !short.includes('.') && long.startsWith(`${short}.`)
}

/** A host record that has a key of the host too: a clone, or `{hidden: true}` for a record the caller may not read. */
export type DuplicateOf = { host_id: string; machine_name: string; kinds: string[] } | { hidden: true; kinds: string[] }

export interface FingerprintPair {
  hostId: string
  name: string | null
  otherId: string
  otherName: string | null
  kind: string
}

/**
 * Folds the pairs "host and another host with one shared fingerprint" into the `duplicate_of` lists: one entry per other
 * host with the shared kinds, only pairs whose two names are known and differ, the readable entries first (by name, then
 * id), then the hidden ones (by their id, which is not shown). `nameOf` gives the name of a host the caller may read.
 */
export function foldDuplicates(pairs: FingerprintPair[], nameOf: (hostId: string) => string | null): Map<string, DuplicateOf[]> {
  const byPair = new Map<string, { hostId: string; otherId: string; kinds: Set<string> }>()
  for (const p of pairs) {
    if (!p.name || !p.otherName || sameMachineName(p.name, p.otherName)) continue
    const key = `${p.hostId}\u0000${p.otherId}`
    const e = byPair.get(key) ?? byPair.set(key, { hostId: p.hostId, otherId: p.otherId, kinds: new Set() }).get(key)!
    e.kinds.add(p.kind)
  }
  const order = (kinds: Set<string>) => [...kinds].sort((a, b) => FINGERPRINT_KINDS.indexOf(a) - FINGERPRINT_KINDS.indexOf(b))
  const entries = [...byPair.values()].sort((a, b) => (a.otherId < b.otherId ? -1 : a.otherId > b.otherId ? 1 : 0))
  const readable = new Map<string, Array<{ host_id: string; machine_name: string; kinds: string[] }>>()
  const hidden = new Map<string, Array<{ hidden: true; kinds: string[] }>>()
  const push = <T>(m: Map<string, T[]>, hostId: string, item: T) => (m.get(hostId) ?? m.set(hostId, []).get(hostId)!).push(item)
  for (const e of entries) {
    const name = nameOf(e.otherId)
    if (name !== null) push(readable, e.hostId, { host_id: e.otherId, machine_name: name, kinds: order(e.kinds) })
    else push(hidden, e.hostId, { hidden: true, kinds: order(e.kinds) })
  }
  const out = new Map<string, DuplicateOf[]>()
  for (const hostId of new Set([...readable.keys(), ...hidden.keys()])) {
    const named = (readable.get(hostId) ?? []).sort((a, b) => a.machine_name.localeCompare(b.machine_name) || (a.host_id < b.host_id ? -1 : 1))
    out.set(hostId, [...named, ...(hidden.get(hostId) ?? [])])
  }
  return out
}

/**
 * `duplicate_of` of the given host records, for a whole page at once (one query for all of them, none per row): the hosts
 * that share a fingerprint with a host under a different machine name. Names and ids only of hosts the caller may read.
 * Returns the list of a host (empty when it has no clone).
 */
export async function duplicateOf(scope: Scope, hostIds: string[]): Promise<(hostId: string) => DuplicateOf[]> {
  if (hostIds.length === 0) return () => []
  const fa = alias(registryFingerprint, 'fa')
  const fb = alias(registryFingerprint, 'fb')
  const ha = alias(registryHost, 'ha')
  const hb = alias(registryHost, 'hb')
  const rows = await scope.db
    .selectDistinct({ hostId: ha.hostId, name: ha.machineName, otherId: hb.hostId, otherName: hb.machineName, kind: fa.kind })
    .from(fa)
    .innerJoin(ha, and(eq(ha.hostId, fa.hostId), eq(ha.kind, 'host')))
    .innerJoin(fb, and(eq(fb.kind, fa.kind), eq(fb.value, fa.value), ne(fb.hostId, fa.hostId)))
    .innerJoin(hb, and(eq(hb.hostId, fb.hostId), eq(hb.kind, 'host')))
    .where(and(inArray(fa.hostId, hostIds), isNotNull(ha.machineName), isNotNull(hb.machineName), sql`lower(${ha.machineName}) <> lower(${hb.machineName})`))
    .orderBy(ha.hostId, hb.hostId, fa.kind)
    .limit(5000)
  const names = await refNamesOf(scope, [], rows.map((r) => r.otherId))
  const folded = foldDuplicates(rows, (id) => names.host(id))
  return (hostId) => folded.get(hostId) ?? []
}

/**
 * Where else the machines of `hostIds` are, as the caller may read it: `of(host, shared)` gives every system of the host (in the
 * order the placements were made) and the other records of the same machine (`shared` of its system's collision), both only for
 * systems the caller may read, and `hidden_systems`, how many others there are, each counted once: no id and no record in them.
 * `mayRead` also answers for `more`, further systems the caller asks about.
 */
export async function placesOf(scope: Scope, hostIds: string[], shared: readonly Shared[], more: readonly string[] = []) {
  const rows = hostIds.length
    ? await scope.db.select().from(registryPlacement).where(and(eq(registryPlacement.assigned, true), inArray(registryPlacement.hostId, hostIds))).orderBy(asc(registryPlacement.at), asc(registryPlacement.item), asc(registryPlacement.systemId))
    : []
  const readable = await readableAmong(scope, [...rows.map((p) => p.systemId), ...shared.map((x) => x.other_system_id), ...more])
  const mayRead = (systemId: string) => readable.has(systemId)
  return {
    mayRead,
    of: (hostId: string, sharedHere: readonly Shared[]) => {
      const systems = rows.filter((p) => p.hostId === hostId).map((p) => p.systemId)
      const others = sharedHere.filter((x) => x.host_id === hostId)
      return {
        system_ids: systems.filter(mayRead),
        shared: others.filter((x) => mayRead(x.other_system_id)),
        hidden_systems: new Set([...systems, ...others.map((x) => x.other_system_id)].filter((id) => !mayRead(id))).size,
      }
    },
  }
}

/** A collision is a prefix used by another system; a machine in several systems is information only. */
const collided = (c: Collision | undefined) => !!c && c.prefix.length > 0

/** The registry columns of systems, for the additive fields of the knowledge endpoints. */
export async function registryOf(db: Db, systemIds: string[]) {
  const rows = systemIds.length ? await db.select().from(registrySystem).where(inArray(registrySystem.systemId, systemIds)) : []
  const collisions = await collisionsOf(db, systemIds)
  const byId = new Map(rows.map((r) => [r.systemId, r]))
  const workspace = await effectiveOf(db, rows.map((r) => r.workspaceId))
  return (id: string) => {
    const r = byId.get(id)
    // `workspace`: where the system is shown, as the tree resolves the identifier it was given (a deleted workspace is replaced by the one above it).
    return { name: r?.name ?? null, prefix: r?.prefix ?? null, areas: r?.areas ?? [], workspace: workspace(r?.workspaceId ?? null), collision: collided(collisions.get(id)) }
  }
}

/** The most cores listed for one host record. */
export const REACH_MAX = 20

/** Machine name, addresses, fingerprints and the cores of hosts, for the additive fields of the knowledge endpoints and the download. */
export async function hostsOf(db: Db, hostIds: string[]) {
  const [rows, addresses, fingerprints, reach] = hostIds.length
    ? await Promise.all([
      db.select().from(registryHost).where(inArray(registryHost.hostId, hostIds)),
      db.select().from(registryAddress).where(inArray(registryAddress.hostId, hostIds)).orderBy(desc(registryAddress.lastSeenAt), asc(registryAddress.address)),
      db.select().from(registryFingerprint).where(inArray(registryFingerprint.hostId, hostIds)).orderBy(asc(registryFingerprint.kind), asc(registryFingerprint.value)),
      db.select().from(registryReach).where(inArray(registryReach.hostId, hostIds)).orderBy(desc(registryReach.lastConnectedAt), asc(registryReach.instance)),
    ])
    : [[], [], [], []]
  const authorities = hostIds.length ? await db.select().from(registryAuthority).where(inArray(registryAuthority.hostId, hostIds)).orderBy(asc(registryAuthority.authority)) : []
  const byId = new Map(rows.map((r) => [r.hostId, r]))
  const kindOf = (id: string): RecordKind => (byId.get(id)?.kind as RecordKind | undefined) ?? 'host'
  // Only fingerprints that fit the kind of the record: a cluster is never matched with a machine or an account, whatever an item says.
  const fingerprintsOfRecord = (id: string) => fingerprints.filter((f) => f.hostId === id && FINGERPRINT_RECORD_KIND[f.kind] === kindOf(id))
  return (id: string) => ({
    machine_name: byId.get(id)?.machineName ?? null,
    /** The name a person of the station gave the machine, to show instead of `machine_name`. */
    given_name: byId.get(id)?.givenName ?? null,
    /** `host`, `cluster` or `cloud_account`. For a cluster or an account `machine_name` is a label a person chose. */
    kind: kindOf(id),
    /** Who runs a cluster or an account (`aws`, `azure`, `gcp`); null for a machine and a cluster of one's own. */
    provider: byId.get(id)?.provider ?? null,
    /** For a cluster or an account: `confirmed`, or `not_confirmed` when no identity (the UID of a cluster, the id of an account) was read. Null for a machine. */
    identity: kindOf(id) === 'host' ? null : identityOf(kindOf(id), fingerprintsOfRecord(id)),
    /** The certificate authorities a cluster's API server was seen with (a hint of its identity, never the identity). */
    authorities: authorities.filter((a) => a.hostId === id).slice(0, 20).map((a) => a.authority),
    addresses: addresses.filter((a) => a.hostId === id).slice(0, 20).map((a) => a.address),
    fingerprints: fingerprintsOfRecord(id).slice(0, 20).map((f) => ({ kind: f.kind, algorithm: f.algorithm, value: f.value })),
    /** The cores of the organisation that connected to this host record's machine, the newest connection first. */
    reachable_from: reach.filter((r) => r.hostId === id).slice(0, REACH_MAX).map((r) => ({ instance: r.instance, host: r.coreHost, account: r.account, last_connected_at: iso(r.lastConnectedAt) })),
    registry: byId.get(id) ?? null,
  })
}

/** When and by whom a host was last seen: the latest of its last registry change, its last uploaded fact and its last agent's fact. */
async function lastSeen(db: Db, hostIds: string[]) {
  const regs = hostIds.length ? await db.select().from(registryHost).where(inArray(registryHost.hostId, hostIds)) : []
  const facts = hostIds.length
    ? await db
      .selectDistinctOn([kbFact.hostId], { hostId: kbFact.hostId, at: kbFact.collectedAt, deviceId: kbFact.deviceId, userId: kbFact.userId })
      .from(kbFact)
      .where(inArray(kbFact.hostId, hostIds))
      .orderBy(kbFact.hostId, desc(kbFact.collectedAt), desc(kbFact.itemId))
    : []
  const agentFacts = hostIds.length
    ? await db
      .selectDistinctOn([kbAgentFact.hostId], { hostId: kbAgentFact.hostId, at: kbAgentFact.recordedAt, deviceId: kbAgentFact.deviceId, userId: kbAgentFact.userId })
      .from(kbAgentFact)
      .where(inArray(kbAgentFact.hostId, hostIds))
      .orderBy(kbAgentFact.hostId, desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId))
    : []
  const out = new Map<string, { at: Date; userId: string; deviceId: string }>()
  for (const r of regs) out.set(r.hostId, { at: r.lastSeenAt, userId: r.lastSeenUserId, deviceId: r.lastSeenDeviceId })
  for (const f of [...facts, ...agentFacts]) {
    const known = out.get(f.hostId)
    if (!known || f.at > known.at) out.set(f.hostId, { at: f.at, userId: f.userId, deviceId: f.deviceId })
  }
  return out
}

export class BadRequest extends Error {}

/** A system that was deleted on the server, asked for by somebody who could read it (see `deletedSystemsKnownTo`). */
export class SystemDeleted extends Error {
  constructor(readonly systemId: string, readonly deletedAt: Date) {
    super('the system was deleted on the server')
  }
}

/** The body of a lookup, checked. */
export function parseLookup(body: unknown): { fingerprints: Array<{ kind: string; value: string }>; machineName: string | null; cluster: { address: string; authority: string } | null } {
  if (!isRecord(body) || body.v !== 1) throw new BadRequest('the body must be an object with "v": 1')
  // A cluster whose UID could not be read has no fingerprint: it is looked up by its address and its certificate authority together.
  let cluster: { address: string; authority: string } | null = null
  if (body.cluster !== undefined && body.cluster !== null) {
    const c = body.cluster
    const authority = isRecord(c) ? authorityOf(c.authority) : null
    if (!isRecord(c) || typeof c.address !== 'string' || c.address.length === 0 || c.address.length > 300 || authority === null) throw new BadRequest('"cluster" must be {"address": "host:port", "authority": "SHA256:…"}')
    cluster = { address: c.address, authority }
  }
  const list = cluster && body.fingerprints === undefined ? [] : body.fingerprints
  if (!Array.isArray(list) || (list.length === 0 && !cluster) || list.length > LOOKUP_MAX_FINGERPRINTS) throw new BadRequest(`"fingerprints" must list 1 to ${LOOKUP_MAX_FINGERPRINTS} fingerprints`)
  const fingerprints = list.map((f, i) => {
    if (!isRecord(f) || typeof f.kind !== 'string' || !FINGERPRINT_KINDS.includes(f.kind)) throw new BadRequest(`fingerprint ${i}: "kind" must be one of ${FINGERPRINT_KINDS.join(', ')}`)
    if (typeof f.value !== 'string' || f.value.length === 0 || f.value.length > 200) throw new BadRequest(`fingerprint ${i}: "value" must be a string of 1 to 200 characters`)
    return { kind: f.kind, value: f.value }
  })
  const name = body.machine_name
  if (name !== undefined && name !== null && (typeof name !== 'string' || name.length > 255)) throw new BadRequest('"machine_name" must be a string of at most 255 characters')
  return { fingerprints, machineName: typeof name === 'string' && name.length > 0 ? name : null, cluster }
}

/**
 * The order of the hosts of one system in a lookup: the most recently seen first, ties by host id. Without this the order
 * was the physical order of the placement rows, which differs between rows written at intake and rows a rebuild writes.
 */
export function byLastSeen<T extends { hostId: string }>(hosts: T[], seenAt: (hostId: string) => number): T[] {
  return [...hosts].sort((a, b) => seenAt(b.hostId) - seenAt(a.hostId) || (a.hostId < b.hostId ? -1 : a.hostId > b.hostId ? 1 : 0))
}

/** The cluster records at this address that were seen with this certificate authority (address and authority together; neither alone is evidence). A loopback address is none. */
async function clustersByAddressAndAuthority(db: Db, cluster: { address: string; authority: string }): Promise<string[]> {
  const host = cluster.address.startsWith('[') ? cluster.address.slice(1, cluster.address.indexOf(']')) : cluster.address.replace(/:\d+(\/.*)?$/, '').replace(/\/.*$/, '')
  if (host === 'localhost' || host === '::1' || /^127\./.test(host)) return []
  const rows = await db
    .select({ id: registryAddress.hostId })
    .from(registryAddress)
    .innerJoin(registryAuthority, and(eq(registryAuthority.hostId, registryAddress.hostId), eq(registryAuthority.authority, cluster.authority)))
    .innerJoin(registryHost, and(eq(registryHost.hostId, registryAddress.hostId), eq(registryHost.kind, 'cluster')))
    .where(eq(registryAddress.address, cluster.address))
    .orderBy(asc(registryAddress.hostId))
    .limit(100)
  return rows.map((r) => r.id)
}

/**
 * The systems that hold a record (a machine, a cluster or a cloud account) with one of the fingerprints (POST /api/sync/registry/lookup).
 * A fingerprint counts only for a record of the kind it belongs to (`k8s-cluster` for a cluster, `cloud-account` for an account, the
 * SSH and RDP kinds for a machine): a cluster is never matched with a machine or an account. A cluster whose UID is unknown is found by
 * `cluster` (address and certificate authority together). A name proves nothing for a cluster or an account (`same_machine_name` is null).
 */
export async function lookup(db: Db, request: ReturnType<typeof parseLookup>) {
  const found = request.fingerprints.length
    ? await db
      .select()
      .from(registryFingerprint)
      .where(or(...request.fingerprints.map((f) => and(eq(registryFingerprint.kind, f.kind), eq(registryFingerprint.value, f.value)))))
      // The key order: the `matched` list of a host and the rows kept by the limit must not depend on the physical row order.
      .orderBy(asc(registryFingerprint.hostId), asc(registryFingerprint.kind), asc(registryFingerprint.value))
      .limit(1000)
    : []
  const unconfirmed = request.cluster ? await clustersByAddressAndAuthority(db, request.cluster) : []
  const kinds = new Map(
    (found.length || unconfirmed.length
      ? await db.select({ id: registryHost.hostId, kind: registryHost.kind }).from(registryHost).where(inArray(registryHost.hostId, [...new Set([...found.map((m) => m.hostId), ...unconfirmed])]))
      : []).map((r) => [r.id, r.kind as RecordKind]),
  )
  const matches = found.filter((m) => FINGERPRINT_RECORD_KIND[m.kind] === (kinds.get(m.hostId) ?? 'host'))
  const hostIds = [...new Set([...matches.map((m) => m.hostId), ...unconfirmed])].sort()
  // A host record is listed under each system it is currently placed in.
  const placements = hostIds.length
    ? await db.select().from(registryPlacement).where(and(inArray(registryPlacement.hostId, hostIds), eq(registryPlacement.assigned, true)))
    : []
  const placedIds = [...new Set(placements.map((p) => p.hostId))]
  const hosts = placedIds.length ? await db.select().from(registryHost).where(inArray(registryHost.hostId, placedIds)) : []
  const byHost = new Map(hosts.map((h) => [h.hostId, h]))
  const systemIds = [...new Set(placements.map((p) => p.systemId))].filter((id) => id !== UNASSIGNED)
  if (systemIds.length === 0) return { v: 1, systems: [] }
  const [systems, collisions, seen] = await Promise.all([
    db.select().from(registrySystem).where(inArray(registrySystem.systemId, systemIds)),
    collisionsOf(db, systemIds),
    lastSeen(db, hosts.map((h) => h.hostId)),
  ])
  const who = await namesOf(db, [...seen.values()].map((s) => s.userId), [...seen.values()].map((s) => s.deviceId))
  const sys = new Map(systems.map((s) => [s.systemId, s]))
  const workspaceOf = await effectiveOf(db, systems.map((s) => s.workspaceId))
  const answer = systemIds.map((id) => {
    const s = sys.get(id)
    const seenAt = (hostId: string) => seen.get(hostId)?.at.getTime() ?? 0
    const mine = byLastSeen(placements.filter((p) => p.systemId === id).map((p) => byHost.get(p.hostId)).filter((h): h is typeof hosts[number] => !!h), seenAt)
    const latest = Math.max(...mine.map((h) => seenAt(h.hostId)))
    return {
      latest,
      system: {
        system_id: id,
        name: s?.name ?? null,
        prefix: s?.prefix ?? null,
        areas: s?.areas ?? [],
        // Where the system is shown: equal prefixes may stand side by side in different workspaces.
        workspace: workspaceOf(s?.workspaceId ?? null),
        collision: collided(collisions.get(id)),
        hosts: mine.slice(0, 50).map((h) => {
          const last = seen.get(h.hostId)
          const isHost = h.kind === 'host'
          return {
            host_id: h.hostId,
            /** `host`, `cluster` or `cloud_account`. */
            record_kind: h.kind,
            provider: h.provider,
            machine_name: h.machineName,
            same_machine_name: isHost && request.machineName && h.machineName ? request.machineName.toLowerCase() === h.machineName.toLowerCase() : null,
            matched: matches.filter((m) => m.hostId === h.hostId).map((m) => ({ kind: m.kind, value: m.value })),
            /** `fingerprint`, or `address_and_authority` for a cluster whose UID is not known: a candidate, not the same cluster. */
            matched_by: matches.some((m) => m.hostId === h.hostId) ? 'fingerprint' : 'address_and_authority',
            last_seen_at: iso(last?.at),
            last_seen_by: { user: who.user(last?.userId ?? null), device: who.device(last?.deviceId ?? null) },
          }
        }),
      },
    }
  })
  answer.sort((a, b) => b.latest - a.latest || a.system.system_id.localeCompare(b.system.system_id))
  return { v: 1, systems: answer.slice(0, LOOKUP_MAX_SYSTEMS).map((a) => a.system) }
}

/** The ids of the hosts of a system: those with a current placement in it. */
async function hostIdsOf(db: Db, systemId: string): Promise<string[]> {
  const rows = await db.select({ id: registryPlacement.hostId }).from(registryPlacement)
    .where(and(eq(registryPlacement.assigned, true), eq(registryPlacement.systemId, systemId))).orderBy(asc(registryPlacement.hostId)).limit(DESCRIBE_MAX_HOSTS)
  return rows.map((r) => r.id)
}

/**
 * The description of a system for a device (GET /api/sync/registry/systems/<id>): the registry entry with its hosts,
 * the current facts (not gone) of those hosts, one page at a time, and the system's notes and the notes of its hosts in
 * this system, also one page at a time (`notes_page`, `notes_limit`). A download is recorded in registry_download, whichever page it asks for,
 * except a `refresh=1` request, or one for a later page, from a device that has a record of this system already.
 */
export async function describe(db: Db, who: { userId: string; deviceId: string }, systemIdParam: string, query: Query) {
  const systemId = systemIdParam.toLowerCase()
  if (!SYSTEM_ID.test(systemId)) throw new BadRequest('the system identifier is not valid')
  const page = intParam(query.page, 1, 1_000_000, 'page') ?? 1
  const limit = intParam(query.limit, 1, DESCRIBE_MAX_FACTS_PAGE, 'limit') ?? DESCRIBE_MAX_FACTS_PAGE
  const notesPage = intParam(query.notes_page, 1, 1_000_000, 'notes_page') ?? 1
  const notesLimit = intParam(query.notes_limit, 1, DESCRIBE_MAX_NOTES, 'notes_limit') ?? DESCRIBE_MAX_NOTES
  const agentPage = intParam(query.agent_facts_page, 1, 1_000_000, 'agent_facts_page') ?? 1
  const agentLimit = intParam(query.agent_facts_limit, 1, DESCRIBE_MAX_AGENT_FACTS, 'agent_facts_limit') ?? DESCRIBE_MAX_AGENT_FACTS
  if (query.refresh !== undefined && query.refresh !== '1') throw new BadRequest('refresh must be 1 when given')
  const refresh = query.refresh === '1'
  const [reg] = await db.select().from(registrySystem).where(eq(registrySystem.systemId, systemId))
  const [kb] = reg ? [undefined] : await db.select().from(kbSystem).where(eq(kbSystem.systemId, systemId))
  if (systemId === UNASSIGNED || (!reg && !kb)) {
    const [gone] = systemId === UNASSIGNED ? [] : await deletedSystemsKnownTo(db, who.userId, [systemId])
    if (gone) throw new SystemDeleted(gone.systemId, gone.deletedAt)
    throw new NotFound('system not found')
  }
  const ids = await hostIdsOf(db, systemId)
  const [collisions, hostInfo] = await Promise.all([collisionsOf(db, [systemId]), hostsOf(db, ids)])
  const seen = await lastSeen(db, ids)
  // A cluster or an account is placed in several systems, each with its own part: this system sees only the facts of its scope.
  const scopes = await scopesIn(db, systemId)
  const [placed, marks, outside] = await Promise.all([placementsOf(db, ids, [systemId]), recordMarks(db, ids), outsideScope(db, scopes, systemId, kbFact.hostId, kbFact.key)])
  const outsideAgent = await outsideScope(db, scopes, systemId, kbAgentFact.hostId, kbAgentFact.key)
  // Nor the access entries that lead outside the scope (the route names a namespace or a resource of another system).
  const routes = await routesOutsideScope(db, scopes, systemId, who.userId)
  // The current fact of a (host, key) is the latest one stated by the user who reported the host first or by the one who reported
  // the system first: a fact an item of another user names the host with is theirs to read, not what the others' cores take
  // over in its place.
  const statedByOwner = statedBy(kbFact.userId, kbFact.hostId, systemId)
  const current = db
    .selectDistinctOn([kbFact.hostId, kbFact.key], getTableColumns(kbFact))
    .from(kbFact)
    .where(and(ids.length ? inArray(kbFact.hostId, ids) : sql`false`, outside ? not(outside) : undefined, routes ? not(routes.facts) : undefined, statedByOwner))
    .orderBy(kbFact.hostId, kbFact.key, desc(kbFact.collectedAt), desc(kbFact.itemId))
    .as('current_fact')
  const [facts, [factTotal]] = await Promise.all([
    db.select().from(current).where(isNull(current.goneAt)).orderBy(asc(current.hostId), asc(current.key)).limit(limit).offset((page - 1) * limit),
    db.select({ n: count() }).from(current).where(isNull(current.goneAt)),
  ])
  // The agents' current fact of each (host, key) as it holds in this system: a fact of this placement or of the host in every
  // system (the nil system id); of the two the later wins (the order of the manager's fact list). As with the collected facts, only
  // what the first reporter of the host or of the system stated is given: another user's statement about it is theirs to read.
  // The last statement of a place may be that the fact was taken back: it hides the older ones of that place only, and is given too,
  // one for each place, because a core that holds the fact learns of the retraction only from here.
  const lastAgent = db
    .selectDistinctOn([kbAgentFact.hostId, kbAgentFact.key, kbAgentFact.person, kbAgentFact.systemId], getTableColumns(kbAgentFact))
    .from(kbAgentFact)
    // A fact an agent recorded for this placement is not filtered; one of the record in every system is.
    .where(and(ids.length ? inArray(kbAgentFact.hostId, ids) : sql`false`, inArray(kbAgentFact.systemId, [systemId, UNASSIGNED]), statedBy(kbAgentFact.userId, kbAgentFact.hostId, systemId), outsideAgent ? not(and(eq(kbAgentFact.systemId, UNASSIGNED), outsideAgent)!) : undefined, routes ? not(routes.agentFacts) : undefined))
    .orderBy(kbAgentFact.hostId, kbAgentFact.key, kbAgentFact.person, kbAgentFact.systemId, desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId))
    .as('last_agent_fact')
  const retractedIn = sql<string>`case when ${lastAgent.retracted} then ${lastAgent.systemId} else '' end`
  const currentAgent = db
    .selectDistinctOn([lastAgent.hostId, lastAgent.key, lastAgent.person, lastAgent.retracted, retractedIn])
    .from(lastAgent)
    .orderBy(lastAgent.hostId, lastAgent.key, lastAgent.person, lastAgent.retracted, retractedIn, desc(lastAgent.recordedAt), desc(lastAgent.itemId))
    .as('current_agent_fact')
  const [agentFacts, [agentTotal]] = await Promise.all([
    db.select().from(currentAgent).orderBy(asc(currentAgent.hostId), asc(currentAgent.key), asc(currentAgent.person), asc(currentAgent.retracted), asc(currentAgent.systemId)).limit(agentLimit).offset((agentPage - 1) * agentLimit),
    db.select({ n: count() }).from(currentAgent),
  ])
  // The notes of this system's document and the notes the hosts have in this system; never notes of another system.
  const documents = [`system:${systemId}`, ...ids.map((id) => `host:${id}`)]
  const notesWhere = and(inArray(kbNote.documentId, documents), eq(kbNote.systemId, systemId))
  const [notes, [notesTotal]] = await Promise.all([
    db.select().from(kbNote).where(notesWhere).orderBy(asc(kbNote.createdAt), asc(kbNote.itemId), asc(kbNote.noteId)).limit(notesLimit).offset((notesPage - 1) * notesLimit),
    db.select({ n: count() }).from(kbNote).where(notesWhere),
  ])
  const names = await namesOf(db, [], [...facts, ...agentFacts, ...notes].map((f) => f.deviceId))
  // A refresh (the periodic repeat of a download the device made before) is not recorded again: the list is of who took
  // a system's knowledge, and a core refreshes every few minutes. One from a device that never downloaded the system is a download,
  // whichever page it asks for, so reading from page 2 on does not keep a download out of the list.
  const [before] =
    refresh || page > 1
      ? await db.select({ id: registryDownload.id }).from(registryDownload).where(and(eq(registryDownload.deviceId, who.deviceId), eq(registryDownload.userId, who.userId), eq(registryDownload.systemId, systemId))).limit(1)
      : []
  if (!before) await db.insert(registryDownload).values({ userId: who.userId, deviceId: who.deviceId, systemId })
  return {
    v: 1,
    system: {
      system_id: systemId,
      name: reg?.name ?? null,
      prefix: reg?.prefix ?? null,
      areas: reg?.areas ?? [],
      workspace: (await effectiveOf(db, [reg?.workspaceId ?? null]))(reg?.workspaceId ?? null),
      collision: collided(collisions.get(systemId)),
      first_seen_at: iso(reg?.firstSeenAt ?? kb?.firstSeenAt),
      last_seen_at: iso(reg?.lastSeenAt ?? kb?.lastSeenAt),
    },
    hosts: ids.map((id) => {
      const h = hostInfo(id)
      const mine = placed.get(id)?.[0]
      return {
        host_id: id, machine_name: h.machine_name, given_name: h.given_name, addresses: h.addresses, fingerprints: h.fingerprints, last_seen_at: iso(seen.get(id)?.at), reachable_from: h.reachable_from,
        // A machine has none of these (a null scope, no mark); a cluster or an account has what this placement says.
        kind: h.kind, provider: h.provider, identity: h.identity, authorities: h.authorities,
        scope: h.kind === 'host' ? null : (mine?.scope ?? { namespaces: [], regions: [], tags: {}, resource_groups: [] }),
        production: h.kind === 'host' ? null : { record: marks.get(id) ?? null, placement: mine?.mark ?? null, confirmed: isProduction(marks.get(id) ?? null, mine?.mark) },
      }
    }),
    facts: {
      items: facts.map((f) => ({
        fact_id: f.factId, host_id: f.hostId, key: f.key, value: valueInScope(f.key, isRecord(f.value) ? (f.value.v ?? null) : null, scopes.get(f.hostId)), collector: f.collector, command: f.command,
        collected_at: iso(f.collectedAt), confidence: f.confidence, supersedes: f.supersedes, device: names.device(f.deviceId),
        // Whether the account that uploaded it is the caller's own: from the signed-in user, never from anything a client sent.
        own: f.userId === who.userId,
      })),
      page,
      limit,
      total: factTotal?.n ?? 0,
    },
    agent_facts: agentFacts.map((f) => ({
      fact_id: f.factId, host_id: f.hostId, system_id: f.systemId === UNASSIGNED ? null : f.systemId, key: f.key, value: valueInScope(f.key, isRecord(f.value) ? (f.value.v ?? null) : null, scopes.get(f.hostId)),
      subject: f.subject, channel: f.channel, session: f.session, author: f.author, recorded_at: iso(f.recordedAt), device: names.device(f.deviceId), own: f.userId === who.userId,
      // Why a fact was taken back may quote what the reader does not see of the host, so it is not given.
      retracted: f.retracted, basis: f.retracted ? null : f.basis,
    })),
    agent_facts_page: agentPage,
    agent_facts_limit: agentLimit,
    agent_facts_total: agentTotal?.n ?? 0,
    // The ways into these hosts that the caller deleted on any device: only their own, a deletion says nothing to other people's cores.
    access_deletions: page === 1 ? await accessDeletionsOf(db, who.userId, ids, DESCRIBE_MAX_ACCESS_DELETIONS) : [],
    notes: notes.map((n) => ({
      note_id: n.noteId, document_id: n.documentId, kind: n.kind, text: n.text, basis: n.basis, author: n.author, created_at: iso(n.createdAt),
      refs: Array.isArray(n.refs) ? n.refs : [], revision: n.revision, edited_at: iso(n.editedAt), deleted_at: iso(n.deletedAt),
      // Any user may add a note to a system they attached: the device tells whose it is.
      device: names.device(n.deviceId),
      // The account that uploaded it, from the token of its device. A core lets the copy of a note that a merge of two host records
      // made take the note's place only when both came from one account: the copy's identifier can be computed by anybody.
      account: n.userId, own: n.userId === who.userId,
    })),
    notes_page: notesPage,
    notes_limit: notesLimit,
    notes_total: notesTotal?.n ?? 0,
  }
}

function intParam(value: unknown, min: number, max: number, name: string): number | undefined {
  if (value === undefined || value === '') return undefined
  const n = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : Number.NaN
  if (!Number.isSafeInteger(n) || n < min || n > max) throw new BadRequest(`${name} must be an integer from ${min} to ${max}`)
  return n
}

// ---- manager views ----

const REGISTRY_SORTS = ['last_seen_at', 'first_seen_at', 'name', 'prefix'] as const

/**
 * GET /api/manager/knowledge/registry: the registry of systems with names, prefixes, areas, who created them, their
 * hosts (machine name, addresses, fingerprints) and the collisions with both identifiers.
 */
export async function listRegistry(scope: Scope, query: Query) {
  known(query, ['q', 'collisions', 'workspace'])
  const p = listParams(query, REGISTRY_SORTS, 'last_seen_at')
  const q = text(query, 'q')
  const workspaceScope = await workspaceParam(scope.db, query)
  const onlyCollisions = query.collisions === undefined ? false : query.collisions === '1' ? true : query.collisions === '0' ? false : (() => { throw new ParamError('collisions must be 1 or 0') })()
  const where = and(registryVisible(scope), workspaceScope ? systemIn(workspaceScope, registrySystem.systemId) : undefined, q ? or(ilike(registrySystem.name, contains(q)), ilike(registrySystem.prefix, contains(q)), ilike(registrySystem.systemId, contains(q))) : undefined)
  const column = { last_seen_at: registrySystem.lastSeenAt, first_seen_at: registrySystem.firstSeenAt, name: registrySystem.name, prefix: registrySystem.prefix }[p.sort]
  const direction = p.order === 'asc' ? asc : desc
  let rows: Array<typeof registrySystem.$inferSelect>
  let total: number
  if (onlyCollisions) {
    // Collisions are computed, not stored: the candidates are filtered here (the registry of one organisation is small).
    const all = await scope.db.select().from(registrySystem).where(where).orderBy(direction(column), asc(registrySystem.systemId)).limit(5000)
    const c = await collisionsOf(scope.db, all.map((r) => r.systemId))
    const hit = all.filter((r) => collided(c.get(r.systemId)))
    rows = hit.slice(p.offset, p.offset + p.limit)
    total = hit.length
  } else {
    ;[rows, total] = await Promise.all([
      scope.db.select().from(registrySystem).where(where).orderBy(direction(column), asc(registrySystem.systemId)).limit(p.limit).offset(p.offset),
      scope.db.select({ n: count() }).from(registrySystem).where(where).then((r) => r[0]?.n ?? 0),
    ])
  }
  const ids = rows.map((r) => r.systemId)
  const [collisions, placed] = await Promise.all([
    collisionsOf(scope.db, ids, { shared: true }),
    ids.length
      ? scope.db.select({ systemId: registryPlacement.systemId, host: registryHost }).from(registryPlacement).innerJoin(registryHost, eq(registryHost.hostId, registryPlacement.hostId))
        .where(and(eq(registryPlacement.assigned, true), inArray(registryPlacement.systemId, ids))).orderBy(asc(registryHost.hostId), asc(registryPlacement.systemId)).limit(5000)
      : Promise.resolve([]),
  ])
  const hostIds = [...new Set(placed.map((r) => r.host.hostId))]
  const [info, clones, placements, marks] = await Promise.all([hostsOf(scope.db, hostIds), duplicateOf(scope, hostIds), placementsOf(scope.db, hostIds), recordMarks(scope.db, hostIds)])
  const found = [...collisions.values()]
  const places = await placesOf(scope, hostIds, found.flatMap((c) => c.shared), found.flatMap((c) => c.prefix))
  const who = await namesOf(scope.db, rows.map((r) => r.createdUserId), rows.map((r) => r.createdDeviceId))
  const workspaceOf = await effectiveOf(scope.db, rows.map((r) => r.workspaceId))
  const namesakes = await namesakesOf(scope, ids)
  // Whether the caller can open the knowledge page of the system: it has a record in the knowledge base that they may read
  // (the same rule as GET /api/manager/knowledge/systems/<id>: an operator reads the systems they uploaded knowledge about).
  const withKnowledge = ids.length
    ? new Set((await scope.db.select({ id: kbSystem.systemId }).from(kbSystem)
      .where(and(inArray(kbSystem.systemId, ids), scope.all ? undefined : inArray(kbSystem.systemId, readableSystemIds(scope.userId))))).map((r) => r.id))
    : new Set<string>()
  return pageOf(
    rows.map((r) => {
      const c = collisions.get(r.systemId) ?? { hosts: [], prefix: [], shared: [] }
      return {
        system_id: r.systemId,
        name: r.name,
        prefix: r.prefix,
        areas: r.areas,
        // The workspace the system is shown in (an identifier of GET /api/manager/knowledge/workspaces), or null.
        workspace: workspaceOf(r.workspaceId),
        // Whether another system the caller may read has this name (see `namesakesOf`).
        namesake: namesakes(r.systemId).namesake,
        adopted: r.adopted,
        knowledge: withKnowledge.has(r.systemId),
        created: { by: r.createdBy, user: who.user(r.createdUserId), device: who.device(r.createdDeviceId), at: r.createdRank < 9 ? iso(r.createdAt) : null },
        first_seen_at: iso(r.firstSeenAt),
        last_seen_at: iso(r.lastSeenAt),
        hosts: placed.filter((x) => x.systemId === r.systemId).map(({ host: h }) => {
          const x = info(h.hostId)
          const here = placements.get(h.hostId)?.find((q) => q.systemId === r.systemId)
          const { system_ids, hidden_systems } = places.of(h.hostId, c.shared)
          return {
            host_id: h.hostId, machine_name: x.machine_name, given_name: x.given_name, addresses: x.addresses, fingerprints: x.fingerprints, reachable_from: x.reachable_from, last_seen_at: iso(h.lastSeenAt), system_ids, hidden_systems,
            duplicate_of: clones(h.hostId),
            // A cluster or an account (`host` for a machine): its part of this system and the mark "production".
            kind: x.kind, provider: x.provider, identity: x.identity, authorities: x.authorities,
            scope: x.kind === 'host' ? null : (here?.scope ?? { namespaces: [], regions: [], tags: {}, resource_groups: [] }),
            production: x.kind === 'host' ? null : { record: marks.get(h.hostId) ?? null, placement: here?.mark ?? null, confirmed: isProduction(marks.get(h.hostId) ?? null, here?.mark) },
          }
        }),
        // `hosts` stays in the answer, always empty, for the pages that read it until package 1tm.5.
        collision: collided(c) ? { hosts: [], prefix: c.prefix.filter(places.mayRead), hidden: c.prefix.filter((id) => !places.mayRead(id)).length } : null,
        shared: c.shared.filter((x) => places.mayRead(x.other_system_id)),
      }
    }),
    total,
    p,
  )
}

/** GET /api/manager/knowledge/downloads: who downloaded which system's description, from which device, when. */
export async function listDownloads(scope: Scope, query: Query) {
  known(query, ['system', 'device'])
  const p = listParams(query, ['at'] as const, 'at')
  const system = text(query, 'system')
  const device = text(query, 'device')
  const where = and(
    scope.all ? undefined : eq(registryDownload.userId, scope.userId),
    system ? eq(registryDownload.systemId, system) : undefined,
    device ? eq(registryDownload.deviceId, device) : undefined,
  )
  const direction = p.order === 'asc' ? asc : desc
  const [rows, total] = await Promise.all([
    scope.db.select().from(registryDownload).where(where).orderBy(direction(registryDownload.at), direction(registryDownload.id)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: count() }).from(registryDownload).where(where).then((r) => r[0]?.n ?? 0),
  ])
  const who = await namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId))
  const names = await registryOf(scope.db, [...new Set(rows.map((r) => r.systemId))])
  const marks = await namesakesOf(scope, rows.map((r) => r.systemId))
  return pageOf(
    rows.map((r) => ({ at: iso(r.at), user: who.user(r.userId), device: who.device(r.deviceId), system_id: r.systemId, system_name: names(r.systemId).name, system_namesake: marks(r.systemId).namesake, system_workspace: marks(r.systemId).workspace })),
    total,
    p,
  )
}

export { NotFound }
