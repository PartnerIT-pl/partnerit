// Folds the `registry` stream (the application's registry of hosts and systems, crates/feed/src/registry.rs) into
// registry_system, registry_host, registry_fingerprint, registry_address and registry_reach.
//
// The tables are shared between devices, so no write depends on the order in which devices' batches arrive: every
// column is chosen by comparing (rank, time, item id) tuples in SQL, or is a set (insert ignoring a repeat), or a
// LEAST / GREATEST. The item id breaks ties, and it is the same at intake and in the rebuild (the rebuild replays
// `sync_item` by id), so both give the same rows.
//
// A deleted system (`system_deleted`, one item after the `host_unassigned` items of its hosts) is a tombstone row
// (registry_system_deleted: the earliest (time, item) of the deletion wins). While the tombstone exists, `purgeSystems`
// (called by applyItems after every fold that mentions the system) removes what every model holds of the system and
// empties the stored items about it, so a stale re-upload from a core that still has the system is stored (the stream
// has no gaps) and ignored, and the rebuild gives the same rows as the intake. The identifier is a UUID: a new system
// with the deleted one's prefix is another system.
//
// Who may delete for everybody. A deletion takes the records of every user away only when its sender created the system
// (or the host record) or has the role manager or admin. From anyone else it takes away only what that user's devices sent
// (their facts, notes, document versions, Beads copies and the knowledge they uploaded), and the item is stored and
// answered like any other, so a window's queue does not stall on it. The creator is the user of the earliest stored item
// that creates the record (the order of storing, not a time the client wrote), and a role is read when the models are folded.
// A deletion that is accepted for everybody stays so (the table deletion_accepted, which a rebuild does not empty): a later
// change of role, or the removal of the account of its sender, does not make it a stranger's deletion. A stranger's deletion
// changes no placement either: the `host_unassigned` items its sender wrote with it are set aside (`restorePlacements`), so the
// system keeps its hosts and the host record its systems for everybody else.
//
// A deleted host record (`host_deleted`, after its `host_unassigned` items) is a tombstone row too (registry_host_deleted)
// and `purgeHosts` removes what the models hold of the record. The rule for stations that were offline (the same as in
// crates/systems/src/person.rs): the deletion of an identifier wins over every other item about it, earlier or later by
// the clock and in any order of arrival; another station's record of the same machine has another identifier and stays.
// A record that was merged into the deleted one goes with it: a merge says the two are one machine, the core moved what the
// absorbed record knew onto the kept one and removed it (crates/kb/src/merge.rs), and the person who deletes the machine
// means all of it. The server knows the merge from the audit record `kb_host_merged` of the core (`mergesOf`).
//
// Workspaces (docs/design/workspaces.md, kept private): `workspace_created`, `workspace_renamed`, `workspace_moved` and
// `workspace_deleted` fold into registry_workspace and registry_workspace_deleted, `system_workspace_set` and
// `host_workspace_set` into the workspace columns of registry_system and registry_host. Every field keeps the value with the
// greatest (time, item), a creation sets the name and the parent, a tombstone is the earliest deletion, so no order of arrival
// matters. Nothing is deleted when a workspace is: the tree is resolved at reading (server/lib/workspaces.ts).
//
// Nothing is merged: two systems with one prefix stay two rows, and a host may have a placement in several systems
// (registry_placement: one row per host and system, the latest (time, item id) of the pair wins). The read side reports
// a prefix used twice as a collision, and one machine placed in several systems as information (server/lib/registry.ts).
import { and, eq, inArray, isNotNull, isNull, or, sql, type SQL } from 'drizzle-orm'
import {
  beadsDatabase, beadsIssue, deletionAccepted, kbAccessDeleted, kbAgentFact, kbDocumentVersion, kbFact, kbFactGone, kbHost, kbNote, kbSystem, kbSystemUser, recordOwner, registryAddress, registryAuthority, registryFingerprint, registryHost, registryHostDeleted,
  registryLaunchWorkspace, registryPlacement, registryProduction, registryReach, registryScope,
  registrySystem, registryDownload, registrySystemDeleted, registryWorkspace, registryWorkspaceDeleted, syncItem, user,
} from '../../db/schema'
import type { Conn } from './apply'
import { areasOf, clip, isRecord, payloadOf, when, whenBy, type ModelItem } from './util'
import { MAX_WORKSPACE_CHAIN, MAX_WORKSPACE_ROWS, MAX_WORKSPACES_PER_USER } from '../constants'
import { checkLabel, LabelError } from '../device-labels'
import { findSecret } from '../secret-check'

export const EPOCH = new Date(0)
/** Creation ranks: the earlier the better. */
const CREATED = 0
const ADOPTED = 1
const UNKNOWN = 9
/** Name ranks: the higher the better (a name from an adoption is a copy of the server's, used only without another). */
const NAME_NONE = 0
const NAME_ADOPTED = 1
const NAME_OWN = 2

/** The fingerprints of a payload, checked: a known kind and a bounded value. */
export function fingerprintsOf(value: unknown): Array<{ kind: string; value: string; algorithm: string | null }> {
  if (!Array.isArray(value)) return []
  const out: Array<{ kind: string; value: string; algorithm: string | null }> = []
  for (const f of value.slice(0, 64)) {
    if (!isRecord(f)) continue
    const kind = clip(f.kind, 32)
    const v = typeof f.value === 'string' && f.value.length > 0 && f.value.length <= 200 ? f.value : null
    if (kind && v && FINGERPRINT_KINDS.includes(kind)) out.push({ kind, value: v, algorithm: clip(f.algorithm, 32) })
  }
  return out
}

export const FINGERPRINT_KINDS = ['ssh-host-key', 'rdp-certificate', 'k8s-cluster', 'cloud-account']

/** What a record is: a machine, a Kubernetes cluster or an account of a cloud provider. */
export const RECORD_KINDS = ['host', 'cluster', 'cloud_account'] as const
export type RecordKind = (typeof RECORD_KINDS)[number]
export const PROVIDERS = ['aws', 'azure', 'gcp'] as const

/**
 * The kind of record that has a fingerprint of each kind. A fingerprint of another kind on a record says nothing about it:
 * a cluster is never matched with a machine or an account, whatever an item claims (the readers use only fingerprints that fit).
 */
export const FINGERPRINT_RECORD_KIND: Record<string, RecordKind> = {
  'ssh-host-key': 'host', 'rdp-certificate': 'host', 'k8s-cluster': 'cluster', 'cloud-account': 'cloud_account',
}

/** The id the registry uses for "the whole record" in the production marks, and for "no system" elsewhere. */
export const RECORD_LEVEL = '00000000-0000-0000-0000-000000000000'

/** The scope of a placement as stored: sorted, without repeats, as many namespaces, regions and tags as it names (the application sets no number). */
export interface ScopeValue {
  namespaces: string[]
  regions: string[]
  tags: Record<string, string>
  /** Of an Azure subscription; a resource belongs to the part when it is in any of them and has every tag. */
  resource_groups: string[]
}

const WORD = (max: number) => new RegExp(`^[a-z0-9]([a-z0-9-]{0,${max - 2}}[a-z0-9])?$`)
const NAMESPACE = WORD(63)
const REGION = WORD(40)
/** An Azure resource group: 1 to 90 letters and digits of any script and `_ - . ( )`, not ending in a period. */
const RESOURCE_GROUP = /^[\p{L}\p{N}_().-]{1,90}$/u
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/

/**
 * The named fields of a scope, each value checked and cut: a value that is not of the shape (or looks like a secret) is left out, the
 * lists are not cut: the size of the item that carries them is the only bound. Never throws, and takes nothing but `namespaces`, `regions`, `tags` and `resource_groups`.
 */
export function scopeOf(value: unknown): ScopeValue {
  const out: ScopeValue = { namespaces: [], regions: [], tags: {}, resource_groups: [] }
  if (!isRecord(value)) return out
  const words = (list: unknown, shape: RegExp) => {
    if (!Array.isArray(list)) return []
    const kept = new Set<string>()
    for (const w of list) if (typeof w === 'string' && shape.test(w) && findSecret(w) === null) kept.add(w)
    return [...kept].sort()
  }
  out.namespaces = words(value.namespaces, NAMESPACE)
  out.regions = words(value.regions, REGION)
  if (Array.isArray(value.resource_groups)) {
    // Azure compares the names without regard to case: the first spelling stays.
    const seen = new Set<string>()
    const kept: string[] = []
    for (const g of value.resource_groups) {
      if (typeof g !== 'string') continue
      const name = g.trim()
      if (!RESOURCE_GROUP.test(name) || name.endsWith('.') || findSecret(name) !== null || seen.has(name.toLowerCase())) continue
      seen.add(name.toLowerCase())
      kept.push(name)
    }
    out.resource_groups = kept.sort()
  }
  if (isRecord(value.tags)) {
    for (const [k, v] of Object.entries(value.tags).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const key = k.trim()
      if (typeof v !== 'string' || key.length === 0 || key.length > 128 || v.length > 256 || CONTROL.test(key) || CONTROL.test(v)) continue
      if (findSecret(key) !== null || findSecret(v) !== null || findSecret(`${key}=${v}`) !== null) continue
      out.tags[key] = v.trim()
    }
  }
  return out
}

/** The scope is the whole record when it names nothing. */
export const isWholeRecord = (s: ScopeValue): boolean => s.namespaces.length === 0 && s.regions.length === 0 && s.resource_groups.length === 0 && Object.keys(s.tags).length === 0

/** A certificate authority fingerprint as the application writes it (`SHA256:<printed digest>`), or null. */
export function authorityOf(value: unknown): string | null {
  return typeof value === 'string' && value.length > 7 && value.length <= 200 && value.startsWith('SHA256:') && /^[\x21-\x7e]+$/.test(value) ? value : null
}

const t = registrySystem
const h = registryHost

/** `excluded` wins when its tuple is greater than the stored one. */
export const greater = (cols: string[], stored: unknown[]) => sql`(${sql.raw(cols.map((c) => `excluded."${c}"`).join(', '))}) > (${sql.join(stored.map((s) => sql`${s}`), sql`, `)})`
const smaller = (cols: string[], stored: unknown[]) => sql`(${sql.raw(cols.map((c) => `excluded."${c}"`).join(', '))}) < (${sql.join(stored.map((s) => sql`${s}`), sql`, `)})`
export const pick = (cond: ReturnType<typeof sql>, column: string, stored: unknown) => sql`case when ${cond} then excluded."${sql.raw(column)}" else ${stored} end`

/** `excluded` carries a later set value than the stored one (or the first). */
const laterSet = (column: 'prefix' | 'area' | 'given_name', at: unknown, item: unknown) => {
  const [a, i] = [sql.raw(`excluded."${column}_at"`), sql.raw(`excluded."${column}_item"`)]
  return sql`${i} is not null and (${item} is null or (${a}, ${i}) > (${at}, ${item}))`
}

/** `excluded` carries a later workspace than the stored one (or the first): it names the item, which an item that is not about the workspace never does. */
const workspaceSet = (stored: { at: unknown; item: unknown }) =>
  sql`excluded."workspace_item" is not null and (${stored.item} is null or (excluded."workspace_at", excluded."workspace_item") > (${stored.at}, ${stored.item}))`

async function upsertSystem(conn: Conn, row: typeof registrySystem.$inferInsert): Promise<void> {
  const nameWins = greater(['name_rank', 'name_at', 'name_item'], [t.nameRank, t.nameAt, t.nameItem])
  const createdWins = smaller(['created_rank', 'created_at', 'created_item'], [t.createdRank, t.createdAt, t.createdItem])
  const prefixSet = laterSet('prefix', t.prefixAt, t.prefixItem)
  const areaSet = laterSet('area', t.areaAt, t.areaItem)
  const workspaceWins = workspaceSet({ at: t.workspaceAt, item: t.workspaceItem })
  await conn
    .insert(registrySystem)
    .values(row)
    .onConflictDoUpdate({
      target: t.systemId,
      set: {
        name: pick(nameWins, 'name', t.name),
        nameRank: pick(nameWins, 'name_rank', t.nameRank),
        nameAt: pick(nameWins, 'name_at', t.nameAt),
        nameItem: pick(nameWins, 'name_item', t.nameItem),
        // A value a person set later stands over the creation's, whichever arrives first.
        prefix: sql`case when ${prefixSet} or (${t.prefixItem} is null and ${createdWins}) then excluded."prefix" else ${t.prefix} end`,
        prefixAt: pick(prefixSet, 'prefix_at', t.prefixAt),
        prefixItem: pick(prefixSet, 'prefix_item', t.prefixItem),
        areas: sql`case when ${areaSet} or (${t.areaItem} is null and ${createdWins}) then excluded."areas" else ${t.areas} end`,
        areaAt: pick(areaSet, 'area_at', t.areaAt),
        areaItem: pick(areaSet, 'area_item', t.areaItem),
        workspaceId: pick(workspaceWins, 'workspace_id', t.workspaceId),
        workspaceAt: pick(workspaceWins, 'workspace_at', t.workspaceAt),
        workspaceItem: pick(workspaceWins, 'workspace_item', t.workspaceItem),
        createdBy: pick(createdWins, 'created_by', t.createdBy),
        createdUserId: pick(createdWins, 'created_user_id', t.createdUserId),
        createdDeviceId: pick(createdWins, 'created_device_id', t.createdDeviceId),
        adopted: pick(createdWins, 'adopted', t.adopted),
        createdRank: pick(createdWins, 'created_rank', t.createdRank),
        createdAt: pick(createdWins, 'created_at', t.createdAt),
        createdItem: pick(createdWins, 'created_item', t.createdItem),
        firstSeenAt: sql`least(${t.firstSeenAt}, excluded.first_seen_at)`,
        lastSeenAt: sql`greatest(${t.lastSeenAt}, excluded.last_seen_at)`,
      },
    })
}

async function upsertHost(conn: Conn, row: typeof registryHost.$inferInsert): Promise<void> {
  const nameWins = greater(['name_at', 'name_item'], [h.nameAt, h.nameItem])
  const seenWins = greater(['last_seen_at', 'last_seen_item'], [h.lastSeenAt, h.lastSeenItem])
  const givenWins = laterSet('given_name', h.givenNameAt, h.givenNameItem)
  const workspaceWins = workspaceSet({ at: h.workspaceAt, item: h.workspaceItem })
  const kindWins = sql`excluded."kind_item" is not null and (${h.kindItem} is null or (excluded."kind_at", excluded."kind_item") < (${h.kindAt}, ${h.kindItem}))`
  await conn
    .insert(registryHost)
    .values(row)
    .onConflictDoUpdate({
      target: h.hostId,
      set: {
        machineName: pick(nameWins, 'machine_name', h.machineName),
        nameAt: pick(nameWins, 'name_at', h.nameAt),
        nameItem: pick(nameWins, 'name_item', h.nameItem),
        givenName: pick(givenWins, 'given_name', h.givenName),
        givenNameAt: pick(givenWins, 'given_name_at', h.givenNameAt),
        givenNameItem: pick(givenWins, 'given_name_item', h.givenNameItem),
        firstSeenAt: sql`least(${h.firstSeenAt}, excluded.first_seen_at)`,
        lastSeenUserId: pick(seenWins, 'last_seen_user_id', h.lastSeenUserId),
        lastSeenDeviceId: pick(seenWins, 'last_seen_device_id', h.lastSeenDeviceId),
        lastSeenItem: pick(seenWins, 'last_seen_item', h.lastSeenItem),
        lastSeenAt: pick(seenWins, 'last_seen_at', h.lastSeenAt),
        // The kind and the provider come from the earliest `host_created` (the one that has an item); a record seen only
        // through other items is a host until it arrives, and the arrival replaces that whichever came first.
        kind: pick(kindWins, 'kind', h.kind),
        provider: pick(kindWins, 'provider', h.provider),
        kindAt: pick(kindWins, 'kind_at', h.kindAt),
        kindItem: pick(kindWins, 'kind_item', h.kindItem),
        workspaceId: pick(workspaceWins, 'workspace_id', h.workspaceId),
        workspaceAt: pick(workspaceWins, 'workspace_at', h.workspaceAt),
        workspaceItem: pick(workspaceWins, 'workspace_item', h.workspaceItem),
      },
    })
}

/** What a workspace item sets. A field that is not set has the time `EPOCH` and the item 0, so that every real value beats it. */
type WorkspaceWrite = Partial<Pick<typeof registryWorkspace.$inferInsert, 'name' | 'nameAt' | 'nameItem' | 'parentId' | 'parentAt' | 'parentItem' | 'createdBy' | 'createdUserId' | 'createdDeviceId' | 'createdAt' | 'createdItem'>>

/**
 * Whether a table of workspaces still has room for the identifier, for the user of `item`: a known one always has, a new one
 * while the live workspaces (those without a tombstone) are fewer than `MAX_WORKSPACE_ROWS` in all and than
 * `MAX_WORKSPACES_PER_USER` of the user's own, and a tombstone of a workspace nobody stored while the tombstones of that kind
 * are fewer than the same two. So deleting workspaces frees room, and one user cannot use up the room of the others. The
 * later arrivals are not stored (the items stay), and that is logged by the item's number.
 */
async function roomFor(conn: Conn, table: typeof registryWorkspace | typeof registryWorkspaceDeleted, workspaceId: string, item: { id: number; userId: string }): Promise<boolean> {
  const column = table === registryWorkspace ? registryWorkspace.workspaceId : registryWorkspaceDeleted.workspaceId
  const [known] = await conn.select({ id: column }).from(table).where(eq(column, workspaceId)).limit(1)
  if (known) return true
  // A tombstone of a workspace that is stored is not a new thing (its row is counted); one of a workspace nobody stored is.
  if (table === registryWorkspaceDeleted) {
    const [stored] = await conn.select({ id: registryWorkspace.workspaceId }).from(registryWorkspace).where(eq(registryWorkspace.workspaceId, workspaceId)).limit(1)
    if (stored) return true
  }
  const live = table === registryWorkspace
    ? sql`select count(*)::int as total, count(*) filter (where owner_user_id = ${item.userId})::int as mine from registry_workspace w where not exists (select 1 from registry_workspace_deleted d where d.workspace_id = w.workspace_id)`
    : sql`select count(*)::int as total, count(*) filter (where d.deleted_user_id = ${item.userId})::int as mine from registry_workspace_deleted d where not exists (select 1 from registry_workspace w where w.workspace_id = d.workspace_id)`
  const result = await conn.execute(live)
  const row = (result as unknown as { rows: Array<{ total: number; mine: number }> }).rows[0]
  const fits = (row?.total ?? 0) < MAX_WORKSPACE_ROWS && (row?.mine ?? 0) < MAX_WORKSPACES_PER_USER
  if (!fits) console.warn(`read models: item ${item.id} (a workspace) is not stored: the limit of workspaces is reached for its user or for the organisation`)
  return fits
}

/**
 * Whether a workspace may be put under `parentId`: the chain of distinct workspaces above it, as far as the stored parents go,
 * is shorter than `MAX_WORKSPACE_CHAIN`. A chain that comes round to a workspace it already passed ends there (two moves made
 * at the same time on two cores can close a cycle; the reading leaves the later edge out), so a cycle neither stops a
 * workspace from keeping its parent nor makes the query run on.
 */
async function parentFits(conn: Conn, parentId: string | null | undefined): Promise<boolean> {
  if (!parentId) return true
  const result = await conn.execute(sql`
    with recursive up(id, depth, path) as (
      select ${parentId}::text, 1, array[${parentId}::text]
      union all
      select w.parent_id, up.depth + 1, up.path || w.parent_id from up join registry_workspace w on w.workspace_id = up.id
      where w.parent_id is not null and w.parent_id <> all(up.path) and up.depth < ${MAX_WORKSPACE_CHAIN}
    ) select max(depth)::int as depth from up`)
  const depth = Number((result as unknown as { rows: Array<{ depth: number }> }).rows[0]?.depth ?? 1)
  return depth < MAX_WORKSPACE_CHAIN
}

async function upsertWorkspace(conn: Conn, item: ModelItem, workspaceId: string, write: WorkspaceWrite): Promise<void> {
  if (!(await roomFor(conn, registryWorkspace, workspaceId, item))) return
  // A parent that would make the chain too long is not stored: the workspace is then at the top, as a move to the top says.
  if (write.parentId && !(await parentFits(conn, write.parentId))) write = { ...write, parentId: null }
  const w = registryWorkspace
  const nameWins = greater(['name_at', 'name_item'], [w.nameAt, w.nameItem])
  const parentWins = greater(['parent_at', 'parent_item'], [w.parentAt, w.parentItem])
  // The creator is the earliest creation; a row without one (a rename or a move came first) takes the first that arrives.
  // The owner is the user of the earliest item (the smallest id) that touched the row, whichever came first.
  const ownerWins = sql`${w.ownerItem} is null or excluded."owner_item" < ${w.ownerItem}`
  const createdWins = sql`excluded."created_item" is not null and (${w.createdItem} is null or (excluded."created_at", excluded."created_item") < (${w.createdAt}, ${w.createdItem}))`
  await conn
    .insert(registryWorkspace)
    .values({ workspaceId, name: null, nameAt: EPOCH, nameItem: 0, parentId: null, parentAt: EPOCH, parentItem: 0, ownerUserId: item.userId, ownerItem: item.id, ...write })
    .onConflictDoUpdate({
      target: w.workspaceId,
      set: {
        name: pick(nameWins, 'name', w.name),
        nameAt: pick(nameWins, 'name_at', w.nameAt),
        nameItem: pick(nameWins, 'name_item', w.nameItem),
        parentId: pick(parentWins, 'parent_id', w.parentId),
        parentAt: pick(parentWins, 'parent_at', w.parentAt),
        parentItem: pick(parentWins, 'parent_item', w.parentItem),
        ownerUserId: pick(ownerWins, 'owner_user_id', w.ownerUserId),
        ownerItem: pick(ownerWins, 'owner_item', w.ownerItem),
        createdBy: pick(createdWins, 'created_by', w.createdBy),
        createdUserId: pick(createdWins, 'created_user_id', w.createdUserId),
        createdDeviceId: pick(createdWins, 'created_device_id', w.createdDeviceId),
        createdAt: pick(createdWins, 'created_at', w.createdAt),
        createdItem: pick(createdWins, 'created_item', w.createdItem),
      },
    })
}

/** One write of a placement: `assigned` or not, as of (`at`, `item`). */
export interface PlacementWrite {
  hostId: string
  systemId: string
  assigned: boolean
  at: Date
  item: number
  /** The user of the item: who placed the host, or took it out. */
  userId: string
}

/** The row of a write: an unassignment also records when the placement ended (the latest one counts). */
type Reduced = PlacementWrite & { endedAt: Date | null; endedItem: number | null }

/** The user who reported each of the records first (`record_owner`): a system, a host record, or a core by its `instance`. */
async function firstReporters(conn: Conn, kind: 'system' | 'host' | 'core', ids: string[]): Promise<Map<string, string>> {
  const owners = new Map<string, string>()
  const all = [...new Set(ids)]
  for (let i = 0; i < all.length; i += 400) {
    for (const o of await conn.select({ id: recordOwner.recordId, userId: recordOwner.userId }).from(recordOwner).where(and(eq(recordOwner.kind, kind), inArray(recordOwner.recordId, all.slice(i, i + 400))))) owners.set(o.id, o.userId)
  }
  return owners
}

/** The changes that write a host record itself. A deletion and a placement have their own rules (`deletionScopes`, `upsertPlacements`). */
const HOST_CHANGES = new Set([
  'host_created', 'host_workspace_set', 'host_given_name_set', 'host_address_added', 'host_address_removed', 'host_fingerprints_added', 'host_name_set', 'host_reached',
  'cluster_authority_added', 'placement_scope_set', 'production_mark_set',
])

/**
 * Writes placements; per (host, system) the later (`at`, `item`) wins, so the rows do not depend on the order of
 * arrival. Several writes of one pair in `rows` are reduced to the latest first (an upsert may not touch a row twice).
 * Shared by this fold and the knowledge-base fold (old stations place hosts through their facts).
 */
export async function upsertPlacements(conn: Conn, writes: PlacementWrite[]): Promise<void> {
  // Only the user who reported a host first places it in a system or takes it out: an item of anybody else about a record
  // they only name (their own system, or somebody else's) does not move it. The first reporter is the same at intake and in a rebuild.
  const owners = await firstReporters(conn, 'host', writes.map((w) => w.hostId))
  const rows = writes.filter((w) => owners.get(w.hostId) === w.userId)
  const latest = new Map<string, Reduced>()
  const after = (a: { at: Date; item: number }, b: { at: Date; item: number }) => a.at > b.at || (a.at.getTime() === b.at.getTime() && a.item > b.item)
  for (const row of rows) {
    const key = `${row.hostId}\u0000${row.systemId}`
    const known = latest.get(key)
    // An earlier unassignment in the batch is still the end of the placement, even when a later write assigns it again.
    const ended = !row.assigned ? { endedAt: row.at, endedItem: row.item } : { endedAt: null, endedItem: null }
    const end = !known ? ended : ended.endedAt && (!known.endedAt || after({ at: ended.endedAt, item: ended.endedItem! }, { at: known.endedAt, item: known.endedItem! })) ? ended : { endedAt: known.endedAt, endedItem: known.endedItem }
    if (!known || after(row, known)) latest.set(key, { ...row, ...end })
    else latest.set(key, { ...known, ...end })
  }
  const p = registryPlacement
  const wins = greater(['at', 'item'], [p.at, p.item])
  const endedWins = sql`excluded."ended_item" is not null and (${p.endedItem} is null or (excluded."ended_at", excluded."ended_item") > (${p.endedAt}, ${p.endedItem}))`
  const all = [...latest].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, row]) => row)
  for (let i = 0; i < all.length; i += 400) {
    await conn
      .insert(registryPlacement)
      .values(all.slice(i, i + 400).map(({ userId: _userId, ...row }) => row))
      .onConflictDoUpdate({
        target: [p.hostId, p.systemId],
        set: {
          assigned: pick(wins, 'assigned', p.assigned), at: pick(wins, 'at', p.at), item: pick(wins, 'item', p.item),
          endedAt: pick(endedWins, 'ended_at', p.endedAt), endedItem: pick(endedWins, 'ended_item', p.endedItem),
        },
      })
  }
}

/** A system row that changes nothing but the times seen (its other columns lose every comparison). */
const systemSeen = (systemId: string, seen: Date): typeof registrySystem.$inferInsert => ({
  systemId, name: null, nameRank: NAME_NONE, nameAt: EPOCH, nameItem: 0, prefix: null, areas: [], createdBy: null, createdUserId: null, createdDeviceId: null,
  adopted: false, createdRank: UNKNOWN, createdAt: EPOCH, createdItem: Number.MAX_SAFE_INTEGER, firstSeenAt: seen, lastSeenAt: seen,
})

export async function applyRegistry(conn: Conn, items: ModelItem[]): Promise<void> {
  // A host record is written only by the user who reported it first. Every station names a machine by an identifier of its
  // own (two records of one machine meet by their fingerprints), so nobody has a reason to write another user's record.
  const accepted = items.filter((item) => !item.rejectedRule).map(payloadOf)
  const hostOwners = await firstReporters(conn, 'host', accepted.map((p) => clip(p.host_id)).filter((id) => id !== null))
  const systemOwners = await firstReporters(conn, 'system', accepted.map((p) => clip(p.system_id)).filter((id) => id !== null))
  const coreOwners = await firstReporters(conn, 'core', accepted.map((p) => instanceOf(p)).filter((id) => id !== null))
  for (const item of items) {
    if (item.rejectedRule) continue
    const p = payloadOf(item)
    if (isRecord(p.withheld)) continue // a stub: the application withheld the change (a secret, or too large)
    const at = whenBy(p.at, item) ?? item.receivedAt
    const systemId = clip(p.system_id)
    const hostId = clip(p.host_id)
    const ownHost = hostId !== null && hostOwners.get(hostId) === item.userId
    if (!ownHost && HOST_CHANGES.has(item.kind ?? '')) continue
    const hostRow = (extra: Partial<typeof registryHost.$inferInsert>): typeof registryHost.$inferInsert => ({
      hostId: hostId!, machineName: null, nameAt: EPOCH, nameItem: 0, firstSeenAt: at,
      lastSeenAt: at, lastSeenItem: item.id, lastSeenUserId: item.userId, lastSeenDeviceId: item.deviceId, ...extra,
    })
    switch (item.kind) {
      case 'system_created':
      case 'system_adopted': {
        if (!systemId) break
        // Who created a system, and the values it was created with, are the first reporter's word. (A later change of its name, prefix,
        // groups or workspace may come from a colleague who attached the system.)
        if (systemOwners.get(systemId) !== item.userId) {
          await upsertSystem(conn, systemSeen(systemId, at))
          break
        }
        const adopted = item.kind === 'system_adopted'
        const name = clip(p.name, 200)
        await upsertSystem(conn, {
          systemId, name, nameRank: name ? (adopted ? NAME_ADOPTED : NAME_OWN) : NAME_NONE, nameAt: at, nameItem: item.id,
          prefix: clip(p.prefix, 16), areas: areasOf(p) ?? [], createdBy: clip(p.created_by, 200), createdUserId: item.userId, createdDeviceId: item.deviceId,
          adopted, createdRank: adopted ? ADOPTED : CREATED, createdAt: at, createdItem: item.id, firstSeenAt: at, lastSeenAt: at,
        })
        break
      }
      case 'system_renamed': {
        const name = clip(p.name, 200)
        if (!systemId) break
        await upsertSystem(conn, { ...systemSeen(systemId, at), ...(name ? { name, nameRank: NAME_OWN, nameAt: at, nameItem: item.id } : {}) })
        break
      }
      case 'system_prefix_set': {
        const prefix = clip(p.prefix, 16)
        if (!systemId) break
        await upsertSystem(conn, { ...systemSeen(systemId, at), ...(prefix ? { prefix, prefixAt: at, prefixItem: item.id } : {}) })
        break
      }
      case 'system_area_set': {
        // The whole list of groups after the edit (an older application sent one `area`); without either field nothing is set.
        const areas = areasOf(p)
        if (!systemId || areas === null) break
        await upsertSystem(conn, { ...systemSeen(systemId, at), areas, areaAt: at, areaItem: item.id })
        break
      }
      case 'system_deleted': {
        if (!systemId) break
        const d = registrySystemDeleted
        const earlier = smaller(['deleted_at', 'deleted_item'], [d.deletedAt, d.deletedItem])
        await conn
          .insert(registrySystemDeleted)
          .values({ systemId, deletedAt: at, deletedItem: item.id, deletedUserId: item.userId, deletedDeviceId: item.deviceId })
          .onConflictDoUpdate({
            target: d.systemId,
            set: {
              deletedAt: pick(earlier, 'deleted_at', d.deletedAt),
              deletedItem: pick(earlier, 'deleted_item', d.deletedItem),
              deletedUserId: pick(earlier, 'deleted_user_id', d.deletedUserId),
              deletedDeviceId: pick(earlier, 'deleted_device_id', d.deletedDeviceId),
            },
          })
        break
      }
      case 'workspace_created': {
        // The identifier is `workspace_id`. The items also carry it in `system_id`, for a server that predates workspaces (it stores
        // them without folding), which this fold does not read.
        const workspaceId = clip(p.workspace_id)
        if (!workspaceId) break
        // An absent `parent_id` is the top level, as null is.
        await upsertWorkspace(conn, item, workspaceId, {
          name: clip(p.name, 200), nameAt: at, nameItem: item.id, parentId: clip(p.parent_id), parentAt: at, parentItem: item.id,
          createdBy: clip(p.created_by, 200), createdUserId: item.userId, createdDeviceId: item.deviceId, createdAt: at, createdItem: item.id,
        })
        break
      }
      case 'workspace_renamed': {
        const workspaceId = clip(p.workspace_id)
        const name = clip(p.name, 200)
        if (!workspaceId || !name) break
        await upsertWorkspace(conn, item, workspaceId, { name, nameAt: at, nameItem: item.id })
        break
      }
      case 'workspace_moved': {
        const workspaceId = clip(p.workspace_id)
        if (!workspaceId) break
        await upsertWorkspace(conn, item, workspaceId, { parentId: clip(p.parent_id), parentAt: at, parentItem: item.id })
        break
      }
      case 'workspace_deleted': {
        const workspaceId = clip(p.workspace_id)
        if (!workspaceId) break
        if (!(await roomFor(conn, registryWorkspaceDeleted, workspaceId, item))) break
        const d = registryWorkspaceDeleted
        const earlier = smaller(['deleted_at', 'deleted_item'], [d.deletedAt, d.deletedItem])
        await conn
          .insert(registryWorkspaceDeleted)
          .values({ workspaceId, movedTo: clip(p.moved_to), deletedAt: at, deletedItem: item.id, deletedUserId: item.userId, deletedDeviceId: item.deviceId })
          .onConflictDoUpdate({
            target: d.workspaceId,
            set: {
              movedTo: pick(earlier, 'moved_to', d.movedTo),
              deletedAt: pick(earlier, 'deleted_at', d.deletedAt),
              deletedItem: pick(earlier, 'deleted_item', d.deletedItem),
              deletedUserId: pick(earlier, 'deleted_user_id', d.deletedUserId),
              deletedDeviceId: pick(earlier, 'deleted_device_id', d.deletedDeviceId),
            },
          })
        break
      }
      case 'system_workspace_set':
        // `workspace_id` null (or absent): the person took the system out of every workspace. The value is stored as written, known or not.
        if (!systemId) break
        await upsertSystem(conn, { ...systemSeen(systemId, at), workspaceId: clip(p.workspace_id), workspaceAt: at, workspaceItem: item.id })
        break
      case 'host_workspace_set':
        if (!hostId) break
        await upsertHost(conn, hostRow({ workspaceId: clip(p.workspace_id), workspaceAt: at, workspaceItem: item.id }))
        break
      case 'host_created': {
        if (!hostId) break
        const name = clip(p.machine_name, 255)
        // `record_kind` and `provider` are absent for a machine. Only the two named kinds and providers are taken.
        const kind: RecordKind = RECORD_KINDS.find((k) => k === p.record_kind) ?? 'host'
        const provider = kind === 'host' ? null : (PROVIDERS.find((v) => v === p.provider) ?? null)
        await upsertHost(conn, hostRow({ ...(name ? { machineName: name, nameAt: at, nameItem: item.id } : {}), kind, provider, kindAt: at, kindItem: item.id }))
        await addFingerprints(conn, hostId, p.fingerprints)
        await addAddress(conn, hostId, p.address, at)
        break
      }
      case 'cluster_authority_added': {
        const authority = authorityOf(p.authority)
        if (!hostId) break
        await upsertHost(conn, hostRow({}))
        if (authority) await conn.insert(registryAuthority).values({ hostId, authority }).onConflictDoNothing()
        break
      }
      case 'placement_scope_set': {
        if (!hostId || !systemId) break
        await upsertHost(conn, hostRow({}))
        const scope = scopeOf(p.scope)
        const row = { hostId, systemId, namespaces: scope.namespaces, regions: scope.regions, resourceGroups: scope.resource_groups, tags: scope.tags, at, item: item.id }
        const r = registryScope
        const wins = greater(['at', 'item'], [r.at, r.item])
        await conn.insert(registryScope).values(row).onConflictDoUpdate({
          target: [r.hostId, r.systemId],
          set: { namespaces: pick(wins, 'namespaces', r.namespaces), regions: pick(wins, 'regions', r.regions), resourceGroups: pick(wins, 'resource_groups', r.resourceGroups), tags: pick(wins, 'tags', r.tags), at: pick(wins, 'at', r.at), item: pick(wins, 'item', r.item) },
        })
        break
      }
      case 'production_mark_set': {
        // `system_id` absent or null: the mark of the whole record. `mark` null: the person removed it; another value is not a mark.
        const mark = p.mark === null ? null : p.mark === 'suggested' || p.mark === 'confirmed' ? p.mark : undefined
        if (!hostId || mark === undefined) break
        await upsertHost(conn, hostRow({}))
        const r = registryProduction
        const wins = greater(['at', 'item'], [r.at, r.item])
        await conn.insert(registryProduction).values({ hostId, systemId: systemId ?? RECORD_LEVEL, mark, at, item: item.id }).onConflictDoUpdate({
          target: [r.hostId, r.systemId],
          set: { mark: pick(wins, 'mark', r.mark), at: pick(wins, 'at', r.at), item: pick(wins, 'item', r.item) },
        })
        break
      }
      case 'host_deleted': {
        if (!hostId) break
        const d = registryHostDeleted
        const earlier = smaller(['deleted_at', 'deleted_item'], [d.deletedAt, d.deletedItem])
        await conn
          .insert(registryHostDeleted)
          .values({ hostId, deletedAt: at, deletedItem: item.id, deletedUserId: item.userId, deletedDeviceId: item.deviceId })
          .onConflictDoUpdate({
            target: d.hostId,
            set: {
              deletedAt: pick(earlier, 'deleted_at', d.deletedAt),
              deletedItem: pick(earlier, 'deleted_item', d.deletedItem),
              deletedUserId: pick(earlier, 'deleted_user_id', d.deletedUserId),
              deletedDeviceId: pick(earlier, 'deleted_device_id', d.deletedDeviceId),
            },
          })
        break
      }
      case 'host_given_name_set':
        if (!hostId) break
        await upsertHost(conn, hostRow({ givenName: clip(p.given_name, 200), givenNameAt: at, givenNameItem: item.id }))
        break
      case 'host_address_removed': {
        // A person corrected the address of a host nobody had connected to. Only the user who made the record writes its
        // addresses (`HOST_CHANGES`), and the items of a station arrive in their order, so a plain delete is enough.
        const address = clip(p.address, 300)
        if (!hostId) break
        await upsertHost(conn, hostRow({}))
        if (address) await conn.delete(registryAddress).where(and(eq(registryAddress.hostId, hostId), eq(registryAddress.address, address)))
        break
      }
      case 'host_address_added':
        if (!hostId) break
        await upsertHost(conn, hostRow({}))
        await addAddress(conn, hostId, p.address, at)
        break
      case 'host_fingerprints_added':
        if (!hostId) break
        await upsertHost(conn, hostRow({}))
        await addFingerprints(conn, hostId, p.fingerprints)
        break
      case 'host_name_set': {
        const name = clip(p.machine_name, 255)
        if (!hostId) break
        // `null`: a person took back the name written down for a host nobody had connected to.
        await upsertHost(conn, hostRow(name || p.machine_name === null ? { machineName: name, nameAt: at, nameItem: item.id } : {}))
        break
      }
      case 'host_reached': {
        // A core connected to the host's machine at `at`. The labels are the core's own and untrusted: a value that
        // would be refused as a device label is not stored (the item still counts as a sighting of the host).
        if (!hostId) break
        await upsertHost(conn, hostRow({}))
        // A core speaks for itself: a connection is taken only from the user who reported that core first.
        if (coreOwners.get(instanceOf(p) ?? '') === item.userId) await addReach(conn, hostId, p, at, item.id)
        break
      }
      case 'host_assigned':
      case 'host_unassigned':
        if (!systemId || (!hostId && p.purged !== true)) break
        // Only this pair changes: a placement in another system, and a stale item about this one, are not touched. An item
        // emptied by `purgeHosts` has no host any more; what it says about the system is the same as at intake.
        if (hostId) {
          if (ownHost) await upsertHost(conn, hostRow({}))
          await upsertPlacements(conn, [{ hostId, systemId, assigned: item.kind === 'host_assigned', at, item: item.id, userId: item.userId }])
        }
        await upsertSystem(conn, systemSeen(systemId, at))
        break
    }
  }
}

/**
 * The workspace of the conversations the `agent_launch_workspace` audit records start (`data.workspace`): the earliest (time, item)
 * of a user's conversation wins. Called by the audit fold with the items of the batch.
 */
export async function applyLaunchWorkspaces(conn: Conn, items: ModelItem[]): Promise<void> {
  const rows = new Map<string, typeof registryLaunchWorkspace.$inferInsert>()
  for (const item of items) {
    if (item.rejectedRule || item.kind !== 'agent_launch_workspace') continue
    const p = payloadOf(item)
    const workspaceId = isRecord(p.data) ? clip(p.data.workspace) : null
    const conversation = clip(p.conversation)
    if (!workspaceId || !conversation) continue
    const row = { conversation, userId: item.userId, workspaceId, at: when(p.ts) ?? item.receivedAt, item: item.id }
    const key = `${conversation}\u0000${item.userId}`
    const known = rows.get(key)
    if (!known || row.at < known.at || (row.at.getTime() === known.at.getTime() && row.item < known.item)) rows.set(key, row)
  }
  const l = registryLaunchWorkspace
  const earlier = smaller(['at', 'item'], [l.at, l.item])
  for (const row of rows.values()) {
    await conn.insert(registryLaunchWorkspace).values(row).onConflictDoUpdate({
      target: [l.conversation, l.userId],
      set: { workspaceId: pick(earlier, 'workspace_id', l.workspaceId), at: pick(earlier, 'at', l.at), item: pick(earlier, 'item', l.item) },
    })
  }
}

const INSTANCE = /^[A-Za-z0-9-]{1,64}$/
/** The core that a `host_reached` item speaks for. */
export const instanceOf = (p: Record<string, unknown>): string | null => (typeof p.instance === 'string' && INSTANCE.test(p.instance) ? p.instance : null)

/** One core's connection to a host; the later (`at`, `item`) of the same core wins. */
async function addReach(conn: Conn, hostId: string, p: Record<string, unknown>, at: Date, itemId: number): Promise<void> {
  const instance = instanceOf(p)
  if (!instance) return
  let coreHost: string | null
  let account: string | null
  try {
    coreHost = checkLabel('host', typeof p.core_host === 'string' ? p.core_host : null)
    account = checkLabel('account', typeof p.account === 'string' ? p.account : null)
  } catch (e) {
    if (e instanceof LabelError) return
    throw e
  }
  if (!coreHost || !account) return
  const r = registryReach
  const wins = greater(['last_connected_at', 'last_item'], [r.lastConnectedAt, r.lastItem])
  await conn
    .insert(registryReach)
    .values({ hostId, instance, coreHost, account, lastConnectedAt: at, lastItem: itemId })
    .onConflictDoUpdate({
      target: [r.hostId, r.instance],
      set: {
        coreHost: pick(wins, 'core_host', r.coreHost),
        account: pick(wins, 'account', r.account),
        lastConnectedAt: pick(wins, 'last_connected_at', r.lastConnectedAt),
        lastItem: pick(wins, 'last_item', r.lastItem),
      },
    })
}

async function addFingerprints(conn: Conn, hostId: string, value: unknown): Promise<void> {
  const rows = fingerprintsOf(value).map((f) => ({ hostId, ...f }))
  // The algorithm is descriptive; the first stored one stays (a set, order-independent in what matters: kind and value).
  if (rows.length) await conn.insert(registryFingerprint).values(rows).onConflictDoNothing()
}

async function addAddress(conn: Conn, hostId: string, value: unknown, at: Date): Promise<void> {
  const address = clip(value, 300)
  if (!address) return
  await conn
    .insert(registryAddress)
    .values({ hostId, address, firstSeenAt: at, lastSeenAt: at })
    .onConflictDoUpdate({
      target: [registryAddress.hostId, registryAddress.address],
      set: { firstSeenAt: sql`least(${registryAddress.firstSeenAt}, excluded.first_seen_at)`, lastSeenAt: sql`greatest(${registryAddress.lastSeenAt}, excluded.last_seen_at)` },
    })
}

/** What an emptied item holds: the stored item stays (the stream has no gaps, a repeat is still a duplicate), its content does not. */
export const PURGED = { purged: true }

/** The users who sent a deletion of a record, and whether one of them may delete it for everybody. */
export interface DeletionScope {
  /** A deleter created the record or is a manager or an administrator: every user's rows of the record go. */
  everyone: boolean
  /** The users who sent the deletion: when `everyone` is false, only their rows go. */
  users: string[]
}

const MANAGER_ROLES = ['manager', 'admin']
const isManager = (role: unknown) => String(role ?? '').split(',').some((x) => MANAGER_ROLES.includes(x.trim()))

/** The audit record of a merge of two host records (crates/kb-tools/src/add.rs and collect.rs). */
export const HOSTS_MERGED = 'kb_host_merged'

/** The audit record of hosts that moved to another system with their notes and issues (crates/services/src/host_move.rs). */
export const HOSTS_MOVED = 'hosts_moved'

/** One stored merge: the record `absorbed` was joined into `kept`, by the word of `userId`. */
interface Merge {
  kept: string
  absorbed: string
  userId: string
}

/**
 * The most merges (and records they lead to) one deletion follows. The records come from the uploads, so anybody can store any number of
 * them in any shape. Past the limit none is followed: only the record that was named itself is deleted, and nobody gets a
 * right to delete from a merge, so the limit can leave records behind but never takes more. Only merges that can count for a deletion
 * are read at all (`countingMerges`), so a stranger's uploads do not use the limit up. For a record that is over the limit, it is also
 * the most that the senders who are not managers have followed together (`reducedSenders`).
 */
export const MAX_MERGES_FOLLOWED = 10_000

/** The most walks of one call that are found over the limit, or made a second time for that; it bounds the time (`mergesOf`). */
const MAX_FLOODED_WALKS = 20

const texts = (list: readonly string[]) => sql`${sql.param(list)}::text[]`

/**
 * The condition of the stored merges `isMerge` that can count for a deletion (`deletionScopes`): the sender is a manager or an
 * administrator, reported the absorbed record first, or sent a deletion of a host record; a record whose deletion is already accepted
 * for everybody keeps its merges too (the role of who reported one may be gone since).
 */
async function countingMerges(conn: Conn, isMerge: SQL): Promise<{ canCount: SQL; managers: string[] }> {
  const managers = (await conn.select({ id: user.id, role: user.role }).from(user)).filter((r) => isManager(r.role)).map((r) => r.id)
  const deleters = (await conn.selectDistinct({ userId: syncItem.userId }).from(syncItem).where(and(eq(syncItem.stream, 'registry'), eq(syncItem.kind, 'host_deleted'), isNull(syncItem.rejectedRule)))).map((r) => r.userId)
  const canCount = and(isMerge, or(
    sql`${syncItem.userId} = any(${texts([...managers, ...deleters])})`,
    sql`exists (select 1 from ${recordOwner} where ${recordOwner.kind} = 'host' and ${recordOwner.recordId} = ${syncItem.subject} and ${recordOwner.userId} = ${syncItem.userId})`,
    sql`exists (select 1 from ${deletionAccepted} where ${deletionAccepted.kind} = 'host' and ${deletionAccepted.recordId} = ${syncItem.subject})`,
  )) as SQL
  return { canCount, managers }
}

/**
 * `canCount` with fewer senders, for a record that is over the limit with all of them. To be a first reporter or to send a deletion is
 * open to anybody, so the senders who are not managers are taken from the one with the fewest such merges upwards while together they
 * stay within `MAX_MERGES_FOLLOWED`, and the others are not read: a mass of forged merges, from one account or from several, only shuts
 * out its senders. The senders are chosen from everything stored, not from what the call names.
 */
async function reducedSenders(conn: Conn, canCount: SQL, managers: string[]): Promise<SQL> {
  const senders = await conn
    .select({ userId: syncItem.userId, merges: sql<number>`count(distinct (${syncItem.subject}, ${syncItem.object}))::int` })
    .from(syncItem)
    .where(and(canCount, isNotNull(syncItem.subject), isNotNull(syncItem.object)))
    .groupBy(syncItem.userId)
  const read = senders.filter((r) => managers.includes(r.userId)).map((r) => r.userId)
  let total = 0
  for (const s of senders.filter((r) => !managers.includes(r.userId)).sort((a, b) => a.merges - b.merges || (a.userId < b.userId ? -1 : 1))) {
    total += s.merges
    if (total <= MAX_MERGES_FOLLOWED) read.push(s.userId)
    else console.warn(`read models: for a record over the limit of ${MAX_MERGES_FOLLOWED} merges of host records, those sent by user ${s.userId} (${s.merges}) are not followed`)
  }
  // `|| ''` keeps the database from looking the merges up by their sender: a step of the walk must go by the record (`mergesOf`),
  // and by the sender it reads every merge of the sender at every step.
  return and(canCount, sql`(${syncItem.userId} || '') = any(${texts(read)})`) as SQL
}

/**
 * The stored merges that lead from `ids`, through any number of merges: down to what they absorbed, or up to what absorbed them.
 * The database walks the merges and visits each record once (`union` drops what it has).
 *
 * The records are walked together. Only when that passes the limit is each walked alone, so that one with too many merges does not
 * switch off the others, and only a record that is over the limit alone is walked with the reduced senders (`reducedSenders`). So
 * what a record leads to does not depend on what else the call names. The one exception bounds the time: after `MAX_FLOODED_WALKS`
 * walks over the limit, the records that are left are walked with the reduced senders straight away.
 */
async function mergesOf(conn: Conn, ids: string[], towards: 'absorbed' | 'kept'): Promise<Merge[]> {
  if (ids.length === 0) return []
  // The index of the items: `subject` is the absorbed record, `object` the kept one (`indexOf` in server/lib/sync.ts).
  const [from, to] = towards === 'absorbed' ? [syncItem.object, syncItem.subject] : [syncItem.subject, syncItem.object]
  const isMerge = and(eq(syncItem.stream, 'audit'), eq(syncItem.kind, HOSTS_MERGED), isNull(syncItem.rejectedRule)) as SQL
  // Most deletions have no merge at all.
  if ((await conn.select({ id: syncItem.id }).from(syncItem).where(and(isMerge, sql`${from} = any(${texts(ids)})`)).limit(1)).length === 0) return []
  const { canCount, managers } = await countingMerges(conn, isMerge)

  /** The merges of `read` that lead from `roots` and the records they reach; null past the limit. */
  const walk = async (roots: string[], read: SQL) => {
    // `offset 0` keeps the lookup of one record's merges as it is written, so each uses an index instead of a join over all of them.
    const walked = (await conn.execute(sql`
      with recursive reached(id) as (
        select unnest(${texts(roots)})
        union
        select step.id from reached cross join lateral (
          select ${to} as id from ${syncItem} where ${read} and ${from} = reached.id offset 0
        ) step where step.id is not null
      ) select id from reached limit ${roots.length + MAX_MERGES_FOLLOWED + 1}`)) as unknown as { rows: Array<{ id: string }> }
    if (walked.rows.length > roots.length + MAX_MERGES_FOLLOWED) return null
    const reached = walked.rows.map((r) => r.id)
    const rows = await conn
      .selectDistinct({ kept: syncItem.object, absorbed: syncItem.subject, userId: syncItem.userId })
      .from(syncItem)
      .where(and(read, sql`${from} = any(${texts(reached)})`))
      .limit(MAX_MERGES_FOLLOWED + 1)
    if (rows.length > MAX_MERGES_FOLLOWED) return null
    return { reached, merges: rows.filter((r): r is Merge => r.kept !== null && r.absorbed !== null && r.kept !== r.absorbed) }
  }

  const together = await walk(ids, canCount)
  if (together) return together.merges
  const roots = (await conn.selectDistinct({ id: from }).from(syncItem).where(and(canCount, sql`${from} = any(${texts(ids)})`))).map((r) => r.id!).sort()
  const found = new Map<string, Merge>()
  const keep = (merges: Merge[]) => {
    for (const m of merges) found.set(`${m.kept} ${m.absorbed} ${m.userId}`, m)
  }
  // A record that an earlier walk reached leads to nothing that walk has not read.
  const covered = new Set<string>()
  /** The records still to be walked with the reduced senders. */
  const over: string[] = []
  let flooded = 0
  for (const root of roots) {
    if (covered.has(root)) continue
    const one = flooded < MAX_FLOODED_WALKS ? await walk([root], canCount) : null
    if (!one) {
      over.push(root)
      flooded++
      continue
    }
    for (const id of one.reached) covered.add(id)
    keep(one.merges)
  }
  if (over.length === 0) return [...found.values()]

  const read = await reducedSenders(conn, canCount, managers)
  // Together they give what each gives alone, as long as they stay within the limit: only merges of managers can pass it here.
  const second = await walk(over, read)
  if (second) {
    keep(second.merges)
    return [...found.values()]
  }
  let walks = 0
  for (const root of over) {
    if (covered.has(root)) continue
    const one = await walk([root], read)
    if (!one) {
      console.warn(`read models: more than ${MAX_MERGES_FOLLOWED} merges of host records lead from the deleted record ${root}; none of them is followed`)
      if (++walks === MAX_FLOODED_WALKS) break
      continue
    }
    for (const id of one.reached) covered.add(id)
    keep(one.merges)
  }
  return [...found.values()]
}

/** The merges by the record that was kept, in an order that does not depend on the database. */
function byKept(merges: Merge[]): Map<string, Merge[]> {
  const out = new Map<string, Merge[]>()
  for (const m of [...merges].sort((a, b) => (a.absorbed < b.absorbed ? -1 : a.absorbed > b.absorbed ? 1 : a.userId < b.userId ? -1 : 1))) {
    const known = out.get(m.kept)
    if (known) known.push(m)
    else out.set(m.kept, [m])
  }
  return out
}

/**
 * Who deleted each of `ids` and with what right. `system_deleted` and `host_deleted` items are looked for among the stored
 * items of the registry stream (the indexed `subject` is the record). The creator is the user of the earliest stored item that
 * creates the record: `system_created` for a system, `host_created` for a host record (a record that no stored item creates has no creator, and only a manager or an administrator deletes it for everybody).
 * That user must also be the first reporter of the record (`record_owner`): an item that creates a record somebody else reported before makes nobody its creator.
 */
export async function deletionScopes(conn: Conn, kind: 'system_deleted' | 'host_deleted', ids: string[]): Promise<Map<string, DeletionScope>> {
  const out = new Map<string, DeletionScope>()
  if (ids.length === 0) return out
  const accepted = new Set(
    (await conn.select({ id: deletionAccepted.recordId }).from(deletionAccepted).where(and(eq(deletionAccepted.kind, kind === 'system_deleted' ? 'system' : 'host'), inArray(deletionAccepted.recordId, ids)))).map((r) => r.id),
  )
  // A host record that was merged into a deleted one is deleted by those who deleted that one (see the top of the file).
  const merges = kind === 'host_deleted' ? await mergesOf(conn, ids, 'kept') : []
  const about = [...new Set([...ids, ...merges.map((m) => m.kept)])]
  const sent = await conn
    .selectDistinct({ id: syncItem.subject, userId: syncItem.userId })
    .from(syncItem)
    .where(and(eq(syncItem.stream, 'registry'), eq(syncItem.kind, kind), inArray(syncItem.subject, about), isNull(syncItem.rejectedRule)))
  const creators = await conn
    .selectDistinctOn([syncItem.subject], { id: syncItem.subject, userId: syncItem.userId })
    .from(syncItem)
    .where(and(eq(syncItem.stream, 'registry'), inArray(syncItem.subject, about), isNull(syncItem.rejectedRule), eq(syncItem.kind, kind === 'system_deleted' ? 'system_created' : 'host_created')))
    .orderBy(syncItem.subject, syncItem.id)
  const owners = await firstReporters(conn, kind === 'system_deleted' ? 'system' : 'host', about)
  const creatorOf = new Map(creators.filter((r) => owners.get(r.id!) === r.userId).map((r) => [r.id, r.userId]))
  const senders = [...new Set([...sent.map((r) => r.userId), ...merges.map((m) => m.userId)])]
  const roles = senders.length ? await conn.select({ id: user.id, role: user.role }).from(user).where(inArray(user.id, senders)) : []
  const managers = new Set(roles.filter((r) => isManager(r.role)).map((r) => r.id))
  const mayDelete = (userId: string, id: string) => managers.has(userId) || creatorOf.get(id) === userId
  // A merge counts for a deletion only when its sender may delete the absorbed record for everybody, or is the one who deletes:
  // otherwise anybody could say that another's record was merged into one of their own and have a manager's deletion take it.
  // So a deleter of the kept record passes on to the absorbed one or not, whatever way led to them: each pair of a record and a
  // deleter is worked out once, however many ways the merges make between two records.
  const deleters = new Map<string, Set<string>>()
  const open: Array<{ id: string; userId: string }> = []
  const add = (id: string, userId: string) => {
    let known = deleters.get(id)
    if (!known) deleters.set(id, (known = new Set()))
    if (known.has(userId)) return
    known.add(userId)
    open.push({ id, userId })
  }
  for (const r of sent) add(r.id!, r.userId)
  const absorbedBy = byKept(merges)
  for (let next = open.pop(); next; next = open.pop()) {
    for (const m of absorbedBy.get(next.id) ?? []) if (next.userId === m.userId || mayDelete(m.userId, m.absorbed)) add(m.absorbed, next.userId)
  }
  for (const id of ids) {
    const users = [...(deleters.get(id) ?? [])].sort()
    const everyone = accepted.has(id) || users.some((u) => mayDelete(u, id))
    if (users.length > 0 || everyone) out.set(id, { everyone, users })
  }
  return out
}

/**
 * Those of `systemIds` that were deleted for everybody, as far as `userId` may be told: a manager or an administrator, the
 * user who reported the system first, and whoever downloaded it (the people who could read it). The models hold nothing of
 * such a system any more, so the first reporter is read from the stored items, which stay with their payloads emptied.
 * To anybody else a deleted system is like one the server never knew.
 */
export async function deletedSystemsKnownTo(conn: Conn, userId: string, systemIds: string[]): Promise<Array<{ systemId: string; deletedAt: Date }>> {
  if (systemIds.length === 0) return []
  const t = registrySystemDeleted
  const rows = await conn.select({ systemId: t.systemId, deletedAt: t.deletedAt }).from(t).where(inArray(t.systemId, systemIds))
  if (rows.length === 0) return []
  const scopes = await deletionScopes(conn, 'system_deleted', rows.map((r) => r.systemId))
  const gone = rows.filter((r) => scopes.get(r.systemId)?.everyone)
  if (gone.length === 0) return []
  const [me] = await conn.select({ role: user.role }).from(user).where(eq(user.id, userId))
  if (String(me?.role ?? '').split(',').some((x) => MANAGER_ROLES.includes(x.trim()))) return gone
  const d = registryDownload
  const downloaded = new Set((await conn.selectDistinct({ id: d.systemId }).from(d).where(and(eq(d.userId, userId), inArray(d.systemId, gone.map((r) => r.systemId))))).map((r) => r.id))
  const out: typeof gone = []
  for (const r of gone) {
    if (downloaded.has(r.systemId)) {
      out.push(r)
      continue
    }
    const [first] = await conn
      .select({ userId: syncItem.userId })
      .from(syncItem)
      .where(and(
        isNull(syncItem.rejectedRule),
        or(
          and(eq(syncItem.stream, 'kb'), eq(syncItem.subject, r.systemId)),
          and(eq(syncItem.stream, 'registry'), sql`${syncItem.kind} <> 'system_deleted' and ${syncItem.kind} not like 'workspace%'`, or(eq(syncItem.subject, r.systemId), eq(syncItem.object, r.systemId))),
        ),
      ))
      .orderBy(syncItem.id)
      .limit(1)
    if (first?.userId === userId) out.push(r)
  }
  return out
}

/** Keeps that the deletions of `ids` were accepted for everybody, so that no later change of a role or an account undoes it. */
async function keepAccepted(conn: Conn, kind: 'system' | 'host', ids: string[]): Promise<void> {
  if (ids.length > 0) await conn.insert(deletionAccepted).values(ids.map((recordId) => ({ kind, recordId }))).onConflictDoNothing()
}

/**
 * Removes what the models hold of the deleted systems `systemIds`. A system whose deletion came from its creator, a manager
 * or an administrator loses everything (`purgeSystemsOfAll`); otherwise only the rows the deleting users' devices sent go
 * (`purgeSystemsOf`).
 */
export async function purgeSystems(conn: Conn, systemIds: string[]): Promise<void> {
  if (systemIds.length === 0) return
  const scopes = await deletionScopes(conn, 'system_deleted', systemIds)
  const everyone = systemIds.filter((id) => scopes.get(id)?.everyone)
  await keepAccepted(conn, 'system', everyone)
  await purgeSystemsOfAll(conn, everyone)
  for (const id of systemIds) {
    const scope = scopes.get(id)
    if (scope && !scope.everyone) {
      await purgeSystemsOf(conn, [id], scope.users)
      await restorePlacements(conn, { systemId: id }, scope.users)
    }
  }
}

/**
 * Removes everything the models hold of the deleted systems `systemIds` and empties the stored items about them:
 *  - registry: the system, its placements (the hosts stay), kb: the system and the users who uploaded about it, the
 *    facts reported under it (and their gone marks), agents' facts of its placements, its notes, its document versions;
 *  - Beads: the databases of the system and their issues (every device's copy);
 *  - sync_item: the payload of the `kb` items of the system, of the `beads` items of its databases and of the `registry`
 *    items about it (except the deletion itself) becomes {"purged": true}; audit and incident records stay, they are evidence
 *    of what happened (the application's audit log holds `system_deleted`).
 * Idempotent; the tombstone itself stays.
 */
async function purgeSystemsOfAll(conn: Conn, systemIds: string[]): Promise<void> {
  if (systemIds.length === 0) return
  const facts = conn.select({ id: kbFact.factId }).from(kbFact).where(inArray(kbFact.systemId, systemIds))
  await conn.delete(kbFactGone).where(inArray(kbFactGone.factId, facts))
  await conn.delete(kbFact).where(inArray(kbFact.systemId, systemIds))
  await conn.delete(kbAgentFact).where(inArray(kbAgentFact.systemId, systemIds))
  await conn.delete(kbNote).where(inArray(kbNote.systemId, systemIds))
  await conn.delete(kbDocumentVersion).where(inArray(kbDocumentVersion.systemId, systemIds))
  await conn.delete(kbSystemUser).where(inArray(kbSystemUser.systemId, systemIds))
  await conn.delete(kbSystem).where(inArray(kbSystem.systemId, systemIds))
  await conn.delete(recordOwner).where(and(eq(recordOwner.kind, 'system'), inArray(recordOwner.recordId, systemIds)))
  await conn.delete(registryPlacement).where(inArray(registryPlacement.systemId, systemIds))
  await conn.delete(registryScope).where(inArray(registryScope.systemId, systemIds))
  await conn.delete(registryProduction).where(inArray(registryProduction.systemId, systemIds))
  await conn.delete(registrySystem).where(inArray(registrySystem.systemId, systemIds))
  await conn.delete(beadsIssue).where(inArray(beadsIssue.systemId, systemIds))
  await conn.delete(beadsDatabase).where(inArray(beadsDatabase.systemId, systemIds))
  await conn
    .update(syncItem)
    .set({ payload: PURGED })
    .where(
      or(
        and(eq(syncItem.stream, 'kb'), inArray(syncItem.subject, systemIds)),
        and(eq(syncItem.stream, 'beads'), inArray(syncItem.subject, systemIds.map((id) => `system:${id}`))),
        and(eq(syncItem.stream, 'registry'), sql`${syncItem.kind} <> 'system_deleted'`, or(inArray(syncItem.subject, systemIds), inArray(syncItem.object, systemIds))),
      ),
    )
}

/**
 * The deletion of a system by a user who may not delete it for everybody: what the deleting `userIds` uploaded about the
 * systems goes (facts and their gone marks, agents' facts, notes, document versions, Beads databases and issues, the system's
 * visibility for them). The system, its hosts and placements, the other users' rows and the stored items stay; because
 * the rows go again after every fold that names the system, a rebuild gives the same rows as the intake.
 */
async function purgeSystemsOf(conn: Conn, systemIds: string[], userIds: string[]): Promise<void> {
  const theirs = <T extends { systemId: any; userId: any }>(t: T) => and(inArray(t.systemId, systemIds), inArray(t.userId, userIds))
  const facts = conn.select({ id: kbFact.factId }).from(kbFact).where(theirs(kbFact))
  await conn.delete(kbFactGone).where(inArray(kbFactGone.factId, facts))
  await conn.delete(kbFact).where(theirs(kbFact))
  await conn.delete(kbAgentFact).where(theirs(kbAgentFact))
  await conn.delete(kbNote).where(theirs(kbNote))
  await conn.delete(kbDocumentVersion).where(theirs(kbDocumentVersion))
  await conn.delete(kbSystemUser).where(theirs(kbSystemUser))
  await conn.delete(beadsIssue).where(theirs(beadsIssue))
  await conn.delete(beadsDatabase).where(theirs(beadsDatabase))
}

/**
 * A stranger's deletion of a system (or of a host record) comes with a `host_unassigned` item for each placement, written by
 * its sender just before it. Those items are part of the deletion that is not for everybody, so they do not unassign a host for
 * the others: every placement of the system (or of the host) whose latest word, or whose end, is such an item is worked out
 * again from the stored items of the registry stream without them. A placement that no other stored item states is dropped
 * (an unassigned placement and none are the same to the readers). Idempotent, and the same at intake and in a rebuild, because
 * it is done again after every fold that names the record.
 */
async function restorePlacements(conn: Conn, of: { systemId: string } | { hostIds: string[] }, userIds: string[]): Promise<void> {
  const p = registryPlacement
  const inScope = 'systemId' in of ? eq(p.systemId, of.systemId) : inArray(p.hostId, of.hostIds)
  const column = 'systemId' in of ? sql`${syncItem.payload}->>'system_id'` : sql`${syncItem.payload}->>'host_id'`
  const recordIds = 'systemId' in of ? [of.systemId] : of.hostIds
  const setAside = and(eq(syncItem.stream, 'registry'), eq(syncItem.kind, 'host_unassigned'), inArray(syncItem.userId, userIds), sql`${column} = any(${sql.param(recordIds)}::text[])`) as SQL
  const ids = conn.select({ id: syncItem.id }).from(syncItem).where(setAside)
  const affected = await conn.select().from(p).where(and(inScope, or(inArray(p.item, ids), inArray(p.endedItem, ids))))
  if (affected.length === 0) return
  const pairs = new Set(affected.map((row) => `${row.hostId}\u0000${row.systemId}`))
  const stored = await conn
    .select({ id: syncItem.id, kind: syncItem.kind, userId: syncItem.userId, payload: syncItem.payload, receivedAt: syncItem.receivedAt })
    .from(syncItem)
    .where(
      and(
        eq(syncItem.stream, 'registry'),
        inArray(syncItem.kind, ['host_assigned', 'host_unassigned']),
        isNull(syncItem.rejectedRule),
        inArray(sql<string>`${syncItem.payload}->>'host_id'`, [...new Set(affected.map((row) => row.hostId))]),
        inArray(sql<string>`${syncItem.payload}->>'system_id'`, [...new Set(affected.map((row) => row.systemId))]),
      ),
    )
  const writes: PlacementWrite[] = []
  for (const item of stored) {
    const payload = payloadOf(item as unknown as ModelItem)
    if (isRecord(payload.withheld)) continue
    const hostId = clip(payload.host_id)
    const systemId = clip(payload.system_id)
    if (!hostId || !systemId || !pairs.has(`${hostId}\u0000${systemId}`)) continue
    if (item.kind === 'host_unassigned' && userIds.includes(item.userId)) continue
    writes.push({ hostId, systemId, assigned: item.kind === 'host_assigned', at: whenBy(payload.at, item) ?? item.receivedAt, item: item.id, userId: item.userId })
  }
  await conn.delete(p).where(and(inScope, or(inArray(p.item, ids), inArray(p.endedItem, ids))))
  await upsertPlacements(conn, writes)
}

/** Those of `systemIds` that have a tombstone. */
export async function deletedAmong(conn: Conn, systemIds: string[]): Promise<string[]> {
  if (systemIds.length === 0) return []
  const rows = await conn.select({ id: registrySystemDeleted.systemId }).from(registrySystemDeleted).where(inArray(registrySystemDeleted.systemId, systemIds))
  return rows.map((r) => r.id)
}

/** The host record an item of the `kb` or `registry` stream is about, or null. */
export function hostOf(p: Record<string, unknown>): string | null {
  const ofDocument = (value: unknown) => (typeof value === 'string' && value.startsWith('host:') ? clip(value.slice(5)) : null)
  return clip(p.host_id) ?? (isRecord(p.fact) ? clip(p.fact.host_id) : null) ?? ofDocument(p.document_id) ?? (isRecord(p.note) ? ofDocument(p.note.document_id) : null)
}

/**
 * Removes everything the models hold of the deleted host records `hostIds`: the record with its fingerprints, addresses,
 * placements and cores, its facts (and gone marks), agents' facts, notes and document versions, and empties the stored
 * `kb` and `registry` items about them (except the deletion). An emptied item keeps its time and its system, because the
 * systems' times and users were folded from it and a rebuild has to give them again. Issues stay: the station takes its
 * label off them, and that arrives in the `beads` stream. Audit records and incidents stay, as for a system.
 *
 * Records merged into one of `deleted` go with it (see the top of the file).
 *
 * `items`: the stored items that may be about the hosts; null reads the whole of both streams (once, for the deletion).
 */
export async function purgeHosts(conn: Conn, deleted: string[], items: number[] | null): Promise<void> {
  if (deleted.length === 0) return
  // With what was merged into them. An absorbed record gets the tombstone of the one that kept it, so that what arrives about
  // it later goes too.
  const merges = await mergesOf(conn, deleted, 'absorbed')
  const hostIds = [...new Set([...deleted, ...merges.map((m) => m.absorbed)])]
  const scopes = await deletionScopes(conn, 'host_deleted', hostIds)
  if (merges.length > 0) {
    const tombstones = new Map((await conn.select().from(registryHostDeleted).where(inArray(registryHostDeleted.hostId, hostIds))).map((r) => [r.hostId, r]))
    const absorbedBy = byKept(merges)
    const copies: Array<typeof registryHostDeleted.$inferInsert> = []
    // Breadth first from the records that have a tombstone; the list grows while it is walked, by each record once.
    const queue = hostIds.filter((id) => tombstones.has(id)).sort()
    for (const id of queue) {
      for (const m of absorbedBy.get(id) ?? []) {
        if (tombstones.has(m.absorbed) || !scopes.has(m.absorbed)) continue
        const copy = { ...tombstones.get(id)!, hostId: m.absorbed, purgedEveryone: false }
        tombstones.set(m.absorbed, copy)
        copies.push(copy)
        queue.push(m.absorbed)
      }
    }
    for (let i = 0; i < copies.length; i += 400) await conn.insert(registryHostDeleted).values(copies.slice(i, i + 400)).onConflictDoNothing()
  }
  const everyone = hostIds.filter((id) => scopes.get(id)?.everyone)
  await keepAccepted(conn, 'host', everyone)
  // A record that is deleted for everybody has every stored item about it emptied once (the whole streams are read); after
  // that only the items stored since need it. Which deletion counts can become known later than the deletion (the creation
  // of the record arrives after it), so the tombstone says whether that one reading has been made.
  const done = new Set(
    everyone.length === 0
      ? []
      : (await conn.select({ id: registryHostDeleted.hostId }).from(registryHostDeleted).where(and(inArray(registryHostDeleted.hostId, everyone), eq(registryHostDeleted.purgedEveryone, true)))).map((r) => r.id),
  )
  const first = items === null ? everyone : everyone.filter((id) => !done.has(id))
  await purgeHostsOfAll(conn, first, null)
  if (first.length > 0) await conn.update(registryHostDeleted).set({ purgedEveryone: true }).where(inArray(registryHostDeleted.hostId, first))
  if (items !== null) await purgeHostsOfAll(conn, everyone.filter((id) => done.has(id)), items)
  // The records with the same deleters together: a deletion that is not for everybody can reach as many records as one that is.
  const partly = new Map<string, { users: string[]; ids: string[] }>()
  for (const id of hostIds) {
    const scope = scopes.get(id)
    if (!scope || scope.everyone) continue
    const key = scope.users.join('\u0000')
    const known = partly.get(key)
    if (known) known.ids.push(id)
    else partly.set(key, { users: scope.users, ids: [id] })
  }
  for (const { users, ids } of partly.values()) {
    await purgeHostsOf(conn, ids, users)
    await restorePlacements(conn, { hostIds: ids }, users)
  }
}

/**
 * The deletion of a host record by a user who may not delete it for everybody: what the deleting `userIds` uploaded about it
 * goes (facts and their gone marks, agents' facts, notes, document versions). The record, its placements, the other users'
 * rows and the stored items stay (see `purgeSystemsOf`).
 */
async function purgeHostsOf(conn: Conn, hostIds: string[], userIds: string[]): Promise<void> {
  const documents = hostIds.map((id) => `host:${id}`)
  const facts = conn.select({ id: kbFact.factId }).from(kbFact).where(and(inArray(kbFact.hostId, hostIds), inArray(kbFact.userId, userIds)))
  await conn.delete(kbFactGone).where(inArray(kbFactGone.factId, facts))
  await conn.delete(kbFact).where(and(inArray(kbFact.hostId, hostIds), inArray(kbFact.userId, userIds)))
  await conn.delete(kbAgentFact).where(and(inArray(kbAgentFact.hostId, hostIds), inArray(kbAgentFact.userId, userIds)))
  await conn.delete(kbAccessDeleted).where(and(inArray(kbAccessDeleted.hostId, hostIds), inArray(kbAccessDeleted.userId, userIds)))
  await conn.delete(kbNote).where(and(inArray(kbNote.documentId, documents), inArray(kbNote.userId, userIds)))
  await conn.delete(kbDocumentVersion).where(and(inArray(kbDocumentVersion.documentId, documents), inArray(kbDocumentVersion.userId, userIds)))
}

async function purgeHostsOfAll(conn: Conn, hostIds: string[], items: number[] | null): Promise<void> {
  if (hostIds.length === 0) return
  const documents = hostIds.map((id) => `host:${id}`)
  const ids = (list: string[]) => sql.join(list.map((id) => sql`${id}`), sql`, `)
  const p = syncItem.payload
  const about = and(
    items ? inArray(syncItem.id, items) : undefined,
    inArray(syncItem.stream, ['kb', 'registry']),
    sql`${syncItem.kind} <> 'host_deleted'`,
    sql`(${p}->>'host_id' in (${ids(hostIds)}) or ${p}->'fact'->>'host_id' in (${ids(hostIds)}) or ${p}->>'document_id' in (${ids(documents)}) or ${p}->'note'->>'document_id' in (${ids(documents)}))`,
  ) as SQL
  // A `fact_gone` may have arrived without its fact, so the marks are found through the items too.
  await conn.delete(kbFactGone).where(
    or(
      inArray(kbFactGone.factId, conn.select({ id: kbFact.factId }).from(kbFact).where(inArray(kbFact.hostId, hostIds))),
      inArray(kbFactGone.factId, conn.select({ id: sql<string>`${p}->>'fact_id'` }).from(syncItem).where(and(about, eq(syncItem.kind, 'fact_gone')))),
    ),
  )
  await conn.delete(kbFact).where(inArray(kbFact.hostId, hostIds))
  await conn.delete(kbAgentFact).where(inArray(kbAgentFact.hostId, hostIds))
  await conn.delete(kbAccessDeleted).where(inArray(kbAccessDeleted.hostId, hostIds))
  await conn.delete(kbNote).where(inArray(kbNote.documentId, documents))
  await conn.delete(kbDocumentVersion).where(inArray(kbDocumentVersion.documentId, documents))
  await conn.delete(kbHost).where(inArray(kbHost.hostId, hostIds))
  await conn.delete(recordOwner).where(and(eq(recordOwner.kind, 'host'), inArray(recordOwner.recordId, hostIds)))
  for (const table of [registryPlacement, registryScope, registryProduction, registryAuthority, registryReach, registryAddress, registryFingerprint, registryHost]) await conn.delete(table).where(inArray(table.hostId, hostIds))
  await conn.update(syncItem).set({ payload: sql`jsonb_strip_nulls(jsonb_build_object('purged', true, 'at', ${p}->'at', 'system_id', ${p}->'system_id'))` }).where(about)
}

/** Those of `hostIds` that have a tombstone. */
export async function deletedHostsAmong(conn: Conn, hostIds: string[]): Promise<string[]> {
  if (hostIds.length === 0) return []
  const rows = await conn.select({ id: registryHostDeleted.hostId }).from(registryHostDeleted).where(inArray(registryHostDeleted.hostId, hostIds))
  return rows.map((r) => r.id)
}
