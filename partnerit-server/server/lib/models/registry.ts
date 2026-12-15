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
// Nothing is merged: two systems with one prefix stay two rows, and a host may have a placement in several systems
// (registry_placement: one row per host and system, the latest (time, item id) of the pair wins). The read side reports
// a prefix used twice as a collision, and one machine placed in several systems as information (server/lib/registry.ts).
import { and, eq, inArray, or, sql } from 'drizzle-orm'
import {
  beadsDatabase, beadsIssue, kbAgentFact, kbDocumentVersion, kbFact, kbFactGone, kbNote, kbSystem, kbSystemUser, registryAddress, registryFingerprint, registryHost, registryPlacement, registryReach,
  registrySystem, registrySystemDeleted, syncItem,
} from '../../db/schema'
import type { Conn } from './apply'
import { clip, isRecord, payloadOf, when, type ModelItem } from './util'
import { checkLabel, LabelError } from '../device-labels'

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

export const FINGERPRINT_KINDS = ['ssh-host-key', 'rdp-certificate']

const t = registrySystem
const h = registryHost

/** `excluded` wins when its tuple is greater than the stored one. */
export const greater = (cols: string[], stored: unknown[]) => sql`(${sql.raw(cols.map((c) => `excluded."${c}"`).join(', '))}) > (${sql.join(stored.map((s) => sql`${s}`), sql`, `)})`
const smaller = (cols: string[], stored: unknown[]) => sql`(${sql.raw(cols.map((c) => `excluded."${c}"`).join(', '))}) < (${sql.join(stored.map((s) => sql`${s}`), sql`, `)})`
export const pick = (cond: ReturnType<typeof sql>, column: string, stored: unknown) => sql`case when ${cond} then excluded."${sql.raw(column)}" else ${stored} end`

async function upsertSystem(conn: Conn, row: typeof registrySystem.$inferInsert): Promise<void> {
  const nameWins = greater(['name_rank', 'name_at', 'name_item'], [t.nameRank, t.nameAt, t.nameItem])
  const createdWins = smaller(['created_rank', 'created_at', 'created_item'], [t.createdRank, t.createdAt, t.createdItem])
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
        prefix: pick(createdWins, 'prefix', t.prefix),
        area: pick(createdWins, 'area', t.area),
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
  await conn
    .insert(registryHost)
    .values(row)
    .onConflictDoUpdate({
      target: h.hostId,
      set: {
        machineName: pick(nameWins, 'machine_name', h.machineName),
        nameAt: pick(nameWins, 'name_at', h.nameAt),
        nameItem: pick(nameWins, 'name_item', h.nameItem),
        firstSeenAt: sql`least(${h.firstSeenAt}, excluded.first_seen_at)`,
        lastSeenUserId: pick(seenWins, 'last_seen_user_id', h.lastSeenUserId),
        lastSeenDeviceId: pick(seenWins, 'last_seen_device_id', h.lastSeenDeviceId),
        lastSeenItem: pick(seenWins, 'last_seen_item', h.lastSeenItem),
        lastSeenAt: pick(seenWins, 'last_seen_at', h.lastSeenAt),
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
}

/**
 * Writes placements; per (host, system) the later (`at`, `item`) wins, so the rows do not depend on the order of
 * arrival. Several writes of one pair in `rows` are reduced to the latest first (an upsert may not touch a row twice).
 * Shared by this fold and the knowledge-base fold (old stations place hosts through their facts).
 */
export async function upsertPlacements(conn: Conn, rows: PlacementWrite[]): Promise<void> {
  const latest = new Map<string, PlacementWrite>()
  for (const row of rows) {
    const key = `${row.hostId}\u0000${row.systemId}`
    const known = latest.get(key)
    if (!known || row.at > known.at || (row.at.getTime() === known.at.getTime() && row.item > known.item)) latest.set(key, row)
  }
  const p = registryPlacement
  const wins = greater(['at', 'item'], [p.at, p.item])
  const all = [...latest.values()]
  for (let i = 0; i < all.length; i += 400) {
    await conn
      .insert(registryPlacement)
      .values(all.slice(i, i + 400))
      .onConflictDoUpdate({
        target: [p.hostId, p.systemId],
        set: { assigned: pick(wins, 'assigned', p.assigned), at: pick(wins, 'at', p.at), item: pick(wins, 'item', p.item) },
      })
  }
}

/** A system row that changes nothing but the times seen (its other columns lose every comparison). */
const systemSeen = (systemId: string, seen: Date): typeof registrySystem.$inferInsert => ({
  systemId, name: null, nameRank: NAME_NONE, nameAt: EPOCH, nameItem: 0, prefix: null, area: null, createdBy: null, createdUserId: null, createdDeviceId: null,
  adopted: false, createdRank: UNKNOWN, createdAt: EPOCH, createdItem: Number.MAX_SAFE_INTEGER, firstSeenAt: seen, lastSeenAt: seen,
})

export async function applyRegistry(conn: Conn, items: ModelItem[]): Promise<void> {
  for (const item of items) {
    if (item.rejectedRule) continue
    const p = payloadOf(item)
    if (isRecord(p.withheld)) continue // a stub: the application withheld the change (a secret, or too large)
    const at = when(p.at) ?? item.receivedAt
    const systemId = clip(p.system_id)
    const hostId = clip(p.host_id)
    const hostRow = (extra: Partial<typeof registryHost.$inferInsert>): typeof registryHost.$inferInsert => ({
      hostId: hostId!, machineName: null, nameAt: EPOCH, nameItem: 0, firstSeenAt: at,
      lastSeenAt: at, lastSeenItem: item.id, lastSeenUserId: item.userId, lastSeenDeviceId: item.deviceId, ...extra,
    })
    switch (item.kind) {
      case 'system_created':
      case 'system_adopted': {
        if (!systemId) break
        const adopted = item.kind === 'system_adopted'
        const name = clip(p.name, 200)
        await upsertSystem(conn, {
          systemId, name, nameRank: name ? (adopted ? NAME_ADOPTED : NAME_OWN) : NAME_NONE, nameAt: at, nameItem: item.id,
          prefix: clip(p.prefix, 16), area: clip(p.area, 64), createdBy: clip(p.created_by, 200), createdUserId: item.userId, createdDeviceId: item.deviceId,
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
      case 'host_created': {
        if (!hostId) break
        const name = clip(p.machine_name, 255)
        await upsertHost(conn, hostRow(name ? { machineName: name, nameAt: at, nameItem: item.id } : {}))
        await addFingerprints(conn, hostId, p.fingerprints)
        await addAddress(conn, hostId, p.address, at)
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
        await upsertHost(conn, hostRow(name ? { machineName: name, nameAt: at, nameItem: item.id } : {}))
        break
      }
      case 'host_reached': {
        // A core connected to the host's machine at `at`. The labels are the core's own and untrusted: a value that
        // would be refused as a device label is not stored (the item still counts as a sighting of the host).
        if (!hostId) break
        await upsertHost(conn, hostRow({}))
        await addReach(conn, hostId, p, at, item.id)
        break
      }
      case 'host_assigned':
      case 'host_unassigned':
        if (!hostId || !systemId) break
        // Only this pair changes: a placement in another system, and a stale item about this one, are not touched.
        await upsertHost(conn, hostRow({}))
        await upsertPlacements(conn, [{ hostId, systemId, assigned: item.kind === 'host_assigned', at, item: item.id }])
        await upsertSystem(conn, systemSeen(systemId, at))
        // The system's visibility for the uploader no longer comes from facts (they carry no system): an assignment is the sign.
        if (item.kind === 'host_assigned') await conn.insert(kbSystemUser).values({ systemId, userId: item.userId }).onConflictDoNothing()
        break
    }
  }
}

const INSTANCE = /^[A-Za-z0-9-]{1,64}$/

/** One core's connection to a host; the later (`at`, `item`) of the same core wins. */
async function addReach(conn: Conn, hostId: string, p: Record<string, unknown>, at: Date, itemId: number): Promise<void> {
  const instance = typeof p.instance === 'string' && INSTANCE.test(p.instance) ? p.instance : null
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
export async function purgeSystems(conn: Conn, systemIds: string[]): Promise<void> {
  if (systemIds.length === 0) return
  const facts = conn.select({ id: kbFact.factId }).from(kbFact).where(inArray(kbFact.systemId, systemIds))
  await conn.delete(kbFactGone).where(inArray(kbFactGone.factId, facts))
  await conn.delete(kbFact).where(inArray(kbFact.systemId, systemIds))
  await conn.delete(kbAgentFact).where(inArray(kbAgentFact.systemId, systemIds))
  await conn.delete(kbNote).where(inArray(kbNote.systemId, systemIds))
  await conn.delete(kbDocumentVersion).where(inArray(kbDocumentVersion.systemId, systemIds))
  await conn.delete(kbSystemUser).where(inArray(kbSystemUser.systemId, systemIds))
  await conn.delete(kbSystem).where(inArray(kbSystem.systemId, systemIds))
  await conn.delete(registryPlacement).where(inArray(registryPlacement.systemId, systemIds))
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

/** Those of `systemIds` that have a tombstone. */
export async function deletedAmong(conn: Conn, systemIds: string[]): Promise<string[]> {
  if (systemIds.length === 0) return []
  const rows = await conn.select({ id: registrySystemDeleted.systemId }).from(registrySystemDeleted).where(inArray(registrySystemDeleted.systemId, systemIds))
  return rows.map((r) => r.id)
}
