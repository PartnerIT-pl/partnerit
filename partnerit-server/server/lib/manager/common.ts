// What the manager endpoints share: whose data the caller may see, and the names behind identifiers.
import { and, eq, exists, inArray, isNotNull, ne, or, sql, type SQL } from 'drizzle-orm'
import { alias, type PgColumn } from 'drizzle-orm/pg-core'
import type { Db } from '../db'
import { device, recordOwner, registryHost, registryPlacement, registrySystem, user } from '../../db/schema'
import { effectiveOf } from '../workspaces'

/** Managers and administrators see everything; an operator sees what they uploaded themselves. */
export interface Scope {
  db: Db
  userId: string
  all: boolean
}

/** The condition that limits a table to the caller's own uploads (none for a manager). */
export const own = (scope: Scope, column: PgColumn): SQL | undefined => (scope.all ? undefined : eq(column, scope.userId))

export interface Named {
  id: string
  name: string | null
}

/** A device with the labels it reported at registration (`host` and `account` are untrusted text). */
export interface NamedDevice extends Named {
  host: string | null
  account: string | null
}

/** `{id, name}` of users and devices, for the identifiers of a page of rows. A deleted user or device keeps its id and has no name. */
export async function namesOf(db: Db, userIds: Iterable<string | null>, deviceIds: Iterable<string | null>) {
  const users = [...new Set([...userIds].filter((id): id is string => !!id))]
  const devices = [...new Set([...deviceIds].filter((id): id is string => !!id))]
  const userRows = users.length ? await db.select({ id: user.id, name: user.name }).from(user).where(inArray(user.id, users)) : []
  const deviceRows = devices.length ? await db.select({ id: device.clientId, name: device.name, host: device.host, account: device.account }).from(device).where(inArray(device.clientId, devices)) : []
  const userName = new Map(userRows.map((r) => [r.id, r.name]))
  const deviceRow = new Map(deviceRows.map((r) => [r.id, r]))
  return {
    user: (id: string | null): Named | null => (id ? { id, name: userName.get(id) ?? null } : null),
    device: (id: string | null): NamedDevice | null => {
      if (!id) return null
      const row = deviceRow.get(id)
      return { id, name: row?.name ?? null, host: row?.host ?? null, account: row?.account ?? null }
    },
  }
}

/**
 * The identifiers of the systems a user may read in the manager's views, as a subquery: those the user reported first
 * (`kb_system_user`, filled only for the first reporter, see `applyOwners` in server/lib/models/apply.ts) and those whose
 * description the user's devices downloaded (`registry_download`: the description is open to every device by design, and a
 * download is logged and listed for the managers, so it is the way another person's system is attached; a download stops counting
 * when the user's own `system_deleted` item for the system is later than their last download). An item that only
 * names a system, or places a host in it, gives its sender no right to read it.
 */
export const readableSystemIds = (userId: string): SQL =>
  sql`(select system_id from kb_system_user where user_id = ${userId} union select d.system_id from registry_download d where d.user_id = ${userId}
    and not exists (select 1 from sync_item i where i.user_id = ${userId} and i.stream = 'registry' and i.kind = 'system_deleted' and lower(i.subject) = lower(d.system_id)
      and i.received_at >= (select max(x.at) from registry_download x where x.user_id = ${userId} and x.system_id = d.system_id)))`

/** Which of the systems the caller may read (see `readableSystemIds`): all of them for a manager. */
export async function readableAmong(scope: Scope, systemIds: Iterable<string>): Promise<Set<string>> {
  const ids = [...new Set(systemIds)]
  if (scope.all || ids.length === 0) return new Set(ids)
  const { rows } = await scope.db.execute<{ id: string }>(sql`select r.system_id as id from ${readableSystemIds(scope.userId)} r where ${inArray(sql`r.system_id`, ids)}`)
  return new Set(rows.map((r) => r.id))
}

/** The systems of the registry the caller may read: all for a manager; for an operator see `readableSystemIds`. */
export const registryVisible = (scope: Scope): SQL | undefined => (scope.all ? undefined : inArray(registrySystem.systemId, readableSystemIds(scope.userId)))

/**
 * The host records the caller may read the name of: all for a manager; for an operator the records they reported first
 * (`record_owner`), and those placed (by their first reporter) in a system the caller may read. Naming a host, giving it a fact or
 * placing it in a system of one's own gives no right to it.
 */
export const hostRecordsVisible = (scope: Scope): SQL | undefined =>
  scope.all
    ? undefined
    : or(
      inArray(registryHost.hostId, scope.db.select({ id: recordOwner.recordId }).from(recordOwner).where(and(eq(recordOwner.kind, 'host'), eq(recordOwner.userId, scope.userId)))),
      inArray(
        registryHost.hostId,
        scope.db.select({ id: registryPlacement.hostId }).from(registryPlacement)
          .where(and(eq(registryPlacement.assigned, true), inArray(registryPlacement.systemId, readableSystemIds(scope.userId)))),
      ),
    )

/**
 * What tells a named system from another of the same name: `namesake`, whether another system the caller may read has the same
 * name (without regard to case; names repeat between workspaces), and `workspace`, the one it is shown in. Computed here, over
 * all systems, because the pages' own list holds only the most recently seen ones. A system the caller may not read, or one
 * without a name, has neither; a namesake the caller may not read is not told of.
 */
export async function namesakesOf(scope: Scope, systemIds: Iterable<string>) {
  const ids = [...new Set(systemIds)]
  const other = alias(registrySystem, 'namesake')
  const rows = ids.length
    ? await scope.db
      .select({
        id: registrySystem.systemId,
        workspace: registrySystem.workspaceId,
        namesake: exists(scope.db.select({ one: sql`1` }).from(other).where(and(
          ne(other.systemId, registrySystem.systemId), sql`lower(${other.name}) = lower(${registrySystem.name})`, scope.all ? undefined : inArray(other.systemId, readableSystemIds(scope.userId)),
        ))).mapWith(Boolean),
      })
      .from(registrySystem)
      .where(and(inArray(registrySystem.systemId, ids), isNotNull(registrySystem.name), registryVisible(scope)))
    : []
  const effective = await effectiveOf(scope.db, rows.map((r) => r.workspace))
  const byId = new Map(rows.map((r) => [r.id, { namesake: r.namesake, workspace: effective(r.workspace) }]))
  return (id: string): { namesake: boolean; workspace: string | null } => byId.get(id) ?? { namesake: false, workspace: null }
}

const NO_SYSTEM = '00000000-0000-0000-0000-000000000000'

/** A reference as the application wrote it, with and without its `system:` or `host:` prefix. */
const bare = (ref: string, prefix: string) => (ref.startsWith(prefix) ? ref.slice(prefix.length) : ref)

/**
 * The names behind the `system` and `host` references of a page of rows (audit records, incidents, issues, facts). A
 * reference is free text the application wrote; it is looked up as it is and without a `system:` / `host:` prefix. The
 * name of a system or a host is given only where the caller may read it in the registry (see `registryVisible`): an
 * operator gets no name of a system somebody else made, and the row keeps its identifier. Unknown or hidden: null.
 *
 * `systemHidden` tells the two apart for a system: true when the caller may not read the system of the reference, whatever
 * the registry holds about it, so it says nothing about whether the system exists or has a name.
 */
export async function refNamesOf(scope: Scope, systemRefs: Iterable<string | null>, hostRefs: Iterable<string | null>) {
  const systems = [...new Set([...systemRefs].filter((r): r is string => !!r))]
  const hosts = [...new Set([...hostRefs].filter((r): r is string => !!r))]
  const systemIds = [...new Set(systems.flatMap((r) => [r, bare(r, 'system:')]))]
  const hostIds = [...new Set(hosts.flatMap((r) => [r, bare(r, 'host:')]))]
  const [readable, systemRows, hostRows] = await Promise.all([
    readableAmong(scope, systemIds),
    systemIds.length ? scope.db.select({ id: registrySystem.systemId, name: registrySystem.name }).from(registrySystem).where(and(inArray(registrySystem.systemId, systemIds), registryVisible(scope))) : [],
    hostIds.length ? scope.db.select({ id: registryHost.hostId, name: sql<string | null>`coalesce(${registryHost.givenName}, ${registryHost.machineName})`, kind: registryHost.kind }).from(registryHost).where(and(inArray(registryHost.hostId, hostIds), hostRecordsVisible(scope))) : [],
  ])
  const marks = await namesakesOf(scope, systemRows.map((r) => r.id))
  const systemName = new Map(systemRows.map((r) => [r.id, r.name]))
  const hostName = new Map(hostRows.map((r) => [r.id, r.name]))
  const hostKind = new Map(hostRows.map((r) => [r.id, r.kind]))
  return {
    system: (ref: string | null): string | null => (ref ? (systemName.get(ref) ?? systemName.get(bare(ref, 'system:')) ?? null) : null),
    /** What a row says beside `system_name` (see `namesakesOf`). */
    systemMark: (ref: string | null): { system_namesake: boolean; system_workspace: string | null } => {
      const { namesake, workspace } = marks(ref === null ? '' : systemName.has(ref) ? ref : bare(ref, 'system:'))
      return { system_namesake: namesake, system_workspace: workspace }
    },
    // The nil identifier is "no system": it has no name to hide.
    systemHidden: (ref: string | null): boolean => !!ref && bare(ref, 'system:') !== NO_SYSTEM && !readable.has(ref) && !readable.has(bare(ref, 'system:')),
    host: (ref: string | null): string | null => (ref ? (hostName.get(ref) ?? hostName.get(bare(ref, 'host:')) ?? null) : null),
    /** `host`, `cluster` or `cloud_account`, under the same reading right as the name; null when unknown or hidden. */
    hostKind: (ref: string | null): string | null => (ref ? (hostKind.get(ref) ?? hostKind.get(bare(ref, 'host:')) ?? null) : null),
  }
}

export class NotFound extends Error {}
