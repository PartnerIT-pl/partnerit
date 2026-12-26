// Workspaces as the server reads them: the tree, the filter `workspace=<id>` of the manager's lists and the download of a device.
// The models are folded from the `registry` stream (server/lib/models/registry.ts). Nothing is deleted when a workspace is: a
// deleted workspace is a tombstone (`registry_workspace_deleted`) and its members keep the identifier they were given, so the tree
// is resolved here, at reading, by the one function `resolve` (the same rules as `systems/src/workspace.rs` of the application).
//
// A workspace is known when its creation has arrived (a row with `created_item`) or it has a tombstone. An identifier that is not
// known is "No workspace", and as the scope of a filter it contains nothing: it never means "everything".
import { asc, isNotNull, or, sql, type SQL } from 'drizzle-orm'
import type { Db } from './db'
import { hostRecordsVisible, type Scope as Reader } from './manager/common'
import { registryAddress, registryHost, registryLaunchWorkspace, registryPlacement, registrySystem, registryWorkspace, registryWorkspaceDeleted } from '../db/schema'
import { iso, text, type Query } from './manager/params'
import { MAX_WORKSPACE_CHAIN } from './constants'

/** A live workspace, as `resolve` takes it: the parent it was last given and when (milliseconds since the epoch). */
export interface TreeWorkspace {
  id: string
  parent: string | null
  parentAt: number
}

/** A deleted workspace: where its members go, and when it was deleted. */
export interface TreeTombstone {
  id: string
  movedTo: string | null
  deletedAt: number
}

export interface Tree {
  /** The workspace a stored identifier is shown in: the first live one on the way up, past tombstones. Null: "No workspace". */
  effective(id: string | null | undefined): string | null
  /** Whether the walk from the stored identifier `id`, tombstones included, meets `scope`. False for a scope that is not known. */
  within(id: string | null | undefined, scope: string): boolean
  /** The live workspace above `id` by the edges that are used (deleted ones passed over), or null at the top. */
  above(id: string): string | null
  /** Whether the workspace is live (created, not deleted). */
  live(id: string): boolean
  /** Whether the identifier is a live workspace or has a tombstone. */
  known(id: string): boolean
  /** The identifiers (live and deleted) whose walk meets `scope`, the scope included; empty for an unknown scope. */
  idsWithin(scope: string): string[]
}

const before = (a: [number, string], b: [number, string]) => a[0] < b[0] || (a[0] === b[0] && a[1] < b[1])

/**
 * The tree of workspaces. Edges are `id -> parent` for a live workspace and `id -> moved_to` for a tombstone, each with its time.
 * They are added in the order of (time, id), earliest first. An edge is skipped when its target already leads back to `id`
 * (itself included), so two moves that make a cycle leave the later one out, whatever order the items arrived in, and when
 * it would make a chain of more than `MAX_WORKSPACE_CHAIN` workspaces (deleted ones included), which no person makes (the application
 * stops at 8 levels). Every walk is therefore at most that long and the whole is linear in the number of rows.
 */
export function resolve(workspaces: TreeWorkspace[], tombstones: TreeTombstone[]): Tree {
  const dead = new Map(tombstones.map((t) => [t.id, t]))
  const alive = new Map(workspaces.filter((w) => !dead.has(w.id)).map((w) => [w.id, w]))
  const candidates: Array<{ id: string; to: string; at: number }> = []
  for (const w of alive.values()) if (w.parent !== null) candidates.push({ id: w.id, to: w.parent, at: w.parentAt })
  for (const t of dead.values()) if (t.movedTo !== null) candidates.push({ id: t.id, to: t.movedTo, at: t.deletedAt })
  candidates.sort((a, b) => (before([a.at, a.id], [b.at, b.id]) ? -1 : before([b.at, b.id], [a.at, a.id]) ? 1 : 0))
  const edge = new Map<string, string>()
  // The workspaces from a node down to its deepest descendant, itself included; a node nobody was put under has 1.
  const height = new Map<string, number>()
  const heightOf = (id: string) => height.get(id) ?? 1
  const leadsTo = (from: string, target: string): boolean => {
    let at: string | undefined = from
    for (let steps = 0; at !== undefined && steps <= MAX_WORKSPACE_CHAIN; steps++, at = edge.get(at)) if (at === target) return true
    return false
  }
  const chainAbove = (from: string): number => {
    let n = 0
    for (let at: string | undefined = from; at !== undefined && n <= MAX_WORKSPACE_CHAIN; at = edge.get(at)) n++
    return n
  }
  for (const c of candidates) {
    if (leadsTo(c.to, c.id) || chainAbove(c.to) + heightOf(c.id) > MAX_WORKSPACE_CHAIN) continue
    edge.set(c.id, c.to)
    // The ancestors are at least one taller than what is below them, so the climb stops at the first that already is.
    let taller = heightOf(c.id) + 1
    for (let at: string | undefined = c.to; at !== undefined && heightOf(at) < taller; at = edge.get(at), taller++) height.set(at, taller)
  }
  const known = (id: string) => alive.has(id) || dead.has(id)
  const within = (id: string | null | undefined, scope: string): boolean => {
    if (!id || !known(scope)) return false
    let steps = 0
    for (let at: string | undefined = id; at !== undefined && steps <= MAX_WORKSPACE_CHAIN; at = edge.get(at), steps++) if (at === scope) return true
    return false
  }
  return {
    effective(id) {
      let steps = 0
      for (let at: string | undefined = id ?? undefined; at !== undefined && steps <= MAX_WORKSPACE_CHAIN; at = edge.get(at), steps++) {
        if (alive.has(at)) return at
        if (!dead.has(at)) return null
      }
      return null
    },
    within,
    above(id) {
      const up = edge.get(id)
      return up === undefined ? null : this.effective(up)
    },
    live: (id) => alive.has(id),
    known,
    idsWithin: (scope) => [...new Set([...alive.keys(), ...dead.keys()])].filter((id) => within(id, scope)).sort(),
  }
}

/** The live workspaces and the tombstones as stored. A row whose creation has not arrived is no workspace yet. */
export async function loadWorkspaces(db: Db) {
  const [rows, deleted] = await Promise.all([
    db.select().from(registryWorkspace).where(isNotNull(registryWorkspace.createdItem)).orderBy(asc(registryWorkspace.workspaceId)),
    db.select().from(registryWorkspaceDeleted).orderBy(asc(registryWorkspaceDeleted.workspaceId)),
  ])
  return { rows, deleted }
}

/** The tree, read from the database (at most some hundred rows). */
export async function loadTree(db: Db): Promise<Tree> {
  const { rows, deleted } = await loadWorkspaces(db)
  return resolve(
    rows.map((r) => ({ id: r.workspaceId, parent: r.parentId, parentAt: r.parentAt.getTime() })),
    deleted.map((d) => ({ id: d.workspaceId, movedTo: d.movedTo, deletedAt: d.deletedAt.getTime() })),
  )
}

/** The identifier of a workspace in a query: a UUID as the application writes it, or anything of the same bounded text. */
export const MAX_WORKSPACE_REF = 64

/** What a filter by workspace selects, as conditions on the columns the lists use (see `workspaceFilter`). */
export interface WorkspaceScope {
  /** The workspace asked for. */
  id: string
  /** Whether it exists (live or deleted). An unknown one selects nothing. */
  known: boolean
  /** The identifiers whose members are in the scope: the workspace, its sub-workspaces, and deleted ones that led into them. */
  ids: string[]
  /** Systems in scope: those whose stored workspace is one of `ids`. A subquery of system ids. */
  systems: SQL
  /** Host records in scope: placed in a system in scope, or in no system and given a workspace of `ids`. A subquery of host ids. */
  hosts: SQL
  /** Conversations an agent started in a workspace of `ids`. A subquery. */
  conversations: SQL
}

/** The scope of the query parameter `workspace=<id>`, or undefined when the parameter is absent. */
export async function workspaceParam(db: Db, query: Query): Promise<WorkspaceScope | undefined> {
  const id = text(query, 'workspace', MAX_WORKSPACE_REF)
  return id === undefined ? undefined : workspaceFilter(db, id)
}

const list = (ids: string[]) => sql.join(ids.map((id) => sql`${id}`), sql`, `)

/**
 * The one function the lists use for `workspace=<id>`: loads the tree, resolves it and gives the identifiers in scope, with the
 * conditions as subqueries so that each list adds them to its own `where`. The rights of the caller are not touched here: the
 * filter only narrows.
 */
export async function workspaceFilter(db: Db, id: string): Promise<WorkspaceScope> {
  const tree = await loadTree(db)
  const ids = tree.idsWithin(id)
  // An empty list matches nothing: `in ()` is not valid SQL, and a scope that is unknown must not select everything.
  const some = (column: SQL | unknown) => (ids.length === 0 ? sql`false` : sql`${column} in (${list(ids)})`)
  const systems = sql`(select ${registrySystem.systemId} from ${registrySystem} where ${some(registrySystem.workspaceId)})`
  const hosts = sql`(
    select ${registryPlacement.hostId} from ${registryPlacement} where ${registryPlacement.assigned} and ${registryPlacement.systemId} in ${systems}
    union
    select ${registryHost.hostId} from ${registryHost} where ${some(registryHost.workspaceId)}
      and ${registryHost.hostId} not in (select ${registryPlacement.hostId} from ${registryPlacement} where ${registryPlacement.assigned})
  )`
  const conversations = sql`(select ${registryLaunchWorkspace.conversation}, ${registryLaunchWorkspace.userId} from ${registryLaunchWorkspace} where ${some(registryLaunchWorkspace.workspaceId)})`
  return { id, known: tree.known(id), ids, systems, hosts, conversations }
}

/** `column in (the systems in scope)`; the column holds a bare system id. */
export const systemIn = (scope: WorkspaceScope, column: unknown): SQL => sql`${column} in ${scope.systems}`

/** `column in (the hosts in scope)`; the column holds a bare host id. */
export const hostIn = (scope: WorkspaceScope, column: unknown): SQL => sql`${column} in ${scope.hosts}`

/**
 * A condition on a column of audit records or incidents that holds a system reference as the application wrote it: the bare
 * identifier or with its `system:` prefix.
 */
export const systemRefIn = (scope: WorkspaceScope, column: unknown): SQL => sql`(${column} in ${scope.systems} or ${column} in (select 'system:' || s from ${scope.systems} as t(s)))`

/** The same for a host reference, bare or with its `host:` prefix. */
export const hostRefIn = (scope: WorkspaceScope, column: unknown): SQL => sql`(${column} in ${scope.hosts} or ${column} in (select 'host:' || h from ${scope.hosts} as t(h)))`

/** The host of `host:port`; a bare host and `[v6]:port` as they are (`host_part` of the window, crates/services/src/workspaces.rs). */
const hostPart = (address: SQL | unknown): SQL => sql`regexp_replace(${address}, '^([^:]*):[0-9]+$', '\\1')`

/** The columns of an audit record or an incident that say where it was made. */
export interface PlacedColumns {
  system: unknown
  host: unknown
  conversation: unknown
  user: unknown
  /** The server's address as an audit record carries it (`host` or `host:port`). An incident has none: its `host` is the address. */
  server?: unknown
}

/**
 * The record is about an address of a host in scope, and nothing else says where it was made: it names no system and no host of
 * the registry, and its conversation was not started in a workspace. As in the window, the address counts with and without
 * the port, and the place of an incident may be the origin of a page. Only when nothing else says it, because private addresses
 * repeat between customers: a record that names its system would otherwise appear in the workspace of another one. An address
 * of hosts in two workspaces puts such a record in both, as in the window: which of the two it was is not known. Only the
 * addresses of host records the reader may read count, or the filter would tell where a host of somebody else is.
 */
function addressIn(scope: WorkspaceScope, columns: PlacedColumns, reader: Reader): SQL {
  const visible = hostRecordsVisible(reader)
  const addresses = sql`(
    select lower(${registryAddress.address}) from ${registryAddress} where ${registryAddress.hostId} in ${scope.hosts}
      and ${registryAddress.hostId} in (select ${registryHost.hostId} from ${registryHost}${visible ? sql` where ${visible}` : sql``})
  )`
  const place = columns.server === undefined
    ? sql`split_part(regexp_replace(lower(${columns.host}), '^[^/]*://', ''), '/', 1)`
    : sql`lower(${columns.server})`
  const exact = columns.server === undefined ? hostPart(place) : place
  return sql`(${columns.system} is null
    and not exists (select 1 from ${registryHost} where ${columns.host} in (${registryHost.hostId}, 'host:' || ${registryHost.hostId}))
    and not exists (select 1 from ${registryLaunchWorkspace} where ${registryLaunchWorkspace.conversation} = ${columns.conversation} and ${registryLaunchWorkspace.userId} = ${columns.user})
    and (${exact} in ${addresses} or ${exact} in (select ${hostPart(sql`a`)} from ${addresses} as t(a))))`
}

/**
 * An audit record or an incident is in a workspace when its system is a system in scope, its host is a host in scope, its
 * conversation was started in a workspace in scope (by the word of the same user), or, when none of these is said, its server's
 * address is one of a host in scope (`addressIn`).
 */
export const recordInWorkspace = (scope: WorkspaceScope, columns: PlacedColumns, reader: Reader): SQL =>
  or(systemRefIn(scope, columns.system), hostRefIn(scope, columns.host), sql`(${columns.conversation}, ${columns.user}) in ${scope.conversations}`, addressIn(scope, columns, reader))!

/** The effective workspace (an identifier or null) of the stored identifiers, for the rows of a page. */
export async function effectiveOf(db: Db, stored: Iterable<string | null>): Promise<(id: string | null) => string | null> {
  const any = [...stored].some((id) => id !== null)
  if (!any) return () => null
  const tree = await loadTree(db)
  return (id) => tree.effective(id)
}

// ---- the tree for the filter and the download ----

/** The most rows of each list in one download. A tree is a few hundred rows (a person's act is limited to 500); more is cut and said so. */
export const DOWNLOAD_MAX = { workspaces: 5000, deleted: 5000, systems: 20000 } as const

/**
 * GET /api/sync/registry/workspaces: what a core needs to merge the workspaces of the organisation. The live workspaces with their
 * two fields and when each was set, the tombstones, and the workspace each system was given (and when, `workspace_id` null: taken
 * out), for the systems where somebody set it. Workspaces of host records without a system are not here: host ids belong to one core.
 */
export async function downloadWorkspaces(db: Db) {
  const { rows, deleted } = await loadWorkspaces(db)
  const gone = new Set(deleted.map((d) => d.workspaceId))
  const live = rows.filter((r) => !gone.has(r.workspaceId))
  const systems = await db
    .select({ systemId: registrySystem.systemId, workspaceId: registrySystem.workspaceId, at: registrySystem.workspaceAt })
    .from(registrySystem)
    .where(isNotNull(registrySystem.workspaceItem))
    .orderBy(asc(registrySystem.systemId))
    .limit(DOWNLOAD_MAX.systems + 1)
  return {
    v: 1,
    workspaces: live.slice(0, DOWNLOAD_MAX.workspaces).map((r) => ({
      workspace_id: r.workspaceId, name: r.name ?? '', parent_id: r.parentId, name_at: iso(r.nameAt), parent_at: iso(r.parentAt), created_at: iso(r.createdAt), created_by: r.createdBy,
    })),
    deleted: deleted.slice(0, DOWNLOAD_MAX.deleted).map((d) => ({ workspace_id: d.workspaceId, moved_to: d.movedTo, deleted_at: iso(d.deletedAt) })),
    systems: systems.slice(0, DOWNLOAD_MAX.systems).map((s) => ({ system_id: s.systemId, workspace_id: s.workspaceId, at: iso(s.at) })),
    truncated: live.length > DOWNLOAD_MAX.workspaces || deleted.length > DOWNLOAD_MAX.deleted || systems.length > DOWNLOAD_MAX.systems,
  }
}

/**
 * GET /api/manager/knowledge/workspaces: the tree for the page's filter. Every workspace that is live, with its parent as it is
 * resolved (a parent that was deleted is replaced by the first live workspace above it) and the path of names from the top.
 */
export async function listWorkspaces(db: Db) {
  const { rows, deleted } = await loadWorkspaces(db)
  const tree = resolve(
    rows.map((r) => ({ id: r.workspaceId, parent: r.parentId, parentAt: r.parentAt.getTime() })),
    deleted.map((d) => ({ id: d.workspaceId, movedTo: d.movedTo, deletedAt: d.deletedAt.getTime() })),
  )
  const live = rows.filter((r) => tree.live(r.workspaceId))
  const byId = new Map(live.map((r) => [r.workspaceId, r]))
  // The parent by the edges the tree uses, so that no path is longer than the chain bound and none runs in a circle.
  const parentOf = (id: string): string | null => tree.above(id)
  // A path is the parent's path and the name, kept per workspace, so each is built once.
  const paths = new Map<string, string[]>()
  const pathOf = (id: string): string[] => {
    const known = paths.get(id)
    if (known) return known
    const parent = parentOf(id)
    const path = [...(parent === null ? [] : pathOf(parent)), byId.get(id)?.name ?? '']
    paths.set(id, path)
    return path
  }
  const items = live.map((r) => {
    const path = pathOf(r.workspaceId)
    return { key: path.join('\u0000'), item: { workspace_id: r.workspaceId, name: r.name ?? '', parent_id: parentOf(r.workspaceId), path, created_by: r.createdBy, created_at: iso(r.createdAt) } }
  })
  items.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : a.item.workspace_id < b.item.workspace_id ? -1 : 1))
  return { v: 1, items: items.map((x) => x.item) }
}
