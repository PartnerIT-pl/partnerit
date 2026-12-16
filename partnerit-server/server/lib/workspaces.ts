// Workspaces as the server reads them: the tree, the filter `workspace=<id>` of the manager's lists and the download of a device.
// The models are folded from the `registry` stream (server/lib/models/registry.ts). Nothing is deleted when a workspace is: a
// deleted workspace is a tombstone (`registry_workspace_deleted`) and its members keep the identifier they were given, so the tree
// is resolved here, at reading, by the one function `resolve` (the same rules as `systems/src/workspace.rs` of the application).
//
// A workspace is known when its creation has arrived (a row with `created_item`) or it has a tombstone. An identifier that is not
// known is "No workspace", and as the scope of a filter it contains nothing: it never means "everything".
import { asc, isNotNull, or, sql, type SQL } from 'drizzle-orm'
import type { Db } from './db'
import { registryHost, registryLaunchWorkspace, registryPlacement, registrySystem, registryWorkspace, registryWorkspaceDeleted } from '../db/schema'
import { iso, text, type Query } from './manager/params'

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
 * They are added in the order of (time, id), earliest first, and an edge is skipped when its target already leads back to `id`
 * (itself included), so two moves that make a cycle leave the later one out, whatever order the items arrived in.
 */
export function resolve(workspaces: TreeWorkspace[], tombstones: TreeTombstone[]): Tree {
  const dead = new Map(tombstones.map((t) => [t.id, t]))
  const alive = new Map(workspaces.filter((w) => !dead.has(w.id)).map((w) => [w.id, w]))
  const candidates: Array<{ id: string; to: string; at: number }> = []
  for (const w of alive.values()) if (w.parent !== null) candidates.push({ id: w.id, to: w.parent, at: w.parentAt })
  for (const t of dead.values()) if (t.movedTo !== null) candidates.push({ id: t.id, to: t.movedTo, at: t.deletedAt })
  candidates.sort((a, b) => (before([a.at, a.id], [b.at, b.id]) ? -1 : before([b.at, b.id], [a.at, a.id]) ? 1 : 0))
  const edge = new Map<string, string>()
  const leadsTo = (from: string, target: string): boolean => {
    const seen = new Set<string>()
    for (let at: string | undefined = from; at !== undefined && !seen.has(at); at = edge.get(at)) {
      if (at === target) return true
      seen.add(at)
    }
    return false
  }
  for (const c of candidates) if (!leadsTo(c.to, c.id)) edge.set(c.id, c.to)
  const known = (id: string) => alive.has(id) || dead.has(id)
  const within = (id: string | null | undefined, scope: string): boolean => {
    if (!id || !known(scope)) return false
    const seen = new Set<string>()
    for (let at: string | undefined = id; at !== undefined && !seen.has(at); at = edge.get(at)) {
      if (at === scope) return true
      seen.add(at)
    }
    return false
  }
  return {
    effective(id) {
      const seen = new Set<string>()
      for (let at: string | undefined = id ?? undefined; at !== undefined && !seen.has(at); at = edge.get(at)) {
        if (alive.has(at)) return at
        if (!dead.has(at)) return null
        seen.add(at)
      }
      return null
    },
    within,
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
  const conversations = sql`(select ${registryLaunchWorkspace.conversation} from ${registryLaunchWorkspace} where ${some(registryLaunchWorkspace.workspaceId)})`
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

/**
 * An audit record or an incident is in a workspace when any of three holds: its system is a system in scope, its host is a host
 * in scope, or its conversation was started in a workspace in scope. (A bare address in the server column is not matched.)
 */
export const recordInWorkspace = (scope: WorkspaceScope, columns: { system: unknown; host: unknown; conversation: unknown }): SQL =>
  or(systemRefIn(scope, columns.system), hostRefIn(scope, columns.host), sql`${columns.conversation} in ${scope.conversations}`)!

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
  const parentOf = (id: string): string | null => {
    const r = byId.get(id)
    return r?.parentId ? tree.effective(r.parentId) : null
  }
  const pathOf = (id: string): string[] => {
    const names: string[] = []
    const seen = new Set<string>()
    for (let at: string | null = id; at !== null && !seen.has(at); at = parentOf(at)) {
      seen.add(at)
      names.unshift(byId.get(at)?.name ?? '')
    }
    return names
  }
  const items = live.map((r) => ({ workspace_id: r.workspaceId, name: r.name ?? '', parent_id: parentOf(r.workspaceId), path: pathOf(r.workspaceId), created_by: r.createdBy, created_at: iso(r.createdAt) }))
  items.sort((a, b) => (a.path.join('\u0000') < b.path.join('\u0000') ? -1 : a.path.join('\u0000') > b.path.join('\u0000') ? 1 : a.workspace_id < b.workspace_id ? -1 : 1))
  return { v: 1, items }
}
