// Queries of the issue views (GET /api/manager/issues...). The model is the table `beads_issue`, folded from the events and
// full exports of every database (server/lib/models/beads.ts); the events of one issue are read from `sync_item`.
import { and, asc, desc, eq, gte, ilike, isNull, lte, sql } from 'drizzle-orm'
import { beadsDatabase, beadsIssue, registrySystem, syncItem } from '../../db/schema'
import { HOSTS_MOVED } from '../models/registry'
import { isRecord } from '../models/util'
import { namesOf, NotFound, own, refNamesOf, registryVisible, type Scope } from './common'
import { systemIn, workspaceParam } from '../workspaces'
import { contains, flag, integer, iso, known, listParams, pageOf, text, time, timeEnd, type Query } from './params'

const SORTS = ['updated_at', 'created_at', 'closed_at', 'priority', 'status', 'title', 'assignee', 'id'] as const
const FILTERS = ['workspace', 'system', 'database', 'device', 'status', 'priority', 'assignee', 'type', 'label', 'q', 'include_deleted', 'updated_from', 'updated_to'] as const

type Row = typeof beadsIssue.$inferSelect

function present(row: Row, who: Awaited<ReturnType<typeof namesOf>>, refs: Awaited<ReturnType<typeof refNamesOf>>) {
  return {
    device: who.device(row.deviceId),
    database_id: row.databaseId,
    system_id: row.systemId,
    system_name: refs.system(row.systemId),
    ...refs.systemMark(row.systemId),
    system_name_hidden: refs.systemHidden(row.systemId),
    prefix: row.prefix,
    issue_id: row.issueId,
    title: row.title,
    status: row.status,
    priority: row.priority,
    type: row.issueType,
    assignee: row.assignee,
    labels: Array.isArray(row.labels) ? row.labels : [],
    created_by: row.createdBy,
    created_at: iso(row.createdAt),
    updated_at: iso(row.updatedAt),
    closed_at: iso(row.closedAt),
    deleted: row.deleted,
    uploaded_by: who.user(row.userId),
  }
}

export async function listIssues(scope: Scope, query: Query) {
  known(query, FILTERS)
  const p = listParams(query, SORTS, 'updated_at')
  const [system, database, dev, status, assignee, type, label, q] = ['system', 'database', 'device', 'status', 'assignee', 'type', 'label', 'q'].map((n) => text(query, n))
  const priority = integer(query, 'priority', 0, 9)
  const from = time(query, 'updated_from')
  const to = timeEnd(query, 'updated_to')
  const workspace = await workspaceParam(scope.db, query)
  // Issues of the databases of systems in scope; those of an area or the general database belong to no workspace and show only without a filter.
  const where = and(
    workspace ? systemIn(workspace, beadsIssue.systemId) : undefined,
    own(scope, beadsIssue.userId),
    flag(query, 'include_deleted') ? undefined : eq(beadsIssue.deleted, false),
    system ? eq(beadsIssue.systemId, system) : undefined,
    database ? eq(beadsIssue.databaseId, database) : undefined,
    dev ? eq(beadsIssue.deviceId, dev) : undefined,
    status ? eq(beadsIssue.status, status) : undefined,
    priority !== undefined ? eq(beadsIssue.priority, priority) : undefined,
    assignee ? eq(beadsIssue.assignee, assignee) : undefined,
    type ? eq(beadsIssue.issueType, type) : undefined,
    label ? sql`${beadsIssue.labels} @> ${JSON.stringify([label])}::jsonb` : undefined,
    q ? ilike(beadsIssue.title, contains(q)) : undefined,
    from ? gte(beadsIssue.updatedAt, from) : undefined,
    to ? lte(beadsIssue.updatedAt, to) : undefined,
  )
  const column = {
    updated_at: beadsIssue.updatedAt, created_at: beadsIssue.createdAt, closed_at: beadsIssue.closedAt, priority: beadsIssue.priority,
    status: beadsIssue.status, title: beadsIssue.title, assignee: beadsIssue.assignee, id: beadsIssue.issueId,
  }[p.sort]
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [count]] = await Promise.all([
    scope.db
      .select()
      .from(beadsIssue)
      .where(where)
      .orderBy(sql`${direction(column)} nulls last`, asc(beadsIssue.deviceId), asc(beadsIssue.databaseId), asc(beadsIssue.issueId))
      .limit(p.limit)
      .offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(beadsIssue).where(where),
  ])
  const [who, refs] = await Promise.all([namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId)), refNamesOf(scope, rows.map((r) => r.systemId), [])])
  return pageOf(rows.map((r) => present(r, who, refs)), count?.n ?? 0, p)
}

/**
 * Where a deleted issue went when its host was moved to another system: from the pairs `[old, new]` of the latest `hosts_moved`
 * record of the same device that names it. Null when no move took it, or when the caller may not read the system it went to
 * (nothing then says that it went anywhere). `available`: the server holds the new issue and the caller may read it.
 */
async function movedTo(scope: Scope, row: Row) {
  if (!row.deleted || !row.systemId) return null
  const records = await scope.db.select({ payload: syncItem.payload }).from(syncItem)
    .where(and(eq(syncItem.stream, 'audit'), eq(syncItem.subject, row.systemId), eq(syncItem.kind, HOSTS_MOVED), eq(syncItem.deviceId, row.deviceId), isNull(syncItem.rejectedRule)))
    .orderBy(desc(syncItem.number))
  for (const { payload } of records) {
    const data = isRecord(payload) && isRecord(payload.data) ? payload.data : null
    const to = typeof data?.to === 'string' ? data.to.toLowerCase() : null
    const pair = Array.isArray(data?.issues) ? data.issues.find((p): p is [string, string] => Array.isArray(p) && p[0] === row.issueId && typeof p[1] === 'string') : undefined
    if (!to || !pair) continue
    const [system] = await scope.db.select({ id: registrySystem.systemId }).from(registrySystem).where(and(eq(registrySystem.systemId, to), registryVisible(scope)))
    if (!system) return null
    const databaseId = `system:${to}`
    const [copy] = await scope.db.select({ id: beadsIssue.issueId }).from(beadsIssue)
      .where(and(eq(beadsIssue.deviceId, row.deviceId), eq(beadsIssue.databaseId, databaseId), eq(beadsIssue.issueId, pair[1]), own(scope, beadsIssue.userId)))
    const refs = await refNamesOf(scope, [to], [])
    return { system_id: to, system_name: refs.system(to), ...refs.systemMark(to), database_id: databaseId, issue_id: pair[1], available: !!copy }
  }
  return null
}

/** One issue with its events (oldest first), a page of them: `page` and `limit` page the events. */
export async function issueDetail(scope: Scope, deviceId: string, databaseId: string, issueId: string, query: Query) {
  known(query, [])
  const p = listParams(query, ['number'] as const, 'number', 'asc')
  const [row] = await scope.db
    .select()
    .from(beadsIssue)
    .where(and(eq(beadsIssue.deviceId, deviceId), eq(beadsIssue.databaseId, databaseId), eq(beadsIssue.issueId, issueId), own(scope, beadsIssue.userId)))
  if (!row) throw new NotFound('issue not found')
  const [database] = await scope.db.select().from(beadsDatabase).where(and(eq(beadsDatabase.deviceId, deviceId), eq(beadsDatabase.databaseId, databaseId)))
  const where = and(eq(syncItem.stream, 'beads'), eq(syncItem.deviceId, deviceId), eq(syncItem.subject, databaseId), sql`${syncItem.payload}->>'issue_id' = ${issueId}`)
  const direction = p.order === 'asc' ? asc : desc
  const [events, [count]] = await Promise.all([
    scope.db.select().from(syncItem).where(where).orderBy(direction(syncItem.number)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(syncItem).where(where),
  ])
  const [who, refs] = await Promise.all([namesOf(scope.db, [row.userId], [row.deviceId]), refNamesOf(scope, [row.systemId], [])])
  return {
    v: 1,
    issue: present(row, who, refs),
    // For a deleted issue whose host was moved; null otherwise (see `movedTo`).
    moved_to: await movedTo(scope, row),
    database: database ? { database_id: database.databaseId, system_id: database.systemId, scope: database.scope, prefix: database.prefix, journal_position: database.lastSeq, last_export_id: database.lastExportId } : null,
    events: pageOf(
      events.map((e) => {
        const payload = isRecord(e.payload) ? e.payload : {}
        return {
          number: e.number,
          received_at: iso(e.receivedAt),
          seq: typeof payload.seq === 'number' ? payload.seq : null,
          ts: typeof payload.ts === 'string' ? payload.ts : null,
          op: typeof payload.op === 'string' ? payload.op : null,
          actor: typeof payload.actor === 'string' ? payload.actor : null,
          // What `bd events tail` printed, with the issue as it was after the change; absent for a refused or withheld item.
          record: payload.record ?? null,
          withheld: payload.withheld ?? null,
          rejected_rule: e.rejectedRule,
        }
      }),
      count?.n ?? 0,
      p,
    ),
  }
}
