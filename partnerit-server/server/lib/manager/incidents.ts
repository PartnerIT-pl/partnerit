// Queries of the incident views (GET /api/manager/incidents...). The model is the table `incident` (server/lib/models/incidents.ts).
import { and, asc, desc, eq, gte, lte, sql, type SQL } from 'drizzle-orm'
import { incident, syncItem } from '../../db/schema'
import { recordInWorkspace, workspaceParam, type WorkspaceScope } from '../workspaces'
import { namesOf, NotFound, own, refNamesOf, type Scope } from './common'
import { iso, known, listParams, oneOf, pageOf, ParamError, text, time, timeEnd, type Query } from './params'
import { INCIDENT_STATES, type IncidentContext } from '../models/incidents'
import { isRecord } from '../models/util'

const STATES = [...INCIDENT_STATES, 'rejected'] as const
const REACH = ['yes', 'no', 'unknown'] as const
const SORTS = ['detected_at', 'received_at', 'state', 'rule', 'route', 'user'] as const

/** The state a page shows: an incident item the intake refused is `rejected`. */
const shownState = sql<string>`case when ${incident.rejectedRule} is not null then 'rejected' else ${incident.state} end`

type Row = typeof incident.$inferSelect

/**
 * The context of an incident (what the person in the window sees around it, secret replaced by its marker). The list
 * carries what a row needs (the tool, what became of the command, the subject and whether there is an excerpt); the detail also the excerpt itself
 * and, without one, the reason, and who allowed a blocked message with the value to be sent. Stored values were checked when they were folded; an older shape reads as absent.
 */
function contextOf(row: Row, full: boolean) {
  const c: IncidentContext = isRecord(row.context) ? row.context : {}
  const excerpt = c.excerpt ?? null
  return {
    agent_tool: c.agent_tool ?? null,
    command: c.command ?? null,
    subject: c.subject ?? null,
    has_excerpt: excerpt !== null,
    ...(full ? { excerpt, excerpt_missing: excerpt ? null : (c.excerpt_missing ?? null), sent_with_consent: c.sent_with_consent ?? null } : {}),
  }
}

function present(row: Row, who: Awaited<ReturnType<typeof namesOf>>, refs: Awaited<ReturnType<typeof refNamesOf>>, full = false) {
  return {
    device: who.device(row.deviceId),
    incident_id: row.incidentId,
    uploaded_by: who.user(row.userId),
    state: row.rejectedRule ? 'rejected' : row.state,
    rejected_rule: row.rejectedRule,
    detected_at: iso(row.detectedAt),
    received_at: iso(row.receivedAt),
    route: row.route,
    rule: row.rule,
    secret_type: row.secretType,
    user: row.whoUser,
    conversation: row.conversation,
    system: row.systemRef,
    system_name: refs.system(row.systemRef),
    ...refs.systemMark(row.systemRef),
    system_name_hidden: refs.systemHidden(row.systemRef),
    host: row.hostRef,
    host_name: refs.host(row.hostRef),
    // What `host` is: `host`, `cluster` or `cloud_account`.
    host_kind: refs.hostKind(row.hostRef),
    session: row.sessionRef,
    origin: { kind: row.originKind, tool: row.tool },
    occurrences: row.occurrences,
    reached: { model: row.reachModel, host: row.reachHost, disk: row.reachDisk },
    format: row.format,
    ...contextOf(row, full),
    decided_by: row.decidedBy,
    decided_at: iso(row.decidedAt),
  }
}

const FILTERS = ['workspace', 'state', 'rule', 'route', 'user', 'device', 'conversation', 'system', 'host', 'from', 'to', 'reached_model', 'reached_host', 'reached_disk'] as const

/** The conditions shared by the list and the summary. */
function conditions(scope: Scope, query: Query, period: boolean, workspace: WorkspaceScope | undefined): SQL[] {
  const state = oneOf(query, 'state', STATES)
  const rule = text(query, 'rule')
  const route = text(query, 'route')
  const user = text(query, 'user')
  const dev = text(query, 'device')
  const conversation = text(query, 'conversation')
  const system = text(query, 'system')
  const host = text(query, 'host')
  const from = time(query, 'from')
  const to = timeEnd(query, 'to')
  const model = oneOf(query, 'reached_model', REACH)
  const hostReach = oneOf(query, 'reached_host', REACH)
  const disk = oneOf(query, 'reached_disk', REACH)
  if (from && to && from > to) throw new ParamError('from is after to', 'from_after_to')
  const all: Array<SQL | undefined> = [
    workspace ? recordInWorkspace(workspace, { system: incident.systemRef, host: incident.hostRef, conversation: incident.conversation, user: incident.userId }, scope) : undefined,
    own(scope, incident.userId),
    state === 'rejected' ? sql`${incident.rejectedRule} is not null` : state ? and(eq(incident.state, state), sql`${incident.rejectedRule} is null`) : undefined,
    rule ? eq(incident.rule, rule) : undefined,
    route ? eq(incident.route, route) : undefined,
    user ? eq(incident.whoUser, user) : undefined,
    dev ? eq(incident.deviceId, dev) : undefined,
    conversation ? eq(incident.conversation, conversation) : undefined,
    system ? eq(incident.systemRef, system) : undefined,
    host ? eq(incident.hostRef, host) : undefined,
    period && from ? gte(incident.detectedAt, from) : undefined,
    period && to ? lte(incident.detectedAt, to) : undefined,
    model ? eq(incident.reachModel, model) : undefined,
    hostReach ? eq(incident.reachHost, hostReach) : undefined,
    disk ? eq(incident.reachDisk, disk) : undefined,
  ]
  return all.filter((c): c is SQL => c !== undefined)
}

export async function listIncidents(scope: Scope, query: Query) {
  known(query, FILTERS)
  const p = listParams(query, SORTS, 'detected_at')
  const where = and(...conditions(scope, query, true, await workspaceParam(scope.db, query)))
  const column = { detected_at: incident.detectedAt, received_at: incident.receivedAt, state: shownState, rule: incident.rule, route: incident.route, user: incident.whoUser }[p.sort]
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [count]] = await Promise.all([
    scope.db.select().from(incident).where(where).orderBy(sql`${direction(column)} nulls last`, asc(incident.deviceId), asc(incident.incidentId)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(incident).where(where),
  ])
  const [who, refs] = await Promise.all([namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId)), refNamesOf(scope, rows.map((r) => r.systemRef), rows.map((r) => r.hostRef))])
  return pageOf(rows.map((r) => present(r, who, refs)), count?.n ?? 0, p)
}

export async function incidentDetail(scope: Scope, deviceId: string, incidentId: string) {
  const [row] = await scope.db.select().from(incident).where(and(eq(incident.deviceId, deviceId), eq(incident.incidentId, incidentId), own(scope, incident.userId)))
  if (!row) throw new NotFound('incident not found')
  // The history is the stored items of the incident: the record, then every decision, in the order the device made them.
  const items = await scope.db
    .select()
    .from(syncItem)
    .where(and(eq(syncItem.stream, 'incidents'), eq(syncItem.deviceId, deviceId), eq(syncItem.subject, incidentId)))
    .orderBy(asc(syncItem.number))
  const [who, refs] = await Promise.all([namesOf(scope.db, [row.userId], [row.deviceId]), refNamesOf(scope, [row.systemRef], [row.hostRef])])
  return {
    v: 1,
    incident: present(row, who, refs, true),
    history: items.map((item) => {
      const state = isRecord(item.payload) ? item.payload.state : undefined
      const decided = isRecord(state) ? state : {}
      return {
        number: item.number,
        kind: item.kind,
        received_at: iso(item.receivedAt),
        state: item.rejectedRule ? 'rejected' : typeof decided.state === 'string' ? decided.state : typeof state === 'string' ? state : null,
        by: typeof decided.by === 'string' ? decided.by : null,
        at: typeof decided.at === 'string' ? decided.at : null,
        rejected_rule: item.rejectedRule,
      }
    }),
  }
}

/** Counts per state, rule, route, user and system for a period (by detection time; no period means all). */
export async function incidentSummary(scope: Scope, query: Query) {
  known(query, FILTERS)
  const where = and(...conditions(scope, query, true, await workspaceParam(scope.db, query)))
  const group = async (expression: SQL) =>
    (
      await scope.db
        .select({ key: sql<string | null>`${expression}`, count: sql<number>`count(*)::int` })
        .from(incident)
        .where(where)
        .groupBy(expression)
        .orderBy(sql`count(*) desc`, sql`${expression} asc nulls last`)
        .limit(100)
    ).map((r) => ({ key: r.key, count: r.count }))
  const [total, byState, byRule, byRoute, byUser, bySystem] = await Promise.all([
    scope.db.select({ n: sql<number>`count(*)::int`, occurrences: sql<number>`coalesce(sum(${incident.occurrences}), 0)::int` }).from(incident).where(where),
    group(shownState),
    group(sql`${incident.rule}`),
    group(sql`${incident.route}`),
    group(sql`${incident.whoUser}`),
    group(sql`${incident.systemRef}`),
  ])
  return {
    v: 1,
    from: iso(time(query, 'from')),
    to: iso(timeEnd(query, 'to')),
    total: total[0]?.n ?? 0,
    occurrences: total[0]?.occurrences ?? 0,
    by_state: byState,
    by_rule: byRule,
    by_route: byRoute,
    by_user: byUser,
    by_system: bySystem,
  }
}
