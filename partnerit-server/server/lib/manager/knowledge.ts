// Queries of the knowledge-base views (GET /api/manager/knowledge/...). The models are the tables kb_system, kb_host,
// kb_fact, kb_note and kb_document_version (server/lib/models/apply.ts, from the application's change list).
//
// The current value of a key is the latest stored version of the fact of that host and key (by collection time, then
// by item) from the first reporter of the host or of the system, unless a later complete run reported the key gone. A host belongs to every system it is currently placed in
// (`registry_placement`) and to the nil system while it has none. Its facts are shown in each of its systems; its notes
// only in the system they were written in (`kb_note.system_id`), and a system never shows notes of another system.
// Names, prefixes and areas of systems and the machine names, addresses and fingerprints of hosts come from the
// registry stream (server/lib/registry.ts) and are added to the answers when known (null or empty otherwise). The
// application uploads no text of a document: only its hash, its size and the notes.
import { and, asc, count, desc, eq, getTableColumns, ilike, inArray, isNull, like, not, notInArray, or, sql, type SQL } from 'drizzle-orm'
import type { PgColumn } from 'drizzle-orm/pg-core'
import type { Db } from '../db'
import { kbAgentFact, kbDocumentVersion, kbFact, kbHost, kbNote, kbSystem, recordOwner, registryHost, registryPlacement, registrySystem } from '../../db/schema'
import { ACCESS_PREFIX, groupAccess, isAccessKey, isCleared, isConnectionCollector, type AccessEntry, type AccessFactInput } from '../models/access'
import { isRecord } from '../models/util'
import { stands, statedBy } from '../stated-by'
import { systemIn, workspaceParam } from '../workspaces'
import { collisionsOf, duplicateOf, hostInSystem, hostsOf, placedAnywhere, placedIn, placesOf, registryOf } from '../registry'
import { isProduction, outsideScope, placementsOf, recordMarks, scopesIn, valueInScope } from '../clusters'
import { namesakesOf, namesOf, NotFound, own, readableSystemIds, refNamesOf, type Scope } from './common'
import { contains, flag, iso, known, listParams, pageOf, text, type Query } from './params'

/** The system id the application uses for hosts that belong to no system and for areas. */
export const UNASSIGNED_SYSTEM_ID = '00000000-0000-0000-0000-000000000000'

/** The hosts the caller may see: all for a manager, those they have facts of for an operator. */
const hostsMine = (scope: Scope): SQL | undefined =>
  scope.all
    ? undefined
    : or(
      inArray(kbHost.hostId, scope.db.select({ id: kbFact.hostId }).from(kbFact).where(eq(kbFact.userId, scope.userId))),
      inArray(kbHost.hostId, scope.db.select({ id: kbAgentFact.hostId }).from(kbAgentFact).where(and(eq(kbAgentFact.userId, scope.userId), eq(kbAgentFact.retracted, false)))),
    )

/** The hosts of a system (the nil system: those without any system) that the caller may see. */
const hostsWhere = (scope: Scope, systemId: string): SQL | undefined => and(hostInSystem(scope.db, kbHost.hostId, systemId), hostsMine(scope))

/** The user who reported the host or the system first comes before everybody else, whatever time the others wrote. */
const ownersFirst = (userId: PgColumn, hostId: PgColumn, systemId: string | null): SQL => sql`(${statedBy(userId, hostId, systemId === UNASSIGNED_SYSTEM_ID ? null : systemId)}) desc`

/** The agents' facts nobody took back, as `systemId` shows them to the caller. */
const standsFor = (scope: Scope, systemId: string): SQL => stands(systemId === UNASSIGNED_SYSTEM_ID ? null : systemId, scope.all ? null : scope.userId)

/**
 * The current version of every (host, key) of the hosts in `where` (a condition on `kb_fact.host_id`), gone or not: the latest
 * of the first reporter of the host or of `systemId` (null: of the host), and only for a key they never stated the latest of
 * another user, which the answers mark (`other_reporter`).
 */
function currentFacts(scope: Scope, systemId: string | null, where: SQL | undefined) {
  return scope.db
    .selectDistinctOn([kbFact.hostId, kbFact.key], getTableColumns(kbFact))
    .from(kbFact)
    .where(and(own(scope, kbFact.userId), where))
    .orderBy(kbFact.hostId, kbFact.key, ownersFirst(kbFact.userId, kbFact.hostId, systemId), desc(kbFact.collectedAt), desc(kbFact.itemId))
    .as('current_fact')
}

/**
 * The agents' current fact of every (host, key) of the hosts in `where` (a condition on `kb_agent_fact.host_id`) as shown in
 * `systemId`: a fact of that placement, or a fact of the host in every system (the nil system id); of the two the later wins,
 * except that the person's own fact of a key wins over an agent's (the access entries of a host show every source). The first
 * reporter of the host or of the system comes before the other users, as in `currentFacts`. What was taken back is left out.
 */
function currentAgentFacts(scope: Scope, systemId: string, where: SQL | undefined) {
  return scope.db
    .selectDistinctOn([kbAgentFact.hostId, kbAgentFact.key], getTableColumns(kbAgentFact))
    .from(kbAgentFact)
    .where(and(inArray(kbAgentFact.systemId, systemId === UNASSIGNED_SYSTEM_ID ? [systemId] : [systemId, UNASSIGNED_SYSTEM_ID]), own(scope, kbAgentFact.userId), standsFor(scope, systemId), where))
    // The person's own fact of a key comes before an agent's (their precedence, as in the application), then the later one.
    .orderBy(kbAgentFact.hostId, kbAgentFact.key, ownersFirst(kbAgentFact.userId, kbAgentFact.hostId, systemId), desc(kbAgentFact.person), desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId))
    .as('current_agent_fact')
}

/** One value in a form that compares: a scalar as its text (an agent writes `5432`, a collector may keep a number), anything else as JSON. */
function comparable(value: unknown): string {
  if (typeof value === 'string') return value.trim()
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return JSON.stringify(value ?? null)
}

/** Whether an agent's value and a collector's value of one key say the same (a difference is shown as a conflict). */
export const sameValue = (agent: unknown, collected: unknown): boolean => comparable(agent) === comparable(collected)

/** The document ids `host:<id>` of the hosts that have no system (a subquery). */
const unplacedHostDocuments = (db: Db) => db.select({ id: sql<string>`'host:' || ${kbHost.hostId}` }).from(kbHost).where(notInArray(kbHost.hostId, placedAnywhere(db)))

/**
 * The documents of a system's view: its own document and the host documents of the hosts placed in it. For the nil
 * system: the documents that belong to no system (areas) and the documents of hosts without one. Decided by document,
 * never by the system column of a document version: a host document is regenerated with the nil system.
 */
function documentsOf(db: Db, column: PgColumn, systemId: string): SQL {
  if (systemId === UNASSIGNED_SYSTEM_ID) return or(and(not(like(column, 'host:%')), not(like(column, 'system:%'))), inArray(column, unplacedHostDocuments(db)))!
  const hostDocuments = db.select({ id: sql<string>`'host:' || ${registryPlacement.hostId}` }).from(registryPlacement).where(and(eq(registryPlacement.assigned, true), eq(registryPlacement.systemId, systemId)))
  return or(eq(column, `system:${systemId}`), inArray(column, hostDocuments))!
}

const systemVisible = (scope: Scope, systemId: string) =>
  scope.all ? sql`true` : sql`${systemId} in ${readableSystemIds(scope.userId)}`

const SYSTEM_SORTS = ['last_seen_at', 'first_seen_at', 'system_id'] as const

export async function listSystems(scope: Scope, query: Query) {
  known(query, ['q', 'workspace'])
  const p = listParams(query, SYSTEM_SORTS, 'last_seen_at')
  const q = text(query, 'q')
  const workspace = await workspaceParam(scope.db, query)
  const where = and(
    workspace ? systemIn(workspace, kbSystem.systemId) : undefined,
    scope.all ? undefined : inArray(kbSystem.systemId, readableSystemIds(scope.userId)),
    q
      ? or(
        ilike(kbSystem.systemId, contains(q)),
        inArray(kbSystem.systemId, scope.db.select({ id: registrySystem.systemId }).from(registrySystem).where(or(ilike(registrySystem.name, contains(q)), ilike(registrySystem.prefix, contains(q))))),
      )
      : undefined,
  )
  const column = { last_seen_at: kbSystem.lastSeenAt, first_seen_at: kbSystem.firstSeenAt, system_id: kbSystem.systemId }[p.sort]
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [total]] = await Promise.all([
    scope.db.select().from(kbSystem).where(where).orderBy(direction(column), asc(kbSystem.systemId)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: count() }).from(kbSystem).where(where),
  ])
  const counts = await systemCounts(scope, rows.map((r) => r.systemId))
  const registry = await registryOf(scope.db, rows.map((r) => r.systemId))
  const marks = await namesakesOf(scope, rows.map((r) => r.systemId))
  return pageOf(
    rows.map((r) => ({
      system_id: r.systemId,
      ...registry(r.systemId),
      namesake: marks(r.systemId).namesake,
      unassigned: r.systemId === UNASSIGNED_SYSTEM_ID,
      first_seen_at: iso(r.firstSeenAt),
      last_seen_at: iso(r.lastSeenAt),
      ...(counts.get(r.systemId) ?? { hosts: 0, records: 0, current_facts: 0, documents: 0, notes: 0 }),
    })),
    total?.n ?? 0,
    p,
  )
}

/** Whether a host record is a cluster or a cloud account. A record the registry does not know is a machine. */
const isTarget = sql<boolean>`coalesce(${registryHost.kind}, 'host') <> 'host'`

/** The numbers of a system; `hosts` counts the machines and `records` the clusters and cloud accounts. */
async function systemCounts(scope: Scope, ids: string[]) {
  const out = new Map<string, { hosts: number; records: number; current_facts: number; documents: number; notes: number }>()
  if (ids.length === 0) return out
  const of = (id: string) => out.get(id) ?? out.set(id, { hosts: 0, records: 0, current_facts: 0, documents: 0, notes: 0 }).get(id)!
  const db = scope.db
  const real = ids.filter((id) => id !== UNASSIGNED_SYSTEM_ID)
  const nil = ids.includes(UNASSIGNED_SYSTEM_ID)
  const placed = and(eq(registryPlacement.assigned, true), inArray(registryPlacement.systemId, real))
  if (real.length) {
    const hosts = await db.select({ id: registryPlacement.systemId, target: isTarget, n: count() }).from(registryPlacement)
      .innerJoin(kbHost, eq(kbHost.hostId, registryPlacement.hostId)).leftJoin(registryHost, eq(registryHost.hostId, registryPlacement.hostId))
      .where(and(placed, hostsMine(scope))).groupBy(registryPlacement.systemId, isTarget)
    for (const r of hosts) of(r.id)[r.target ? 'records' : 'hosts'] = r.n
    const cur = currentFacts(scope, null, inArray(kbFact.hostId, placedIn(db, real)))
    const facts = await db.select({ id: registryPlacement.systemId, n: count() }).from(cur)
      .innerJoin(registryPlacement, eq(registryPlacement.hostId, cur.hostId)).where(and(placed, isNull(cur.goneAt))).groupBy(registryPlacement.systemId)
    for (const r of facts) of(r.id).current_facts = r.n
    // A system sees only its part of a cluster or an account: the count leaves out what its scope does not cover.
    for (const id of real) {
      const scopes = await scopesIn(db, id)
      if (scopes.size === 0) continue
      const outside = await outsideScope(db, scopes, id, kbFact.hostId, kbFact.key)
      const scoped = currentFacts(scope, id, and(inArray(kbFact.hostId, placedIn(db, [id])), outside ? not(outside) : undefined))
      of(id).current_facts = (await db.select({ n: count() }).from(scoped).where(isNull(scoped.goneAt)))[0]?.n ?? 0
    }
    // A system's documents: its own, and those of the hosts placed in it (by document, see documentsOf).
    const own_ = await db.select({ id: kbDocumentVersion.documentId }).from(kbDocumentVersion)
      .where(and(inArray(kbDocumentVersion.documentId, real.map((id) => `system:${id}`)), own(scope, kbDocumentVersion.userId))).groupBy(kbDocumentVersion.documentId)
    for (const r of own_) of(r.id.slice('system:'.length)).documents += 1
    const hostDocs = await db.select({ id: registryPlacement.systemId, n: sql<number>`count(distinct ${kbDocumentVersion.documentId})::int` }).from(kbDocumentVersion)
      .innerJoin(registryPlacement, sql`${kbDocumentVersion.documentId} = 'host:' || ${registryPlacement.hostId}`).where(and(placed, own(scope, kbDocumentVersion.userId))).groupBy(registryPlacement.systemId)
    for (const r of hostDocs) of(r.id).documents += r.n
    // Notes: those of the system's document and those its hosts have in it; `kb_note.system_id` is the system either way.
    const systemNotes = await db.select({ id: kbNote.systemId, n: count() }).from(kbNote)
      .where(and(inArray(kbNote.systemId, real), sql`${kbNote.documentId} = 'system:' || ${kbNote.systemId}`, own(scope, kbNote.userId), isNull(kbNote.deletedAt))).groupBy(kbNote.systemId)
    for (const r of systemNotes) of(r.id).notes += r.n
    const hostNotes = await db.select({ id: kbNote.systemId, n: count() }).from(kbNote)
      .innerJoin(registryPlacement, and(sql`${kbNote.documentId} = 'host:' || ${registryPlacement.hostId}`, eq(registryPlacement.systemId, kbNote.systemId)))
      .where(and(placed, own(scope, kbNote.userId), isNull(kbNote.deletedAt))).groupBy(kbNote.systemId)
    for (const r of hostNotes) of(r.id).notes += r.n
  }
  if (nil) {
    const nilId = UNASSIGNED_SYSTEM_ID
    const unplaced = await db.select({ target: isTarget, n: count() }).from(kbHost).leftJoin(registryHost, eq(registryHost.hostId, kbHost.hostId)).where(hostsWhere(scope, nilId)).groupBy(isTarget)
    for (const r of unplaced) of(nilId)[r.target ? 'records' : 'hosts'] = r.n
    const cur = currentFacts(scope, nilId, hostInSystem(db, kbFact.hostId, nilId))
    of(nilId).current_facts = (await db.select({ n: count() }).from(cur).where(isNull(cur.goneAt)))[0]?.n ?? 0
    of(nilId).documents = (await db.select({ n: sql<number>`count(distinct ${kbDocumentVersion.documentId})::int` }).from(kbDocumentVersion)
      .where(and(eq(kbDocumentVersion.systemId, nilId), documentsOf(db, kbDocumentVersion.documentId, nilId), own(scope, kbDocumentVersion.userId))))[0]?.n ?? 0
    of(nilId).notes = (await db.select({ n: count() }).from(kbNote).where(and(eq(kbNote.systemId, nilId), documentsOf(db, kbNote.documentId, nilId), own(scope, kbNote.userId), isNull(kbNote.deletedAt))))[0]?.n ?? 0
  }
  return out
}

type FactRow = typeof kbFact.$inferSelect
type AgentFactRow = typeof kbAgentFact.$inferSelect
type Names = Awaited<ReturnType<typeof namesOf>>
type RefNames = Awaited<ReturnType<typeof refNamesOf>>

const valueOf = (value: unknown): unknown => (isRecord(value) ? (value.v ?? null) : null)

/** What the page shows of an agent's fact: how and where it was learned, by whom and when. */
function presentAgent(row: AgentFactRow, who: Names) {
  return {
    fact_id: row.factId,
    value: valueOf(row.value),
    subject: row.subject,
    channel: row.channel,
    session: row.session,
    basis: row.basis,
    author: row.author,
    recorded_at: iso(row.recordedAt),
    device: who.device(row.deviceId),
    uploaded_by: who.user(row.userId),
  }
}

/** A key only an agent has recorded (the collectors have no current fact of it). */
function presentAgentOnly(row: AgentFactRow, who: Names, refs: RefNames) {
  return {
    source: 'agent' as const,
    agent: presentAgent(row, who),
    conflict: false,
    collected_value: null,
    fact_id: row.factId,
    host_id: row.hostId,
    host_name: refs.host(row.hostId),
    current: true,
    key: row.key,
    value: valueOf(row.value),
    collector: null,
    command: null,
    collected_at: iso(row.recordedAt),
    confidence: null,
    supersedes: null,
    gone_at: null,
    device: who.device(row.deviceId),
    uploaded_by: who.user(row.userId),
  }
}

function presentFact(row: FactRow, who: Names, refs: RefNames, current: boolean, agent: AgentFactRow | null = null) {
  // An emptied field of a way in is the person's "no value", not another value (`AgentFact::conflicts_with` of crates/kb/src/model.rs).
  const emptied = agent !== null && isAccessKey(row.key) && isCleared(valueOf(agent.value))
  const conflict = agent !== null && row.goneAt === null && !emptied && !sameValue(valueOf(agent.value), valueOf(row.value))
  return {
    // `collected`: the collector's fact, which wins for display. `agent` is the agent's fact of the same key, when there is one.
    source: 'collected' as const,
    agent: agent ? presentAgent(agent, who) : null,
    // The agent's value differs from the collector's current value: the page marks it and shows both (`value` stays the collector's).
    conflict,
    collected_value: conflict ? valueOf(row.value) : null,
    fact_id: row.factId,
    host_id: row.hostId,
    host_name: refs.host(row.hostId),
    // Whether this is the current version of its (host, key): always true unless `history=1`, which lists older versions too.
    current,
    key: row.key,
    value: valueOf(row.value),
    collector: row.collector,
    command: row.command,
    collected_at: iso(row.collectedAt),
    confidence: row.confidence,
    supersedes: row.supersedes,
    gone_at: iso(row.goneAt),
    device: who.device(row.deviceId),
    uploaded_by: who.user(row.userId),
  }
}

const FACT_SORTS = ['key', 'collected_at'] as const

/**
 * The facts of one system: the current value of each key (or, with `history=1`, every stored version), with the command and
 * the time. Filters: host, key (exact), prefix (start of the key), q (part of the key), include_gone.
 *
 * The agents' facts (`kb_agent_fact`) are listed with them, one row per key. `source` is `collected` (a collector's fact;
 * it wins for display) or `agent` (a key only an agent recorded). `agent` carries the agent's fact when there is one
 * (value, subject, channel, session, basis, author, recorded_at); `conflict` is true, with `collected_value`, when the
 * agent's value differs from the collector's current one. A fact of the host (nil system) holds in each system it is in.
 * `history=1` lists the collectors' versions only.
 */
export async function listFacts(scope: Scope, systemId: string, query: Query, defaultLimit?: number) {
  known(query, ['host', 'key', 'prefix', 'q', 'history', 'include_gone'])
  const p = listParams(query, FACT_SORTS, 'key', 'asc')
  const limit = query.limit === undefined && defaultLimit ? defaultLimit : p.limit
  const page = { ...p, limit, offset: (p.page - 1) * limit }
  const [host, key, prefix, q] = ['host', 'key', 'prefix', 'q'].map((n) => text(query, n, 500))
  const history = flag(query, 'history')
  const includeGone = history || flag(query, 'include_gone')
  const filters = (hostColumn: PgColumn, keyColumn: PgColumn) => [
    host ? eq(hostColumn, host) : undefined,
    key ? eq(keyColumn, key) : undefined,
    prefix ? like(keyColumn, `${prefix.replace(/[\\%_]/g, '\\$&')}%`) : undefined,
    q ? ilike(keyColumn, contains(q)) : undefined,
  ]
  const direction = p.order === 'asc' ? asc : desc
  // A cluster or an account shows only the part this system has of it (its scope); the others' facts are not listed or counted.
  const scopes = await scopesIn(scope.db, systemId)
  const outside = await outsideScope(scope.db, scopes, systemId, kbFact.hostId, kbFact.key)
  const outsideAgent = await outsideScope(scope.db, scopes, systemId, kbAgentFact.hostId, kbAgentFact.key)
  const inScope = outside ? not(outside) : undefined
  const agentInScope = outsideAgent ? not(and(eq(kbAgentFact.systemId, UNASSIGNED_SYSTEM_ID), outsideAgent)!) : undefined
  // One entry per listed row: the collector's fact and/or the agent's fact of the key.
  let entries: Array<{ fact: FactRow | null; agent: AgentFactRow | null }>
  let total: number
  let currentIds: Set<string> | null = null
  if (history) {
    // The versions the collectors stored; the agents keep no versions.
    const where = and(hostInSystem(scope.db, kbFact.hostId, systemId), inScope, own(scope, kbFact.userId), ...filters(kbFact.hostId, kbFact.key))
    const column = p.sort === 'key' ? kbFact.key : kbFact.collectedAt
    let rows: FactRow[]
    ;[rows, total] = await Promise.all([
      scope.db.select(getTableColumns(kbFact)).from(kbFact).where(where)
        .orderBy(direction(column), asc(kbFact.hostId), desc(kbFact.collectedAt), desc(kbFact.itemId)).limit(page.limit).offset(page.offset),
      scope.db.select({ n: count() }).from(kbFact).where(where).then((r) => r[0]?.n ?? 0),
    ])
    entries = rows.map((fact) => ({ fact, agent: null }))
    if (rows.length) {
      // The versions on this page that are the latest of their host and key (among the facts the caller may read).
      const hosts = [...new Set(rows.map((r) => r.hostId))]
      const keys = [...new Set(rows.map((r) => r.key))]
      const cur = currentFacts(scope, systemId, and(inArray(kbFact.hostId, hosts), inArray(kbFact.key, keys)))
      currentIds = new Set((await scope.db.select({ id: cur.factId }).from(cur)).map((r) => r.id))
    }
  } else {
    // The current version of each key is picked among the facts of the host and key, then the filters on the key apply.
    // The agents' current facts of the same hosts are joined by (host, key): a key either side has is one row, and where both
    // have it the collector's fact is the row and the agent's is attached to it. A key the collector reported gone shows
    // the agent's fact alone (with include_gone the gone fact itself).
    const cur = currentFacts(scope, systemId, and(hostInSystem(scope.db, kbFact.hostId, systemId), inScope, ...filters(kbFact.hostId, kbFact.key)))
    const live = includeGone ? cur : scope.db.select().from(cur).where(isNull(cur.goneAt)).as('live_fact')
    const agents = currentAgentFacts(scope, systemId, and(hostInSystem(scope.db, kbAgentFact.hostId, systemId), agentInScope, ...filters(kbAgentFact.hostId, kbAgentFact.key)))
    const joined = and(eq(live.hostId, agents.hostId), eq(live.key, agents.key))
    const rowHost = sql<string>`coalesce(${live.hostId}, ${agents.hostId})`
    const rowKey = sql<string>`coalesce(${live.key}, ${agents.key})`
    const rowAt = sql<Date>`coalesce(${live.collectedAt}, ${agents.recordedAt})`
    const [pairs, counted] = await Promise.all([
      scope.db.select({ hostId: rowHost, key: rowKey }).from(live).fullJoin(agents, joined)
        .orderBy(direction(p.sort === 'key' ? rowKey : rowAt), asc(rowHost), asc(rowKey)).limit(page.limit).offset(page.offset),
      scope.db.select({ n: count() }).from(live).fullJoin(agents, joined).then((r) => r[0]?.n ?? 0),
    ])
    total = counted
    const hosts = [...new Set(pairs.map((r) => r.hostId))]
    const keys = [...new Set(pairs.map((r) => r.key))]
    const [facts, agentRows] = pairs.length
      ? await Promise.all([
        scope.db.select().from(live).where(and(inArray(live.hostId, hosts), inArray(live.key, keys))) as Promise<FactRow[]>,
        scope.db.select().from(agents).where(and(inArray(agents.hostId, hosts), inArray(agents.key, keys))) as Promise<AgentFactRow[]>,
      ])
      : [[], []]
    const at = (h: string, k: string) => `${h}\u0000${k}`
    const factBy = new Map(facts.map((f) => [at(f.hostId, f.key), f]))
    const agentBy = new Map(agentRows.map((a) => [at(a.hostId, a.key), a]))
    entries = pairs.map((r) => ({ fact: factBy.get(at(r.hostId, r.key)) ?? null, agent: agentBy.get(at(r.hostId, r.key)) ?? null }))
  }
  const users = entries.flatMap((e) => [e.fact?.userId, e.agent?.userId]).filter((u): u is string => !!u)
  const devices = entries.flatMap((e) => [e.fact?.deviceId, e.agent?.deviceId]).filter((d): d is string => !!d)
  const [who, refs] = await Promise.all([namesOf(scope.db, users, devices), refNamesOf(scope, [], entries.map((e) => (e.fact ?? e.agent)!.hostId))])
  // A value of somebody who reported neither the host nor the system first is marked: it is their word about another person's record.
  const hostIds = [...new Set(entries.map((e) => (e.fact ?? e.agent)!.hostId))]
  const owned = hostIds.length
    ? await scope.db.select({ kind: recordOwner.kind, id: recordOwner.recordId, userId: recordOwner.userId }).from(recordOwner)
      .where(or(and(eq(recordOwner.kind, 'host'), inArray(recordOwner.recordId, hostIds)), and(eq(recordOwner.kind, 'system'), eq(recordOwner.recordId, systemId))))
    : []
  const otherReporter = (row: FactRow | AgentFactRow) => !owned.some((o) => o.userId === row.userId && (o.kind === 'system' || o.id === row.hostId))
  // The rights of a context name the namespaces of the whole cluster: this system sees those of its scope and the cluster as a whole.
  const reduced = <T extends { key: string; host_id: string; value: unknown; collected_value: unknown; agent: { value: unknown } | null }>(row: T): T => {
    const s = scopes.get(row.host_id)
    return !s ? row : { ...row, value: valueInScope(row.key, row.value, s), collected_value: valueInScope(row.key, row.collected_value, s), agent: row.agent ? { ...row.agent, value: valueInScope(row.key, row.agent.value, s) } : null }
  }
  return pageOf(
    entries.map((e) => {
      const row = reduced(e.fact ? presentFact(e.fact, who, refs, currentIds ? currentIds.has(e.fact.factId) : true, e.agent) : presentAgentOnly(e.agent!, who, refs))
      // The agent's value may come from another person than the collector's beside it: each has its own mark.
      return { ...row, agent: row.agent && e.agent ? { ...row.agent, other_reporter: otherReporter(e.agent) } : null, other_reporter: otherReporter((e.fact ?? e.agent)!) }
    }),
    total,
    page,
  )
}

interface DocumentVersionRow {
  deviceId: string
  userId: string
  documentId: string
  systemId: string
  at: Date
  sha256: string | null
  bytes: number | null
  itemId: number
}

/** Versions of documents in order, numbered per document from 1. */
function numbered(rows: DocumentVersionRow[]) {
  const counters = new Map<string, number>()
  return rows.map((row) => {
    const version = (counters.get(row.documentId) ?? 0) + 1
    counters.set(row.documentId, version)
    return { ...row, version }
  })
}

const VERSION_ORDER = [asc(kbDocumentVersion.documentId), asc(kbDocumentVersion.at), asc(kbDocumentVersion.itemId)]

export async function systemDetail(scope: Scope, systemId: string, query: Query) {
  known(query, [])
  const [system] = await scope.db.select().from(kbSystem).where(and(eq(kbSystem.systemId, systemId), systemVisible(scope, systemId)))
  if (!system) throw new NotFound('system not found')
  const counts = (await systemCounts(scope, [systemId])).get(systemId) ?? { hosts: 0, records: 0, current_facts: 0, documents: 0, notes: 0 }
  const hostRows = await scope.db.select().from(kbHost).where(hostsWhere(scope, systemId)).orderBy(asc(kbHost.hostId)).limit(1000)
  const outside = await outsideScope(scope.db, await scopesIn(scope.db, systemId), systemId, kbFact.hostId, kbFact.key)
  const cur = currentFacts(scope, systemId, and(hostInSystem(scope.db, kbFact.hostId, systemId), outside ? not(outside) : undefined))
  const perHost = await scope.db
    .select({ id: cur.hostId, n: count() })
    .from(cur)
    .where(isNull(cur.goneAt))
    .groupBy(cur.hostId)
  const hostFacts = new Map(perHost.map((r) => [r.id, r]))
  const facts = await listFacts(scope, systemId, {}, 100)
  const versions = numbered(
    (await scope.db.select().from(kbDocumentVersion)
      .where(and(documentsOf(scope.db, kbDocumentVersion.documentId, systemId), systemId === UNASSIGNED_SYSTEM_ID ? eq(kbDocumentVersion.systemId, systemId) : undefined, own(scope, kbDocumentVersion.userId)))
      .orderBy(...VERSION_ORDER).limit(5000)) as DocumentVersionRow[],
  )
  const notes = await scope.db
    .select({ id: kbNote.documentId, n: count() })
    .from(kbNote)
    .where(and(eq(kbNote.systemId, systemId), documentsOf(scope.db, kbNote.documentId, systemId), own(scope, kbNote.userId), isNull(kbNote.deletedAt)))
    .groupBy(kbNote.documentId)
  const noteCount = new Map(notes.map((r) => [r.id, r.n]))
  const registry = (await registryOf(scope.db, [systemId]))(systemId)
  const { namesake } = (await namesakesOf(scope, [systemId]))(systemId)
  const hostIds = hostRows.map((h) => h.hostId)
  const [hostInfo, clones, placed, marks] = await Promise.all([hostsOf(scope.db, hostIds), duplicateOf(scope, hostIds), placementsOf(scope.db, hostIds, [systemId]), recordMarks(scope.db, hostIds)])
  // Every system of each host and the other records of the same machine in other systems, as far as the caller may read them:
  // what the page's "also in" column shows. One query each, for all hosts at once.
  const shared = hostIds.length ? ((await collisionsOf(scope.db, [systemId], { shared: true })).get(systemId)?.shared ?? []) : []
  const places = await placesOf(scope, hostIds, shared)
  const documents = new Map<string, { document_id: string; versions: number; notes: number; latest: { version: number; at: string | null; sha256: string | null; bytes: number | null } }>()
  for (const v of versions) {
    documents.set(v.documentId, {
      document_id: v.documentId,
      versions: v.version,
      notes: noteCount.get(v.documentId) ?? 0,
      latest: { version: v.version, at: iso(v.at), sha256: v.sha256, bytes: v.bytes },
    })
  }
  return {
    v: 1,
    system: { system_id: system.systemId, ...registry, namesake, unassigned: system.systemId === UNASSIGNED_SYSTEM_ID, first_seen_at: iso(system.firstSeenAt), last_seen_at: iso(system.lastSeenAt), ...counts },
    hosts: hostRows.map((h) => ({
      host_id: h.hostId,
      machine_name: hostInfo(h.hostId).machine_name,
      given_name: hostInfo(h.hostId).given_name,
      addresses: hostInfo(h.hostId).addresses,
      fingerprints: hostInfo(h.hostId).fingerprints,
      first_seen_at: iso(h.firstSeenAt),
      last_seen_at: iso(h.lastSeenAt),
      current_facts: hostFacts.get(h.hostId)?.n ?? 0,
      // A cluster or an account (`host` for a machine): its part of this system and the mark "production".
      kind: hostInfo(h.hostId).kind,
      provider: hostInfo(h.hostId).provider,
      identity: hostInfo(h.hostId).identity,
      authorities: hostInfo(h.hostId).authorities,
      scope: hostInfo(h.hostId).kind === 'host' ? null : (placed.get(h.hostId)?.[0]?.scope ?? { namespaces: [], regions: [], tags: {}, resource_groups: [] }),
      production: hostInfo(h.hostId).kind === 'host' ? null : { record: marks.get(h.hostId) ?? null, placement: placed.get(h.hostId)?.[0]?.mark ?? null, confirmed: isProduction(marks.get(h.hostId) ?? null, placed.get(h.hostId)?.[0]?.mark) },
      ...places.of(h.hostId, shared),
      duplicate_of: clones(h.hostId),
    })),
    // The first page of the current facts; GET .../systems/<id>/facts pages and filters them.
    facts: { total: facts.total, limit: facts.limit, items: facts.items },
    documents: [...documents.values()],
  }
}

type NoteRow = typeof kbNote.$inferSelect

function presentNote(row: NoteRow) {
  return { note_id: row.noteId, document_id: row.documentId, kind: row.kind, text: row.text, basis: row.basis, author: row.author, created_at: iso(row.createdAt), edited_at: iso(row.editedAt), refs: row.refs }
}

/** All versions of one document with its notes. */
export async function documentDetail(scope: Scope, documentId: string, query: Query) {
  known(query, [])
  const versions = numbered(
    (await scope.db.select().from(kbDocumentVersion).where(and(eq(kbDocumentVersion.documentId, documentId), own(scope, kbDocumentVersion.userId))).orderBy(...VERSION_ORDER).limit(2000)) as DocumentVersionRow[],
  )
  const notes = await scope.db.select().from(kbNote).where(and(eq(kbNote.documentId, documentId), own(scope, kbNote.userId), isNull(kbNote.deletedAt))).orderBy(asc(kbNote.createdAt), asc(kbNote.itemId)).limit(500)
  if (versions.length === 0 && notes.length === 0) throw new NotFound('document not found')
  // The system the document is of: the one its id names, else the one its first version was generated in.
  const systemId = documentId.startsWith('system:') ? documentId.slice('system:'.length) : (versions[0]?.systemId ?? null)
  const [who, refs] = await Promise.all([namesOf(scope.db, versions.map((v) => v.userId), versions.map((v) => v.deviceId)), refNamesOf(scope, [systemId], [])])
  return {
    v: 1,
    document_id: documentId,
    system_id: systemId,
    system_name: refs.system(systemId),
    ...refs.systemMark(systemId),
    system_name_hidden: refs.systemHidden(systemId),
    versions: versions.map((v) => presentVersion(v, who)),
    notes: notes.map(presentNote),
  }
}

function presentVersion(v: DocumentVersionRow & { version: number }, who: Awaited<ReturnType<typeof namesOf>>) {
  return { version: v.version, system_id: v.systemId, at: iso(v.at), sha256: v.sha256, bytes: v.bytes, device: who.device(v.deviceId), uploaded_by: who.user(v.userId) }
}

/** One version of a document: its hash and size, whether it differs from the version before, and the notes that existed by then. */
export async function documentVersion(scope: Scope, documentId: string, version: number, query: Query) {
  known(query, [])
  const all = numbered(
    (await scope.db.select().from(kbDocumentVersion).where(and(eq(kbDocumentVersion.documentId, documentId), own(scope, kbDocumentVersion.userId))).orderBy(...VERSION_ORDER).limit(2000)) as DocumentVersionRow[],
  )
  const found = all.find((v) => v.version === version)
  if (!found) throw new NotFound('document version not found')
  const previous = all.find((v) => v.version === version - 1)
  const notes = await scope.db
    .select()
    .from(kbNote)
    .where(and(eq(kbNote.documentId, documentId), own(scope, kbNote.userId), isNull(kbNote.deletedAt), sql`${kbNote.createdAt} <= ${found.at.toISOString()}::timestamp`))
    .orderBy(asc(kbNote.createdAt), asc(kbNote.itemId))
    .limit(500)
  const who = await namesOf(scope.db, [found.userId], [found.deviceId])
  return {
    v: 1,
    document_id: documentId,
    version: presentVersion(found, who),
    versions: all.length,
    previous: previous ? { version: previous.version, sha256: previous.sha256, bytes: previous.bytes } : null,
    changed: previous ? previous.sha256 !== found.sha256 : true,
    // The application uploads the hash and the size of a regenerated document, not its text.
    text: null,
    notes: notes.map(presentNote),
  }
}

/**
 * The ways into the hosts of a system (the access entries, key family `access.<protocol>[<id>].<field>`), grouped per host with the
 * sources of each field: the person's own facts, the facts of the collectors (a host's configuration, or a successful connection)
 * and the agents'. The precedence, the conflict and the outdated marks are those of the application (server/lib/models/access.ts).
 * Only hosts that have an entry are listed; a retired entry only with `include_retired=1`.
 */
export async function listAccess(scope: Scope, systemId: string, query: Query) {
  known(query, ['include_retired'])
  const includeRetired = flag(query, 'include_retired')
  const [system] = await scope.db.select().from(kbSystem).where(and(eq(kbSystem.systemId, systemId), systemVisible(scope, systemId)))
  if (!system) throw new NotFound('system not found')
  const hostRows = await scope.db.select({ id: kbHost.hostId }).from(kbHost).where(hostsWhere(scope, systemId)).orderBy(asc(kbHost.hostId)).limit(1000)
  const ids = hostRows.map((h) => h.id)
  if (!ids.length) return { v: 1, hosts: [] as Array<{ host_id: string; kind: string; provider: string | null; machine_name: string | null; given_name: string | null; entries: AccessEntry[] }> }
  const accessKey = (column: PgColumn) => like(column, `${ACCESS_PREFIX}%`)
  // Collected facts: one current fact per host and key (a configuration fact and a connection fact of one key take the place of each other).
  const cur = currentFacts(scope, systemId, and(inArray(kbFact.hostId, ids), accessKey(kbFact.key)))
  const collected = await scope.db.select().from(cur)
  // The agents' and the person's: one per host, key and author kind, as they hold in this system or for the host in every system.
  const agents = await scope.db
    .selectDistinctOn([kbAgentFact.hostId, kbAgentFact.key, kbAgentFact.person], getTableColumns(kbAgentFact))
    .from(kbAgentFact)
    .where(and(inArray(kbAgentFact.hostId, ids), accessKey(kbAgentFact.key), inArray(kbAgentFact.systemId, systemId === UNASSIGNED_SYSTEM_ID ? [systemId] : [systemId, UNASSIGNED_SYSTEM_ID]), own(scope, kbAgentFact.userId), standsFor(scope, systemId)))
    .orderBy(kbAgentFact.hostId, kbAgentFact.key, kbAgentFact.person, ownersFirst(kbAgentFact.userId, kbAgentFact.hostId, systemId), desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId))
  const scopes = await scopesIn(scope.db, systemId)
  const perHost = new Map<string, AccessFactInput[]>()
  const add = (hostId: string, input: AccessFactInput) => perHost.set(hostId, [...(perHost.get(hostId) ?? []), input])
  for (const f of collected) {
    add(f.hostId, {
      key: f.key, value: valueInScope(f.key, valueOf(f.value), scopes.get(f.hostId)), kind: isConnectionCollector(f.collector) ? 'connection' : 'configuration', at: f.collectedAt, basis: f.command, confidence: f.confidence, factId: f.factId, author: null, goneAt: f.goneAt,
    })
  }
  for (const f of agents) {
    add(f.hostId, { key: f.key, value: valueInScope(f.key, valueOf(f.value), scopes.get(f.hostId)), kind: f.person ? 'person' : 'agent', at: f.recordedAt, basis: f.basis, confidence: null, factId: f.factId, author: f.author, goneAt: null })
  }
  const info = await hostsOf(scope.db, [...perHost.keys()])
  return {
    v: 1,
    hosts: ids
      .filter((id) => perHost.has(id))
      .map((id) => ({ host_id: id, kind: info(id).kind, provider: info(id).provider, machine_name: info(id).machine_name, given_name: info(id).given_name, entries: groupAccess(perHost.get(id)!, includeRetired) }))
      .filter((h) => h.entries.length > 0),
  }
}
