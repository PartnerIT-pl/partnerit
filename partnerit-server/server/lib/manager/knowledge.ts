// Queries of the knowledge-base views (GET /api/manager/knowledge/...). The models are the tables kb_system, kb_host,
// kb_fact, kb_note and kb_document_version (server/lib/models/apply.ts, from the application's change list).
//
// The current value of a key is the latest stored version of the fact of that host and key (by collection time, then
// by item), unless a later complete run reported the key gone. A host belongs to every system it is currently placed in
// (`registry_placement`) and to the nil system while it has none. Its facts are shown in each of its systems; its notes
// only in the system they were written in (`kb_note.system_id`), and a system never shows notes of another system.
// Names, prefixes and areas of systems and the machine names, addresses and fingerprints of hosts come from the
// registry stream (server/lib/registry.ts) and are added to the answers when known (null or empty otherwise). The
// application uploads no text of a document: only its hash, its size and the notes.
import { and, asc, count, desc, eq, getTableColumns, ilike, inArray, isNull, like, not, notInArray, or, sql, type SQL } from 'drizzle-orm'
import type { PgColumn } from 'drizzle-orm/pg-core'
import type { Db } from '../db'
import { kbDocumentVersion, kbFact, kbHost, kbNote, kbSystem, kbSystemUser, registryPlacement, registrySystem } from '../../db/schema'
import { isRecord } from '../models/util'
import { collisionsOf, duplicateOf, hostInSystem, hostsOf, placedAnywhere, placedIn, registryOf } from '../registry'
import { namesOf, NotFound, own, refNamesOf, type Scope } from './common'
import { contains, flag, iso, known, listParams, pageOf, text, type Query } from './params'

/** The system id the application uses for hosts that belong to no system and for areas. */
export const UNASSIGNED_SYSTEM_ID = '00000000-0000-0000-0000-000000000000'

/** The hosts the caller may see: all for a manager, those they have facts of for an operator. */
const hostsMine = (scope: Scope): SQL | undefined =>
  scope.all ? undefined : inArray(kbHost.hostId, scope.db.select({ id: kbFact.hostId }).from(kbFact).where(eq(kbFact.userId, scope.userId)))

/** The hosts of a system (the nil system: those without any system) that the caller may see. */
const hostsWhere = (scope: Scope, systemId: string): SQL | undefined => and(hostInSystem(scope.db, kbHost.hostId, systemId), hostsMine(scope))

/** The latest version of every (host, key) of the hosts in `where` (a condition on `kb_fact.host_id`), gone or not. */
function currentFacts(scope: Scope, where: SQL | undefined) {
  return scope.db
    .selectDistinctOn([kbFact.hostId, kbFact.key], getTableColumns(kbFact))
    .from(kbFact)
    .where(and(own(scope, kbFact.userId), where))
    .orderBy(kbFact.hostId, kbFact.key, desc(kbFact.collectedAt), desc(kbFact.itemId))
    .as('current_fact')
}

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
  scope.all ? sql`true` : sql`${systemId} in (select ${kbSystemUser.systemId} from ${kbSystemUser} where ${kbSystemUser.userId} = ${scope.userId})`

const SYSTEM_SORTS = ['last_seen_at', 'first_seen_at', 'system_id'] as const

export async function listSystems(scope: Scope, query: Query) {
  known(query, ['q'])
  const p = listParams(query, SYSTEM_SORTS, 'last_seen_at')
  const q = text(query, 'q')
  const where = and(
    scope.all ? undefined : inArray(kbSystem.systemId, scope.db.select({ id: kbSystemUser.systemId }).from(kbSystemUser).where(eq(kbSystemUser.userId, scope.userId))),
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
  return pageOf(
    rows.map((r) => ({
      system_id: r.systemId,
      ...registry(r.systemId),
      unassigned: r.systemId === UNASSIGNED_SYSTEM_ID,
      first_seen_at: iso(r.firstSeenAt),
      last_seen_at: iso(r.lastSeenAt),
      ...(counts.get(r.systemId) ?? { hosts: 0, current_facts: 0, documents: 0, notes: 0 }),
    })),
    total?.n ?? 0,
    p,
  )
}

async function systemCounts(scope: Scope, ids: string[]) {
  const out = new Map<string, { hosts: number; current_facts: number; documents: number; notes: number }>()
  if (ids.length === 0) return out
  const of = (id: string) => out.get(id) ?? out.set(id, { hosts: 0, current_facts: 0, documents: 0, notes: 0 }).get(id)!
  const db = scope.db
  const real = ids.filter((id) => id !== UNASSIGNED_SYSTEM_ID)
  const nil = ids.includes(UNASSIGNED_SYSTEM_ID)
  const placed = and(eq(registryPlacement.assigned, true), inArray(registryPlacement.systemId, real))
  if (real.length) {
    const hosts = await db.select({ id: registryPlacement.systemId, n: count() }).from(registryPlacement)
      .innerJoin(kbHost, eq(kbHost.hostId, registryPlacement.hostId)).where(and(placed, hostsMine(scope))).groupBy(registryPlacement.systemId)
    for (const r of hosts) of(r.id).hosts = r.n
    const cur = currentFacts(scope, inArray(kbFact.hostId, placedIn(db, real)))
    const facts = await db.select({ id: registryPlacement.systemId, n: count() }).from(cur)
      .innerJoin(registryPlacement, eq(registryPlacement.hostId, cur.hostId)).where(and(placed, isNull(cur.goneAt))).groupBy(registryPlacement.systemId)
    for (const r of facts) of(r.id).current_facts = r.n
    // A system's documents: its own, and those of the hosts placed in it (by document, see documentsOf).
    const own_ = await db.select({ id: kbDocumentVersion.documentId }).from(kbDocumentVersion)
      .where(and(inArray(kbDocumentVersion.documentId, real.map((id) => `system:${id}`)), own(scope, kbDocumentVersion.userId))).groupBy(kbDocumentVersion.documentId)
    for (const r of own_) of(r.id.slice('system:'.length)).documents += 1
    const hostDocs = await db.select({ id: registryPlacement.systemId, n: sql<number>`count(distinct ${kbDocumentVersion.documentId})::int` }).from(kbDocumentVersion)
      .innerJoin(registryPlacement, sql`${kbDocumentVersion.documentId} = 'host:' || ${registryPlacement.hostId}`).where(and(placed, own(scope, kbDocumentVersion.userId))).groupBy(registryPlacement.systemId)
    for (const r of hostDocs) of(r.id).documents += r.n
    // Notes: those of the system's document and those its hosts have in it; `kb_note.system_id` is the system either way.
    const systemNotes = await db.select({ id: kbNote.systemId, n: count() }).from(kbNote)
      .where(and(inArray(kbNote.systemId, real), sql`${kbNote.documentId} = 'system:' || ${kbNote.systemId}`, own(scope, kbNote.userId))).groupBy(kbNote.systemId)
    for (const r of systemNotes) of(r.id).notes += r.n
    const hostNotes = await db.select({ id: kbNote.systemId, n: count() }).from(kbNote)
      .innerJoin(registryPlacement, and(sql`${kbNote.documentId} = 'host:' || ${registryPlacement.hostId}`, eq(registryPlacement.systemId, kbNote.systemId)))
      .where(and(placed, own(scope, kbNote.userId))).groupBy(kbNote.systemId)
    for (const r of hostNotes) of(r.id).notes += r.n
  }
  if (nil) {
    const nilId = UNASSIGNED_SYSTEM_ID
    of(nilId).hosts = (await db.select({ n: count() }).from(kbHost).where(hostsWhere(scope, nilId)))[0]?.n ?? 0
    const cur = currentFacts(scope, hostInSystem(db, kbFact.hostId, nilId))
    of(nilId).current_facts = (await db.select({ n: count() }).from(cur).where(isNull(cur.goneAt)))[0]?.n ?? 0
    of(nilId).documents = (await db.select({ n: sql<number>`count(distinct ${kbDocumentVersion.documentId})::int` }).from(kbDocumentVersion)
      .where(and(eq(kbDocumentVersion.systemId, nilId), documentsOf(db, kbDocumentVersion.documentId, nilId), own(scope, kbDocumentVersion.userId))))[0]?.n ?? 0
    of(nilId).notes = (await db.select({ n: count() }).from(kbNote).where(and(eq(kbNote.systemId, nilId), documentsOf(db, kbNote.documentId, nilId), own(scope, kbNote.userId))))[0]?.n ?? 0
  }
  return out
}

type FactRow = typeof kbFact.$inferSelect

function presentFact(row: FactRow, who: Awaited<ReturnType<typeof namesOf>>, refs: Awaited<ReturnType<typeof refNamesOf>>, current: boolean) {
  return {
    fact_id: row.factId,
    host_id: row.hostId,
    host_name: refs.host(row.hostId),
    // Whether this is the current version of its (host, key): always true unless `history=1`, which lists older versions too.
    current,
    key: row.key,
    value: isRecord(row.value) ? (row.value.v ?? null) : null,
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
 */
export async function listFacts(scope: Scope, systemId: string, query: Query, defaultLimit?: number) {
  known(query, ['host', 'key', 'prefix', 'q', 'history', 'include_gone'])
  const p = listParams(query, FACT_SORTS, 'key', 'asc')
  const limit = query.limit === undefined && defaultLimit ? defaultLimit : p.limit
  const page = { ...p, limit, offset: (p.page - 1) * limit }
  const [host, key, prefix, q] = ['host', 'key', 'prefix', 'q'].map((n) => text(query, n, 500))
  const history = flag(query, 'history')
  const includeGone = history || flag(query, 'include_gone')
  const filters = [
    host ? eq(kbFact.hostId, host) : undefined,
    key ? eq(kbFact.key, key) : undefined,
    prefix ? like(kbFact.key, `${prefix.replace(/[\\%_]/g, '\\$&')}%`) : undefined,
    q ? ilike(kbFact.key, contains(q)) : undefined,
  ]
  const direction = p.order === 'asc' ? asc : desc
  let rows: FactRow[]
  let total: number
  let currentIds: Set<string> | null = null
  if (history) {
    const where = and(hostInSystem(scope.db, kbFact.hostId, systemId), own(scope, kbFact.userId), ...filters)
    const column = p.sort === 'key' ? kbFact.key : kbFact.collectedAt
    ;[rows, total] = await Promise.all([
      scope.db.select(getTableColumns(kbFact)).from(kbFact).where(where)
        .orderBy(direction(column), asc(kbFact.hostId), desc(kbFact.collectedAt), desc(kbFact.itemId)).limit(page.limit).offset(page.offset),
      scope.db.select({ n: count() }).from(kbFact).where(where).then((r) => r[0]?.n ?? 0),
    ])
  } else {
    // The current version of each key is picked among the facts of the host and key, then the filters on the key apply.
    const cur = currentFacts(scope, and(hostInSystem(scope.db, kbFact.hostId, systemId), ...filters))
    const where = includeGone ? undefined : isNull(cur.goneAt)
    const column = p.sort === 'key' ? cur.key : cur.collectedAt
    ;[rows, total] = await Promise.all([
      scope.db.select().from(cur).where(where).orderBy(direction(column), asc(cur.hostId), asc(cur.key)).limit(page.limit).offset(page.offset) as Promise<FactRow[]>,
      scope.db.select({ n: count() }).from(cur).where(where).then((r) => r[0]?.n ?? 0),
    ])
  }
  if (history && rows.length) {
    // The versions on this page that are the latest of their host and key (among the facts the caller may read).
    const hosts = [...new Set(rows.map((r) => r.hostId))]
    const keys = [...new Set(rows.map((r) => r.key))]
    const cur = currentFacts(scope, and(inArray(kbFact.hostId, hosts), inArray(kbFact.key, keys)))
    currentIds = new Set((await scope.db.select({ id: cur.factId }).from(cur)).map((r) => r.id))
  }
  const [who, refs] = await Promise.all([namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId)), refNamesOf(scope, [], rows.map((r) => r.hostId))])
  return pageOf(rows.map((r) => presentFact(r, who, refs, currentIds ? currentIds.has(r.factId) : true)), total, page)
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
  const counts = (await systemCounts(scope, [systemId])).get(systemId) ?? { hosts: 0, current_facts: 0, documents: 0, notes: 0 }
  const hostRows = await scope.db.select().from(kbHost).where(hostsWhere(scope, systemId)).orderBy(asc(kbHost.hostId)).limit(1000)
  const cur = currentFacts(scope, hostInSystem(scope.db, kbFact.hostId, systemId))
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
    .where(and(eq(kbNote.systemId, systemId), documentsOf(scope.db, kbNote.documentId, systemId), own(scope, kbNote.userId)))
    .groupBy(kbNote.documentId)
  const noteCount = new Map(notes.map((r) => [r.id, r.n]))
  const registry = (await registryOf(scope.db, [systemId]))(systemId)
  const hostIds = hostRows.map((h) => h.hostId)
  const [hostInfo, clones] = await Promise.all([hostsOf(scope.db, hostIds), duplicateOf(scope, hostIds)])
  // Every system of each host (in the order the placements were made) and the other records of the same machine in other
  // systems: what the page's "also in" column shows. One query each, for all hosts at once.
  const placements = hostIds.length
    ? await scope.db.select().from(registryPlacement).where(and(eq(registryPlacement.assigned, true), inArray(registryPlacement.hostId, hostIds))).orderBy(asc(registryPlacement.at), asc(registryPlacement.item), asc(registryPlacement.systemId))
    : []
  const shared = hostIds.length ? ((await collisionsOf(scope.db, [systemId], { shared: true })).get(systemId)?.shared ?? []) : []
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
    system: { system_id: system.systemId, ...registry, unassigned: system.systemId === UNASSIGNED_SYSTEM_ID, first_seen_at: iso(system.firstSeenAt), last_seen_at: iso(system.lastSeenAt), ...counts },
    hosts: hostRows.map((h) => ({
      host_id: h.hostId,
      machine_name: hostInfo(h.hostId).machine_name,
      addresses: hostInfo(h.hostId).addresses,
      fingerprints: hostInfo(h.hostId).fingerprints,
      first_seen_at: iso(h.firstSeenAt),
      last_seen_at: iso(h.lastSeenAt),
      current_facts: hostFacts.get(h.hostId)?.n ?? 0,
      system_ids: placements.filter((p) => p.hostId === h.hostId).map((p) => p.systemId),
      shared: shared.filter((x) => x.host_id === h.hostId),
      duplicate_of: clones(h.hostId),
    })),
    // The first page of the current facts; GET .../systems/<id>/facts pages and filters them.
    facts: { total: facts.total, limit: facts.limit, items: facts.items },
    documents: [...documents.values()],
  }
}

type NoteRow = typeof kbNote.$inferSelect

function presentNote(row: NoteRow) {
  return { note_id: row.noteId, document_id: row.documentId, kind: row.kind, text: row.text, basis: row.basis, author: row.author, created_at: iso(row.createdAt), refs: row.refs }
}

/** All versions of one document with its notes. */
export async function documentDetail(scope: Scope, documentId: string, query: Query) {
  known(query, [])
  const versions = numbered(
    (await scope.db.select().from(kbDocumentVersion).where(and(eq(kbDocumentVersion.documentId, documentId), own(scope, kbDocumentVersion.userId))).orderBy(...VERSION_ORDER).limit(2000)) as DocumentVersionRow[],
  )
  const notes = await scope.db.select().from(kbNote).where(and(eq(kbNote.documentId, documentId), own(scope, kbNote.userId))).orderBy(asc(kbNote.createdAt), asc(kbNote.itemId)).limit(500)
  if (versions.length === 0 && notes.length === 0) throw new NotFound('document not found')
  const who = await namesOf(scope.db, versions.map((v) => v.userId), versions.map((v) => v.deviceId))
  return {
    v: 1,
    document_id: documentId,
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
    .where(and(eq(kbNote.documentId, documentId), own(scope, kbNote.userId), sql`${kbNote.createdAt} <= ${found.at.toISOString()}::timestamp`))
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
