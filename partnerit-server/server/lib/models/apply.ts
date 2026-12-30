// Folds stored items into the read models. The one function `applyItems` is used twice: by the intake, for the items it
// has just stored (in the same transaction), and by the rebuild, for every stored item in the order of `sync_item.id`.
// Both therefore give the same rows. Rules that make this safe:
//  - per (device, stream) the items arrive in number order in both cases, and the models of incidents, audit and Beads
//    are keyed by device, so devices do not interact;
//  - the knowledge-base tables are shared between devices, so their writes do not depend on the order across devices:
//    inserts that ignore a repeat, LEAST / GREATEST for times, and "latest (time, item id) wins" for each placement of
//    a host in a system (registry_placement: one row per pair, so a host may be in several systems);
//  - agents' facts (kb_agent_fact) likewise: per (host, system, key, person, user) the latest (time, item id) wins (the person's
//    own facts have their own slot);
//  - a way into a host that its user deleted keeps no older statement of that user (server/lib/models/access-deletions.ts);
//  - the registry tables likewise (server/lib/models/registry.ts).
import { and, asc, eq, getTableColumns, inArray, isNull, lt, or, sql } from 'drizzle-orm'
import type { NodePgQueryResultHKT } from 'drizzle-orm/node-postgres'
import type { PgDatabase, PgTable } from 'drizzle-orm/pg-core'
import type * as schema from '../../db/schema'
import { auditRecord, beadsDatabase, beadsIssue, incident, kbAgentFact, kbDocumentVersion, kbFact, kbFactGone, kbHost, kbNote, kbSystem, kbSystemUser, recordOwner, syncItem, device, user } from '../../db/schema'
import { foldAudit } from './audit'
import { applyEvent, applyExport, completeExport, eventOf, newIssue, systemOf, type DatabaseState, type IssueState } from './beads'
import { foldIncident, type IncidentRow } from './incidents'
import { authorOf, checkAccessFact, isAccessKey, isConnectionCollector } from './access'
import { applyAccessDeletions } from './access-deletions'
import { agentFactRow, upsertAgentFacts } from './agent-facts'
import { applyLaunchWorkspaces, applyRegistry, deletedAmong, deletedHostsAmong, EPOCH, hostOf, HOSTS_MERGED, instanceOf, purgeHosts, purgeSystems, upsertPlacements, type PlacementWrite } from './registry'
import { clip, factValue, int, int4, isRecord, payloadOf, whenBy, type ModelItem } from './util'

/** The database or a transaction of it. */
export type Conn = PgDatabase<NodePgQueryResultHKT, typeof schema>

const CHUNK = 400
const chunks = <T>(rows: T[]): T[][] => Array.from({ length: Math.ceil(rows.length / CHUNK) }, (_, i) => rows.slice(i * CHUNK, (i + 1) * CHUNK))

/** `set` of an upsert: every column of the table (except `skip`) takes the value that was offered. */
function offered(table: PgTable, skip: string[]): never {
  const set: Record<string, ReturnType<typeof sql.raw>> = {}
  for (const [key, column] of Object.entries(getTableColumns(table))) if (!skip.includes(key)) set[key] = sql.raw(`excluded."${column.name}"`)
  return set as never
}

export async function applyItems(conn: Conn, items: ModelItem[]): Promise<void> {
  const of = (stream: string) => items.filter((item) => item.stream === stream)
  await applyIncidents(conn, of('incidents'))
  await applyAudit(conn, of('audit'))
  await applyLaunchWorkspaces(conn, of('audit'))
  await applyBeads(conn, of('beads'))
  // Before the two streams: what a deletion in the registry purges is purged after the owners are stored.
  await applyOwners(conn, items)
  await applyKb(conn, of('kb'))
  await applyAccessDeletions(conn, of('kb'))
  await applyRegistry(conn, of('registry'))
  // A system with a tombstone keeps no rows: also not when the items about it arrive after the deletion (a core that
  // still has the system) or are replayed by the rebuild in any page order.
  await purgeSystems(conn, await deletedAmong(conn, systemsMentioned(items)))
  // A deleted host record likewise. What was stored before the deletion is looked for when the deletion itself arrives;
  // after that only the items of the batch can be new.
  // The record of a merge may arrive after the deletion of the record that was kept.
  const kept = items.filter((item) => !item.rejectedRule && item.stream === 'audit' && item.kind === HOSTS_MERGED && item.object !== null).map((item) => item.object!)
  await purgeHosts(conn, await deletedHostsAmong(conn, [...new Set(kept)]), [])
  const about = items.filter((item) => !item.rejectedRule && (item.stream === 'kb' || item.stream === 'registry'))
  const hosts = new Map(about.map((item) => [item.id, hostOf(payloadOf(item))]))
  const gone = new Set(await deletedHostsAmong(conn, [...new Set([...hosts.values()].filter((id) => id !== null))]))
  if (gone.size > 0) {
    const now = new Set(about.filter((item) => item.kind === 'host_deleted').map((item) => hosts.get(item.id)).filter((id) => id && gone.has(id)) as string[])
    await purgeHosts(conn, [...now], null)
    const late = about.filter((item) => item.kind !== 'host_deleted' && gone.has(hosts.get(item.id) ?? '') && !now.has(hosts.get(item.id)!))
    await purgeHosts(conn, [...new Set(late.map((item) => hosts.get(item.id)!))], late.map((item) => item.id))
  }
}

/**
 * The first reporter of each system and host record the items of the `kb` and `registry` streams name (`record_owner`): the user
 * of the item with the smallest id wins, whichever is folded first, so the rows do not depend on the order of the folds. Naming a
 * record gives its sender no right to read it; only the first reporter has one from the item (see `recordOwner`).
 */
export async function applyOwners(conn: Conn, items: ModelItem[]): Promise<void> {
  const first = new Map<string, { kind: string; recordId: string; userId: string; item: number }>()
  // An account that was deleted reports nothing first: the records it reported pass to the first reporter among the accounts that
  // remain (a person whose account was created again, or the colleague who took over the core, can place the hosts they upload).
  const gone = await goneUsers(conn, [...new Set(items.map((item) => item.userId))])
  const offer = (kind: string, recordId: string | null, item: ModelItem) => {
    if (!recordId || (kind === 'system' && recordId === NIL) || gone.has(item.userId)) return
    const key = `${kind}${sep}${recordId}`
    const known = first.get(key)
    if (!known || item.id < known.item) first.set(key, { kind, recordId, userId: item.userId, item: item.id })
  }
  // The "no system" bucket (the nil identifier) holds each user's own unplaced facts and is no secret: whoever uploads to it lists it.
  const unplaced = new Set<string>()
  for (const item of items) {
    if (item.rejectedRule || (item.stream !== 'kb' && item.stream !== 'registry')) continue
    const p = payloadOf(item)
    if (item.stream === 'kb' && clip(p.system_id) === NIL) unplaced.add(item.userId)
    // A workspace item names its workspace in `system_id` (for an older server), which is no system.
    if (!(item.stream === 'registry' && item.kind?.startsWith('workspace_'))) offer('system', clip(p.system_id), item)
    offer('host', hostOf(p), item)
    if (item.stream === 'registry' && item.kind === 'host_reached') offer('core', instanceOf(p), item)
  }
  const o = recordOwner
  for (const part of chunks(inOrder([...first]).map(([, owner]) => owner))) {
    // A row that names a deleted account is dropped, so the offer of a remaining account takes its place (a row of a remaining one is kept).
    const named = await conn.select({ kind: o.kind, recordId: o.recordId, userId: o.userId }).from(o).where(or(...part.map((r) => and(eq(o.kind, r.kind), eq(o.recordId, r.recordId)))))
    const departed = await goneUsers(conn, [...new Set(named.map((r) => r.userId))])
    for (const r of named) if (departed.has(r.userId)) await conn.delete(o).where(and(eq(o.kind, r.kind), eq(o.recordId, r.recordId)))
    await conn.insert(recordOwner).values(part).onConflictDoUpdate({
      target: [o.kind, o.recordId],
      set: { userId: sql`case when excluded."item" < ${o.item} then excluded."user_id" else ${o.userId} end`, item: sql`least(${o.item}, excluded."item")` },
    })
  }
  for (const userId of unplaced) await conn.insert(kbSystemUser).values({ systemId: NIL, userId }).onConflictDoNothing()
  // The right to read a system is its first reporter's alone; the pair is kept for as long as the owner row names the user.
  const systems = [...first.values()].filter((r) => r.kind === 'system').map((r) => r.recordId)
  for (const part of chunks(systems)) {
    await conn.execute(sql`insert into kb_system_user (system_id, user_id) select record_id, user_id from record_owner where kind = 'system' and record_id in (${sql.join(part.map((id) => sql`${id}`), sql`, `)}) on conflict do nothing`)
  }
}

/**
 * Those of `userIds` whose account no longer exists: a device is registered for the user and the user's row is gone (deleting an
 * account keeps its devices, revoked, and its stored items). A user none of whose devices is known is not counted as deleted.
 */
export async function goneUsers(conn: Conn, userIds: string[]): Promise<Set<string>> {
  const gone = new Set<string>()
  for (const part of chunks(userIds)) {
    const withDevice = (await conn.selectDistinct({ id: device.userId }).from(device).where(inArray(device.userId, part))).map((r) => r.id)
    const alive = new Set((await conn.select({ id: user.id }).from(user).where(inArray(user.id, part))).map((r) => r.id))
    for (const id of withDevice) if (id && !alive.has(id)) gone.add(id)
  }
  return gone
}

/** The system identifiers the items name (kb: `system_id` and the system a host was placed from; Beads: the database; registry: `system_id`). */
export function systemsMentioned(items: ModelItem[]): string[] {
  const ids = new Set<string>()
  for (const item of items) {
    if (item.rejectedRule) continue
    const p = payloadOf(item)
    if (item.stream === 'beads') {
      const id = item.subject ? systemOf(item.subject) : null
      if (id) ids.add(id)
      continue
    }
    // A workspace item carries its workspace's identifier in `system_id` (for an older server), which is no system.
    if (item.stream === 'registry' && item.kind?.startsWith('workspace_')) continue
    for (const id of [clip(p.system_id), item.stream === 'kb' ? clip(p.from_system_id) : null]) if (id && id !== NIL) ids.add(id)
  }
  return [...ids]
}

// ---- incidents ----

const sep = '\u0000'

async function applyIncidents(conn: Conn, items: ModelItem[]): Promise<void> {
  const wanted = items.filter((item) => item.subject)
  if (wanted.length === 0) return
  const stored = await conn
    .select()
    .from(incident)
    .where(and(inArray(incident.deviceId, [...new Set(wanted.map((i) => i.deviceId))]), inArray(incident.incidentId, [...new Set(wanted.map((i) => i.subject as string))])))
  const rows = new Map(stored.map((row) => [row.deviceId + sep + row.incidentId, row as IncidentRow]))
  const dirty = new Set<string>()
  for (const item of wanted) {
    const key = item.deviceId + sep + item.subject
    const next = foldIncident(rows.get(key), item)
    if (next) {
      rows.set(key, next)
      dirty.add(key)
    }
  }
  for (const part of chunks([...dirty].map((key) => rows.get(key)!))) {
    await conn.insert(incident).values(part).onConflictDoUpdate({ target: [incident.deviceId, incident.incidentId], set: offered(incident, ['deviceId', 'incidentId']) })
  }
}

// ---- audit ----

async function applyAudit(conn: Conn, items: ModelItem[]): Promise<void> {
  for (const part of chunks(items.map(foldAudit))) await conn.insert(auditRecord).values(part).onConflictDoNothing()
}

// ---- beads ----

const asState = (row: typeof beadsIssue.$inferSelect): IssueState => ({
  ...newIssue(row.issueId),
  title: row.title, status: row.status, priority: row.priority, issueType: row.issueType, assignee: row.assignee,
  labels: Array.isArray(row.labels) ? (row.labels as string[]) : [], createdBy: row.createdBy, createdAt: row.createdAt, updatedAt: row.updatedAt,
  closedAt: row.closedAt, deleted: row.deleted, lastSeq: row.lastSeq,
})

async function applyBeads(conn: Conn, items: ModelItem[]): Promise<void> {
  const groups = new Map<string, ModelItem[]>()
  for (const item of items) {
    if (!item.subject) continue
    const key = item.deviceId + sep + item.subject
    groups.set(key, [...(groups.get(key) ?? []), item])
  }
  for (const group of groups.values()) await applyBeadsDatabase(conn, group[0]!.deviceId, group[0]!.subject!, group)
}

async function applyBeadsDatabase(conn: Conn, deviceId: string, databaseId: string, group: ModelItem[]): Promise<void> {
  const [row] = await conn.select().from(beadsDatabase).where(and(eq(beadsDatabase.deviceId, deviceId), eq(beadsDatabase.databaseId, databaseId)))
  const state: DatabaseState = { lastSeq: row?.lastSeq ?? null, lastExportId: row?.lastExportId ?? null, issues: new Map(), replaced: false, touched: new Set() }
  const isEvent = (item: ModelItem) => !item.rejectedRule && (item.kind === 'event' || item.kind === null)
  const ids = [...new Set(group.filter(isEvent).map((item) => clip(payloadOf(item).issue_id)).filter((id): id is string => id !== null))]
  for (const part of chunks(ids)) {
    const loaded = await conn.select().from(beadsIssue).where(and(eq(beadsIssue.deviceId, deviceId), eq(beadsIssue.databaseId, databaseId), inArray(beadsIssue.issueId, part)))
    for (const issue of loaded) state.issues.set(issue.issueId, asState(issue))
  }
  const meta = { scope: row?.scope ?? null, prefix: row?.prefix ?? null, projectId: row?.projectId ?? null }
  for (const item of group) {
    if (item.rejectedRule) continue
    const p = payloadOf(item)
    meta.scope = clip(p.scope, 16) ?? meta.scope
    meta.prefix = clip(p.prefix, 64) ?? meta.prefix
    meta.projectId = clip(p.project_id) ?? meta.projectId
    if (item.kind === 'snapshot_end') {
      const exportId = clip(p.export_id)
      if (!exportId) continue
      // The parts are items of the same device and database, stored before this end.
      const parts = await conn
        .select({ payload: syncItem.payload })
        .from(syncItem)
        .where(
          and(
            eq(syncItem.deviceId, deviceId), eq(syncItem.stream, 'beads'), eq(syncItem.subject, databaseId), inArray(syncItem.kind, ['snapshot', 'snapshot_part']),
            lt(syncItem.number, item.number), sql`${syncItem.payload}->>'export_id' = ${exportId}`,
          ),
        )
        .orderBy(asc(syncItem.number))
      const lines = completeExport(parts.map((part) => ({ part: isRecord(part.payload) ? int(part.payload.part) : null, issues: isRecord(part.payload) ? part.payload.issues : null })), int(p.parts))
      if (lines) applyExport(state, exportId, lines, isRecord(p.resume) ? int(p.resume.seq) : null)
    } else if (item.kind === 'event' || item.kind === null) {
      applyEvent(state, eventOf(p))
    }
  }
  const last = group[group.length - 1]!
  const systemId = systemOf(databaseId)
  const toRow = (issue: IssueState): typeof beadsIssue.$inferInsert => ({ ...issue, deviceId, databaseId, userId: last.userId, systemId, prefix: meta.prefix })
  if (state.replaced) {
    await conn.delete(beadsIssue).where(and(eq(beadsIssue.deviceId, deviceId), eq(beadsIssue.databaseId, databaseId)))
    for (const part of chunks([...state.issues.values()].map(toRow))) await conn.insert(beadsIssue).values(part).onConflictDoNothing()
  } else {
    const touched = [...state.touched].map((id) => toRow(state.issues.get(id)!))
    for (const part of chunks(touched)) {
      await conn.insert(beadsIssue).values(part).onConflictDoUpdate({ target: [beadsIssue.deviceId, beadsIssue.databaseId, beadsIssue.issueId], set: offered(beadsIssue, ['deviceId', 'databaseId', 'issueId']) })
    }
  }
  const header = { deviceId, databaseId, userId: last.userId, systemId, scope: meta.scope, prefix: meta.prefix, projectId: meta.projectId, lastSeq: state.lastSeq, lastExportId: state.lastExportId, updatedAt: last.receivedAt }
  await conn.insert(beadsDatabase).values(header).onConflictDoUpdate({ target: [beadsDatabase.deviceId, beadsDatabase.databaseId], set: offered(beadsDatabase, ['deviceId', 'databaseId']) })
}

// ---- knowledge base ----

/** The system id of "no system" in the application's change list. */
const NIL = '00000000-0000-0000-0000-000000000000'

/** The time each user first reported each fact gone: the same result for the reports in any order, in a fixed order. */
export function earliestGone(reports: Array<{ factId: string; userId: string; at: Date }>): Array<{ factId: string; userId: string; at: Date }> {
  const out = new Map<string, { factId: string; userId: string; at: Date }>()
  for (const report of reports) {
    const key = report.factId + sep + report.userId
    const known = out.get(key)
    if (!known || report.at < known.at) out.set(key, report)
  }
  return inOrder([...out.entries()]).map(([, report]) => report)
}

/** Entries by their key. Batches of several users write the same shared rows at the same time; one order for all keeps them from waiting for each other. */
const inOrder = <T>(entries: Array<[string, T]>): Array<[string, T]> => entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))

type NoteRow = typeof kbNote.$inferInsert

/** One later version of a note, taken when it counts more than the stored one (the rule is at `applyKb`). */
async function applyNoteVersion(conn: Conn, row: NoteRow): Promise<void> {
  const mine = and(eq(kbNote.noteId, row.noteId), eq(kbNote.userId, row.userId))
  if (row.deletedAt) {
    const at = sql`${row.deletedAt.toISOString()}::timestamp`
    await conn.update(kbNote).set({ text: null, basis: null, refs: [], deletedAt: sql`least(coalesce(${kbNote.deletedAt}, ${at}), ${at})` }).where(mine)
    return
  }
  // `collate "C"` compares bytes, as the application does. `-infinity` stands for a version without a time.
  const time = row.editedAt ? sql`${row.editedAt.toISOString()}::timestamp` : sql`'-infinity'::timestamp`
  await conn
    .update(kbNote)
    .set({ kind: row.kind, text: row.text, basis: row.basis, refs: row.refs, revision: row.revision, editedAt: row.editedAt })
    .where(and(mine, isNull(kbNote.deletedAt), sql`(${kbNote.revision}, coalesce(${kbNote.editedAt}, '-infinity'::timestamp), coalesce(${kbNote.text}, '') collate "C", coalesce(${kbNote.basis}, '') collate "C")
      < (${row.revision}::integer, ${time}, ${row.text ?? ''}::text collate "C", ${row.basis ?? ''}::text collate "C")`))
}

/**
 * Facts, notes and documents of the application's change list (crates/kb/src/changes.rs): seq, at, system_id, kind, ...
 *
 * Placements. Stations that predate placements state where a host is only through the `system_id` of its changes, so the
 * fold derives placements from them (the registry stream, where it exists, always wins because it is later than the epoch):
 *  - a fact item (added, superseded, gone) with a system writes "assigned" for (host, system) at the epoch;
 *  - `host_placed` writes "assigned" for (host, its system_id) at its time, and "unassigned" for (host, from_system_id) when
 *    that is a real system. A nil system is "no system": it is never a placement.
 * Versions of a person's note (`note_edited`, `note_deleted`: the whole new version under the same id) follow the rule of the application
 * (crates/kb/src/notes.rs), which depends only on the versions and not on their order: a deletion wins for good, then the
 * higher revision, then the later `edited_at`, then the greater text and basis by bytes. A version counts only from the user who wrote
 * the note: what anyone else sends under the same id is a note of its own (the key of `kb_note` is the note and the account). The note
 * keeps the document and system of its first item, because another device names the same host by its own id.
 *
 * A `host_placed` also gives the notes of the host that the same device wrote earlier (lower item id) in the system it came from
 * (nil: the unplaced ones; a real system: a move of the host from one system to another) the new system: the one update of a
 * note after its insert besides the versions below. Only that device's notes move: another device wrote its notes for its own
 * placement of the host, which did not change, so they stay in the old system. The rule needs no order between devices (each
 * device's items are applied in their order), and a rebuild replays it the same way. New stations send facts with the nil system and place notes themselves.
 */
async function applyKb(conn: Conn, items: ModelItem[]): Promise<void> {
  const systems = new Map<string, { first: Date; last: Date }>()
  const hosts = new Map<string, { first: Date; last: Date }>()
  const placements: PlacementWrite[] = []
  const moves: Array<{ hostId: string; systemId: string; fromSystemId: string; deviceId: string; item: number }> = []
  const facts: Array<typeof kbFact.$inferInsert> = []
  const gone: Array<{ factId: string; userId: string; at: Date }> = []
  const agentFacts: Array<typeof kbAgentFact.$inferInsert> = []
  const notes: Array<typeof kbNote.$inferInsert> = []
  const noteVersions: NoteRow[] = []
  const versions: Array<typeof kbDocumentVersion.$inferInsert> = []
  for (const item of items) {
    if (item.rejectedRule) continue
    const p = payloadOf(item)
    const systemId = clip(p.system_id)
    if (!systemId) continue
    const at = whenBy(p.at, item)
    const seen = at ?? item.receivedAt
    const system = systems.get(systemId)
    systems.set(systemId, { first: system && system.first < seen ? system.first : seen, last: system && system.last > seen ? system.last : seen })
    const touchHost = (hostId: string | null, fromFact: boolean) => {
      if (!hostId) return
      const known = hosts.get(hostId)
      hosts.set(hostId, { first: known && known.first < seen ? known.first : seen, last: known && known.last > seen ? known.last : seen })
      if (fromFact && systemId !== NIL) placements.push({ hostId, systemId, assigned: true, at: EPOCH, item: item.id, userId: item.userId })
    }
    // The fact of a way in that was deleted: only that it came, and about which host, is left of it.
    if (p.purged === true) {
      touchHost(clip(p.host_id), true)
      continue
    }
    const fact = isRecord(p.fact) ? p.fact : null
    switch (item.kind) {
      case 'fact_added':
      case 'fact_superseded': {
        const factId = clip(fact?.id) ?? clip(p.fact_id)
        const hostId = clip(fact?.host_id) ?? clip(p.host_id)
        const key = clip(fact?.key, 500)
        if (!fact || !factId || !hostId || !key) break
        // A way into a host is checked as the application checks it (a connection fact or a configuration collector's); an invalid one is ignored.
        const collector = clip(fact.collector, 100)
        let value: unknown = factValue(fact.value)
        if (value === undefined) break
        if (isAccessKey(key)) {
          value = checkAccessFact(key, value, isConnectionCollector(collector) ? 'connection' : 'configuration')
          if (value === null) break
        }
        touchHost(hostId, true)
        facts.push({
          factId, itemId: item.id, deviceId: item.deviceId, userId: item.userId, systemId, hostId, key, value: { v: value },
          collector, command: clip(fact.command, 2000), collectedAt: whenBy(fact.collected_at, item) ?? seen,
          confidence: clip(fact.confidence, 32), supersedes: clip(fact.supersedes),
        })
        break
      }
      case 'agent_fact_added': {
        const row = agentFactRow(item, p, systemId, seen)
        if (!row) break
        touchHost(row.hostId, true)
        agentFacts.push(row)
        break
      }
      case 'fact_gone': {
        const factId = clip(p.fact_id)
        if (factId) gone.push({ factId, userId: item.userId, at: whenBy(p.gone_at, item) ?? seen })
        touchHost(clip(p.host_id), true)
        break
      }
      case 'note_added':
      case 'note_edited':
      case 'note_deleted': {
        const note = isRecord(p.note) ? p.note : null
        const noteId = clip(note?.id) ?? clip(p.note_id)
        const documentId = clip(note?.document_id) ?? clip(p.document_id)
        if (!note || !noteId || !documentId) break
        const row: NoteRow = {
          noteId, itemId: item.id, deviceId: item.deviceId, userId: item.userId, systemId, documentId, kind: clip(note.kind, 32), text: clip(note.text, Infinity),
          basis: clip(note.basis, Infinity), author: authorOf(clip(note.author), item.userId), createdAt: whenBy(note.created_at, item) ?? seen,
          refs: Array.isArray(note.refs) ? note.refs.map((r) => clip(r, Infinity)).filter((r) => r !== null) : [],
          revision: Math.max(0, int4(note.revision) ?? 0), editedAt: whenBy(note.edited_at, item), deletedAt: whenBy(note.deleted_at, item) ?? (item.kind === 'note_deleted' ? seen : null),
        }
        if (row.deletedAt) Object.assign(row, { text: null, basis: null, refs: [] })
        notes.push(row)
        if (item.kind !== 'note_added') noteVersions.push(row)
        break
      }
      case 'document_regenerated': {
        const documentId = clip(p.document_id)
        if (documentId) versions.push({ deviceId: item.deviceId, number: item.number, itemId: item.id, userId: item.userId, systemId, documentId, at: seen, sha256: clip(p.sha256, 64), bytes: int(p.bytes) })
        break
      }
      case 'host_placed': {
        const hostId = clip(p.host_id)
        touchHost(hostId, false)
        if (!hostId) break
        const from = clip(p.from_system_id)
        const time = at ?? EPOCH
        if (systemId !== NIL) placements.push({ hostId, systemId, assigned: true, at: time, item: item.id, userId: item.userId })
        if (from && from !== NIL && from !== systemId) placements.push({ hostId, systemId: from, assigned: false, at: time, item: item.id, userId: item.userId })
        // The notes the device wrote for the host in the system it left (or, from nil, while the host had none) follow the host.
        if (systemId !== NIL && from !== systemId) moves.push({ hostId, systemId, fromSystemId: from && from !== NIL ? from : NIL, deviceId: item.deviceId, item: item.id })
        break
      }
    }
  }
  for (const [systemId, seen] of inOrder([...systems])) {
    await conn.insert(kbSystem).values({ systemId, firstSeenAt: seen.first, lastSeenAt: seen.last }).onConflictDoUpdate({
      target: kbSystem.systemId,
      set: { firstSeenAt: sql`least(${kbSystem.firstSeenAt}, excluded.first_seen_at)`, lastSeenAt: sql`greatest(${kbSystem.lastSeenAt}, excluded.last_seen_at)` },
    })
  }
  for (const [hostId, host] of inOrder([...hosts])) {
    await conn
      .insert(kbHost)
      .values({ hostId, firstSeenAt: host.first, lastSeenAt: host.last })
      .onConflictDoUpdate({
        target: kbHost.hostId,
        set: { firstSeenAt: sql`least(${kbHost.firstSeenAt}, excluded.first_seen_at)`, lastSeenAt: sql`greatest(${kbHost.lastSeenAt}, excluded.last_seen_at)` },
      })
  }
  await upsertPlacements(conn, placements)
  for (const part of chunks(facts)) await conn.insert(kbFact).values(part).onConflictDoNothing()
  // A fact reported gone stays gone whichever of the two reaches the server first (the devices upload independently):
  // the time is kept in kb_fact_gone (the earliest report wins) and copied to the fact rows that exist. A report counts only
  // for a fact of its own sender: nobody ends another user's fact.
  const goneAt = earliestGone(gone)
  for (const part of chunks(goneAt.map(({ factId, userId, at }) => ({ factId, userId, goneAt: at })))) {
    await conn.insert(kbFactGone).values(part).onConflictDoUpdate({ target: [kbFactGone.factId, kbFactGone.userId], set: { goneAt: sql`least(${kbFactGone.goneAt}, excluded.gone_at)` } })
  }
  const touched = [...new Set([...facts.map((f) => f.factId), ...goneAt.map((g) => g.factId)])].sort()
  for (const part of chunks(touched)) {
    await conn.execute(sql`update kb_fact set gone_at = g.gone_at from kb_fact_gone g where kb_fact.fact_id = g.fact_id and kb_fact.user_id = g.user_id and kb_fact.fact_id in (${sql.join(part.map((id) => sql`${id}`), sql`, `)})`)
  }
  await upsertAgentFacts(conn, agentFacts)
  for (const part of chunks(notes)) await conn.insert(kbNote).values(part).onConflictDoNothing()
  for (const row of noteVersions) await applyNoteVersion(conn, row)
  for (const move of moves) {
    await conn
      .update(kbNote)
      .set({ systemId: move.systemId })
      .where(and(eq(kbNote.documentId, `host:${move.hostId}`), eq(kbNote.systemId, move.fromSystemId), eq(kbNote.deviceId, move.deviceId), lt(kbNote.itemId, move.item)))
  }
  for (const part of chunks(versions)) await conn.insert(kbDocumentVersion).values(part).onConflictDoNothing()
}
