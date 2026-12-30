// A way into a host that a person deleted completely (the application's `kb_access_delete`, crates/kb/src/access_deletion.rs;
// change kind `access_entry_deleted` of the `kb` stream). The item is a mark: who, which host, protocol and entry id, and when.
//
// What it takes away is what the same user's devices sent about the entry with a time not later than the mark: the rows of
// kb_fact, kb_fact_gone and kb_agent_fact, and the content of the stored items. That is the rule of a deletion that is not
// for everybody (models/registry.ts): nobody removes another user's facts of a host that both use, not even a manager with this
// item. Unlike there the stored items are emptied too, because they are the user's own and no other deletion does it.
//
// A later statement counts: the way in was used, collected or written down again. An older one that arrives after the mark
// (another device of the user that was offline) goes when it is stored, so neither the order of arrival nor a rebuild matters.
// The download gives the marks to the user's own devices (server/lib/registry.ts `describe`), which then delete the entry too.
//
// A server that predates the kind stores the item and ignores it; the rebuild after its update (`MODELS_VERSION`) carries it out.
import { and, eq, inArray, lte, or, sql, type SQL } from 'drizzle-orm'
import { kbAccessDeleted, kbAgentFact, kbFact, kbFactGone, syncItem } from '../../db/schema'
import { parseAccessKey } from './access'
import type { Conn } from './apply'
import { clip, isRecord, payloadOf, whenBy, type ModelItem } from './util'

export const ACCESS_ENTRY_DELETED = 'access_entry_deleted'
const FACT_KINDS = ['fact_added', 'fact_superseded', 'fact_gone', 'agent_fact_added']

interface Mark { userId: string; hostId: string; protocol: string; entry: string; deletedAt: Date }

const prefixOf = (m: { protocol: string; entry: string }) => `access.${m.protocol}[${m.entry}].`
const slot = (userId: string, hostId: string, prefix: string) => `${userId}\u0000${hostId}\u0000${prefix}`

/** The mark an item sets, or null. */
function markOf(item: ModelItem): Mark | null {
  const p = payloadOf(item)
  const hostId = clip(p.host_id)
  const deletedAt = whenBy(p.deleted_at, item)
  // The application's own form of a key says whether the two parts can name an entry.
  const key = typeof p.protocol === 'string' && typeof p.entry === 'string' ? parseAccessKey(`access.${p.protocol}[${p.entry}].last_used`) ?? parseAccessKey(`access.${p.protocol}[${p.entry}].state`) : null
  return hostId && deletedAt && key ? { userId: item.userId, hostId, protocol: key.protocol, entry: key.id, deletedAt } : null
}

/** What an item of a fact says about an access entry: the beginning of its key, the host and the time by which it is ordered. */
function statementOf(item: Pick<ModelItem, 'kind' | 'payload' | 'receivedAt'>): { hostId: string; prefix: string; at: Date } | null {
  if (!item.kind || !FACT_KINDS.includes(item.kind)) return null
  const p = payloadOf(item as ModelItem)
  const fact = isRecord(p.fact) ? p.fact : null
  const key = clip(fact?.key, 500) ?? clip(p.key, 500)
  const hostId = clip(fact?.host_id) ?? clip(p.host_id)
  const end = key?.startsWith('access.') ? key.indexOf('].') : -1
  if (!key || !hostId || end < 0) return null
  const seen = whenBy(p.at, item) ?? item.receivedAt
  const at = whenBy(item.kind === 'fact_gone' ? p.gone_at : item.kind === 'agent_fact_added' ? fact?.recorded_at : fact?.collected_at, item) ?? seen
  return { hostId, prefix: key.slice(0, end + 2), at }
}

/** Keeps the marks of `items` and removes what they, or marks stored before, cover. Call it after the facts of the batch are folded. */
export async function applyAccessDeletions(conn: Conn, items: ModelItem[]): Promise<void> {
  const mine = items.filter((item) => !item.rejectedRule && item.stream === 'kb')
  const marks = mine.filter((item) => item.kind === ACCESS_ENTRY_DELETED).map(markOf).filter((m) => m !== null)
  const said = mine.map((item) => ({ item, s: statementOf(item) })).filter((x) => x.s !== null) as Array<{ item: ModelItem; s: NonNullable<ReturnType<typeof statementOf>> }>
  if (marks.length + said.length === 0) return
  // Two devices of one user at the same time: the one that stores the mark must see what the other one stored, or the other the mark.
  // Both have written the host's row of `record_owner` before this (`applyOwners`), so the second waits for the first to commit.
  const t = kbAccessDeleted
  const latest = new Map<string, Mark>()
  for (const m of marks) {
    const key = slot(m.userId, m.hostId, prefixOf(m))
    if (!latest.has(key) || latest.get(key)!.deletedAt < m.deletedAt) latest.set(key, m)
  }
  const sorted = [...latest].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, m]) => m)
  for (let i = 0; i < sorted.length; i += 400) {
    await conn.insert(t).values(sorted.slice(i, i + 400)).onConflictDoUpdate({ target: [t.userId, t.hostId, t.protocol, t.entry], set: { deletedAt: sql`greatest(${t.deletedAt}, excluded.deleted_at)` } })
  }
  // The stored marks of the hosts the batch is about. Only a statement that a mark covers, or a report that a fact is gone, needs the
  // stored items read again: the usual later use of an entry that was made again does not.
  const hosts = [...new Set([...marks.map((m) => m.hostId), ...said.map((x) => x.s.hostId)])]
  const users = [...new Set([...marks.map((m) => m.userId), ...said.map((x) => x.item.userId)])]
  const stored = new Map((await conn.select().from(t).where(and(inArray(t.userId, users), inArray(t.hostId, hosts)))).map((m) => [slot(m.userId, m.hostId, prefixOf(m)), m as Mark]))
  const due = new Set<string>(latest.keys())
  for (const { item, s } of said) {
    const key = slot(item.userId, s.hostId, s.prefix)
    const mark = stored.get(key)
    if (mark && (item.kind === 'fact_gone' || s.at <= mark.deletedAt)) due.add(key)
  }
  const all = [...due].map((key) => stored.get(key)).filter((m) => m !== undefined)
  for (let i = 0; i < all.length; i += 100) await purge(conn, all.slice(i, i + 100))
}

async function purge(conn: Conn, marks: Mark[]): Promise<void> {
  if (marks.length === 0) return
  for (const m of marks) {
    const prefix = prefixOf(m)
    await conn.delete(kbFact).where(and(eq(kbFact.userId, m.userId), eq(kbFact.hostId, m.hostId), sql`starts_with(${kbFact.key}, ${prefix})`, lte(kbFact.collectedAt, m.deletedAt)))
    await conn.delete(kbAgentFact).where(and(eq(kbAgentFact.userId, m.userId), eq(kbAgentFact.hostId, m.hostId), sql`starts_with(${kbAgentFact.key}, ${prefix})`, lte(kbAgentFact.recordedAt, m.deletedAt)))
  }
  const p = syncItem.payload
  const about = or(...marks.map((m) => and(
    eq(syncItem.userId, m.userId),
    sql`(lower(${p}->>'host_id') = ${m.hostId} or lower(${p}->'fact'->>'host_id') = ${m.hostId})`,
    sql`starts_with(coalesce(${p}->'fact'->>'key', ${p}->>'key'), ${prefixOf(m)})`,
  ))) as SQL
  const items = await conn
    .select({ id: syncItem.id, kind: syncItem.kind, object: syncItem.object, userId: syncItem.userId, payload: syncItem.payload, receivedAt: syncItem.receivedAt })
    .from(syncItem)
    .where(and(eq(syncItem.stream, 'kb'), inArray(syncItem.kind, FACT_KINDS), about))
  const until = new Map(marks.map((m) => [slot(m.userId, m.hostId, prefixOf(m)), m.deletedAt]))
  const covered = items.filter((item) => {
    const s = statementOf(item)
    return s !== null && s.at <= (until.get(slot(item.userId, s.hostId, s.prefix)) ?? new Date(0))
  })
  // A report that a fact is gone goes with its fact, whenever it was made: here, or when the fact went before it.
  const named = (userId: string, object: string | null) => `${userId}\u0000${object}`
  const gone = items.filter((item) => item.kind === 'fact_gone' && !covered.includes(item))
  const facts = new Set(covered.filter((item) => item.kind !== 'fact_gone').map((item) => named(item.userId, item.object)))
  if (gone.length > 0) {
    const before = await conn.select({ userId: syncItem.userId, object: syncItem.object }).from(syncItem)
      .where(and(eq(syncItem.stream, 'kb'), inArray(syncItem.kind, ['fact_added', 'fact_superseded']), inArray(syncItem.object, gone.map((item) => item.object!)), sql`${p}->>'purged' = 'true'`))
    for (const row of before) facts.add(named(row.userId, row.object))
  }
  covered.push(...gone.filter((item) => facts.has(named(item.userId, item.object))))
  for (let i = 0; i < covered.length; i += 400) {
    const part = covered.slice(i, i + 400)
    // The time, the system and the host stay: what was folded from them besides the fact (who reported the host first, when it
    // was last heard of) has to come out of a rebuild again (`applyKb`).
    await conn
      .update(syncItem)
      .set({ payload: sql`jsonb_strip_nulls(jsonb_build_object('purged', true, 'at', ${p}->'at', 'system_id', ${p}->'system_id', 'host_id', coalesce(${p}->'fact'->'host_id', ${p}->'host_id')))` })
      .where(inArray(syncItem.id, part.map((item) => item.id)))
    await conn.delete(kbFactGone).where(or(...part.filter((item) => item.object).map((item) => and(eq(kbFactGone.factId, item.object!), eq(kbFactGone.userId, item.userId)))) ?? sql`false`)
  }
}

/** The marks of `userId` for these hosts, for the download of their other devices; the latest first when there are more than `limit`. */
export async function accessDeletionsOf(conn: Conn, userId: string, hostIds: string[], limit: number) {
  if (hostIds.length === 0) return []
  const t = kbAccessDeleted
  const rows = await conn.select().from(t).where(and(eq(t.userId, userId), inArray(t.hostId, hostIds))).orderBy(sql`${t.deletedAt} desc`, t.hostId, t.protocol, t.entry).limit(limit)
  return rows.map((m) => ({ host_id: m.hostId, protocol: m.protocol, entry: m.entry, deleted_at: m.deletedAt.toISOString() }))
}
