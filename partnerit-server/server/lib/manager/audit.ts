// Queries of the audit views (GET /api/manager/audit...). The model is the table `audit_record`
// (server/lib/models/audit.ts); the chain state comes from `sync_stream` and the `chain_break` flags of `sync_flag`.
import { and, asc, desc, eq, gte, inArray, lte, sql, type SQL } from 'drizzle-orm'
import { auditRecord, device, syncFlag, syncItem, syncStream } from '../../db/schema'
import { chainState, type ChainBreak } from '../models/audit'
import { isRecord } from '../models/util'
import { namesOf, NotFound, own, type Scope } from './common'
import { flag, iso, known, listParams, oneOf, pageOf, ParamError, text, time, type Query } from './params'

const SORTS = ['ts', 'received_at', 'kind', 'user', 'device'] as const
const FILTERS = ['from', 'to', 'kind', 'user', 'device', 'conversation', 'system', 'host', 'session', 'outcome', 'tool'] as const
const OUTCOMES = ['ok', 'error', 'refused', 'approved', 'cancelled', 'timed_out'] as const

type Row = typeof auditRecord.$inferSelect

function present(row: Row, who: Awaited<ReturnType<typeof namesOf>>) {
  return {
    device: who.device(row.deviceId),
    number: row.number,
    seq: row.seq,
    ts: iso(row.ts),
    received_at: iso(row.receivedAt),
    kind: row.kind,
    user: row.whoUser,
    conversation: row.conversation,
    system: row.systemRef,
    host: row.hostRef,
    session: row.sessionRef,
    tool: row.tool,
    outcome: row.outcome,
    hash: row.hash,
    withheld: row.withheld,
    rejected_rule: row.rejectedRule,
    uploaded_by: who.user(row.userId),
  }
}

export async function listAudit(scope: Scope, query: Query) {
  known(query, FILTERS)
  const p = listParams(query, SORTS, 'ts')
  const from = time(query, 'from')
  const to = time(query, 'to')
  if (from && to && from > to) throw new ParamError('from is after to')
  const outcome = oneOf(query, 'outcome', OUTCOMES)
  const [kind, user, dev, conversation, system, host, session, tool] = ['kind', 'user', 'device', 'conversation', 'system', 'host', 'session', 'tool'].map((n) => text(query, n))
  const where = and(
    own(scope, auditRecord.userId),
    from ? gte(auditRecord.ts, from) : undefined,
    to ? lte(auditRecord.ts, to) : undefined,
    kind ? eq(auditRecord.kind, kind) : undefined,
    user ? eq(auditRecord.whoUser, user) : undefined,
    dev ? eq(auditRecord.deviceId, dev) : undefined,
    conversation ? eq(auditRecord.conversation, conversation) : undefined,
    system ? eq(auditRecord.systemRef, system) : undefined,
    host ? eq(auditRecord.hostRef, host) : undefined,
    session ? eq(auditRecord.sessionRef, session) : undefined,
    outcome ? eq(auditRecord.outcome, outcome) : undefined,
    tool ? eq(auditRecord.tool, tool) : undefined,
  )
  const column = { ts: auditRecord.ts, received_at: auditRecord.receivedAt, kind: auditRecord.kind, user: auditRecord.whoUser, device: auditRecord.deviceId }[p.sort]
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [count]] = await Promise.all([
    scope.db.select().from(auditRecord).where(where).orderBy(sql`${direction(column)} nulls last`, asc(auditRecord.deviceId), asc(auditRecord.number)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(auditRecord).where(where),
  ])
  const who = await namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId))
  return pageOf(rows.map((r) => present(r, who)), count?.n ?? 0, p)
}

export async function auditRecordDetail(scope: Scope, deviceId: string, number: number) {
  const [row] = await scope.db.select().from(auditRecord).where(and(eq(auditRecord.deviceId, deviceId), eq(auditRecord.number, number), own(scope, auditRecord.userId)))
  if (!row) throw new NotFound('audit record not found')
  const [item] = await scope.db
    .select({ payload: syncItem.payload })
    .from(syncItem)
    .where(and(eq(syncItem.stream, 'audit'), eq(syncItem.deviceId, deviceId), eq(syncItem.number, number)))
  const [broken] = await scope.db
    .select({ detail: syncFlag.detail })
    .from(syncFlag)
    .where(and(eq(syncFlag.stream, 'audit'), eq(syncFlag.kind, 'chain_break'), eq(syncFlag.deviceId, deviceId), eq(syncFlag.number, number)))
  const who = await namesOf(scope.db, [row.userId], [row.deviceId])
  const detail = isRecord(broken?.detail) ? broken.detail : null
  return {
    v: 1,
    record: present(row, who),
    // The record as the application stored it (`data` is already redacted there); null for a record the intake refused.
    payload: item?.payload ?? null,
    chain_break: broken ? { reason: typeof detail?.reason === 'string' ? detail.reason : null } : null,
  }
}

/** The state of the chain per device: continuous up to which number, broken where. */
export async function auditChains(scope: Scope, query: Query) {
  known(query, ['broken'])
  const p = listParams(query, ['device', 'stored'] as const, 'device', 'asc')
  const onlyBroken = flag(query, 'broken')
  const owner = scope.all ? undefined : eq(device.userId, scope.userId)
  const streams = await scope.db
    .select({ deviceId: syncStream.deviceId, lastNumber: syncStream.lastNumber, lastHash: syncStream.lastHash, ownerId: device.userId, name: device.name })
    .from(syncStream)
    .leftJoin(device, eq(device.clientId, syncStream.deviceId))
    .where(and(eq(syncStream.stream, 'audit'), owner))
    .orderBy(asc(syncStream.deviceId))
  const ids = streams.map((s) => s.deviceId)
  const flags = ids.length
    ? await scope.db
        .select({ deviceId: syncFlag.deviceId, number: syncFlag.number, detail: syncFlag.detail })
        .from(syncFlag)
        .where(and(eq(syncFlag.stream, 'audit'), eq(syncFlag.kind, 'chain_break'), inArray(syncFlag.deviceId, ids)))
        .orderBy(asc(syncFlag.number))
    : []
  const byDevice = new Map<string, ChainBreak[]>()
  for (const f of flags) {
    const reason = isRecord(f.detail) && typeof f.detail.reason === 'string' ? f.detail.reason : null
    byDevice.set(f.deviceId, [...(byDevice.get(f.deviceId) ?? []), { number: f.number, reason }])
  }
  let rows = streams.map((s) => ({ ownerId: s.ownerId, deviceId: s.deviceId, name: s.name, state: chainState(s, byDevice.get(s.deviceId) ?? []) }))
  if (onlyBroken) rows = rows.filter((r) => !r.state.intact)
  rows.sort((a, b) => (p.sort === 'stored' ? a.state.stored - b.state.stored : (a.name ?? a.deviceId).localeCompare(b.name ?? b.deviceId) || a.deviceId.localeCompare(b.deviceId)) * (p.order === 'asc' ? 1 : -1))
  const page = rows.slice(p.offset, p.offset + p.limit)
  const who = await namesOf(scope.db, page.map((r) => r.ownerId), page.map((r) => r.deviceId))
  return pageOf(page.map((r) => ({ device: who.device(r.deviceId), owner: who.user(r.ownerId), ...r.state })), rows.length, p)
}
