// Queries of the audit views (GET /api/manager/audit...). The model is the table `audit_record`
// (server/lib/models/audit.ts); the chain state comes from `sync_stream` and the `chain_break` flags of `sync_flag`.
import { and, asc, desc, eq, gte, inArray, lte, sql, type SQL } from 'drizzle-orm'
import { auditRecord, device, syncFlag, syncItem, syncStream } from '../../db/schema'
import { CHAIN_BREAKS_SHOWN, chainState, type ChainBreak } from '../models/audit'
import { isRecord } from '../models/util'
import { namesOf, NotFound, own, refNamesOf, type Scope } from './common'
import { recordInWorkspace, workspaceParam } from '../workspaces'
import { flag, iso, known, listParams, oneOf, pageOf, ParamError, text, time, timeEnd, type Query } from './params'

const SORTS = ['ts', 'received_at', 'kind', 'user', 'device'] as const
const FILTERS = ['workspace', 'from', 'to', 'kind', 'user', 'device', 'conversation', 'system', 'host', 'server', 'session', 'outcome', 'tool'] as const
const OUTCOMES = ['ok', 'error', 'refused', 'pending', 'approved', 'cancelled', 'timed_out'] as const

type Row = typeof auditRecord.$inferSelect

function present(row: Row, who: Awaited<ReturnType<typeof namesOf>>, refs: Awaited<ReturnType<typeof refNamesOf>>) {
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
    system_name: refs.system(row.systemRef),
    ...refs.systemMark(row.systemRef),
    system_name_hidden: refs.systemHidden(row.systemRef),
    host: row.hostRef,
    host_name: refs.host(row.hostRef),
    // The server's address as the record carries it (`host` or `host:port`), or null for a record without one.
    server: row.serverRef,
    session: row.sessionRef,
    tool: row.tool,
    outcome: row.outcome,
    hash: row.hash,
    withheld: row.withheld,
    rejected_rule: row.rejectedRule,
    // `{instance, host, account}` of the core that wrote the record (from `data.context.core`), or null. Reported by the core.
    core: row.core ?? null,
    uploaded_by: who.user(row.userId),
  }
}

export async function listAudit(scope: Scope, query: Query) {
  known(query, FILTERS)
  const p = listParams(query, SORTS, 'ts')
  const from = time(query, 'from')
  const to = timeEnd(query, 'to')
  if (from && to && from > to) throw new ParamError('from is after to', 'from_after_to')
  const outcome = oneOf(query, 'outcome', OUTCOMES)
  const [kind, user, dev, conversation, system, host, server, session, tool] = ['kind', 'user', 'device', 'conversation', 'system', 'host', 'server', 'session', 'tool'].map((n) => text(query, n))
  const workspace = await workspaceParam(scope.db, query)
  const where = and(
    workspace ? recordInWorkspace(workspace, { system: auditRecord.systemRef, host: auditRecord.hostRef, conversation: auditRecord.conversation, user: auditRecord.userId, server: auditRecord.serverRef }, scope) : undefined,
    own(scope, auditRecord.userId),
    from ? gte(auditRecord.ts, from) : undefined,
    to ? lte(auditRecord.ts, to) : undefined,
    kind ? eq(auditRecord.kind, kind) : undefined,
    user ? eq(auditRecord.whoUser, user) : undefined,
    dev ? eq(auditRecord.deviceId, dev) : undefined,
    conversation ? eq(auditRecord.conversation, conversation) : undefined,
    system ? eq(auditRecord.systemRef, system) : undefined,
    host ? eq(auditRecord.hostRef, host) : undefined,
    server ? eq(auditRecord.serverRef, server) : undefined,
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
  const [who, refs] = await Promise.all([namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId)), refNamesOf(scope, rows.map((r) => r.systemRef), rows.map((r) => r.hostRef))])
  return pageOf(rows.map((r) => present(r, who, refs)), count?.n ?? 0, p)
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
  const [who, refs] = await Promise.all([namesOf(scope.db, [row.userId], [row.deviceId]), refNamesOf(scope, [row.systemRef], [row.hostRef])])
  const detail = isRecord(broken?.detail) ? broken.detail : null
  return {
    v: 1,
    record: present(row, who, refs),
    // The record as the application stored it (`data` is already redacted there); null for a record the intake refused.
    payload: item?.payload ?? null,
    chain_break: broken ? { reason: typeof detail?.reason === 'string' ? detail.reason : null } : null,
  }
}

/**
 * The state of the chain per device: continuous up to which number, broken where. Filtering, sorting and paging are done
 * by the database; only the devices of the page are read further, and of their flags only the first CHAIN_BREAKS_SHOWN
 * of each (a device with many breaks costs one page of them, not all). Names sort by the database's collation.
 */
export async function auditChains(scope: Scope, query: Query) {
  known(query, ['broken'])
  const p = listParams(query, ['device', 'stored'] as const, 'device', 'asc')
  const onlyBroken = flag(query, 'broken')
  const owner = scope.all ? undefined : eq(device.userId, scope.userId)
  const hasBreak = sql`exists (select 1 from ${syncFlag} where ${syncFlag.stream} = 'audit' and ${syncFlag.kind} = 'chain_break' and ${syncFlag.deviceId} = ${syncStream.deviceId})`
  const where = and(eq(syncStream.stream, 'audit'), owner, onlyBroken ? hasBreak : undefined)
  const direction = p.order === 'asc' ? asc : desc
  const sortKey = p.sort === 'stored' ? syncStream.lastNumber : sql`coalesce(${device.name}, ${syncStream.deviceId})`
  const [streams, [count]] = await Promise.all([
    scope.db
      .select({ deviceId: syncStream.deviceId, lastNumber: syncStream.lastNumber, lastHash: syncStream.lastHash, ownerId: device.userId, name: device.name })
      .from(syncStream)
      .leftJoin(device, eq(device.clientId, syncStream.deviceId))
      .where(where)
      .orderBy(direction(sortKey), direction(syncStream.deviceId))
      .limit(p.limit)
      .offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(syncStream).leftJoin(device, eq(device.clientId, syncStream.deviceId)).where(where),
  ])
  const ids = streams.map((s) => s.deviceId)
  const chainBreaks = and(eq(syncFlag.stream, 'audit'), eq(syncFlag.kind, 'chain_break'), inArray(syncFlag.deviceId, ids))
  const ranked = scope.db
    .select({
      deviceId: syncFlag.deviceId,
      number: syncFlag.number,
      detail: syncFlag.detail,
      rank: sql<number>`row_number() over (partition by ${syncFlag.deviceId} order by ${syncFlag.number})`.as('rank'),
    })
    .from(syncFlag)
    .where(chainBreaks)
    .as('ranked')
  const [counts, flags] = ids.length
    ? await Promise.all([
        scope.db.select({ deviceId: syncFlag.deviceId, n: sql<number>`count(*)::int` }).from(syncFlag).where(chainBreaks).groupBy(syncFlag.deviceId),
        scope.db.select({ deviceId: ranked.deviceId, number: ranked.number, detail: ranked.detail }).from(ranked).where(lte(ranked.rank, CHAIN_BREAKS_SHOWN)).orderBy(asc(ranked.number)),
      ])
    : [[], []]
  const total = new Map(counts.map((c) => [c.deviceId, c.n]))
  const byDevice = new Map<string, ChainBreak[]>()
  for (const f of flags) {
    const reason = isRecord(f.detail) && typeof f.detail.reason === 'string' ? f.detail.reason : null
    byDevice.set(f.deviceId, [...(byDevice.get(f.deviceId) ?? []), { number: f.number, reason }])
  }
  const who = await namesOf(scope.db, streams.map((r) => r.ownerId), ids)
  return pageOf(
    streams.map((s) => ({ device: who.device(s.deviceId), owner: who.user(s.ownerId), ...chainState(s, byDevice.get(s.deviceId) ?? [], CHAIN_BREAKS_SHOWN, total.get(s.deviceId) ?? 0) })),
    count?.n ?? 0,
    p,
  )
}
