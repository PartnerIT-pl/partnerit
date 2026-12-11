// Queries of the flag view (GET /api/sync/flags). The model is the table `sync_flag` (the intake raises a flag for a conflict,
// a break in an audit chain and a payload refused as a suspected secret). Filtering, sorting and paging are done by the database.
import { and, asc, desc, eq, sql } from 'drizzle-orm'
import { syncFlag } from '../../db/schema'
import { SYNC_DEFAULT_PAGE, SYNC_MAX_PAGE } from '../constants'
import { namesOf, own, type Scope } from './common'
import { iso, known, listParams, oneOf, pageOf, text, type Query } from './params'

const KINDS = ['conflict', 'chain_break', 'secret_suspected'] as const

export async function listFlags(scope: Scope, query: Query) {
  known(query, ['kind', 'device'])
  const p = listParams(query, ['created_at'] as const, 'created_at', 'desc', { max: SYNC_MAX_PAGE, default: SYNC_DEFAULT_PAGE })
  const kind = oneOf(query, 'kind', KINDS)
  const dev = text(query, 'device')
  const where = and(own(scope, syncFlag.userId), kind ? eq(syncFlag.kind, kind) : undefined, dev ? eq(syncFlag.deviceId, dev) : undefined)
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [count]] = await Promise.all([
    scope.db.select().from(syncFlag).where(where).orderBy(direction(syncFlag.id)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(syncFlag).where(where),
  ])
  const who = await namesOf(scope.db, rows.map((r) => r.userId), rows.map((r) => r.deviceId))
  return pageOf(
    rows.map((r) => ({ id: r.id, kind: r.kind, device: who.device(r.deviceId), user: who.user(r.userId), stream: r.stream, number: r.number, detail: r.detail, created_at: iso(r.createdAt) })),
    count?.n ?? 0,
    p,
  )
}
