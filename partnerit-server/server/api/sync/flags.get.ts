import { and, desc, eq, type SQL } from 'drizzle-orm'
import { syncFlag } from '../../db/schema'
import { SYNC_DEFAULT_PAGE, SYNC_MAX_PAGE } from '../../lib/constants'

// Conflicts (a repeat that differs from the stored item), audit chain breaks and refused payloads, newest first.
// Query: kind (conflict, chain_break, secret_suspected), device, limit.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin', 'manager'])
  const query = getQuery(event)
  const where: SQL[] = []
  if (typeof query.kind === 'string' && query.kind) where.push(eq(syncFlag.kind, query.kind))
  if (typeof query.device === 'string' && query.device) where.push(eq(syncFlag.deviceId, query.device))
  const limit = Math.min(Math.max(Number(query.limit ?? SYNC_DEFAULT_PAGE) || SYNC_DEFAULT_PAGE, 1), SYNC_MAX_PAGE)
  const rows = await app.db.select().from(syncFlag).where(and(...where)).orderBy(desc(syncFlag.id)).limit(limit)
  return {
    flags: rows.map((r) => ({ id: r.id, kind: r.kind, device: r.deviceId, user: r.userId, stream: r.stream, number: r.number, detail: r.detail, created_at: r.createdAt.toISOString() })),
  }
}))
