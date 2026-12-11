import { and, asc, eq, gt, type SQL } from 'drizzle-orm'
import { syncItem } from '../../db/schema'
import { SYNC_DEFAULT_PAGE, SYNC_MAX_PAGE, SYNC_STREAMS } from '../../lib/constants'

// Read side for managers and administrators (everything) and operators (only what they uploaded themselves).
// Query: device, stream, after (a number; needs device and stream), limit. Oldest first; `next_after` is the cursor for the
// following page when device and stream are both given.
export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin', 'manager', 'operator'])
  const query = getQuery(event)
  const device = typeof query.device === 'string' && query.device ? query.device : undefined
  const stream = typeof query.stream === 'string' && query.stream ? query.stream : undefined
  if (stream && !(SYNC_STREAMS as readonly string[]).includes(stream)) throw createError({ statusCode: 400, statusMessage: 'unknown stream' })
  const after = query.after === undefined ? 0 : Number(query.after)
  if (!Number.isSafeInteger(after) || after < 0) throw createError({ statusCode: 400, statusMessage: 'after must be a non-negative integer' })
  if (after > 0 && !(device && stream)) throw createError({ statusCode: 400, statusMessage: 'after needs device and stream' })
  const limit = Math.min(Math.max(Number(query.limit ?? SYNC_DEFAULT_PAGE) || SYNC_DEFAULT_PAGE, 1), SYNC_MAX_PAGE)
  const where: SQL[] = []
  if (!caller.roles.some((role) => role === 'admin' || role === 'manager')) where.push(eq(syncItem.userId, caller.id))
  if (device) where.push(eq(syncItem.deviceId, device))
  if (stream) where.push(eq(syncItem.stream, stream))
  if (after > 0) where.push(gt(syncItem.number, after))
  const rows = await caller.app.db
    .select()
    .from(syncItem)
    .where(and(...where))
    .orderBy(asc(syncItem.deviceId), asc(syncItem.stream), asc(syncItem.number))
    .limit(limit)
  const items = rows.map((r) => ({
    id: r.id, device: r.deviceId, user: r.userId, stream: r.stream, number: r.number, sha256: r.sha256,
    received_at: r.receivedAt.toISOString(), kind: r.kind, subject: r.subject, object: r.object, payload: r.payload, rejected_rule: r.rejectedRule,
  }))
  return { items, next_after: device && stream && items.length === limit ? items[items.length - 1]!.number : null }
}))
