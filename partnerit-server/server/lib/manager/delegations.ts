// The delegation records for the manager's views (GET /api/manager/delegations): who signed in which core through which.
// The model is the table `device_delegation` (server/lib/delegation-records.ts writes it). A delegation is an event of the
// server, not of a device, so it is not a row of `audit_record` (those are the projection of a device's hash-chained audit
// stream, keyed by device and number); the audit views link to this list instead.
import { and, asc, desc, eq, gte, isNotNull, lte, or, sql } from 'drizzle-orm'
import { deviceDelegation } from '../../db/schema'
import { namesOf, own, type Scope } from './common'
import { iso, known, listParams, oneOf, pageOf, text, time, timeEnd, type Query } from './params'

const SORTS = ['created_at', 'redeemed_at'] as const
const STATES = ['redeemed', 'unredeemed'] as const

export async function listDelegations(scope: Scope, query: Query) {
  known(query, ['device', 'from_device', 'to_device', 'user', 'state', 'from', 'to'])
  const p = listParams(query, SORTS, 'created_at')
  const [dev, fromDevice, toDevice, user] = ['device', 'from_device', 'to_device', 'user'].map((n) => text(query, n))
  const state = oneOf(query, 'state', STATES)
  const from = time(query, 'from')
  const to = timeEnd(query, 'to')
  const where = and(
    own(scope, deviceDelegation.userId),
    dev ? or(eq(deviceDelegation.fromClientId, dev), eq(deviceDelegation.toClientId, dev)) : undefined,
    fromDevice ? eq(deviceDelegation.fromClientId, fromDevice) : undefined,
    toDevice ? eq(deviceDelegation.toClientId, toDevice) : undefined,
    user ? eq(deviceDelegation.userId, user) : undefined,
    state === 'redeemed' ? isNotNull(deviceDelegation.redeemedAt) : state === 'unredeemed' ? sql`${deviceDelegation.redeemedAt} is null` : undefined,
    from ? gte(deviceDelegation.createdAt, from) : undefined,
    to ? lte(deviceDelegation.createdAt, to) : undefined,
  )
  const column = p.sort === 'created_at' ? deviceDelegation.createdAt : deviceDelegation.redeemedAt
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [count]] = await Promise.all([
    scope.db
      .select({ id: deviceDelegation.id, from: deviceDelegation.fromClientId, to: deviceDelegation.toClientId, user: deviceDelegation.userId, createdAt: deviceDelegation.createdAt, redeemedAt: deviceDelegation.redeemedAt })
      .from(deviceDelegation)
      .where(where)
      .orderBy(sql`${direction(column)} nulls last`, asc(deviceDelegation.id))
      .limit(p.limit)
      .offset(p.offset),
    scope.db.select({ n: sql<number>`count(*)::int` }).from(deviceDelegation).where(where),
  ])
  const who = await namesOf(scope.db, rows.map((r) => r.user), rows.flatMap((r) => [r.from, r.to]))
  return pageOf(
    rows.map((r) => ({ id: r.id, kind: 'device_delegated', from: who.device(r.from), to: who.device(r.to), user: who.user(r.user), created_at: iso(r.createdAt), redeemed_at: iso(r.redeemedAt) })),
    count?.n ?? 0,
    p,
  )
}
