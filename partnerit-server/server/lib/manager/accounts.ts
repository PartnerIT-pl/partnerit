// Queries of the administration lists (GET /api/admin/users, GET /api/admin/devices): filtering, sorting and paging are done
// by the database. The answers have the page shape of the manager API (params.ts `pageOf`); the field names are the ones the
// administration has always used (camelCase), so a row is the same as before.
import { and, asc, desc, eq, ilike, isNotNull, or, sql, type SQL } from 'drizzle-orm'
import { alias } from 'drizzle-orm/pg-core'
import type { Db } from '../db'
import { device, user } from '../../db/schema'
import { ROLES } from '../constants'
import { NotFound } from './common'
import { contains, iso, known, listParams, oneOf, pageOf, text, type Query } from './params'

const USER_SORTS = ['name', 'email', 'created'] as const
const USER_STATES = ['active', 'pending', 'banned'] as const

/** The state of an account as the pages name it: banned; pending until the second factor is enrolled; active otherwise. */
const stateCondition = (state: (typeof USER_STATES)[number]): SQL =>
  state === 'banned' ? sql`${user.banned} is true` : state === 'pending' ? sql`(${user.banned} is not true and ${user.twoFactorEnabled} is not true)` : sql`(${user.banned} is not true and ${user.twoFactorEnabled} is true)`

const userColumns = {
  id: user.id,
  email: user.email,
  name: user.name,
  role: user.role,
  banned: user.banned,
  banReason: user.banReason,
  banExpires: user.banExpires,
  twoFactorEnabled: user.twoFactorEnabled,
  createdAt: user.createdAt,
}

function presentUser({ role, ...rest }: { role: string | null; id: string; email: string; name: string; banned: boolean | null; banReason: string | null; banExpires: Date | null; twoFactorEnabled: boolean | null; createdAt: Date }) {
  return { ...rest, banned: rest.banned === true, twoFactorEnabled: rest.twoFactorEnabled === true, roles: String(role ?? '').split(',').filter(Boolean) }
}

/** The accounts: `q` (part of the name or the address), `role`, `state` (active, pending, banned); sort name, email, created. */
export async function listUsers(db: Db, query: Query) {
  known(query, ['q', 'role', 'state'])
  const p = listParams(query, USER_SORTS, 'name', 'asc')
  const q = text(query, 'q')
  const role = oneOf(query, 'role', ROLES)
  const state = oneOf(query, 'state', USER_STATES)
  const where = and(
    q ? or(ilike(user.name, contains(q)), ilike(user.email, contains(q))) : undefined,
    role ? sql`${role} = any(string_to_array(${user.role}, ','))` : undefined,
    state ? stateCondition(state) : undefined,
  )
  const direction = p.order === 'asc' ? asc : desc
  const key = { name: sql`lower(${user.name})`, email: sql`lower(${user.email})`, created: sql`${user.createdAt}` }[p.sort]
  const [rows, [count]] = await Promise.all([
    db.select(userColumns).from(user).where(where).orderBy(direction(key), asc(user.id)).limit(p.limit).offset(p.offset),
    db.select({ n: sql<number>`count(*)::int` }).from(user).where(where),
  ])
  return pageOf(rows.map(presentUser), count?.n ?? 0, p)
}

export async function userDetail(db: Db, id: string) {
  const [row] = await db.select(userColumns).from(user).where(eq(user.id, id))
  if (!row) throw new NotFound('user not found')
  return { v: 1, ...presentUser(row) }
}

const DEVICE_SORTS = ['name', 'user', 'first_seen', 'last_seen'] as const
const DEVICE_STATES = ['active', 'revoked'] as const

/**
 * The devices that completed at least one login (`user_id` is set at the first login). A device of a deleted user stays in the
 * list: its `userId` still names the former owner, `userName` and `userEmail` are null. `revokedBy` is the administrator who
 * revoked it (`revokedByName` is null when that account is gone) or `system:user-deleted` when the user was deleted.
 * Filters: `q` (part of the device name, the owner's name or address, or an identifier), `state` (active, revoked), `user` (owner id).
 */
export async function listDevicesPage(db: Db, query: Query) {
  known(query, ['q', 'state', 'user'])
  const p = listParams(query, DEVICE_SORTS, 'last_seen', 'desc')
  const q = text(query, 'q')
  const state = oneOf(query, 'state', DEVICE_STATES)
  const owner = text(query, 'user')
  const revoker = alias(user, 'revoker')
  const where = and(
    isNotNull(device.userId),
    q ? or(ilike(device.name, contains(q)), ilike(device.host, contains(q)), ilike(device.account, contains(q)), ilike(user.name, contains(q)), ilike(user.email, contains(q)), ilike(device.userId, contains(q)), ilike(device.clientId, contains(q))) : undefined,
    state === 'revoked' ? isNotNull(device.revokedAt) : state === 'active' ? sql`${device.revokedAt} is null` : undefined,
    owner ? eq(device.userId, owner) : undefined,
  )
  const direction = p.order === 'asc' ? asc : desc
  const key = { name: sql`lower(${device.name})`, user: sql`lower(${user.name})`, first_seen: sql`${device.firstSeenAt}`, last_seen: sql`${device.lastSeenAt}` }[p.sort]
  const [rows, [count]] = await Promise.all([
    db
      .select({
        id: device.clientId,
        name: device.name,
        host: device.host,
        account: device.account,
        userId: device.userId,
        userName: user.name,
        userEmail: user.email,
        firstSeenAt: device.firstSeenAt,
        lastSeenAt: device.lastSeenAt,
        revokedAt: device.revokedAt,
        revokedBy: device.revokedBy,
        revokedByName: revoker.name,
        // The core that signed this device in by delegation, from the newest redeemed delegation (null for a device that
        // only ever signed in interactively).
        signedInThroughId: sql<string | null>`(select d.from_client_id from device_delegation d where d.to_client_id = ${device.clientId} and d.redeemed_at is not null order by d.redeemed_at desc limit 1)`,
        signedInThroughName: sql<string | null>`(select f.name from device_delegation d join device f on f.client_id = d.from_client_id where d.to_client_id = ${device.clientId} and d.redeemed_at is not null order by d.redeemed_at desc limit 1)`,
        signedInThroughAt: sql<Date | null>`(select d.redeemed_at from device_delegation d where d.to_client_id = ${device.clientId} and d.redeemed_at is not null order by d.redeemed_at desc limit 1)`.mapWith(device.firstSeenAt),
      })
      .from(device)
      .leftJoin(user, eq(user.id, device.userId))
      .leftJoin(revoker, eq(revoker.id, device.revokedBy))
      .where(where)
      // Without the sort key a row comes last in either order; the devices of deleted users stay together (by owner id).
      .orderBy(sql`${direction(key)} nulls last`, asc(device.userId), asc(device.clientId))
      .limit(p.limit)
      .offset(p.offset),
    db.select({ n: sql<number>`count(*)::int` }).from(device).leftJoin(user, eq(user.id, device.userId)).where(where),
  ])
  return pageOf(rows.map(({ signedInThroughId, signedInThroughName, signedInThroughAt, ...r }) => ({ ...r, signedInThrough: signedInThroughId ? { id: signedInThroughId, name: signedInThroughName, redeemedAt: iso(signedInThroughAt) } : null, firstSeenAt: iso(r.firstSeenAt), lastSeenAt: iso(r.lastSeenAt), revokedAt: iso(r.revokedAt) })), count?.n ?? 0, p)
}
