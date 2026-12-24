import { and, asc, count, desc, eq, isNotNull, isNull, lt, min, sql } from 'drizzle-orm'
import type { Db } from './db'
import { device, oauthClient } from '../db/schema'
import { createHmac } from 'node:crypto'
import { isIPv6 } from 'node:net'
import { MAX_PENDING_DEVICES, MAX_PENDING_DEVICES_PER_ADDRESS, PENDING_DEVICE_TTL_SECONDS } from './constants'
import { withdrawOpenCodes } from './delegation-records'
import { revokeRefreshTokens } from './revocation'

/** Removes registrations that never completed a login (and their OAuth clients). */
export async function cleanupAbandonedDevices(db: Db): Promise<number> {
  const cutoff = new Date(Date.now() - PENDING_DEVICE_TTL_SECONDS * 1000)
  return db.transaction(async (tx) => {
    const stale = await tx
      .delete(device)
      .where(and(isNull(device.userId), isNull(device.firstSeenAt), lt(device.createdAt, cutoff)))
      .returning({ clientId: device.clientId })
    for (const { clientId } of stale) await tx.delete(oauthClient).where(eq(oauthClient.clientId, clientId))
    return stale.length
  })
}

/** How long a new registration is spared while an older one can make room: a person is probably logging in with it. */
const FRESH_MS = 10 * 60 * 1000

/**
 * Removes the oldest unfinished registration (and its OAuth client) of the client address that holds the most of them; one of the
 * last FRESH_MS only when there is no older one.
 */
async function dropOldestOfLargestSource(db: Db): Promise<void> {
  await db.transaction(async (tx) => {
    const unfinished = and(isNull(device.userId), isNull(device.firstSeenAt))
    const old = and(unfinished, lt(device.createdAt, new Date(Date.now() - FRESH_MS)))
    const [anyOld] = await tx.select({ clientId: device.clientId }).from(device).where(old).limit(1)
    const pending = anyOld ? old : unfinished
    const [source] = await tx.select({ from: device.registeredFrom }).from(device).where(pending).groupBy(device.registeredFrom).orderBy(desc(count()), asc(min(device.createdAt))).limit(1)
    if (!source) return
    const [oldest] = await tx.select({ clientId: device.clientId }).from(device)
      .where(and(pending, source.from === null ? isNull(device.registeredFrom) : eq(device.registeredFrom, source.from))).orderBy(asc(device.createdAt), asc(device.clientId)).limit(1)
    if (!oldest) return
    // Only while it is still unfinished: a login may complete between the two statements.
    const gone = await tx.delete(device).where(and(eq(device.clientId, oldest.clientId), pending)).returning({ clientId: device.clientId })
    if (gone.length > 0) await tx.delete(oauthClient).where(eq(oauthClient.clientId, oldest.clientId))
  })
}

export async function pendingDeviceCount(db: Db): Promise<number> {
  const [row] = await db.select({ n: count() }).from(device).where(isNull(device.userId))
  return row?.n ?? 0
}

/** The /48 of an IPv6 address, the same for every way of writing it (`::` stands for as many zero groups as are missing). */
function networkOf(address: string): string {
  const [head = '', tail] = address.split('%')[0]!.split('::')
  const groups = (part: string) => (part ? part.split(':') : [])
  const left = groups(head)
  const right = groups(tail ?? '')
  // A dotted IPv4 end counts as two groups; it is never within the first three of an address that is not all zeros there.
  const missing = Math.max(0, 8 - left.length - right.length - (address.includes('.') ? 1 : 0))
  return [...left, ...Array<string>(missing).fill('0'), ...right].slice(0, 3).map((g) => parseInt(g, 16).toString(16)).join(':')
}

/**
 * The value stored for a client address: a keyed hash (the address itself is personal data and is not kept), with an IPv6
 * address cut to its /48 (the largest prefix one site is usually given) so that all of a subscriber's addresses count as one. `address` is the value of
 * CLIENT_IP_HEADER, which server/api/auth/[...all].ts sets from the socket or, with TRUST_PROXY, from X-Forwarded-For.
 */
export function addressKey(secret: string, address: string | null | undefined): string {
  const value = (address ?? '').trim().toLowerCase() || 'unknown'
  const prefix = isIPv6(value) && !value.startsWith('::ffff:') ? networkOf(value) : value
  return createHmac('sha256', secret).update(`registration-address:${prefix}`).digest('hex').slice(0, 32)
}

/**
 * Whether another unfinished registration may be taken. Two caps: one per client address, and the global one as the last
 * bound. At the global cap the oldest unfinished registration of the source that holds the most makes room, so that no number of
 * addresses that register and never log in locks the other clients out.
 */
export async function canRegisterAnotherDevice(db: Db, from?: string): Promise<boolean> {
  await cleanupAbandonedDevices(db)
  if (from) {
    const [row] = await db.select({ n: count() }).from(device).where(and(isNull(device.userId), eq(device.registeredFrom, from)))
    if ((row?.n ?? 0) >= MAX_PENDING_DEVICES_PER_ADDRESS) return false
  }
  for (let over = (await pendingDeviceCount(db)) - MAX_PENDING_DEVICES + 1; over > 0; over--) await dropOldestOfLargestSource(db)
  return true
}

/**
 * Records a completed token request of a device. A device belongs to the first user who completes a login on it (an
 * interactive one or a delegated one) and never changes owner afterwards (a revoked device is
 * registered again and appears as a new one). A refresh only moves the "last seen" time. A revoked
 * device is never touched again. When the device has just been bound, the open delegation codes that name it for any
 * other user are withdrawn.
 * `userId` is the `sub` of the access token that the request returned: it names the user of exactly this token request.
 * Without it the newest refresh token of the device is used, which can be the wrong one when two logins fall in the same
 * second (`created_at` has a resolution of one second); the caller passes it whenever the response carries a token.
 */
export async function markDeviceSeen(db: Db, clientId: string, newLogin: boolean, userId?: string): Promise<void> {
  const latestUser = userId
    ? sql`(select id from "user" where id = ${userId})`
    : sql`(select user_id from oauth_refresh_token where client_id = ${clientId} order by created_at desc limit 1)`
  const [row] = await db
    .update(device)
    .set({
      userId: sql`coalesce(${device.userId}, ${latestUser})`,
      firstSeenAt: sql`coalesce(${device.firstSeenAt}, now())`,
      lastSeenAt: sql`now()`,
    })
    .where(and(eq(device.clientId, clientId), isNull(device.revokedAt)))
    .returning({ userId: device.userId })
  if (newLogin && row?.userId) await withdrawOpenCodes(db, { targetClientId: clientId, ownerId: row.userId })
}

/**
 * Revokes a device for good: the OAuth client is disabled (the identifier can never log in again; the application has
 * to register again and appears as a new device) and its refresh tokens are revoked. Returns false for an unknown device.
 */
export async function revokeDevice(db: Db, clientId: string, revokedBy: string): Promise<boolean> {
  const updated = await db
    .update(device)
    .set({ revokedAt: sql`coalesce(${device.revokedAt}, now())`, revokedBy })
    .where(and(eq(device.clientId, clientId), isNotNull(device.userId)))
    .returning({ clientId: device.clientId })
  if (updated.length === 0) return false
  await db.update(oauthClient).set({ disabled: true }).where(eq(oauthClient.clientId, clientId))
  await revokeRefreshTokens(db, { clientId })
  await withdrawOpenCodes(db, { clientId })
  return true
}

/** `revoked_by` of a device that was revoked because its user was deleted (there is no single person to name). */
export const REVOKED_BY_USER_DELETION = 'system:user-deleted'

/**
 * Revokes every device of a user (used when the user is deleted): the devices are marked revoked, their OAuth clients are
 * disabled and their refresh tokens are revoked. Devices that are already revoked keep their original time and author.
 * Returns the number of devices of the user.
 */
export async function revokeDevicesOfUser(db: Db, userId: string, revokedBy: string): Promise<number> {
  const rows = await db
    .update(device)
    .set({ revokedAt: sql`coalesce(${device.revokedAt}, now())`, revokedBy: sql`coalesce(${device.revokedBy}, ${revokedBy})` })
    .where(eq(device.userId, userId))
    .returning({ clientId: device.clientId })
  for (const { clientId } of rows) {
    await db.update(oauthClient).set({ disabled: true }).where(eq(oauthClient.clientId, clientId))
    await revokeRefreshTokens(db, { clientId })
  }
  await withdrawOpenCodes(db, { userId })
  return rows.length
}
