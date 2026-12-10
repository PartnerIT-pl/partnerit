import { and, count, desc, eq, isNotNull, isNull, lt, sql } from 'drizzle-orm'
import type { Db } from './db'
import { device, oauthClient, user } from '../db/schema'
import { MAX_PENDING_DEVICES, PENDING_DEVICE_TTL_SECONDS } from './constants'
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

export async function pendingDeviceCount(db: Db): Promise<number> {
  const [row] = await db.select({ n: count() }).from(device).where(isNull(device.userId))
  return row?.n ?? 0
}

export async function canRegisterAnotherDevice(db: Db): Promise<boolean> {
  await cleanupAbandonedDevices(db)
  return (await pendingDeviceCount(db)) < MAX_PENDING_DEVICES
}

/**
 * Records a completed token request of a device. A new login (`authorization_code`) binds the device to the user who
 * logged in; a refresh only moves the "last seen" time. A revoked device is never touched again.
 * `userId` is the `sub` of the access token that the request returned: it names the user of exactly this token request.
 * Without it the newest refresh token of the device is used, which can be the wrong one when two logins fall in the same
 * second (`created_at` has a resolution of one second); the caller passes it whenever the response carries a token.
 */
export async function markDeviceSeen(db: Db, clientId: string, newLogin: boolean, userId?: string): Promise<void> {
  const latestUser = userId
    ? sql`(select id from "user" where id = ${userId})`
    : sql`(select user_id from oauth_refresh_token where client_id = ${clientId} order by created_at desc limit 1)`
  await db
    .update(device)
    .set({
      userId: newLogin ? sql`coalesce(${latestUser}, ${device.userId})` : sql`coalesce(${device.userId}, ${latestUser})`,
      firstSeenAt: sql`coalesce(${device.firstSeenAt}, now())`,
      lastSeenAt: sql`now()`,
    })
    .where(and(eq(device.clientId, clientId), isNull(device.revokedAt)))
}

/**
 * Devices that completed at least one login. A device of a deleted user stays in the list (the user row is gone, so
 * `userName` and `userEmail` are null while `userId` still names the former owner); it is revoked when the user is deleted.
 */
export function listDevices(db: Db) {
  return db
    .select({
      id: device.clientId,
      name: device.name,
      userId: device.userId,
      userName: user.name,
      userEmail: user.email,
      firstSeenAt: device.firstSeenAt,
      lastSeenAt: device.lastSeenAt,
      revokedAt: device.revokedAt,
    })
    .from(device)
    .leftJoin(user, eq(user.id, device.userId))
    .where(isNotNull(device.userId))
    .orderBy(desc(device.lastSeenAt))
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
  return rows.length
}
