import { setTimeout as sleep } from 'node:timers/promises'
import { and, eq, isNull, sql } from 'drizzle-orm'
import type { Db } from './db'
import { oauthRefreshToken, tokenFloor } from '../db/schema'
import { withdrawOpenCodes } from './delegation-records'

/**
 * Revokes the refresh tokens of a user, of a device (OAuth client), or of both at once. The access tokens already issued
 * stay valid until they expire (they are verified offline); the effect is that the next refresh is refused.
 * Returns the number of tokens revoked.
 */
export async function revokeRefreshTokens(db: Db, scope: { userId?: string; clientId?: string }): Promise<number> {
  if (!scope.userId && !scope.clientId) throw new Error('revokeRefreshTokens needs a user or a device')
  const conditions = [isNull(oauthRefreshToken.revoked)]
  if (scope.userId) conditions.push(eq(oauthRefreshToken.userId, scope.userId))
  if (scope.clientId) conditions.push(eq(oauthRefreshToken.clientId, scope.clientId))
  const rows = await db.update(oauthRefreshToken).set({ revoked: sql`now()` }).where(and(...conditions)).returning({ id: oauthRefreshToken.id })
  return rows.length
}

/**
 * Voids everything that was issued to the user before this moment and that this server decides about: access tokens (the
 * API of the application refuses a token whose `iat` is not later than the second of the moment) and window keys (usable
 * again after the next interactive login). A core that checks a ticket offline stays as it is until the ticket expires (at
 * most the ticket's lifetime, by default 24 hours). Refresh tokens and sessions are ended by the caller.
 */
export async function voidIssuedTokens(db: Db, userId: string): Promise<void> {
  // The clock of this process, like the `iat` of the tokens and `last_login_at` of the keys: the database's own `now()` follows its session time zone.
  const validFrom = new Date()
  await db
    .insert(tokenFloor)
    .values({ userId, validFrom })
    .onConflictDoUpdate({ target: tokenFloor.userId, set: { validFrom: sql`greatest(${tokenFloor.validFrom}, excluded.valid_from)` } })
}

/** Whether an access token issued at `issuedAt` (seconds since the epoch, 0 when the token has none) predates the floor `validFrom`. */
export function issuedBeforeFloor(issuedAt: number, validFrom: Date | null | undefined): boolean {
  return !!validFrom && issuedAt <= Math.floor(validFrom.getTime() / 1000)
}

/**
 * How long a rotation of a refresh token that had begun before a revocation may take to write its new row: the library marks the
 * old row and inserts the new one in two statements, so a revocation is made once more after this time.
 */
export const ROTATION_MS = 500

/**
 * Ends every login of a user: the access tokens and window keys (`voidIssuedTokens`), the open delegation codes and the refresh
 * tokens, all once more after ROTATION_MS, so that a refresh or a delegation that was under way leaves nothing behind. The codes go after
 * the floor: a delegation that writes its code later sees the floor and withdraws it itself. Browser sessions are ended by the caller,
 * before this. Returns the number of refresh tokens revoked. `pause` is the wait between the two rounds; a test writes in it what was
 * under way.
 */
export async function endLogins(db: Db, userId: string, pause: () => Promise<unknown> = () => sleep(ROTATION_MS)): Promise<number> {
  const end = async () => {
    await voidIssuedTokens(db, userId)
    await withdrawOpenCodes(db, { userId })
    return revokeRefreshTokens(db, { userId })
  }
  const revoked = await end()
  await pause()
  // The floor moves in any case: the ticket of a rotation can be younger than the first floor although its refresh token was already seen.
  return revoked + await end()
}
