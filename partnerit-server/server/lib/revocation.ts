import { and, eq, isNull, sql } from 'drizzle-orm'
import type { Db } from './db'
import { oauthRefreshToken } from '../db/schema'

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
