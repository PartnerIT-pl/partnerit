// The database side of single sign-on by delegation (the endpoint is server/lib/delegation.ts): the delegation record,
// the withdrawal of open codes, the bookkeeping at redemption and the clean-up of the grants' short sessions. Plain
// database code with no better-auth import, so the device and revocation code can use it.
import { and, eq, inArray, isNotNull, isNull, lt, ne, notInArray, or, sql, type SQL } from 'drizzle-orm'
import type { Db } from './db'
import { deviceDelegation, oauthRefreshToken, session, verification } from '../db/schema'

/** Which open (not yet redeemed) codes to withdraw: those a device issued or is the target of, those of a user, or the codes for a device that were issued for anybody but its owner. */
export type CodeScope = { clientId: string } | { userId: string } | { targetClientId: string; ownerId: string }

/**
 * Withdraws open delegation codes: the code rows of the authorization server are deleted, so a redemption fails as an
 * unknown code, and so are the grants' short sessions. A code is checked when it is issued; this closes the minute
 * between issue and redemption when the device that issued it, the target or the user is revoked, or when the target
 * has been bound to a different user in the meantime. Returns the number of codes withdrawn.
 */
export async function withdrawOpenCodes(db: Db, scope: CodeScope): Promise<number> {
  const where: SQL | undefined =
    'clientId' in scope
      ? or(eq(deviceDelegation.fromClientId, scope.clientId), eq(deviceDelegation.toClientId, scope.clientId))
      : 'userId' in scope
        ? eq(deviceDelegation.userId, scope.userId)
        : and(eq(deviceDelegation.toClientId, scope.targetClientId), ne(deviceDelegation.userId, scope.ownerId))
  return db.transaction(async (tx) => {
    const open = await tx
      .select({ codeHash: deviceDelegation.codeHash, sessionId: deviceDelegation.sessionId })
      .from(deviceDelegation)
      .where(and(isNull(deviceDelegation.redeemedAt), where))
    if (open.length === 0) return 0
    await tx.delete(verification).where(inArray(verification.identifier, open.map((row) => row.codeHash)))
    await tx.delete(session).where(inArray(session.id, open.map((row) => row.sessionId)))
    return open.length
  })
}

/**
 * Called after a successful `authorization_code` token request of a device. When the code it redeemed was a delegated
 * one: the delegation is marked redeemed, the device's older refresh tokens are revoked (one live refresh family per
 * core) and the grant's session is deleted. Returns whether the redemption was a delegated one.
 */
export async function finishDelegatedRedemption(db: Db, clientId: string): Promise<boolean> {
  return db.transaction(async (tx) => {
    const redeemed = await tx
      .update(deviceDelegation)
      .set({ redeemedAt: sql`now()` })
      .where(
        and(
          eq(deviceDelegation.toClientId, clientId),
          isNull(deviceDelegation.redeemedAt),
          inArray(
            deviceDelegation.codeHash,
            tx
              .select({ id: oauthRefreshToken.authorizationCodeId })
              .from(oauthRefreshToken)
              .where(and(eq(oauthRefreshToken.clientId, clientId), isNull(oauthRefreshToken.revoked), isNotNull(oauthRefreshToken.authorizationCodeId))),
          ),
        ),
      )
      .returning({ codeHash: deviceDelegation.codeHash, sessionId: deviceDelegation.sessionId })
    if (redeemed.length === 0) return false
    const codes = redeemed.map((row) => row.codeHash)
    await tx
      .update(oauthRefreshToken)
      .set({ revoked: sql`now()` })
      .where(
        and(
          eq(oauthRefreshToken.clientId, clientId),
          isNull(oauthRefreshToken.revoked),
          or(isNull(oauthRefreshToken.authorizationCodeId), notInArray(oauthRefreshToken.authorizationCodeId, codes)),
        ),
      )
    await tx.delete(session).where(inArray(session.id, redeemed.map((row) => row.sessionId)))
    return true
  })
}

/** Deletes the grants' sessions that have expired without a redemption. Returns how many. */
export async function purgeGrantSessions(db: Db): Promise<number> {
  const rows = await db
    .delete(session)
    .where(and(lt(session.expiresAt, sql`now()`), inArray(session.id, db.select({ id: deviceDelegation.sessionId }).from(deviceDelegation))))
    .returning({ id: session.id })
  return rows.length
}
