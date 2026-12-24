// `POST /api/auth/device/retire-tokens`: a signed-in core makes every copy of its refresh token useless without a new login.
//
// A core that keeps its refresh token in memory leaves a copy with each window it accepted (partnerit-core/src/login.rs).
// When a window key is revoked on the core, that window still has its copy. The core then calls this endpoint with its
// access token, the refresh token it holds and a replacement it made itself: the grant goes on under the replacement and
// every other refresh token of this device and user is deleted. Deleted, not marked as revoked: the library answers the
// return of a revoked token by ending the whole grant, so a kept row would let the old copy end the core's login.
//
// An access token alone starts no new grant: without a live refresh token of the device the endpoint only deletes. The
// replacement is the core's own so that the request can be sent again when its answer was lost.
import { randomUUID } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { and, eq, ne } from 'drizzle-orm'
import { getOAuthProviderApi, type OAuthOptions, type Scope } from '@better-auth/oauth-provider'
import { APIError, createAuthEndpoint } from 'better-auth/api'
import { z } from 'zod'
import type { Db } from './db'
import { oauthRefreshToken } from '../db/schema'
import { RETIRE_MAX_PER_MINUTE } from './constants'
import { AuthFailure, authenticateBearer, databaseKeys, KeyCache, RateLimiter } from './resource-auth'

/**
 * How long a rotation that had begun before the deletion may take to write its new row: the library marks the old row and
 * inserts the new one in two statements, so the deletion is made once more after this time.
 */
const ROTATION_MS = 500

/**
 * The transaction: moves the grant of `current` to `replacement` (both as stored, hashed) and deletes the device's other
 * refresh tokens of the user. True when the grant goes on, also when an earlier call has moved it already.
 */
export async function retireTokens(db: Db, principal: { userId: string; deviceId: string }, tokens: { current: string; replacement: string } | null): Promise<boolean> {
  const mine = and(eq(oauthRefreshToken.clientId, principal.deviceId), eq(oauthRefreshToken.userId, principal.userId))
  const keep = await db.transaction(async (tx) => {
    const rows = await tx.select().from(oauthRefreshToken).where(mine).for('update')
    const live = (hash: string | undefined) => rows.find((r) => r.token === hash && r.revoked === null && r.expiresAt.getTime() > Date.now())
    const moved = live(tokens?.replacement)
    const current = live(tokens?.current)
    // A new row, not the old one under another token: a rotation that has read the old row changes it by its id.
    await tx.delete(oauthRefreshToken).where(moved ? and(mine, ne(oauthRefreshToken.id, moved.id)) : mine)
    if (moved) return moved.id
    if (!tokens || !current) return null
    const id = randomUUID()
    await tx.insert(oauthRefreshToken).values({ ...current, id, token: tokens.replacement })
    return id
  })
  await sleep(ROTATION_MS)
  await db.delete(oauthRefreshToken).where(keep ? and(mine, ne(oauthRefreshToken.id, keep)) : mine)
  return keep !== null
}

export function retireTokensEndpoint(db: Db, issuer: string, provider: OAuthOptions<Scope[]>) {
  const keys = new KeyCache(databaseKeys(db))
  const perMinute = new RateLimiter(RETIRE_MAX_PER_MINUTE, 60_000)
  return createAuthEndpoint(
    '/device/retire-tokens',
    {
      method: 'POST',
      body: z.object({
        refresh_token: z.string().min(1).max(200).optional(),
        // The form of the library's own refresh tokens (32 letters): at least as hard to guess.
        replacement: z.string().regex(/^[A-Za-z]{32,64}$/).optional(),
      }),
    },
    async (ctx) => {
      let principal
      try {
        principal = await authenticateBearer(db, keys, issuer, ctx.request?.headers.get('authorization') ?? ctx.headers?.get('authorization'))
      } catch (error) {
        if (!(error instanceof AuthFailure)) throw error
        throw new APIError('UNAUTHORIZED', { error: error.code, error_description: error.message, message: error.message })
      }
      const wait = perMinute.take(principal.deviceId)
      if (wait > 0) throw new APIError('TOO_MANY_REQUESTS', { error: 'rate_limited', message: 'too many requests from this device' }, { 'Retry-After': String(wait) })
      const { refresh_token: current, replacement } = ctx.body
      if (!current !== !replacement) throw new APIError('BAD_REQUEST', { error: 'invalid_request', message: 'refresh_token and replacement belong together' })
      const { hashToken } = getOAuthProviderApi(ctx, provider)
      const tokens = current && replacement ? { current: await hashToken(current, 'refresh_token'), replacement: await hashToken(replacement, 'refresh_token') } : null
      return ctx.json({ kept: await retireTokens(db, principal, tokens) })
    },
  )
}
