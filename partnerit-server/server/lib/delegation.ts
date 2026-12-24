// Single sign-on by delegation. `POST /api/auth/device/delegate`: a signed-in core (the caller, authenticated by its access
// token) asks for a one-time authorization code for another core of the same user (the target). The code is written
// exactly as the library's own authorization endpoint writes it, so the library's standard token endpoint redeems it with
// the target's own PKCE verifier: PKCE, single use, the resource check, the per-client refresh-token family, rotation and
// revocation are the library's code. No token of any kind goes to the caller. The design and its evidence are in
// docs/spikes/sso-delegation.md.
import { randomBytes, randomUUID } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import { getOAuthProviderApi, type OAuthOptions, type Scope } from '@better-auth/oauth-provider'
import { APIError, createAuthEndpoint } from 'better-auth/api'
import { z } from 'zod'
import type { Db } from './db'
import { device, deviceDelegation, oauthClient } from '../db/schema'
import { DELEGATION_CODE_SECONDS, DELEGATION_MAX_PER_DAY, DELEGATION_MAX_PER_MINUTE, DELEGATION_SESSION_SECONDS, RESOURCE_ID, SCOPES } from './constants'
import { delegationMessage, isWindowKey, signatureValid, signedTimeFresh, touchWindowKey, windowKeyState } from './window-keys'
import { AuthFailure, authenticateBearer, databaseKeys, ensureAllowed, KeyCache, RateLimiter } from './resource-auth'

export interface DelegationOptions {
  /** The options the authorization server is built with: the code is stored under the identifier the provider itself computes. */
  provider: OAuthOptions<Scope[]>
  /** The longest age (seconds) of the caller's ticket. */
  ticketMaxAgeSeconds: number
}

const refusal = (status: 'UNAUTHORIZED' | 'FORBIDDEN' | 'TOO_MANY_REQUESTS', error: string, message: string, headers?: Record<string, string>) =>
  new APIError(status, { error, error_description: message, message }, headers)

export function delegateEndpoint(db: Db, issuer: string, options: DelegationOptions) {
  const keys = new KeyCache(databaseKeys(db))
  // Per delegating core, in memory (one server process), in addition to the limit per address of the plugin's rule.
  const perMinute = new RateLimiter(DELEGATION_MAX_PER_MINUTE, 60_000)
  const perDay = new RateLimiter(DELEGATION_MAX_PER_DAY, 24 * 3600_000)
  return createAuthEndpoint(
    '/device/delegate',
    {
      method: 'POST',
      body: z.object({
        client_id: z.string().min(1).max(100),
        // A 32-byte SHA-256 digest, base64url without padding: exactly 43 characters. S256 only, like the library.
        code_challenge: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
        code_challenge_method: z.literal('S256').optional(),
        // The window's signature (server/lib/window-keys.ts) over the caller device, the target device, the challenge and the
        // signed time, by a key registered for the caller's user at an interactive login. The fields are checked in the
        // handler, so a missing one is the same refusal as a wrong one.
        window_key: z.string().max(100).optional(),
        signature: z.string().max(200).optional(),
        signed_at: z.number().int().optional(),
      }),
    },
    async (ctx) => {
      let principal
      try {
        principal = await authenticateBearer(db, keys, issuer, ctx.request?.headers.get('authorization') ?? ctx.headers?.get('authorization'))
      } catch (error) {
        if (!(error instanceof AuthFailure)) throw error
        throw refusal('UNAUTHORIZED', error.code, error.message)
      }
      // A ticket alone must not become a 90-day refresh family of another core: the caller renews its ticket first, which
      // needs its refresh token.
      const age = Date.now() / 1000 - principal.issuedAt
      if (principal.issuedAt <= 0 || age > options.ticketMaxAgeSeconds || age < -60) {
        throw refusal('UNAUTHORIZED', 'stale_ticket', 'the access token is too old for a delegation; refresh it first')
      }
      const wait = Math.max(perMinute.take(principal.deviceId), perDay.take(principal.deviceId))
      if (wait > 0) throw refusal('TOO_MANY_REQUESTS', 'rate_limited', 'too many delegations from this device', { 'Retry-After': String(wait) })

      // The signature comes before anything that depends on the target, so a core without the window's key learns nothing
      // about which devices exist. A core cannot make it; the answers name the reason because the caller is authenticated.
      const { window_key: key, signature, signed_at: signedAt } = ctx.body
      if (!key || !signature || signedAt === undefined) throw refusal('UNAUTHORIZED', 'signature_required', 'a delegation needs the window\'s signature')
      if (!isWindowKey(key)) throw refusal('UNAUTHORIZED', 'invalid_window_key', 'the window key is not valid')
      const state = await windowKeyState(db, principal.userId, key)
      if (state !== 'usable') throw refusal('UNAUTHORIZED', state === 'revoked' ? 'window_key_revoked' : 'unknown_window_key', 'the window key is not registered for this user')
      if (!signedTimeFresh(signedAt)) throw refusal('UNAUTHORIZED', 'stale_signature', 'the signed time is too old or in the future')
      if (!signatureValid(key, delegationMessage({ callerDevice: principal.deviceId, targetDevice: ctx.body.client_id, challenge: ctx.body.code_challenge, signedAt }), signature)) {
        throw refusal('UNAUTHORIZED', 'invalid_signature', 'the signature does not match this delegation')
      }

      // One refusal for every way the target can be wrong, so the answer does not tell which devices exist.
      const invalidTarget = () => refusal('FORBIDDEN', 'invalid_target', 'this device cannot be signed in by delegation')
      if (ctx.body.client_id === principal.deviceId) throw invalidTarget()
      const checkTarget = async () => {
        const [target] = await db
          .select({ userId: device.userId, revokedAt: device.revokedAt, disabled: oauthClient.disabled })
          .from(device)
          .innerJoin(oauthClient, eq(oauthClient.clientId, device.clientId))
          .where(and(eq(device.clientId, ctx.body.client_id)))
        if (!target || target.revokedAt || target.disabled) throw invalidTarget()
        if (target.userId !== null && target.userId !== principal.userId) throw invalidTarget()
      }
      await checkTarget()

      // The library's token endpoint wants a live `session` row (it checks `session.expiresAt` and puts the id in `sid`).
      // The delegating core's own session may be gone (refresh tokens outlive sessions), so the grant gets a session of
      // its own: no cookie, nobody holds its token, and it is deleted at redemption or when it expires.
      const now = Date.now()
      const grantSession = await ctx.context.internalAdapter.createSession(principal.userId, false, {
        expiresAt: new Date(now + DELEGATION_SESSION_SECONDS * 1000),
        userAgent: `delegated from ${principal.deviceId}`,
      })
      const code = randomBytes(32).toString('base64url')
      // The identifier the provider itself stores a code under (a hash), and which its refresh token later names.
      const codeHash = await getOAuthProviderApi(ctx, options.provider).hashToken(code, 'authorization_code')
      const created = await ctx.context.internalAdapter.createVerificationValue({
        identifier: codeHash,
        createdAt: new Date(now),
        updatedAt: new Date(now),
        expiresAt: new Date(now + DELEGATION_CODE_SECONDS * 1000),
        value: JSON.stringify({
          type: 'authorization_code',
          // No `redirect_uri`: the token request then must not send one either.
          query: {
            client_id: ctx.body.client_id,
            scope: SCOPES.join(' '),
            code_challenge: ctx.body.code_challenge,
            code_challenge_method: 'S256',
            resource: RESOURCE_ID,
          },
          userId: principal.userId,
          sessionId: grantSession.id,
          authTime: now,
          resource: [RESOURCE_ID],
          // Not read by the library (its schema accepts extra fields); the record names the same device.
          delegatedFrom: principal.deviceId,
        }),
      })
      if (!created) throw new APIError('INTERNAL_SERVER_ERROR', { message: 'could not issue the code' })
      // The record is written with the code. A code that cannot be recorded must not stay redeemable.
      try {
        await db.insert(deviceDelegation).values({
          id: randomUUID(),
          fromClientId: principal.deviceId,
          toClientId: ctx.body.client_id,
          userId: principal.userId,
          codeHash,
          sessionId: grantSession.id,
        })
        // A revocation withdraws the codes it finds recorded. One that came between the checks above and this record found nothing,
        // so the checks are made again now that the record is there: whichever of the two is later sees the other.
        try {
          await ensureAllowed(db, principal.userId, principal.deviceId, principal.issuedAt)
        } catch (error) {
          throw error instanceof AuthFailure ? refusal('UNAUTHORIZED', error.code, error.message) : error
        }
        if ((await windowKeyState(db, principal.userId, key)) !== 'usable') throw refusal('UNAUTHORIZED', 'window_key_revoked', 'the window key is not registered for this user')
        await checkTarget()
      } catch (error) {
        await ctx.context.internalAdapter.deleteVerificationByIdentifier(codeHash).catch(() => {})
        await ctx.context.internalAdapter.deleteSession(grantSession.token).catch(() => {})
        throw error
      }
      await touchWindowKey(db, principal.userId, key).catch(() => {})
      return ctx.json({ code, expires_in: DELEGATION_CODE_SECONDS, resource: RESOURCE_ID })
    },
  )
}
