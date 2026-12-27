// The authorization server: better-auth with the oauth-provider plugin. Built by a plain factory (no Nuxt auto-imports)
// so the migration step, the administrator script, the test seeder and the `auth` CLI can load it too.
import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { betterAuth } from 'better-auth'
import { drizzleAdapter } from 'better-auth/adapters/drizzle'
import { APIError, createAuthEndpoint, createAuthMiddleware, getSessionFromCtx } from 'better-auth/api'
import { parseAccessTokenAuthorization } from 'better-auth/oauth2'
import { admin, jwt, twoFactor } from 'better-auth/plugins'
import { getOAuthProviderApi, oauthProvider, type OAuthOptions, type Scope } from '@better-auth/oauth-provider'
import { z } from 'zod'
import type { Db } from './db'
import type { Env } from './env'
import * as schema from '../db/schema'
import {
  CLIENT_IP_HEADER,
  DEFAULT_DELEGATION_TICKET_MAX_AGE_SECONDS,
  DEFAULT_REFRESH_REUSE_SECONDS,
  DEFAULT_TICKET_SECONDS,
  DELEGATION_MAX_PER_MINUTE,
  INVITATION_SECONDS,
  MIN_PASSWORD_LENGTH,
  OAUTH_RATE_LIMIT_REQUESTS,
  OAUTH_RATE_LIMIT_WINDOW_SECONDS,
  REFRESH_TOKEN_SECONDS,
  RESOURCE_ID,
  RETIRE_MAX_PER_MINUTE,
  SCOPES,
} from './constants'
import { ACCOUNT_MAX, checkLabel, HOST_MAX, LabelError } from './device-labels'
import { addressKey, canRegisterAnotherDevice, revokeDevicesOfUser, REVOKED_BY_USER_DELETION } from './devices'
import { delegateEndpoint } from './delegation'
import { deviceKeyOf, deviceProofMessage, provedKey, registerDeviceKey, type ProofPurpose } from './device-keys'
import { retireTokensEndpoint } from './retire-tokens'
import { DEFAULT_REDIRECT_URIS, normalizeLoopbackRedirects } from './loopback'
import { endLogins, issuedBeforeFloor, revokeRefreshTokens } from './revocation'
import { releaseRecordsOf } from './models/rebuild'
import { deleteWindowKeysOfUser, isWindowKey, registerWindowKey } from './window-keys'
import { and, eq, ne } from 'drizzle-orm'

/** Collects the password-reset token that better-auth hands to `sendResetPassword`; used to build invitation links. */
export const invitationSink = new AsyncLocalStorage<{ token?: string }>()

/** Better Auth routes that must not be reachable over HTTP. Internal `auth.api` calls from our own routes are not affected. */
/** The requests of `verify-totp` made by a session of an account that had no TOTP yet: the set-up (see `hooks` of `createAuth`). */
const settingUp = new WeakSet<Request>()

const DISABLED_PATHS = [
  '/token', // the JWT plugin's session-token endpoint; the desktop application uses the OAuth token endpoint only
  '/sign-up/email', // no public sign-up: administrators create users
  '/update-user', // the name of an account is the one the administrator gave: the manager's pages name the author of an upload by it
  '/request-password-reset', // no e-mail is sent; invitation links are issued by administrators
  '/two-factor/disable', // TOTP is mandatory
  // A session and the password would read the secret of an account that has TOTP, or give it new backup codes, and with them
  // a second factor of its own. The pages need neither: setup uses `enable` (which refuses an account that is enrolled) and `verify-totp`.
  '/two-factor/get-totp-uri',
  '/two-factor/generate-backup-codes',
  '/oauth2/register', // dynamic registration is replaced by /device/register
  '/oauth2/consent', // every device is created with skip_consent, and a consent POST would accept any fresher session
  '/oauth2/continue', // the post-login page does not use it; it could only resume a flow with a session that already exists
  '/admin/create-user',
  '/admin/list-users',
  '/admin/set-role',
  '/admin/set-user-password',
  '/admin/update-user',
  '/admin/ban-user',
  '/admin/unban-user',
  '/admin/list-user-sessions',
  '/admin/revoke-user-session',
  '/admin/revoke-user-sessions',
  '/admin/impersonate-user',
  '/admin/stop-impersonating',
  '/admin/remove-user',
  '/admin/get-user',
  '/admin/has-permission',
]

function deviceRegistrationPlugin(db: Db, env: Env, provider: OAuthOptions<Scope[]>, delegationTicketMaxAgeSeconds: number) {
  const requireResource = {
    matcher: (ctx: { path?: string }) => ctx.path === '/oauth2/authorize' || ctx.path === '/oauth2/token',
    handler: createAuthMiddleware(async (ctx) => {
      // The access token is a JWT only when the request names the resource; without it the provider would issue an
      // opaque token the desktop application cannot verify offline. Refuse the request instead.
      // The authorization endpoint reads its parameters from the query (GET) or from the form body (POST); the provider's
      // own resumption after a sign-in (authorizeSettings set) carries them in the query.
      const authorizeFromBody = ctx.path === '/oauth2/authorize' && ctx.method === 'POST' && (ctx as { authorizeSettings?: unknown }).authorizeSettings === undefined
      const source = (ctx.path === '/oauth2/authorize' && !authorizeFromBody ? ctx.query : ctx.body) as Record<string, unknown> | undefined
      const resource = source?.resource as string | string[] | undefined
      const asked = Array.isArray(resource) ? resource : resource ? [resource] : []
      if (!asked.includes(RESOURCE_ID)) {
        throw new APIError('BAD_REQUEST', { error: 'invalid_target', error_description: `the resource parameter is required and must be ${RESOURCE_ID}` })
      }
    }),
  }
  // Every authorization request must lead to the login page and a fresh password and TOTP code in that flow, whatever
  // session the browser holds and whatever `prompt` or `max_age` the client sends. This runs on the route the library
  // has resolved, so no spelling of the URL (trailing slash, encoding, case) or HTTP method (GET, or POST with a form
  // body, where the endpoint reads its parameters from the body) can avoid it. The objects are changed in place as well
  // as returned, because a hook can add or replace values but cannot delete one such as `max_age`.
  const freshLoginOnly = {
    // `authorizeSettings` is set only when the provider itself resumes an authorization after a sign-in that this very
    // request completed (it is not a request field); that internal run must keep the query the login page returned.
    matcher: (ctx: { path?: string; authorizeSettings?: unknown }) => ctx.path === '/oauth2/authorize' && ctx.authorizeSettings === undefined,
    handler: createAuthMiddleware(async (ctx) => {
      for (const source of [ctx.query, ctx.body] as Array<Record<string, unknown> | undefined>) {
        if (source && typeof source === 'object') {
          source.prompt = 'login'
          delete source.max_age
        }
      }
      return { context: { query: { prompt: 'login' }, ...(ctx.method === 'POST' ? { body: { prompt: 'login' } } : {}) } }
    }),
  }
  // The "trust this device" option of the two-factor plugin would let a later sign-in skip the TOTP step; it is never
  // granted (and a cookie of that kind is never honoured: server/lib/request-guard.ts).
  const noTrustedDevices = {
    matcher: (ctx: { path?: string }) => ['/two-factor/verify-totp', '/two-factor/verify-otp', '/two-factor/verify-backup-code'].includes(ctx.path ?? ''),
    handler: createAuthMiddleware(async (ctx) => ({ context: { body: { ...(ctx.body as object), trustDevice: false } } })),
  }
  // The two-factor challenge of the library is bound to the user only. Binding it to one authorization flow: the password
  // step records a hash of the flow's `oauth_query` (the login page's copy of the authorization request: client, redirect
  // URI, state, PKCE challenge, signature) in a signed cookie of its own, and the TOTP step refuses a request whose
  // `oauth_query` hashes differently. The refusal is the library's own "Invalid code" answer and does not say why. A
  // password step without a flow binds to the empty value, so a TOTP step that names a flow is refused as well.
  const FLOW_COOKIE = 'partnerit_2fa_flow'
  const flowHash = (body: unknown) => {
    const query = (body as { oauth_query?: unknown } | undefined)?.oauth_query
    return createHash('sha256').update(typeof query === 'string' ? query : '').digest('hex')
  }
  const bindChallengeToFlow = {
    matcher: (ctx: { path?: string }) => ctx.path === '/sign-in/email',
    handler: createAuthMiddleware(async (ctx) => {
      const cookie = ctx.context.createAuthCookie(FLOW_COOKIE, { maxAge: 600 })
      await ctx.setSignedCookie(cookie.name, flowHash(ctx.body), ctx.context.secret, cookie.attributes)
    }),
  }
  const requireSameFlow = {
    matcher: (ctx: { path?: string }) => ctx.path === '/two-factor/verify-totp',
    handler: createAuthMiddleware(async (ctx) => {
      const challenge = ctx.context.createAuthCookie('two_factor')
      if (!(await ctx.getSignedCookie(challenge.name, ctx.context.secret))) return // no challenge: the library decides (enrolment with a session)
      const bound = ctx.context.createAuthCookie(FLOW_COOKIE)
      const recorded = await ctx.getSignedCookie(bound.name, ctx.context.secret)
      if (recorded !== flowHash(ctx.body)) throw new APIError('UNAUTHORIZED', { message: 'Invalid code', code: 'INVALID_CODE' })
    }),
  }
  // The window's key (server/lib/window-keys.ts). The window adds `window_key` (its public key) to the authorization request it
  // opens in the login view. The parameter is part of the library's signed login query and of the stored code, so neither
  // the login page nor the core that exchanges the code can change it. A request that carries a malformed key is refused.
  const authorizeParameters = (ctx: { path?: string; method?: string; query?: unknown; body?: unknown; authorizeSettings?: unknown }) => {
    const fromBody = ctx.path === '/oauth2/authorize' && ctx.method === 'POST' && ctx.authorizeSettings === undefined
    return (fromBody ? ctx.body : ctx.query) as Record<string, unknown> | undefined
  }
  const checkWindowKey = {
    matcher: (ctx: { path?: string }) => ctx.path === '/oauth2/authorize',
    handler: createAuthMiddleware(async (ctx) => {
      const key = authorizeParameters(ctx)?.window_key
      if (key !== undefined && !isWindowKey(key)) {
        throw new APIError('BAD_REQUEST', { error: 'invalid_request', error_description: 'window_key must be a base64url Ed25519 public key' })
      }
    }),
  }
  // What a token request spends is read as the library reads it, and its device is taken from the record of the code or the refresh
  // token, never from the body alone: the library reads `client_id` from the raw body again (it drops empty values and a byte order
  // mark, and a repeated field is not the last one there) and trims `grant_type` after the hooks have run. A request whose body names
  // another device than the record, or none, is refused here, so no such difference can turn into a check that is skipped.
  const grantOf = (body: unknown) => {
    const grant = (body as { grant_type?: unknown } | undefined)?.grant_type
    return typeof grant === 'string' ? grant.trim() : undefined
  }
  const invalidGrant = (reason: string) => new APIError('BAD_REQUEST', { error: 'invalid_grant', error_description: reason })
  type CodeRecord = { userId: string; clientId: string; delegated: boolean; windowKey: unknown }
  /** The record of an authorization code; undefined for a code this server does not know, which the library refuses. */
  const recordOfCode = async (ctx: Parameters<typeof getOAuthProviderApi>[0], code: string): Promise<CodeRecord | undefined> => {
    const row = await ctx.context.internalAdapter.findVerificationValue(await getOAuthProviderApi(ctx, provider).hashToken(code, 'authorization_code'))
    if (!row) return undefined
    let value: { userId?: unknown; delegatedFrom?: unknown; query?: { client_id?: unknown; window_key?: unknown } } | null
    try {
      value = JSON.parse(row.value) as typeof value
    } catch {
      value = null
    }
    if (typeof value?.userId !== 'string' || typeof value.query?.client_id !== 'string') throw invalidGrant('malformed verification value')
    return { userId: value.userId, clientId: value.query.client_id, delegated: value.delegatedFrom !== undefined, windowKey: value.query.window_key }
  }
  // When an authorization code is exchanged, the key it carries is read before the library consumes the code, and
  // registered for the code's user once the exchange has succeeded. `requireDeviceProof` has checked the device of the request.
  const pendingWindowKeys = new WeakMap<object, { userId: string; key: string; deviceId: string }>()
  const readWindowKeyOfCode = {
    matcher: (ctx: { path?: string; body?: unknown }) => ctx.path === '/oauth2/token' && grantOf(ctx.body) === 'authorization_code',
    handler: createAuthMiddleware(async (ctx) => {
      const { code } = ctx.body as { code?: unknown }
      const record = typeof code === 'string' ? await recordOfCode(ctx, code) : undefined
      if (record && isWindowKey(record.windowKey)) pendingWindowKeys.set(ctx.context, { userId: record.userId, key: record.windowKey, deviceId: record.clientId })
    }),
  }
  const registerWindowKeyOfLogin = {
    matcher: (ctx: { path?: string }) => ctx.path === '/oauth2/token',
    handler: createAuthMiddleware(async (ctx) => {
      const pending = pendingWindowKeys.get(ctx.context)
      if (!pending) return
      pendingWindowKeys.delete(ctx.context)
      if ((ctx.context as { returned?: unknown }).returned instanceof Error) return
      await registerWindowKey(db, pending.userId, pending.key, pending.deviceId)
    }),
  }
  // The proof that the caller of a token request holds the device it names (server/lib/device-keys.ts). It is checked before the library
  // consumes the code, and the key of a device that has none is registered once the request has succeeded: before that somebody who
  // only saw the code, such as the core that asked for a delegated one, could register a key of its own.
  const pendingDeviceKeys = new WeakMap<object, { deviceId: string; userId: string; key: string; login: boolean }>()
  const deviceRefused = (error: 'device_proof_required' | 'device_proof_invalid' | 'device_proof_refused') =>
    new APIError('UNAUTHORIZED', { error, error_description: 'this device is known to the server, and the request does not prove that it comes from it' })
  /** What a token request spends, for whom and by which device; undefined when this server has no such code or token (the library refuses it). */
  const spent = async (ctx: Parameters<typeof getOAuthProviderApi>[0], body: Record<string, unknown>): Promise<{ secret: string; userId: string; deviceId: string; purpose: ProofPurpose } | undefined> => {
    const grant = grantOf(body)
    if (grant === 'authorization_code' && typeof body.code === 'string') {
      const record = await recordOfCode(ctx, body.code)
      return record && { secret: body.code, userId: record.userId, deviceId: record.clientId, purpose: record.delegated ? 'delegation' : 'login' }
    }
    if (grant === 'refresh_token' && typeof body.refresh_token === 'string') {
      const [row] = await db
        .select({ userId: schema.oauthRefreshToken.userId, deviceId: schema.oauthRefreshToken.clientId })
        .from(schema.oauthRefreshToken)
        .where(eq(schema.oauthRefreshToken.token, await getOAuthProviderApi(ctx, provider).hashToken(body.refresh_token, 'refresh_token')))
      return row && { secret: body.refresh_token, ...row, purpose: 'renewal' }
    }
    return undefined
  }
  const requireDeviceProof = {
    matcher: (ctx: { path?: string }) => ctx.path === '/oauth2/token',
    handler: createAuthMiddleware(async (ctx) => {
      const body = (ctx.body ?? {}) as Record<string, unknown>
      const spends = await spent(ctx, body)
      if (!spends) return
      if (typeof body.client_id !== 'string' || !body.client_id) throw new APIError('BAD_REQUEST', { error: 'invalid_request', error_description: 'client_id is required, once' })
      if (body.client_id !== spends.deviceId) throw invalidGrant('issued to another client_id') // the library's own answer for it
      const known = await deviceKeyOf(db, spends.deviceId)
      if (!known) return // revoked or unknown: `invalid_client` of the library
      const key = provedKey(body, deviceProofMessage({ purpose: spends.purpose, server: env.baseUrl, device: spends.deviceId, secret: spends.secret }))
      const login = spends.purpose !== 'renewal'
      if (login) {
        const sent = body.device_key !== undefined || body.device_signature !== undefined
        // A valid proof of another key is told apart: only then does the core give its device up and register as a new one.
        if (known.publicKey ? key !== known.publicKey : sent && !key) throw deviceRefused(key ? 'device_proof_refused' : sent ? 'device_proof_invalid' : 'device_proof_required')
      }
      if (known.publicKey === null && key) pendingDeviceKeys.set(ctx.context, { deviceId: spends.deviceId, userId: spends.userId, key, login })
    }),
  }
  const registerDeviceKeyOfRequest = {
    matcher: (ctx: { path?: string }) => ctx.path === '/oauth2/token',
    handler: createAuthMiddleware(async (ctx) => {
      const pending = pendingDeviceKeys.get(ctx.context)
      if (!pending) return
      pendingDeviceKeys.delete(ctx.context)
      const returned = (ctx.context as { returned?: unknown }).returned
      if (returned instanceof Error) return
      const registered = await registerDeviceKey(db, pending.deviceId, pending.userId, pending.key)
      // No key: the device belongs to another user, whose tokens these can never be used as (server/lib/devices.ts `markDeviceSeen`).
      if (!pending.login || registered === null || registered === pending.key) return
      // Another installation registered its key between the check and now: what this one was issued ends here.
      const issued = (returned as { refresh_token?: unknown } | undefined)?.refresh_token
      if (typeof issued === 'string') {
        const { hashToken } = getOAuthProviderApi(ctx, provider)
        await db.delete(schema.oauthRefreshToken).where(eq(schema.oauthRefreshToken.token, await hashToken(issued, 'refresh_token')))
      }
      throw deviceRefused('device_proof_refused')
    }),
  }
  // The library's user-info route also accepts a signed access token (by its signature and expiry alone). A ticket issued before
  // an administrator ended the user's sessions or reset the account is refused here as it is by the application's API
  // (server/lib/resource-auth.ts); the claims are read without verifying them, which can only add a refusal: the library
  // still verifies the signature of a token this lets through. The header is read with the library's own parser: it also takes a
  // token without a scheme, and one with white space inside its signature, which its decoder skips.
  const voidedTickets = {
    matcher: (ctx: { path?: string }) => ctx.path === '/oauth2/userinfo',
    handler: createAuthMiddleware(async (ctx) => {
      const header = parseAccessTokenAuthorization(ctx.headers?.get('authorization'))?.token
      const bodyToken = (ctx.body as { access_token?: unknown } | undefined)?.access_token
      const token = header ?? (typeof bodyToken === 'string' ? bodyToken : undefined)
      if (!token) return // the size of a request is limited by the route
      let claims: { sub?: unknown; iat?: unknown }
      try {
        claims = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'))
      } catch {
        return // not a signed token of ours: the library decides
      }
      if (typeof claims.sub !== 'string') return
      const [row] = await db.select({ validFrom: schema.tokenFloor.validFrom }).from(schema.tokenFloor).where(eq(schema.tokenFloor.userId, claims.sub))
      if (issuedBeforeFloor(typeof claims.iat === 'number' ? claims.iat : 0, row?.validFrom)) {
        throw new APIError('UNAUTHORIZED', { error: 'invalid_token', error_description: 'the token was issued before the account was reset or its sessions were ended' }, { 'WWW-Authenticate': 'Bearer error="invalid_token"' })
      }
    }),
  }
  return {
    id: 'partnerit-device',
    hooks: { before: [requireResource, checkWindowKey, freshLoginOnly, noTrustedDevices, requireSameFlow, requireDeviceProof, readWindowKeyOfCode, voidedTickets], after: [bindChallengeToFlow, registerDeviceKeyOfRequest, registerWindowKeyOfLogin] },
    rateLimit: [
      { pathMatcher: (path: string) => path === '/device/register', window: 60, max: 10 },
      // Per address; the endpoint adds a counter per delegating core (server/lib/delegation.ts).
      { pathMatcher: (path: string) => path === '/device/delegate', window: 60, max: DELEGATION_MAX_PER_MINUTE },
      // Per address, with a counter per core in the endpoint (server/lib/retire-tokens.ts).
      { pathMatcher: (path: string) => path === '/device/retire-tokens', window: 60, max: 6 * RETIRE_MAX_PER_MINUTE },
    ],
    endpoints: {
      delegateDevice: delegateEndpoint(db, env.baseUrl, { provider, ticketMaxAgeSeconds: delegationTicketMaxAgeSeconds }),
      retireDeviceTokens: retireTokensEndpoint(db, env.baseUrl, provider),
      registerDevice: createAuthEndpoint(
        '/device/register',
        {
          method: 'POST',
          body: z.object({
            name: z.string().trim().min(1).max(80).optional(),
            // Optional labels of a device (see server/lib/device-labels.ts): a core names the host and the account it runs
            // on. Untrusted: the route is public.
            host: z.string().max(2 * HOST_MAX).optional(),
            account: z.string().max(2 * ACCOUNT_MAX).optional(),
            redirect_uris: z.array(z.string().max(200)).min(1).max(4).optional(),
          }),
        },
        async (ctx) => {
          const redirectUris = normalizeLoopbackRedirects(ctx.body.redirect_uris ?? DEFAULT_REDIRECT_URIS)
          if (!redirectUris) {
            throw new APIError('BAD_REQUEST', {
              error: 'invalid_redirect_uri',
              error_description: 'redirect URIs must be http://127.0.0.1[:port]/path or http://[::1][:port]/path (RFC 8252 section 7.3)',
              message: 'redirect URIs must be loopback addresses',
            })
          }
          let name: string
          let host: string | null
          let account: string | null
          try {
            name = checkLabel('name', ctx.body.name) ?? 'partnerit-app'
            host = checkLabel('host', ctx.body.host)
            account = checkLabel('account', ctx.body.account)
          } catch (error) {
            if (!(error instanceof LabelError)) throw error
            // The answer names the field and the rule, never the value.
            throw new APIError('BAD_REQUEST', { error: 'invalid_device_label', error_description: `${error.field} refused: ${error.rule}`, message: `${error.field} refused: ${error.rule}` })
          }
          const from = addressKey(env.authSecret, ctx.request?.headers.get(CLIENT_IP_HEADER) ?? ctx.headers?.get(CLIENT_IP_HEADER))
          if (!(await canRegisterAnotherDevice(db, from))) {
            throw new APIError('TOO_MANY_REQUESTS', { message: 'too many unfinished device registrations; try again later' })
          }
          const clientId = `partnerit_dev_${randomBytes(18).toString('base64url')}`
          const now = new Date()
          await db.transaction(async (tx) => {
            await tx.insert(schema.oauthClient).values({
              id: randomUUID(),
              clientId,
              name,
              redirectUris,
              tokenEndpointAuthMethod: 'none',
              applicationType: 'native',
              grantTypes: ['authorization_code', 'refresh_token'],
              responseTypes: ['code'],
              scopes: SCOPES,
              skipConsent: true,
              requirePKCE: true,
              disabled: false,
              metadata: { device_id: clientId },
              createdAt: now,
              updatedAt: now,
            })
            await tx.insert(schema.device).values({ clientId, name, host, account, registeredFrom: from, createdAt: now })
          })
          return ctx.json({ device_id: clientId, redirect_uris: redirectUris })
        },
      ),
    },
  }
}

export interface AuthOptions {
  /** Seconds a rotated refresh token may be presented again (see constants.ts). */
  refreshReuseSeconds?: number
  /** Seconds the delegating core's access token may be old (see constants.ts). */
  delegationTicketMaxAgeSeconds?: number
}

export function createAuth(db: Db, env: Env, options: AuthOptions = {}) {
  const useSecureCookies = env.baseUrl.startsWith('https://')
  // One options object for the provider and for the delegation endpoint, which stores its codes the way the provider does.
  const providerOptions: OAuthOptions<Scope[]> = {
    loginPage: '/login',
    consentPage: '/consent',
    scopes: SCOPES,
    accessTokenExpiresIn: DEFAULT_TICKET_SECONDS,
    refreshTokenExpiresIn: REFRESH_TOKEN_SECONDS,
    refreshTokenReuseInterval: options.refreshReuseSeconds ?? DEFAULT_REFRESH_REUSE_SECONDS,
    // The ticket lifetime is `access_token_ttl` of the resource row, which a manager changes at run time.
    resources: [{ identifier: RESOURCE_ID, name: 'PartnerIT API', accessTokenTtl: DEFAULT_TICKET_SECONDS }],
    resourceSeedMode: 'insertOnly',
    enforcePerClientResources: false,
    // Per client address. The library's 20 and 30 are too few here: its counter starts again only after a minute without
    // any request, and a whole office or the cores of a jumphost share one address. What these endpoints take (a one-time
    // code, a refresh token) cannot be guessed, so the limit is against a flood only.
    rateLimit: {
      token: { window: OAUTH_RATE_LIMIT_WINDOW_SECONDS, max: OAUTH_RATE_LIMIT_REQUESTS },
      authorize: { window: OAUTH_RATE_LIMIT_WINDOW_SECONDS, max: OAUTH_RATE_LIMIT_REQUESTS },
    },
    // Devices are created by /device/register only; no user may create or edit OAuth clients.
    clientPrivileges: () => false,
    // TOTP is mandatory: a user who has a password but no enrolled TOTP is sent to the setup page instead of getting a code.
    postLogin: {
      page: '/setup',
      consentReferenceId: () => undefined,
      shouldRedirect: ({ user }) => user.twoFactorEnabled !== true,
    },
    customAccessTokenClaims: ({ user, metadata }) => ({
      // The user's display name (the `name` column; the account has no separate login name), for the window's
      // account bar. Not a secret but personal data: it is in the signed ticket only and never logged. Left out
      // when empty, so the window falls back to the short user id.
      ...(typeof (user as { name?: unknown } | null | undefined)?.name === 'string' && (user as { name: string }).name.trim()
        ? { name: (user as { name: string }).name.trim() }
        : {}),
      // Roles are read from the user row at every issue, so a role change shows up at the next refresh.
      roles: String((user as { role?: string } | null | undefined)?.role ?? 'operator')
        .split(',')
        .map((role) => role.trim())
        .filter(Boolean),
      device_id: metadata?.device_id,
    }),
  }
  return betterAuth({
    database: drizzleAdapter(db, { provider: 'pg', schema }),
    secret: env.authSecret,
    baseURL: env.baseUrl,
    disabledPaths: DISABLED_PATHS,
    hooks: {
      // The first code that finishes the TOTP set-up replaces the session that made it; every other session of the account was
      // made with the password alone, before the account had a second factor, and ends here.
      before: createAuthMiddleware(async (ctx) => {
        if (ctx.path !== '/two-factor/verify-totp' || !ctx.request) return
        const session = await getSessionFromCtx(ctx)
        if (session && session.user.twoFactorEnabled !== true) settingUp.add(ctx.request)
      }),
      after: createAuthMiddleware(async (ctx) => {
        if (ctx.path !== '/two-factor/verify-totp' || !ctx.request || !settingUp.has(ctx.request)) return
        const kept = ctx.context.newSession
        if (!kept || ctx.context.returned instanceof APIError) return
        const [{ twoFactorEnabled } = { twoFactorEnabled: false }] = await db.select({ twoFactorEnabled: schema.user.twoFactorEnabled }).from(schema.user).where(eq(schema.user.id, kept.user.id))
        if (twoFactorEnabled === true) await db.delete(schema.session).where(and(eq(schema.session.userId, kept.user.id), ne(schema.session.token, kept.session.token)))
      }),
    },
    session: { expiresIn: 12 * 3600, updateAge: 3600 },
    advanced: {
      useSecureCookies,
      // The client address comes from our own header, which server/api/auth/[...all].ts always overwrites (from the
      // socket, or from X-Forwarded-For when TRUST_PROXY is on). Without it the limiter would see no address.
      ipAddress: { ipAddressHeaders: [CLIENT_IP_HEADER] },
    },
    // Switched on explicitly: the default depends on NODE_ENV, which the built server does not set by itself.
    rateLimit: { enabled: true, window: 10, max: 100, storage: 'memory' },
    emailAndPassword: {
      enabled: true,
      disableSignUp: true,
      minPasswordLength: MIN_PASSWORD_LENGTH,
      resetPasswordTokenExpiresIn: INVITATION_SECONDS,
      revokeSessionsOnPasswordReset: true,
      sendResetPassword: async ({ token }) => {
        const sink = invitationSink.getStore()
        if (sink) sink.token = token // nothing is sent anywhere: the administrator hands the link over
      },
    },
    databaseHooks: {
      user: {
        update: {
          // Banning only ends browser sessions; the refresh tokens of the OAuth provider would stay valid (see docs/spikes/oauth.md).
          after: async (updated) => {
            if ((updated as { banned?: boolean } | null)?.banned === true && updated) {
              // Nothing issued so far may come back to life when the ban is lifted.
              await endLogins(db, updated.id)
            }
          },
        },
        delete: {
          before: async (deleted) => {
            // The device rows stay (history, and the device list shows them as revoked with the user absent); nothing of a
            // deleted account keeps working: no device, no refresh token.
            await revokeDevicesOfUser(db, deleted.id, REVOKED_BY_USER_DELETION)
            await revokeRefreshTokens(db, { userId: deleted.id })
            await deleteWindowKeysOfUser(db, deleted.id)
          },
          // The records the account reported first pass to the first reporter among the accounts that remain, with the rows
          // a rebuild would give (the intake also lets a remaining account take over a row).
          after: async (deleted) => {
            await releaseRecordsOf(db, deleted.id)
          },
        },
      },
    },
    plugins: [
      admin({ adminRoles: ['admin'], defaultRole: 'operator' }),
      twoFactor({ issuer: 'PartnerIT' }),
      // Signing key: Ed25519, public keys at /api/auth/jwks; the private key is stored encrypted with AUTH_SECRET.
      jwt({ disableSettingJwtHeader: true, jwks: { keyPairConfig: { alg: 'EdDSA', crv: 'Ed25519' } }, jwt: { issuer: env.baseUrl } }),
      oauthProvider(providerOptions),
      deviceRegistrationPlugin(db, env, providerOptions, options.delegationTicketMaxAgeSeconds ?? DEFAULT_DELEGATION_TICKET_MAX_AGE_SECONDS),
    ],
  })
}

export type Auth = ReturnType<typeof createAuth>
