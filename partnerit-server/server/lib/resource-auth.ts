// The application's API as a resource server: verifies the bearer access token the authorization server issued and then
// asks the database whether the user and the device are still allowed. The server is online here, so a revoked device
// or a banned user is refused at once, not when the token expires (the application itself verifies the token offline).
import { createPublicKey, verify, type KeyObject } from 'node:crypto'
import { and, eq } from 'drizzle-orm'
import type { Db } from './db'
import { device, jwks, tokenFloor, user } from '../db/schema'
import { issuedBeforeFloor } from './revocation'
import { RESOURCE_ID } from './constants'

export type AuthFailureCode = 'missing_token' | 'invalid_token' | 'device_revoked' | 'user_disabled' | 'unknown_device'

export class AuthFailure extends Error {
  constructor(
    readonly code: AuthFailureCode,
    message: string,
  ) {
    super(message)
  }
}

export interface Principal {
  userId: string
  deviceId: string
  roles: string[]
  /** `iat` of the access token (seconds since the epoch): when the ticket was issued. */
  issuedAt: number
}

const b64 = (part: string) => Buffer.from(part, 'base64url')

/** How long a rotated key still verifies after its `expires_at`: the library's default grace period of its keys (30 days). */
const KEY_GRACE_MS = 30 * 24 * 3600 * 1000
/** How often the table is read again for the keys the cache knows (a key removed from the table stops verifying within this time). */
const KEY_REFRESH_MS = 60_000

/**
 * Public signing keys by `kid`. A key never changes once issued, so a hit is kept for `KEY_REFRESH_MS`; then the table is read
 * again and replaces the whole set, so a key that was removed from it, or whose time and grace period are over, stops
 * verifying without a restart. An unknown `kid` re-reads the table too (at most every 5 s).
 */
export class KeyCache {
  private keys = new Map<string, KeyObject>()
  private lastLoad = 0
  constructor(
    private readonly load: () => Promise<Array<{ id: string; publicKey: string; expiresAt?: Date | null }>>,
    private readonly clock: () => number = Date.now,
  ) {}

  async get(kid: string): Promise<KeyObject | undefined> {
    const known = this.keys.get(kid)
    const age = this.clock() - this.lastLoad
    if (known ? age < KEY_REFRESH_MS : age < 5000) return known
    const now = this.clock()
    this.lastLoad = now
    const fresh = new Map<string, KeyObject>()
    for (const row of await this.load()) {
      if (row.expiresAt && row.expiresAt.getTime() + KEY_GRACE_MS <= now) continue
      try {
        fresh.set(row.id, createPublicKey({ key: JSON.parse(row.publicKey), format: 'jwk' }))
      } catch {
        // A row that is not a usable public key is skipped.
      }
    }
    this.keys = fresh
    return fresh.get(kid)
  }
}

/** Reads the public keys from the authorization server's `jwks` table. */
export const databaseKeys = (db: Db) => () => db.select({ id: jwks.id, publicKey: jwks.publicKey, expiresAt: jwks.expiresAt }).from(jwks)

export interface VerifyOptions {
  issuer: string
  audience?: string
  /** Seconds since the epoch; a parameter for tests. */
  now?: number
}

const invalid = (why: string) => new AuthFailure('invalid_token', why)

/** Checks signature (EdDSA only), issuer, audience and expiry. Returns the claims; throws AuthFailure('invalid_token'). */
export async function verifyAccessToken(token: string, keys: KeyCache, options: VerifyOptions): Promise<Record<string, unknown>> {
  const parts = token.split('.')
  if (parts.length !== 3 || token.length > 8192) throw invalid('the token is malformed')
  let header: { alg?: unknown; kid?: unknown }
  try {
    header = JSON.parse(b64(parts[0]!).toString('utf8'))
  } catch {
    throw invalid('the token is malformed')
  }
  if (header.alg !== 'EdDSA' || typeof header.kid !== 'string') throw invalid('the token is not signed with EdDSA')
  const key = await keys.get(header.kid)
  if (!key) throw invalid('the signing key is unknown')
  if (!verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, b64(parts[2]!))) throw invalid('the signature is invalid')
  let claims: Record<string, unknown>
  try {
    claims = JSON.parse(b64(parts[1]!).toString('utf8'))
  } catch {
    throw invalid('the token is malformed')
  }
  const now = options.now ?? Date.now() / 1000
  if (typeof claims.exp !== 'number' || claims.exp <= now) throw invalid('the token has expired')
  if (claims.iss !== options.issuer) throw invalid('the issuer is wrong')
  if (!([] as unknown[]).concat(claims.aud).includes(options.audience ?? RESOURCE_ID)) throw invalid('the audience is wrong')
  return claims
}

/**
 * Whether the user and the device a token names are still allowed, read from the database: the user exists and is not
 * banned, the device exists, belongs to that user and is not revoked, and the token (issued at `issuedAt`, seconds since the
 * epoch) was not issued before the user's floor (sessions ended, account reset). Returns the user's roles. Throws AuthFailure.
 * With `lock`, the rows of the user and of the device are read under a share lock until the end of the transaction `db` is:
 * a revocation or a ban that is under way waits for it, so what is written next is written before the revocation.
 */
export async function ensureAllowed(db: Pick<Db, 'select'>, userId: string, deviceId: string, issuedAt: number, options: { lock?: boolean } = {}): Promise<string[]> {
  if (options.lock) {
    await db.select({ id: user.id }).from(user).where(eq(user.id, userId)).for('share')
    await db.select({ id: device.clientId }).from(device).where(eq(device.clientId, deviceId)).for('share')
  }
  const [row] = await db
    .select({
      revokedAt: device.revokedAt,
      boundUser: device.userId,
      banned: user.banned,
      banExpires: user.banExpires,
      role: user.role,
      floor: tokenFloor.validFrom,
    })
    .from(user)
    .leftJoin(device, and(eq(device.clientId, deviceId), eq(device.userId, user.id)))
    .leftJoin(tokenFloor, eq(tokenFloor.userId, user.id))
    .where(eq(user.id, userId))
  if (!row) throw new AuthFailure('user_disabled', 'the user no longer exists')
  if (row.banned === true && (!row.banExpires || row.banExpires.getTime() > Date.now())) throw new AuthFailure('user_disabled', 'the user is disabled')
  if (row.boundUser === null) throw new AuthFailure('unknown_device', 'this device is not registered to this user')
  if (row.revokedAt) throw new AuthFailure('device_revoked', 'this device was revoked')
  // An administrator ended the user's sessions or reset the account after this ticket was issued: a ticket is a signed token and
  // would otherwise stay good until it expires. The same answer as for any other ticket the server does not accept.
  if (issuedBeforeFloor(issuedAt, row.floor)) throw invalid('the ticket was issued before the account was reset or its sessions were ended')
  // Roles come from the user row, not from the token, so a role change applies at once.
  return String(row.role ?? '').split(',').map((r) => r.trim()).filter(Boolean)
}

/**
 * Verifies a bearer token and then the current state in the database (see `ensureAllowed`). Throws AuthFailure.
 */
export async function authenticateBearer(db: Db, keys: KeyCache, issuer: string, authorization: string | null | undefined): Promise<Principal> {
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? '')
  if (!match) throw new AuthFailure('missing_token', 'a Bearer access token is required')
  const claims = await verifyAccessToken(match[1]!, keys, { issuer })
  const userId = claims.sub
  const deviceId = claims.device_id
  if (typeof userId !== 'string' || typeof deviceId !== 'string' || !userId || !deviceId) throw invalid('the token names no user or device')
  const issuedAt = typeof claims.iat === 'number' ? claims.iat : 0
  return { userId, deviceId, roles: await ensureAllowed(db, userId, deviceId, issuedAt), issuedAt }
}

/** A sliding-window counter per key (the device); in memory, which is enough for a single server process. */
export class RateLimiter {
  private hits = new Map<string, number[]>()
  constructor(
    private readonly max: number,
    private readonly windowMs: number,
  ) {}

  /** Returns 0 when the request may go on, otherwise the seconds to wait. */
  take(key: string, now = Date.now()): number {
    const recent = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs)
    if (recent.length >= this.max) {
      this.hits.set(key, recent)
      return Math.max(1, Math.ceil((recent[0]! + this.windowMs - now) / 1000))
    }
    recent.push(now)
    this.hits.set(key, recent)
    if (this.hits.size > 10000) for (const [k, v] of this.hits) if (v.every((t) => now - t >= this.windowMs)) this.hits.delete(k)
    return 0
  }
}
