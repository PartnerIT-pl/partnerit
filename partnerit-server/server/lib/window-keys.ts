// The window's key. The window (the desktop application on the workstation) holds an Ed25519 key pair that never leaves
// it. At an interactive login it adds the public key to the authorization request as `window_key`; the server writes it
// to the code the library issues (the query is part of the signed `oauth_query` of the login page and of the stored
// code), and registers it for the user when that code is exchanged for tokens. A delegation then needs a signature by a
// registered key, which a core cannot make. Plain database and crypto code with no better-auth import.
import { createPublicKey, randomUUID, verify } from 'node:crypto'
import { and, desc, eq, sql } from 'drizzle-orm'
import type { Db } from './db'
import { alias } from 'drizzle-orm/pg-core'
import { device, tokenFloor, user, windowKey } from '../db/schema'
import { withdrawOpenCodes } from './delegation-records'
import { WINDOW_SIGNATURE_MAX_AGE_SECONDS, WINDOW_SIGNATURE_MAX_SKEW_SECONDS } from './constants'

/** An Ed25519 public key is 32 bytes: 43 characters of base64url without padding. */
export const WINDOW_KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/
/** An Ed25519 signature is 64 bytes: 86 characters of base64url without padding. */
export const WINDOW_SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{86}$/

/** The bytes the window signs for a delegation. Every part is single-line (identifiers, base64url, an integer). */
export function delegationMessage(parts: { callerDevice: string; targetDevice: string; challenge: string; signedAt: number }): Buffer {
  return Buffer.from(`partnerit-delegation-v1\n${parts.callerDevice}\n${parts.targetDevice}\n${parts.challenge}\n${parts.signedAt}`, 'utf8')
}

/** Whether `key` is a usable Ed25519 public key. */
export function isWindowKey(key: unknown): key is string {
  if (typeof key !== 'string' || !WINDOW_KEY_PATTERN.test(key)) return false
  try {
    return publicKeyObject(key).asymmetricKeyType === 'ed25519'
  } catch {
    return false
  }
}

const publicKeyObject = (key: string) => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key }, format: 'jwk' })

export function signatureValid(key: string, message: Buffer, signature: string): boolean {
  try {
    return WINDOW_SIGNATURE_PATTERN.test(signature) && verify(null, message, publicKeyObject(key), Buffer.from(signature, 'base64url'))
  } catch {
    return false
  }
}

/** Whether a signed time (seconds since the epoch) is recent enough: at most the maximum age old, and not in the future beyond a small clock skew. */
export function signedTimeFresh(signedAt: number, nowSeconds = Date.now() / 1000): boolean {
  const age = nowSeconds - signedAt
  return Number.isInteger(signedAt) && age <= WINDOW_SIGNATURE_MAX_AGE_SECONDS && age >= -WINDOW_SIGNATURE_MAX_SKEW_SECONDS
}

/**
 * Registers a key for a user after an interactive login (the exchange of a code that carried `window_key`), or notes that
 * the login used it again. A key the manager revoked stays revoked. Returns whether the key is usable afterwards.
 */
export async function registerWindowKey(db: Db, userId: string, publicKey: string, loginDevice: string): Promise<boolean> {
  const [row] = await db
    .insert(windowKey)
    .values({ id: randomUUID(), userId, publicKey, firstLoginDevice: loginDevice, lastLoginAt: new Date() })
    .onConflictDoUpdate({ target: [windowKey.userId, windowKey.publicKey], set: { lastUsedAt: sql`now()`, lastLoginAt: new Date() } })
    .returning({ revokedAt: windowKey.revokedAt })
  return !!row && row.revokedAt === null
}

export type WindowKeyState = 'usable' | 'unknown' | 'revoked'

/**
 * The state of a key for a user. A key whose latest login is not later than the moment the user's tokens were voided (sessions
 * ended, account reset: `token_floor`) is `unknown` until the person logs in again through the window that holds it.
 */
export async function windowKeyState(db: Db, userId: string, publicKey: string): Promise<WindowKeyState> {
  const [row] = await db
    .select({ revokedAt: windowKey.revokedAt, loginAt: windowKey.lastLoginAt, floor: tokenFloor.validFrom })
    .from(windowKey)
    .leftJoin(tokenFloor, eq(tokenFloor.userId, windowKey.userId))
    .where(and(eq(windowKey.userId, userId), eq(windowKey.publicKey, publicKey)))
  if (!row) return 'unknown'
  if (row.revokedAt) return 'revoked'
  return row.floor && row.loginAt <= row.floor ? 'unknown' : 'usable'
}

/** Notes that a key signed an accepted delegation. */
export async function touchWindowKey(db: Db, userId: string, publicKey: string): Promise<void> {
  await db.update(windowKey).set({ lastUsedAt: sql`now()` }).where(and(eq(windowKey.userId, userId), eq(windowKey.publicKey, publicKey)))
}

/**
 * Revokes a key for good. Returns false for an unknown key. A key that is already revoked keeps its first time and author.
 * A code is checked against the key only when it is issued, so the open codes of the key's user are withdrawn with it: one
 * issued a moment earlier cannot be exchanged for tokens after the revocation.
 */
export async function revokeWindowKey(db: Db, id: string, revokedBy: string): Promise<boolean> {
  const rows = await db
    .update(windowKey)
    .set({ revokedAt: sql`coalesce(${windowKey.revokedAt}, now())`, revokedBy: sql`coalesce(${windowKey.revokedBy}, ${revokedBy})` })
    .where(eq(windowKey.id, id))
    .returning({ userId: windowKey.userId })
  if (rows.length === 0) return false
  await withdrawOpenCodes(db, { userId: rows[0]!.userId })
  return true
}

/** The keys of a user, newest login first, for the manager's views (`revokedByName` is null while the key is usable and when the revoking account is gone). The key itself is public; `fingerprint` is its short form. */
export async function listWindowKeys(db: Db, userId: string) {
  const revoker = alias(user, 'revoker')
  const rows = await db
    .select({
      id: windowKey.id,
      publicKey: windowKey.publicKey,
      firstLoginAt: windowKey.firstLoginAt,
      firstLoginDevice: windowKey.firstLoginDevice,
      firstLoginDeviceName: device.name,
      lastUsedAt: windowKey.lastUsedAt,
      revokedAt: windowKey.revokedAt,
      revokedBy: windowKey.revokedBy,
      revokedByName: revoker.name,
    })
    .from(windowKey)
    .leftJoin(device, eq(device.clientId, windowKey.firstLoginDevice))
    .leftJoin(revoker, eq(revoker.id, windowKey.revokedBy))
    .where(eq(windowKey.userId, userId))
    .orderBy(desc(windowKey.firstLoginAt))
  return rows.map(({ publicKey, ...row }) => ({ ...row, fingerprint: publicKey.slice(0, 12) }))
}

/** Deletes the keys of a user (the user is deleted). */
export async function deleteWindowKeysOfUser(db: Db, userId: string): Promise<void> {
  await db.delete(windowKey).where(eq(windowKey.userId, userId))
}

