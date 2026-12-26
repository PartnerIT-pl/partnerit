// The device's key: proof that whoever signs in as a device holds it. A device identifier is no secret (the audit views show
// it), and any core of a user could name another core's device in a login or in a delegation and take over its audit log,
// its incidents and its place in the device list.
//
// Each core makes an Ed25519 key pair for its device and keeps the secret half in its data directory. Every way to sign a
// core in ends at the token endpoint, where the core itself exchanges its code, so the proof is asked for there, of an
// interactive login and of a delegated one alike: `device_key` (the public half) and `device_signature`, over
//
//   partnerit-device-proof-v1 \n <purpose> \n <this server's address> \n <device> \n <SHA-256 of the code, base64url>
//
// The nonce is the authorization code: this server made it at random, it is good for one exchange within a minute, and its
// record names the user, the device and whether it was delegated, so the proof is bound to them without a second round
// trip. The address keeps another server from passing a code of this one on. `purpose` is `login`, `delegation` or `renewal`.
//
// The first proof registers the key, once the exchange has succeeded. A core that was signed in before devices had keys sends one with
// its renewals too, where it shows that it holds the device's refresh token: its key is registered within minutes of the core's
// update, not at the next login. A renewal is never refused for its proof.
//
// A registered key is never replaced. To start over, a manager revokes the device (`revokeDevice`, recorded with its author) and the
// core registers as a new one at its next login; so does, by itself, a core that lost its key.
import { createHash } from 'node:crypto'
import { and, eq, isNull, or, sql } from 'drizzle-orm'
import type { Db } from './db'
import { device } from '../db/schema'
import { isWindowKey, signatureValid } from './window-keys'

export type ProofPurpose = 'login' | 'delegation' | 'renewal'

/** The bytes a core signs. `secret` is the authorization code, or the refresh token of a renewal; only its hash is in the message. */
export function deviceProofMessage(parts: { purpose: ProofPurpose; server: string; device: string; secret: string }): Buffer {
  const hash = createHash('sha256').update(parts.secret).digest('base64url')
  return Buffer.from(`partnerit-device-proof-v1\n${parts.purpose}\n${parts.server}\n${parts.device}\n${hash}`, 'utf8')
}

/** The key a token request proves; undefined when it has none, or a wrong signature. */
export function provedKey(body: Record<string, unknown>, message: Buffer): string | undefined {
  const { device_key: key, device_signature: signature } = body
  return isWindowKey(key) && typeof signature === 'string' && signatureValid(key, message, signature) ? key : undefined
}

export type DeviceKeyState = { publicKey: string | null } | undefined

/**
 * The registered key of a device; undefined for a device this server does not know or has revoked. The library answers those with
 * `invalid_client`, at which a core of any version gives the device up and registers again.
 */
export async function deviceKeyOf(db: Db, clientId: string): Promise<DeviceKeyState> {
  const [row] = await db.select({ publicKey: device.publicKey }).from(device).where(and(eq(device.clientId, clientId), isNull(device.revokedAt)))
  return row
}

/**
 * Registers `key` for a device that has none, when the device belongs to `userId` or to nobody yet (then it belongs to that user
 * from here on, as after every first login). Returns the key the device has afterwards.
 */
export async function registerDeviceKey(db: Db, clientId: string, userId: string, key: string): Promise<string | null> {
  await db
    .update(device)
    .set({ publicKey: key, keyRegisteredAt: sql`now()`, userId: sql`coalesce(${device.userId}, ${userId})` })
    .where(and(eq(device.clientId, clientId), isNull(device.publicKey), isNull(device.revokedAt), or(isNull(device.userId), eq(device.userId, userId))))
  return (await deviceKeyOf(db, clientId))?.publicKey ?? null
}
