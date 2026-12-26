// Unit check of the device's key (server/lib/device-keys.ts) through the library's own token endpoint: the first login that proves a
// key registers it, a login without that proof is refused afterwards, no other key takes its place, and a renewal registers the
// key of a device that was signed in before devices had keys. Interactive and delegated codes are both redeemed.
// Run as `npx tsx tests/device-key-unit.ts` (DATABASE_URL, AUTH_SECRET and BASE_URL set); the rows it creates are removed
// at the end; one PASS/FAIL line per assertion.
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto'
import { eq, inArray } from 'drizzle-orm'
import { createAccountWithPassword } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { RESOURCE_ID, SCOPES } from '../server/lib/constants'
import { createDb } from '../server/lib/db'
import { deviceProofMessage, type ProofPurpose } from '../server/lib/device-keys'
import { revokeDevice } from '../server/lib/devices'
import { loadEnv } from '../server/lib/env'
import { device, oauthClient, oauthRefreshToken, session, user, verification } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)
const EMAILS = ['device-key-unit-a@example.invalid', 'device-key-unit-b@example.invalid']
const hash = (text: string) => createHash('sha256').update(text).digest('base64url')
const clients: string[] = []
const sessions: string[] = []

const post = async (path: string, body: Record<string, string>) => {
  const form = path === '/oauth2/token'
  const res = await auth.handler(
    new Request(`${env.baseUrl}/api/auth${path}`, {
      method: 'POST',
      headers: { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json' },
      body: form ? new URLSearchParams(body) : JSON.stringify(body),
    }),
  )
  const text = await res.text()
  let json: Record<string, unknown> = {}
  try {
    json = JSON.parse(text) as Record<string, unknown>
  } catch {
    // not JSON: the assertion prints the text
  }
  return { status: res.status, json, text }
}
const newDevice = async () => {
  const id = String((await post('/device/register', { name: 'device-key-unit' })).json.device_id)
  clients.push(id)
  return id
}
type Core = { key: string; secret: KeyObject }
const newCore = (): Core => {
  const pair = generateKeyPairSync('ed25519')
  return { key: pair.publicKey.export({ format: 'jwk' }).x!, secret: pair.privateKey }
}
const proof = (core: Core, purpose: ProofPurpose, clientId: string, secret: string, server = env.baseUrl) => ({
  device_key: core.key,
  device_signature: sign(null, deviceProofMessage({ purpose, server, device: clientId, secret }), core.secret).toString('base64url'),
})
/** A code as the authorization endpoint (or the delegation, `delegatedFrom`) leaves it, and what redeems it. */
async function code(userId: string, clientId: string, delegatedFrom?: string) {
  const [value, verifier, sessionId] = [randomBytes(24).toString('hex'), randomBytes(32).toString('base64url'), randomUUID()]
  const now = new Date()
  const expiresAt = new Date(Date.now() + 60_000)
  await db.insert(session).values({ id: sessionId, token: randomUUID(), userId, expiresAt, createdAt: now, updatedAt: now })
  sessions.push(sessionId)
  const query = { response_type: 'code', client_id: clientId, scope: SCOPES.join(' '), code_challenge: hash(verifier), code_challenge_method: 'S256' }
  const record = { type: 'authorization_code', query, sessionId, userId, authTime: Date.now(), resource: [RESOURCE_ID], ...(delegatedFrom ? { delegatedFrom } : {}) }
  await db.insert(verification).values({ id: randomUUID(), identifier: hash(value), value: JSON.stringify(record), expiresAt, createdAt: now, updatedAt: now })
  return { value, verifier }
}
const redeem = (clientId: string, c: { value: string; verifier: string }, extra: Record<string, string> = {}) =>
  post('/oauth2/token', { grant_type: 'authorization_code', code: c.value, code_verifier: c.verifier, client_id: clientId, resource: RESOURCE_ID, ...extra })
const keyOf = async (clientId: string) => (await db.select({ key: device.publicKey }).from(device).where(eq(device.clientId, clientId)))[0]?.key ?? null

try {
  const a = await createAccountWithPassword(auth, { email: EMAILS[0]!, name: 'Device Key A', password: 'device-key-fake-password-1', roles: ['operator'] })
  const b = await createAccountWithPassword(auth, { email: EMAILS[1]!, name: 'Device Key B', password: 'device-key-fake-password-2', roles: ['operator'] })
  const [core, other] = [newCore(), newCore()]

  const d = await newDevice()
  let c = await code(a.id, d)
  let r = await redeem(d, c, proof(core, 'login', d, c.value, 'https://other.example.invalid'))
  check(r.status === 401 && r.json.error === 'device_proof_invalid' && (await keyOf(d)) === null, 'a proof made for another server is refused and registers nothing', r.text)
  r = await redeem(d, { ...c, verifier: randomBytes(32).toString('base64url') }, proof(core, 'login', d, c.value))
  check(r.status >= 400 && (await keyOf(d)) === null, 'an exchange that fails for its verifier registers no key', r.text)

  c = await code(a.id, d)
  r = await redeem(d, c, proof(core, 'login', d, c.value))
  check(r.status === 200 && (await keyOf(d)) === core.key, 'the first login registers the key it proves', r.text)
  const refreshToken = String(r.json.refresh_token)

  c = await code(a.id, d)
  r = await redeem(d, c)
  check(r.status === 401 && r.json.error === 'device_proof_required', 'afterwards the device id without the proof is refused', r.text)
  r = await redeem(d, c, proof(other, 'login', d, c.value))
  check(r.status === 401 && r.json.error === 'device_proof_refused' && (await keyOf(d)) === core.key, 'a second core of the same user cannot take the device with a key of its own', r.text)
  const old = await code(a.id, d)
  r = await redeem(d, c, proof(core, 'login', d, old.value))
  check(r.status === 401 && r.json.error === 'device_proof_invalid', 'a proof made for another code is refused', r.text)
  r = await redeem(d, c, proof(core, 'delegation', d, c.value))
  check(r.status === 401, 'a proof for a delegation is not one for a login', r.text)
  r = await redeem(d, c, proof(core, 'login', d, c.value))
  check(r.status === 200, 'the refused requests did not use the code up: the device itself redeems it', r.text)

  c = await code(b.id, d)
  r = await redeem(d, c, proof(other, 'login', d, c.value))
  check(r.status === 401 && (await keyOf(d)) === core.key, 'another user cannot register a key for the device', r.text)

  c = await code(a.id, d, 'dku-from')
  r = await redeem(d, c)
  check(r.status === 401 && r.json.error === 'device_proof_required', 'a delegated code without the proof is refused as well', r.text)
  r = await redeem(d, c, proof(core, 'delegation', d, c.value))
  check(r.status === 200, 'with the proof the target signs in', r.text)

  // A device of before the keys: a login without a proof still works (an older core), and its renewal registers the key.
  const e = await newDevice()
  c = await code(a.id, e)
  r = await redeem(e, c)
  check(r.status === 200 && (await keyOf(e)) === null, 'a core that has no key yet signs in as before', r.text)
  await db.update(device).set({ userId: a.id }).where(eq(device.clientId, e))
  const token = String(r.json.refresh_token)
  c = await code(b.id, e)
  await redeem(e, c, proof(other, 'login', e, c.value))
  check((await keyOf(e)) === null, "another user's login registers no key for a device of the first user")
  const renew = (client: string, refresh: string, extra: Record<string, string>) => post('/oauth2/token', { grant_type: 'refresh_token', refresh_token: refresh, client_id: client, resource: RESOURCE_ID, ...extra })
  r = await renew(e, 'no-such-token', proof(other, 'renewal', e, 'no-such-token'))
  check(r.status >= 400 && (await keyOf(e)) === null, 'a refresh token the server does not know registers nothing', r.text)
  r = await renew(e, token, proof(core, 'renewal', e, token))
  check(r.status === 200 && (await keyOf(e)) === core.key, 'its renewal registers the key', r.text)
  r = await renew(d, refreshToken, proof(other, 'renewal', d, refreshToken))
  check(r.status === 200 && (await keyOf(d)) === core.key, 'a renewal is not refused for its key and does not change the registered one', r.text)

  // Two installations at once on a device without a key: one registers, the other is refused and keeps no token.
  const f = await newDevice()
  const [c1, c2] = [await code(a.id, f), await code(a.id, f)]
  const both = await Promise.all([redeem(f, c1, proof(core, 'login', f, c1.value)), redeem(f, c2, proof(other, 'login', f, c2.value))])
  const winner = both.findIndex((x) => x.status === 200)
  const tokens = await db.select({ id: oauthRefreshToken.id }).from(oauthRefreshToken).where(eq(oauthRefreshToken.clientId, f))
  check(both.filter((x) => x.status === 200).length === 1 && (await keyOf(f)) === [core, other][winner]?.key && tokens.length === 1, 'of two first logins at once one gets the device', both.map((x) => x.text).join(' | ').replace(/"(access|refresh)_token":"[^"]*"/g, '"$1_token":"…"'))

  // The way to start over is the recorded revocation of the device.
  const revoked = await revokeDevice(db, d, b.id)
  const [row] = await db.select({ by: device.revokedBy, at: device.revokedAt }).from(device).where(eq(device.clientId, d))
  check(!!revoked && row?.by === b.id && !!row.at, 'revoking the device records who did it')
  c = await code(a.id, d)
  const [withProof, without] = [await redeem(d, c, proof(core, 'login', d, c.value)), await redeem(d, c)]
  check(withProof.json.error === 'invalid_client' && without.json.error === 'invalid_client', 'the revoked device is refused, which makes its core register as a new one, an older core too', withProof.text + without.text)
} finally {
  if (clients.length) {
    await db.delete(oauthRefreshToken).where(inArray(oauthRefreshToken.clientId, clients))
    await db.delete(device).where(inArray(device.clientId, clients))
    await db.delete(oauthClient).where(inArray(oauthClient.clientId, clients))
  }
  if (sessions.length) await db.delete(session).where(inArray(session.id, sessions))
  for (const email of EMAILS) await db.delete(user).where(eq(user.email, email))
  await pool.end()
}
process.exit(fails ? 1 : 0)
