// Unit check of the device's key (server/lib/device-keys.ts) through the library's own token endpoint: the first login that proves a
// key registers it, a login without that proof is refused afterwards, no other key takes its place, and a renewal registers the
// key of a device that was signed in before devices had keys. Interactive and delegated codes are both redeemed. A body that the
// hooks and the library could read differently (a repeated or empty `client_id`, a byte order mark, a space after the grant) spends
// nothing, at the server's route and at the library behind it alike.
// Run as `npx tsx tests/device-key-unit.ts` (DATABASE_URL, AUTH_SECRET and BASE_URL set); the rows it creates are removed
// at the end; one PASS/FAIL line per assertion.
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto'
import { and, eq, inArray, isNull } from 'drizzle-orm'
import { createAccountWithPassword } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { RESOURCE_ID, SCOPES } from '../server/lib/constants'
import { createDb } from '../server/lib/db'
import { deviceProofMessage, type ProofPurpose } from '../server/lib/device-keys'
import { revokeDevice } from '../server/lib/devices'
import { loadEnv } from '../server/lib/env'
import { device, deviceDelegation, oauthClient, oauthRefreshToken, session, user, verification, windowKey } from '../server/db/schema'
import { serveAuthRoute } from './lib/auth-route'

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
async function code(userId: string, clientId: string, delegatedFrom?: string, windowKeyOfLogin?: string) {
  const [value, verifier, sessionId] = [randomBytes(24).toString('hex'), randomBytes(32).toString('base64url'), randomUUID()]
  const now = new Date()
  const expiresAt = new Date(Date.now() + 60_000)
  await db.insert(session).values({ id: sessionId, token: randomUUID(), userId, expiresAt, createdAt: now, updatedAt: now })
  sessions.push(sessionId)
  const query = { response_type: 'code', client_id: clientId, scope: SCOPES.join(' '), code_challenge: hash(verifier), code_challenge_method: 'S256', ...(windowKeyOfLogin ? { window_key: windowKeyOfLogin } : {}) }
  const record = { type: 'authorization_code', query, sessionId, userId, authTime: Date.now(), resource: [RESOURCE_ID], ...(delegatedFrom ? { delegatedFrom } : {}) }
  await db.insert(verification).values({ id: randomUUID(), identifier: hash(value), value: JSON.stringify(record), expiresAt, createdAt: now, updatedAt: now })
  if (delegatedFrom) await db.insert(deviceDelegation).values({ id: randomUUID(), fromClientId: delegatedFrom, toClientId: clientId, userId, codeHash: hash(value), sessionId })
  return { value, verifier }
}
const redeem = (clientId: string, c: { value: string; verifier: string }, extra: Record<string, string> = {}) =>
  post('/oauth2/token', { grant_type: 'authorization_code', code: c.value, code_verifier: c.verifier, client_id: clientId, resource: RESOURCE_ID, ...extra })
const keyOf = async (clientId: string) => (await db.select({ key: device.publicKey }).from(device).where(eq(device.clientId, clientId)))[0]?.key ?? null

const route = await serveAuthRoute({ auth, db, env })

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

  // ---- a body that the hooks and the library could read differently ----
  const live = async (clientId: string) => (await db.select({ id: oauthRefreshToken.id }).from(oauthRefreshToken).where(and(eq(oauthRefreshToken.clientId, clientId), isNull(oauthRefreshToken.revoked)))).length
  const stateOf = async (clientId: string) => JSON.stringify([await live(clientId), (await db.select().from(device).where(eq(device.clientId, clientId)))[0]])
  const kept = async (value: string) => (await db.select({ id: verification.id }).from(verification).where(eq(verification.identifier, hash(value)))).length === 1
  const senders: Array<[string, (body: string) => Promise<{ status: number; text: string }>]> = [
    ['the route', async (body) => {
      const res = await fetch(`${route.url}/oauth2/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body })
      return { status: res.status, text: await res.text() }
    }],
    ['the library behind it', async (body) => {
      const res = await auth.handler(new Request(`${env.baseUrl}/api/auth/oauth2/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body }))
      return { status: res.status, text: await res.text() }
    }],
  ]
  const g = await newDevice()
  c = await code(a.id, g)
  r = await redeem(g, c, proof(core, 'login', g, c.value))
  const renewable = String(r.json.refresh_token)
  const windowKeyOf = newCore().key
  const variants: Array<[string, (grant: string, rest: string) => string]> = [
    ['client_id and an empty client_id', (grant, rest) => `grant_type=${grant}&client_id=${g}&${rest}&client_id=`],
    ['a byte order mark before client_id', (grant, rest) => `\uFEFFclient_id=${g}&grant_type=${grant}&${rest}`],
    ['an empty client_id', (grant, rest) => `grant_type=${grant}&client_id=&${rest}`],
    ['no client_id', (grant, rest) => `grant_type=${grant}&${rest}`],
    ['the id of another device', (grant, rest) => `grant_type=${grant}&client_id=${e}&${rest}`],
  ]
  const spaced: typeof variants[number] = ['a space after the grant', (grant, rest) => `grant_type=${grant}%20&client_id=${g}&${rest}`]
  const refused = (x: { status: number; text: string }) => (x.status === 400 || x.status === 401) && !x.text.includes('_token"')
  for (const [sender, send] of senders) {
    for (const delegated of [false, true]) {
      for (const [name, body] of [...variants, spaced]) {
        c = await code(a.id, g, delegated ? 'dku-from' : undefined, windowKeyOf)
        const before = await stateOf(g)
        const x = await send(body('authorization_code', `code=${c.value}&code_verifier=${c.verifier}&resource=${encodeURIComponent(RESOURCE_ID)}`))
        check(refused(x) && (await kept(c.value)) && (await stateOf(g)) === before, `${sender}: ${delegated ? 'a delegated' : 'a'} code of a device with a key is not redeemed with ${name}, and stays unused`, `${x.status} ${x.text.replace(/_token":"[^"]*"/g, '_token":"…"')}`)
      }
    }
    for (const [name, body] of variants) {
      const before = await stateOf(g)
      const x = await send(body('refresh_token', `refresh_token=${renewable}&resource=${encodeURIComponent(RESOURCE_ID)}`))
      check(refused(x) && (await stateOf(g)) === before, `${sender}: a renewal with ${name} is refused and rotates nothing`, `${x.status} ${x.text.replace(/_token":"[^"]*"/g, '_token":"…"')}`)
    }
  }
  const [form] = senders.map(([, send]) => send)
  const resource = `resource=${encodeURIComponent(RESOURCE_ID)}`
  for (const [name, repeated] of [['grant_type', 'grant_type=authorization_code'], ['code', 'code='], ['client_id', `client_id=${g}`], ['device_signature', 'device_signature=a&device_signature=b']] as const) {
    c = await code(a.id, g)
    const x = await form!(`grant_type=authorization_code&client_id=${g}&code=${c.value}&code_verifier=${c.verifier}&${resource}&${repeated}`)
    check(x.status === 400 && x.text.includes('"invalid_request"') && (await kept(c.value)), `the route refuses a repeated ${name}`, `${x.status} ${x.text.slice(0, 200)}`)
  }
  const renewed = await form!(`grant_type=refresh_token&client_id=${g}&refresh_token=${renewable}&${resource}&refresh_token=`)
  check(renewed.status === 400 && renewed.text.includes('"invalid_request"'), 'the route refuses a repeated refresh_token', renewed.text.slice(0, 200))

  // What the route and the hooks record of a request they accept.
  const registeredWindow = async () => (await db.select({ key: windowKey.publicKey }).from(windowKey).where(and(eq(windowKey.userId, a.id), eq(windowKey.publicKey, windowKeyOf)))).length
  check((await registeredWindow()) === 0, 'none of the refused requests registered the window key of its code')
  c = await code(a.id, g, 'dku-from', windowKeyOf)
  const older = await live(g)
  const fine = await form!(new URLSearchParams({ grant_type: 'authorization_code', client_id: g, code: c.value, code_verifier: c.verifier, resource: RESOURCE_ID, ...proof(core, 'delegation', g, c.value) }).toString())
  const [grant] = await db.select({ redeemedAt: deviceDelegation.redeemedAt }).from(deviceDelegation).where(eq(deviceDelegation.codeHash, hash(c.value)))
  const [seen] = await db.select({ userId: device.userId, firstSeenAt: device.firstSeenAt }).from(device).where(eq(device.clientId, g))
  check(fine.status === 200 && older === 1 && (await live(g)) === 1 && !!grant?.redeemedAt && seen?.userId === a.id && !!seen.firstSeenAt && (await registeredWindow()) === 1,
    'a delegated code redeemed with its proof is recorded: the device seen, the delegation finished, one live refresh token, the window key registered', JSON.stringify([fine.status, older, await live(g), grant, seen]))

  // The way to start over is the recorded revocation of the device.
  const revoked = await revokeDevice(db, d, b.id)
  const [row] = await db.select({ by: device.revokedBy, at: device.revokedAt }).from(device).where(eq(device.clientId, d))
  check(!!revoked && row?.by === b.id && !!row.at, 'revoking the device records who did it')
  c = await code(a.id, d)
  const [withProof, without] = [await redeem(d, c, proof(core, 'login', d, c.value)), await redeem(d, c)]
  check(withProof.json.error === 'invalid_client' && without.json.error === 'invalid_client', 'the revoked device is refused, which makes its core register as a new one, an older core too', withProof.text + without.text)
} finally {
  await route.close()
  if (clients.length) {
    await db.delete(oauthRefreshToken).where(inArray(oauthRefreshToken.clientId, clients))
    await db.delete(deviceDelegation).where(inArray(deviceDelegation.toClientId, clients))
    await db.delete(device).where(inArray(device.clientId, clients))
    await db.delete(oauthClient).where(inArray(oauthClient.clientId, clients))
  }
  if (sessions.length) await db.delete(session).where(inArray(session.id, sessions))
  for (const email of EMAILS) await db.delete(user).where(eq(user.email, email))
  await pool.end()
}
process.exit(fails ? 1 : 0)
