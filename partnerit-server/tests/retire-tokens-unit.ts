// Unit check of `POST /api/auth/device/retire-tokens` (server/lib/retire-tokens.ts) through the library's own request
// handler: after a core retired the copies of its refresh token, a copy is refused and, however often it is sent, ends
// nothing; the core goes on with its replacement, and other devices and users keep their tokens.
// Run as `npx tsx tests/retire-tokens-unit.ts` (DATABASE_URL, AUTH_SECRET and BASE_URL set); the rows it creates are removed
// at the end; one PASS/FAIL line per assertion.
import { randomBytes, randomUUID } from 'node:crypto'
import { eq, inArray } from 'drizzle-orm'
import { createAccountWithPassword } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { RESOURCE_ID, SCOPES } from '../server/lib/constants'
import { createDb } from '../server/lib/db'
import { revokeDevice } from '../server/lib/devices'
import { loadEnv } from '../server/lib/env'
import { device, oauthClient, oauthRefreshToken, user } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
// Reuse of a rotated token is off, so an old copy is judged at once and not after the minute of grace.
const auth = createAuth(db, env, { refreshReuseSeconds: 0 })
const EMAILS = ['retire-unit-a@example.invalid', 'retire-unit-b@example.invalid']
const letters = () => Array.from(randomBytes(32), (b) => String.fromCharCode(97 + (b % 26))).join('')
const post = async (path: string, body: unknown, bearer?: string) => {
  const form = path === '/oauth2/token'
  const res = await auth.handler(
    new Request(`${env.baseUrl}/api/auth${path}`, {
      method: 'POST',
      headers: { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: form ? new URLSearchParams(body as Record<string, string>) : JSON.stringify(body),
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
const refresh = (client: string, token: string) => post('/oauth2/token', { grant_type: 'refresh_token', refresh_token: token, client_id: client, resource: RESOURCE_ID })
/** The stored form of a token (what the library's `hashToken` makes). */
const stored = async (token: string) => Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))).toString('base64url')
const clients: string[] = []
/** A device of the user with one live grant; its refresh token. */
async function grant(userId: string, client?: string): Promise<{ client: string; token: string }> {
  if (!client) {
    client = String((await post('/device/register', { name: 'retire-unit' })).json.device_id)
    clients.push(client)
    await db.update(device).set({ userId, firstSeenAt: new Date() }).where(eq(device.clientId, client))
  }
  const token = letters()
  const now = new Date()
  await db.insert(oauthRefreshToken).values({ id: randomUUID(), token: await stored(token), clientId: client, userId, resources: [RESOURCE_ID], scopes: SCOPES, createdAt: now, expiresAt: new Date(Date.now() + 3600_000) })
  return { client, token }
}

try {
  const a = await createAccountWithPassword(auth, { email: EMAILS[0]!, name: 'Retire A', password: 'retire-unit-fake-password-1', roles: ['operator'] })
  const b = await createAccountWithPassword(auth, { email: EMAILS[1]!, name: 'Retire B', password: 'retire-unit-fake-password-2', roles: ['operator'] })
  const core = await grant(a.id)
  const elsewhere = await grant(a.id)
  const stranger = await grant(b.id)
  const first = await refresh(core.client, core.token)
  check(first.status === 200 && typeof first.json.access_token === 'string', 'the grant of the test works', first.text)
  const ticket = String(first.json.access_token)
  const copy = String(first.json.refresh_token)

  // ---- who may call it, and with what ----
  check((await post('/device/retire-tokens', {})).status === 401, 'without a ticket it is refused')
  check((await post('/device/retire-tokens', { refresh_token: copy }, ticket)).status === 400, 'a token without a replacement is refused')
  check((await post('/device/retire-tokens', { refresh_token: copy, replacement: 'short' }, ticket)).status === 400, 'a replacement that could be guessed is refused')

  // ---- the core goes on, the copy is dead ----
  const replacement = letters()
  const retired = await post('/device/retire-tokens', { refresh_token: copy, replacement }, ticket)
  check(retired.status === 200 && retired.json.kept === true && !retired.text.includes(replacement), 'the grant goes on under the replacement', retired.text)
  const again = await post('/device/retire-tokens', { refresh_token: copy, replacement }, ticket)
  check(again.json.kept === true, 'the same request again (its answer was lost) finds the grant moved', again.text)
  for (const [token, what] of [[copy, 'the copy'], [core.token, 'an older copy']] as const) {
    const used = await refresh(core.client, token)
    check(used.status === 400 && used.json.error === 'invalid_grant', `${what} is refused`, used.text)
  }
  const next = await refresh(core.client, replacement)
  check(next.status === 200, 'the core renews with its replacement after the copies were tried: its login did not end', next.text)
  check((await refresh(elsewhere.client, elsewhere.token)).status === 200, 'another device of the person keeps its login')
  check((await refresh(stranger.client, stranger.token)).status === 200, 'another person keeps theirs')

  // ---- a ticket alone starts no grant ----
  const held = String(next.json.refresh_token)
  const none = await post('/device/retire-tokens', { refresh_token: letters(), replacement: letters() }, ticket)
  check(none.status === 200 && none.json.kept === false, 'an unknown token moves no grant', none.text)
  check((await db.select().from(oauthRefreshToken).where(eq(oauthRefreshToken.clientId, core.client))).length === 0 && (await refresh(core.client, held)).status === 400, 'and every token of the device is gone')
  const later = await grant(a.id, core.client)
  const other = await post('/device/retire-tokens', { refresh_token: stranger.token, replacement: letters() }, ticket)
  check(other.json.kept === false && (await refresh(core.client, later.token)).status === 400, "another device's token moves no grant either", other.text)
  await grant(a.id, core.client)
  check((await post('/device/retire-tokens', {}, ticket)).json.kept === false && (await db.select().from(oauthRefreshToken).where(eq(oauthRefreshToken.clientId, core.client))).length === 0, 'a core that holds no token only deletes')

  await revokeDevice(db, core.client, a.id)
  check((await post('/device/retire-tokens', {}, ticket)).status === 401, 'a revoked device is refused')
} finally {
  await db.delete(oauthRefreshToken).where(inArray(oauthRefreshToken.clientId, clients))
  await db.delete(device).where(inArray(device.clientId, clients))
  await db.delete(oauthClient).where(inArray(oauthClient.clientId, clients))
  for (const email of EMAILS) await db.delete(user).where(eq(user.email, email))
  await pool.end()
}
process.exit(fails ? 1 : 0)
