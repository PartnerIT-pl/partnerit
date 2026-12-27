// Unit check of what ends when an administrator ends a user's sessions, resets the account with a new invitation or bans the
// user (server/lib/revocation.ts `voidIssuedTokens`): the invitation links issued before, the access tokens the application's
// API and the library's user-info route accept, and the window keys. Run as `npx tsx tests/revocation-floor-unit.ts`
// (DATABASE_URL, AUTH_SECRET and BASE_URL set); the rows it creates are removed at the end; one PASS/FAIL line per assertion.
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { eq } from 'drizzle-orm'
import { closeAccountForInvitation, createAccountWithPassword, issueInvitation } from '../server/lib/accounts'
import { createAuth } from '../server/lib/auth'
import { createDb } from '../server/lib/db'
import { loadEnv } from '../server/lib/env'
import { RESOURCE_ID } from '../server/lib/constants'
import { AuthFailure, authenticateBearer, KeyCache } from '../server/lib/resource-auth'
import { endLogins, issuedBeforeFloor, voidIssuedTokens } from '../server/lib/revocation'
import { registerWindowKey, windowKeyState } from '../server/lib/window-keys'
import { device, oauthClient, oauthRefreshToken, tokenFloor, user, verification, windowKey, deviceDelegation } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const env = loadEnv(false)
const { db, pool } = createDb(env.databaseUrl)
const auth = createAuth(db, env)
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

const EMAIL = 'revocation-floor-unit@example.invalid'
const DEVICE = 'rfu-device'
const issuer = new URL(env.baseUrl).origin + '/api/auth'
const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const keys = new KeyCache(async () => [{ id: 'rfu-key', publicKey: JSON.stringify(publicKey.export({ format: 'jwk' })) }])
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const ticket = (sub: string, iat: number) => {
  const head = b64({ alg: 'EdDSA', kid: 'rfu-key', typ: 'JWT' })
  const body = b64({ sub, device_id: DEVICE, iss: issuer, aud: RESOURCE_ID, iat, exp: iat + 3600 })
  return `${head}.${body}.${sign(null, Buffer.from(`${head}.${body}`), privateKey).toString('base64url')}`
}
const refusal = async (token: string) => {
  try {
    await authenticateBearer(db, keys, issuer, `Bearer ${token}`)
    return null
  } catch (error) {
    return error instanceof AuthFailure ? error.code : String(error)
  }
}

try {
  const created = await createAccountWithPassword(auth, { email: EMAIL, name: 'Floor Unit', password: 'old-fake-password-1234', roles: ['operator'] })
  await db.insert(device).values({ clientId: DEVICE, name: 'floor-unit', userId: created.id })
  const nowS = () => Math.floor(Date.now() / 1000)

  check((await refusal(ticket(created.id, nowS() - 5))) === null, 'before any reset, a signed ticket of the user is accepted')
  check(issuedBeforeFloor(100, null) === false && issuedBeforeFloor(100, new Date(100_000)) === true && issuedBeforeFloor(101, new Date(100_000)) === false,
    'a ticket is before the floor when it was issued in the floor\'s second or earlier')

  // ---- window keys ----
  await registerWindowKey(db, created.id, 'rfu-public-key', DEVICE)
  check((await windowKeyState(db, created.id, 'rfu-public-key')) === 'usable', 'before any reset, the window key is usable')

  // ---- an invitation link issued before, then the reset ----
  const link = await issueInvitation(auth, env.baseUrl, EMAIL)
  const linkToken = new URL(link.url).searchParams.get('token') ?? ''
  check((await db.select().from(verification).where(eq(verification.identifier, `reset-password:${linkToken}`))).length === 1, 'the invitation link is stored as a reset-password row')
  await sleep(1100)
  await closeAccountForInvitation(auth, db, created.id)
  check((await db.select().from(verification).where(eq(verification.identifier, `reset-password:${linkToken}`))).length === 0, 'a new reset ends the invitation links issued before')
  let used = true
  try {
    await auth.api.resetPassword({ body: { token: linkToken, newPassword: 'new-fake-password-5678' } })
  } catch {
    used = false
  }
  check(!used, 'an invitation link issued before the reset cannot set a password')

  // ---- the tickets and keys issued before ----
  check((await refusal(ticket(created.id, nowS() - 5))) === 'invalid_token', 'after the reset, a ticket issued before is refused as an invalid token')
  check((await refusal(ticket(created.id, nowS() - 5))) !== null && (await refusal(ticket(created.id, 0))) === 'invalid_token', 'a ticket with no issue time is refused too')
  await sleep(1100)
  check((await refusal(ticket(created.id, nowS()))) === null, 'a ticket issued after the reset is accepted')
  check((await windowKeyState(db, created.id, 'rfu-public-key')) === 'unknown', 'after the reset, the window key is not usable until the next login')
  await registerWindowKey(db, created.id, 'rfu-public-key', DEVICE)
  check((await windowKeyState(db, created.id, 'rfu-public-key')) === 'usable', 'after the next login with the key, it is usable again')
  await db.update(windowKey).set({ revokedAt: new Date() }).where(eq(windowKey.userId, created.id))
  check((await windowKeyState(db, created.id, 'rfu-public-key')) === 'revoked', 'a revoked key stays revoked')

  // ---- a second reset moves the floor; another user is not affected ----
  const [before] = await db.select().from(tokenFloor).where(eq(tokenFloor.userId, created.id))
  await voidIssuedTokens(db, created.id)
  const [after] = await db.select().from(tokenFloor).where(eq(tokenFloor.userId, created.id))
  check(!!before && !!after && after.validFrom.getTime() >= before.validFrom.getTime(), 'the floor only moves forward')
  const [other] = await db.select().from(tokenFloor).where(eq(tokenFloor.userId, 'rfu-nobody'))
  check(!other, 'a user nobody reset has no floor')

  // ---- the second reset in a process whose time zone is not UTC ----
  // The conflict branch used to hand a Date to the driver, which writes it with a local offset that a `timestamp` column ignores.
  const zone = process.env.TZ
  try {
    for (const tz of ['Europe/Warsaw', 'America/New_York']) {
      process.env.TZ = tz
      await db.delete(tokenFloor).where(eq(tokenFloor.userId, created.id))
      await voidIssuedTokens(db, created.id)
      await sleep(50)
      const t0 = Date.now()
      await voidIssuedTokens(db, created.id)
      const [row] = await db.select().from(tokenFloor).where(eq(tokenFloor.userId, created.id))
      const drift = row ? row.validFrom.getTime() - t0 : NaN
      check(Number.isFinite(drift) && drift >= 0 && drift <= 2000, `a second reset in the time zone ${tz} puts the floor at the moment of the reset, not hours away`, `drift ${drift} ms`)
    }
  } finally {
    if (zone === undefined) delete process.env.TZ
    else process.env.TZ = zone
  }

  // ---- a refresh that was under way while the logins were ended ----
  await db.insert(oauthClient).values({ id: randomUUID(), clientId: DEVICE, name: 'floor-unit', redirectUris: ['http://127.0.0.1/callback'], disabled: false })
  const token = () => ({ id: randomUUID(), token: `rfu-${randomUUID()}`, clientId: DEVICE, userId: created.id, scopes: [], createdAt: new Date(), expiresAt: new Date(Date.now() + 3600_000) })
  await db.insert(oauthRefreshToken).values(token())
  const codeHash = `rfu-${randomUUID()}`
  let underWay = 0
  // The writes stand between the two rounds, however slow the database is.
  const ended = await endLogins(db, created.id, async () => {
    await db.insert(oauthRefreshToken).values(token())
    // A delegation that was under way writes its code now, and a ticket's moment lies behind the first floor.
    await db.insert(verification).values({ id: randomUUID(), identifier: codeHash, value: '{}', expiresAt: new Date(Date.now() + 60_000) })
    await db.insert(deviceDelegation).values({ id: randomUUID(), fromClientId: DEVICE, toClientId: DEVICE, userId: created.id, codeHash, sessionId: 'rfu-none' })
    underWay = Date.now()
    await sleep(5)
  })
  const tokens = await db.select().from(oauthRefreshToken).where(eq(oauthRefreshToken.clientId, DEVICE))
  check(ended === 2 && tokens.length === 2 && tokens.every((t) => t.revoked !== null), 'a refresh token written while the logins are being ended is revoked too', `${ended} of ${tokens.length}`)

  check((await db.select().from(verification).where(eq(verification.identifier, codeHash))).length === 0, 'a delegation code written meanwhile is withdrawn')
  const [last] = await db.select().from(tokenFloor).where(eq(tokenFloor.userId, created.id))
  check(!!last && last.validFrom.getTime() > underWay, 'the floor ends behind what was issued meanwhile')

  // ---- the library's user-info route ----
  let userinfo: any = null
  try {
    await auth.api.oauth2UserInfo({ headers: new Headers({ authorization: `Bearer ${ticket(created.id, nowS() - 5)}` }) })
  } catch (error) {
    userinfo = error
  }
  check(userinfo?.statusCode === 401 && userinfo?.body?.error === 'invalid_token' && /issued before/.test(String(userinfo?.body?.error_description)),
    'the user-info route refuses a ticket issued before the reset', JSON.stringify(userinfo?.body))
  // The library decodes a signature with white space inside, so a ticket written that way must not get past the check of the floor.
  const signed = async (iat: number) => (await auth.api.signJWT({ body: { payload: { sub: created.id, iss: env.baseUrl, aud: [RESOURCE_ID, `${issuer}/oauth2/userinfo`], azp: DEVICE, client_id: DEVICE, scope: 'openid', iat, exp: iat + 3600 } } })).token
  const ask = async (init: { header?: string; body?: string }) => {
    const res = await auth.handler(new Request(`${issuer}/oauth2/userinfo`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...(init.header ? { authorization: init.header } : {}) },
      body: init.body === undefined ? undefined : new URLSearchParams({ access_token: init.body }),
    }))
    return { status: res.status, text: await res.text() }
  }
  await sleep(1100)
  const fresh = await signed(nowS())
  const good = await ask({ header: `Bearer ${fresh}` })
  check(good.status === 200, 'a ticket issued after the reset reads the user info', `${good.status} ${good.text}`)
  const old = await signed(nowS() - 600)
  const broken = (fill: string) => `${old.slice(0, -10)}${fill}${old.slice(-10)}`
  for (const [name, init] of [
    ['as it is', { header: `Bearer ${old}` }], ['with a space in its signature', { header: `Bearer ${broken(' ')}` }], ['with a tab in its signature', { header: `DPoP ${broken('\t')}` }],
    ['without a scheme', { header: old }], ['in the body', { body: old }], ['in the body, made longer with white space', { body: broken(' '.repeat(9000)) }], ['in the body with its scheme', { body: `Bearer ${old}` }],
  ] as const) {
    const x = await ask(init)
    check(x.status === 401 && !x.text.includes(created.id), `the user-info route refuses an old ticket sent ${name}`, `${x.status} ${x.text}`)
  }
} finally {
  await db.delete(windowKey).where(eq(windowKey.userId, (await db.select({ id: user.id }).from(user).where(eq(user.email, EMAIL)))[0]?.id ?? ''))
  const [row] = await db.select({ id: user.id }).from(user).where(eq(user.email, EMAIL))
  if (row) await db.delete(tokenFloor).where(eq(tokenFloor.userId, row.id))
  await db.delete(deviceDelegation).where(eq(deviceDelegation.fromClientId, DEVICE))
  await db.delete(oauthClient).where(eq(oauthClient.clientId, DEVICE))
  await db.delete(device).where(eq(device.clientId, DEVICE))
  await db.delete(user).where(eq(user.email, EMAIL))
  await pool.end()
}
process.exit(fails ? 1 : 0)
