// End-to-end scenarios against a running production build (started by tests/e2e.sh). The browser is replaced by plain
// HTTP with cookie jars; the desktop application's side (PKCE, loopback redirect, offline verification of the token) is
// done here in Node. Every assertion prints one PASS/FAIL line stating the observed behaviour.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD } from './lib/fake.mjs'
import { totp } from './lib/totp.mjs'

const B = process.env.E2E_BASE_URL
const RES = 'urn:partnerit:api'
const PG = process.env.E2E_PG_CONTAINER
const ADMIN_SECRET = readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim()
const REUSE_SECONDS = Number(process.env.E2E_REUSE_SECONDS ?? 3)
let fails = 0
const pass = (message) => console.log(`PASS: ${message}`)
const fail = (message) => { console.log(`FAIL: ${message}`); fails++ }
const check = (condition, message, detail = '') => (condition ? pass(message) : fail(`${message}${detail ? ` (${detail})` : ''}`))
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const sql = (query) => execFileSync('docker', ['exec', PG, 'psql', '-U', 'postgres', '-d', 'partnerit_test', '-Atc', query]).toString().trim()

// ---- HTTP with cookie jars; every call comes from its own fake client address unless one is given ----
class Jar {
  cookies = new Map()
  header() { return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ') }
  absorb(res) {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';')
      const index = pair.indexOf('=')
      const name = pair.slice(0, index).trim()
      const value = pair.slice(index + 1).trim()
      const gone = value === '' || attrs.some((a) => /^\s*max-age=0/i.test(a))
      if (gone) this.cookies.delete(name)
      else this.cookies.set(name, value)
    }
  }
}
let ipCounter = 0
const freshIp = () => `10.20.${Math.floor(ipCounter / 250)}.${(ipCounter++ % 250) + 1}`

async function http(method, path, { jar, json, form, headers = {}, ip = freshIp() } = {}) {
  const h = { 'x-forwarded-for': ip, origin: B, ...headers }
  let body
  if (json !== undefined) { h['content-type'] = 'application/json'; body = JSON.stringify(json) }
  else if (form) { h['content-type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(form).toString() }
  if (jar) h.cookie = jar.header()
  const res = await fetch(B + path, { method, headers: h, body, redirect: 'manual' })
  if (jar) jar.absorb(res)
  const text = await res.text()
  let data
  try { data = JSON.parse(text) } catch { data = undefined }
  return { status: res.status, data, text, location: res.headers.get('location') }
}

/** A GET the way a browser navigation sends it: no fetch metadata, redirects not followed, cookies of `jar` sent. */
function navigate(path, { jar, language } = {}) {
  return new Promise((resolve, reject) => {
    const headers = { 'x-forwarded-for': freshIp(), accept: 'text/html' }
    if (language) headers['accept-language'] = language
    if (jar) headers.cookie = jar.header()
    const req = httpRequest(B + path, { method: 'GET', headers }, (res) => {
      let text = ''
      res.setEncoding('utf8')
      res.on('data', (chunk) => { text += chunk })
      res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location ?? '', text }))
    })
    req.on('error', reject)
    req.end()
  })
}

// ---- JWT verification the way the desktop application does it (EdDSA, offline, with saved keys) ----
const b64 = (part) => Buffer.from(part, 'base64url')
function decodeJwt(token) {
  const [h, p] = token.split('.')
  return { header: JSON.parse(b64(h).toString()), payload: JSON.parse(b64(p).toString()) }
}
function verifyJwt(token, jwks, { issuer, audience, now = Date.now() / 1000 }) {
  const [h, p, s] = token.split('.')
  // The signature is checked before the payload is parsed: a changed payload may not even be valid JSON.
  const header = JSON.parse(b64(h).toString())
  if (header.alg !== 'EdDSA') throw new Error(`ALGORITHM ${header.alg}`)
  const jwk = jwks.keys.find((key) => key.kid === header.kid)
  if (!jwk) throw new Error('UNKNOWN KEY')
  if (!verify(null, Buffer.from(`${h}.${p}`), createPublicKey({ key: jwk, format: 'jwk' }), b64(s))) throw new Error('INVALID SIGNATURE')
  const payload = JSON.parse(b64(p).toString())
  if (payload.exp <= now) throw new Error('TOKEN EXPIRED')
  if (payload.iss !== issuer) throw new Error('WRONG ISSUER')
  const aud = [].concat(payload.aud)
  if (!aud.includes(audience)) throw new Error('WRONG AUDIENCE')
  return payload
}
const rejected = (res) => res.status >= 400 && !res.data?.access_token
const tryVerify = (token, jwks, options) => { try { return { payload: verifyJwt(token, jwks, options) } } catch (error) { return { error: error.message } } }

// ---- the desktop application's login, with the browser steps done by hand ----
async function registerDevice(name = 'e2e-device', ip) {
  const res = await http('POST', '/api/auth/device/register', { json: { name }, ip })
  return res.data?.device_id
}

/**
 * One interactive login: authorization request, password, TOTP, redirect to the loopback address, code exchange.
 * Options override single steps so that failures can be provoked.
 */
async function login({ deviceId, email, password = USER_PASSWORD, secret, code, ip = freshIp(), authorizeResource = RES, tokenResource = RES, redirectUri, jar = new Jar(), extraQuery = {}, stopAfterPassword = false }) {
  const verifier = randomBytes(32).toString('base64url')
  const state = randomBytes(8).toString('hex')
  const redirect = redirectUri ?? `http://127.0.0.1:${40000 + Math.floor(Math.random() * 20000)}/callback`
  const query = new URLSearchParams({
    response_type: 'code', client_id: deviceId, redirect_uri: redirect, scope: 'openid offline_access', state,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    ...(authorizeResource ? { resource: authorizeResource } : {}),
    ...extraQuery,
  })
  const authorize = await http('GET', `/api/auth/oauth2/authorize?${query}`, { jar, ip })
  // Node's fetch always sends `sec-fetch-mode: cors`, so the provider answers it like a script in a page: 200 with
  // {redirect: true, url}. A browser navigation gets a 302 to the same address (checked separately with `navigate`).
  const loginLocation = authorize.location ?? (authorize.data?.redirect === true ? String(authorize.data.url ?? '') : '')
  if (!(authorize.status === 302 || authorize.data?.redirect === true) || !loginLocation.includes('/login?')) return { stage: 'authorize', authorize }
  const oauthQuery = loginLocation.split('?')[1]
  let step = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password, oauth_query: oauthQuery } })
  if (stopAfterPassword) return { stage: 'password-only', step }
  if (step.data?.twoFactorRedirect) {
    step = await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: code ?? totp(secret), oauth_query: oauthQuery } })
  }
  const url = step.data?.url
  if (!url || !url.startsWith(redirect)) return { stage: 'redirect', step }
  const callback = new URL(url)
  if (callback.searchParams.get('state') !== state) return { stage: 'state', step }
  const exchange = await http('POST', '/api/auth/oauth2/token', {
    ip, form: { grant_type: 'authorization_code', code: callback.searchParams.get('code'), redirect_uri: redirect, code_verifier: verifier, client_id: deviceId, ...(tokenResource ? { resource: tokenResource } : {}) },
  })
  return { stage: 'done', tokens: exchange.data, status: exchange.status, exchange }
}

const refresh = (deviceId, refreshToken, { resource = RES, ip } = {}) =>
  http('POST', '/api/auth/oauth2/token', { ip, form: { grant_type: 'refresh_token', refresh_token: refreshToken, client_id: deviceId, ...(resource ? { resource } : {}) } })

// ---- administration ----
const adminJar = new Jar()
const adminCall = (method, path, json) => http(method, path, { jar: adminJar, json, ip: '10.0.0.1' })

async function signInDirect(email, password, secret) {
  const jar = new Jar()
  const ip = freshIp()
  const first = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password } })
  if (first.data?.twoFactorRedirect) await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret) } })
  return jar
}

/** Creates a user as the administrator and, unless `skipTotp`, completes the first-login setup like the setup page does. */
async function createUser(email, roles, { skipTotp = false } = {}) {
  const created = await adminCall('POST', '/api/admin/users', { email, name: email.split('@')[0], roles })
  const token = new URL(created.data.invitation.url).searchParams.get('token')
  const jar = new Jar()
  const ip = freshIp()
  await http('POST', '/api/auth/reset-password', { jar, ip, json: { token, newPassword: USER_PASSWORD } })
  await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD } })
  if (skipTotp) return { created, jar, secret: null, id: created.data.user.id }
  const enable = await http('POST', '/api/auth/two-factor/enable', { jar, ip, json: { password: USER_PASSWORD } })
  const secret = new URL(enable.data.totpURI).searchParams.get('secret')
  await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret) } })
  await http('POST', '/api/auth/sign-out', { jar, ip, json: {} })
  return { created, secret, id: created.data.user.id }
}

async function main() {
  // ---- health, administrator session ----
  const health = await http('GET', '/api/health')
  check(health.status === 200 && health.data?.database === 'ok' && health.data?.schema === 'current', 'health reports the database reachable and the schema current', health.text)
  const adminSignIn = await signInDirect(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_SECRET)
  for (const [k, v] of adminSignIn.cookies) adminJar.cookies.set(k, v)
  const me = await http('GET', '/api/me', { jar: adminJar })
  check(me.data?.roles?.includes('admin') && me.data?.twoFactorEnabled === true, 'the seeded administrator signs in with password and TOTP and holds the admin role')

  // ---- first-login path: the administrator creates users, the users set their own password and TOTP ----
  const alice = await createUser('alice@example.invalid', ['manager', 'operator'])
  const created = alice.created
  check(created.status === 200 && !/password/i.test(JSON.stringify(created.data)) && !JSON.stringify(created.data).includes(USER_PASSWORD),
    'the administrator-side response to user creation contains an invitation link and no password', created.text.slice(0, 120))
  const users = await adminCall('GET', '/api/admin/users?limit=200')
  check(users.data?.items?.find((u) => u.email === 'alice@example.invalid')?.twoFactorEnabled === true && !JSON.stringify(users.data).includes(USER_PASSWORD),
    'a user created by the administrator set their own password and enrolled TOTP at first login; the user list shows no password')
  const mark = await createUser('mark@example.invalid', ['manager'])
  const opie = await createUser('opie@example.invalid', ['operator'])
  const bob = await createUser('bob@example.invalid', ['operator'])
  const carol = await createUser('carol@example.invalid', ['operator'])
  const rolf = await createUser('rolf@example.invalid', ['operator'])
  const rita = await createUser('rita@example.invalid', ['operator'])
  const dave = await createUser('dave@example.invalid', ['admin'], { skipTotp: true })

  // ---- mandatory TOTP: a password alone never yields a code or an administration session ----
  const daveDevice = await registerDevice('dave-laptop')
  const daveLogin = await login({ deviceId: daveDevice, email: 'dave@example.invalid' })
  check(daveLogin.stage === 'redirect' && !String(daveLogin.step?.data?.url ?? '').includes('code=') && String(daveLogin.step?.data?.url ?? '').includes('/setup'),
    'a user without TOTP gets no authorization code: the login is redirected to the setup page', JSON.stringify(daveLogin.step?.data ?? daveLogin).slice(0, 160))
  const daveSession = await http('GET', '/api/admin/users', { jar: dave.jar })
  check(daveSession.status === 403, 'an administrator session without enrolled TOTP is refused by the administration routes (403)', String(daveSession.status))
  const disabled = await Promise.all([
    http('POST', '/api/auth/sign-up/email', { json: { email: 'x@example.invalid', password: USER_PASSWORD, name: 'x' } }),
    http('GET', '/api/auth/admin/list-users', { jar: adminJar }),
    http('POST', '/api/auth/two-factor/disable', { jar: rolf.jar, json: { password: USER_PASSWORD } }),
  ])
  check(disabled.every((r) => r.status === 404), 'public sign-up, the direct admin-plugin routes and disabling TOTP are not reachable over HTTP (404)', disabled.map((r) => r.status).join(','))

  // ---- original flow: device registration + login for alice ----
  const jwks = (await http('GET', '/api/auth/jwks')).data
  const issuer = B
  const wrongTotpDevice = await registerDevice('wrong-totp')
  const wrongTotp = await login({ deviceId: wrongTotpDevice, email: 'alice@example.invalid', code: '000000' })
  check(wrongTotp.stage === 'redirect', 'a wrong TOTP code does not log in (no authorization code was issued)', wrongTotp.stage)
  check(!wrongTotp.tokens, 'no token is issued after a wrong TOTP code')

  // A new device registers and logs in during one interactive login; it appears in the list only after the login.
  const devA = await registerDevice('alice-laptop-1')
  const listBefore = await adminCall('GET', '/api/admin/devices?limit=200')
  check(devA && !listBefore.data.items.some((d) => d.id === devA), 'a registered device that has not logged in yet is not in the device list')
  const navigation = await navigate(`/api/auth/oauth2/authorize?${new URLSearchParams({
    response_type: 'code', client_id: devA, redirect_uri: 'http://127.0.0.1:45678/callback', scope: 'openid offline_access', state: 'nav',
    code_challenge: createHash('sha256').update('navigation-check').digest('base64url'), code_challenge_method: 'S256', resource: RES,
  })}`)
  check(navigation.status === 302 && navigation.location.includes('/login?'), 'a browser navigation to the authorization endpoint is redirected (302) to the login page', `${navigation.status} ${navigation.location.slice(0, 60)}`)
  const loginA = await login({ deviceId: devA, email: 'alice@example.invalid', secret: alice.secret })
  check(loginA.stage === 'done' && loginA.status === 200 && !!loginA.tokens?.refresh_token, 'a brand-new device registered and logged in with password and TOTP in a single interactive login', `${loginA.stage}/${loginA.status}`)
  const v1 = tryVerify(loginA.tokens.access_token, jwks, { issuer, audience: RES })
  check(!v1.error, 'full code+PKCE+TOTP flow completed; the client verified signature, exp, iss and aud', v1.error)
  check(v1.payload?.sub === alice.id, 'claim sub = user id')
  check(v1.payload?.name === 'alice', 'claim name = the account\'s display name', JSON.stringify(v1.payload?.name))
  check(JSON.stringify(v1.payload?.roles) === JSON.stringify(['manager', 'operator']), 'claim roles = [manager, operator]', JSON.stringify(v1.payload?.roles))
  check(v1.payload?.device_id === devA && v1.payload?.client_id === devA, 'the device identifier (client_id and device_id) is in the token')
  check(decodeJwt(loginA.tokens.access_token).header.alg === 'EdDSA', 'JWT header: alg=EdDSA')
  const listAfter = await adminCall('GET', '/api/admin/devices?limit=200')
  const entry = listAfter.data.items.find((d) => d.id === devA)
  check(entry?.userEmail === 'alice@example.invalid' && entry?.firstSeenAt && entry?.lastSeenAt && entry?.name === 'alice-laptop-1', 'after the login the device is listed with its user, name, first and last seen')

  check(!tryVerify(loginA.tokens.access_token, jwks, { issuer, audience: RES }).error, 'offline verification with the saved JWKS (no server) passes')
  const parts = loginA.tokens.access_token.split('.')
  const mid = Math.floor(parts[1].length / 2)
  const tampered = [parts[0], parts[1].slice(0, mid) + (parts[1][mid] === 'A' ? 'B' : 'A') + parts[1].slice(mid + 1), parts[2]].join('.')
  check(tryVerify(tampered, jwks, { issuer, audience: RES }).error === 'INVALID SIGNATURE', 'token with one payload character changed: signature rejected')
  check(tryVerify(loginA.tokens.access_token, jwks, { issuer, audience: 'urn:other' }).error === 'WRONG AUDIENCE', 'a token for another audience is rejected')

  // refresh with rotation
  const refreshed = await refresh(devA, loginA.tokens.refresh_token)
  check(refreshed.status === 200 && refreshed.data?.access_token && refreshed.data.access_token !== loginA.tokens.access_token, 'refresh returns a new access token', String(refreshed.status))
  check(refreshed.data?.refresh_token && refreshed.data.refresh_token !== loginA.tokens.refresh_token, 'refresh token rotated')
  check(!tryVerify(refreshed.data.access_token, jwks, { issuer, audience: RES }).error, 'the refreshed access token verifies offline')

  // reuse interval: inside it the old token gets the same response (crash recovery), after it replay is theft
  const replayInside = await refresh(devA, loginA.tokens.refresh_token)
  check(replayInside.status === 200 && replayInside.data?.refresh_token === refreshed.data.refresh_token,
    `the old refresh token presented again within the reuse interval (${REUSE_SECONDS} s) returns the same new tokens, so a client that crashed before storing them keeps its session`, String(replayInside.status))
  await sleep((REUSE_SECONDS + 1) * 1000)
  const replayLate = await refresh(devA, loginA.tokens.refresh_token)
  check(replayLate.status === 400 && replayLate.data?.error === 'invalid_grant', 'old refresh token is rejected after rotation once the interval has passed (invalid_grant)', `${replayLate.status} ${replayLate.data?.error}`)
  const afterReplay = await refresh(devA, refreshed.data.refresh_token)
  check(afterReplay.status === 400 && afterReplay.data?.error === 'invalid_grant', 'after the old token is replayed the new one is revoked too (replay detection)', `${afterReplay.status} ${afterReplay.data?.error}`)


  // ---- no silent enrolment: a browser session never completes an authorization ----
  const loopback = 'http://127.0.0.1:45679/callback'
  const authorizeQuery = (deviceId, extra = {}) => new URLSearchParams({
    response_type: 'code', client_id: deviceId, redirect_uri: loopback, scope: 'openid offline_access', state: 'silent',
    code_challenge: createHash('sha256').update('silent-enrolment-check').digest('base64url'), code_challenge_method: 'S256', resource: RES, ...extra,
  })
  const browserJar = await signInDirect('alice@example.invalid', USER_PASSWORD, alice.secret)
  const browserMe = await http('GET', '/api/me', { jar: browserJar })
  check(browserMe.status === 200 && browserMe.data?.email === 'alice@example.invalid' && browserMe.data.banned === false, 'the user is signed in in the browser (password and TOTP done, cookie jar kept)')
  const silentDevice = await registerDevice('silent-check-new')
  const asks = []
  for (const [label, deviceId, extra] of [
    ['a freshly registered device', silentDevice, {}],
    ['an already enrolled device', devA, {}],
    ['prompt=none', silentDevice, { prompt: 'none' }],
    ['prompt=none on an enrolled device', devA, { prompt: 'none' }],
    ['max_age=86400', silentDevice, { max_age: '86400' }],
    ['prompt=none and max_age=86400', devA, { prompt: 'none', max_age: '86400' }],
    ['prompt=consent', silentDevice, { prompt: 'consent' }],
  ]) {
    const nav = await navigate(`/api/auth/oauth2/authorize?${authorizeQuery(deviceId, extra)}`, { jar: browserJar })
    asks.push(nav)
    check(nav.status === 302 && nav.location.includes('/login?') && !nav.location.startsWith('http://127.0.0.1') && !nav.location.includes('code='),
      `a browser navigation to the authorization endpoint with a signed-in session and ${label} leads to the login page, not to a code`, `${nav.status} ${nav.location.slice(0, 70)}`)
  }
  const adminNav = await navigate(`/api/auth/oauth2/authorize?${authorizeQuery(silentDevice)}`, { jar: adminJar })
  check(adminNav.status === 302 && adminNav.location.includes('/login?'), 'the same holds for the administrator\'s session', `${adminNav.status}`)

  // password alone gives no code; a session or a login from another flow does not satisfy this flow
  const passwordOnly = await login({ deviceId: silentDevice, email: 'alice@example.invalid', jar: browserJar, stopAfterPassword: true })
  check(passwordOnly.stage === 'password-only' && passwordOnly.step.data?.twoFactorRedirect === true && !passwordOnly.step.data?.url && !passwordOnly.step.text.includes('code='),
    'after the password alone (TOTP not yet entered) no authorization code is issued, even with a signed-in session in the browser', passwordOnly.step?.text?.slice(0, 80))
  const flowX = asks[0].location.split('?')[1]
  const otherTab = new Jar()
  const otherIp = freshIp()
  const otherLogin = await login({ deviceId: devA, email: 'alice@example.invalid', secret: alice.secret, jar: otherTab, ip: otherIp })
  check(otherLogin.stage === 'done', 'control: a complete login with password and TOTP in its own flow still yields a code and tokens', otherLogin.stage)
  const reuse = await http('POST', '/api/auth/two-factor/verify-totp', { jar: otherTab, ip: otherIp, json: { code: totp(alice.secret), oauth_query: flowX } })
  check(!reuse.data?.url && !reuse.text.includes('code='), 'a login completed in another tab does not satisfy a different pending authorization (its session is ignored)', `${reuse.status} ${reuse.text.slice(0, 80)}`)
  // the two-factor challenge belongs to the flow in which the password was entered
  const crossJar = new Jar()
  const crossIp = freshIp()
  const crossPassword = await login({ deviceId: devA, email: 'alice@example.invalid', jar: crossJar, ip: crossIp, stopAfterPassword: true })
  const cross = await http('POST', '/api/auth/two-factor/verify-totp', { jar: crossJar, ip: crossIp, json: { code: totp(alice.secret), oauth_query: flowX } })
  check(crossPassword.step?.data?.twoFactorRedirect === true && cross.status === 401 && !cross.text.includes('code=') && !cross.data?.url && cross.data?.code === 'INVALID_CODE',
    'a password entered in one authorization flow and a valid TOTP sent with the oauth_query of another flow give no code (401, the ordinary invalid-code answer)', `${cross.status} ${cross.text.slice(0, 80)}`)
  const noFlow = await http('POST', '/api/auth/two-factor/verify-totp', { jar: crossJar, ip: crossIp, json: { code: totp(alice.secret) } })
  check(noFlow.status === 401 && !noFlow.data?.url, 'a TOTP without any flow after a password entered in a flow is refused too', `${noFlow.status}`)
  const sessionOnlyJar = await signInDirect('alice@example.invalid', USER_PASSWORD, alice.secret) // a session and no pending password step
  const sessionOnly = await http('POST', '/api/auth/two-factor/verify-totp', { jar: sessionOnlyJar, json: { code: totp(alice.secret), oauth_query: flowX } })
  check(!sessionOnly.data?.url && !sessionOnly.text.includes('code='), 'the TOTP step cannot be completed with the browser session alone', `${sessionOnly.status} ${sessionOnly.text.slice(0, 80)}`)
  const continued = await http('POST', '/api/auth/oauth2/continue', { jar: browserJar, json: { postLogin: true, oauth_query: flowX } })
  check(!continued.data?.url?.startsWith('http://127.0.0.1') && !continued.text.includes('code='), 'the continue endpoint does not turn the browser session into a code', `${continued.status} ${continued.text.slice(0, 80)}`)
  const replayed = await http('POST', '/api/auth/sign-in/email', { jar: new Jar(), json: { email: 'alice@example.invalid', password: USER_PASSWORD, oauth_query: flowX } })
  check(replayed.data?.twoFactorRedirect === true && !replayed.data?.url, 'replaying an earlier pending authorization still needs TOTP after the password', replayed.text.slice(0, 80))

  const signedIn = await signInDirect('alice@example.invalid', USER_PASSWORD, alice.secret) // a browser session that really exists now
  const cookieNamesAtSignIn = [...signedIn.cookies.keys()]
  check([...signedIn.cookies.keys()].some((name) => name.includes('session_token')), 'control: the cookie jar used for the spelling checks holds a session cookie')
  // every spelling of the authorization endpoint, each with a signed-in browser session: a login page or an error, never a code
  const spellings = [
    ['a trailing slash', 'GET', '/api/auth/oauth2/authorize/'],
    ['a doubled slash', 'GET', '/api/auth/oauth2//authorize'],
    ['percent-encoded letters in the path', 'GET', '/api/auth/oauth2/%61uthorize'],
    ['an encoded slash', 'GET', '/api/auth/oauth2%2Fauthorize'],
    ['another letter case', 'GET', '/api/auth/oauth2/Authorize'],
        ['a dot segment', 'GET', '/api/auth/oauth2/./authorize'],
    ['HEAD', 'HEAD', '/api/auth/oauth2/authorize'],
    ['PUT', 'PUT', '/api/auth/oauth2/authorize'],
  ]
  const noCode = (res) => { const where = String(res.location ?? res.data?.url ?? ''); return !where.startsWith('http://127.0.0.1') && !/[?&]code=/.test(where) && !/callback\?code=/.test(res.text) }
  for (const [label, method, path] of spellings) {
    const res = await http(method, `${path}?${authorizeQuery(devA, { prompt: 'none' })}`, { jar: signedIn })
    check(noCode(res) && (res.status >= 400 || String(res.location ?? res.data?.url ?? '').includes('/login?')), `the authorization endpoint spelled with ${label} and a signed-in session gives the login page or an error, never a code`, `${res.status} ${String(res.location ?? '').slice(0, 60)}`)
  }
  for (const [label, form] of [
    ['no prompt', {}], ['prompt=none', { prompt: 'none' }], ['max_age=86400', { max_age: '86400' }], ['prompt=none and max_age=86400', { prompt: 'none', max_age: '86400' }],
  ]) {
    const res = await http('POST', '/api/auth/oauth2/authorize', { jar: signedIn, form: Object.fromEntries(authorizeQuery(devA, form)) })
    const where = String(res.location ?? res.data?.url ?? '')
    check(noCode(res) && where.includes('/login?'), `a POST with a form body (${label}) to the authorization endpoint and a signed-in session leads to the login page, not a code`, `${res.status} ${where.slice(0, 60)}`)
  }
  const postQuery = await http('POST', `/api/auth/oauth2/authorize?${authorizeQuery(devA, { prompt: 'none' })}`, { jar: signedIn, form: {} })
  check(noCode(postQuery), 'a POST that carries the parameters in its query string gets no code either', `${postQuery.status}`)
  const formReplay = await http('POST', '/api/auth/oauth2/authorize', { jar: signedIn, form: { oauth_query: flowX } })
  check(noCode(formReplay), 'a form-encoded oauth_query sent to the authorization endpoint with a signed-in session gives no code', `${formReplay.status} ${formReplay.text.slice(0, 60)}`)
  const formSignIn = await http('POST', '/api/auth/sign-in/email', { jar: signedIn, form: { email: 'alice@example.invalid', password: USER_PASSWORD, oauth_query: flowX } })
  check(noCode(formSignIn), 'a form-encoded sign-in carrying oauth_query gives no code', `${formSignIn.status} ${formSignIn.text.slice(0, 60)}`)
  const sessionOnlyJar2 = await signInDirect('alice@example.invalid', USER_PASSWORD, alice.secret)
  const queryString = await http('POST', `/api/auth/two-factor/verify-totp?oauth_query=${encodeURIComponent(flowX)}`, { jar: sessionOnlyJar2, json: { code: totp(alice.secret) } })
  check(noCode(queryString), 'an oauth_query in the query string of a POST is ignored by the library (no code)', `${queryString.status} ${queryString.text.slice(0, 60)}`)
  const headerCookie = await http('POST', '/api/auth/two-factor/verify-totp', { jar: sessionOnlyJar2, headers: { 'x-oauth-query': flowX }, json: { code: totp(alice.secret) } })
  check(noCode(headerCookie), 'an oauth_query sent in a header is ignored by the library (no code)', `${headerCookie.status}`)
  const consent = await http('POST', '/api/auth/oauth2/consent', { jar: signedIn, json: { accept: true, oauth_query: flowX } })
  check(consent.status === 404 && noCode(consent), 'the consent endpoint is not served (no way to accept an authorization with a session alone)', String(consent.status))
  // the cookie rules rest on the library's cookie names: fail loudly if they change
  const libConstants = readFileSync(new URL('../node_modules/better-auth/dist/plugins/two-factor/constant.mjs', import.meta.url), 'utf8')
  const libCookies = readFileSync(new URL('../node_modules/better-auth/dist/cookies/index.mjs', import.meta.url), 'utf8')
  check(cookieNamesAtSignIn.some((name) => name.includes('session_token')) && libConstants.includes('trust_device') && libCookies.includes('session_token') && libCookies.includes('session_data'),
    'the cookie names the guard strips (session_token, session_data, trust_device) are the library\'s own: ' + cookieNamesAtSignIn.join(', '))

  const trustJar = new Jar()
  const trustIp = freshIp()
  await http('POST', '/api/auth/sign-in/email', { jar: trustJar, ip: trustIp, json: { email: 'alice@example.invalid', password: USER_PASSWORD } })
  const trustStep = await http('POST', '/api/auth/two-factor/verify-totp', { jar: trustJar, ip: trustIp, json: { code: totp(alice.secret), trustDevice: true } })
  check(trustStep.status === 200 && ![...trustJar.cookies.keys()].some((name) => name.includes('trust_device')), 'a request for a "trusted device" is not honoured: no cookie that could skip the TOTP step is set', [...trustJar.cookies.keys()].join(','))

  // a complete login still works while the browser holds a session, and the login page names the device
  const knownPage = await navigate(asks[1].location.slice(asks[1].location.indexOf('/login')))
  check(knownPage.status === 200 && knownPage.text.includes('alice-laptop-1') && knownPage.text.includes('UTC'), 'the login page response names the device that asks (name and registration time)', `${knownPage.status}`)
  const newPage = await navigate(asks[0].location.slice(asks[0].location.indexOf('/login')))
  check(newPage.status === 200 && newPage.text.includes('silent-check-new'), 'the login page names a newly registered device too')
  const withSession = await login({ deviceId: silentDevice, email: 'alice@example.invalid', secret: alice.secret, jar: browserJar })
  check(withSession.stage === 'done' && withSession.status === 200 && !!withSession.tokens?.refresh_token, 'with a session in the browser, a new password and TOTP in the flow still complete the login and enrol the device', `${withSession.stage}`)
  const afterBrowser = await http('GET', '/api/me', { jar: browserJar })
  const adminAfter = await http('GET', '/api/admin/users', { jar: adminJar })
  const adminPage = await navigate('/admin', { jar: adminJar })
  check(afterBrowser.status === 200 && adminAfter.status === 200 && adminPage.status === 200, 'the browser session keeps working for the administration pages and routes', `${afterBrowser.status},${adminAfter.status},${adminPage.status}`)
  // ---- the pages a person opens ----
  // The views read the API in the browser after the page is shown, so the response to a navigation is the frame of
  // the page: the document language, a title and the main landmark, and no data.
  const PAGES = [
    '/', '/admin', '/incidents', '/incidents/report', '/incidents/no-device/no-incident', '/audit', '/audit/chains', '/audit/no-device/1',
    '/issues', '/issues/no-device/no-database/no-issue', '/knowledge', '/knowledge/registry', '/knowledge/downloads', '/knowledge/no-system',
    '/knowledge/documents/system%3Ano-system', '/knowledge/documents/system%3Ano-system/versions/1', '/flags',
    '/admin/users', `/admin/users/${alice.id}`, '/admin/devices', '/admin/settings',
  ]
  const frame = (page) => page.status === 200 && /<html[^>]* lang="(en|pl)"/.test(page.text) && /<title>[^<]+<\/title>/.test(page.text) && /<main[^>]* id="main"/.test(page.text)
  const pages = await Promise.all(PAGES.map((path) => navigate(path, { jar: adminJar })))
  check(pages.every(frame), `each of the ${PAGES.length} page routes answers a browser navigation with 200, the document language, a title and the main landmark`, PAGES.filter((_, index) => !frame(pages[index])).join(' '))
  check(pages.every((page) => !page.text.includes('alice@example.invalid') && !page.text.includes(ADMIN_EMAIL)),
    'no response to a page navigation carries account data, also with an administrator session: the views read the API after the page is shown')
  const lostPage = await navigate('/no-such-page', { jar: adminJar })
  check(lostPage.status === 404 && lostPage.text.includes('data-error-page="missing"') && /<html[^>]* lang="(en|pl)"/.test(lostPage.text) && !/<title>[^<]*Nuxt/.test(lostPage.text),
    'an address that is no page answers 404 with the server\'s own "page does not exist" page', `${lostPage.status}`)
  // ---- the interface language: the browser's Accept-Language, the user's stored choice, the cookie of that choice ----
  const docLang = (page) => /<html[^>]* lang="(en|pl)"/.exec(page.text)?.[1]
  const withHeader = async (language, jar) => docLang(await navigate('/login', { language, jar }))
  check((await withHeader('pl-PL,pl;q=0.9,en;q=0.8')) === 'pl', 'without a stored choice a page follows Accept-Language: Polish first gives Polish')
  check((await withHeader('en-US,pl;q=0.9')) === 'en', 'without a stored choice English first gives English, although Polish is accepted too')
  check((await withHeader('en;q=0.5,pl;q=0.9')) === 'pl', 'the q-values of Accept-Language decide the order')
  check((await withHeader(undefined)) === 'en', 'without an Accept-Language header a page is English')
  const unsigned = await http('PUT', '/api/me/language', { json: { language: 'pl' } })
  check(unsigned.status === 401, 'setting the language needs a signed-in user', `${unsigned.status}`)
  const invalidLanguage = await http('PUT', '/api/me/language', { jar: adminJar, json: { language: 'fr' } })
  const missingLanguage = await http('PUT', '/api/me/language', { jar: adminJar, json: {} })
  check(invalidLanguage.status === 400 && missingLanguage.status === 400, 'the language endpoint rejects a value other than pl, en or auto', `${invalidLanguage.status},${missingLanguage.status}`)
  const crossOrigin = await http('PUT', '/api/me/language', { jar: adminJar, json: { language: 'pl' }, headers: { origin: 'http://evil.invalid' } })
  check(crossOrigin.status === 403, 'the language endpoint refuses a request from another origin', `${crossOrigin.status}`)
  const chooseEn = await http('PUT', '/api/me/language', { jar: adminJar, json: { language: 'en' }, headers: { 'accept-language': 'pl' } })
  check(chooseEn.status === 200 && chooseEn.data?.language === 'en' && chooseEn.data?.locale === 'en' && adminJar.cookies.get('partnerit_lang') === 'en',
    'storing "en" answers with the effective language and writes the cookie', JSON.stringify(chooseEn.data))
  check((await withHeader('pl-PL', adminJar)) === 'en' && docLang(await navigate('/admin', { language: 'pl-PL', jar: adminJar })) === 'en',
    'a stored choice overrides a Polish Accept-Language on the sign-in page and on an administration page')
  const onlySession = new Jar()
  for (const [k, v] of adminJar.cookies) if (k !== 'partnerit_lang') onlySession.cookies.set(k, v)
  check((await withHeader('pl-PL', onlySession)) === 'en', 'a browser that has the session but not the cookie still gets the stored choice')
  const cookieOnly = new Jar()
  cookieOnly.cookies.set('partnerit_lang', 'en')
  check((await withHeader('pl-PL', cookieOnly)) === 'en', 'the sign-in page of a signed-out browser follows the cookie of an earlier choice')
  const choosePl = await http('PUT', '/api/me/language', { jar: adminJar, json: { language: 'pl' }, headers: { 'accept-language': 'en' } })
  check(choosePl.status === 200 && (await withHeader('en-US', adminJar)) === 'pl', 'a stored "pl" overrides an English Accept-Language')
  const stored = sql(`select language from user_preference where user_id = (select id from "user" where email = '${ADMIN_EMAIL}')`)
  check(stored === 'pl', 'the choice is stored on the server, in the user_preference table', stored)
  const getBack = await http('GET', '/api/me/language', { jar: adminJar })
  check(getBack.status === 200 && getBack.data?.language === 'pl' && getBack.data?.locale === 'pl', 'GET /api/me/language returns the stored choice and the effective language', JSON.stringify(getBack.data))
  const chooseAuto = await http('PUT', '/api/me/language', { jar: adminJar, json: { language: 'auto' }, headers: { 'accept-language': 'pl-PL' } })
  check(chooseAuto.status === 200 && chooseAuto.data?.language === 'auto' && chooseAuto.data?.locale === 'pl' && !adminJar.cookies.has('partnerit_lang'),
    '"auto" answers with the browser\'s language and removes the cookie', JSON.stringify(chooseAuto.data))
  check((await withHeader('en-US', adminJar)) === 'en' && (await withHeader('pl', adminJar)) === 'pl', 'with "auto" a signed-in user follows the header again')
  const staleCookie = new Jar()
  for (const [k, v] of adminJar.cookies) staleCookie.cookies.set(k, v)
  staleCookie.cookies.set('partnerit_lang', 'en')
  check((await withHeader('pl', staleCookie)) === 'pl', 'a signed-in user on "auto" ignores an older cookie')
  // The sign-in and setup forms: a password field is a password field with the right autocomplete value, the code
  // field takes a one-time code, and every form posts, so that a form sent without scripts never puts what was typed
  // into the address.
  const input = (html, id) => html.match(new RegExp(`<input[^>]* id="${id}"[^>]*>`))?.[0] ?? ''
  const signInPage = await navigate('/login')
  const invitedPage = await navigate('/setup?token=not-a-token&email=nobody%40example.invalid')
  const enrolPage = await navigate('/setup')
  check(signInPage.status === 200 && /type="email"/.test(input(signInPage.text, 'login-email')) && /autocomplete="username"/.test(input(signInPage.text, 'login-email'))
    && /type="password"/.test(input(signInPage.text, 'login-password')) && /autocomplete="current-password"/.test(input(signInPage.text, 'login-password'))
    && signInPage.text.includes('<label for="login-email"') && signInPage.text.includes('<label for="login-password"'),
    'the sign-in page has a labelled e-mail field (autocomplete "username") and a labelled password field (type "password", autocomplete "current-password")')
  check(invitedPage.status === 200 && ['setup-new', 'setup-repeat'].every((id) => /type="password"/.test(input(invitedPage.text, id)) && /autocomplete="new-password"/.test(input(invitedPage.text, id)))
    && /type="password"/.test(input(enrolPage.text, 'setup-password')) && /autocomplete="current-password"/.test(input(enrolPage.text, 'setup-password')),
    'the setup page asks for a new password in password fields with autocomplete "new-password", and for the current one with "current-password"')
  const forms = [signInPage, invitedPage, enrolPage].flatMap((page) => page.text.match(/<form[^>]*>/g) ?? [])
  check(forms.length >= 3 && forms.every((form) => /method="post"/.test(form)), 'every form of the sign-in and setup pages posts: what is typed never becomes part of an address', forms.join(' ').slice(0, 160))
  check([signInPage, invitedPage].every((page) => /<meta[^>]* name="referrer"[^>]* content="same-origin"/.test(page.text)),
    'the sign-in and invitation pages tell the browser not to send their address, which carries one-time values, to another site')

  const renewal = await refresh(silentDevice, withSession.tokens.refresh_token)
  check(renewal.status === 200 && !tryVerify(renewal.data.access_token, jwks, { issuer, audience: RES }).error, 'refresh-token renewal still works without a browser or any cookie', String(renewal.status))

  // ---- redirect URIs, resource ----
  const badUris = ['https://evil.example/callback', 'http://localhost/callback', 'http://192.168.1.5:8080/callback', 'myapp://callback', 'http://127.0.0.1@evil.example/cb']
  const badResults = await Promise.all(badUris.map((uri) => http('POST', '/api/auth/device/register', { json: { name: 'bad', redirect_uris: [uri] } })))
  check(badResults.every((r) => r.status === 400), 'registration with a redirect URI that is not a loopback address is rejected (400)', badResults.map((r) => r.status).join(','))
  const okUris = await http('POST', '/api/auth/device/register', { json: { name: 'v6', redirect_uris: ['http://[::1]:5000/callback', 'http://127.0.0.1:5000/callback'] } })
  check(okUris.status === 200 && okUris.data?.device_id, 'http://127.0.0.1:<port>/... and http://[::1]:<port>/... are accepted as redirect URIs')
  const devR = await registerDevice('redirect-check')
  const foreign = await login({ deviceId: devR, email: 'alice@example.invalid', secret: alice.secret, redirectUri: 'https://evil.example/callback' })
  check(foreign.stage === 'authorize' && !String(foreign.authorize?.location ?? '').includes('/login?'), 'an authorization request with a foreign redirect URI is refused before any login', `${foreign.authorize?.status}`)
  const noResourceAuthorize = await login({ deviceId: devR, email: 'alice@example.invalid', secret: alice.secret, authorizeResource: null })
  check(noResourceAuthorize.stage === 'authorize' && noResourceAuthorize.authorize.status >= 400, 'an authorization request without resource is refused', String(noResourceAuthorize.authorize?.status))
  const noResourceToken = await login({ deviceId: devR, email: 'alice@example.invalid', secret: alice.secret, tokenResource: null })
  check(noResourceToken.stage === 'done' && noResourceToken.status >= 400 && !noResourceToken.tokens?.access_token, 'a token request without resource yields no ticket (the server requires the resource parameter)', String(noResourceToken.status))

  // ---- ticket lifetime ----
  const markJar = await signInDirect('mark@example.invalid', USER_PASSWORD, mark.secret)
  const opieJar = await signInDirect('opie@example.invalid', USER_PASSWORD, opie.secret)
  const opieSetting = await http('PUT', '/api/admin/settings/ticket-lifetime', { jar: opieJar, json: { seconds: 3600 } })
  check(opieSetting.status === 403, 'an operator cannot change the ticket lifetime (403)', String(opieSetting.status))
  const opieUsers = await http('GET', '/api/admin/users', { jar: opieJar })
  const opieDevices = await http('GET', '/api/admin/devices', { jar: opieJar })
  check(opieUsers.status === 403 && opieDevices.status === 403, 'an operator gets 403 on the administration routes', `${opieUsers.status},${opieDevices.status}`)
  const markDevices = await http('GET', '/api/admin/devices', { jar: markJar })
  const markUsers = await http('GET', '/api/admin/users', { jar: markJar })
  check(markDevices.status === 200 && Array.isArray(markDevices.data?.items) && markUsers.status === 403, 'a manager can list devices (200) but not users (403)', `${markDevices.status},${markUsers.status}`)
  const setShort = await http('PUT', '/api/admin/settings/ticket-lifetime', { jar: markJar, json: { seconds: 60 } })
  check(setShort.status === 200, 'a manager can change the ticket lifetime', String(setShort.status))
  const badTtl = await http('PUT', '/api/admin/settings/ticket-lifetime', { jar: markJar, json: { seconds: 5 } })
  check(badTtl.status === 400, 'a ticket lifetime outside the allowed range is refused (400)', String(badTtl.status))
  check(badTtl.data?.v === 1 && badTtl.data.error === 'out_of_range' && badTtl.data.param === 'seconds' && badTtl.data.details?.min === 60 && badTtl.data.details.max === 2592000, 'the refused lifetime is out_of_range with the parameter name and the bounds in separate fields', JSON.stringify(badTtl.data))
  const devE = await registerDevice('alice-laptop-expiring')
  const loginE = await login({ deviceId: devE, email: 'alice@example.invalid', secret: alice.secret })
  const claimsE = decodeJwt(loginE.tokens.access_token).payload
  const loginEAt = Date.now()
  check(claimsE.exp - claimsE.iat === 60, 'the ticket lifetime setting changed exp of newly issued tokens (60 s)', String(claimsE.exp - claimsE.iat))
  const setLong = await http('PUT', '/api/admin/settings/ticket-lifetime', { jar: markJar, json: { seconds: 7200 } })
  const devL = await registerDevice('alice-laptop-long')
  const loginL = await login({ deviceId: devL, email: 'alice@example.invalid', secret: alice.secret })
  const claimsL = decodeJwt(loginL.tokens.access_token).payload
  check(setLong.status === 200 && claimsL.exp - claimsL.iat === 7200, 'a later change applies to tokens issued afterwards (7200 s); the earlier token keeps 60 s', String(claimsL.exp - claimsL.iat))
  await adminCall('PUT', '/api/admin/settings/ticket-lifetime', { seconds: 86400 })
  const devD = await registerDevice('alice-laptop-default')
  const loginD = await login({ deviceId: devD, email: 'alice@example.invalid', secret: alice.secret })
  const claimsD = decodeJwt(loginD.tokens.access_token).payload
  check(claimsD.exp - claimsD.iat === 86400, 'the default ticket lifetime is 24 hours after the setting is restored', String(claimsD.exp - claimsD.iat))

  // ---- device revocation ----
  const devF = await registerDevice('alice-laptop-F')
  const devG = await registerDevice('alice-laptop-G')
  const loginF = await login({ deviceId: devF, email: 'alice@example.invalid', secret: alice.secret })
  const loginG = await login({ deviceId: devG, email: 'alice@example.invalid', secret: alice.secret })
  const noSession = await http('POST', `/api/admin/devices/${devF}/revoke`, { json: {} })
  check(noSession.status === 401 || noSession.status === 403, 'revoking a device without an administrator session is refused', String(noSession.status))
  const revokeF = await http('POST', `/api/admin/devices/${devF}/revoke`, { jar: markJar, json: {} })
  check(revokeF.status === 200, 'a manager can revoke a device', String(revokeF.status))
  const refreshF = await refresh(devF, loginF.tokens.refresh_token)
  check(rejected(refreshF), 'after the device is revoked, refresh from that device is rejected', `${refreshF.status} ${refreshF.data?.error}`)
  const comeBack = await login({ deviceId: devF, email: 'alice@example.invalid', secret: alice.secret })
  check(comeBack.stage !== 'done', 'a revoked device cannot log in again under the same identifier', comeBack.stage)
  const again = await http('POST', '/api/auth/device/register', { json: { name: 'alice-laptop-F', device_id: devF, client_id: devF } })
  check(again.status === 200 && again.data?.device_id && again.data.device_id !== devF, 'registering again produces a new device identifier, never the revoked one')
  const refreshG = await refresh(devG, loginG.tokens.refresh_token)
  check(refreshG.status === 200 && !tryVerify(refreshG.data.access_token, jwks, { issuer, audience: RES }).error, "revoking one device does not affect the user's other device")
  const listRevoked = await adminCall('GET', '/api/admin/devices?limit=200')
  check(!!listRevoked.data.items.find((d) => d.id === devF)?.revokedAt, 'the revoked device stays in the list marked as revoked')
  const revokedF = listRevoked.data.items.find((d) => d.id === devF)
  check(revokedF?.revokedBy === mark.id && revokedF?.revokedByName === 'mark', 'the device list says who revoked a device (id and name)', JSON.stringify(revokedF))

  // ---- user revocation, ban ----
  const devH = await registerDevice('carol-laptop')
  const loginH = await login({ deviceId: devH, email: 'carol@example.invalid', secret: carol.secret })
  const revokeSessions = await adminCall('POST', `/api/admin/users/${carol.id}/revoke-sessions`, {})
  const refreshH = await refresh(devH, loginH.tokens.refresh_token)
  check(revokeSessions.status === 200 && rejected(refreshH), 'after the administrator revokes the user\'s sessions, refresh is rejected', `${refreshH.status} ${refreshH.data?.error}`)
  const devI = await registerDevice('bob-laptop')
  const loginI = await login({ deviceId: devI, email: 'bob@example.invalid', secret: bob.secret })
  const refreshI = await refresh(devI, loginI.tokens.refresh_token)
  const banned = await adminCall('POST', `/api/admin/users/${bob.id}/ban`, { reason: 'e2e' })
  const refreshBanned = await refresh(devI, refreshI.data.refresh_token)
  check(banned.status === 200 && rejected(refreshBanned), "a banned user's refresh is rejected", `${refreshBanned.status} ${refreshBanned.data?.error}`)
  const bannedLogin = await login({ deviceId: devI, email: 'bob@example.invalid', secret: bob.secret })
  check(bannedLogin.stage !== 'done', 'a banned user cannot log in', bannedLogin.stage)
  // The administration lists are paged, filtered and sorted by the database; one account has its own endpoint; a ban reason reads back.
  const banInfo = await adminCall('GET', `/api/admin/users/${bob.id}`)
  check(banInfo.status === 200 && banInfo.data?.v === 1 && banInfo.data.id === bob.id && banInfo.data.banned === true && banInfo.data.banReason === 'e2e' && banInfo.data.roles?.join() === 'operator',
    'the single-user endpoint gives the account, and the ban reason the administrator typed reads back', JSON.stringify(banInfo.data))
  const noUser = await adminCall('GET', '/api/admin/users/no-such-user')
  check(noUser.status === 404 && noUser.data?.v === 1 && noUser.data.error === 'not_found' && typeof noUser.data.message === 'string', 'an unknown user is a 404 in the shaped error', JSON.stringify(noUser.data))
  const pageOne = await adminCall('GET', '/api/admin/users?limit=2&sort=email&order=asc')
  const pageTwo = await adminCall('GET', '/api/admin/users?limit=2&sort=email&order=asc&page=2')
  const emails = (r) => r.data.items.map((u) => u.email)
  check(pageOne.data?.items?.length === 2 && pageOne.data.total > 2 && pageOne.data.page === 1 && pageTwo.data?.page === 2 && pageTwo.data.items.length > 0 &&
    emails(pageOne)[0] < emails(pageOne)[1] && emails(pageOne)[1] < emails(pageTwo)[0], 'the user list is paged by the server with a total, in the order asked', `${emails(pageOne)} | ${emails(pageTwo)}`)
  const bannedOnly = await adminCall('GET', '/api/admin/users?state=banned')
  const pendingOnly = await adminCall('GET', '/api/admin/users?state=pending')
  check(bannedOnly.data?.items?.length >= 1 && bannedOnly.data.items.every((u) => u.banned) && bannedOnly.data.items.some((u) => u.id === bob.id) &&
    pendingOnly.data?.items?.some((u) => u.email === 'dave@example.invalid') && pendingOnly.data.items.every((u) => !u.banned && !u.twoFactorEnabled), 'the user list filters by state (banned, pending)')
  const adminsOnly = await adminCall('GET', '/api/admin/users?role=admin')
  const byText = await adminCall('GET', '/api/admin/users?q=BOB@EXAMPLE')
  check(adminsOnly.data?.items?.length >= 1 && adminsOnly.data.items.every((u) => u.roles.includes('admin')) && byText.data?.total === 1 && byText.data.items[0].id === bob.id, 'the user list filters by role and by part of the name or address, any case')
  const badFilter = await adminCall('GET', '/api/admin/users?role=root')
  check(badFilter.status === 400 && badFilter.data?.error === 'invalid_choice' && badFilter.data.param === 'role', 'an unknown role in the filter is a 400 invalid_choice in the shaped error, with the parameter name', JSON.stringify(badFilter.data))
  const bobDevices = await adminCall('GET', `/api/admin/devices?user=${bob.id}`)
  check(bobDevices.data?.items?.length >= 1 && bobDevices.data.items.every((d) => d.userId === bob.id) && bobDevices.data.items.some((d) => d.id === devI) && bobDevices.data.total === bobDevices.data.items.length, 'the device list filters by owner')
  const revokedOnly = await adminCall('GET', '/api/admin/devices?state=revoked&sort=name&order=asc&limit=200')
  const activeOnly = await adminCall('GET', '/api/admin/devices?state=active&limit=200')
  check(revokedOnly.data?.items?.length >= 1 && revokedOnly.data.items.every((d) => d.revokedAt) && activeOnly.data?.items?.length >= 1 && activeOnly.data.items.every((d) => !d.revokedAt), 'the device list filters by state (revoked, active)')
  const deviceText = await adminCall('GET', '/api/admin/devices?q=BOB-LAPTOP')
  check(deviceText.data?.items?.length === 1 && deviceText.data.items[0].id === devI, 'the device list filters by part of the device name, any case')
  // ---- devices: optional host and account labels at registration ----
  const noLabels = await listAfter.data.items.find((d) => d.id === devA)
  check(noLabels?.host === null && noLabels.account === null && !('kind' in noLabels), 'a device registered without the optional fields has no host and no account', JSON.stringify(noLabels))
  const regCore = await http('POST', '/api/auth/device/register', { json: { name: 'jump01 (ops)', host: ' jump01.example.invalid ', account: 'ops' }, ip: freshIp() })
  check(regCore.status === 200 && regCore.data?.device_id && Object.keys(regCore.data).sort().join() === 'device_id,redirect_uris', 'registration with host and account answers with device_id and redirect_uris', JSON.stringify(regCore.data))
  const pendingCore = await adminCall('GET', '/api/admin/devices?limit=200')
  check(!pendingCore.data.items.some((d) => d.id === regCore.data.device_id), 'a device that has not logged in yet is not in the device list')
  const loginCore = await login({ deviceId: regCore.data.device_id, email: 'alice@example.invalid', secret: alice.secret })
  check(loginCore.stage === 'done' && !!loginCore.tokens?.access_token, 'a registered device logs in', loginCore.stage)
  const coreList = await adminCall('GET', '/api/admin/devices?limit=200')
  const coreEntry = coreList.data.items.find((d) => d.id === regCore.data.device_id)
  check(coreEntry?.host === 'jump01.example.invalid' && coreEntry.account === 'ops' && !('kind' in coreEntry), 'the device list shows the host and account of a device (trimmed)', JSON.stringify(coreEntry))
  const byHost = await adminCall('GET', '/api/admin/devices?q=JUMP01.EXAMPLE')
  check(byHost.data?.items?.length === 1 && byHost.data.items[0].id === regCore.data.device_id, 'the device list finds a device by part of its host, any case')
  const byAccount = await adminCall('GET', '/api/admin/devices?q=OPS')
  check(byAccount.data?.items?.some((d) => d.id === regCore.data.device_id), 'the device list finds a device by part of its account, any case')
  const badRegs = [
    ['a host with a control character', { host: 'jump\nhost' }, 400],
    ['a host that is too long', { host: 'h'.repeat(300) }, 400],
    ['an account with markup', { account: '<script>x</script>' }, 400],
    ['an account that looks like a password', { account: 'ops password=hunter2' }, 400],
    ['a host that is a private key header', { host: '-----BEGIN OPENSSH PRIVATE KEY-----' }, 400],
    ['a blank host', { host: '   ' }, 400],
  ]
  const badResults2 = await Promise.all(badRegs.map(([, fields]) => http('POST', '/api/auth/device/register', { json: { name: 'bad-label', ...fields }, ip: freshIp() })))
  badRegs.forEach(([what, , status], i) => check(badResults2[i].status === status && !badResults2[i].data?.device_id, `registration with ${what} is refused (${status})`, `${badResults2[i].status} ${JSON.stringify(badResults2[i].data).slice(0, 120)}`))
  check(badResults2[2].data?.error === 'invalid_device_label' && !JSON.stringify(badResults2[3].data).includes('hunter2'), 'a refused label is named by field and rule and never echoed back', JSON.stringify(badResults2[3].data))
  const deleteSelf = await adminCall('DELETE', `/api/admin/users/${(await http('GET', '/api/me', { jar: adminJar })).data.id}`)
  check(deleteSelf.status === 400, 'an administrator cannot delete their own account (400)', String(deleteSelf.status))
  check(deleteSelf.data?.error === 'cannot_delete_self' && deleteSelf.data.v === 1, 'deleting oneself is the code cannot_delete_self', JSON.stringify(deleteSelf.data))
  const myId = (await http('GET', '/api/me', { jar: adminJar })).data.id
  const banSelf = await adminCall('POST', `/api/admin/users/${myId}/ban`, {})
  const dropAdmin = await adminCall('PUT', `/api/admin/users/${myId}/roles`, { roles: ['operator'] })
  check(banSelf.status === 400 && banSelf.data?.error === 'cannot_ban_self' && dropAdmin.status === 400 && dropAdmin.data?.error === 'cannot_drop_own_admin', 'banning oneself is cannot_ban_self, dropping one\'s own admin role is cannot_drop_own_admin', `${JSON.stringify(banSelf.data)} ${JSON.stringify(dropAdmin.data)}`)
  const taken = await adminCall('POST', '/api/admin/users', { email: 'alice@example.invalid', name: 'again', roles: ['operator'] })
  check(taken.status === 400 && taken.data?.v === 1 && taken.data.error === 'email_taken' && typeof taken.data.message === 'string' && Object.keys(taken.data).sort().join() === 'error,message,v', 'creating a user with an e-mail that exists is 400 email_taken in the error shape (the better-auth refusal reaches the page with its code)', JSON.stringify(taken.data))
  const badEmail = await adminCall('POST', '/api/admin/users', { email: 'not-an-address', roles: ['operator'] })
  check(badEmail.status === 400 && badEmail.data?.error === 'invalid_email' && badEmail.data.param === 'email', 'an address that is not one is invalid_email with the parameter name', JSON.stringify(badEmail.data))
  const unknownUser = await adminCall('POST', '/api/admin/users/no-such-user/ban', {})
  check(unknownUser.status >= 400 && unknownUser.status < 500 && unknownUser.data?.v === 1 && /^[a-z][a-z_]+$/.test(unknownUser.data?.error ?? '') && unknownUser.data.error !== 'invalid_request', 'a better-auth refusal of an unknown user keeps its own code in lower case, not a bare Server Error', JSON.stringify(unknownUser.data))
  const devDel = await registerDevice('rita-laptop-del')
  const delUser = await createUser('erin@example.invalid', ['operator'])
  const loginDel = await login({ deviceId: devDel, email: 'erin@example.invalid', secret: delUser.secret })
  const delRes = await adminCall('DELETE', `/api/admin/users/${delUser.id}`)
  const refreshDel = await refresh(devDel, loginDel.tokens.refresh_token)
  check(delRes.status === 200 && rejected(refreshDel), 'a deleted user\'s refresh is rejected', `${delRes.status},${refreshDel.status}`)
  const delList = await adminCall('GET', '/api/admin/devices?limit=200')
  const delEntry = delList.data?.items?.find?.((d) => d.id === devDel)
  check(!!delEntry && delEntry.userId === delUser.id && delEntry.userName === null && delEntry.userEmail === null && !!delEntry.revokedAt && delEntry.revokedBy === 'system:user-deleted' && delEntry.revokedByName === null, 'the device of a deleted user stays in the list, revoked by the system, with the user absent (stored user id, no name or e-mail)', JSON.stringify(delEntry))
  const delRevoke = await adminCall('POST', `/api/admin/devices/${devDel}/revoke`, {})
  const delAfter = (await adminCall('GET', '/api/admin/devices?limit=200')).data?.items?.find?.((d) => d.id === devDel)
  check(delRevoke.status === 200 && delAfter?.revokedAt === delEntry?.revokedAt, 'the device of a deleted user can still be addressed by the revoke endpoint (200, the revocation time is kept)', `${delRevoke.status}`)
  const delLogin = await login({ deviceId: devDel, email: 'erin@example.invalid', secret: delUser.secret })
  check(delLogin.stage !== 'done', 'the device of a deleted user cannot log in again', delLogin.stage)

  // ---- role change at the next refresh ----
  const devJ = await registerDevice('rolf-laptop')
  const loginJ = await login({ deviceId: devJ, email: 'rolf@example.invalid', secret: rolf.secret })
  check(JSON.stringify(decodeJwt(loginJ.tokens.access_token).payload.roles) === JSON.stringify(['operator']), 'before the role change the token carries roles = [operator]')
  const setRoles = await adminCall('PUT', `/api/admin/users/${rolf.id}/roles`, { roles: ['manager', 'operator'] })
  const refreshJ = await refresh(devJ, loginJ.tokens.refresh_token)
  check(setRoles.status === 200 && JSON.stringify(decodeJwt(refreshJ.data.access_token).payload.roles) === JSON.stringify(['manager', 'operator']),
    'a role change is visible in the token after the next refresh', JSON.stringify(decodeJwt(refreshJ.data?.access_token ?? 'e30.e30.x').payload.roles))
  check(JSON.stringify(decodeJwt(loginJ.tokens.access_token).payload.roles) === JSON.stringify(['operator']), 'the token issued before the role change keeps its roles until it expires')
  const badRole = await adminCall('PUT', `/api/admin/users/${rolf.id}/roles`, { roles: ['root'] })
  check(badRole.status === 400 && badRole.data?.error === 'invalid_roles' && badRole.data.param === 'roles', 'an unknown role is refused: 400 invalid_roles with the parameter name', JSON.stringify(badRole.data))

  // ---- abandoned registrations ----
  const abandoned = await registerDevice('abandoned')
  const stillListed = (await adminCall('GET', '/api/admin/devices?limit=200')).data.items.some((d) => d.id === abandoned)
  check(!stillListed && sql(`select count(*) from device where client_id='${abandoned}' and user_id is null`) === '1', 'an abandoned registration does not show up as a device (it waits as a pending record)')
  sql(`update device set created_at = now() - interval '2 hours' where client_id='${abandoned}'`)
  await registerDevice('trigger-clean-up')
  check(sql(`select (select count(*) from device where client_id='${abandoned}') + (select count(*) from oauth_client where client_id='${abandoned}')`) === '0', 'an abandoned registration older than the limit is removed together with its OAuth client at the next registration')

  // ---- rate limiting (the server runs without NODE_ENV) ----
  const loginIp = '10.99.0.1'
  const passwordStatuses = []
  for (let i = 0; i < 8; i++) passwordStatuses.push((await http('POST', '/api/auth/sign-in/email', { ip: loginIp, json: { email: 'alice@example.invalid', password: 'wrong-fake-password-1' } })).status)
  check(passwordStatuses.includes(429) && passwordStatuses.indexOf(429) <= 4, 'wrong passwords are refused by the rate limiter from the 4th attempt (production build, NODE_ENV not set)', passwordStatuses.join(','))
  const totpIp = '10.99.0.2'
  const ritaJar = new Jar()
  await http('POST', '/api/auth/sign-in/email', { jar: ritaJar, ip: totpIp, json: { email: 'rita@example.invalid', password: USER_PASSWORD } })
  const totpStatuses = []
  for (let i = 0; i < 8; i++) totpStatuses.push((await http('POST', '/api/auth/two-factor/verify-totp', { jar: ritaJar, ip: totpIp, json: { code: '000000' } })).status)
  check(totpStatuses.includes(429) && totpStatuses.indexOf(429) <= 4, 'wrong TOTP codes are refused by the rate limiter from the 4th attempt (production build, NODE_ENV not set)', totpStatuses.join(','))
  const registerIp = '10.99.0.3'
  const registerStatuses = []
  for (let i = 0; i < 13; i++) registerStatuses.push((await http('POST', '/api/auth/device/register', { ip: registerIp, json: { name: 'flood' } })).status)
  check(registerStatuses.includes(429), 'device registration is rate limited per client address', registerStatuses.join(','))
  const spoof = await http('POST', '/api/auth/sign-in/email', { ip: loginIp, headers: { 'x-partnerit-client-ip': '203.0.113.9' }, json: { email: 'alice@example.invalid', password: 'wrong-fake-password-1' } })
  check(spoof.status === 429, 'a client-supplied value in the internal address header does not reset its rate limit', String(spoof.status))

  // ---- the short-lived ticket from earlier expires for real and still refreshes ----
  const waitMs = loginEAt + 61_000 - Date.now()
  if (waitMs > 0) await sleep(waitMs)
  check(tryVerify(loginE.tokens.access_token, jwks, { issuer, audience: RES }).error === 'TOKEN EXPIRED', 'expired token (lifetime 60 s) fails verification')
  const refreshE = await refresh(devE, loginE.tokens.refresh_token)
  check(refreshE.status === 200 && !tryVerify(refreshE.data.access_token, jwks, { issuer, audience: RES }).error, 'refresh after the access token expired works')

  // ---- user-wide revocation of the last remaining devices, then the admin guard without a session ----
  const revokeAll = await adminCall('POST', `/api/admin/users/${alice.id}/revoke-sessions`, {})
  const afterAll = await refresh(devE, refreshE.data.refresh_token)
  check(revokeAll.status === 200 && rejected(afterAll), 'after the user is revoked, refresh is rejected on every device', `${afterAll.status} ${afterAll.data?.error}`)
  const anon = await http('POST', `/api/admin/users/${alice.id}/revoke-sessions`, { json: {} })
  check(anon.status === 401 || anon.status === 403, 'revocation without an administrator session: refused', String(anon.status))
}

main()
  .catch((error) => { fail(`the test run stopped with an exception: ${error.stack ?? error}`) })
  .finally(() => {
    console.log('---')
    console.log(fails === 0 ? 'E2E: all assertions passed' : `E2E: ${fails} assertion(s) failed`)
    process.exit(fails === 0 ? 0 : 1)
  })
