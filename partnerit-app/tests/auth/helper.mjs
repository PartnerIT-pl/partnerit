// Test helper for tests/e2e-auth.sh: the parts of the end-to-end test that are not the application. It plays the
// browser (the HTTP steps of `login` in partnerit-server/tests/e2e.mjs, with the fake account and its TOTP secret), the
// window's login view (`login-view`: the same steps for an authorization URL a core answered, the redirect caught)
// and the administrator (create users, set the ticket lifetime, list and revoke devices, revoke sessions).
// Usage: node helper.mjs <command> [arguments]; the answer is one line of JSON on stdout.
// Environment: E2E_BASE_URL, E2E_ADMIN_TOTP_FILE, E2E_WORK (a directory for the TOTP secrets of the test users).
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD } from '../../../partnerit-server/tests/lib/fake.mjs'
import { totp } from '../../../partnerit-server/tests/lib/totp.mjs'

const B = process.env.E2E_BASE_URL
const WORK = process.env.E2E_WORK
const RES = 'urn:partnerit:api'
let ipCounter = Math.floor(Math.random() * 60000)
const freshIp = () => `10.40.${Math.floor(ipCounter / 250) % 250}.${(ipCounter++ % 250) + 1}`

class Jar {
  cookies = new Map()
  header() { return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ') }
  absorb(res) {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';')
      const index = pair.indexOf('=')
      const name = pair.slice(0, index).trim()
      const value = pair.slice(index + 1).trim()
      if (value === '' || attrs.some((a) => /^\s*max-age=0/i.test(a))) this.cookies.delete(name)
      else this.cookies.set(name, value)
    }
  }
}

async function http(method, path, { jar, json, form, ip = freshIp() } = {}) {
  const headers = { 'x-forwarded-for': ip, origin: B }
  let body
  if (json !== undefined) { headers['content-type'] = 'application/json'; body = JSON.stringify(json) }
  else if (form) { headers['content-type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(form).toString() }
  if (jar) headers.cookie = jar.header()
  const res = await fetch(B + path, { method, headers, body, redirect: 'manual' })
  if (jar) jar.absorb(res)
  const text = await res.text()
  let data
  try { data = JSON.parse(text) } catch { data = undefined }
  return { status: res.status, data, text, location: res.headers.get('location') }
}

async function signIn(email, password, secret) {
  const jar = new Jar()
  const ip = freshIp()
  const first = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password } })
  if (first.data?.twoFactorRedirect) await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret) } })
  return jar
}

async function adminJar() {
  return signIn(ADMIN_EMAIL, ADMIN_PASSWORD, readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim())
}

const secretFile = (email) => `${WORK}/${email}.totp`
const idFile = (email) => `${WORK}/${email}.id`

async function ensureUser(email, roles) {
  if (existsSync(secretFile(email))) return { id: readFileSync(idFile(email), 'utf8').trim(), created: false }
  const admin = await adminJar()
  const created = await http('POST', '/api/admin/users', { jar: admin, ip: '10.0.0.1', json: { email, name: email.split('@')[0], roles } })
  if (created.status !== 200) throw new Error(`user creation failed: ${created.status}`)
  const token = new URL(created.data.invitation.url).searchParams.get('token')
  const jar = new Jar()
  const ip = freshIp()
  await http('POST', '/api/auth/reset-password', { jar, ip, json: { token, newPassword: USER_PASSWORD } })
  await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD } })
  const enable = await http('POST', '/api/auth/two-factor/enable', { jar, ip, json: { password: USER_PASSWORD } })
  const secret = new URL(enable.data.totpURI).searchParams.get('secret')
  await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret) } })
  await http('POST', '/api/auth/sign-out', { jar, ip, json: {} })
  writeFileSync(secretFile(email), secret + '\n', { mode: 0o600 })
  writeFileSync(idFile(email), created.data.user.id + '\n')
  return { id: created.data.user.id, created: true }
}

/** What a browser does with the authorization URL the application opened, then the redirect to the loopback address. */
async function browser(authorizeUrl, email) {
  appendFileSync(`${WORK}/browser.log`, `${new Date().toISOString()} ${email}\n`)
  const jar = new Jar()
  const ip = freshIp()
  const redirect = new URL(authorizeUrl).searchParams.get('redirect_uri')
  const authorize = await http('GET', authorizeUrl.slice(B.length), { jar, ip })
  const loginLocation = authorize.location ?? (authorize.data?.redirect === true ? String(authorize.data.url ?? '') : '')
  if (!loginLocation.includes('/login?')) return { ok: false, stage: 'authorize', status: authorize.status }
  const oauthQuery = loginLocation.split('?')[1]
  let step = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD, oauth_query: oauthQuery } })
  if (step.data?.twoFactorRedirect) {
    const code = totp(readFileSync(secretFile(email), 'utf8').trim())
    step = await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code, oauth_query: oauthQuery } })
  }
  const url = step.data?.url
  if (!url || !url.startsWith(redirect)) return { ok: false, stage: 'redirect', status: step.status }
  const callback = await fetch(url, { redirect: 'manual' })
  return { ok: callback.status === 200, stage: 'callback', status: callback.status }
}

/**
 * What the window's login view does with the authorization URL a core answered (`auth.begin`): the server's two steps,
 * then the redirect to the loopback address, which the view catches instead of loading. The redirect (it holds the
 * authorization code) is written to `outFile` (mode 0600) for the caller to pass to `auth.complete`; it is never
 * printed.
 */
async function loginView(authorizeUrl, email, outFile) {
  appendFileSync(`${WORK}/browser.log`, `${new Date().toISOString()} ${email} login-view\n`)
  const jar = new Jar()
  const ip = freshIp()
  const redirect = new URL(authorizeUrl).searchParams.get('redirect_uri')
  const authorize = await http('GET', authorizeUrl.slice(B.length), { jar, ip })
  const loginLocation = authorize.location ?? (authorize.data?.redirect === true ? String(authorize.data.url ?? '') : '')
  if (!loginLocation.includes('/login?')) return { ok: false, stage: 'authorize', status: authorize.status }
  const oauthQuery = loginLocation.split('?')[1]
  let step = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD, oauth_query: oauthQuery } })
  if (step.data?.twoFactorRedirect) {
    const code = totp(readFileSync(secretFile(email), 'utf8').trim())
    step = await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code, oauth_query: oauthQuery } })
  }
  const url = step.data?.url
  if (!url || !url.startsWith(redirect)) return { ok: false, stage: 'redirect', status: step.status }
  writeFileSync(outFile, url, { mode: 0o600 })
  return { ok: true, stage: 'redirect caught' }
}

const [command, ...args] = process.argv.slice(2)
mkdirSync(WORK, { recursive: true })
let result
switch (command) {
  case 'ensure-user': result = await ensureUser(args[0], args[1].split(',')); break
  case 'ttl': { const res = await http('PUT', '/api/admin/settings/ticket-lifetime', { jar: await adminJar(), ip: '10.0.0.1', json: { seconds: Number(args[0]) } }); result = { status: res.status }; break }
  case 'devices': { const res = await http('GET', '/api/admin/devices', { jar: await adminJar(), ip: '10.0.0.1' }); result = Array.isArray(res.data) ? res.data : res.data?.items; break } // paged since job-dqn.10: {v, items, ...}
  case 'revoke-device': { const res = await http('POST', `/api/admin/devices/${args[0]}/revoke`, { jar: await adminJar(), ip: '10.0.0.1', json: {} }); result = { status: res.status }; break }
  case 'revoke-sessions': { const res = await http('POST', `/api/admin/users/${args[0]}/revoke-sessions`, { jar: await adminJar(), ip: '10.0.0.1', json: {} }); result = { status: res.status }; break }
  case 'browser': result = await browser(args[0], args[1]); break
  case 'login-view': result = await loginView(args[0], args[1], args[2]); break
  case 'refresh': {
    // args: device id, a file that holds a refresh token (the token never appears on a command line or in the output)
    const token = readFileSync(args[1], 'utf8').trim()
    const res = await http('POST', '/api/auth/oauth2/token', { form: { grant_type: 'refresh_token', refresh_token: token, client_id: args[0], resource: RES } })
    result = { status: res.status, error: res.data?.error ?? null, has_access_token: Boolean(res.data?.access_token) }
    break
  }
  default: console.error(`unknown command ${command}`); process.exit(2)
}
console.log(JSON.stringify(result))
