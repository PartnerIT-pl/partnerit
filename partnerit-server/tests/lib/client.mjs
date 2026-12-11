// Shared HTTP helpers of the synchronisation tests: cookie jars, the administrator's session, user creation, and the
// desktop application's login (the browser steps done by hand). Test code only; the credentials are visibly fake.
import { createHash, randomBytes } from 'node:crypto'
import { USER_PASSWORD } from './fake.mjs'
import { totp } from './totp.mjs'

export const RES = 'urn:partnerit:api'

export class Jar {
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

export function makeClient(base) {
  let ipCounter = Math.floor(Math.random() * 60000)
  const freshIp = () => `10.50.${Math.floor(ipCounter / 250) % 250}.${(ipCounter++ % 250) + 1}`

  async function http(method, path, { jar, json, form, headers = {}, ip = freshIp(), body: rawBody } = {}) {
    const h = { 'x-forwarded-for': ip, origin: base, ...headers }
    let body = rawBody
    if (json !== undefined) { h['content-type'] = 'application/json'; body = JSON.stringify(json) }
    else if (form) { h['content-type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(form).toString() }
    if (jar) h.cookie = jar.header()
    const res = await fetch(base + path, { method, headers: h, body, redirect: 'manual' })
    if (jar) jar.absorb(res)
    const text = await res.text()
    let data
    try { data = JSON.parse(text) } catch { data = undefined }
    return { status: res.status, data, text, headers: res.headers, location: res.headers.get('location') }
  }

  async function signIn(email, password, secret) {
    const jar = new Jar()
    const ip = freshIp()
    const first = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password } })
    if (first.data?.twoFactorRedirect) await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret) } })
    return jar
  }

  /** Creates a user as the administrator and completes the first login (password, TOTP). Returns {id, secret}. */
  async function createUser(admin, email, roles) {
    const created = await http('POST', '/api/admin/users', { jar: admin, ip: '10.0.0.1', json: { email, name: email.split('@')[0], roles } })
    const token = new URL(created.data.invitation.url).searchParams.get('token')
    const jar = new Jar()
    const ip = freshIp()
    await http('POST', '/api/auth/reset-password', { jar, ip, json: { token, newPassword: USER_PASSWORD } })
    await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD } })
    const enable = await http('POST', '/api/auth/two-factor/enable', { jar, ip, json: { password: USER_PASSWORD } })
    const secret = new URL(enable.data.totpURI).searchParams.get('secret')
    await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret) } })
    await http('POST', '/api/auth/sign-out', { jar, ip, json: {} })
    return { id: created.data.user.id, secret, email }
  }

  const registerDevice = async (name) => (await http('POST', '/api/auth/device/register', { json: { name } })).data?.device_id

  /** One interactive login of the application: authorization request (with the window's public key when given), password, TOTP, redirect, code exchange. */
  async function login({ deviceId, email, secret, windowKey }) {
    const verifier = randomBytes(32).toString('base64url')
    const state = randomBytes(8).toString('hex')
    const redirect = `http://127.0.0.1:${40000 + Math.floor(Math.random() * 20000)}/callback`
    const query = new URLSearchParams({
      response_type: 'code', client_id: deviceId, redirect_uri: redirect, scope: 'openid offline_access', state,
      code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', resource: RES,
      ...(windowKey ? { window_key: windowKey } : {}),
    })
    const jar = new Jar()
    const ip = freshIp()
    const authorize = await http('GET', `/api/auth/oauth2/authorize?${query}`, { jar, ip })
    const where = authorize.location ?? (authorize.data?.redirect === true ? String(authorize.data.url ?? '') : '')
    if (!where.includes('/login?')) throw new Error(`authorize failed: ${authorize.status}`)
    const oauthQuery = where.split('?')[1]
    let step = await http('POST', '/api/auth/sign-in/email', { jar, ip, json: { email, password: USER_PASSWORD, oauth_query: oauthQuery } })
    if (step.data?.twoFactorRedirect) step = await http('POST', '/api/auth/two-factor/verify-totp', { jar, ip, json: { code: totp(secret), oauth_query: oauthQuery } })
    const url = step.data?.url
    if (!url || !url.startsWith(redirect)) throw new Error(`login did not redirect: ${step.status}`)
    const code = new URL(url).searchParams.get('code')
    const exchange = await http('POST', '/api/auth/oauth2/token', { ip, form: { grant_type: 'authorization_code', code, redirect_uri: redirect, code_verifier: verifier, client_id: deviceId, resource: RES } })
    if (!exchange.data?.access_token) throw new Error(`token exchange failed: ${exchange.status}`)
    return exchange.data
  }

  return { http, signIn, createUser, registerDevice, login, freshIp }
}
