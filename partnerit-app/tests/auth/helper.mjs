// Test helper for tests/e2e-auth.sh: the parts of the end-to-end test that are not the application. It plays the
// browser (the HTTP steps of `login` in partnerit-server/tests/e2e.mjs, with the fake account and its TOTP secret), the
// window's login view (`login-view`: the same steps for an authorization URL a core answered, the redirect caught)
// and the administrator (create users, set the ticket lifetime, list and revoke devices, revoke sessions).
// Usage: node helper.mjs <command> [arguments]; the answer is one line of JSON on stdout.
// Environment: E2E_BASE_URL, E2E_ADMIN_TOTP_FILE, E2E_WORK (a directory for the TOTP secrets of the test users).
import { spawn } from 'node:child_process'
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
  // E2E_BROWSER_REVOKE_SECOND names a counter file: at the second login it counts, the administrator revokes the application's device
  // (the client_id of the URL) before the redirect reaches the application, so its token exchange is refused (window case
  // login-refused). The first login must have finished before: the server revokes only a device that has logged in once.
  const counter = process.env.E2E_BROWSER_REVOKE_SECOND
  if (counter) {
    const calls = (existsSync(counter) ? Number(readFileSync(counter, 'utf8')) : 0) + 1
    writeFileSync(counter, String(calls))
    if (calls === 2) {
      const client = new URL(authorizeUrl).searchParams.get('client_id')
      const revoked = await http('POST', `/api/admin/devices/${client}/revoke`, { jar: await adminJar(), ip: '10.0.0.1', json: {} })
      if (revoked.status !== 200) return { ok: false, stage: 'revoke', status: revoked.status }
    }
  }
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

/**
 * The real thing: what a person does with the authorization URL, in headless Chromium with a fresh profile (as the web
 * engine runs it), driven over the DevTools protocol: the server's login page renders, the two steps are completed with
 * the fake account and its TOTP code, and the browser lands on the application's loopback return page. Waits are for
 * state (an element, an address), each with a limit. Prints what was seen; never the code, the password or the TOTP
 * secret.
 */
async function chromium(authorizeUrl, email) {
  appendFileSync(`${WORK}/browser.log`, `${new Date().toISOString()} ${email} chromium\n`)
  const profile = `${WORK}/chromium-profile-${process.pid}`
  const redirect = new URL(new URL(authorizeUrl).searchParams.get('redirect_uri'))
  const child = spawn(process.env.E2E_CHROMIUM || 'chromium', ['--headless=new', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--lang=en-US', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-gpu', '--disable-background-networking', 'about:blank'], { stdio: 'ignore' })
  const exited = new Promise((resolve) => child.once('exit', resolve))
  let socket
  let where = async () => ''
  try {
    const until = async (probe, what, limit = 30000) => {
      const end = Date.now() + limit
      for (;;) {
        try { const value = await probe(); if (value) return value } catch {}
        if (Date.now() > end) throw new Error(`timed out waiting for ${what}`)
        await new Promise((r) => setTimeout(r, 100))
      }
    }
    const port = await until(() => { const [p] = readFileSync(`${profile}/DevToolsActivePort`, 'utf8').split('\n'); return Number(p) || 0 }, 'the browser to start')
    const target = await until(async () => (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page'), 'a page target')
    socket = new WebSocket(target.webSocketDebuggerUrl)
    await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = () => reject(new Error('the DevTools socket failed')) })
    let id = 0
    const pending = new Map()
    let exceptions = 0
    socket.onmessage = (message) => {
      const data = JSON.parse(message.data)
      if (data.id && pending.has(data.id)) { pending.get(data.id)(data); pending.delete(data.id) }
      else if (data.method === 'Runtime.exceptionThrown') exceptions += 1
    }
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const n = ++id
      pending.set(n, (answer) => (answer.error ? reject(new Error(`${method}: ${answer.error.message}`)) : resolve(answer.result)))
      socket.send(JSON.stringify({ id: n, method, params }))
    })
    const evaluate = async (expression) => {
      const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })
      return result.exceptionDetails ? undefined : result.result.value
    }
    // What the page shows when a wait runs out: its path and the first words of its text (an error notice, for example).
    where = () => evaluate(`location.pathname + ' | step: ' + (document.querySelector('[data-step]')?.textContent ?? '-') + ' | error: ' + (document.querySelector('[data-error]')?.textContent ?? '-') + ' | email field: ' + (document.querySelector('#login-email')?.value.length ?? '-') + ' chars'`)
    await send('Page.enable')
    await send('Runtime.enable')
    await send('Network.enable')
    // The words asserted by the test are the English ones whatever the workstation's language is; a headless page also
    // has no focus unless it is emulated.
    await send('Network.setExtraHTTPHeaders', { headers: { 'Accept-Language': 'en-US,en;q=0.9' } })
    await send('Emulation.setFocusEmulationEnabled', { enabled: true })
    await send('Page.navigate', { url: authorizeUrl })
    const seen = {}
    await until(() => evaluate(`Boolean(document.querySelector('[data-form="password"]'))`), 'the password form of the login page')
    // Before the page has hydrated, a submit is the plain form post that the markup falls back to, and the typed text is lost.
    await until(() => evaluate(`window.useNuxtApp?.().isHydrating === false`), 'the login page to hydrate')
    seen.login = await evaluate(`({ title: document.title, heading: document.querySelector('h1')?.textContent ?? '', device_notice: Boolean(document.querySelector('[data-device-notice]')), step: document.querySelector('[data-step]')?.textContent ?? '', lang: document.documentElement.lang })`)
    const type = async (selector, text) => {
      await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`)
      await send('Input.insertText', { text })
      const length = await evaluate(`document.querySelector(${JSON.stringify(selector)}).value.length`)
      if (length !== text.length) throw new Error(`the field ${selector} holds ${length} characters after typing ${text.length}`)
    }
    await type('#login-email', email)
    await type('#login-password', USER_PASSWORD)
    await evaluate(`document.querySelector('[data-form="password"] button[type="submit"]').click()`)
    await until(() => evaluate(`Boolean(document.querySelector('[data-form="code"]'))`), 'the code form')
    seen.code_step = await evaluate(`document.querySelector('[data-step]')?.textContent ?? ''`)
    await type('#login-code', totp(readFileSync(secretFile(email), 'utf8').trim()))
    await evaluate(`document.querySelector('[data-form="code"] button[type="submit"]').click()`)
    await until(() => evaluate(`location.origin === ${JSON.stringify(redirect.origin)} && location.pathname === ${JSON.stringify(redirect.pathname)} && document.readyState === 'complete'`), 'the return page of the application')
    seen.return = await evaluate(`({ path: location.pathname, title: document.title, heading: document.querySelector('h1')?.textContent ?? '', text: document.body.innerText, lang: document.documentElement.lang })`)
    seen.exceptions = exceptions
    return { ok: true, stage: 'return page', seen }
  } catch (error) {
    return { ok: false, stage: 'chromium', error: String(error.message ?? error), page: await where().catch(() => '') }
  } finally {
    try { socket?.close() } catch {}
    child.kill('SIGTERM')
    await Promise.race([exited, new Promise((r) => setTimeout(r, 5000))])
    if (child.exitCode === null) child.kill('SIGKILL')
    for (let i = 0; i < 20; i++) { try { rmSync(profile, { recursive: true, force: true }); break } catch { await new Promise((r) => setTimeout(r, 100)) } }
  }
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
  case 'chromium': result = await chromium(args[0], args[1]); break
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
