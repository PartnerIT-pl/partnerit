// PartnerIT's page in the person's browser (src-tauri/src/entra_page.html, job-jlix) in a headless Chromium of its own: a small
// server fills it as the window process does and plays its states; another one plays Microsoft's page. Nothing leaves this computer.
//   node scripts/entra-page.mjs [--shots <folder>]
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const at = process.argv.indexOf('--shots')
const shots = at > 0 ? process.argv[at + 1] : null
const CHROMIUM = process.env.CHROMIUM ?? ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'].find(existsSync)
if (!CHROMIUM) throw new Error('no Chromium found; set CHROMIUM')
const html = readFileSync(new URL('../../src-tauri/src/entra_page.html', import.meta.url), 'utf8')
const texts = Object.fromEntries(['en', 'pl'].map((l) => [l, JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).rdp.entra.browserPage]))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const listen = (handler) => new Promise((r) => { const s = createServer(handler).listen(0, '127.0.0.1', () => r(s)) })

// ---- Microsoft's page, and the window process. `apart`: Microsoft cuts its page off from the one that opened it.
let apart = false
const referrers = []
const hints = []
/** What a page in Microsoft's tab managed to load in place of PartnerIT's. */
const taken = []
const microsoft = await listen((req, res) => {
  if (req.url.startsWith('/taken')) taken.push(req.url)
  if (req.url.startsWith('/authorize')) {
    referrers.push(req.headers.referer ?? '')
    hints.push(new URL(req.url, authorize).searchParams.get('login_hint'))
  }
  res.writeHead(200, { 'content-type': 'text/html', ...(apart ? { 'cross-origin-opener-policy': 'same-origin' } : {}) })
  // It tries to send the page that opened it elsewhere, as a hostile page in that tab would.
  res.end(`<title>fake Microsoft</title>waiting<script>for (const to of [() => opener, () => opener.parent, () => opener.top]) try { to().location = '/taken' } catch {}</script>`)
})
// Another site than PartnerIT's page, as the real one is.
const authorize = `http://login.localhost:${microsoft.address().port}/authorize?client_id=fake&state=fake`
let state = 'waiting'
let lang = 'en'
let computer = 'srv01'
const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;')
const server = await listen((req, res) => {
  if (req.url === '/fake/state') {
    if (state === 'silent') return req.socket.destroy()
    res.writeHead(200, { 'content-type': 'application/json' })
    return res.end(JSON.stringify({ state }))
  }
  if (req.url !== '/fake/') return res.writeHead(404).end()
  const words = { lang, nonce: 'fake', computer: escape(computer), authorize: escape(authorize), texts: JSON.stringify(texts[lang]).replace(/</g, '\\u003c') }
  res.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src 'none'; style-src 'nonce-fake'; script-src 'nonce-fake'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  })
  res.end(html.replace(/\{\{(\w+)\}\}/g, (_, w) => words[w]))
})
const address = `http://127.0.0.1:${server.address().port}/fake/`

// ---- Chromium
const profile = mkdtempSync(join(tmpdir(), 'partnerit-entra-page-'))
const chrome = spawn(CHROMIUM, ['--headless=new', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-sync', '--disable-background-networking', '--disable-component-update', '--disable-gpu', '--host-resolver-rules=MAP login.localhost 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', 'about:blank'], { stdio: 'ignore' })
process.on('exit', () => {
  chrome.kill('SIGKILL')
  try { rmSync(profile, { recursive: true, force: true, maxRetries: 5 }) } catch {}
})
let ws = null
for (let i = 0; i < 200 && !ws; i++) {
  const f = join(profile, 'DevToolsActivePort')
  const [port, path] = existsSync(f) ? readFileSync(f, 'utf8').trim().split('\n') : []
  if (path) ws = new WebSocket(`ws://127.0.0.1:${port}${path}`)
  else await sleep(50)
}
if (!ws) throw new Error('Chromium did not open its DevTools port')
await new Promise((r, j) => ((ws.onopen = r), (ws.onerror = j)))
let next = 1
const pending = new Map()
const refused = []
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data)
  if (msg.method === 'Log.entryAdded' && msg.params.entry.source === 'security') refused.push(msg.params.entry.text)
  if (msg.method === 'Runtime.exceptionThrown') refused.push(msg.params.exceptionDetails.text)
  const p = pending.get(msg.id)
  if (!p) return
  pending.delete(msg.id)
  if (msg.error) p.j(new Error(msg.error.message))
  else p.r(msg.result)
}
const send = (method, params = {}, sessionId) => new Promise((r, j) => (pending.set(next, { r, j }), ws.send(JSON.stringify({ id: next++, method, params, sessionId }))))
const tabs = async () => (await send('Target.getTargets')).targetInfos.filter((t) => t.type === 'page' && t.url.startsWith(authorize.split('?')[0])).length

let failed = 0
const ok = (yes, what, seen = '') => {
  if (!yes) failed++
  console.log(`${yes ? 'PASS' : 'FAIL'}: ${what}${yes ? '' : ` (${seen})`}`)
}
let target = null
let on = null
const evaluate = async (expression) => (await on('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result.value
const now = () => evaluate(`document.querySelector('main').dataset.state`)
async function until(want, ms = 9000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) if ((await now()) === want) return true
  return false
}
async function open({ width = 1000, height = 700, scale = 1, dark = false } = {}) {
  for (const t of (await send('Target.getTargets')).targetInfos) if (t.type === 'page' && t.targetId !== target && t.url !== 'about:blank') await send('Target.closeTarget', { targetId: t.targetId })
  const old = target
  target = (await send('Target.createTarget', { url: 'about:blank' })).targetId
  if (old) await send('Target.closeTarget', { targetId: old })
  const { sessionId } = await send('Target.attachToTarget', { targetId: target, flatten: true })
  on = (method, params = {}) => send(method, params, sessionId)
  await on('Page.enable')
  await on('Runtime.enable')
  await on('Log.enable')
  await on('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
  await on('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] })
  // The size of text in the browser's settings: the page is in rem, so it follows the root's size.
  if (scale !== 1) await on('Page.setFontSizes', { fontSizes: { standard: 16 * scale } })
  await on('Page.navigate', { url: address + '#login_hint=tester%40example.test' })
  for (let i = 0; i < 100 && !(await evaluate(`document.querySelector('main')?.dataset.state && document.readyState === 'complete' && document.querySelector('#title').textContent !== ''`)); i++) await sleep(50)
}
const enter = async () => {
  await send('Target.activateTarget', { targetId: target })
  for (let i = 0; i < 40 && !(await evaluate(`document.hasFocus() && document.activeElement.id === 'open'`)); i++) await sleep(50)
  for (const type of ['keyDown', 'keyUp']) await on('Input.dispatchKeyEvent', { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, ...(type === 'keyDown' ? { text: '\r' } : {}) })
  await sleep(400)
}
const link = () => evaluate(`(() => { const a = document.querySelector('#open'); return a.checkVisibility() ? a.textContent : '' })()`)

// ---- what it does
await open()
ok((await now()) === 'ready' && (await evaluate(`document.querySelector('dd').textContent`)) === 'srv01' && (await tabs()) === 0, 'it names the computer, and opens nothing by itself')
ok((await evaluate(`document.activeElement.id`)) === 'open' && (await link()) === texts.en.open, 'the keyboard is on the button', await link())
await enter()
ok((await now()) === 'waiting' && (await tabs()) === 1 && (await link()) === texts.en.again, "Enter opens Microsoft's page in another tab, and the page says where to go on", `${await now()}, ${await tabs()} tabs`)
await send('Target.activateTarget', { targetId: target })
await enter()
await sleep(200)
ok((await tabs()) === 1, 'opened again, there is still one', `${await tabs()} tabs`)
state = 'done'
ok(await until('done'), 'the sign-in is back: the page says so', await now())
await sleep(300)
ok((await tabs()) === 0, "and closes Microsoft's page", `${await tabs()} tabs`)
ok((await link()) === '' && (await evaluate(`document.querySelector('[role=status]').textContent`)).includes(texts.en.doneText) && (await evaluate('document.title')).startsWith(texts.en.doneTitle), 'nothing is left to press, and the title of the tab says it too')
state = 'silent'
await sleep(4500)
ok((await now()) === 'done', 'PartnerIT closed after that changes nothing', await now())

state = 'waiting'
apart = true
await open()
await enter()
state = 'done'
ok((await until('done')) && (await tabs()) === 1 && /still open/.test(await evaluate(`document.querySelector('#text').textContent`)), `Microsoft's page cut off from this one (${await tabs()} left): the text holds`)
apart = false

state = 'waiting'
await open()
state = 'ended'
ok(await until('ended'), 'stopped in PartnerIT: it has ended', await now())
state = 'waiting'
await open()
await enter()
state = 'silent'
await sleep(1200)
ok((await now()) === 'waiting', 'one missing answer is not the end', await now())
ok(await until('ended'), 'three are', await now())
ok(referrers.length >= 3 && referrers.every((r) => r === ''), "Microsoft does not get this page's address", referrers.join())

ok(hints.length >= 3 && hints.every((h) => h === 'tester@example.test'), 'and gets the account, which PartnerIT gave to the browser only', hints.join())
ok(!taken.length, "a page in Microsoft's tab cannot send this one to another address", taken.join())

computer = 'SRV-<b>"&'
state = 'waiting'
await open()
ok((await evaluate(`document.querySelector('dd').textContent`)) === computer, 'a name is shown as text')
computer = `${'A'.repeat(31)}-${'b'.repeat(31)}`
for (const l of ['en', 'pl'])
  for (const s of ['ready', 'waiting', 'done', 'ended']) {
    lang = l
    state = s === 'ready' ? 'waiting' : s
    await open({ width: 400, height: 600, scale: 2 })
    if (s === 'waiting') await enter()
    await until(s)
    const wide = await evaluate(`(document.documentElement.scrollWidth <= document.documentElement.clientWidth) + ' ' + getComputedStyle(document.querySelector('main')).fontSize`)
    ok((await evaluate('scrollY')) === 0, `and its heading is in view, ${s} (${l})`)
    ok(wide === 'true 32px', `400 px wide at 200 % text, ${s} (${l}): nothing goes over the edge`, wide)
  }
ok(!refused.length, 'the strict CSP refuses nothing of it, and no script fails', refused.join('; '))

if (shots) {
  mkdirSync(shots, { recursive: true })
  computer = 'srv01'
  for (const l of ['en', 'pl'])
    for (const [name, view] of [['light', {}], ['dark', { dark: true }], ['small-200', { width: 800, height: 600, scale: 2, dark: l === 'en' }]])
      for (const s of ['ready', 'waiting', 'done', 'ended']) {
        lang = l
        state = s === 'ready' ? 'waiting' : s
        await open(view)
        if (s === 'waiting') await enter()
        await until(s)
        await send('Target.activateTarget', { targetId: target })
        await sleep(100)
        writeFileSync(join(shots, `entra-page-${s}-${l}-${name}.png`), Buffer.from((await on('Page.captureScreenshot', { format: 'png' })).data, 'base64'))
      }
}
console.log(failed ? `${failed} FAILED` : 'the page of the Entra sign-in OK')
process.exit(failed ? 1 : 0)
