// Screenshots of the server's pages, for looking at a design change before it is accepted.
//
// The script drives a headless Chromium over the DevTools protocol (no dependency): a fresh profile in a temporary
// directory that is removed afterwards, name resolution limited to 127.0.0.1, and one browser context per shot. It
// needs the preview (`npm run preview:pages`) to be running: the accounts and the data come from its state file.
// The accounts are signed in over HTTP and their cookies are given to the browser, so the sign-in form is driven only
// by the shots that show it.
//
//   node scripts/screenshots.mjs                         every shot of the manifest in every variant
//   node scripts/screenshots.mjs --only incidents        shots whose name contains the text (repeatable: a,b)
//   node scripts/screenshots.mjs --variants light,dark   only these variants
//   node scripts/screenshots.mjs --variants hd --all-variants   the chosen variants also for shots that do not list them
//   node scripts/screenshots.mjs --keyboard              also walk each view with Tab and record the focus order
//   node scripts/screenshots.mjs --strict                exit 1 when a page check found a problem
//
// Variants: light and dark at 1280x800, hd and hd-pl-dark (1920x1080 at a system scale of 135 %: 1422 CSS px wide), small and small-pl-dark (390x844), narrow (800x600), wide (1440x900), scale (default font size 32 px: text at 200 %), forced
// (forced colours), pl (the Polish server), pl-dark (the Polish server, dark; only shots that ask for it), print (print media at A4 width; only shots that ask for it).
//
// Output, under tmp/shots/ (ignored by git): <variant>/<name>.png, sheet-<variant>-<n>.png (contact sheets),
// checks.txt (what the page checks found in each shot), keyboard.txt (the focus order of each view).
// Run it through scripts/run-limited.sh of the repository, like everything that starts a browser.
import { spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Jar, makeClient } from '../tests/lib/client.mjs'
import { totp } from '../tests/lib/totp.mjs'
import { shots as manifest } from './screenshots-manifest.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const OUT = join(ROOT, 'tmp', 'shots')
const STATE_FILE = process.env.PREVIEW_STATE_FILE ?? join(ROOT, 'tmp', 'preview', 'state.json')
const CHROMIUM = process.env.CHROMIUM ?? '/usr/sbin/chromium'

const VARIANTS = {
  light: { width: 1280, height: 800, scheme: 'light' },
  dark: { width: 1280, height: 800, scheme: 'dark' },
  small: { width: 390, height: 844, scheme: 'light' },
  narrow: { width: 800, height: 600, scheme: 'light' },
  wide: { width: 1440, height: 900, scheme: 'light' },
  scale: { width: 1280, height: 800, scheme: 'light', fontSize: 32 },
  forced: { width: 1280, height: 800, scheme: 'dark', forced: true },
  pl: { width: 1280, height: 800, scheme: 'light', polish: true },
  'pl-dark': { width: 1280, height: 800, scheme: 'dark', polish: true },
  // A window of 1920x1080 with the system's scale at 135 %: the tables are just wide enough to be tables.
  hd: { width: 1422, height: 800, scheme: 'light', density: 1.35 },
  'hd-pl-dark': { width: 1422, height: 800, scheme: 'dark', density: 1.35, polish: true },
  'small-pl-dark': { width: 390, height: 844, scheme: 'dark', polish: true },
  print: { width: 794, height: 1123, scheme: 'light', media: 'print' },
}
const DEFAULT_VARIANTS = ['light', 'dark', 'small', 'scale', 'forced', 'pl']

const args = process.argv.slice(2)
const option = (name) => {
  const index = args.indexOf(name)
  return index === -1 ? null : (args[index + 1] ?? '')
}
const only = (option('--only') ?? '').split(',').filter(Boolean)
const chosen = (option('--variants') ?? '').split(',').filter(Boolean)
const keyboard = args.includes('--keyboard')
const strict = args.includes('--strict')

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// ---- the DevTools protocol over one WebSocket ----
class Cdp {
  constructor(ws) {
    this.ws = ws
    this.next = 0
    this.waiting = new Map()
    this.listeners = new Set()
    ws.addEventListener('message', (event) => {
      const message = JSON.parse(event.data)
      if (message.id) {
        const waiting = this.waiting.get(message.id)
        this.waiting.delete(message.id)
        if (message.error) waiting.reject(new Error(`${waiting.method}: ${message.error.message}`))
        else waiting.resolve(message.result)
      } else for (const listener of this.listeners) listener(message)
    })
  }

  send(method, params = {}, sessionId) {
    const id = ++this.next
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject, method })
      this.ws.send(JSON.stringify({ id, method, params, sessionId }))
    })
  }

  on(listener) {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }
}

async function launch(extra = []) {
  const profile = mkdtempSync(join(tmpdir(), 'partnerit-shots-'))
  const child = spawn(
    CHROMIUM,
    [
      '--headless=new',
      '--remote-debugging-port=0',
      `--user-data-dir=${profile}`,
      // Only this machine: every other name fails to resolve, and the browser's own background traffic is off.
      '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-default-apps',
      '--disable-sync',
      '--disable-domain-reliability',
      '--no-pings',
      '--disable-features=OptimizationHints,MediaRouter,Translate,InterestFeedContentSuggestions',
      '--force-color-profile=srgb',
      '--hide-scrollbars',
      ...extra,
      'about:blank',
    ],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  )
  const exited = new Promise((resolve) => child.on('exit', resolve))
  const url = await new Promise((resolve, reject) => {
    let text = ''
    const timer = setTimeout(() => reject(new Error(`the browser did not start: ${text.slice(-300)}`)), 30000)
    child.stderr.on('data', (chunk) => {
      text += chunk
      const match = /DevTools listening on (ws:\/\/\S+)/.exec(text)
      if (match) {
        clearTimeout(timer)
        resolve(match[1])
      }
    })
    child.on('exit', (code) => reject(new Error(`the browser exited with ${code}: ${text.slice(-300)}`)))
  })
  const ws = new WebSocket(url)
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve)
    ws.addEventListener('error', () => reject(new Error('no connection to the browser')))
  })
  const cdp = new Cdp(ws)
  return {
    cdp,
    async close() {
      await cdp.send('Browser.close').catch(() => null)
      await Promise.race([exited, sleep(5000)])
      child.kill()
      rmSync(profile, { recursive: true, force: true })
    },
  }
}

const KEYS = {
  Tab: { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 },
  Enter: { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' },
  Escape: { key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 },
  Space: { key: ' ', code: 'Space', windowsVirtualKeyCode: 32, text: ' ' },
  ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 },
}

/** One page in its own browser context: the cookies of a role, a window size, a colour scheme. */
async function openPage(cdp, { cookies, base, variant, ip }) {
  const { browserContextId } = await cdp.send('Target.createBrowserContext', { disposeOnDetach: true })
  if (cookies.length) {
    await cdp.send('Storage.setCookies', { browserContextId, cookies: cookies.map(([name, value]) => ({ name, value, url: base, httpOnly: true, sameSite: 'Lax' })) })
  }
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank', browserContextId })
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true })
  const send = (method, params) => cdp.send(method, params, sessionId)
  const messages = []
  const off = cdp.on((message) => {
    if (message.sessionId !== sessionId) return
    const p = message.params
    if (message.method === 'Runtime.consoleAPICalled' && (p.type === 'error' || p.type === 'warning')) {
      messages.push(`console ${p.type}: ${p.args.map((arg) => arg.value ?? arg.description ?? '').join(' ').slice(0, 300)}`)
    } else if (message.method === 'Runtime.exceptionThrown') {
      messages.push(`exception: ${(p.exceptionDetails.exception?.description ?? p.exceptionDetails.text).slice(0, 300)}`)
    } else if (message.method === 'Network.requestWillBeSent') {
      const url = p.request.url
      if (/^https?:/.test(url) && new URL(url).hostname !== '127.0.0.1') messages.push(`request to another host: ${url.slice(0, 120)}`)
    } else if (message.method === 'Network.responseReceived' && p.response.status >= 500) {
      messages.push(`server error ${p.response.status}: ${p.response.url.slice(0, 160)}`)
    }
  })
  await send('Page.enable')
  await send('Runtime.enable')
  await send('Network.enable')
  await send('Emulation.setDeviceMetricsOverride', { width: variant.width, height: variant.height, deviceScaleFactor: variant.density ?? 1, mobile: false })
  await send('Emulation.setEmulatedMedia', {
    media: variant.media ?? '',
    features: [
      { name: 'prefers-color-scheme', value: variant.scheme },
      { name: 'forced-colors', value: variant.forced ? 'active' : 'none' },
      { name: 'prefers-reduced-motion', value: 'reduce' },
    ],
  })
  // Each shot is its own visitor for the rate limit of the sign-in (the preview trusts this header). The language of
  // the pages follows the browser's Accept-Language, so the Polish variants ask for Polish.
  await send('Network.setExtraHTTPHeaders', { headers: { 'x-forwarded-for': ip, 'accept-language': variant.polish ? 'pl-PL,pl;q=0.9' : 'en-US,en;q=0.9' } })

  async function evaluate(expression) {
    const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
    if (result.exceptionDetails) throw new Error(`in the page: ${result.exceptionDetails.exception?.description ?? result.exceptionDetails.text}`)
    return result.result.value
  }

  async function waitFor(expression, what = expression, timeout = 15000) {
    const deadline = Date.now() + timeout
    for (;;) {
      if (await evaluate(`Boolean(${expression})`).catch(() => false)) return
      if (Date.now() > deadline) throw new Error(`timed out waiting for: ${what}`)
      await sleep(100)
    }
  }

  const page = {
    send,
    evaluate,
    waitFor,
    messages,
    /** The page is drawn, the application has taken it over, and nothing is loading. */
    async settle(extra) {
      await waitFor(
        `document.readyState === 'complete' && document.getElementById('__nuxt')?.__vue_app__ && !document.querySelector('.loading')${extra ? ` && (${extra})` : ''}`,
        `the page to settle${extra ? ` with ${extra}` : ''}`,
      )
      await evaluate('new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))')
      await sleep(150)
    },
    async goto(url, extra) {
      await send('Page.navigate', { url })
      await page.settle(extra)
    },
    async press(name, times = 1) {
      for (let i = 0; i < times; i++) {
        await send('Input.dispatchKeyEvent', { type: 'keyDown', ...KEYS[name] })
        await send('Input.dispatchKeyEvent', { type: 'keyUp', ...KEYS[name], text: undefined })
      }
    },
    async fill(selector, text) {
      await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.focus(); el.select?.() })()`)
      await send('Input.insertText', { text })
    },
    async choose(selector, value) {
      await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('change', { bubbles: true })) })()`)
    },
    click: (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`),
    focus: (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`),
    text: (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)})?.textContent ?? ''`),
    clearCookies: () => cdp.send('Storage.clearCookies', { browserContextId }),
    /** Requests to these addresses fail from now on, as if the server did not answer. */
    block: (urls) => send('Network.setBlockedURLs', { urls }),
    sleep,
    async capture(file, { full = true, maxHeight = 6000 } = {}) {
      let clip
      if (full) {
        const { cssContentSize } = await send('Page.getLayoutMetrics')
        clip = { x: 0, y: 0, width: Math.max(cssContentSize.width, variant.width), height: Math.min(Math.max(cssContentSize.height, variant.height), maxHeight), scale: 1 }
      }
      const { data } = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full, clip })
      writeFileSync(file, Buffer.from(data, 'base64'))
    },
    async close() {
      off()
      await cdp.send('Target.closeTarget', { targetId }).catch(() => null)
      await cdp.send('Target.disposeBrowserContext', { browserContextId }).catch(() => null)
    },
  }
  return page
}

// ---- the checks made inside every page before its picture is taken ----
function pageChecks(keys) {
  const problems = []
  const root = document.documentElement
  const shown = (el) => {
    const style = getComputedStyle(el)
    const box = el.getBoundingClientRect()
    return style.visibility !== 'hidden' && style.display !== 'none' && box.width > 0 && box.height > 0
  }
  const say = (el) => `<${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${el.className && typeof el.className === 'string' ? `.${el.className.trim().split(/\s+/).join('.')}` : ''}> "${(el.textContent ?? '').trim().replace(/\s+/g, ' ').slice(0, 40)}"`
  const name = (el) => (el.getAttribute('aria-label') || (el.getAttribute('aria-labelledby') && document.getElementById(el.getAttribute('aria-labelledby').split(' ')[0])?.textContent) || el.textContent || el.getAttribute('title') || '').trim()

  if (root.scrollWidth > root.clientWidth + 1) problems.push(`the page scrolls sideways: content ${root.scrollWidth}px in a window of ${root.clientWidth}px`)
  const outside = [...document.querySelectorAll('body *')].filter((el) => shown(el) && !el.closest('.visually-hidden, .skip-link') && el.getBoundingClientRect().right > root.clientWidth + 1)
  for (const el of outside.slice(0, 3)) problems.push(`sticks out of the window on the right: ${say(el)}`)

  const headings = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')].filter(shown)
  const h1 = headings.filter((el) => el.tagName === 'H1')
  if (h1.length !== 1) problems.push(`the page has ${h1.length} first-level headings`)
  let last = 0
  for (const el of headings) {
    const level = Number(el.tagName[1])
    if (last && level > last + 1) problems.push(`heading level jumps from ${last} to ${level}: ${say(el)}`)
    last = level
  }

  if (document.querySelectorAll('main').length !== 1) problems.push(`the page has ${document.querySelectorAll('main').length} main landmarks`)
  const navs = [...document.querySelectorAll('nav, [role="search"], [role="navigation"]')].filter(shown)
  for (const el of navs) if (!el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby')) problems.push(`landmark without a name: ${say(el)}`)
  const names = navs.map((el) => `${el.tagName}:${el.getAttribute('aria-label')}`)
  for (const one of new Set(names)) if (names.filter((other) => other === one).length > 1) problems.push(`two landmarks share the name ${one}`)

  for (const el of document.querySelectorAll('input:not([type="hidden"]), select, textarea, progress, meter')) {
    if (!shown(el)) continue
    if (!(el.labels?.length || el.getAttribute('aria-label') || el.getAttribute('aria-labelledby'))) problems.push(`control without a label: ${say(el)}`)
  }
  for (const el of document.querySelectorAll('button, a[href], summary, [role="button"]')) {
    if (shown(el) && !name(el)) problems.push(`control without a name: ${say(el)}`)
  }
  for (const el of document.querySelectorAll('img, svg[role="img"]')) {
    if (!el.hasAttribute('alt') && !el.getAttribute('aria-label')) problems.push(`picture without a text: ${say(el)}`)
  }
  for (const el of document.querySelectorAll('table')) {
    if (!shown(el)) continue
    if (!el.querySelector('th')) problems.push(`table without header cells: ${say(el)}`)
    for (const th of el.querySelectorAll('th')) if (!th.getAttribute('scope')) problems.push(`header cell without a scope: ${say(th)}`)
  }

  // The cells of every table, while it is one: no text runs into the next column, and no word (a tool, an option of
  // a command, a device) that has room on a line of its own is broken in two.
  const cells = [...document.querySelectorAll('.data-table tbody :is(td, th)')].filter((el) => shown(el) && getComputedStyle(el).display === 'table-cell')
  const inCells = new Set()
  for (const cell of cells) {
    const edge = cell.getBoundingClientRect().right
    const texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT)
    for (let node = texts.nextNode(); node; node = texts.nextNode()) {
      const el = node.parentElement
      if (!shown(el) || el.closest('.visually-hidden, .copy-short')) continue
      for (const word of node.nodeValue.matchAll(/\S+/g)) {
        const range = document.createRange()
        range.setStart(node, word.index)
        range.setEnd(node, word.index + word[0].length)
        const boxes = [...range.getClientRects()].filter((box) => box.width > 0.5)
        if (boxes.some((box) => box.right > edge + 0.5)) inCells.add(`text runs out of its column (${cell.dataset.label}): "${word[0]}"`)
        if (word[0].length <= 22 && /^[-\p{L}\p{N}_]+$/u.test(word[0]) && boxes.length > 1 && boxes.at(-1).top > boxes[0].top + 4) inCells.add(`a word is broken in two (${cell.dataset.label}): "${word[0]}"`)
      }
    }
  }
  problems.push(...[...inCells].slice(0, 12))

  const ids = [...document.querySelectorAll('[id]')].map((el) => el.id)
  for (const id of new Set(ids)) if (ids.filter((other) => other === id).length > 1) problems.push(`the id "${id}" is used more than once`)
  for (const el of document.querySelectorAll('[aria-labelledby], [aria-describedby], [aria-controls], label[for], [popovertarget]')) {
    for (const attribute of ['aria-labelledby', 'aria-describedby', 'aria-controls', 'for', 'popovertarget']) {
      for (const id of (el.getAttribute(attribute) ?? '').split(/\s+/).filter(Boolean)) if (!document.getElementById(id)) problems.push(`${attribute}="${id}" points at nothing: ${say(el)}`)
    }
  }

  // Text that is a catalogue key, or looks like one (dotted, under a group of the catalogues), was not translated.
  // A dotted text under no group is data: a host name such as web.example.test.
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
  const known = new Set(keys)
  const groups = new Set(keys.map((key) => key.split('.')[0]))
  while (walker.nextNode()) {
    const text = walker.currentNode.textContent.trim()
    const parent = walker.currentNode.parentElement
    if (!text || !parent || parent.closest('code, pre, script, style, .mono, .copy-value')) continue
    if (known.has(text) || (/^[a-z][A-Za-z]*(\.[A-Za-z0-9_-]+)+$/.test(text) && groups.has(text.split('.')[0]))) problems.push(`a catalogue key is shown as text: "${text}"`)
  }
  for (const el of document.querySelectorAll('[aria-label], [title], [placeholder]')) {
    for (const attribute of ['aria-label', 'title', 'placeholder']) if (known.has(el.getAttribute(attribute) ?? '')) problems.push(`a catalogue key is used as ${attribute}: "${el.getAttribute(attribute)}"`)
  }

  // Text cut off inside a control or a cell (the one-line identifiers with an ellipsis are meant to be cut).
  for (const el of document.querySelectorAll('.button, .badge, .nav-link, .page-link, h1, h2, h3, label, th, dt, .tag, summary')) {
    if (!shown(el) || el.closest('.copy-short')) continue
    if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== 'visible') problems.push(`text is cut off: ${say(el)}`)
  }

  // Targets a pointer can hit: at least 24 by 24 CSS pixels, except links inside running text.
  for (const el of document.querySelectorAll('button, select, input:not([type="hidden"]), summary, a.button, a.nav-link, a.page-link, a.sort-link')) {
    if (!shown(el)) continue
    // A checkbox inside its label is hit through the whole label: the label is the target.
    const target = el.matches('input[type="checkbox"], input[type="radio"]') ? (el.closest('label') ?? el) : el
    const box = target.getBoundingClientRect()
    if (box.width < 24 || box.height < 24) problems.push(`target smaller than 24 px (${Math.round(box.width)}x${Math.round(box.height)}): ${say(target)}`)
  }
  return problems
}

/**
 * Tab through the view: the order of the stops, and whether each shows where the focus is. A date field takes several
 * presses of Tab (day, month, year) and stays the focused element: it is one stop. The walk ends when the focus leaves
 * the page or comes back to an earlier stop.
 */
async function walk(page) {
  const stops = []
  await page.evaluate('document.activeElement?.blur?.(); window.scrollTo(0, 0); window.__walkLast = null')
  for (let i = 0; i < 300; i++) {
    await page.press('Tab')
    const stop = await page.evaluate(`(() => {
      const el = document.activeElement
      if (!el || el === document.body) return null
      if (el === window.__walkLast) return { same: true }
      window.__walkLast = el
      const style = getComputedStyle(el)
      const ring = (style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0) || style.boxShadow !== 'none'
      const box = el.getBoundingClientRect()
      const name = (el.getAttribute('aria-label') || el.labels?.[0]?.textContent || el.textContent || el.getAttribute('title') || '').trim().replace(/\\s+/g, ' ').slice(0, 50)
      el.dataset.walked = String(Number(el.dataset.walked ?? 0) + 1)
      return { tag: el.tagName.toLowerCase(), name, ring, visible: box.width > 0 && box.height > 0, again: Number(el.dataset.walked) > 1 }
    })()`)
    if (!stop || stop.again) break
    if (stop.same) continue
    stops.push(stop)
  }
  return stops
}

// ---- the run ----
const state = JSON.parse(readFileSync(STATE_FILE, 'utf8'))
const catalogue = JSON.parse(readFileSync(join(ROOT, 'i18n', 'locales', 'en.json'), 'utf8'))
const keys = []
;(function flatten(node, prefix) {
  for (const [key, value] of Object.entries(node)) typeof value === 'object' ? flatten(value, `${prefix}${key}.`) : keys.push(`${prefix}${key}`)
})(catalogue, '')

const client = makeClient(state.base)
const jars = new Map()
async function jarOf(role) {
  if (!role) return new Jar()
  if (!jars.has(role)) {
    const account = state.accounts[role]
    if (!account) throw new Error(`the preview has no account "${role}"`)
    jars.set(role, await client.signIn(account.email, account.password, account.secret))
  }
  return jars.get(role)
}

/** What a shot of the manifest can use to find its address or to act: the preview's state and the API as a role. */
const context = {
  state,
  totp,
  async api(role, path) {
    const answer = await client.http('GET', path, { jar: await jarOf(role) })
    if (answer.status !== 200) throw new Error(`GET ${path} as ${role}: ${answer.status}`)
    return answer.data
  },
  /** A new invitation for an account (it resets the account): the address of its setup page. */
  async invite(role) {
    const account = state.accounts[role]
    const answer = await client.http('POST', `/api/admin/users/${account.id}/invitation`, { jar: await jarOf('admin'), ip: '10.0.0.1', json: {} })
    if (!answer.data?.invitation?.url) throw new Error(`invitation of ${role}: ${answer.status}`)
    const url = new URL(answer.data.invitation.url)
    return url.pathname + url.search
  },
  /** The address of the sign-in page as the desktop application opens it for a device. */
  async deviceLogin(deviceId) {
    const query = new URLSearchParams({
      response_type: 'code', client_id: deviceId, redirect_uri: 'http://127.0.0.1:45999/callback', scope: 'openid offline_access', state: 'preview',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256', resource: 'urn:partnerit:api',
    })
    const answer = await client.http('GET', `/api/auth/oauth2/authorize?${query}`, { jar: new Jar() })
    const where = answer.location ?? String(answer.data?.url ?? '')
    if (!where.includes('/login?')) throw new Error(`authorize as ${deviceId}: ${answer.status}`)
    return where.slice(where.indexOf('/login?'))
  },
}

const selected = manifest.filter((shot) => only.length === 0 || only.some((text) => shot.name.includes(text)))
if (selected.length === 0) {
  console.error('no shot of the manifest matches --only')
  process.exit(2)
}
const plan = []
for (const shot of selected) {
  // `--all-variants` takes the chosen variants of every selected shot, also those the manifest does not list for it.
  for (const name of args.includes('--all-variants') && chosen.length ? chosen : (shot.variants ?? DEFAULT_VARIANTS)) {
    if (chosen.length && !chosen.includes(name)) continue
    plan.push({ shot, name, variant: VARIANTS[name] })
  }
}

// A whole run starts from an empty directory; a run of chosen shots or variants replaces only what it takes.
if (only.length === 0 && chosen.length === 0) rmSync(OUT, { recursive: true, force: true })
mkdirSync(OUT, { recursive: true })
const report = []
const focusOrder = []
let failed = 0
let counter = 0

// The text at 200 % is the browser's own default font size, so it needs its own browser.
for (const group of [plan.filter((item) => !item.variant.fontSize), plan.filter((item) => item.variant.fontSize)]) {
  if (group.length === 0) continue
  const size = group[0].variant.fontSize
  const browser = await launch(size ? [`--blink-settings=defaultFontSize=${size},defaultFixedFontSize=${Math.round(size * 0.8125)}`] : [])
  try {
    for (const { shot, name, variant } of group) {
      const base = state.base
      const file = join(OUT, name, `${shot.name}.png`)
      mkdirSync(join(OUT, name), { recursive: true })
      let page = null
      try {
        const jar = await jarOf(shot.role)
        page = await openPage(browser.cdp, { cookies: [...jar.cookies], base, variant, ip: `10.60.${Math.floor(counter / 250)}.${(counter++ % 250) + 1}` })
        if (shot.block) await page.block(shot.block)
        const path = typeof shot.path === 'function' ? await shot.path(context) : shot.path
        await page.goto(base + path, shot.ready)
        if (size) {
          const actual = await page.evaluate('parseFloat(getComputedStyle(document.documentElement).fontSize)')
          if (Math.abs(actual - size) > 0.5) throw new Error(`the text scale did not apply: the root font size is ${actual}px, expected ${size}px`)
        }
        if (shot.steps) {
          await shot.steps(page, context)
          await page.settle(shot.after)
        }
        const problems = (await page.evaluate(`(${pageChecks})(${JSON.stringify(keys)})`)).filter((problem) => !(shot.allow ?? []).some((text) => problem.includes(text)))
        const noise = page.messages.filter((message) => !(shot.allow ?? []).some((text) => message.includes(text)))
        await page.capture(file, { full: shot.full !== false })
        if (keyboard && name === 'light' && shot.keyboard !== false) {
          const stops = await walk(page)
          focusOrder.push(`${shot.name} (${path})`, ...stops.map((stop, index) => `  ${String(index + 1).padStart(2)}. ${stop.tag} "${stop.name}"${stop.ring ? '' : '  NO VISIBLE FOCUS'}${stop.visible ? '' : '  NOT VISIBLE'}${stop.name ? '' : '  NO NAME'}`), '')
          for (const stop of stops) if (!stop.ring || !stop.visible || !stop.name) problems.push(`focus stop without ${!stop.ring ? 'a visible focus' : !stop.visible ? 'a visible box' : 'a name'}: ${stop.tag} "${stop.name}"`)
        }
        report.push({ shot: shot.name, variant: name, file, problems: [...problems, ...noise] })
        console.log(`${problems.length + noise.length ? 'CHECK' : 'ok   '} ${name}/${shot.name}`)
      } catch (error) {
        failed++
        report.push({ shot: shot.name, variant: name, file: null, problems: [`NOT TAKEN: ${error.message}`] })
        console.log(`FAIL  ${name}/${shot.name}: ${error.message}`)
        await page?.capture(join(OUT, name, `${shot.name}.failed.png`), { full: false }).catch(() => null)
      } finally {
        await page?.close()
      }
    }
  } finally {
    await browser.close()
  }
}

// ---- contact sheets: every shot of a variant as a small picture, twelve to a sheet ----
const taken = report.filter((entry) => entry.file)
if (taken.length) {
  const browser = await launch(['--allow-file-access-from-files'])
  try {
    for (const name of new Set(taken.map((entry) => entry.variant))) {
      const entries = taken.filter((entry) => entry.variant === name)
      for (let first = 0, sheet = 1; first < entries.length; first += 12, sheet++) {
        const html = `<!doctype html><meta charset="utf-8"><style>
          body { margin: 12px; background: #808080; font: 13px system-ui, sans-serif; }
          main { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
          figure { margin: 0; background: #fff; } img { display: block; inline-size: 100%; block-size: 300px; object-fit: cover; object-position: top left; }
          figcaption { padding: 4px 6px; background: #000; color: #fff; overflow-wrap: anywhere; }
        </style><main>${entries.slice(first, first + 12).map((entry) => `<figure><img src="${pathToFileURL(entry.file)}" alt=""><figcaption>${name} / ${entry.shot}${entry.problems.length ? ` (${entry.problems.length} to check)` : ''}</figcaption></figure>`).join('')}</main>`
        const source = join(OUT, `sheet-${name}-${sheet}.html`)
        writeFileSync(source, html)
        const page = await openPage(browser.cdp, { cookies: [], base: state.base, variant: { width: 1600, height: 900, scheme: 'light' }, ip: '10.60.250.1' })
        await page.send('Page.navigate', { url: String(pathToFileURL(source)) })
        await page.waitFor(`document.readyState === 'complete' && [...document.images].every((image) => image.complete)`, 'the contact sheet')
        await page.capture(join(OUT, `sheet-${name}-${sheet}.png`))
        await page.close()
        rmSync(source)
      }
    }
  } finally {
    await browser.close()
  }
}

const withProblems = report.filter((entry) => entry.problems.length)
writeFileSync(
  join(OUT, 'checks.txt'),
  [
    `${report.length} shots, ${taken.length} taken, ${withProblems.length} with something to check`,
    '',
    ...report.flatMap((entry) => [`${entry.variant}/${entry.shot}: ${entry.problems.length ? '' : 'clean'}`, ...entry.problems.map((problem) => `  - ${problem}`)]),
    '',
  ].join('\n'),
)
if (keyboard) writeFileSync(join(OUT, 'keyboard.txt'), focusOrder.join('\n') + '\n')
console.log(`\n${report.length} shots planned, ${taken.length} taken, ${failed} not taken, ${withProblems.length - failed} with page-check findings; see ${join(OUT, 'checks.txt')}`)
process.exit(failed || (strict && withProblems.length) ? 1 : 0)
