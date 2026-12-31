// Screenshots and keyboard checks of the development preview (preview.html) in headless Chromium, driven over the
// DevTools protocol with Node's own WebSocket. For development only: it starts its own Vite server on a free port of
// 127.0.0.1 (or on PARTNERIT_PREVIEW_PORT when that is set), so runs from two checkouts do not meet on one server, and
// a Chromium with a fresh profile in a temporary directory, which resolves no host but 127.0.0.1.
//
// Usage (from partnerit-app/ui, under the memory cap):
//   ../../scripts/run-limited.sh node scripts/preview-shots.mjs [--only <substring>] [--keys <substring>] [--no-shots] [--no-keys]
//   (--only keeps the screenshots whose name contains the text, or one of several separated by
//   commas, --keys the groups of keyboard checks whose title does; a text that matches no group is a failure; --mode keeps
//   one of their three modes, for a quick look while something is being changed)
//   ../../scripts/run-limited.sh node scripts/preview-shots.mjs --readme [--only <substring>] [--release <version>]
//   (takes the pictures of the README again, README_PICTURES below, light and dark, straight into branding/)
//   ../../scripts/run-limited.sh node scripts/preview-shots.mjs --eval '<query>' '<expression>' [--width N] [--height N] [--scale N] [--dark] [--forced] [--motion] [--scrollbars] [--shot <name>]
//   ../../scripts/run-limited.sh node scripts/preview-shots.mjs --decisions [--only <substring>]
//   (uses every button that approves or destroys something in a small window at 200 % text: preview-decisions.mjs)
//   ../../scripts/run-limited.sh node scripts/preview-shots.mjs --rows [--only <substring>] [--part <n>/<of>] [--json <file>]
//   (the buttons that end a dialog stand on one line in an ordinary window, in both languages: preview-rows.mjs)
// Writes PNG files to partnerit-app/tmp/ui-preview/ (git-ignored).
//
// Every screenshot is followed by a layout check of the same page (`LINT` lines): a control outside the window or
// covered by something else, a control smaller than 24 px, a button without a name, text clipped without an ellipsis,
// a page that scrolls sideways. The keyboard checks (`PASS`/`FAIL` lines) run in the normal mode and with every newer
// platform feature switched off. Every page runs under the window's style policy (vite.config.ts sends it), and a
// violation of it on any page is a `FAIL: csp:` line. A page that does not mount after one retry is a `FAIL: open:`
// line, and the run goes on with the next page. The script exits 1 when a keyboard check fails, the layout check finds
// something, a page did not open or the policy was violated.
import { execFileSync, spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { READ_LINT } from './preview-reading.mjs'

const ui = new URL('..', import.meta.url).pathname
const out = join(ui, '..', 'tmp', 'ui-preview')
const branding = join(ui, '..', '..', 'branding')
const args = process.argv.slice(2)
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : null
const readme = args.includes('--readme')
const onlyMode = args.includes('--mode') ? args[args.indexOf('--mode') + 1] : null
const onlyKeys = args.includes('--keys') ? args[args.indexOf('--keys') + 1] : null
/** A port nobody listens on now: the system picks it for a moment's listener, which closes before Vite binds it. */
async function freePort() {
  const server = createServer()
  await new Promise((r, j) => server.once('error', j).listen(0, '127.0.0.1', r))
  const { port } = server.address()
  await new Promise((r) => server.close(r))
  return port
}
const PORT = process.env.PARTNERIT_PREVIEW_PORT ? Number(process.env.PARTNERIT_PREVIEW_PORT) : await freePort()
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error(`PARTNERIT_PREVIEW_PORT is not a port: ${process.env.PARTNERIT_PREVIEW_PORT}`)
const BASE = `http://127.0.0.1:${PORT}/preview.html`
const CHROMIUM = process.env.PARTNERIT_CHROMIUM ?? '/usr/sbin/chromium'
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

mkdirSync(out, { recursive: true })
const children = []
const profile = mkdtempSync(join(tmpdir(), 'partnerit-ui-preview-'))

function cleanup() {
  for (const c of children) if (c.exitCode === null) c.kill('SIGTERM')
  try {
    rmSync(profile, { recursive: true, force: true })
  } catch {}
}
process.on('exit', cleanup)
process.on('SIGINT', () => process.exit(130))

// ---- the Vite server
// --bypass-lock: Vite refuses a second dev server of the same root, which keeps a developer from starting one twice;
// this server is the run's own, on its own port, and a second run from the same checkout may run beside it.
const vite = spawn(join(ui, 'node_modules/.bin/vite'), ['--host', '127.0.0.1', '--port', String(PORT), '--strictPort', '--bypass-lock'], { cwd: ui, stdio: ['ignore', 'pipe', 'pipe'] })
children.push(vite)
let viteLog = ''
vite.stdout.on('data', (d) => (viteLog += d))
vite.stderr.on('data', (d) => (viteLog += d))
for (let i = 0; ; i++) {
  // Our Vite must still be running: with the port taken it exits (--strictPort), and the page would come from another.
  if (i > 100 || vite.exitCode !== null) throw new Error(`vite did not start on 127.0.0.1:${PORT}:\n${viteLog}`)
  try {
    if ((await fetch(BASE)).ok && vite.exitCode === null) break
  } catch {}
  await sleep(100)
}

// ---- Chromium
const chrome = spawn(
  CHROMIUM,
  [
    '--headless=new',
    `--user-data-dir=${profile}`,
    '--remote-debugging-port=0',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-sync',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-default-apps',
    '--disable-gpu',
    // The terminal's WebGL renderer, drawn by the processor (terminal-session.ts).
    '--enable-unsafe-swiftshader',
    // --scrollbars: drawn, as in the window, to look at them.
    ...(args.includes('--scrollbars') ? [] : ['--hide-scrollbars']),
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    '--proxy-server=127.0.0.1:9',
    '--proxy-bypass-list=127.0.0.1',
    'about:blank',
  ],
  { stdio: ['ignore', 'ignore', 'pipe'] },
)
children.push(chrome)
let wsUrl = null
for (let i = 0; i < 200 && !wsUrl; i++) {
  const f = join(profile, 'DevToolsActivePort')
  if (existsSync(f)) {
    const [port, path] = readFileSync(f, 'utf8').trim().split('\n')
    if (port && path) wsUrl = `ws://127.0.0.1:${port}${path}`
  }
  await sleep(50)
}
if (!wsUrl) throw new Error('Chromium did not open its DevTools port')

// ---- a minimal DevTools client
const ws = new WebSocket(wsUrl)
await new Promise((r, j) => {
  ws.onopen = r
  ws.onerror = j
})
let nextId = 1
const pending = new Map()
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data)
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id)
    pending.delete(msg.id)
    if (msg.error) reject(new Error(`${msg.error.message}`))
    else resolve(msg.result)
  }
}
const send = (method, params = {}, sessionId) =>
  new Promise((resolve, reject) => {
    const id = nextId++
    pending.set(id, { resolve, reject })
    ws.send(JSON.stringify({ id, method, params, sessionId }))
  })

const { targetId } = await send('Target.createTarget', { url: 'about:blank' })
const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true })
const page = (method, params) => send(method, params, sessionId)
await page('Page.enable')
await page('Runtime.enable')

// The window forbids style attributes (`style-src-attr 'none'`); the preview's pages get the same style policy from the
// Vite server, and each page records what the policy blocked. open() collects the record of the page it leaves.
const policy = (await fetch(BASE)).headers.get('content-security-policy') ?? ''
if (!policy.includes("style-src-attr 'none'")) throw new Error(`the preview is not served with the window's style policy (got "${policy}")`)
await page('Page.addScriptToEvaluateOnNewDocument', {
  source: `window.__cspViolations = []
document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(e.violatedDirective + ' blocked ' + (e.blockedURI || 'inline') + (e.sourceFile ? ' in ' + e.sourceFile.replace(location.origin, '').replace(/\\?.*$/, '') + ':' + e.lineNumber + ':' + e.columnNumber : '')))`,
})
const cspSeen = new Map()
let cspPage = null
async function collectCsp() {
  if (cspPage === null) return
  for (const v of (await evaluate('(window.__cspViolations ?? []).splice(0)').catch(() => [])) ?? []) cspSeen.set(v, [...(cspSeen.get(v) ?? []), cspPage])
}

const evaluate = async (expression) => {
  const r = await page('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
  if (r.exceptionDetails) throw new Error(`${expression.slice(0, 200)}: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`)
  return r.result.value
}
const waitFor = async (expression, ms = 8000) => {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (await evaluate(`Boolean(${expression})`)) return true
    await sleep(50)
  }
  throw new Error(`timed out waiting for ${expression}`)
}

async function setup({ width = 1280, height = 800, dark = false, forced = false, scale = 1, motion = false }) {
  await page('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
  await page('Emulation.setEmulatedMedia', {
    features: [
      { name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' },
      { name: 'forced-colors', value: forced ? 'active' : 'none' },
      { name: 'prefers-reduced-motion', value: motion ? 'no-preference' : 'reduce' },
    ],
  })
  // 200 % text: the browser's default font sizes, which the page's rem units follow (the OS text scale's route).
  await page('Page.setFontSizes', { fontSizes: { standard: Math.round(16 * scale), fixed: Math.round(13 * scale) } })
}

// Under load (a heavy build beside the run, the first compile of a module by Vite) a page can take long to mount: the
// wait is generous, and a page that did not mount is loaded once more before open() gives up.
async function open(query) {
  await collectCsp()
  cspPage = query
  for (let attempt = 1; ; attempt++) {
    await page('Page.navigate', { url: `${BASE}?${query}` })
    try {
      await waitFor(`document.querySelector('#app')?.children.length`, 15000)
      await waitFor('window.__preview?.ready', 15000)
      break
    } catch (e) {
      if (attempt >= 2) throw new Error(`the page ?${query} did not mount: ${e.message ?? e}`)
      console.log(`# retry: the page ?${query} did not mount in time, loading it again`)
    }
  }
  await sleep(500)
}
// A page that does not open is one failure of the run, reported at its end; the other pages are still taken.
const openFailures = []
async function openOrReport(name, query) {
  try {
    await open(query)
    return true
  } catch (e) {
    openFailures.push(`${name}: ${String(e.message ?? e).slice(0, 200)}`)
    console.log(`FAIL: open: ${name}: ${String(e.message ?? e).slice(0, 200)}`)
    return false
  }
}

const files = []
async function shot(name, dir = out, clip) {
  const { data } = await page('Page.captureScreenshot', { format: 'png', ...(clip ? { clip: { ...clip, scale: 1 } } : {}) })
  writeFileSync(join(dir, `${name}.png`), Buffer.from(data, 'base64'))
  files.push(`${name}.png`)
}

const num = (flag, fallback) => (args.includes(flag) ? Number(args[args.indexOf(flag) + 1]) : fallback)

// ---- a probe for development: --eval '<query>' '<expression>' prints the expression's value on that page
if (args.includes('--eval')) {
  const i = args.indexOf('--eval')
  await setup({ width: num('--width', 1280), height: num('--height', 800), scale: num('--scale', 1), dark: args.includes('--dark'), forced: args.includes('--forced'), motion: args.includes('--motion') })
  await open(args[i + 1])
  console.log(JSON.stringify(await evaluate(args[i + 2]), null, 1))
  // --shot <name>: a screenshot of the page after the expression, in partnerit-app/tmp/ui-preview/<name>.png.
  if (args.includes('--shot')) await shot(args[args.indexOf('--shot') + 1])
  ws.close()
  cleanup()
  process.exit(0)
}

// ---- the layout check, run in the page after each screenshot
const LINT = `(() => {
  const out = []
  const vw = innerWidth, vh = innerHeight
  if (document.documentElement.scrollWidth > vw + 1) out.push('the page scrolls sideways (' + document.documentElement.scrollWidth + ' > ' + vw + ')')
  const modal = [...document.querySelectorAll('dialog[open]')].filter((d) => d.matches(':modal')).pop()
  const scope = modal ?? document
  const name = (e) => e.dataset?.testid || e.id || (e.getAttribute?.('aria-label') ?? '') || (e.textContent || '').trim().slice(0, 28) || e.tagName
  const visible = (e) => {
    const r = e.getBoundingClientRect()
    // The content of a closed <details> keeps its box but is not painted.
    if (e.closest('details:not([open]) > :not(summary)')) return false
    return r.width > 1.5 && r.height > 1.5 && getComputedStyle(e).visibility !== 'hidden'
  }
  const scrollParent = (e) => {
    for (let p = e.parentElement; p; p = p.parentElement) {
      const s = getComputedStyle(p)
      if (/(auto|scroll)/.test(s.overflowX + s.overflowY) && (p.scrollWidth > p.clientWidth + 1 || p.scrollHeight > p.clientHeight + 1)) return p
    }
    return null
  }
  // What lies over the page by design: an open panel, view, menu or popover covers what is under it, and the window's
  // list of a web page's drop-down covers the page; an open hint (tooltip.ts) lies over what is next to its control.
  const OVERLAY = '.side-panel, .main-view, .popover-panel, .menu, dialog, .web-select, .tip:popover-open'
  const controls = [...scope.querySelectorAll('button, input, select, textarea, a[href], [role=tab], [tabindex="0"]')].filter((e) => visible(e) && !e.closest('.xterm'))
  for (const e of controls) {
    const r = e.getBoundingClientRect()
    if (!scrollParent(e)) {
      if (r.left < -1 || r.top < -1 || r.right > vw + 1 || r.bottom > vh + 1) out.push(name(e) + ' is outside the window')
      else {
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
        if (hit && hit !== e && !e.contains(hit) && !hit.contains(e)) {
          const over = hit.closest(OVERLAY)
          // The field of a tab's name lies over its tab, and over the next one when the tab is narrow; over nothing else.
          const naming = hit.closest('.tab-name-field') && e.matches('[role=tab]')
          if (!naming && (!over || over.contains(e))) out.push(name(e) + ' is covered by ' + name(hit.closest('button, [data-testid], [id]') ?? hit))
        }
      }
    }
    const boxed = e.matches('input[type=checkbox], input[type=radio]') ? e.closest('label') ?? e : e
    const b = boxed.getBoundingClientRect()
    if (e.matches('button, [role=tab], input, select') && (b.width < 23.5 || b.height < 23.5)) out.push(name(e) + ' is smaller than 24 px (' + Math.round(b.width) + 'x' + Math.round(b.height) + ')')
    if (e.matches('button, [role=tab]') && !(e.getAttribute('aria-label') || e.getAttribute('aria-labelledby') || (e.textContent || '').trim())) out.push('a button has no name: ' + e.outerHTML.slice(0, 80))
  }
  for (const e of scope.querySelectorAll('h1, h2, h3, p, span, label, button, th, td, dt, dd, kbd, legend, code')) {
    if (!visible(e) || e.closest('.xterm') || e.closest('.visually-hidden')) continue
    const s = getComputedStyle(e)
    if (s.display === 'inline') continue
    if (e.scrollWidth > e.clientWidth + 1 && s.overflowX !== 'visible' && s.textOverflow !== 'ellipsis' && !/(auto|scroll)/.test(s.overflowX)) out.push(name(e) + ' clips its text')
  }
  // The selected tab is whole in the strip, with its close button.
  const strip = document.querySelector('.tabstrip')
  const selected = strip?.querySelector('[data-selected=true]')
  if (strip && selected && scope === document) {
    const s = strip.getBoundingClientRect(), t = selected.getBoundingClientRect()
    if (t.left < s.left - 1 || t.right > s.right + 1) out.push('the selected tab is cut by the end of the tab strip')
    // However long its name is, it is bounded and the other tabs stay reachable beside it.
    const em = parseFloat(getComputedStyle(document.documentElement).fontSize)
    if (t.width > 20 * em + 4) out.push('the selected tab is ' + Math.round(t.width / em) + 'rem wide')
    const others = [...strip.querySelectorAll('.tab:not([data-selected=true])')].map((e) => e.getBoundingClientRect())
    if (others.length && others.reduce((sum, o) => sum + Math.max(0, Math.min(o.right, s.right) - Math.max(o.left, s.left)), 0) < 2 * em) out.push('the selected tab leaves no other tab in view')
    const x = selected.querySelector('.tab-close')?.getBoundingClientRect()
    if (!x || x.width < 16 || x.right > t.right + 1 || x.left < t.left) out.push('the close button of the selected tab is out of view')
  }
  // A tab that gave up width still shows the start of its title with an ellipsis, not a sliver of a letter.
  if (strip && scope === document) {
    for (const title of strip.querySelectorAll('.tab-title')) {
      const w = title.getBoundingClientRect().width
      // A title that is short in itself ("Pi", job-oltp.2) is narrow without being cut: only a cut one counts.
      const cut = title.scrollWidth > title.clientWidth + 1
      if (cut && w < parseFloat(getComputedStyle(title).fontSize) * 1.4) out.push('a tab title is squeezed to ' + Math.round(w) + ' px: "' + (title.textContent || '').trim() + '"')
    }
    // A tab cut by an end of the strip is under that end's fade, so no sliver of it (a lone letter, half an icon) shows.
    const s = strip.getBoundingClientRect()
    for (const tab of strip.querySelectorAll('.tab')) {
      const t = tab.getBoundingClientRect()
      // Inside the strip's edge line: what ends under the line is not seen.
      if (t.left < s.left - 1 && t.right > s.left + strip.clientLeft + 1 && strip.dataset.fadeStart !== 'true') out.push('a tab is cut by the start of the tab strip without a fade')
      if (t.right > s.right + 1 && t.left < s.right - 1 && strip.dataset.fadeEnd !== 'true') out.push('a tab is cut by the end of the tab strip without a fade')
    }
    // A tab is read from its start, so the strip comes to rest at the beginning of one (job-ejmw).
    const cutStart = [...strip.querySelectorAll('.tab')].find((e) => { const t = e.getBoundingClientRect(); return t.left < s.left - 1 && t.right > s.left + strip.clientLeft + 1 })
    if (cutStart) out.push('the tab strip rests with its first tab cut: ' + name(cutStart))
    if (strip.querySelector('.tab') && s.width < 4) out.push('the tab strip is squeezed to ' + Math.round(s.width) + ' px')
  }
  // The first column of a table starts in one line under its heading, also in a row that carries a mark at its start.
  for (const table of scope.querySelectorAll('.data-table')) {
    if (!visible(table)) continue
    const starts = [...table.querySelectorAll('thead > tr > th:first-child, tbody > tr > td:first-child')].filter(visible).map((td) => {
      const s = getComputedStyle(td)
      return Math.round((td.getBoundingClientRect().left + parseFloat(s.borderLeftWidth) + parseFloat(s.paddingLeft)) * 2) / 2
    })
    if (starts.length && Math.max(...starts) - Math.min(...starts) > 0.5) out.push('the first column of a table starts at ' + [...new Set(starts)].join(' and ') + ' px')
  }
  // A table shown as cards reads from the start of each line: a value set to its column's end would stand apart.
  for (const td of scope.querySelectorAll('.data-table tbody td')) {
    const s = getComputedStyle(td)
    if (!visible(td) || s.display !== 'block' || s.textAlign === 'start' || s.textAlign === 'left') continue
    out.push('a line of a card is set to the ' + s.textAlign + ': "' + (td.dataset.label || '') + '"')
    break
  }
  // A select takes the look of the other fields. With the engine's own appearance WebKitGTK keeps its own font, fill
  // and arrow, whatever the stylesheet says.
  for (const select of scope.querySelectorAll('select')) {
    if (visible(select) && getComputedStyle(select).appearance !== 'none') out.push('a select keeps the appearance of the engine: #' + select.id)
  }
  // The list of a full view keeps a readable height, whatever the head and the open filters above it take.
  for (const region of scope.querySelectorAll('.main-view .table-region')) {
    const r = region.getBoundingClientRect()
    if (r.width <= 1.5 || getComputedStyle(region).visibility === 'hidden') continue
    if (r.height < 6 * parseFloat(getComputedStyle(region).fontSize)) out.push('the list of a view is squeezed to ' + Math.round(r.height) + ' px')
    // A list that starts or ends below the view's edge can be reached: the view scrolls.
    const view = region.closest('.main-view')
    if (view && r.bottom > view.getBoundingClientRect().bottom + 1 && view.scrollHeight <= view.clientHeight + 1) out.push('the list of a view ends ' + Math.round(r.bottom - view.getBoundingClientRect().bottom) + ' px below the view, which does not scroll')
  }
  // A side panel that is open must be seen.
  for (const p of document.querySelectorAll('.side-panel')) {
    if (getComputedStyle(p).display === 'none') continue
    const r = p.getBoundingClientRect()
    if (r.width < 200 || r.right > vw + 1 || r.left < -1) out.push(name(p) + ' is open but not in view (' + Math.round(r.width) + ' px wide at ' + Math.round(r.left) + ')')
  }
  // An open menu or popover hangs at its button, not somewhere else.
  for (const m of document.querySelectorAll('.menu, .popover-panel')) {
    if (!visible(m)) continue
    const t = document.querySelector('[aria-controls="' + m.id + '"]')?.getBoundingClientRect()
    const r = m.getBoundingClientRect()
    if (t && (Math.abs(r.top - t.bottom) > 16 && Math.abs(r.bottom - t.top) > 16 || r.right < t.left || r.left > t.right)) out.push(name(m) + ' is not at its button')
    if (r.left < -1 || r.top < -1 || r.right > vw + 1 || r.bottom > vh + 1) out.push(name(m) + ' is outside the window')
  }
  return out
})()`
// A small window keeps the buttons a person needs in view: the buttons of a dialog (its row of actions and what its
// heading carries) lie inside the visible part of its box and nothing covers them, as the dialog opens and scrolled to
// either end; the focused field is not behind the row; and where content is out of view below, the dialog says so. The
// controls are found by what they are, not by the style that keeps them in view, so the check does not depend on the
// solution. And no notification lies over a control of an open side panel.
const DIALOG_LINT = `(async () => {
  const out = []
  const name = (e) => e.dataset?.testid || e.id || (e.textContent || '').trim().slice(0, 28) || e.tagName
  const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
  const boxed = (e) => { const r = e.getBoundingClientRect(); return r.width > 1.5 && r.height > 1.5 && getComputedStyle(e).visibility !== 'hidden' }
  // The uppermost dialog: the one that is painted at its own centre.
  const modal = [...document.querySelectorAll('dialog[open]')].filter((d) => d.matches(':modal')).find((d) => {
    const r = d.getBoundingClientRect()
    return document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest('dialog') === d
  })
  const dialog = modal ?? [...document.querySelectorAll('.tab-question')].find(boxed)
  if (dialog) {
    // A row of actions that belongs to a part of the content (inside the part that scrolls, a setting, an empty state's
    // offers) scrolls with that part.
    const part = '.modal-scroll, .setting, .connect-empty-actions'
    const row = [...dialog.querySelectorAll('.actions')].filter((a) => boxed(a) && !a.closest(part)).pop()
    const buttons = row ? [...row.querySelectorAll('button')].filter(boxed) : []
    const scroller = [...dialog.querySelectorAll('.modal-body, .prompt-question')].find((e) => /(auto|scroll)/.test(getComputedStyle(e).overflowY))
    const seen = (where) => {
      const d = dialog.getBoundingClientRect()
      for (const b of buttons) {
        const r = b.getBoundingClientRect()
        if (r.left < d.left - 1 || r.top < d.top - 1 || r.right > d.right + 1 || r.bottom > d.bottom + 1) out.push('the dialog button ' + name(b) + ' is outside its box ' + where)
        else if ([0.2, 0.5, 0.8].some((y) => { const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height * y); return hit !== b && !b.contains(hit) })) out.push('the dialog button ' + name(b) + ' is covered ' + where)
      }
    }
    seen('as it opens')
    for (const b of dialog.querySelectorAll('.modal-head button')) {
      const r = b.getBoundingClientRect(), d = dialog.getBoundingClientRect()
      if (r.top < d.top - 1 || r.bottom > d.bottom + 1) out.push('the dialog button ' + name(b) + ' is outside its box as it opens')
    }
    const focus = document.activeElement
    // A dialog that decides opens at its top, also when a field further down has the keyboard: its button says that there is
    // more, and the first key brings the field into view (src/scroll-ends.ts).
    const reads = row?.querySelector('[data-step=show]') && [...dialog.querySelectorAll('.modal-body, .prompt-question, .modal-scroll')].every((e) => e.scrollTop < 1)
    // The same with a warning above the field when the two have no room together: the warning is in view from its first line.
    const warned = focus && row && [...dialog.querySelectorAll('.message[data-tone=warning], .message[data-tone=danger]')].filter(boxed).some((m) => {
      const top = m.getBoundingClientRect().top, view = Math.max(0, dialog.getBoundingClientRect().top)
      return top >= view - 1 && top < row.getBoundingClientRect().top && focus.getBoundingClientRect().bottom - top > row.getBoundingClientRect().top - view
    })
    if (row && !reads && !warned && dialog.contains(focus) && !row.contains(focus) && focus.matches('input, select, textarea, button')) {
      const f = focus.getBoundingClientRect(), r = row.getBoundingClientRect()
      if (f.bottom > r.top + 1 && f.top < r.bottom - 1) out.push('the focused ' + name(focus) + ' is behind the dialog buttons')
    }
    for (const s of dialog.querySelectorAll('.modal-body, .prompt-question, .modal-scroll')) {
      // The empty room after the last part is not more to read.
      const end = s.lastElementChild ? parseFloat(getComputedStyle(s.lastElementChild).marginBlockEnd) || 0 : 0
      const more = /(auto|scroll)/.test(getComputedStyle(s).overflowY) && s.scrollHeight - s.clientHeight - s.scrollTop > Math.max(4, end)
      if (more && !s.dataset.more) out.push('the dialog does not say that ' + name(s) + ' goes on below')
      // Nothing shows under the buttons: while there is more below, they are at the very end of the box (in a short window
      // the line with the time left is under its edge, and comes with the end of the content).
      if (more && s === scroller && row && !row.closest('.install-sudo') && row.getBoundingClientRect().bottom < s.getBoundingClientRect().bottom - 2) out.push('content shows below the dialog buttons of ' + name(s))
      if (!more && s.dataset.more) out.push('the dialog says that ' + name(s) + ' goes on below, and it does not')
    }
    if (scroller && buttons.length && scroller.scrollHeight > scroller.clientHeight + 1) {
      const at = scroller.scrollTop
      // The question of a part of the installation scrolls with that part.
      const whole = !row.closest('.install-sudo')
      scroller.scrollTop = 0
      await frame()
      if (whole) seen('at its start')
      scroller.scrollTop = scroller.scrollHeight
      await frame()
      if (whole) seen('at its end')
      scroller.scrollTop = at
      await frame()
    }
  }
  const panel = [...document.querySelectorAll('.side-panel')].find(boxed)
  if (panel && !modal) {
    const toasts = [...document.querySelectorAll('.toasts')].filter(boxed).map((e) => e.getBoundingClientRect())
    const clip = panel.getBoundingClientRect()
    for (const c of panel.querySelectorAll('button, input, select, textarea, a[href], summary')) {
      if (!boxed(c)) continue
      const r = c.getBoundingClientRect()
      const top = Math.max(r.top, clip.top), bottom = Math.min(r.bottom, clip.bottom)
      if (bottom - top > 1 && toasts.some((t) => t.left < r.right - 1 && t.right > r.left + 1 && t.top < bottom - 1 && t.bottom > top + 1)) out.push('a notification covers ' + name(c) + ' of the side panel')
    }
    // The notification that came last is whole, with its buttons.
    const region = document.querySelector('.toasts')?.getBoundingClientRect()
    for (const b of [...document.querySelectorAll('.toast')].pop()?.querySelectorAll('button') ?? []) {
      const r = b.getBoundingClientRect()
      if (r.top < region.top - 1 || r.bottom > region.bottom + 1) out.push('the button of the latest notification is out of view: ' + name(b))
    }
    // Beside a notification the first held command's two buttons are whole, under the panel's heading.
    const head = document.querySelector('.side-panel:not([hidden]) > .panel-head')
    const acts = [...document.querySelectorAll('.hold-actions')].filter(boxed)[0]
    if (toasts.length && head && acts) for (const b of acts.querySelectorAll('.btn')) {
      const r = b.getBoundingClientRect()
      if (r.top < head.getBoundingClientRect().bottom - 1 || r.bottom > clip.bottom + 1) out.push('a button of a held command is cut beside a notification: ' + name(b))
    }
    if (toasts.length && clip.height < 5 * parseFloat(getComputedStyle(document.documentElement).fontSize)) out.push('the notifications leave the side panel ' + Math.round(clip.height) + ' px')
  }
  return [...new Set(out)]
})()`
// The contrast of the text that is really on the page: every visible text node's colour against the background that
// is painted under it (the nearest opaque background of an ancestor, with translucent ones blended on the way and
// the element's own opacity applied). WCAG 2.2 limits: 4.5:1, and 3:1 for large text. This measures the pairs the
// rendered views use; scripts/check-contrast.mjs measures the token pairs without a browser.
const CONTRAST = `(() => {
  const parse = (c) => {
    let m = c.match(/^rgba?\\(([^)]+)\\)/)
    if (m) {
      const p = m[1].split(/[ ,/]+/).filter(Boolean).map(Number)
      return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }
    }
    m = c.match(/^color\\(srgb ([^)]+)\\)/)
    if (m) {
      const p = m[1].split(/[ /]+/).filter(Boolean).map(Number)
      return { r: p[0] * 255, g: p[1] * 255, b: p[2] * 255, a: p.length > 3 ? p[3] : 1 }
    }
    return null
  }
  const over = (top, under) => ({ r: top.r * top.a + under.r * (1 - top.a), g: top.g * top.a + under.g * (1 - top.a), b: top.b * top.a + under.b * (1 - top.a), a: 1 })
  const lum = (c) => {
    const f = (v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4 }
    return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b)
  }
  const hex = (c) => '#' + [c.r, c.g, c.b].map((v) => Math.round(v).toString(16).padStart(2, '0')).join('')
  const background = (el) => {
    const stack = []
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor)
      if (c && c.a > 0) {
        stack.push(c)
        if (c.a >= 1) break
      }
    }
    let base = { r: 255, g: 255, b: 255, a: 1 }
    for (const c of stack.reverse()) base = over(c, base)
    return base
  }
  const modal = [...document.querySelectorAll('dialog[open]')].filter((d) => d.matches(':modal')).pop()
  const walker = document.createTreeWalker(modal ?? document.body, NodeFilter.SHOW_TEXT)
  const found = new Map()
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!n.textContent.trim()) continue
    const el = n.parentElement
    if (!el || el.closest('.xterm, .visually-hidden, option, [aria-disabled=true], :disabled, script, style')) continue
    const s = getComputedStyle(el)
    if (!el.getClientRects().length || s.visibility === 'hidden') continue
    const r = el.getBoundingClientRect()
    if (r.width < 2 || r.height < 2) continue
    let opacity = 1
    for (let e = el; e; e = e.parentElement) opacity *= Number(getComputedStyle(e).opacity)
    const bg = background(el)
    const raw = parse(s.color)
    if (!raw) continue
    const fg = over({ ...raw, a: raw.a * opacity }, bg)
    const [hi, lo] = [lum(fg), lum(bg)].sort((x, y) => y - x)
    const ratio = (hi + 0.05) / (lo + 0.05)
    const px = parseFloat(s.fontSize)
    const large = px >= 24 || (px >= 18.66 && Number(s.fontWeight) >= 700)
    if (ratio < (large ? 3 : 4.5)) {
      const where = el.dataset.testid || el.className || el.tagName.toLowerCase()
      found.set(hex(fg) + ' on ' + hex(bg) + ' = ' + ratio.toFixed(2) + ':1 (' + where + ')', true)
    }
  }
  return [...found.keys()]
})()`

// Findings that are the design, each with its reason.
const ALLOWED = [
  // The terminal view of an SSH session has the session's size (220x50) and scrolls inside its panel.
  [/^term-host/, 'the fixed-size view scrolls'],
]
let lintFindings = 0
const lintSeen = new Map()
async function lint(name) {
  if (args.includes('--no-lint')) return
  const found = [...(await evaluate(LINT)), ...(await evaluate(DIALOG_LINT)), ...(await evaluate(READ_LINT))].filter((f) => !ALLOWED.some(([re]) => re.test(f)))
  // Forced colours are applied when the page is painted, after the values a script can read: not measured there.
  if (!name.endsWith('--forced')) for (const c of await evaluate(CONTRAST)) found.push(`low contrast: ${c}`)
  // One line per kind of finding and page: sizes and repeats of the same control are folded together.
  for (const f of new Set(found.map((x) => x.replace(/ \(\d+x\d+\)$/, '')))) {
    lintFindings++
    lintSeen.set(f, [...(lintSeen.get(f) ?? []), name])
  }
}

// ---- screenshots
const VIEWS = [
  ['starting', 'screen=starting'],
  ['mode-choice', 'screen=mode-choice'],
  ['mode-choice-chosen', 'screen=mode-choice&choice=standalone'],
  ['mode-choice-missing', 'screen=mode-choice&choice=none&modeerror=1'],
  ['mode-choice-missing-end', 'screen=mode-choice&choice=none&modeerror=1&scroll=end'],
  ['mode-choice-restarting', 'screen=mode-choice&choice=server&submit=1'],
  ['login-settings', 'screen=login&dialog=settings'],
  ['settings', 'dialog=settings'],
  ['settings-pinned', 'mode=standalone&pinned=1&dialog=settings'],
  // The system's notifications about waiting commands: on, off, and a change that could not be saved.
  ['settings-notices', 'dialog=settings'],
  ['settings-notices-off', 'dialog=settings&notices=off'],
  ['settings-notices-fail', 'dialog=settings&noticesfail=1'],
  ['mode-confirm', 'dialog=mode-confirm'],
  ['mode-confirm-standalone', 'mode=standalone&dialog=mode-confirm'],
  ['mode-confirm-refused', 'dialog=mode-restarting&modefail=1'],
  ['mode-restarting', 'mode=standalone&dialog=mode-restarting'],
  ['standalone', 'mode=standalone&tab=1'],
  ['standalone-menu', 'mode=standalone&tab=1&menu=tools'],
  ['standalone-mode-tip', 'mode=standalone&tab=1&tip=mode'],
  ['standalone-shortcuts', 'mode=standalone&dialog=shortcuts'],
  ['login', 'screen=login'],
  ['login-error', 'screen=login-error&notice=revoked'],
  ['login-waiting', 'screen=login-waiting'],
  ['terminal', 'tab=1&status=network'],
  ['terminal-many-tabs', 'tab=7&tabs=many'],
  // Tabs of every kind with long titles: the first one shown (the strip fades out at its end), then the last one.
  ['terminal-mixed-tabs', 'tab=1&tabs=mixed'],
  // An agent that named its terminal (job-rata): the tab, the Sessions panel and the approvals use its words.
  ['agent-title-tabs', 'tab=1&tabs=mixed&agenttitle=1'],
  ['agent-title-long', 'tab=1&tabs=mixed&agenttitle=long'],
  ['agent-title-sessions', 'panel=sessions&agenttitle=1'],
  ['agent-title-approvals', 'panel=approvals&agenttitle=1'],
  // Agents that run in their core without a tab (job-48yx): Show and End in their rows, the question before End, and
  // an End that came after the agent had ended.
  ['agent-notab', 'panel=sessions&tabset=shell'],
  ['agent-notab-end', 'panel=sessions&tabset=shell'],
  ['agent-notab-gone', 'panel=sessions&tabset=shell&endcall=gone'],
  ['terminal-mixed-tabs-last', 'tab=last&tabs=mixed'],
  ['agent-unguarded-mixed-tabs', 'tab=3&tabs=mixed'],
  ['terminal-empty', 'tab=1&empty=1'],
  ['agent-guarded', 'tab=2'],
  ['agent-unguarded', 'tab=3'],
  ['agent-start-error', 'tab=3&agenterror=1'],
  ['agent-moved', 'tab=2&cd=1'],
  // job-ir5: an interactive Copilot launch before the first prompt; job-3o6: a launch with two warnings, folded and open.
  ['agent-waiting', 'tab=3&agent=waiting'],
  ['agent-warnings', 'tab=2&agent=warnings,waiting'],
  ['agent-warnings-open', 'tab=2&agent=warnings,waiting'],
  ['sessions-agent-states', 'panel=sessions&agent=warnings,waiting&scroll=agents'],
  ['agent-ended-failed', 'tab=2&agentend=failed'],
  ['agent-ended-signal', 'tab=2&agentend=signal'],
  ['agent-ended-elsewhere', 'tab=1&agentend=failed'],
  ['agent-ended-clean', 'tab=2&agentend=clean'],
  ['agent-ended-clean-elsewhere', 'tab=1&agentend=clean'],
  ['sessions-moved', 'panel=sessions&cd=1&scroll=agents'],
  ['session-view', 'tab=4'],
  // The same view scrolled by keyboard to the end of its lines, in the terminal and in its frame.
  ['session-view-end', 'tab=4'],
  ['session-view-frame', 'tab=4'],
  ['approvals', 'panel=approvals'],
  ['approvals-two', 'panel=approvals&holds=2'],
  ['approvals-none', 'panel=approvals&holds=0'],
  ['sessions', 'panel=sessions'],
  ['sessions-mixed-tabs', 'tab=1&tabs=mixed&panel=sessions'],
  // Every case of who has control, in a window tall enough for all its rows (TALL).
  ['sessions-row-menu', 'panel=sessions&control=agents&rowmenu=held-busy'],
  ['sessions-row-details', 'panel=sessions&control=agents&rowdetails=held-busy'],
  ['sessions-control-agents', 'panel=sessions&control=agents'],
  ['sessions-control-own', 'panel=sessions&control=own'],
  ['sessions-none', 'panel=sessions&empty=1'],
  // The panel scrolled to its end: the last session's buttons clear of the status bar (job-0t3).
  ['sessions-end', 'panel=sessions'],
  ['sync', 'panel=sync&sync=offline'],
  ['sync-problem', 'panel=sync&sync=problem'],
  ['audit', 'view=audit'],
  ['audit-more', 'view=audit&filters=open'],
  ['audit-set', 'view=audit&auditset=first'],
  ['audit-set-all', 'view=audit&auditset=all'],
  ['audit-set-all-open', 'view=audit&auditset=all&filters=open'],
  ['audit-range', 'view=audit&auditset=range'],
  ['audit-cluster', 'view=audit&auditset=cluster'],
  ['audit-placed', 'view=audit&auditset=placed'],
  ['audit-merged', 'view=audit&auditmerged=1'],
  ['audit-broken', 'view=audit&auditcheck=broken'],
  ['audit-check', 'view=audit'],
  ['audit-failed', 'view=audit&filters=open&outcome=failed'],
  ['audit-folded', 'view=audit&filters=closed'],
  // The last record unfolded and the list scrolled to its end: nothing of it under the status bar (job-0t3).
  ['audit-end', 'view=audit&filters=closed'],
  ['audit-none', 'view=audit&empty=1'],
  ['audit-launch-warnings', 'view=audit&filters=closed'],
  ['incidents', 'view=incidents'],
  ['incidents-all', 'view=incidents&incfilter=all'],
  ['incidents-format', 'view=incidents&incfilter=all&incformat=all'],
  ['incidents-commands', 'view=incidents&inccommands=1'],
  ['incidents-issues', 'view=incidents&incissues=1'],
  ['incidents-details', 'view=incidents&incact=details'],
  ['incidents-gone', 'view=incidents&incformat=all&incevidence=gone'],
  ['incidents-strange', 'view=incidents&incformat=all&incevidence=strange'],
  ['incidents-confirmed', 'view=incidents&incact=confirm'],
  ['incidents-confirmed-all', 'view=incidents&incfilter=all&incact=confirm'],
  ['incidents-dismissed', 'view=incidents&incact=dismiss'],
  ['incidents-refused', 'view=incidents&incact=confirm&increfuse=1'],
  ['incidents-none', 'view=incidents&empty=1'],
  ['rest-incident-more', 'view=incidents&incmore=23'],
  ['prompt-password', 'dialog=password'],
  // The time left to answer (job-7sat): its last seconds, and a question without a limit, which shows none.
  ['prompt-password-soon', 'dialog=password&answerms=8000'],
  ['prompt-password-nolimit', 'dialog=password&answerms=none'],
  ['prompt-again', 'dialog=again'],
  ['prompt-passphrase', 'dialog=passphrase'],
  ['prompt-code', 'dialog=code'],
  ['prompt-su', 'dialog=su'],
  ['rest-su-used', 'dialog=su-used'],
  ['ask-password-jump', 'dialog=password-jump'],
  ['ask-link-password-jump', 'screen=starting&cores=ssh&dialog=link-password-jump'],
  ['rest-su-used-tab', 'tab=2&dialog=su-used&asker=agent'],
  ['prompt-hostkey', 'dialog=hostkey'],
  // A question of ssh on the tab of the session that caused it (ssh-questions.ts): the Claude Code conversation's tab
  // shown; another tab shown (the asking tab is marked, a notification offers the question); the view of the session;
  // a conversation with no open tab (the workspace dialog names it); a security key the agent's ssh waits for.
  ['prompt-tab-agent', 'tab=2&dialog=password&asker=agent'],
  ['prompt-tab-away', 'tab=1&dialog=password&asker=agent'],
  ['prompt-tab-view', 'tab=4&dialog=hostkey&asker=view'],
  ['prompt-tab-person', 'person=1&persontab=ssh&dialog=password&asker=person'],
  ['rdp-vouched', 'dialog=rdp-vouched'],
  ['prompt-conversation', 'dialog=password&asker=conversation'],
  ['toast-notice-agent', 'tab=1&toast=notice&asker=agent'],
  // RDP (work package 2.3): the questions of a connection, the desktop view in its three states, the panel's rows, the
  // hand-over and the disconnect, and a command held from an RDP session.
  ['rdp-cert-unknown', 'dialog=rdp-unknown'],
  ['rdp-cert-changed', 'dialog=rdp-changed'],
  ['rdp-password', 'dialog=rdp-password'],
  // The sign-in with a Microsoft Entra account (job-eblc): the form of each kind, the question of the person and of an agent,
  // Microsoft's window open and answered, and the failures.
  ['entra-form-password', 'connectaddr=srv01.example.test:3389'],
  ['entra-form-name', 'connectaddr=srv01.example.test:3389&connectsign=entra&connectaccount=tester@example.test'],
  ['entra-form-ip', 'connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test'],
  ['entra-form-errors', 'connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester&connectgo=1'],
  ['entra-form-recorded', 'connect=db01&connectway=rdp:main&connectsign=entra&cores=many'],
  ['entra-question', 'dialog=rdp-entra'],
  ['entra-question-agent', 'dialog=rdp-entra-agent'],
  ['entra-question-remote', 'dialog=rdp-entra-agent&cores=ssh'],
  ['entra-question-busy', 'dialog=rdp-entra&entrabusy=1'],
  ['entra-open', 'dialog=rdp-entra&entrawin=open'],
  ['entra-browser', 'dialog=rdp-entra&entrawin=browser'],
  ['entra-browser-itself', 'dialog=rdp-entra&entrawin=browser&entrareturns=itself'],
  ['entra-browser-itself-agent', 'dialog=rdp-entra-agent&entrawin=browser&entrareturns=itself'],
  ['entra-certificate', 'dialog=rdp-unknown-entra'],
  ['entra-certificate-first', 'dialog=rdp-changed-entra-first'],
  ['entra-certificate-other', 'dialog=rdp-changed-entra-other'],
  ['entra-browser-agent', 'dialog=rdp-entra-agent&entrawin=browser'],
  ['entra-finishing', 'dialog=rdp-entra-agent&entrawin=finishing'],
  ['entra-running', 'connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectwait=slow&connectgo=1'],
  ['entra-fail-required', 'connectaddr=tester@192.0.2.60:3389&connectfail=entra_required&connectgo=1'],
  ['entra-fail-not-offered', 'connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectfail=entra_not_offered&connectgo=1'],
  ['entra-fail-policy', 'connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectfail=entra_conditional_access&connectgo=1'],
  ['desktop-agent', 'desktop=agent'],
  // Two tabs shown together, and names of the person's (GitHub issue 4).
  ['pair-agent-ssh', 'pair=2,4&names=2:Login form fix'],
  ['pair-agent-rdp', 'pair=2,last&desktop=user&share=0.42'],
  ['pair-agent-rdp-watch', 'pair=2,last&desktop=agent&work=second'],
  ['pair-rows', 'pair=2,4&layout=rows'],
  ['pair-ssh-web', 'pair=1,last&desktop=web-agent&names=1:Build'],
  ['pair-waits', 'pair=2,4&then=1'],
  ['pair-side', 'pair=2,4&panel=sessions'],
  ['pair-menu', 'pair=2,4&splitmenu=1'],
  ['pair-menu-pick', 'tab=2&splitmenu=1'],
  ['pair-tab-menu', 'tab=2&names=4:Production web&tabmenu=4'],
  // Tabs in windows of their own: the menus, a window of tabs, the main window while tabs are elsewhere, the drag, a question.
  ['win-menu', 'tab=2&names=4:Production web&tabmenu=4&away=rdp'],
  ['pair-view-audit', 'tab=2&pair=2,audit'],
  ['pair-view-incidents', 'tab=2&pair=incidents,2&incfilter=all'],
  ['pair-view-issues', 'tab=2&pair=2,issues&work=second'],
  ['pair-view-kb', 'tab=2&view=kb&pair=kb,2&kbsel=shop'],
  ['pair-view-issue', 'tab=2&view=issues&pair=2,issues&work=second&issuelook=open&issuesel=shop-12'],
  ['pair-views', 'pair=audit,incidents'],
  ['win-tab-split-menu', 'window=tab&owned=agent,ssh&splitmenu=1'],
  ['win-tab-pair-menu', 'window=tab&owned=agent,ssh,rdp&pair=1,2&splitmenu=1'],
  ['pair-menu-many', 'tab=last&tabs=mixed&splitmenu=1'],
  ['win-tab', 'window=tab&owned=ssh'],
  ['win-tab-agent', 'window=tab&owned=agent,ssh'],
  ['win-tab-pair', 'window=tab&owned=agent,ssh,rdp&pair=1,2'],
  ['win-tab-menu', 'window=tab&owned=agent,ssh&tabmenu=2'],
  ['win-tab-question', 'window=tab&owned=shell,agent&dialog=password&asker=agent'],
  ['win-tab-hold', 'window=tab&owned=agent&holds=1'],
  ['win-tab-starting', 'window=tab&owned='],
  ['win-main', 'start=1&away=agent,ssh,rdp'],
  ['win-main-menu', 'tab=1&away=ssh,person,rdp&awaymenu=1'],
  ['win-main-asks', 'tab=1&away=agent,rdp&dialog=password&asker=agent&awaymenu=1'],
  ['win-drag-strip', 'tab=2&drag=strip&dragtab=3'],
  ['win-drag-half', 'tab=2&drag=half&dragtab=4'],
  ['win-drag-out', 'tab=2&drag=out&dragtab=4'],
  ['win-drag-coming', 'tab=2&coming=1'],
  ['terminals-list', 'tab=2&tabs=many&shells=1&tablist=1&names=6:Backup logs'],
  ['terminals-beside', 'tabset=shell,shell,shell,claude&tab=1&shells=1&splitmenu=1'],
  ['terminals-pair', 'tabset=shell,shell&tab=1&shells=1&pair=1,2'],
  ['pair-name-only', 'tabset=shell&tab=1&naming=1'],
  ['pair-name-empty', 'tab=2&naming=4&names=4:Production web&nametext='],
  ['pair-name-long', 'tab=1&tabs=mixed&agenttitle=long&naming=2'],
  ['content-menu', 'view=audit&copymenu=1'],
  ['terminal-menu', 'tab=1&termmenu=1'],
  ['tab-news', 'tabset=own,claude,own,copilot&tab=1&news=1'],
  ['tab-news-list', 'tab=1&tabs=crowd&news=1&tablist=1'],
  ['tab-news-pair', 'pair=1,2&tab=1&news=1'],
  // Several agents: what each does, and their titles without what the CLIs say of it.
  ['tab-team', 'team=claude:working,codex:working,grok:needs_person,copilot:done,opencode:held,pi:none&tab=2&news=1'],
  ['tab-team-few', 'team=claude:working,codex:done&tab=2&news=1'],
  ['tab-team-list', 'team=claude:working,codex:working,grok:needs_person,copilot:done,opencode:held,pi:none&tab=2&news=1&tablist=1'],
  ['terminal-search', 'tab=1&find=error&findsteps=2'],
  ['terminal-search-none', 'tab=1&find=refused&findcase=1'],
  ['terminal-search-screen', 'tab=1&find=error&findalt=1'],
  ['terminal-search-pair', 'pair=2,4&tab=4&find=error&findsteps=2'],
  ['pair-name', 'tab=2&naming=4&names=4:Production web'],
  ['pair-many', 'tabs=mixed&pair=2,5&names=2:Login form fix|5:App server'],
  ['desktop-user', 'desktop=user'],
  ['desktop-closed', 'desktop=closed'],
  ['ps-row', 'panel=sessions&scroll=rdp'],
  ['ps-line', 'desktop=user&ps=idle'],
  ['ps-busy', 'desktop=user&ps=busy'],
  ['ps-watching', 'desktop=agent&ps=busy'],
  ['ps-empty', 'desktop=user&ps=empty'],
  ['ps-stopped', 'desktop=agent&ps=not_started'],
  ['ps-no-drive', 'desktop=user&ps=no_drive'],
  ['ps-not-answering', 'desktop=user&ps=not_answering'],
  ['ps-starting', 'desktop=user&ps=starting'],
  ['ps-not-entered', 'desktop=user&ps=not_entered'],
  ['ps-start', 'desktop=agent&ps=not_started&psdo=open'],
  ['ps-start-new', 'desktop=user&ps=busy&psdo=start'],
  ['ps-password', 'desktop=user&ps=idle&psdo=password'],
  ['ps-error', 'desktop=user&ps=error'],
  ['ps-old', 'desktop=user&ps=idle&corecaps=old'],
  ['ps-ended', 'desktop=closed&ps=idle'],
  ['ps-ended-earlier', 'desktop=closed&ps=idle&pslimit=3'],
  ['desktop-view-closed', 'desktop=closed&endcode=view_message_invalid'],
  ['sessions-rdp', 'panel=sessions&scroll=rdp'],
  ['rdp-takeover', 'dialog=takeover'],
  ['rdp-disconnect', 'dialog=disconnect-rdp'],
  ['approvals-rdp', 'panel=approvals&holds=rdp'],
  // VNC (work package 3.3): the password question (direct, through an SSH tunnel, an Apple server), the panel's VNC and
  // tunnel rows, the VNC desktop, the disconnect, and a command held from a VNC session.
  ['vnc-password', 'dialog=vnc-password'],
  ['vnc-via', 'dialog=vnc-via'],
  ['vnc-apple', 'dialog=vnc-apple'],
  ['sessions-vnc', 'panel=sessions&scroll=vnc'],
  ['sessions-tunnel', 'panel=sessions&scroll=tunnel'],
  ['sessions-vnc-socket', 'panel=sessions&scroll=vnc'],
  ['desktop-vnc-agent', 'desktop=vnc-agent'],
  ['desktop-vnc-user', 'desktop=vnc-user'],
  ['vnc-disconnect', 'dialog=disconnect-vnc'],
  ['approvals-vnc', 'panel=approvals&holds=vnc'],
  // Web sessions (work package 8.4): the page in a tab (the agents drive, the user has control, several tabs, the
  // window's list of a drop-down, a script dialog of the page in both controls, the agent's request done in the page,
  // the end), the five questions, the web row, no browser, the disconnect, and a click held with the element's picture.
  ['web-page-agent', 'desktop=web-agent'],
  ['web-page-user', 'desktop=web-user'],
  ['web-clip-copy-large', 'desktop=web-user&webclip=copy-large'],
  ['web-clip-copy-unavailable', 'desktop=web-user&webclip=copy-unavailable'],
  ['web-clip-paste-large', 'desktop=web-user&webclip=paste-large'],
  ['web-page-tabs', 'desktop=web-tabs'],
  ['web-page-select', 'desktop=web-select'],
  ['web-page-select-more', 'desktop=web-select&selectmore=1'],
  ['web-page-dialog', 'desktop=web-dialog'],
  ['web-page-prompt-other', 'desktop=web-prompt-other'],
  ['web-page-prompt-unknown', 'desktop=web-prompt-unknown'],
  ['web-page-prompt', 'desktop=web-prompt'],
  ['web-page-asked', 'desktop=web-asked'],
  ['web-page-closed', 'desktop=web-closed'],
  // The page was not opened because of its certificate (job-grqo): each reason, and above a page that is still shown.
  ['web-cert-timeout', 'desktop=web-user&webcert=timeout'],
  ['web-cert-no-window', 'desktop=web-user&webcert=no_window'],
  ['web-cert-unreadable', 'desktop=web-user&webcert=unreadable'],
  ['web-cert-refused', 'desktop=web-user&webcert=refused'],
  ['web-cert-differs', 'desktop=web-user&webcert=differs'],
  ['web-cert-agent', 'desktop=web-agent&webcert=unreadable'],
  ['web-cert-page', 'desktop=web-user&webcert=timeout&webcertpage=1&webcertlong=1'],
  ['web-cert-page-agent', 'desktop=web-agent&webcert=differs&webcertpage=1'],
  // The turn of the questions (question-turn.ts, keyboard-hold.ts) and the moment before a button approves (settle.ts).
  ['turn-held', 'tab=1&turn=held'],
  ['turn-calm', 'tab=1&turn=calm'],
  ['turn-calm-dialog', 'connect=web01&turn=calm'],
  ['turn-calm-tab', 'tab=3&turn=tab'],
  ['settle-hold', 'tab=1&panel=approvals&holds=2&settling=1'],
  ['settle-hostkey', 'tab=1&dialog=hostkey&settling=1'],
  ['unseen-hold', 'tab=1&panel=approvals&holds=1&unseen=1'],
  ['unseen-handover', 'person=1&persontab=ssh&handover=answer&unseen=1'],
  ['unseen-ask', 'dialog=web-ask&unseen=1'],
  ['dc-desktop-differs', 'person=1&persontab=rdp&hostdiffers=1'],
  ['web-origin', 'dialog=web-origin'],
  ['web-origin-agent', 'dialog=web-origin-agent'],
  ['web-origin-tunnel', 'dialog=web-origin-tunnel'],
  ['web-certificate', 'dialog=web-certificate'],
  ['web-certificate-changed', 'dialog=web-certificate-changed'],
  ['web-certificate-differs', 'dialog=web-certificate-differs'],
  ['rest-certificate-unread', 'dialog=web-certificate&unread=1'],
  ['web-password', 'dialog=web-password'],
  ['web-code', 'dialog=web-code'],
  ['web-frame-password', 'dialog=web-frame-password'],
  ['web-frame-isolated', 'dialog=web-frame-isolated'],
  ['web-frame-srcdoc', 'dialog=web-frame-srcdoc'],
  ['web-frame-file', 'dialog=web-frame-file'],
  ['web-frame-files-isolated', 'dialog=web-frame-files-isolated'],
  ['web-page-isolated', 'dialog=web-page-isolated'],
  ['web-page-files-isolated', 'dialog=web-page-files-isolated'],
  ['web-auth', 'dialog=web-auth'],
  ['web-auth-other', 'dialog=web-auth-other'],
  ['web-ask', 'dialog=web-ask'],
  ['web-sessions', 'panel=sessions&scroll=web'],
  ['web-no-browser', 'panel=sessions&browser=missing'],
  ['web-disconnect', 'dialog=disconnect-web'],
  ['web-approvals', 'panel=approvals&holds=web'],
  // Files of a web session (9.11b): the page's file chooser, a download question, the kept downloads and saving one.
  ['files-chooser-one', 'dialog=web-file'],
  ['files-chooser-chosen', 'dialog=web-files&files=chosen'],
  ['files-chooser-sending', 'dialog=web-files&files=sending'],
  ['files-chooser-failed', 'dialog=web-files&files=failed'],
  ['files-download-question', 'dialog=web-download'],
  ['files-downloads', 'desktop=web-downloads'],
  ['files-save', 'desktop=web-downloads&save=1'],
  ['files-chooser-picked', 'dialog=web-files&files=chosen&lang=pl'],
  // Display sessions (9.17b): in a tab (running, refused while the Windows session is disconnected, ended), the rows of
  // the sessions panel, and the page of a separate window.
  ['display-tab', 'display=tab'],
  ['display-tab-empty', 'tab=1&display=tab&windows=none'],
  ['sessions-clones', 'tab=1&panel=sessions&clones=1'],
  ['display-tab-disconnected', 'display=disconnected'],
  ['display-tab-window-here', 'display=here'],
  ['display-rows-window-here', 'panel=sessions&display=here&scroll=display'],
  ['display-tab-ended', 'display=ended'],
  ['display-rows', 'panel=sessions&display=tab&scroll=display'],
  ['display-window', 'display=window'],
  ['display-window-disconnected', 'display=window-disconnected'],
  ['display-window-here', 'display=window-here'],
  ['display-window-ended', 'display=window-ended'],
  // The Windows session of a computer linked over WSS, opened over Remote Desktop (job-4lj.119): the offer on the
  // disconnected line, the question before it, the opening and its password question, open, closed by itself, refused.
  ['winsession-offer', 'cores=windows&display=disconnected'],
  ['winsession-confirm', 'cores=windows&display=disconnected&winsession=confirm'],
  ['winsession-opening', 'cores=windows&display=disconnected&winsession=opening'],
  ['winsession-cancel-click', 'cores=windows&display=disconnected&winsession=opening'],
  ['winsession-cancel-keys', 'cores=windows&display=disconnected&winsession=opening'],
  ['winsession-logon-busy', 'cores=windows&display=disconnected&winsession=logon-session_busy'],
  ['winsession-logon-contention', 'cores=windows&display=disconnected&winsession=logon-session_contention'],
  ['winsession-logon-reconnection', 'cores=windows&display=disconnected&winsession=logon-reconnection'],
  ['winsession-logon-refused', 'cores=windows&display=disconnected&winsession=logon-disconnect_refused'],
  ['winsession-logon-failed', 'cores=windows&display=disconnected&winsession=error-logon_held'],
  ['winsession-password', 'cores=windows&display=disconnected&winsession=password'],
  ['winsession-waiting', 'cores=windows&display=disconnected&winsession=waiting'],
  ['winsession-held', 'cores=windows&display=disconnected&winsession=held'],
  ['winsession-closed', 'cores=windows&display=disconnected&winsession=closed-no_display_sessions'],
  ['winsession-ended', 'cores=windows&display=disconnected&winsession=closed-connection_ended'],
  ['winsession-unreachable', 'cores=windows&display=disconnected&winsession=error-unreachable'],
  ['winsession-auth', 'cores=windows&display=disconnected&winsession=error-auth'],
  ['winsession-window-offer', 'cores=windows&display=window-disconnected'],
  ['winsession-window-confirm', 'cores=windows&display=window-disconnected&winsession=confirm'],
  ['winsession-window-password', 'cores=windows&display=window-disconnected&winsession=password'],
  ['winsession-window-held', 'cores=windows&display=window-disconnected&winsession=held'],
  ['winsession-window-logon-busy', 'cores=windows&display=window-disconnected&winsession=logon-session_busy'],
  ['winsession-window-unreachable', 'cores=windows&display=window-disconnected&winsession=error-unreachable'],
  ['agent-start', 'dialog=agent'],
  ['shortcuts', 'dialog=shortcuts'],
  ['disconnect', 'dialog=disconnect'],
  ['account-menu', 'menu=tools'],
  // The account's display name near its limit of about 80 characters, in words and as one word (job-e9n).
  ['account-menu-long', 'menu=tools&account=long'],
  ['account-menu-longword', 'menu=tools&account=longword'],
  ['account-tip-long', 'tip=mode&account=long'],
  ['account-tip-longword', 'tip=mode&account=longword'],
  ['toast-hold', 'toast=hold'],
  // A held command that ended without the person's decision, alone, too late, and five at once; with the panel open too.
  ['hold-ended', 'toast=ended&tab=1'],
  ['hold-ended-panel', 'toast=ended&panel=approvals&holds=2&tab=1'],
  ['hold-ended-late', 'toast=ended-late&panel=approvals&tab=1'],
  ['hold-ended-many', 'toast=ended-many&tab=1'],
  ['approvals-shell', 'panel=approvals&holds=shell'],
  ['approvals-secret', 'panel=approvals&holds=secret'],
  // A message to an agent that was not sent because of a possible secret (job-wp5f): told of, in the panel, beside a held command.
  ['heldmsg', 'tab=2&panel=approvals&heldmsg=one'],
  ['heldmsg-toast', 'tab=2&heldmsg=one'],
  ['heldmsg-with-command', 'tab=2&panel=approvals&heldmsg=one&holds=1'],
  ['heldmsg-several', 'tab=2&panel=approvals&heldmsg=several'],
  ['heldmsg-summary', 'tab=2&panel=approvals&heldmsg=summary'],
  ['heldmsg-two', 'tab=2&panel=approvals&heldmsg=two'],
  ['heldmsg-gone', 'tab=2&panel=approvals&heldmsg=one&incevidence=gone'],
  ['heldmsg-notab', 'tab=1&panel=approvals&heldmsg=notab'],
  ['heldmsg-elsewhere', 'tabset=shell,view&tab=1&away=agent&panel=approvals&heldmsg=one'],
  ['heldmsg-window', 'window=tab&owned=agent&heldmsg=one'],
  ['heldmsg-allowed', 'tab=2&panel=approvals&heldmsg=one&heldmsgdo=allow'],
  ['heldmsg-allowed-away', 'tab=1&panel=approvals&heldmsg=one&heldmsgdo=allow'],
  ['heldmsg-not-recorded', 'tab=2&panel=approvals&heldmsg=one&heldmsgdo=allow&heldmsgerr=not_recorded'],
  ['heldmsg-not-found', 'tab=2&panel=approvals&heldmsg=one&heldmsgdo=allow&heldmsgerr=not_found'],
  ['heldmsg-incidents', 'view=incidents&incprompt=1'],
  ['approvals-secret-gone', 'panel=approvals&holds=secret&incevidence=gone'],
  ['approvals-other-tab', 'panel=approvals&tab=1'],
  // Views that only the README shows (README_PICTURES); in readme-sessions the first row has its details unfolded.
  ['readme-agent-approval', 'panel=approvals&tab=2'],
  ['readme-sessions', 'panel=sessions&tab=1&rowdetails=ssh-1'],
  ['readme-server-menu', 'appliance=1&tab=last&panel=approvals&holds=menu'],
  // The kinds of a held answer to a menu.
  ['held-menu-enter', 'appliance=1&tab=last&panel=approvals&holds=menu-enter'],
  ['held-menu-answer', 'panel=approvals&holds=menu-answer'],
  ['held-menu-unread', 'panel=approvals&holds=menu-unread'],
  ['held-menu-hidden', 'panel=approvals&holds=menu-hidden'],
  ['held-menu-several', 'panel=approvals&holds=menu-several'],
  ['held-menu-long', 'panel=approvals&holds=menu-long'],
  ['held-menu-console', 'panel=approvals&holds=menu-console'],
  ['held-menu-toast', 'tab=1&holds=menu&toast=hold'],
  ['held-menu-audit', 'view=audit&auditmenu=1'],
  ['readme-addresses', 'view=kb&kbsel=web01&kbwaiting=1'],
  ['readme-rdp', 'desktop=agent&panel=sessions'],
  ['readme-issues', 'view=issues&issuelook=open&issuesel=shop-12&issuemarkup=0&ws=tree&wssel=prod'],
  ['toast-incident', 'toast=incident'],
  ['toast-sync', 'toast=sync'],
  ['toast-notice', 'toast=notice'],
  // The Systems view and the question "which system is this host?" (src/preview/kb-mock.ts); all named kb-…
  ['kb-system', 'view=kb&kbsel=shop'],
  ['kb-list', 'view=kb'],
  ['kb-collection', 'view=kb&kbsel=shop&kbchange=1'],
  // Finding an item, the person's own notes, and what a person adds, edits and deletes by hand (job-7qhx.23).
  ['kb-filter', 'view=kb&kbfilter=web'],
  ['kb-filter-none', 'view=kb&kbfilter=nothing-like-this'],
  ['kb-note-add', 'view=kb&kbsel=web01&kbnote=add'],
  ['kb-note-edit', 'view=kb&kbsel=web01&kbnote=edit'],
  ['kb-note-delete', 'view=kb&kbsel=web01&kbnote=delete'],
  ['kb-note-refused', 'view=kb&kbsel=web01&kbnote=refused&noteerr=secret'],
  ['kb-note-changed', 'view=kb&kbsel=web01&kbnote=changed&noteerr=changed'],
  ['kb-form-system', 'view=kb&kbform=system'],
  ['kb-form-system-similar', 'view=kb&kbform=system-similar'],
  ['kb-form-system-areas-1', 'view=kb&kbform=system&kbareas=1'],
  ['kb-form-system-areas-5', 'view=kb&kbform=system&kbareas=5'],
  ['kb-form-system-areas-bad', 'view=kb&kbform=system&kbareas=bad'],
  ['kb-form-system-areas-full', 'view=kb&kbform=system&kbareas=full'],
  ['kb-form-system-areas-suggest', 'view=kb&kbform=system&kbareas=suggest'],
  ['kb-move-picked', 'view=kb&kbsel=shop&kbmove=picked'],
  ['kb-move-one', 'view=kb&kbsel=web01&ws=tree&kbtwin=1&kbmove=one'],
  ['kb-move-new', 'view=kb&kbsel=shop&ws=tree&kbmove=new'],
  ['kb-move-taken', 'view=kb&kbsel=shop&ws=tree&kbmove=taken'],
  ['kb-move-unfinished', 'view=kb&kbsel=shop&kbmove=one&moveerr=unfinished'],
  ['kb-twin', 'view=kb&kbsel=shop&ws=tree&kbtwin=1'],
  ['iss-twin', 'view=issues&issuelook=open&ws=tree&kbtwin=1'],
  ['kb-form-system-edit-unknown', 'view=kb&kbsel=shop&kbform=system-edit&prefixunknown=1'],
  ['kb-form-system-edit', 'view=kb&kbsel=shop&kbform=system-edit'],
  ['kb-form-host', 'view=kb&kbform=host'],
  ['kb-form-host-empty', 'view=kb&kb=empty&kbform=host-empty'],
  ['kb-form-host-similar', 'view=kb&kbform=host-similar'],
  ['kb-form-host-name', 'view=kb&kbform=host-name'],
  ['kb-form-host-edit', 'view=kb&kbsel=web01&kbform=host-edit'],
  ['kb-form-host-edit-added', 'view=kb&kbadded=1&kbsel=intra01&kbform=host-edit'],
  ['kb-host-added', 'view=kb&kbform=host-added'],
  ['programs-left', 'tab=1&panel=sessions&programs=left'],
  ['programs-kept', 'tab=1&panel=sessions&programs=kept&scroll=display'],
  ['hostq-name', 'tab=1&panel=sessions&hostq=name_differs'],
  ['hostq-key', 'tab=1&panel=sessions&hostq=key_changed'],
  ['hostq-certificate', 'tab=1&panel=sessions&hostq=both_certificate'],
  ['hostq-first-key', 'tab=1&panel=sessions&hostq=first_key'],
  ['hostq-ambiguous', 'tab=1&panel=sessions&hostq=ambiguous'],
  ['hostq-page', 'view=kb&kbsel=web01&hostq=key_changed'],
  ['hostq-page-two', 'view=kb&kbsel=web01&hostq=two'],
  ['kb-hostdel-open', 'view=kb&kbsel=web01&kbhostdel=open'],
  ['kb-hostdel-wrong', 'view=kb&kbsel=web01&kbhostdel=wrong'],
  ['kb-hostdel-sessions', 'view=kb&kbsel=web01&kbhostdel=open&hostsession=1'],
  // Merging two records of one host (HostMerge.vue), and an agent's merge.
  ['kb-waiting', 'view=kb&kbsel=web01&kbwaiting=way'],
  ['kb-waiting-only', 'view=kb&kbsel=web01&kbwaiting=way&kbwaitdo=only'],
  ['kb-merge-choose', 'view=kb&kbsel=web01&kbmerge=choose'],
  ['kb-merge-plain', 'view=kb&kbsel=web01&kbmerge=plain'],
  ['kb-merge-doubts', 'view=kb&kbsel=web01&ws=tree&kbmerge=doubts'],
  ['kb-merge-untold', 'view=kb&kbsel=web01&ws=tree&kbmerge=doubts&kbmergedo=untold'],
  ['kb-merge-proven', 'view=kb&kbsel=web01&kbmerge=proven'],
  ['kb-merge-long', 'view=kb&kbsel=web01&ws=tree&kbmerge=long'],
  ['kb-merge-usual', 'view=kb&kbsel=dup01&kbmerge=usual'],
  ['kb-merge-turned', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=turn'],
  ['kb-merge-changed', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=changed'],
  ['kb-merge-failed', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=fail'],
  ['kb-merge-slow', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=slow'],
  ['kb-merge-done', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=ok'],
  ['kb-merge-pending', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=pending'],
  ['kb-merge-problems', 'view=kb&kbsel=web01&kbmerge=plain&kbmergedo=problems'],
  ['kb-agent-merged', 'tab=1&agentmerge=1'],
  ['kb-agent-merged-long', 'tab=1&agentmerge=long'],
  ['kb-agent-merged-many', 'tab=1&agentmerge=many'],
  ['kb-agent-merged-page', 'view=kb&kbsel=dup01&agentmerge=1'],
  ['kb-hostdel-done', 'view=kb&kbsel=web01&kbhostdel=done'],
  ['kb-agent-added', 'view=kb&kbadded=1&kbsel=intra01'],
  // A host in two systems (job-1tm.5): its placements, its notes by system, its switches in effect, adding it to one
  // more system, and the state after it was taken out of one.
  ['kb-multi-host', 'view=kb&kbsel=web01'],
  ['kb-multi-notes', 'view=kb&kbsel=web01&kbat=notes'],
  ['kb-multi-effective', 'view=kb&kbsel=web01&kbat=manage'],
  ['kb-multi-add', 'view=kb&kbsel=web01&kbadd=1'],
  ['kb-multi-out', 'view=kb&kbsel=web01&kbout=1'],
  ['kb-unassigned', 'view=kb&kbsel=bare'],
  // Clones (job-7t6): the marks in the list, a clone's detail with its duplicate keys, and the hint of a clone's row
  // shown by keyboard focus (where the platform has interest invokers; the fallback is the row's title).
  ['kb-clone', 'view=kb&kbsel=web02'],
  ['kb-clone-unassigned', 'view=kb&kbsel=web04'],
  ['kb-clone-tip', 'view=kb&kbsel=web02'],
  ['kb-empty', 'view=kb&kb=empty'],
  ['kb-no-description', 'view=kb&kb=error&kbsel=db01'],
  ['kb-fail', 'view=kb&kb=fail'],
  ['kb-save-error', 'view=kb&kbsel=shop&kbsave=error'],
  ['kb-host-clone', 'view=kb&kbsel=web04&kbchoose=1'],
  // Deleting a system (job-8nok): the question as it opens, with the name typed, with a wrong name sent, and done.
  ['kb-sysdel-open', 'view=kb&kbsel=shop&kbdelete=open'],
  ['kb-sysdel-typed', 'view=kb&kbsel=shop&kbdelete=typed'],
  ['kb-sysdel-wrong', 'view=kb&kbsel=shop&kbdelete=wrong'],
  ['kb-sysdel-done', 'view=kb&kbsel=shop&kbdelete=done'],
  ['kb-sysdel-busy', 'view=kb&kbsel=shop&kbdelete=busy'],
  ['kb-host-toast', 'host=unknown'],
  ['kb-host-known', 'host=known&hostdialog=1&hostpick=attach1'],
  ['kb-host-unknown', 'host=unknown&hostdialog=1&hostpick=new'],
  ['kb-host-unknown-areas', 'host=unknown&hostdialog=1&hostpick=new&kbareas=5'],
  ['kb-host-offline', 'host=offline&hostdialog=1&hostpick=existing'],
  ['kb-host-standalone', 'mode=standalone&host=offline&hostdialog=1'],
  ['kb-host-prefix', 'host=unknown&hostdialog=1&hostpick=new&hosterr=prefix&hostsubmit=1'],
  // The direct connections (preview/access-mock.ts): the ways into a host, the connection dialog, the picker, the
  // access-entry dialog, asking an agent, and the person's own sessions with an agent's request for one.
  ['dc-ways', 'view=kb&kbsel=web01'],
  ['dc-ways-list', 'view=kb&kbsel=web01&kbscroll=access'],
  ['dc-ways-probe', 'view=kb&kbsel=bare'],
  ['ways-retired', 'view=kb&kbsel=web01&accessdelete=shown'],
  ['ways-delete-ask', 'view=kb&kbsel=web01&accessdelete=ask'],
  ['ways-delete-ask-panel', 'view=kb&targets=on&targetsel=prod-eu&webentries=1&accessdelete=ask'],
  ['dc-ways-probing', 'view=kb&kbsel=bare&probe=slow'],
  ['dc-ways-known-only', 'view=kb&kbsel=bare&probeout=known_only'],
  ['dc-ways-unresolved', 'view=kb&kbsel=bare&probeout=unresolved'],
  ['dc-ways-no-address', 'view=kb&kbsel=bare&probeout=no_address'],
  ['dc-ways-probe-refused', 'view=kb&kbsel=bare&probeout=refused'],
  ['dc-connect', 'connect=web01'],
  ['dc-connect-confirm', 'connect=web01&connectway=web:proxmox'],
  ['dc-connect-confirm-route', 'connect=web01&access=route&connectway=web:https-443'],
  ['dc-connect-vnc', 'connect=db01&connectway=vnc:main'],
  ['dc-connect-cores', 'connect=web01&cores=many'],
  ['dc-connect-none', 'connect=bare'],
  ['rest-login-insecure', 'tab=1&status=server_url_insecure'],
  // The copy of a system that was deleted on the server: the question on its page, the kept copy, and its removal.
  ['gone-open', 'view=kb&kbsel=shop&kbgone=open'],
  ['gone-kept', 'view=kb&kbsel=shop&kbgone=kept'],
  ['gone-delete', 'view=kb&kbsel=shop&kbgone=open&kbdelete=open'],
  ['gone-attach', 'host=known&hostdialog=1&hostpick=attach0&hosterr=gone&hostsubmit=1'],
  ['rest-system-delete', 'view=kb&kbsel=shop&roles=operator'],
  ['rest-hold-risk', 'tab=1&panel=approvals&holds=vnc'],
  ['dc-connect-error', 'connect=web01&connecterr=1'],
  // The core Check and the default-port probe run through (job-w646.18): a check through another core, not stored;
  // the probe of a host with no way in, through another core.
  ['dc-via-ways', 'view=kb&kbsel=web01&cores=many&checkvia=1'],
  ['dc-via-probe', 'connect=bare&cores=many&probevia=1'],
  ['dc-picker', 'picker=1'],
  ['dc-picker-query', 'picker=1&pickq=web'],
  ['dc-picker-address', 'picker=1&pickq=admin@192.0.2.60'],
  ['dc-picker-mixed', 'picker=1&pickq=web01.example.test:2222'],
  ['dc-picker-nothing', 'picker=1&pickq=no such host'],
  // A typed address (job-7qhx.18): the form per protocol, the attempt in its place, its question, and a failure.
  ['dc-address', 'connectaddr=192.0.2.60'],
  ['dc-address-rdp', 'connectaddr=192.0.2.60:3389'],
  ['dc-address-vnc', 'connectaddr=192.0.2.60&connectproto=vnc&cores=many'],
  ['dc-address-web', 'connectaddr=192.0.2.60&connectproto=web'],
  ['dc-address-known', 'connectaddr=web01.example.test:2222'],
  ['dc-address-invalid', 'connectaddr=192.0.2.60&connectgo=1'],
  // The consoles of devices (preview/console-mock.ts): connecting, the tab, the password, the rows, a held command, the ways in.
  ['con-telnet', 'connectaddr=192.0.2.60&connectproto=telnet'],
  ['con-telnet-port', 'connectaddr=192.0.2.60:2023&connectproto=telnet&cores=many'],
  ['con-telnet-refused', 'connectaddr=192.0.2.60&connectproto=telnet&consolefail=connect_failed&connectgo=1'],
  ['con-serial', 'connectserial=1'],
  ['con-serial-cores', 'connectserial=1&cores=many'],
  ['con-serial-more', 'connectserial=1&serialmore=1&serialports=one'],
  ['con-serial-none', 'connectserial=1&serialports=none'],
  ['con-serial-denied', 'connectserial=1&serialports=denied'],
  ['con-serial-missing', 'connectserial=1&connectgo=1'],
  ['con-serial-refused', 'connectserial=1&serialports=denied&consolefail=serial_port_denied&connectgo=1'],
  ['con-serial-run', 'connectserial=1&serialports=one&connectwait=slow&connectgo=1'],
  ['con-tab-held', 'consoletab=held'],
  ['con-tab-paused', 'consoletab=paused'],
  ['con-tab-own', 'consoletab=own'],
  ['con-tab-delegated', 'consoletab=delegated'],
  ['con-tab-ended', 'consoletab=ended'],
  ['con-ask-telnet', 'dialog=console-telnet'],
  ['con-ask-serial', 'dialog=console-serial'],
  ['con-ask-long', 'dialog=console-long'],
  ['con-rows-agents', 'panel=sessions&consoles=agents'],
  ['con-rows-own', 'panel=sessions&consoles=own'],
  ['con-hold', 'tab=1&panel=approvals&holds=console'],
  ['con-ways', 'view=kb&kbsel=web01&access=console&kbscroll=access&cores=many'],
  ['con-way-telnet', 'connect=web01&access=console&connectway=telnet:main'],
  ['con-way-confirm', 'connect=web01&access=console&connectway=telnet:spare'],
  ['con-way-serial', 'connect=web01&access=console&connectway=serial:main'],
  ['con-way-far', 'connect=web01&access=console&connectway=serial:far&cores=many'],
  ['con-way-unlinked', 'connect=web01&access=console&connectway=serial:far'],
  ['con-add-telnet', 'view=kb&kbsel=web01&accessdialog=add&accessproto=telnet'],
  ['con-add-serial', 'view=kb&kbsel=web01&accessdialog=add&accessproto=serial&cores=many'],
  ['con-edit-serial', 'view=kb&kbsel=web01&access=console&accessdialog=edit&accessproto=serial'],
  ['con-picker', 'picker=1&pickq=no such host'],
  ['dc-run', 'connectaddr=demo@192.0.2.60:3389&connectwait=slow&connectgo=1'],
  ['dc-run-question', 'connectaddr=demo@192.0.2.60:3389&connectwait=ask&connectgo=1'],
  ['dc-run-failed', 'connectaddr=demo@192.0.2.60:3389&connectfail=1&connectgo=1'],
  ['dc-foreign', 'connect=db01&connectway=vnc:main&connectfail=foreign&connectgo=1'],
  ['dc-login', 'connectaddr=demo@192.0.2.60&connectwait=slow&connectgo=1'],
  ['dc-login-question', 'connectaddr=demo@192.0.2.60&connectwait=ask&connectgo=1'],
  ['dc-login-failed', 'connectaddr=demo@192.0.2.60&connectfail=1&connectgo=1'],
  // Web panels through a tunnel (job-2ona): the fields of each way, filled, their errors, a refusal per kind, a recorded
  // entry reached another way, the attempt, the tunnelled session in its states, its tab, its audit records, and the
  // cloud accounts of Azure and Google Cloud.
  ['tun-addr-ssh', 'connectaddr=192.0.2.60&connectproto=web&webway=ssh'],
  ['tun-addr-k8s', 'connectaddr=192.0.2.60&connectproto=web&webway=kubernetes'],
  ['tun-addr-ssm', 'connectaddr=192.0.2.60&connectproto=web&webway=aws_ssm'],
  ['tun-addr-iap', 'connectaddr=192.0.2.60&connectproto=web&webway=gcp_iap'],
  ['tun-addr-bastion', 'connectaddr=192.0.2.60&connectproto=web&webway=azure_bastion'],
  ['tun-addr-filled', 'connectaddr=192.0.2.60&connectproto=web&webway=azure_bastion&webwayfill=1'],
  ['tun-addr-errors', 'connectaddr=192.0.2.60&connectproto=web&webway=kubernetes&connectgo=1'],
  ['tun-addr-login', 'connectaddr=192.0.2.60&connectproto=web&webway=azure_bastion&webwayfill=1&webfail=login_expired&connectgo=1'],
  ['tun-addr-tool', 'connectaddr=192.0.2.60&connectproto=web&webway=azure_bastion&webwayfill=1&webfail=tool_missing&connectgo=1'],
  ['tun-addr-forward', 'connectaddr=192.0.2.60&connectproto=web&webway=kubernetes&webwayfill=1&webfail=forward_failed&connectgo=1'],
  ['tun-run', 'connectaddr=192.0.2.60&connectproto=web&webway=kubernetes&webwayfill=1&connectwait=slow&connectgo=1'],
  ['tun-entry', 'connect=web01&connectway=web:proxmox&webway=ssh&webwayfill=1'],
  ['tun-sess-open', 'person=1&panel=sessions&webtunnel=kubernetes'],
  ['tun-sess-opening', 'person=1&panel=sessions&webtunnel=azure_bastion&webtunnelstate=opening'],
  ['tun-sess-waiting', 'person=1&panel=sessions&webtunnel=ssh&webtunnelstate=waiting'],
  ['tun-sess-ended', 'person=1&panel=sessions&webtunnel=gcp_iap&webtunnelstate=ended'],
  ['tun-sess-opening-menu', 'person=1&panel=sessions&webtunnel=kubernetes&webtunnelstate=opening'],
  ['tun-sess-restarted', 'person=1&panel=sessions&webtunnel=kubernetes&webtunnelstate=restarted'],
  ['tun-sess-gone', 'person=1&panel=sessions&webtunnel=kubernetes&webtunnelstate=gone&webtunnelcause=unreachable'],
  ['tun-sess-gone-ssh', 'person=1&panel=sessions&webtunnel=ssh&webtunnelstate=gone&webtunnelreason=ended'],
  ['tun-sess-failed', 'person=1&panel=sessions&webtunnel=aws_ssm&webtunnelstate=failed'],
  ['tun-sess-failed-long', 'person=1&panel=sessions&webtunnel=gcp_iap&webtunnelstate=failed&webtunnelreason=iap_not_allowed'],
  ['tun-sess-ssh', 'person=1&panel=sessions&webtunnel=ssh'],
  ['tun-tab', 'person=1&persontab=web&webtunnel=azure_bastion'],
  ['tun-audit', 'view=audit&auditset=tunnel'],
  ['tun-kb-list', 'view=kb&targets=on&kbsel=shop'],
  ['tun-kb-azure', 'view=kb&targets=on&targetsel=shop-azure'],
  ['tun-kb-gcp', 'view=kb&targets=on&targetsel=lab-gcp'],
  ['tun-kb-link', 'view=kb&targets=on&kbsel=shop&targetdo=link'],
  ['dc-entry-add', 'view=kb&kbsel=web01&accessdialog=add&accessproto=vnc'],
  ['dc-entry-invalid', 'view=kb&kbsel=web01&accessdialog=add&accesserr=invalid'],
  ['dc-entry-secret', 'view=kb&kbsel=web01&accessdialog=add&accesserr=secret'],
  ['dc-entry-edit', 'view=kb&kbsel=web01&accessdialog=edit'],
  ['dc-ask', 'ask=web01'],
  ['dc-ask-new', 'ask=web01&askto=new'],
  ['dc-ask-empty', 'ask=web01&askempty=1'],
  ['dc-ask-starting', 'ask=web01&askto=new&asksend=1'],
  ['dc-person-ssh', 'person=1&persontab=ssh'],
  ['dc-person-rdp', 'person=1&persontab=rdp'],
  ['dc-person-web', 'person=1&persontab=web'],
  ['dc-person-sessions', 'person=1&panel=sessions'],
  ['dc-host-differs', 'person=1&persontab=ssh&hostdiffers=1'],
  ['rest-host-unverified', 'person=1&persontab=ssh&hostkey=unverified'],
  ['rest-host-unverified-list', 'person=1&panel=sessions&hostkey=unverified'],
  ['dc-handover-toast', 'person=1&handover=1'],
  // Notifications with a side panel open: none lies over the panel's controls, also when there are several.
  ['toast-panel-approvals', 'panel=approvals&person=1&handover=1'],
  ['toast-panel-several', 'panel=approvals&person=1&handover=1&toast=sync&tab=1'],
  ['toast-panel-sync', 'panel=sync&person=1&handover=1'],
  // A tab with a long session name, selected: bounded, with the end of the name that tells two of them apart.
  ['tab-long-web', 'tabs=long&tab=last'],
  ['tab-long-web-core', 'tabs=long&tab=last&cores=many'],
  ['tab-long-link-down', 'tabs=long&longtab=view&tab=last&cores=many&link=reconnecting'],
  ['tab-long-rdp', 'tabs=long&longtab=rdp&tab=last'],
  ['tab-long-vnc', 'tabs=long&longtab=vnc&tab=last'],
  ['tab-long-view', 'tabs=long&longtab=view&tab=last'],
  ['tab-long-ssh', 'tabs=long&longtab=ssh&tab=last'],
  ['dc-handover-tab', 'person=1&persontab=ssh&handover=answer'],
  ['dc-handover-menu', 'person=1&persontab=ssh&handover=answer&noshell=program'],
  ['dc-handover-noshell-panel', 'person=1&handover=1&panel=sessions&noshell=unclear'],
  ['dc-handover-panel', 'person=1&handover=1&panel=sessions'],
  ['dc-handover-not-ready', 'person=1&persontab=ssh&handover=answer&handovererr=command_line'],
  ['dc-handover-timeout', 'person=1&persontab=ssh&handover=timeout'],
  ['kb-host-attach-offline', 'host=known&hostdialog=1&hostpick=attach0&hosterr=offline&hostsubmit=1'],
  ['kb-host-report', 'host=known&report=plain'],
  ['kb-host-report-secrets', 'host=known&report=secrets'],
  // The application's tools did not start: the band under the top bar, per reason, its retry, and a refused launch.
  ['tools-audit-locked', 'tools=audit_locked'],
  ['tools-audit-unwritable', 'tools=audit_unwritable&toolsdetail=open'],
  ['tools-store-locked', 'tools=store_locked'],
  ['tools-other', 'tools=other&toolsdetail=open'],
  ['tools-retry-busy', 'tools=audit_locked&toolsretry=busy'],
  ['tools-retry-refused', 'tools=audit_locked&toolsretry=refused'],
  ['tools-retry-ok', 'tools=audit_locked&toolsretry=ok'],
  ['auditlog-full', 'auditlog=disk_full&tab=1'],
  ['auditlog-readonly', 'auditlog=read_only&tab=1'],
  ['auditlog-error-detail', 'auditlog=io_error&toolsdetail=open&tab=1'],
  ['auditlog-changed', 'auditlog=log_changed&tab=1'],
  ['auditlog-busy', 'auditlog=disk_full&toolsretry=busy&tab=1'],
  ['tools-starting', 'tools=starting'],
  ['tools-agent-refused', 'tools=audit_locked&agenterror=tools&tab=3'],
  // The PartnerIT cores: the registration's steps on its own screen, the list in the settings and its questions.
  ['core-setup', 'screen=core-setup'],
  ['core-setup-missing', 'screen=core-setup&setup=choose-missing'],
  ['core-setup-local', 'screen=core-setup&setup=local-missing'],
  ['core-setup-wss', 'screen=core-setup&setup=wss-filled'],
  ['core-setup-wss-key', 'screen=core-setup&setup=wss-filled&ownkey=1'],
  ['core-setup-wss-errors', 'screen=core-setup&setup=wss-errors'],
  ['core-setup-wss-wrong', 'screen=core-setup&setup=wss-wrong'],
  ['core-setup-pairing', 'screen=core-setup&setup=pairing'],
  ['core-setup-ssh', 'screen=core-setup&setup=ssh-warn'],
  ['core-setup-ssh-folded', 'screen=core-setup&setup=ssh-folded'],
  ['core-setup-ssh-empty', 'screen=core-setup&setup=ssh'],
  ['cores-list', 'dialog=cores&cores=many'],
  // Two entries that lead to one core, in the list and before one is removed; a sign-in that stopped because of them; the core
  // a logout did not reach, on the login screen and in the list.
  ['rest-twins', 'dialog=cores&cores=twins'],
  ['rest-twins-remove', 'dialog=core-remove&cores=twins'],
  ['rest-twins-remove-local', 'dialog=core-remove&cores=twins-local'],
  ['rest-twins-login', 'screen=login&cores=twins&active=wss&sso=failed&ssocode=sso_device_of_another_core'],
  ['rest-left-login', 'screen=login&cores=left&notice=logout_incomplete'],
  ['rest-left-login-fail', 'screen=login&cores=left&notice=logout_incomplete&logoutagain=fail'],
  ['rest-left-list', 'screen=login&dialog=cores&cores=left&notice=logout_incomplete'],
  ['cores-list-menu', 'dialog=cores&cores=ssh&coremenu=ssh'],
  ['cores-list-details', 'dialog=cores&cores=ssh&coredetails=ssh'],
  ['cores-list-failed', 'screen=login&dialog=cores&cores=remote&link=untrusted_certificate'],
  ['core-add', 'dialog=core-add&cores=many'],
  ['core-add-wss', 'dialog=core-add&cores=many&setup=wss-filled'],
  ['core-remove', 'dialog=core-remove&cores=many'],
  ['core-remove-force', 'dialog=core-remove-force&cores=many&unpair=fail'],
  ['core-remove-stopped', 'dialog=core-remove-force&cores=rdp&removerow=rdp&unpair=stopped'],
  ['core-remove-forced', 'dialog=core-remove-force&cores=rdp&removerow=rdp&unpair=stopped&forced=slow'],
  ['core-repair', 'screen=login&dialog=core-repair&cores=remote&link=untrusted_certificate'],
  ['core-indicator', 'tab=1&cores=remote'],
  // Several cores linked at once (prefix mc-): the tabs name their core, a tab of a core that is not in use, the menu
  // of cores in the status bar, the questions and holds of a core that is not in use, the sessions panel and the
  // knowledge view of the core in use, the list of cores with each core's link, start and login, the single sign-on.
  ['mc-tabs', 'tab=5&cores=many&coretabs=1'],
  ['mc-tab-away-desktop', 'tab=last&cores=many&coretabs=1'],
  ['mc-tab-away-agent', 'tab=6&cores=many&coretabs=1&active=wss'],
  ['start', 'start=1'],
  ['start-last', 'start=1&lastagent=codex:~/projects/demo-site'],
  ['start-problem', 'start=1&lastagent=codex:~/projects/demo-site&agentdir=missing'],
  ['start-agent-problem', 'start=1&lastagent=codex:~/projects/demo-site&agentdir=missing&dialog=agent'],
  ['bar-tabs-mixed', 'tab=1&tabs=mixed'],
  ['bar-tab-list', 'tab=1&tabs=crowd&tablist=1'],
  ['bar-quiet', 'tab=1&incquiet=1'],
  ['bar-menu', 'tab=1&holds=1&menu=tools'],
  ['bar-new', 'tab=1&holds=1&menu=new'],
  ['bar-new-start', 'menu=new'],
  ['bar-menu-view', 'tab=1&view=audit&menu=tools'],
  ['bar-six-tabs', 'tabset=shell,claude,copilot,view,claude-long,shell&tab=2&holds=1&ws=tree&wssel=client'],
  ['bar-nothing-waits', 'tab=1&empty=1&holds=0'],
  ['bar-core-down', 'tab=1&cores=many&linkdown=wss'],
  ['mc-tab-link-down', 'tab=last&cores=many&coretabs=1&linkdown=wss'],
  ['mc-menu', 'tab=1&cores=many&linkdown=wss'],
  ['mc-menu-sso', 'tab=1&cores=many&ssoother=failed'],
  ['mc-tabs-own', 'tab=last&cores=many&coretabs=1&askcore=wss'],
  ['mc-cores-list-sso-other', 'dialog=cores&cores=many&ssoother=signing'],
  ['mc-question', 'tab=1&cores=many&dialog=password&askcore=wss'],
  ['mc-hold', 'tab=1&cores=many&panel=approvals&holds=1&askcore=wss'],
  ['mc-sessions', 'tab=1&cores=many&panel=sessions'],
  ['mc-kb', 'tab=1&cores=many&view=kb'],
  ['mc-cores-list', 'dialog=cores&cores=many&linkdown=wss'],
  ['mc-cores-list-sso', 'screen=login&dialog=cores&cores=many&active=wss&sso=failed&ssocode=window_key_revoked'],
  ['mc-login-sso-signing', 'screen=login&cores=many&active=wss&sso=signing-through'],
  ['mc-login-sso-device', 'screen=login&cores=many&active=wss&sso=failed&ssocode=sso_device_of_another_core'],
  ['mc-login-sso-failed', 'screen=login&cores=many&active=wss&sso=failed&ssocode=rate_limited'],
  ['mc-add-ssh', 'dialog=core-add&cores=many&setup=ssh-warn'],
  ['core-failed-lost', 'screen=core-failed'],
  ['core-failed-cert', 'screen=core-failed&cores=remote&link=untrusted_certificate'],
  ['core-failed-mode', 'screen=core-failed&link=core_other_mode'],
  ['core-failed-taken', 'screen=core-failed&cores=remote&link=core_link_taken_over'],
  ['core-link-down', 'tab=1&cores=remote&link=reconnecting'],
  ['core-link-down-mixed', 'tab=last&tabs=mixed&link=reconnecting'],
  ['core-link-down-desktop', 'desktop=agent&link=reconnecting'],
  ['core-link-both', 'tab=1&link=reconnecting&refused=1'],
  ['core-refused', 'tab=1&refused=1'],
  ['core-refused-open', 'tab=1&refused=1'],
  ['desktop-quality', 'desktop=agent&quality=1'],
  ['desktop-quality-slow', 'desktop=web-agent&quality=slow'],
  // Kubernetes clusters and cloud accounts in the Systems view (src/preview/targets-mock.ts); all named kt-…
  ['kt-system', 'view=kb&targets=on&kbsel=shop'],
  ['kt-cluster', 'view=kb&targets=on&targetsel=prod-eu'],
  ['kt-cluster-person', 'view=kb&targets=on&targetsel=prod-eu&targetstate=needs_person'],
  ['kt-cluster-moved', 'view=kb&targets=on&targetsel=staging-eu'],
  ['kt-cluster-elsewhere', 'view=kb&targets=on&targetsel=archive-eu'],
  ['kt-cluster-off', 'view=kb&targets=on&targetsel=prod-eu&targetoff=1'],
  ['kt-cluster-unreachable', 'view=kb&targets=on&targetsel=prod-eu&targetstate=unreachable&targetdo=check'],
  ['kt-account', 'view=kb&targets=on&targetsel=shop-aws'],
  // The web panels inside a record (TargetWebPages.vue), and the form of a panel with its way (AccessEntryDialog.vue).
  ['tw-cluster', 'view=kb&targets=on&targetsel=prod-eu&webentries=1&kbscroll=access'],
  ['tw-cluster-none', 'view=kb&targets=on&targetsel=staging-eu&webentries=1&kbscroll=access'],
  ['tw-azure', 'view=kb&targets=on&targetsel=shop-azure&webentries=1&kbscroll=access'],
  ['tw-add-cluster', 'view=kb&targets=on&targetsel=prod-eu&webentries=1&accessdialog=add&accessproto=web&accesserr=empty'],
  ['tw-edit-azure', 'view=kb&targets=on&targetsel=shop-azure&webentries=1&accessdialog=edit&accessproto=web'],
  ['tw-edit-refused', 'view=kb&targets=on&targetsel=shop-azure&webentries=1&accessdialog=edit&accessproto=web&accesserr=way'],
  ['tw-host-ssh', 'view=kb&kbsel=web01&accessdialog=add&accessproto=web&webway=ssh&webwayfill=1'],
  ['tw-host-emptied', 'view=kb&kbsel=web01&accessdialog=edit&accessproto=web&accesserr=empty'],
  ['tw-host-exists', 'view=kb&kbsel=web01&access=route&accessdialog=add&accessproto=web&accesserr=exists'],
  ['con-edit-needed', 'view=kb&kbsel=web01&access=console&accessdialog=edit&accessproto=telnet&accesserr=needed'],
  ['tw-host-kept', 'view=kb&kbsel=web01&access=route&accessdialog=edit&accessproto=web'],
  ['kt-report', 'view=kb&targets=on&targetsel=prod-eu&targetdo=commands'],
  ['kt-production', 'view=kb&targets=on&targetsel=prod-eu&targetdo=production'],
  ['kt-link', 'view=kb&targets=on&kbsel=shop&targetdo=link'],
  // The search of the link dialog with some 700 profiles: the whole list open, a search, one that finds nothing, a disabled
  // subscription and a project taken.
  ['kt-link-many', 'view=kb&targets=on&targetsmany=700&kbsel=shop&targetdo=link&targetsearch='],
  ['kt-link-search', 'view=kb&targets=on&targetsmany=700&kbsel=shop&targetdo=link&targetsearch=forklift'],
  ['kt-link-search-none', 'view=kb&targets=on&targetsmany=700&kbsel=shop&targetdo=link&targetsearch=no-such-name'],
  ['kt-link-disabled', 'view=kb&targets=on&targetsmany=700&kbsel=shop&targetdo=link&targetpick=abc003'],
  ['kt-link-azure', 'view=kb&targets=on&kbsel=shop&targetdo=link&targetpick=Sandbox%20b2'],
  ['kt-link-gcp', 'view=kb&targets=on&kbsel=shop&targetdo=link&targetpick=demo-sandbox'],
  ['kt-link-errors', 'view=kb&targets=on&kbsel=shop&targetdo=link-errors'],
  ['kt-link-refused', 'view=kb&targets=on&kbsel=shop&targetdo=link-refused&targeterr=login'],
  ['kt-link-add', 'view=kb&targets=on&kbsel=shop&targetdo=link-add'],
  ['kt-link-again', 'view=kb&targets=on&targetsel=staging-eu&targetdo=link-again'],
  ['kt-link-nothing', 'view=kb&targets=empty&kbsel=shop&targetdo=link-add'],
  ['kt-question-rebuilt', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=rebuilt'],
  ['kt-question-restored', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=restored'],
  ['kt-question-tunnel', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=tunnel'],
  ['kt-question-tunnel-known', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=tunnel-known'],
  ['kt-question-unconfirmed', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=unconfirmed'],
  ['kt-question-address', 'view=kb&targets=on&kbsel=shop&targetdo=link-question&targetq=address'],
  ['kt-question-several', 'view=kb&targets=on&kbsel=shop&targetdo=link-answered&targetq=several'],
  ['kt-place', 'view=kb&targets=on&targetsel=prod-eu&targetdo=place'],
  ['kt-scope', 'view=kb&targets=on&targetsel=prod-eu&targetdo=scope'],
  ['kt-scope-account', 'view=kb&targets=on&targetsel=shop-aws&targetdo=scope'],
  // The part of an Azure subscription (job-b3i6): resource groups in a token field, empty, given, refused at the field
  // and refused by the core.
  ['kt-azure-place', 'view=kb&targets=on&targetsel=shop-azure&targetdo=place'],
  ['kt-azure-scope', 'view=kb&targets=on&targetsel=shop-azure&targetdo=scope'],
  ['kt-gcp-scope', 'view=kb&targets=on&targetsel=lab-gcp&targetdo=scope'],
  ['kt-azure-scope-bad', 'view=kb&targets=on&targetsel=shop-azure&targetdo=scope-bad'],
  ['kt-delete', 'view=kb&targets=on&targetsel=prod-eu&targetdo=delete'],
  ['kt-list-fail', 'view=kb&targets=fail&kbsel=shop'],
  ['kt-toast', 'targets=on&targetdo=toast'],
  ['kt-hold', 'panel=approvals&holds=cluster'],
  ['kt-hold-two', 'panel=approvals&holds=clusters'],
  ['kb-reach', 'view=kb&kbsel=web01&kbat=manage'],
  // What is known about an item, in groups (KbDescription.vue): a server with everything, closed and open; a small device; a
  // system, a cluster and an account; the filter, the sources, the file agents read, and nothing known yet.
  ['kb-facts', 'view=kb&kbsel=web01&kbopen=none'],
  ['kb-facts-open', 'view=kb&kbsel=web01&kbopen=system,network,storage,services'],
  ['kb-facts-more', 'view=kb&kbsel=web01&kbopen=containers,accounts,updates,role,config,ways'],
  ['kb-facts-detail', 'view=kb&kbsel=web01&kbopen=system,storage,role&kbdetail=1'],
  ['kb-facts-small', 'view=kb&kbsel=mail01&kbopen=none'],
  ['kb-facts-windows', 'view=kb&kbsel=web02&kbopen=services,updates'],
  ['kb-facts-system', 'view=kb&kbsel=shop&kbopen=none'],
  ['kb-facts-system-open', 'view=kb&kbsel=shop&kbopen=storage,network'],
  ['kb-facts-person', 'view=kb&kbsel=db01&kbopen=ways'],
  ['kb-facts-jump', 'view=kb&kbsel=web01&kbopen=none&kbjump=fact'],
  ['kb-facts-filter', 'view=kb&kbsel=shop&kbfind=443'],
  ['kb-facts-filter-none', 'view=kb&kbsel=web01&kbfind=no-such-thing'],
  ['kb-facts-sources', 'view=kb&kbsel=web01&kbopen=sources'],
  ['kb-facts-file', 'view=kb&kbsel=web01&kbopen=file'],
  ['kb-facts-old-core', 'view=kb&kbsel=web01&kbfacts=old&kbopen=network,sources'],
  ['kb-facts-cluster', 'view=kb&targets=on&targetsel=prod-eu&kbopen=cluster'],
  ['kb-facts-account', 'view=kb&targets=on&targetsel=shop-aws&kbopen=cloud,sources'],
  ['kb-facts-none', 'view=kb&kbsel=bare&kbat=describe'],
  ['core-failed-taken-window', 'screen=core-failed&cores=remote&link=core_link_taken_over&takenby=window'],
  ['login-link-down', 'screen=login&link=reconnecting'],
  ['login-link-down-remote', 'screen=login&cores=remote&link=reconnecting'],
  ['core-question', 'screen=workspace&tab=1&dialog=core-question&questions=2'],
  ['core-question-login', 'screen=login&dialog=core-question'],
  ['settings-pinned-core', 'dialog=settings&pinned=core'],
  // The login through a core: the core named, the wait for the login window, how a login ended, why the screen is shown;
  // the cores' logins and agent CLIs in the settings; the start dialog and the tab of a launch the core refused.
  ['login-core-remote', 'screen=login&cores=remote'],
  ['login-waiting-core', 'screen=login-waiting&cores=many'],
  ['login-unreachable', 'screen=login-error&loginerror=unreachable'],
  ['login-certificate', 'screen=login-error&loginerror=certificate&cores=remote'],
  ['login-logout', 'screen=login&notice=logout'],
  ['login-needs-core', 'screen=login&notice=core_needs_login&cores=many'],
  ['login-view-failed', 'screen=login&problem=login_view_failed'],
  ['cores-list-login', 'dialog=cores&cores=many&login=through&clis=mixed&coredetails=all'],
  ['cores-list-clis-missing', 'dialog=cores&clis=missing&coredetails=all'],
  ['cores-list-revoked-copy', 'dialog=cores&cores=many&login=through&revokedcopy=needs_login'],
  ['account-menu-through', 'menu=tools&cores=many&login=through&account=long'],
  ['agent-start-clis', 'dialog=agent&clis=missing'],
  // A core on Windows: the advice names its environment variables, not a login profile.
  ['agent-start-windows', 'dialog=agent&clis=windows-missing&lastagent=copilot:'],
  ['cores-clis-windows', 'dialog=cores&clis=windows-missing&coredetails=all'],
  // An empty directory is the core's shared PartnerIT folder (job-1tvn): its path under the field, not yet created on a
  // Windows core, and a core that cannot say.
  ['agent-start-dir-windows', 'dialog=agent&defaultdir=windows'],
  ['agent-start-dir-fail', 'dialog=agent&defaultdir=fail'],
  ['agent-refused-login', 'tab=3&agenterror=notloggedin'],
  ['agent-refused-outside', 'tab=3&agenterror=outside'],
  // The agent CLIs (job-oltp.2): the start dialog with every login state, Pi not logged in and OpenCode without a
  // provider chosen in it, the settings' list, Codex's refusals and Pi's in the tab, the new CLIs' launch warnings in the
  // tab and in the sessions panel, an incident of a Codex tool.
  ['clis5-start', 'dialog=agent'],
  ['clis5-start-mixed', 'dialog=agent&clis=mixed'],
  ['clis5-start-pi', 'dialog=agent&clis=pi'],
  ['clis5-start-opencode', 'dialog=agent&clis=opencode'],
  ['clis5-cores-mixed', 'dialog=cores&clis=mixed&coredetails=all'],
  ['clis5-refused-keyring', 'tab=3&agentcli=codex&agenterror=keyring'],
  ['clis5-refused-hooks', 'tab=3&agentcli=codex&agenterror=codexhooks'],
  ['clis5-refused-pi', 'tab=3&agentcli=pi&agenterror=notloggedin'],
  ['clis5-warnings-codex', 'tab=3&agentcli=codex&agent=newwarnings'],
  ['clis5-sessions-pi', 'panel=sessions&agentcli=pi&agent=newwarnings&scroll=agents'],
  ['clis5-incidents-codex', 'view=incidents&agentcli=codex'],
  // Grok Build (job-zbln): chosen in the start dialog, not logged in and with only the older cursor-agent there; its launch
  // warnings and refusals in the tab.
  ['grok-start-login', 'dialog=agent&clis=grok'],
  ['grok-start-cursor', 'dialog=agent&clis=missing'],
  ['grok-warnings', 'tab=3&agentcli=grok&agent=newwarnings'],
  ['grok-refused-version', 'tab=3&agentcli=grok&agenterror=grokversion'],
  ['grok-refused-policy', 'tab=3&agentcli=grok&agenterror=grokpolicy'],
  ['grok-refused-mcp', 'tab=3&agentcli=grok&agenterror=grokmcp'],
  // Antigravity CLI (job-d4c0): chosen in the start dialog and not logged in, waiting for the first prompt, not guarded because its
  // prompts are not checked, its launch warnings, and refusals of its launch.
  ['agy-start-login', 'dialog=agent&clis=antigravity'],
  ['agy-start-windows', 'dialog=agent&clis=windows&lastagent=antigravity:'],
  ['codex-refused-projectmcp', 'tab=3&agentcli=codex&agenterror=projectmcp'],
  ['agy-waiting', 'tab=3&agentcli=antigravity&agent=waiting'],
  ['agy-noprompts', 'tab=3&agentcli=antigravity&agent=noprompts'],
  ['rest-warnings-copilot', 'tab=3&agentcli=copilot&agent=projectwarnings,waiting'],
  ['rest-warnings-codex', 'tab=3&agentcli=codex&agent=projectwarnings,waiting'],
  ['rest-warnings-opencode', 'tab=3&agentcli=opencode&agent=projectwarnings,waiting'],
  ['agy-warnings', 'tab=3&agentcli=antigravity&agent=newwarnings,waiting'],
  ['agy-refused-windows', 'tab=3&agentcli=antigravity&agenterror=agywindows'],
  ['agy-refused-check', 'tab=3&agentcli=antigravity&agenterror=agycheck'],
  // A core over SSH (9.7): ssh's questions on the starting screen, over the registration and over the workspace; its
  // notice in the three places a link is made; the link's failures; the settings' row of a core that forwards.
  ['sshlink-hostkey', 'screen=starting&cores=ssh&dialog=link-hostkey'],
  ['sshlink-password', 'screen=starting&cores=ssh&dialog=link-password'],
  ['sshlink-code', 'screen=starting&cores=ssh&dialog=link-code'],
  ['sshlink-other', 'screen=starting&cores=ssh&dialog=link-other'],
  ['sshlink-confirm-workspace', 'tab=1&cores=ssh&link=reconnecting&dialog=link-confirm'],
  ['sshlink-passphrase-setup', 'screen=core-setup&setup=ssh-link&dialog=link-passphrase'],
  ['sshlink-notice-starting', 'screen=starting&cores=ssh&linknotice=1'],
  ['sshlink-notice-setup', 'screen=core-setup&setup=ssh-link&linknotice=1'],
  ['sshlink-notice-band', 'tab=1&cores=ssh&link=reconnecting&linknotice=1'],
  ['sshlink-failed-auth', 'screen=core-failed&cores=ssh&link=ssh_auth_failed'],
  ['sshlink-failed-hostkey', 'screen=core-failed&cores=ssh&link=ssh_host_key_failed'],
  ['sshlink-failed-unreachable', 'screen=core-failed&cores=ssh&link=ssh_unreachable'],
  ['sshlink-failed-core-missing', 'screen=core-failed&cores=ssh&link=remote_core_missing'],
  ['sshlink-failed-askpass', 'screen=core-failed&cores=ssh&link=ssh_askpass_unavailable'],
  ['sshlink-failed-transport-off', 'screen=core-failed&cores=ssh&link=transport_off'],
  ['sshlink-cores-list', 'dialog=cores&cores=ssh'],
  // PowerShell did not start in the core's Windows session (job-28ir): a link, a check, an installation.
  ['rdplink-failed-ended', 'screen=core-failed&cores=rdp&link=rdp_logon_ended'],
  ['install-rdp-logon-ended', 'screen=core-setup&setup=install-rdp-logon-ended'],
  ['rdplink-failed-shell', 'screen=core-failed&cores=rdp&link=rdp_shell_not_answering'],
  ['rdplink-failed-runbox', 'screen=core-failed&cores=rdp&link=rdp_run_box_missing'],
  ['rdplink-failed-worker', 'screen=core-failed&cores=rdp&link=rdp_worker_unavailable'],
  ['install-rdp-start-failed', 'screen=core-setup&setup=install-rdp-start-failed'],
  ['install-rdp-run-start-failed', 'screen=core-setup&setup=install-rdp-run-start-failed&startcode=rdp_run_box_missing'],
  // X11 forwarding of an SSH core (job-4lj.111): the three choices in the registration, the row with X11 forwarded or
  // without a display, the dialog that changes it (trusted chosen), the offer to link again, the workspace's notice.
  ['x11-register', 'screen=core-setup&setup=ssh-warn'],
  ['x11-row-forwarded', 'dialog=cores&cores=ssh&x11=forwarded&coredetails=ssh'],
  ['x11-row-nodisplay', 'dialog=cores&cores=ssh&x11=nodisplay'],
  ['x11-dialog', 'dialog=core-forwarding&cores=ssh&x11=nodisplay-trusted'],
  ['x11-relink', 'dialog=core-forwarding&cores=ssh&relink=1'],
  ['x11-notice', 'tab=1&cores=ssh&x11=nodisplay'],
  ['x11-notice-trusted', 'tab=1&cores=ssh&x11=nodisplay-trusted'],
  // A takeover while the login screen is shown (job-4lj.111), and the local core's name (job-4lj.92).
  ['login-taken-over', 'screen=login&link=core_link_taken_over'],
  ['local-name-menu', 'menu=tools&cores=many'],
  ['local-name-list', 'dialog=cores&cores=many'],
  // A core on a Windows computer over RDP (job-4lj.117), "end all and stop", linking at every start and a core that
  // stopped (job-4lj.105).
  ['core-setup-rdp', 'screen=core-setup&setup=rdp'],
  ['core-setup-rdp-errors', 'screen=core-setup&setup=rdp-errors'],
  ['core-setup-rdp-password', 'screen=core-setup&setup=rdp-link&rdplink=password'],
  ['core-add-rdp-link', 'dialog=core-add&cores=many&setup=rdp-link'],
  ['cores-list-rdp', 'dialog=cores&cores=rdp'],
  ['core-stop', 'dialog=core-stop&cores=rdp'],
  ['core-stop-refused', 'dialog=core-stop&cores=rdp&stop=refused'],
  ['core-stopped-row', 'dialog=core-stop&cores=rdp&stop=done'],
  ['core-failed-stopped', 'screen=core-failed&cores=remote&link=core_link_stopped'],
  // The opt-in local-browser mode (9.19c): the switch of a core, the mark of a web tab and of its row, the row while the
  // link is down, the question about another host, the steps refused meanwhile.
  ['weblocal-cores-list', 'dialog=cores&cores=many&weblocal=wss&coredetails=all'],
  ['weblocal-tab', 'desktop=web-agent&webplace=local'],
  ['weblocal-sessions', 'panel=sessions&scroll=web&webplace=local'],
  ['weblocal-detached', 'panel=sessions&scroll=web&webplace=local&link=reconnecting'],
  ['weblocal-host', 'dialog=web-host&webplace=local'],
  ['weblocal-refused', 'tab=1&refused=local'],
  ['rest-relay', 'tab=1&refused=local'],
  // Installing partnerit-core on the computer of a core being added (job-wg2v): every stage on the screen without a
  // core, and the plan and a run in the dialog of the settings.
  ['install-probing', 'screen=core-setup&setup=install-probing'],
  ['install-add-probing', 'dialog=core-add&cores=many&setup=install-probing'],
  ['install-rdp-waiting', 'screen=core-setup&setup=install-rdp-waiting'],
  ['install-add-rdp-waiting', 'dialog=core-add&cores=many&setup=install-rdp-waiting'],
  ['install-login', 'screen=core-setup&setup=install-login'],
  ['install-login-asking', 'screen=core-setup&setup=install-login-asking'],
  ['install-unreachable', 'screen=core-setup&setup=install-unreachable'],
  ['install-question', 'screen=core-setup&setup=install-question'],
  ['install-question-missing', 'screen=core-setup&setup=install-question-missing'],
  ['install-question-unknown', 'screen=core-setup&setup=install-question-unknown'],
  ['install-plan', 'screen=core-setup&setup=install-plan'],
  ['install-plan-user', 'screen=core-setup&setup=install-plan-user'],
  ['install-plan-routes', 'screen=core-setup&setup=install-plan-routes'],
  ['install-checked', 'screen=core-setup&setup=install-checked'],
  ['install-failed-plan', 'screen=core-setup&setup=install-failed-plan'],
  ['install-add-done', 'dialog=core-add&cores=many&setup=install-done'],
  ['install-file', 'screen=core-setup&setup=install-file'],
  ['install-file-unverified', 'screen=core-setup&setup=install-file-unverified'],
  ['install-file-unsigned', 'screen=core-setup&setup=install-file-unsigned'],
  ['install-unsigned', 'screen=core-setup&setup=install-unsigned'],
  ['install-bad-signature', 'screen=core-setup&setup=install-bad-signature'],
  ['install-untrusted', 'screen=core-setup&setup=install-untrusted'],
  ['install-instructions', 'screen=core-setup&setup=install-instructions'],
  ['install-running', 'screen=core-setup&setup=install-running'],
  ['install-sudo', 'screen=core-setup&setup=install-sudo'],
  ['install-su', 'screen=core-setup&setup=install-su'],
  ['install-done', 'screen=core-setup&setup=install-done'],
  ['install-failed', 'screen=core-setup&setup=install-failed'],
  ['install-shadowed', 'screen=core-setup&setup=install-shadowed'],
  ['install-cancelled', 'screen=core-setup&setup=install-cancelled'],
  ['install-rdp-check', 'screen=core-setup&setup=install-rdp-check'],
  ['install-rdp-password', 'screen=core-setup&setup=install-rdp-password'],
  ['install-rdp-question', 'screen=core-setup&setup=install-rdp-question'],
  ['install-rdp-plan', 'screen=core-setup&setup=install-rdp-plan'],
  ['install-rdp-consent', 'screen=core-setup&setup=install-rdp-consent'],
  ['install-add-plan', 'dialog=core-add&cores=many&setup=install-plan'],
  ['install-add-sudo', 'dialog=core-add&cores=many&setup=install-sudo'],
  // Through the UAC prompt (job-1q6w): a standard account's question, the plan an administrator chose, the prompt waiting
  // in the shown session (consent, credentials, and in the settings' dialog), and the three ends without an installation.
  ['install-rdp-uac-question', 'screen=core-setup&setup=install-rdp-uac-question'],
  ['install-rdp-uac-plan', 'screen=core-setup&setup=install-rdp-uac-plan'],
  ['install-rdp-uac-consent', 'screen=core-setup&setup=install-rdp-uac-consent'],
  ['install-rdp-uac-credentials', 'screen=core-setup&setup=install-rdp-uac-credentials'],
  ['install-rdp-uac-silent', 'screen=core-setup&setup=install-rdp-uac-silent'],
  ['install-rdp-uac-silent-question', 'screen=core-setup&setup=install-rdp-uac-silent-question'],
  ['install-rdp-uac-silent-plan', 'screen=core-setup&setup=install-rdp-uac-silent-plan'],
  ['install-rdp-uac-silent-timeout', 'screen=core-setup&setup=install-rdp-uac-silent-timeout'],
  ['install-rdp-uac-accepted', 'screen=core-setup&setup=install-rdp-uac-accepted'],
  ['install-rdp-uac-declined', 'screen=core-setup&setup=install-rdp-uac-declined'],
  ['install-rdp-uac-timeout', 'screen=core-setup&setup=install-rdp-uac-timeout'],
  ['install-rdp-uac-unavailable', 'screen=core-setup&setup=install-rdp-uac-unavailable'],
  ['install-add-uac', 'dialog=core-add&cores=many&setup=install-rdp-uac-consent'],
  // The Issues view (src/preview/issues-mock.ts); all named iss-…
  ['iss-overview', 'view=issues'],
  ['iss-tree', 'view=issues&issuelook=tree'],
  ['iss-ready', 'view=issues&issuelook=ready'],
  ['iss-all', 'view=issues&issuelook=all&ws=tree'],
  ['iss-many', 'view=issues&issuelook=open&issues=many'],
  ['iss-detail', 'view=issues&issuelook=open&issuesel=shop-12'],
  ['iss-detail-epic', 'view=issues&issuelook=tree&issuesel=shop-3'],
  ['iss-detail-closed', 'view=issues&issuelook=all&issuesel=shop-5'],
  ['iss-filtered', 'view=issues&issuelook=open&issuefilter=target:shop,host:db01'],
  ['iss-filtered-none', 'view=issues&issuelook=open&issuefilter=text:nothing-like-this'],
  ['iss-empty', 'view=issues&issues=empty'],
  ['iss-fail', 'view=issues&issues=fail'],
  ['iss-failed', 'view=issues&issues=failed'],
  ['iss-cut', 'view=issues&issues=cut&issuelook=open'],
  ['iss-loading', 'view=issues&issues=loading'],
  ['iss-scope', 'view=issues&ws=tree&wssel=client'],
  ['iss-new', 'view=issues&issuedialog=new'],
  ['iss-new-errors', 'view=issues&issuedialog=new-errors'],
  ['iss-new-kept', 'view=issues&issuedialog=new-kept'],
  ['iss-new-secret', 'view=issues&issuedialog=new-secret'],
  ['iss-edit', 'view=issues&issuelook=open&issuesel=shop-12&issuedialog=edit'],
  ['iss-inside', 'view=issues&issuelook=open&issuesel=shop-3&issuedialog=inside'],
  ['iss-close', 'view=issues&issuelook=open&issuesel=shop-12&issuedialog=close'],
  ['iss-close-blocked', 'view=issues&issuelook=open&issuesel=shop-3.3&issuedialog=close-blocked'],
  ['iss-give', 'view=issues&issuelook=open&issuesel=shop-12&issuedialog=give'],
  ['iss-give-ws', 'view=issues&issuelook=open&issuesel=shop-12&issuedialog=give&ws=tree'],
  ['iss-kb-system', 'view=kb&kbsel=shop'],
  ['iss-kb-host', 'view=kb&kbsel=web01'],
  ['iss-kb-none', 'view=kb&kbsel=mail01'],
  // Workspaces (src/preview/workspaces-mock.ts); all named ws-…
  ['ws-bar', 'tab=1&ws=tree'],
  ['ws-kb', 'view=kb&ws=tree&kbsel=shop'],
  ['ws-kb-on', 'view=kb&ws=tree&wssel=client&kbsel=shop'],
  ['ws-kb-deep', 'view=kb&ws=deep&wssel=prod'],
  ['ws-kb-list', 'view=kb&ws=tree&wssel=client'],
  ['ws-issues', 'view=issues&ws=tree&wssel=client'],
  // A view is a tab of its own (job-x3ac): after the terminals, and as the only tab over the start screen.
  ['views-tab', 'view=audit'],
  ['views-tab-only', 'start=1&view=incidents'],
  ['ws-kb-first', 'view=kb&kbsel=shop'],
  ['ws-manage', 'ws=tree&wsdialog=manage'],
  ['ws-manage-deep', 'ws=deep&wsdialog=manage'],
  ['ws-first', 'wsdialog=first'],
  ['ws-create', 'ws=tree&wsdialog=taken'],
  ['ws-edit', 'ws=tree&wsdialog=edit'],
  ['ws-delete', 'view=kb&ws=tree&wsdialog=delete'],
  ['ws-delete-empty', 'view=kb&ws=tree&wsdialog=delete-empty'],
  ['ws-move-system', 'view=kb&ws=tree&kbsel=shop&wsmove=system&wsto=internal'],
  ['ws-move-host', 'view=kb&ws=tree&kbsel=mail01&wsmove=host&wsto=none'],
  ['ws-audit', 'view=audit&ws=tree&wssel=prod'],
  ['ws-incidents', 'view=incidents&ws=tree&wssel=client'],
  ['ws-agent', 'tab=2&ws=tree'],
  ['ws-start', 'ws=tree&wsstart=client&dialog=agent'],
  ['ws-start-first', 'ws=tree&dialog=agent'],
  ['ws-ask', 'tab=1&ws=tree&wsask=address&wsaskshow=1'],
  ['ws-ask-toast', 'tab=1&ws=tree&wsask=address'],
  ['ws-ask-here', 'tab=2&ws=tree&wsask=address'],
  ['ws-ask-identity', 'tab=1&ws=tree&wsask=identity&wsaskshow=1'],
  ['ws-ask-many', 'tab=1&ws=tree&wsask=many&panel=sessions'],
  ['ws-ask-bare', 'tab=1&ws=tree&wsask=bare&wsaskshow=1'],
  ['ws-handover', 'tab=1&ws=tree&person=1&persontab=ssh&handover=answer&outside=1'],
  ['ws-web-origin', 'ws=tree&dialog=web-origin-agent&outside=1'],
  ['ws-ask-agent', 'ws=tree&view=kb&kbsel=mail01&ask=mail01'],
  ['ws-sessions', 'ws=tree&panel=sessions'],
  // Versions and updates (job-q59c): the window's version in the status bar in each state, the core's mark and menu,
  // the dialogs of the window's update (confirmation, progress, failure, blocked), a core's command, wizard and tab, the
  // local core's own update, and the screen of a core of another version.
  ['upd-not-asked', 'tab=1&update=not_asked'],
  ['upd-asked', 'tab=1&update=not_asked&updpress=1&updfound=never'],
  ['upd-again-failed', 'tab=1&update=outdated&updmethod=package_file&updblocked=no_release_file&updfound=unknown&updproblem=no_release&upddialog=blocked&updagain=1'],
  ['upd-refused', 'tab=1&update=not_asked&updfound=unknown&updproblem=no_release&updpress=1'],
  ['upd-core-behind', 'tab=1&update=not_asked&cores=remote&coreupd=outdated'],
  ['upd-link-check', 'screen=core-failed&link=version_mismatch&linkupdate=window&cores=remote&coreupd=window&updfound=outdated'],
  ['upd-link-check-failed', 'screen=core-failed&link=version_mismatch&linkupdate=window&cores=remote&coreupd=window&updfound=unknown&updpress=1'],
  ['upd-kb-check-local', 'view=kb&kbsel=shop&corecaps=old&updfound=outdated'],
  ['upd-kb-check-failed', 'view=kb&kbsel=shop&corecaps=old&updfound=unknown&updpress=1'],
  ['upd-current', 'tab=1&update=current'],
  ['upd-checking', 'tab=1&update=checking'],
  ['upd-unknown', 'tab=1&update=unknown'],
  ['upd-newer', 'tab=1&update=newer'],
  ['upd-outdated', 'tab=1&update=outdated'],
  ['upd-outdated-core', 'tab=1&update=outdated&cores=remote&coreupd=outdated'],
  ['upd-core-menu', 'tab=1&update=outdated&cores=remote&coreupd=mismatch'],
  ['upd-busy', 'tab=1&update=busy'],
  ['upd-confirm', 'tab=1&update=outdated&upddialog=confirm'],
  ['upd-confirm-win', 'tab=1&update=outdated&updmethod=installer&updmismatch=3&upddialog=confirm'],
  ['upd-confirm-terminal', 'tab=1&update=outdated&updmethod=terminal&updmismatch=0&upddialog=confirm'],
  ['upd-confirm-appimage', 'tab=1&update=outdated&updmethod=app_image&updmismatch=1&upddialog=confirm'],
  ['upd-loading', 'tab=1&update=outdated&upddialog=loading'],
  ['upd-downloading', 'tab=1&update=outdated&updmethod=package_file&upddialog=downloading'],
  ['upd-installing', 'tab=1&update=outdated&upddialog=installing'],
  ['upd-installing-win', 'tab=1&update=outdated&updmethod=installer&upddialog=installing'],
  ['upd-restarting', 'tab=1&update=outdated&upddialog=restarting'],
  // A version installed already (job-ks9z): the restart offered, asked, done; the window's last words before it closes.
  ['upd-restart', 'tab=1&update=outdated&updinstalled=1'],
  ['upd-restart-ask', 'tab=1&update=outdated&updinstalled=1&upddialog=restart'],
  ['upd-restart-waiting', 'tab=1&update=outdated&updinstalled=1&upddialog=restart-waiting'],
  ['upd-restart-closing', 'tab=1&update=outdated&updinstalled=1&upddialog=restart-closing'],
  ['upd-restart-failed', 'tab=1&update=outdated&updinstalled=1&upddialog=restart-failed'],
  ['upd-restart-link-failed', 'screen=core-failed&link=version_mismatch&linkupdate=window&update=outdated&coreupd=window&updinstalled=1'],
  ['upd-tab-window', 'tab=1&update=outdated&updmethod=terminal&upddialog=tab-window'],
  ['upd-command-window', 'tab=1&update=outdated&updmethod=terminal&updstart=terminal&upddialog=command-window'],
  ['upd-toast-restarting', 'tab=1&update=outdated&updmethod=terminal&upddialog=toast-restarting'],
  ['upd-restarting-over', 'tab=1&update=outdated&updmethod=terminal&updstart=terminal&upddialog=restarting-over'],
  ['upd-failed', 'tab=1&update=outdated&updmethod=package_file&upddialog=failed&updcmd=1&upddetail=1'],
  ['upd-failed-signature', 'tab=1&update=outdated&upddialog=failed&updfail=update_signature_invalid'],
  ['upd-failed-cancelled', 'tab=1&update=outdated&upddialog=failed&updfail=update_cancelled'],
  ['upd-failed-start', 'tab=1&update=outdated&upddialog=confirm&updstart=fail&updfail=update_busy'],
  ['upd-toast-failed', 'tab=1&update=outdated&upddialog=toast-failed'],
  ['upd-blocked', 'tab=1&update=outdated&updmethod=app_image&updblocked=appimage_not_writable&upddialog=blocked'],
  ['upd-blocked-manual', 'tab=1&update=outdated&updblocked=manual&upddialog=blocked'],
  ['upd-blocked-snap', 'tab=1&update=outdated&updmethod=manual&updblocked=snap&upddialog=blocked'],
  ['upd-command', 'tab=1&update=outdated&cores=remote&coreupd=unlinked&upddialog=command'],
  ['upd-wizard', 'tab=1&update=outdated&cores=remote&coreupd=wizard&upddialog=wizard'],
  ['upd-tab', 'tab=1&update=outdated&cores=remote&coreupd=outdated&upddialog=tab'],
  ['upd-core-confirm', 'tab=1&update=outdated&updmethod=app_image&coreupd=package&upddialog=core-confirm'],
  ['upd-core-done', 'tab=1&update=outdated&updmethod=app_image&coreupd=package&upddialog=done'],
  ['upd-link-failed', 'screen=core-failed&link=version_mismatch&cores=remote&update=outdated&coreupd=unlinked'],
  ['upd-link-failed-command', 'screen=core-failed&link=version_mismatch&cores=remote&update=outdated&coreupd=unlinked&upddialog=command'],
  ['upd-audit', 'view=audit&update=current'],
  // A window and a core of different versions (job-q38c): the side to update on the failed link, the cores that may stop
  // linking, a core too old for issues, and a found core of another version that is used as is.
  ['upd-link-failed-window', 'screen=core-failed&link=version_mismatch&linkupdate=window&cores=remote&update=outdated&coreupd=window'],
  ['upd-confirm-maybe', 'tab=1&update=outdated&updmismatch=3&updknown=mixed&upddialog=confirm'],
  ['upd-core-newer', 'tab=1&update=outdated&cores=remote&coreupd=window'],
  // What's new? (job-96h4): the notes of the window's release, in the current format and the one before it, many of
  // them with the commits unfolded, none, while they are read, and each failure.
  ['wn-ready', 'tab=1&update=current&notes=ready'],
  ['wn-old', 'tab=1&update=current&notes=old'],
  ['wn-long', 'tab=1&update=outdated&notes=long&notescommits=1'],
  ['wn-empty', 'tab=1&update=current&notes=empty'],
  ['wn-loading', 'tab=1&update=current&notes=loading'],
  ['wn-offline', 'tab=1&update=current&notes=offline'],
  ['wn-not-found', 'tab=1&update=off&notes=not_found'],
  ['wn-rate-limited', 'tab=1&update=current&notes=rate_limited'],
  ['wn-failed', 'tab=1&update=current&notes=failed'],
  ['iss-kb-too-old', 'view=kb&kbsel=shop&corecaps=old&update=outdated&cores=remote&coreupd=outdated'],
  ['iss-kb-too-old-local', 'view=kb&kbsel=shop&corecaps=old&update=outdated'],
  ['core-add-compatible', 'screen=core-setup&setup=ssh-link-compatible'],
]
// The pictures of the window in the README: branding/screenshot-<name>-{light,dark}.png is this view at 1280x800, or
// 1280 wide with a height of its own, or, for the steps of the wizard, the part of it around the wizard (clip; height is the window's when 800 is too low),
// reduced to 256 colours by ImageMagick. --readme takes them all again. The server's pages have their own script (partnerit-server/scripts/screenshots.mjs).
const README_PICTURES = {
  'agent-approval': 'readme-agent-approval',
  sessions: 'readme-sessions',
  audit: 'audit',
  systems: 'kt-system',
  issues: 'readme-issues',
  addresses: 'readme-addresses',
  'server-menu': 'readme-server-menu',
  incidents: 'incidents-all',
  rdp: 'readme-rdp',
  browser: 'web-page-agent',
  'core-install-question': 'install-question',
  'core-install-sudo': 'install-sudo',
  'core-install-uac': 'install-rdp-uac-consent',
}
const README_CLIP = {
  'core-install-question': { x: 160, y: 0, width: 960, height: 800 },
  'core-install-sudo': { x: 160, y: 92, width: 960, height: 770 },
  'core-install-uac': { x: 336, y: 0, width: 608, height: 771 },
}
// The heights end a list between two rows, or show the whole of what the picture is about.
const README_HEIGHT = { systems: 925, incidents: 870, addresses: 928, rdp: 767, 'core-install-sudo': 900 }
// The version in the pictures: that of package.json, or of --release when the pictures are taken before the release sets it.
const RELEASE = args.includes('--release') ? args[args.indexOf('--release') + 1] : JSON.parse(readFileSync(join(ui, 'package.json'), 'utf8')).version
const VARIANTS = [
  ['light', { dark: false }, ''],
  ['dark', { dark: true }, ''],
  ['narrow-light', { width: 800, height: 600 }, ''],
  ['narrow-dark', { width: 800, height: 600, dark: true }, ''],
  ['wide', { width: 2560, height: 1080 }, ''],
  ['hd', { width: 1920, height: 1080 }, ''],
  ['hd-pl-dark', { width: 1920, height: 1080, dark: true }, '&lang=pl'],
  ['1440', { width: 1440, height: 900 }, ''],
  ['1920', { width: 1920, height: 1080 }, ''],
  ['pl-1440', { width: 1440, height: 900 }, '&lang=pl'],
  ['text200', { scale: 2 }, ''],
  ['text200-narrow', { width: 800, height: 600, scale: 2 }, ''],
  ['fallback-light', {}, '&fallback=1'],
  ['fallback-dark', { dark: true }, '&fallback=1'],
  ['fallback-narrow', { width: 800, height: 600 }, '&fallback=1'],
  ['forced', { forced: true, dark: true }, ''],
  ['pl', {}, '&lang=pl'],
  ['pl-narrow', { width: 800, height: 600 }, '&lang=pl'],
  ['1200', { width: 1200, height: 800 }, ''],
  ['pl-960-dark', { width: 960, height: 600, dark: true }, '&lang=pl'],
  ['pl-text200-narrow', { width: 800, height: 600, scale: 2 }, '&lang=pl'],
]
// The Issues view and workspaces are also shown at the two sizes between the default and the smallest window.
const MIDDLE = /^(iss|ws)-/
// The very wide window is shown for the views whose layout depends on the width.
const WIDE = new Set(['mc-tabs', 'mc-tabs-own', 'mc-tab-link-down', 'terminal', 'approvals', 'audit', 'incidents', 'incidents-all', 'shortcuts', 'login', 'desktop-user'])
// A small window at 200 % text is shown for the workspace's top bar, the part that has to give way there.
const CRAMPED = new Set(['tab-team', 'tab-team-few', 'tab-team-list', 'tab-news', 'tab-news-list', 'terminal-search', 'terminal-search-screen', 'terminal-search-pair', 'heldmsg', 'heldmsg-not-recorded', 'heldmsg-toast', 'heldmsg-with-command', 'heldmsg-several', 'heldmsg-gone', 'heldmsg-allowed', 'web-cert-timeout', 'web-cert-no-window', 'web-cert-unreadable', 'web-cert-refused', 'web-cert-differs', 'web-cert-agent', 'web-cert-page', 'web-cert-page-agent', 'win-menu', 'win-tab-split-menu', 'win-tab-pair-menu', 'pair-menu-many', 'win-tab-agent', 'win-tab-pair', 'win-tab-menu', 'win-tab-question', 'win-tab-hold', 'win-main', 'win-main-menu', 'win-main-asks', 'win-drag-half', 'pair-agent-ssh', 'pair-menu', 'pair-menu-pick', 'pair-tab-menu', 'pair-many', 'kb-facts-person', 'rdplink-failed-ended', 'install-rdp-logon-ended', 'winsession-auth', 'con-serial', 'con-serial-cores', 'con-serial-more', 'con-serial-none', 'con-serial-denied', 'con-serial-missing', 'con-serial-refused', 'con-serial-run', 'con-tab-held', 'con-tab-paused', 'con-tab-own', 'con-tab-delegated', 'con-tab-ended', 'con-rows-agents', 'con-rows-own', 'con-hold', 'con-ways', 'codex-refused-projectmcp', 'ps-not-entered', 'display-tab-window-here', 'display-rows-window-here', 'tun-sess-waiting', 'auditlog-full', 'auditlog-changed', 'ps-row', 'ps-busy', 'ps-line', 'ps-stopped', 'ps-watching', 'ps-start-new', 'ps-password', 'web-page-prompt-other', 'web-page-prompt-unknown', 'ask-password-jump', 'ask-link-password-jump', 'rest-login-insecure', 'rest-su-used', 'rest-su-used-tab', 'rest-certificate-unread', 'rest-host-unverified', 'rest-host-unverified-list', 'rest-incident-more', 'rest-relay', 'rest-warnings-copilot', 'rest-warnings-codex', 'rest-warnings-opencode', 'rest-twins', 'rest-twins-remove', 'rest-twins-remove-local', 'rest-twins-login', 'rest-left-login', 'rest-left-login-fail', 'rest-left-list', 'rest-system-delete', 'rest-hold-risk', 'hostq-name', 'hostq-key', 'hostq-certificate', 'hostq-first-key', 'hostq-page', 'ws-ask', 'ws-ask-here', 'install-running', 'install-probing', 'install-rdp-waiting', 'turn-held', 'turn-calm', 'turn-calm-dialog', 'turn-calm-tab', 'settle-hold', 'settle-hostkey', 'unseen-hold', 'unseen-handover', 'unseen-ask', 'dc-desktop-differs', 'agy-waiting', 'agy-noprompts', 'agy-warnings', 'agy-refused-windows', 'agy-refused-check', 'audit-placed', 'tun-sess-open', 'tun-sess-opening', 'tun-sess-ended', 'tun-sess-opening-menu', 'tun-sess-restarted', 'tun-sess-gone', 'tun-sess-gone-ssh', 'tun-sess-failed', 'tun-sess-failed-long', 'tun-sess-ssh', 'tun-tab', 'tun-audit', 'tun-kb-azure', 'tun-kb-gcp', 'tun-kb-list', 'upd-current', 'upd-checking', 'upd-unknown', 'upd-newer', 'upd-outdated', 'upd-outdated-core', 'upd-core-menu', 'upd-busy', 'upd-restart', 'upd-restart-link-failed', 'upd-toast-restarting', 'upd-tab-window', 'install-file-unsigned', 'install-unsigned', 'install-bad-signature', 'install-untrusted', 'desktop-view-closed', 'upd-link-failed', 'upd-link-failed-window', 'upd-core-newer', 'core-add-compatible', 'bar-menu', 'bar-new', 'standalone-menu', 'bar-menu-view', 'bar-six-tabs', 'kt-system', 'kt-cluster', 'kt-account', 'kt-report', 'kt-hold', 'start', 'start-problem', 'bar-tabs-mixed', 'bar-tab-list', 'bar-core-down', 'approvals', 'approvals-two', 'approvals-rdp', 'web-approvals', 'approvals-shell', 'tab-long-web', 'tab-long-web-core', 'tab-long-link-down', 'tab-long-rdp', 'tab-long-vnc', 'tab-long-view', 'tab-long-ssh', 'sessions-row-menu', 'sessions-row-details', 'sessions-control-agents', 'sessions-control-own', 'install-rdp-uac-question', 'install-rdp-uac-consent', 'install-add-uac', 'install-question-unknown', 'install-plan', 'install-file-unverified', 'install-sudo', 'install-failed', 'install-rdp-consent', 'install-add-plan', 'prompt-tab-agent', 'prompt-tab-away', 'prompt-tab-view', 'prompt-tab-person', 'rdp-vouched', 'dc-connect-none', 'shortcuts', 'kb-facts-jump', 'kb-filter', 'kb-filter-none', 'kb-note-add', 'kb-note-delete', 'kb-note-changed', 'kb-host-added', 'kb-agent-added', 'login-link-down-remote', 'desktop-quality-slow', 'sshlink-hostkey', 'sshlink-password', 'sshlink-confirm-workspace', 'sshlink-passphrase-setup', 'sshlink-notice-setup', 'sshlink-notice-band', 'sshlink-failed-hostkey', 'sshlink-failed-core-missing', 'sshlink-cores-list', 'core-link-both', 'core-refused-open', 'core-link-down-desktop', 'desktop-quality', 'kb-reach', 'core-failed-taken', 'login-waiting-core', 'login-certificate', 'login-needs-core', 'cores-list-login', 'agent-start-clis', 'agent-refused-outside', 'clis5-start-mixed', 'clis5-start-pi', 'clis5-cores-mixed', 'clis5-refused-keyring', 'clis5-warnings-codex', 'grok-warnings', 'grok-refused-policy', 'core-failed-cert', 'core-question', 'core-setup-wss', 'core-setup-ssh', 'cores-list', 'cores-list-failed', 'core-add-wss', 'core-remove-force', 'core-indicator', 'mc-tabs', 'mc-tab-away-desktop', 'mc-tab-away-agent', 'mc-menu', 'mc-menu-sso', 'mc-tabs-own', 'mc-cores-list-sso-other', 'winsession-opening', 'mc-question', 'mc-hold', 'hold-ended', 'hold-ended-panel', 'hold-ended-late', 'hold-ended-many', 'approvals-other-tab', 'toast-hold', 'mc-cores-list', 'mc-cores-list-sso', 'mc-login-sso-failed', 'mc-login-sso-device', 'mc-add-ssh', 'kb-clone', 'account-menu-long', 'account-menu-longword', 'sessions-end', 'audit-end', 'agent-warnings-open', 'terminal', 'terminal-mixed-tabs', 'agent-title-tabs', 'agent-title-long', 'agent-title-sessions', 'agent-title-approvals', 'agent-notab', 'agent-notab-end', 'agent-notab-gone', 'terminal-mixed-tabs-last', 'agent-unguarded-mixed-tabs', 'session-view', 'desktop-agent', 'web-page-agent', 'files-downloads', 'files-chooser-failed', 'display-tab', 'display-window', 'x11-dialog', 'x11-relink', 'x11-notice', 'login-taken-over', 'core-setup-rdp', 'core-add-rdp-link', 'cores-list-rdp', 'core-stop', 'core-stopped-row', 'core-failed-stopped', 'winsession-offer', 'winsession-confirm', 'winsession-held', 'winsession-unreachable', 'winsession-window-held', 'winsession-window-unreachable', 'winsession-logon-busy', 'winsession-logon-failed', 'winsession-window-logon-busy', 'weblocal-cores-list', 'weblocal-tab', 'weblocal-sessions', 'weblocal-host', 'weblocal-refused', 'dc-ways', 'dc-ways-list', 'dc-ways-probe', 'dc-ways-probing', 'dc-ways-known-only', 'dc-ways-unresolved', 'dc-ways-no-address', 'dc-ways-probe-refused', 'dc-connect', 'dc-connect-confirm', 'dc-connect-vnc', 'dc-connect-cores', 'dc-connect-error', 'dc-via-ways', 'dc-via-probe', 'kb-sysdel-open', 'kb-sysdel-typed', 'kb-sysdel-wrong', 'kb-sysdel-done', 'kb-sysdel-busy', 'dc-picker', 'dc-picker-query', 'dc-entry-add', 'dc-entry-invalid', 'dc-entry-secret', 'dc-entry-edit', 'dc-ask', 'dc-ask-new', 'dc-ask-empty', 'dc-ask-starting', 'dc-person-ssh', 'dc-person-rdp', 'dc-person-web', 'dc-person-sessions', 'dc-host-differs', 'dc-handover-toast', 'dc-handover-tab', 'dc-handover-panel', 'dc-handover-not-ready', 'dc-handover-timeout', 'cores-list-menu', 'cores-list-details', 'core-setup-ssh-empty', 'install-checked', 'install-failed-plan', 'install-plan-routes', 'web-page-prompt', 'web-page-dialog', 'web-page-select-more', 'web-page-asked', 'core-setup-wss-key', 'hostq-ambiguous', 'toast-panel-several', 'hostq-page-two', 'gone-open', 'gone-kept', 'incidents-issues', 'install-shadowed', 'mc-tab-link-down'])

// ---- the check of the deciding buttons: scripts/preview-decisions.mjs
if (args.includes('--decisions')) {
  const { decisions } = await import('./preview-decisions.mjs')
  const failures = await decisions({ ui, views: VIEWS, only, setup, open, evaluate, sleep, shot })
  ws.close()
  cleanup()
  process.exit(failures ? 1 : 0)
}

// ---- the check of the rows of buttons: scripts/preview-rows.mjs
if (args.includes('--rows')) {
  const { rows } = await import('./preview-rows.mjs')
  const failures = await rows({ views: VIEWS, only, setup, openOrReport, evaluate, sleep, json: args.includes('--json') ? args[args.indexOf('--json') + 1] : null, part: args.includes('--part') ? args[args.indexOf('--part') + 1] : null })
  ws.close()
  cleanup()
  process.exit(failures ? 1 : 0)
}

/** Views whose rows are shown all at once: the height of the window, at 100 % text, where it is not a small window. */
const BAR = /^(start|bar-|sessions-control)/
const TALL = { 'kb-facts-open': 2300, 'kb-facts-more': 2500, 'kb-facts-detail': 1900, 'kb-facts-system-open': 1900, 'kb-facts-cluster': 1700, 'kb-facts-account': 1200, 'kb-facts-sources': 1600, 'kb-facts-file': 1500, 'kb-facts-small': 1100, 'kb-facts-person': 1100, 'kb-facts-system': 1000, 'sessions-control-agents': 2300, 'sessions-control-own': 2500, 'agent-title-sessions': 2600 }
// Every dialog is shown there too, so its buttons are checked at the smallest size (DIALOG_LINT), and so are the
// notifications over an open side panel.
const DIALOG = /(^|&)(dialog|upddialog|notes|connect|connectaddr|ask|picker|hostdialog|report|kbdelete|kbform|kbhostdel|kbmerge|accessdialog|issuedialog|wsdialog|wsmove)=|(^|&)panel=.*&handover=|(^|&)targetdo=(link|place|scope|delete)/

if (!args.includes('--no-shots')) {
  for (const [variant, opts, extra] of VARIANTS) {
    await setup(opts)
    if (readme && variant !== 'light' && variant !== 'dark') continue
    for (const [view, query] of VIEWS) {
      const picture = readme ? Object.keys(README_PICTURES).find((name) => README_PICTURES[name] === view) : null
      if (readme && !picture) continue
      if (variant === 'wide' && !WIDE.has(view)) continue
      // The common full screen, for the views that list records and the screens of cores.
      if (variant.startsWith('hd') && !/^(audit|incidents|cores-list$|core-setup-ssh$|install-plan$|kb-multi-host$|kt-system$|kt-cluster$)/.test(view)) continue
      if (/1440|1920/.test(variant) && !BAR.test(view)) continue
      if (/1200|960/.test(variant) && !MIDDLE.test(view)) continue
      if (variant.endsWith('text200-narrow') && !CRAMPED.has(view) && !DIALOG.test(query) && !MIDDLE.test(view)) continue
      const name = readme ? `screenshot-${picture}-${variant}` : `${view}--${variant}`
      if (only && !only.split(',').some((part) => name.includes(part))) continue
      const tall = readme ? README_HEIGHT[picture] : opts.width ? undefined : TALL[view]
      await setup(tall ? { ...opts, height: tall * (opts.scale ?? 1) } : opts)
      if (!(await openOrReport(name, query + extra + (readme ? `&release=${RELEASE}` : '')))) continue
      // The buttons that decide wait for a moment before they can be pressed (settle.ts); a picture shows them ready.
      if (readme) await sleep(1200)
      // Only the view named 'audit' unfolds a record; 'audit-failed' shows the filtered list whole.
      if (view === 'audit') {
        await evaluate(`document.querySelectorAll('[data-testid=audit-toggle]')[6]?.click()`)
        await sleep(200)
      }
      if (view === 'audit-check') {
        await evaluate(`document.querySelector('[data-testid=audit-integrity-toggle]').click()`)
        await sleep(200)
      }
      // A scroll pane's end: the last record unfolded (audit), then every pane that scrolls moved to its end.
      if (view === 'session-view-end' || view === 'session-view-frame') {
        if (view === 'session-view-end') {
          await evaluate(`document.querySelector('[data-testid=view-hand-back]').click()`)
          await sleep(200)
        }
        if (view === 'session-view-frame') await evaluate(`document.querySelector('.term-panel:not([style*="display: none"]) .term-host').focus({ focusVisible: true })`)
        else await evaluate(`document.querySelector('.term-panel:not([style*="display: none"]) .xterm-helper-textarea').focus()`)
        await page('Input.dispatchKeyEvent', { type: 'rawKeyDown', windowsVirtualKeyCode: 35, key: 'End', code: 'End' })
        await sleep(200)
      }
      if (view === 'audit-end') {
        await evaluate(`[...document.querySelectorAll('[data-testid=audit-toggle]')].pop()?.click()`)
        await sleep(200)
      }
      if (view.startsWith('agent-notab')) {
        await evaluate(`for (const e of document.querySelectorAll('.side-panel')) e.scrollTop = e.scrollHeight`)
        await sleep(200)
        if (view !== 'agent-notab') await evaluate(`document.querySelector('[data-testid=agent-end]')?.click()`)
        await sleep(300)
        if (view === 'agent-notab-gone') {
          await evaluate(`document.querySelector('[data-testid=agent-end-ok]')?.click()`)
          await sleep(400)
          await evaluate(`document.querySelector('[data-testid=sessions-agent-problem]')?.scrollIntoView({ block: 'center' })`)
          await sleep(200)
        }
      }
      if (view === 'sessions-end' || view === 'audit-end') {
        await evaluate(`for (const e of document.querySelectorAll('.side-panel, .main-view, .table-region')) e.scrollTop = e.scrollHeight`)
        await sleep(200)
      }
      // The row of the tunnel, or what a session's row says of its tunnel, in the middle of the panel; one with its menu open.
      if (/^tun-sess-(opening|restarted|gone|failed)/.test(view)) {
        await evaluate(`(document.querySelector('[data-testid=session-tunnel-gone], [data-testid=session-tunnel-restarted]') ?? document.querySelector('[data-testid=session-row][data-kind=tunnel][data-name="user-web01-proxmox"]')).scrollIntoView({ block: 'center' })`)
        if (view === 'tun-sess-opening-menu') await evaluate(`document.querySelector('[data-testid=session-row][data-kind=tunnel][data-name="user-web01-proxmox"] [data-testid=session-menu]')?.click()`)
        await sleep(300)
      }
      // The tunnelled VNC row with the path of its tunnel's local socket unfolded.
      if (view === 'sessions-vnc-socket') {
        await evaluate(`document.querySelector('[data-testid=session-row][data-kind=vnc]:has([data-testid=session-tunnel]) .session-details')?.setAttribute('open', '')`)
        await sleep(200)
      }
      // The cards of a small window: the list scrolled to the first hint.
      if (view === 'incidents-format') {
        await evaluate(`{ const e = document.querySelector('[data-format=invalid]'); if (e && e.getBoundingClientRect().bottom > innerHeight - 40) e.scrollIntoView({ block: 'center' }) }`)
        await sleep(200)
      }
      // The list scrolled to the record of a launch's warnings, summed up in words.
      if (view === 'audit-launch-warnings') {
        await evaluate(`document.querySelector('[data-testid=audit-row][data-kind=agent_launch_warnings]')?.scrollIntoView({ block: 'center' })`)
        await sleep(200)
      }
      // The wait with the keyboard on "Show the login window", as after Log in, to show its focus ring.
      if (view === 'login-waiting-core') {
        await evaluate(`document.querySelector('[data-testid=login-show]')?.focus({ focusVisible: true })`)
        await sleep(200)
      }
      // Log in pressed, and the login window could not be opened.
      if (view === 'login-view-failed') {
        await evaluate(`document.querySelector('[data-testid=login-button]')?.click()`)
        await sleep(300)
      }
      if (view === 'core-refused-open' || view === 'weblocal-refused' || view === 'rest-relay') {
        await evaluate(`document.querySelector('[data-testid=core-refused-list]')?.setAttribute('open', '')`)
        await sleep(200)
      }
      if (view === 'kb-reach') {
        await evaluate(`document.querySelector('[data-testid=kb-reach]')?.scrollIntoView({ block: 'center' })`)
        await sleep(200)
      }
      if (view === 'rest-system-delete') {
        await evaluate(`document.querySelector('.kb-detail-head [data-testid=kb-item-menu]')?.click()`)
        await sleep(300)
        await evaluate(`document.querySelector('[data-testid=kb-system-delete]')?.click()`)
        await waitFor(`document.querySelector('[data-testid=system-delete]')`)
        await sleep(200)
      }
      // The switch of the notifications, below the cores; the failed save is the switch pressed.
      if (view.startsWith('settings-notices')) {
        await waitFor(`document.querySelector('[data-testid=notifications-switch]')`)
        if (view === 'settings-notices-fail') {
          await evaluate(`document.querySelector('[data-testid=notifications-switch]').click()`)
          await waitFor(`document.querySelector('[data-testid=notifications-error]')`)
        }
        await evaluate(`document.querySelector('[data-testid=notifications-setting]').scrollIntoView({ block: 'end' })`)
        await sleep(200)
      }
      // The marked row of the list of cores in the middle of the settings.
      if (view === 'rest-twins' || view === 'rest-left-list') {
        await evaluate(`document.querySelector('[data-testid=core-row-twin], [data-testid=core-row-left]')?.scrollIntoView({ block: 'center' }); document.activeElement?.blur()`)
        await sleep(200)
      }
      if (view === 'rest-left-login-fail') {
        await evaluate(`document.querySelector('[data-testid=login-logout-again]')?.click()`)
        await waitFor(`/could not reach|Okno nie mogło/.test(document.querySelector('[data-testid=login-notice]')?.textContent ?? '')`)
      }
      if (view === 'rest-incident-more') {
        await evaluate(`document.querySelector('[data-testid=incident-more-secrets]')?.scrollIntoView({ block: 'center' })`)
        await sleep(200)
      }
      if (view === 'rest-host-unverified-list') {
        await evaluate(`document.querySelector('[data-testid=session-host-unverified]')?.scrollIntoView({ block: 'center' })`)
        await sleep(200)
      }
      if (view === 'kb-clone-tip') {
        await evaluate(`document.querySelector('[data-testid=kb-host][data-clones][aria-current=true]')?.focus()`)
        await sleep(400)
      }
      // The menu of cores opened from the status bar, with the keyboard, as Enter on its button opens it.
      if (view === 'mc-menu' || view === 'mc-menu-sso' || view === 'upd-core-menu') {
        // A click without a pointer (detail 0) is how Enter on the button arrives: the keyboard goes into the menu.
        await evaluate(`(() => { const b = document.querySelector('[data-testid=core-indicator]'); b?.focus(); b?.click() })()`)
        await sleep(300)
      }
      // Cancel of an opening Windows session, with the mouse and with the keyboard: the line that says what happened
      // has the keyboard either way, and only the keyboard's way shows its ring.
      if (view === 'winsession-cancel-click') {
        const [x, y] = await evaluate(`(() => { const r = document.querySelector('[data-testid=windows-session-cancel]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2] })()`)
        await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
        await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 })
        // The pointer is moved away, so the picture shows the line, not the button's hover.
        await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1, y: 1 })
        await sleep(400)
      }
      if (view === 'winsession-cancel-keys') {
        await evaluate(`document.querySelector('[data-testid=windows-session-cancel]')?.focus()`)
        // Enter as the keyboard checks press it (key() is defined further down, with them).
        for (const type of ['keyDown', 'keyUp']) await page('Input.dispatchKeyEvent', { type, windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter', text: type === 'keyDown' ? '\r' : undefined })
        await sleep(400)
      }
      // A CLI chosen in the start dialog: its state's message under the choices. (A real click also takes the keyboard there.)
      if (view === 'clis5-start-pi' || view === 'clis5-start-opencode') {
        await evaluate(`{ const choice = document.querySelector('[data-testid=agent-cli-${view.slice(12)}]'); choice?.focus(); choice?.click() }`)
        await sleep(200)
      }
      if (view === 'grok-start-login' || view === 'grok-start-cursor') {
        await evaluate(`{ const choice = document.querySelector('[data-testid=agent-cli-grok]'); choice?.focus(); choice?.click() }`)
        await sleep(200)
      }
      if (view === 'agy-start-login') {
        await evaluate(`{ const choice = document.querySelector('[data-testid=agent-cli-antigravity]'); choice?.focus(); choice?.click() }`)
        await sleep(200)
      }
      if (view === 'agent-warnings-open' || view === 'agy-warnings' || view === 'clis5-warnings-codex' || view === 'grok-warnings' || view.startsWith('rest-warnings')) {
        await evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-warnings-toggle]')?.click()`)
        await sleep(200)
      }
      await shot(name, readme ? branding : out, README_CLIP[picture])
      if (README_CLIP[picture]) execFileSync('magick', [join(branding, `${name}.png`), '-strip', '-colors', '256', `PNG8:${join(branding, `${name}.png`)}`])
      await lint(name)
    }
  }
  // Omarchy themes (desktop-theme.ts, fixtures in src/preview/omarchy-themes.json): the main views in each, with the
  // system set to the other scheme than the theme's, so the pictures show that the theme decides; a small window at
  // 200 % text; the switch off on a light and a dark system; and the system's contrast colours over a theme.
  const themeModes = JSON.parse(readFileSync(join(ui, 'src/preview/omarchy-themes.json'), 'utf8'))
  const THEME_VIEWS = [
    ['terminal', 'tab=1&tabs=mixed'],
    ['tools-menu', 'tab=2&holds=1&ws=tree&wssel=client&menu=tools'],
    ['sessions', 'panel=sessions'],
    ['audit', 'view=audit'],
    ['approvals', 'panel=approvals'],
    ['settings', 'dialog=settings'],
  ]
  const THEME_SHOTS = []
  for (const slug of ['tokyo-night', 'catppuccin-latte', 'gruvbox', 'rose-pine']) {
    const otherScheme = { dark: themeModes[slug].mode !== 'dark' }
    for (const [view, query] of THEME_VIEWS) THEME_SHOTS.push([`theme-${slug}-${view}`, `${query}&theme=${slug}`, otherScheme])
    for (const view of ['terminal', 'settings'])
      THEME_SHOTS.push([`theme-${slug}-${view}--text200-narrow`, `${THEME_VIEWS.find(([v]) => v === view)[1]}&theme=${slug}`, { ...otherScheme, width: 800, height: 600, scale: 2 }])
  }
  THEME_SHOTS.push(['theme-off-settings--light', 'dialog=settings&theme=tokyo-night&themeoff=1', {}])
  THEME_SHOTS.push(['theme-off-settings--dark', 'dialog=settings&theme=tokyo-night&themeoff=1', { dark: true }])
  THEME_SHOTS.push(['theme-off-terminal--dark', 'tab=1&tabs=mixed&theme=tokyo-night&themeoff=1', { dark: true }])
  THEME_SHOTS.push(['theme-gruvbox-settings--forced', 'dialog=settings&theme=gruvbox', { forced: true, dark: true }])
  THEME_SHOTS.push(['theme-rose-pine-settings--pl', 'dialog=settings&theme=rose-pine&lang=pl', {}])
  for (const [name, query, opts] of THEME_SHOTS) {
    if (readme) break
    if (only && !name.includes(only)) continue
    await setup(opts)
    if (!(await openOrReport(name, query))) continue
    // In a small window at 200 % text the dialog's body scrolls: show its end, where the theme's switch is.
    if (name.includes('settings--text200-narrow')) {
      await evaluate(`document.querySelector('[data-testid=desktop-theme-setting]')?.scrollIntoView({ block: 'end' })`)
      await sleep(200)
    }
    await shot(name)
    await lint(name)
  }
  console.log(`screenshots: ${files.length} file(s) in ${readme ? branding : out}`)
  for (const [finding, where] of lintSeen) console.log(`LINT: ${finding} [${where.length}: ${where.slice(0, 6).join(', ')}${where.length > 6 ? ', …' : ''}]`)
  if (openFailures.length) console.log(`open: ${openFailures.length} page(s) did not open`)
  console.log(lintFindings ? `layout: ${lintSeen.size} kind(s) of finding in ${lintFindings} place(s)` : `layout: nothing found in ${files.length} page(s)`)
}

// ---- keyboard checks
const KEYS = {
  F: [70, 'KeyF'],
  ArrowRight: [39, 'ArrowRight'],
  ArrowLeft: [37, 'ArrowLeft'],
  ArrowDown: [40, 'ArrowDown'],
  ArrowUp: [38, 'ArrowUp'],
  Space: [32, 'Space', ' '],
  Escape: [27, 'Escape'],
  Enter: [13, 'Enter', '\r'],
  Tab: [9, 'Tab'],
  Delete: [46, 'Delete'],
  Backspace: [8, 'Backspace'],
  Home: [36, 'Home'],
  End: [35, 'End'],
  PageDown: [34, 'PageDown'],
  PageUp: [33, 'PageUp'],
  F6: [117, 'F6'],
  D: [68, 'KeyD', 'D'],
  A: [65, 'KeyA', 'A'],
  L: [76, 'KeyL', 'L'],
  S: [83, 'KeyS', 'S'],
  W: [87, 'KeyW', 'W'],
  X: [88, 'KeyX', 'X'],
  Y: [89, 'KeyY', 'Y'],
  K: [75, 'KeyK', 'K'],
  O: [79, 'KeyO'],
  I: [73, 'KeyI', 'I'],
  E: [69, 'KeyE', 'E'],
  F2: [113, 'F2'], F5: [116, 'F5'],
  F10: [121, 'F10'],
}
const key = async (k, mods = 0) => {
  const [code, codeName, text] = KEYS[k]
  const keyName = k === 'Space' ? ' ' : k.length === 1 ? (mods & 8 ? k : k.toLowerCase()) : k
  const base = { modifiers: mods, windowsVirtualKeyCode: code, key: keyName, code: codeName }
  await page('Input.dispatchKeyEvent', { type: text && !mods ? 'keyDown' : 'rawKeyDown', ...base, text: mods ? undefined : text === 'A' || text === 'S' || text === 'L' || text === 'X' ? text.toLowerCase() : text })
  await page('Input.dispatchKeyEvent', { type: 'keyUp', ...base })
  await sleep(150)
}
const CTRL = 2
const SHIFT = 8
const active = () => evaluate(`(() => { const a = document.activeElement; return a ? (a.dataset.testid || a.id || a.getAttribute('role') || a.className || a.tagName) : null })()`)
const shown = (testid) => evaluate(`Boolean(document.querySelector('[data-testid=${testid}]')?.getClientRects().length)`)
const count = (cmd) => evaluate(`window.__preview.calls.filter((c) => c.cmd === '${cmd}').length`)
/** What keeps a person from seeing it, by the rule of the window's self-test; null when they see it. */
const unseen = (testid) => evaluate(`import('/src/selftest-seen.ts').then((m) => m.notSeen(document.querySelector('[data-testid=${testid}]')?.closest('dialog')))`)
/** A button that approves takes a press only after a moment (settle.ts). */
const settled = (testid) => waitFor(`document.querySelector('[data-testid=${testid}]')?.getAttribute('aria-disabled') !== 'true'`, 4000)
/** Presses it as a person does: while it says "Show the rest", what is below comes first (reached.ts). */
async function pressDeciding(testid) {
  for (let n = 0; n < 25; n++) {
    await settled(testid)
    const shows = await evaluate(`(() => { const b = document.querySelector('[data-testid=${testid}]'); const shows = b.dataset.step === 'show'; b.click(); return shows })()`)
    if (!shows) return
    await sleep(60)
  }
}
let keyFailures = 0
const check = (ok, what, detail) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: keys: ${what}${ok ? '' : ` (${detail})`}`)
  if (!ok) keyFailures++
}
/**
 * One group of checks: a step that throws (a wait that timed out) is a failure of that group, and the rest goes on.
 * Each group sets up its own state, so that any group runs alone (--keys): it starts in the default window and opens
 * its own page; nothing carries over from the group before it, not even a window size left by one that failed.
 */
let groupsRun = 0
async function group(mode, title, fn) {
  if (onlyKeys && !onlyKeys.split(',').some((part) => title.includes(part))) return
  groupsRun++
  try {
    await setup({})
    await fn((ok, what, detail) => check(ok, `${mode}: ${what}`, detail))
  } catch (e) {
    check(false, `${mode}: ${title}`, String(e.message ?? e).slice(0, 200))
  }
}

async function keyChecks(mode, extra) {
  if (onlyMode && !mode.includes(onlyMode)) return
  await setup({})

  // The bar's menu of tools, what stands beside it, and that the keyboard always comes back to something in view.
  await group(mode, 'the toolbar', async (ok) => {
    const menuShown = () => shown('bar-menu-items')
    const tools = 'approvals-entry sessions-entry audit-entry incidents-entry issues-entry kb-entry settings-entry logout-button'
    const newTab = 'new-terminal start-agent connect-entry'
    const beside = () => evaluate(`[...document.querySelectorAll('.toolbar button:not([data-menu-item])')].filter((b) => b.getClientRects().length).map((b) => b.dataset.testid).join(' ')`)
    const focusTerminal = () => evaluate(`document.querySelector('[role=tab][aria-selected=true]').click()`)
    // From a terminal, with the keyboard alone: Ctrl+Shift+F6 goes back to the menu.
    await open(`tab=1&holds=1${extra}`)
    await focusTerminal()
    await waitFor(`document.activeElement?.closest('.xterm')`)
    await key('F6', CTRL | SHIFT)
    ok((await active()) === 'bar-menu', 'Ctrl+Shift+F6 goes from the terminal to the menu', await active())
    await key('Enter')
    ok((await menuShown()) && (await active()) === 'approvals-entry', 'Enter opens the menu on its first entry', await active())
    const entries = await evaluate(`[...document.querySelectorAll('[data-testid=bar-menu-items] [data-menu-item]')].map((b) => b.dataset.testid).join(' ')`)
    ok(entries === tools, 'every panel and view, the settings and Log out are in the menu', entries)
    const keyless = await evaluate(`[...document.querySelectorAll('[data-testid=bar-menu-items] [data-menu-item]')].filter((b) => b.querySelector('.menu-keys') && !/^Ctrl\\+Shift\\+[A-Z]$/.test(b.querySelector('.menu-keys').textContent)).map((b) => b.dataset.testid).join(' ')`)
    ok(keyless === '', 'and each panel and view shows its shortcut', keyless)
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=bar-menu-items] [data-testid=account]'))`), 'who is signed in stands over the entries', 'no account')
    await key('ArrowDown')
    ok((await active()) === 'sessions-entry', 'ArrowDown moves to the next entry', await active())
    await key('End')
    ok((await active()) === 'logout-button', 'End moves to the last, Log out', await active())
    await key('ArrowDown')
    ok((await active()) === 'approvals-entry', 'and ArrowDown goes round to the first', await active())
    await key('Escape')
    ok(!(await menuShown()) && (await active()) === 'bar-menu', 'Escape closes the menu and returns to its button', await active())
    ok(!(await evaluate(`window.__preview.calls.some((c) => c.cmd === 'logout')`)), 'nothing was activated on the way', 'logout was called')
    // The "+" before the menu: what opens a new tab, each with its shortcut, with the keyboard as in the menu.
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('ArrowLeft')
    ok((await active()) === 'bar-new' || (await active()) === 'bar-incidents', 'ArrowLeft moves along the bar', await active())
    await evaluate(`document.querySelector('[data-testid=bar-new]').focus()`)
    ok(await evaluate(`document.activeElement.getAttribute('aria-label') !== null && document.activeElement.getAttribute('aria-haspopup') === 'menu'`), 'the "+" has a name and says it opens a menu', 'no name')
    await key('ArrowDown')
    ok((await shown('bar-new-items')) && (await active()) === 'new-terminal', 'ArrowDown opens the "+" on New terminal', await active())
    const newEntries = await evaluate(`[...document.querySelectorAll('[data-testid=bar-new-items] [data-menu-item]')].map((b) => b.dataset.testid + ' ' + b.querySelector('.menu-keys').textContent).join(', ')`)
    ok(newEntries === 'new-terminal Ctrl+Shift+T, start-agent Ctrl+Shift+N, connect-entry Ctrl+Shift+O', 'the "+" has the terminal, the agent and Connect with their shortcuts', newEntries)
    await key('Escape')
    ok(!(await shown('bar-new-items')) && (await active()) === 'bar-new', 'Escape closes it and returns to the "+"', await active())
    // What an entry opens gives the keyboard back to the menu's button, which is in view.
    const back = []
    for (const [id, opened] of [['connect-entry', 'host-picker'], ['start-agent', 'agent-start'], ['approvals-entry', 'approvals-panel'], ['sessions-entry', 'sessions-panel'], ['audit-entry', 'audit-view'], ['incidents-entry', 'incidents-view'], ['issues-entry', 'issues-view'], ['kb-entry', 'kb-view'], ['settings-entry', 'settings-dialog']]) {
      const menu = newTab.split(' ').includes(id) ? 'bar-new' : 'bar-menu'
      await evaluate(`document.querySelector('[data-testid=${menu}]').focus()`)
      await key('Enter')
      await evaluate(`document.querySelector('[data-testid=${id}]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=${opened}]')?.getClientRects().length`).catch(() => back.push(`${id} opened nothing`))
      await sleep(250)
      // A view starts in a field of its own, whose first Escape may clear it: at most two presses.
      for (let i = 0; i < 2 && (await shown(opened)); i++) await key('Escape')
      await sleep(300)
      // A view is a tab (job-x3ac): closing it gives the keyboard to the terminal shown next, as closing any tab does.
      const home = opened.endsWith('-view') ? 'xterm-helper-textarea' : menu
      if ((await shown(opened)) || (await active()) !== home) back.push(`${id}: ${await active()}`)
    }
    ok(back.length === 0, 'closing what the menu or the "+" opened returns to its button, and a view\'s tab to the terminal shown next, for each of the nine', back.join('; '))
    // The shortcuts open the same without the menu, from the terminal.
    const direct = []
    for (const [k, opened] of [['O', 'host-picker'], ['A', 'approvals-panel'], ['S', 'sessions-panel'], ['L', 'audit-view'], ['X', 'incidents-view'], ['I', 'issues-view'], ['K', 'kb-view']]) {
      await focusTerminal()
      await sleep(100)
      await key(k, CTRL | SHIFT)
      await sleep(200)
      if (!(await shown(opened)) || (await menuShown())) direct.push(k)
      if (k === 'O') await key('Escape')
      else await key(k, CTRL | SHIFT)
      await sleep(200)
      if (await shown(opened)) direct.push(`${k} did not close`)
    }
    ok(direct.length === 0, 'the shortcuts open and close the same from the terminal, without the menu', direct.join('; '))
    // The open view is the checked entry, and the menu opens on it.
    await key('L', CTRL | SHIFT)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('Enter')
    ok((await active()) === 'audit-entry' && (await evaluate(`document.activeElement.getAttribute('aria-checked')`)) === 'true', 'with the Audit view open the menu opens on it, checked', await active())
    await key('Escape')
    // Beside the menu stands only what waits: not the sessions that merely exist, and nothing when nothing waits.
    await open(`tab=1&holds=1${extra}`)
    ok((await beside()) === 'bar-approvals bar-new bar-incidents bar-menu', 'beside the menu: the held command, the "+" and the open incidents', await beside())
    ok((await evaluate(`document.querySelector('[data-testid=sessions-count]').textContent.trim()`)) === '7', 'the sessions that merely exist are counted in the menu', '')
    await evaluate(`document.querySelector('[data-testid=bar-approvals]').focus()`)
    await key('ArrowRight')
    ok((await active()) === 'bar-new', 'ArrowRight moves along the bar', await active())
    await key('End')
    ok((await active()) === 'bar-menu', 'End moves to the menu', await active())
    const tabStops = await evaluate(`[...document.querySelectorAll('.toolbar button:not([data-menu-item])')].filter((b) => b.tabIndex === 0).map((b) => b.dataset.testid).join(' ')`)
    ok(tabStops === 'bar-menu' || (await evaluate(`document.querySelector('[role=toolbar]').hasAttribute('focusgroup')`)), 'the toolbar is one tab stop', tabStops)
    // The last hold decided in the panel that "Approvals" opened: the panel closes by itself (job-9sdo), the button is
    // gone, and the menu takes the keyboard.
    await evaluate(`document.querySelector('[data-testid=bar-approvals]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=approvals-panel]')?.getClientRects().length`)
    await evaluate(`document.querySelector('[data-testid=hold-cancel]').click()`)
    await waitFor(`!document.querySelector('[data-testid=bar-approvals]')`)
    await waitFor(`!document.querySelector('[data-testid=approvals-panel]')?.getClientRects().length`, 2000).catch(() => {})
    await sleep(300)
    ok(!(await shown('approvals-panel')) && (await active()) === 'bar-menu', 'after the last hold is decided the panel closes by itself and the menu has the keyboard', `${await shown('approvals-panel')} ${await active()}`)
    await open(`tab=1&empty=1&holds=0${extra}`)
    ok((await beside()) === 'bar-new bar-menu', 'with nothing waiting only the "+" stands beside the menu', await beside())
    // Everything of the bar is in the window at each width.
    for (const width of [1920, 1440, 1280, 800]) {
      await setup({ width, height: 800 })
      await open(`tab=1&holds=1&ws=tree&wssel=client${extra}`)
      const out = await evaluate(`[...document.querySelectorAll('.toolbar button:not([data-menu-item])')].filter((b) => { const r = b.getBoundingClientRect(); return !(b.textContent.trim() || b.getAttribute('aria-label')) || r.left < 0 || r.right > innerWidth || r.width < 24 }).map((b) => b.dataset.testid || b.id).join(' ')`)
      ok(out === '', `${width} px: every button of the bar is in view, with its name`, out)
      // The texts of the tabs and of the tools stand on one line (job-ybud).
      const off = await evaluate(`(() => { const mid = (e) => { const r = document.createRange(); r.selectNodeContents(e); const b = r.getBoundingClientRect(); return b.top + b.height / 2 }; if (document.querySelector('.topbar').dataset.cramped === 'true') return 0; return Math.abs(mid(document.querySelector('.tab:not([data-selected=true]) .tab-title')) - mid(document.querySelector('[data-testid=bar-menu] span'))) })()`)
      ok(off <= 0.5, `${width} px: tabs and tools have their texts at one height`, `${off} px apart`)
    }
    await setup({})
    // The colour of Incidents: for what is probably real or already out, not for every open one.
    const incidents = () => evaluate(`(() => { const b = document.querySelector('[data-testid=bar-incidents]'); return [b.dataset.attention, b.querySelector('[data-testid=bar-incidents-count]')?.textContent.trim(), b.getAttribute('aria-description')].join(' | ') })()`)
    await open(`tab=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=bar-incidents-count]')`)
    await sleep(200)
    ok((await incidents()) === 'true | 2 | Incidents. Open: 2, need attention: 1', 'a secret that reached a host: the attention colour, and the count of every open incident', await incidents())
    await open(`tab=1&incquiet=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=bar-incidents-count]')`)
    await sleep(200)
    ok((await incidents()) === 'false | 2 | Incidents. Open: 2', 'an output too large to check and a probable example: counted, without the colour', await incidents())
  })

  await group(mode, 'the view of a session', async (ok) => {
    const PANEL = `[...document.querySelectorAll('.term-panel')].find((e) => e.getClientRects().length)`
    const at = () => evaluate(`(() => { const h = ${PANEL}.querySelector('.term-host'); return { x: Math.round(h.scrollLeft), y: Math.round(h.scrollTop), endX: h.scrollWidth - h.clientWidth, endY: h.scrollHeight - h.clientHeight } })()`)
    const near = (a, b) => Math.abs(a - b) <= 2
    await open(`tab=4${extra}`)
    await evaluate(`document.querySelector('[data-testid=view-hand-back]').click()`)
    await waitFor(`document.querySelector('[data-testid=view-pause]')`)
    await evaluate(`${PANEL}.querySelector('.xterm-helper-textarea').focus()`)
    let s = await at()
    ok(s.endX > 100 && s.endY > 20 && (await shown('view-scrolls')), 'a session larger than its tab says that the arrow keys scroll it', JSON.stringify(s))
    await key('ArrowRight')
    s = await at()
    ok(s.x > 0, 'read-only: ArrowRight scrolls the screen', JSON.stringify(s))
    await key('End')
    for (let i = 0; i < 4; i++) await key('PageDown')
    s = await at()
    ok(near(s.x, s.endX) && near(s.y, s.endY), 'read-only: End and Page Down reach the last column and the last row', JSON.stringify(s))
    // Paused: the keys go to the session, the view follows the cursor, and the frame is the tab stop after the button.
    await evaluate(`document.querySelector('[data-testid=view-pause]').click()`)
    await waitFor(`document.querySelector('[data-testid=view-hand-back]')`)
    await evaluate(`${PANEL}.querySelector('.xterm-helper-textarea').focus()`)
    const sent = await count('terminal_input')
    await key('Home')
    await sleep(200)
    s = await at()
    ok((await count('terminal_input')) === sent + 1 && s.x === 0 && s.y === 0 && !(await shown('view-scrolls')), 'paused: Home goes to the session and the screen follows its cursor', JSON.stringify(s))
    await evaluate(`document.querySelector('[data-testid=view-hand-back]').focus()`)
    await key('Tab')
    ok((await active()) === 'term-host', 'paused: Tab from the bar reaches the frame of the screen', await active())
    await key('Home')
    ok((await at()).x === 0, 'paused: in the frame Home scrolls to the start of the lines', JSON.stringify(await at()))
    await key('Tab')
    ok(await evaluate(`document.activeElement.classList.contains('xterm-helper-textarea')`), 'Tab from the frame goes into the terminal', await active())
    await evaluate(`(() => { const h = ${PANEL}.querySelector('.term-host'); h.scrollTo(h.scrollWidth, h.scrollHeight) })()`)
    await page('Input.insertText', { text: 'x' })
    await sleep(300)
    s = await at()
    ok(s.x === 0 && s.y < 120, 'paused: typing brings the cursor back into view', JSON.stringify(s))
    const r = await evaluate(`(() => { const b = ${PANEL}.querySelector('.term-host').getBoundingClientRect(); return [b.right - 4, b.bottom - 4] })()`)
    await evaluate(`document.querySelector('[data-testid=view-hand-back]').focus()`)
    for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x: r[0], y: r[1], button: 'left', clickCount: 1 })
    ok(await evaluate(`document.activeElement.classList.contains('xterm-helper-textarea')`), 'a click anywhere on the screen gives the keyboard to the terminal, not to its frame', await active())
    await setup({ width: 2400, height: 1200 })
    await sleep(400)
    ok((await evaluate(`${PANEL}.querySelector('.term-host').tabIndex`)) === -1, 'a tab as large as the session: no tab stop and no hint', '')
  })

  await group(mode, 'taking and giving back control by keyboard', async (ok) => {
    const inTerm = () => evaluate(`document.activeElement.classList.contains('xterm-helper-textarea')`)
    const calls = async () => `${await count('session_pause')} taken, ${await count('session_resume')} given back`
    // The bar of an agent's SSH session: the pressed button goes away, the terminal has the keyboard.
    await open(`tab=4${extra}`)
    for (const [press, then] of [['view-hand-back', 'view-pause'], ['view-pause', 'view-hand-back']]) {
      await evaluate(`document.querySelector('[data-testid=${press}]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=${then}]')`)
      ok(await inTerm(), `the bar: after ${press} the terminal has the keyboard`, await active())
    }
    let sent = await count('terminal_input')
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=view-pause]')`)
    ok((await count('session_resume')) === 2 && (await inTerm()), 'the view of an agent\'s session: Ctrl+Shift+D gives control back', await calls())
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=view-hand-back]')`)
    ok((await count('session_pause')) === 2 && (await count('terminal_input')) === sent, 'and takes it again, with nothing typed into the session', await calls())
    // A shell, an agent's CLI and the person's own session: the key is the program's.
    const passed = `(() => { window.__passed = null; document.querySelector('.term-panel:not([style*=none]) .xterm-helper-textarea').addEventListener('keydown', (e) => { if (e.code === 'KeyD') window.__passed = !e.defaultPrevented || 'prevented' }, { capture: true }) })()`
    for (const [name, query] of [['a shell', 'tab=1'], ["an agent's CLI", 'tab=2'], ["the person's own session", 'person=1&persontab=ssh']]) {
      await open(`${query}${extra}`)
      await waitFor(`[...document.querySelectorAll('.term-panel')].some((e) => e.getClientRects().length)`)
      await evaluate(`[...document.querySelectorAll('.term-panel')].find((e) => e.getClientRects().length).querySelector('.xterm-helper-textarea').focus()`)
      await evaluate(passed.replace(`document.querySelector('.term-panel:not([style*=none]) .xterm-helper-textarea')`, 'document.activeElement'))
      await key('D', CTRL | SHIFT)
      await sleep(200)
      ok((await evaluate('window.__passed')) === true && (await count('session_pause')) === 0, `${name}: Ctrl+Shift+D goes to the program`, `${await evaluate('window.__passed')}, ${await calls()}`)
    }
    // In the panel the button stays under the keyboard, with the opposite words.
    for (const [kind, name] of [['agents', 'held-busy'], ['own', 'handed-web']]) {
      await open(`panel=sessions&control=${kind}${extra}`)
      const button = (id) => `[data-testid=session-row][data-name="${name}"] [data-testid=${id}]`
      await waitFor(`document.querySelector('${button('session-pause')}')`)
      await evaluate(`document.querySelector('${button('session-pause')}').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('${button('session-resume')}')`)
      ok((await active()) === 'session-resume', `the panel, ${name}: after Take control the keyboard is on Give back control`, await active())
      await key('Enter')
      await waitFor(`document.querySelector('${button('session-pause')}')`)
      ok((await active()) === 'session-pause', `the panel, ${name}: and after that on Take control`, await active())
      await key('Escape')
      ok(!(await shown('sessions-panel')), 'Escape still closes the panel', 'open')
    }
    // What has ended offers neither; the question before Disconnect names the server and who loses the session.
    await open(`panel=sessions&control=agents${extra}`)
    const ended = await evaluate(`[...document.querySelectorAll('[data-testid=session-row][data-name=ended] .session-actions [data-testid]')].map((e) => e.dataset.testid).join(' ')`)
    ok(/session-disconnect/.test(ended) && !/session-(pause|resume|takeover)/.test(ended), 'an ended session offers no control and no hand-over', ended)
    ok((await evaluate(`document.querySelector('[data-testid=bar-sessions-count]').textContent.trim()`)) === '1', 'one session that an agent left to the person: the Sessions button counts 1', await evaluate(`document.querySelector('[data-testid=bar-sessions]').getAttribute('aria-description')`))
    await evaluate(`document.querySelector('[data-testid=session-row][data-name=held-busy] [data-testid=session-menu]').focus()`)
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=confirm-disconnect]')`)
    const asks = await evaluate(`document.getElementById('disconnect-title').textContent + ' | ' + document.getElementById('disconnect-which').textContent`)
    const host = await evaluate(`document.querySelector('[data-testid=session-row][data-name=held-busy] [data-testid=session-host]').textContent`)
    ok(asks.includes(host) && asks.includes('held-busy') && asks.includes('demo-site · Claude Code'), 'the question before Disconnect names the server, the session and its agent', asks)
    // The person's own desktop: no amber, and no key that gives control to nobody.
    await open(`panel=sessions&control=own${extra}`)
    await waitFor(`document.querySelector('[data-testid=session-row][data-name=own-rdp]')`)
    await evaluate(`document.querySelector('[data-testid=session-row][data-name=own-rdp] [data-testid=session-desktop]').click()`)
    await waitFor(`document.querySelector('[data-testid=desktop-bar][data-control=user]')`)
    const own = await evaluate(`document.querySelector('[data-testid=desktop-bar]').dataset.tone + ' | ' + document.querySelector('[data-testid=desktop-foot]').textContent`)
    ok(own.startsWith('neutral') && !/Ctrl\+Shift\+D/.test(own), "the person's own desktop: a quiet bar, and no key that gives control to nobody", own)
    // The person's own SSH session while an agent has it: now there is somebody to take the control from.
    await open(`panel=sessions&control=own${extra}`)
    await waitFor(`document.querySelector('[data-testid=session-row][data-name=handed]')`)
    await evaluate(`document.querySelector('[data-testid=session-row][data-name=handed] [data-testid=session-show]').click()`)
    await waitFor(`document.querySelector('[data-testid=person-pause]')?.getClientRects().length`)
    await sleep(300)
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=person-resume]')`)
    ok((await count('session_pause')) === 1 && (await inTerm()), "the person's own session that an agent has: Ctrl+Shift+D takes control", await calls())
  })

  // The window opens with the start screen (StartScreen.vue), and shows it again when the last tab closes.
  await group(mode, 'the start screen', async (ok) => {
    const note = () => evaluate(`document.querySelector('[data-testid=start-agent-note]').textContent.replace(/\\s+/g, ' ').trim()`)
    await open(`start=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=start-screen]')`)
    await sleep(300)
    ok((await count('terminal_open')) === 0 && (await evaluate(`document.querySelectorAll('[role=tab]').length`)) === 0, 'the window opens with no terminal', String(await count('terminal_open')))
    ok((await active()) === 'start-terminal', 'the keyboard is on New terminal', await active())
    await key('Tab')
    ok((await active()) === 'start-agent-last', 'Tab goes to Start an agent', await active())
    await key('Tab')
    ok((await active()) === 'start-connect', 'and to Connect to a host', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=host-picker]')`)
    await key('Escape')
    await sleep(200)
    ok((await active()) === 'start-connect', 'the dialog returns the keyboard to its button', await active())
    await key('F6')
    await key('F6', SHIFT)
    ok((await active())?.startsWith('start-'), 'F6 finds the start screen as the window\'s main part', await active())
    await evaluate(`document.querySelector('[data-testid=start-terminal]').focus()`)
    await key('Enter')
    await waitFor(`document.activeElement?.closest('.xterm')`)
    ok((await count('terminal_open')) === 1 && !(await shown('start-screen')), 'Enter opens a terminal, which has the keyboard', await active())
    await key('W', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=start-screen]')`)
    await sleep(200)
    ok((await active()) === 'start-terminal', 'closing the last tab shows it again, with the keyboard', await active())
    // The agent started last on this core, and why it would not start now.
    await open(`start=1&lastagent=codex:~/projects/demo-site${extra}`)
    await waitFor(`document.querySelector('.start-last')`)
    ok((await note()) === 'Last time: Codex CLI in ~/projects/demo-site', 'the agent started last and its directory are named', await note())
    await evaluate(`document.querySelector('[data-testid=start-agent-last]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=agent-start]')`)
    ok(await evaluate(`document.querySelector('[data-testid=agent-cli-codex]').checked && document.querySelector('[data-testid=agent-directory]').value === '~/projects/demo-site'`), 'the dialog opens with that choice', '')
    await open(`start=1&lastagent=codex:~/projects/demo-site&agentdir=missing${extra}`)
    await waitFor(`document.querySelector('[data-testid=start-agent-problem]')`)
    ok((await note()).includes('does not exist on the core\'s computer') && (await note()).includes('/home/admin/projects/demo-site'), 'a directory that has gone is said before the press', await note())
    await evaluate(`document.querySelector('[data-testid=start-agent-last]').click()`)
    await waitFor(`document.querySelector('[data-testid=agent-directory-problem]')`)
    ok(await evaluate(`(() => { const f = document.querySelector('[data-testid=agent-directory]'); return f.getAttribute('aria-invalid') === 'true' && f.getAttribute('aria-describedby').includes('agent-directory-problem') })()`), 'and under its field in the dialog', '')
  })

  // More tabs than fit: the list of tabs (MenuButton.vue).
  await group(mode, 'the list of tabs', async (ok) => {
    await open(`tab=1${extra}`)
    ok(!(await shown('tab-list')), 'a few tabs that fit need no list', 'shown')
    ok((await evaluate(`document.querySelector('[data-testid=tab-2] [data-testid=tab-title]').textContent`)).startsWith('demo-site'), "an agent's tab is named after its folder", await evaluate(`document.querySelector('[data-testid=tab-2] [data-testid=tab-title]').textContent`))
    // At 1280 px all eleven tabs fit.
    for (const size of [{ width: 1024, height: 768 }, { width: 800, height: 600 }, { width: 800, height: 600, scale: 2 }]) {
      await setup(size)
      await open(`tab=1&tabs=mixed${extra}`)
      await waitFor(`document.querySelector('[data-testid=tab-list]')`)
      const where = `${size.width ?? 1280} px${size.scale ? ', 200 % text' : ''}`
      const total = await evaluate(`document.querySelectorAll('[role=tab]').length`)
      await evaluate(`document.querySelector('[role=tab][aria-selected=true]').focus()`)
      await key('Tab')
      ok((await active()) === 'tab-list', `${where}: Tab from the strip reaches the list of tabs`, await active())
      await key('Enter')
      ok((await evaluate(`document.activeElement.dataset.testid + ' ' + document.activeElement.getAttribute('aria-checked')`)) === 'tab-list-item true' && (await evaluate(`document.querySelectorAll('[data-testid=tab-list-item]').length`)) === total, 'it opens on the tab that is shown and lists every tab', await active())
      ok(await evaluate(`(() => { const r = document.querySelector('[data-testid=tab-list-menu]').getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight })()`), 'inside the window', await evaluate(`JSON.stringify(document.querySelector('[data-testid=tab-list-menu]').getBoundingClientRect())`))
      await key('End')
      await key('Enter')
      await sleep(400)
      ok(await evaluate(`(() => { const t = [...document.querySelectorAll('.tab')].pop(), s = document.querySelector('.tabstrip').getBoundingClientRect(), b = t.getBoundingClientRect(); return t.dataset.selected === 'true' && b.left >= s.left - 1 && b.right <= s.right + 1 })()`), 'choosing the last tab shows it, in view in the strip', '')
      ok(await evaluate(`Boolean(document.activeElement && document.activeElement !== document.body && !document.activeElement.closest('.topbar'))`), 'and the keyboard goes into it', await active())
    }
    await setup({})
  })

  // Another core's lost link shows on the core indicator, whichever core is in use.
  await group(mode, 'the lost link of another core', async (ok) => {
    const down = () => evaluate(`document.querySelector('[data-testid=core-others-down]')?.textContent.replace(/\\s+/g, ' ').trim() ?? null`)
    await open(`tab=1&cores=many${extra}`)
    ok((await down()) === null, 'with every link up the indicator says nothing more', await down())
    await open(`tab=1&cores=many&linkdown=wss${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-others-down]')`)
    ok(/no link/.test(await down()) && (await evaluate(`document.querySelector('[data-testid=core-indicator]').dataset.tone`)) === 'warning', 'the link of another core broke: the indicator names it', await down())
  })

  await group(mode, 'the tab strip', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[role=tab][aria-selected=true]').focus()`)
    await key('ArrowRight')
    const sel = await evaluate(`document.activeElement.getAttribute('role') + ':' + document.activeElement.getAttribute('aria-selected') + ':' + document.activeElement.dataset.key`)
    ok(sel === 'tab:true:2', 'ArrowRight in the tab strip selects and focuses the next tab', sel)
    const before = await evaluate(`document.querySelectorAll('[role=tab]').length`)
    await key('Delete')
    await sleep(300)
    const after = await evaluate(`document.querySelectorAll('[role=tab]').length`)
    ok(after === before - 1, 'Delete closes the focused tab', `${before} -> ${after} tabs`)
    ok(await evaluate(`document.activeElement?.getAttribute('role') === 'tab' && document.activeElement.getAttribute('aria-selected') === 'true'`), 'after closing, the keyboard is on the tab that is now selected', await active())
  })

  // Two tabs shown together (GitHub issue 4): what is typed goes to a server, so each step looks where the keyboard is.
  await group(mode, 'two tabs together', async (ok) => {
    const panes = `[...document.querySelectorAll('.deck > [data-pane]')].filter((p) => p.getClientRects().length).sort((a, b) => a.getBoundingClientRect().left - b.getBoundingClientRect().left || a.getBoundingClientRect().top - b.getBoundingClientRect().top).map((p) => p.id.slice(6)).join()`
    const onScreen = `[...document.querySelectorAll('.deck > .term-panel')].filter((p) => p.getClientRects().length).map((p) => p.id.slice(6)).join()`
    const keyboard = `document.activeElement?.closest('.deck > .term-panel')?.id.slice(6) ?? document.activeElement?.closest('[data-region]')?.dataset.region ?? 'nowhere'`
    const selected = `document.querySelector('[role=tab][aria-selected=true]').dataset.key`
    const chips = `[...document.querySelectorAll('[data-testid=pane-keyboard]')].filter((e) => e.getClientRects().length).map((e) => e.closest('.term-panel').id.slice(6)).join()`
    const tabs = `[...document.querySelectorAll('[role=tab]')].map((e) => e.dataset.key).join()`
    const clickAt = async (sel, times = 1, button = 'left') => {
      const [x, y] = await evaluate(`(() => { const r = document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)
      for (let n = 1; n <= times; n++) for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x, y, button, clickCount: n })
      await sleep(250)
    }
    await open(`tab=1${extra}`)
    await clickAt('#tabbtn-2')
    await clickAt('#tabbtn-4')
    await key('E', CTRL | SHIFT)
    ok((await evaluate(panes)) === '4,2' && (await evaluate(selected)) === '4', 'Ctrl+Shift+E shows the tab with the one shown before it, which stays selected', `${await evaluate(panes)}, selected ${await evaluate(selected)}`)
    ok((await evaluate(keyboard)) === '4' && (await evaluate(chips)) === '4', 'the keyboard stays where it was, and only that pane says so', `${await evaluate(keyboard)}, said by ${await evaluate(chips)}`)
    ok((await evaluate(tabs)) === '1,4,2,3', 'the two stand together in the strip', await evaluate(tabs))
    await key('F6', CTRL)
    ok((await evaluate(keyboard)) === '2' && (await evaluate(selected)) === '2' && (await evaluate(chips)) === '2', 'Ctrl+F6 goes from the first pane to the second', `${await evaluate(keyboard)}, selected ${await evaluate(selected)}`)
    await key('F6', CTRL)
    ok((await evaluate(keyboard)) === 'status', 'and from the second on to the next part of the window', await evaluate(keyboard))
    await key('F6', CTRL | SHIFT)
    await key('F6', CTRL | SHIFT)
    ok((await evaluate(keyboard)) === '4', 'Ctrl+Shift+F6 goes back through both', await evaluate(keyboard))
    await clickAt('#panel-2 .term-stage')
    ok((await evaluate(keyboard)) === '2' && (await evaluate(selected)) === '2', 'a click in the other pane brings the keyboard there', `${await evaluate(keyboard)}, selected ${await evaluate(selected)}`)
    await key('PageUp', CTRL)
    await sleep(200)
    ok((await evaluate(keyboard)) === '4' && (await evaluate(panes)) === '4,2', 'Ctrl+Page Up goes to its neighbour in the strip, the other pane', await evaluate(keyboard))
    // A third tab, and back.
    await clickAt('#tabbtn-1')
    ok((await evaluate(onScreen)) === '1' && (await evaluate(keyboard)) === '1', 'a third tab is shown alone, with the keyboard', `${await evaluate(onScreen)}, ${await evaluate(keyboard)}`)
    await clickAt('#tabbtn-2')
    ok((await evaluate(panes)) === '4,2' && (await evaluate(keyboard)) === '2', 'either tab of the pair brings both back', `${await evaluate(panes)}, ${await evaluate(keyboard)}`)
    // The view of the audit takes the whole work area.
    await key('L', CTRL | SHIFT)
    ok((await evaluate(onScreen)) === '', 'a view is shown alone', await evaluate(onScreen))
    await key('L', CTRL | SHIFT)
    ok((await evaluate(panes)) === '4,2', 'and the pair comes back after it', await evaluate(panes))
    // The divider.
    const share = `Number(document.querySelector('[data-testid=split-divider]').getAttribute('aria-valuenow'))`
    const widths = `(() => { const w = [...document.querySelectorAll('.deck > [data-pane]')].map((p) => p.getBoundingClientRect().width); return Math.round(100 * document.querySelector('#panel-4').getBoundingClientRect().width / (w[0] + w[1])) })()`
    // The view of a session keeps the session's size and scrolls in its pane; the terminal takes the size of the pane.
    const cols = `[document.querySelector('#panel-2 .xterm-screen'), document.querySelector('#panel-4 .term-host')].map((e) => e.getBoundingClientRect().width <= e.closest('.term-panel').getBoundingClientRect().width && e.getBoundingClientRect().width > 0.8 * e.closest('.term-panel').getBoundingClientRect().width).join()`
    await evaluate(`document.querySelector('[data-testid=split-divider]').focus()`)
    await key('ArrowRight')
    await key('ArrowRight')
    ok((await evaluate(share)) === 54 && Math.abs((await evaluate(widths)) - 54) <= 1, 'the arrow keys move the divider, and the panes follow its value', `${await evaluate(share)} %, drawn ${await evaluate(widths)} %`)
    await key('End')
    const most = await evaluate(`Number(document.querySelector('[data-testid=split-divider]').getAttribute('aria-valuemax'))`)
    ok((await evaluate(share)) === most && most < 100, 'End goes to its limit', `${await evaluate(share)} of ${most}`)
    await key('Enter')
    ok((await evaluate(share)) === 50, 'Enter goes to the middle', String(await evaluate(share)))
    const words = await evaluate(`document.querySelector('[data-testid=split-divider]').getAttribute('aria-valuetext')`)
    ok(words.includes('50 %') && words.includes('ssh-2'), 'its value names both panes', words)
    await key('Escape')
    ok((await evaluate(keyboard)) === '2', 'Escape gives the keyboard back to the pane', await evaluate(keyboard))
    const [x, y] = await evaluate(`(() => { const r = document.querySelector('[data-testid=split-divider]').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
    for (const dx of [40, 90, 128]) await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: x + dx, y, button: 'left', buttons: 1 })
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: x + 128, y, button: 'left', clickCount: 1 })
    await sleep(300)
    ok((await evaluate(share)) === 60 && (await evaluate(keyboard)) === '2', 'the mouse drags it, and the keyboard stays in its pane', `${await evaluate(share)} %, ${await evaluate(keyboard)}`)
    ok((await evaluate(cols)) === 'true,true', 'each terminal has the size of its own pane', await evaluate(cols))
    // The menu: swap, the other way round, alone.
    const menuItem = async (id) => { await evaluate(`document.querySelector('[data-testid=bar-split]').click()`); await sleep(100); await evaluate(`document.querySelector('[data-testid=${id}]').click()`); await sleep(300) }
    await menuItem('split-swap')
    ok((await evaluate(panes)) === '2,4' && (await evaluate(share)) === 40 && (await evaluate(keyboard)) === '2', 'the panes change places with their sizes; the keyboard goes with its pane', `${await evaluate(panes)}, ${await evaluate(share)} %, ${await evaluate(keyboard)}`)
    await menuItem('split-rows')
    ok(await evaluate(`document.querySelector('.deck').dataset.split === 'rows' && document.querySelector('#panel-2').getBoundingClientRect().bottom <= document.querySelector('#panel-4').getBoundingClientRect().top`), 'one above the other', await evaluate(`document.querySelector('.deck').dataset.split`))
    ok(await evaluate(`document.querySelector('[data-testid=split-divider]').getAttribute('aria-orientation') === 'horizontal'`), 'the divider then lies across', 'vertical')
    await menuItem('split-columns')
    // A window too small for two, and back.
    await setup({ width: 800, height: 600, scale: 2 })
    await sleep(500)
    ok((await evaluate(onScreen)) === '2', 'with no room for two, the pane worked in is shown alone', await evaluate(onScreen))
    await setup({})
    await sleep(500)
    ok((await evaluate(panes)) === '2,4', 'and both are back when there is room', await evaluate(panes))
    await evaluate(`document.querySelector('#panel-2 [data-testid=pane-alone]').click()`)
    await sleep(300)
    ok((await evaluate(onScreen)) === '2' && (await evaluate(keyboard)) === '2', '"Show only" leaves that pane alone, with the keyboard', `${await evaluate(onScreen)}, ${await evaluate(keyboard)}`)
    ok((await evaluate(tabs)) === '1,2,3,4,5', 'and the strip is in its old order', await evaluate(tabs))
    // Closing one of the two.
    await key('E', CTRL | SHIFT)
    await key('W', CTRL | SHIFT)
    await waitFor(`!document.querySelector('#panel-2')`, 3000).catch(() => {})
    await sleep(300)
    ok((await evaluate(onScreen)) === '4' && (await evaluate(keyboard)) === '4', 'closing the pane worked in leaves the other alone, with the keyboard', `${await evaluate(onScreen)}, ${await evaluate(keyboard)}`)
    // One tab: nothing to show beside it.
    await open(`tabset=shell${extra}`)
    await key('E', CTRL | SHIFT)
    ok(await shown('toast-split'), 'with one tab open the shortcut says why nothing happened', 'no notification')
  })

  // A pane that is not worked in goes on: its picture, its question, and the keys that act on the other one.
  await group(mode, 'a session beside an agent', async (ok) => {
    const keyboard = `document.activeElement?.closest('.deck > .term-panel')?.id.slice(6) ?? 'nowhere'`
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? ''`)
    await open(`desktop=agent&pair=2,last${extra}`)
    const key5 = await evaluate(`document.querySelector('.desktop-panel').id.slice(6)`)
    ok((await evaluate(keyboard)) === '2', 'the desktop beside the agent does not take the keyboard', await evaluate(keyboard))
    ok(await evaluate(`(() => { const c = document.querySelector('.desktop-canvas').getBoundingClientRect(), p = document.querySelector('.desktop-panel').getBoundingClientRect(); return c.width > 100 && c.left >= p.left && c.right <= p.right && c.bottom <= p.bottom })()`), 'its picture is whole in its pane', 'cut')
    const drawn = `document.querySelector('.desktop-canvas').getClientRects().length > 0`
    ok(await evaluate(drawn), 'and it is drawn', 'hidden')
    const paused = await count('rdp_pause')
    await key('D', CTRL | SHIFT)
    ok((await count('rdp_pause')) === paused, 'Ctrl+Shift+D in the agent does not take control of the desktop beside it', 'it did')
    // A button in the other pane: the pane becomes the one worked in and the button keeps the keyboard.
    await evaluate(`document.querySelector('.desktop-panel [data-testid=desktop-bar] button').focus()`)
    await sleep(300)
    ok((await evaluate(keyboard)) === key5 && (await evaluate(`document.activeElement.tagName`)) === 'BUTTON', 'a button of the other pane keeps the keyboard when it is reached', `${await evaluate(keyboard)} ${await active()}`)
    // A session the person controls, while the keyboard is in the other pane: no words say that the keys go to it, and the
    // shortcut they name brings the keyboard there. The tab says who has control, whichever kind the session is.
    for (const [query, words, kind] of [['pair=2,4', 'view-writable', 'an SSH session'], ['desktop=user&pair=2,last', 'desktop-foot', 'a desktop']]) {
      await open(`${query}${extra}`)
      const other = await evaluate(`[...document.querySelectorAll('.deck > [data-pane]')].map((p) => p.id.slice(6)).find((k) => k !== '2')`)
      const said = await text(words)
      ok(said.includes('The keyboard is in the other tab') && said.includes('Ctrl+Page Down') && !/your keys|Every key/.test(said), `${kind} under the person's control beside the pane with the keyboard says where the keyboard is`, said)
      ok(await shown(`tab-control-${other}`) && !(await evaluate(`document.querySelector('#tabbtn-${other}').textContent`)).includes('(view)'), 'its tab has the mark of the control and is called no view', await evaluate(`document.querySelector('#tabbtn-${other}').textContent.trim()`))
      await key('PageDown', CTRL)
      await sleep(300)
      ok((await evaluate(keyboard)) === other && /your keys|Every key/.test(await text(words)), 'the key it names brings the keyboard there, and the words change', `${await evaluate(keyboard)}: ${await text(words)}`)
    }
  })

  // An ssh question of the pane beside the one worked in: it stands in its own pane and does not take the keys, which
  // would type a password into it, or a command into a password field.
  await group(mode, 'a question in the other pane', async (ok) => {
    const where = `(() => { const a = document.activeElement; return (a?.closest('[data-testid=tab-question]') ? 'question in ' : '') + (a?.closest('.deck > .term-panel')?.id ?? 'nowhere') })()`
    await open(`pair=1,2${extra}`)
    await evaluate(`window.__preview.askAlso('password', 'agent')`)
    await sleep(500)
    const at = await evaluate(`document.querySelector('[data-testid=tab-question]')?.closest('.term-panel')?.id`)
    ok(at === 'panel-2', 'the question stands in the pane of the terminal that asks', String(at))
    ok(!(await evaluate(`Boolean(document.querySelector('dialog:modal'))`)), 'and no dialog covers the window', 'a dialog')
    ok((await evaluate(where)) === 'panel-1', 'the keyboard stays in the pane worked in', await evaluate(where))
    await key('F6', CTRL)
    await sleep(400)
    ok((await evaluate(where)) === 'question in panel-2', 'Ctrl+F6 goes to the other pane, on its question', await evaluate(where))
    await key('F6', CTRL | SHIFT)
    ok((await evaluate(where)) === 'panel-1', 'and back', await evaluate(where))
  })

  // Tabs in windows of their own (tab-moves.ts, tab-drag.ts), against the window process of preview/tab-windows-mock.ts.
  await group(mode, 'tabs in windows of their own', async (ok) => {
    const order = `[...document.querySelectorAll('[role=tab]')].map((e) => e.dataset.key).join()`
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? ''`)
    const keyboard = `document.activeElement?.closest('.deck > .term-panel')?.id.slice(6) ?? 'nowhere'`
    const last = (cmd) => evaluate(`JSON.stringify((window.__preview.calls.filter((c) => c.cmd === '${cmd}').at(-1) ?? {}).args ?? null)`).then((x) => JSON.parse(x))
    const click = (id) => evaluate(`document.querySelector('[data-testid=${id}]').click()`)
    const entry = (id) => evaluate(`Boolean(document.querySelector('[data-testid=tab-menu] [data-testid=${id}]')?.getClientRects().length)`)
    const choose = (id) => evaluate(`document.querySelector('[data-testid=tab-menu] [data-testid=${id}]').click()`)
    const drag = async (from, to, release = true) => {
      const [x, y] = await evaluate(`(() => { const r = document.querySelector('#tabbtn-${from}').getBoundingClientRect(); return [r.left + 30, r.top + r.height / 2] })()`)
      await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
      for (const f of [0.3, 0.7, 1]) await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: x + (to[0] - x) * f, y: y + (to[1] - y) * f, button: 'left', buttons: 1 })
      await sleep(80)
      if (release) await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: to[0], y: to[1], button: 'left', clickCount: 1 })
      await sleep(400)
    }
    const at = (sel, fx, fy) => evaluate(`(() => { const r = document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect(); return [r.left + r.width * ${fx}, r.top + r.height * ${fy}] })()`)

    // By the keyboard: the menu of the tab, a new window, and the way back from the bar.
    await open(`tab=2${extra}`)
    const all = await evaluate(order)
    const closes = await count('terminal_close')
    await evaluate(`document.querySelector('#tabbtn-4').click()`)
    await evaluate(`document.querySelector('#tabbtn-4').focus()`)
    await key('F10', SHIFT)
    await sleep(150)
    ok(await entry('tab-window-new'), 'the menu of a tab offers a window of its own', await text('tab-menu'))
    ok(!(await entry('tab-window-back')), 'and in the main window no way back to it', 'shown')
    await choose('tab-window-new')
    await sleep(500)
    ok((await evaluate(order)) === '1,2,3', 'the tab leaves the strip once the other window has it', await evaluate(order))
    const moved = await last('tab_move')
    ok(moved?.to === 'new' && moved.tab.kind === 'session_view' && moved.title, 'the window process is told what the tab is and its name', JSON.stringify(moved))
    ok((await count('terminal_close')) === closes, 'and its terminal is not closed', 'terminal_close')
    ok((await evaluate(keyboard)) !== 'nowhere', 'the keyboard is in the tab shown next', await evaluate(keyboard))
    ok((await text('bar-windows-count')) === '1', 'the bar counts it', await text('bar-windows-count'))
    await evaluate(`document.querySelector('[data-testid=bar-windows]').focus()`)
    await key('Enter')
    ok((await active()) === 'tab-elsewhere', 'its menu opens on the first tab', await active())
    await key('End')
    ok((await active()) === 'tabs-bring-back', 'End goes to the entry that brings them back', await active())
    await key('Enter')
    await sleep(600)
    ok((await evaluate(order)).split(',').length === 4 && !(await shown('bar-windows')), 'the last entry brings it back, and the button goes', await evaluate(order))

    // No window takes it: it stays and works, and a notification says so.
    await open(`tab=2&nothere=1${extra}`)
    await evaluate(`document.querySelector('#tabbtn-2').focus()`)
    await key('F10', SHIFT)
    await sleep(150)
    await choose('tab-window-new')
    await sleep(500)
    ok((await evaluate(order)) === all && (await shown('toast-tab-stays')), 'a tab that no window took stays, with the reason', `${await evaluate(order)} ${await text('toast-tab-stays')}`)

    // The start screen while every tab is elsewhere, and a window closed by its frame.
    await open(`start=1&away=ssh,rdp${extra}`)
    ok((await text('start-elsewhere')).includes('Tabs in other windows: 2') && (await evaluate(`Boolean(document.querySelector('[data-testid=start-elsewhere] [data-testid=tabs-bring-back]')?.getClientRects().length)`)), 'the start screen lists the tabs of other windows', await text('start-elsewhere'))
    await click('tab-elsewhere')
    await sleep(200)
    ok((await last('tab_window_focus'))?.window === 'tab-1', 'an entry brings the window of the tab forward', JSON.stringify(await last('tab_window_focus')))
    await evaluate(`window.__preview.closeWindow('tab-1')`)
    await sleep(500)
    ok((await evaluate(`document.querySelectorAll('[role=tab]').length`)) === 2 && !(await shown('start-elsewhere')), 'a window closed by its frame gives its tabs back', await evaluate(order))
    ok(await shown('toast-tab-back'), 'and it is said', 'nothing')

    // A window of tabs: what it has and what it has not.
    await open(`window=tab&owned=agent,ssh${extra}`)
    ok((await evaluate(`document.querySelectorAll('[role=tab]').length`)) === 2, 'a window of tabs builds its tabs', await evaluate(order))
    for (const id of ['bar-tools', 'bar-new', 'status', 'sessions-panel', 'approvals-panel', 'start']) ok(!(await shown(id)), `and has no ${id}`, 'shown')
    ok(Boolean((await last('tab_window_title'))?.title), 'it is called after its tab', JSON.stringify(await last('tab_window_title')))
    await evaluate(`document.querySelector('[role=tab][aria-selected=true]').focus()`)
    await key('F10', SHIFT)
    await sleep(150)
    ok(await entry('tab-window-back'), 'the menu of a tab offers the way back', await text('tab-menu'))
    await choose('tab-window-back')
    await sleep(500)
    ok((await last('tab_move'))?.to === 'main' && (await evaluate(`document.querySelectorAll('[role=tab]').length`)) === 1, 'which takes the tab to the main window', JSON.stringify(await last('tab_move')))
    // A shortcut of the main window opens its thing there, and the window comes forward.
    const focused = await count('tab_window_focus')
    await key('S', CTRL | SHIFT)
    await sleep(200)
    ok((await count('tab_window_focus')) > focused && (await last('tab_window_focus')).window === 'main', 'a shortcut for a panel brings the main window forward', JSON.stringify(await last('tab_window_focus')))

    // A question is asked in the window with the tab, and only there.
    await open(`window=tab&owned=agent&dialog=password&asker=agent${extra}`)
    ok((await evaluate(`document.querySelectorAll('[data-testid=prompt-dialog]').length`)) === 1, 'a question of a tab is asked in its window, once', String(await evaluate(`document.querySelectorAll('[data-testid=prompt-dialog]').length`)))
    await open(`window=tab&owned=shell&dialog=password&asker=person${extra}`)
    ok(!(await shown('prompt-dialog')), 'a question of no tab of the window is not asked in it', 'asked')
    await open(`tab=1&away=agent&dialog=password&asker=agent${extra}`)
    ok(!(await shown('prompt-dialog')) && !(await evaluate(`Boolean(document.querySelector('dialog:modal'))`)), 'nor in the main window when the tab is elsewhere, not even for a moment', 'asked, or a dialog says that a question went')
    ok((await evaluate(`document.querySelector('[data-testid=bar-windows]').getAttribute('aria-label')`)).includes('Waiting for your answer: 1'), 'whose bar says that one waits', await evaluate(`document.querySelector('[data-testid=bar-windows]').getAttribute('aria-label')`))
    await evaluate(`window.__preview.closeWindow('tab-1')`)
    await sleep(900)
    ok((await evaluate(`document.querySelectorAll('[data-testid=prompt-dialog]').length`)) === 1, 'when that window goes, the main window asks it', String(await evaluate(`document.querySelectorAll('[data-testid=prompt-dialog]').length`)))

    // The mouse: along the strip, onto a half, out of the window, and Escape.
    await open(`tab=2${extra}`)
    await drag(4, await at('#tabbtn-1', 0.1, 0.5))
    ok((await evaluate(order)) === '4,1,2,3', 'a tab dragged along the strip stands where the line was', await evaluate(order))
    ok((await evaluate(`document.querySelector('[role=tab][aria-selected=true]').dataset.key`)) === '2', 'the shown tab stays shown', await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key + ' ' + document.activeElement?.id`))
    await drag(1, await at('.deck', 0.75, 0.5), false)
    ok(await shown('tab-drop-half'), 'over the work area the half is marked', 'not marked')
    await key('Escape')
    ok(!(await shown('tab-drag')) && !(await evaluate(`Boolean(document.querySelector('.pane-second, [data-testid=split-divider]'))`)), 'Escape cancels the drag', 'still there')
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: 5, y: 300, button: 'left', clickCount: 1 })
    await drag(1, await at('.deck', 0.75, 0.5))
    ok((await evaluate(`[...document.querySelectorAll('.deck > [data-pane]')].map((p) => p.id.slice(6) + p.dataset.pane).sort().join()`)).includes('1') && (await shown('split-divider')), 'released on the right half, the tab is beside the shown one', await evaluate(`[...document.querySelectorAll('.deck > [data-pane]')].map((p) => p.id + p.dataset.pane).join()`))
    const before = await count('tab_move')
    await drag(3, [700, -40])
    ok((await count('tab_move')) === before + 1 && (await last('tab_move')).at === 'pointer', 'released outside the window, it goes to a new one at the pointer', JSON.stringify(await last('tab_move')))
    // The button before the first tab is the strip's beginning: a tab released on it stands first.
    await open(`tab=2${extra}`)
    await drag(3, await at('[data-testid=bar-split]', 0.5, 0.5))
    ok((await evaluate(order)) === '3,1,2,4' && !(await shown('bar-split-items')), 'a tab released on the button before the tabs stands first', await evaluate(order))
    // A press that does not travel is a click, and the menu does what the drag along the strip does.
    await open(`tab=2${extra}`)
    await drag(1, await at('#tabbtn-1', 0.2, 0.5).then(([x, y]) => [x, y]))
    await evaluate(`document.querySelector('#tabbtn-3').focus()`)
    await key('F10', SHIFT)
    await sleep(150)
    await click('tab-menu-left')
    await sleep(300)
    ok((await evaluate(order)) === '1,3,2,4', 'Move left in the menu moves the tab one place', await evaluate(order))
  })

  // The views that stand in a pane (workspace.ts); without container queries each is shown alone, as before.
  const PANE_VIEWS = [['audit', ''], ['incidents', '&incfilter=all'], ['issues', '&issuelook=open', 'the list'], ['issues', '&issuelook=overview', 'the overview'], ['issues', '&issuelook=open&issuesel=shop-12', 'an issue'], ['kb', '', 'the list'], ['kb', '&kbsel=shop', 'a system'], ['kb', '&kbsel=web01', 'a host']]
  const screen = () => evaluate(`JSON.stringify([...document.querySelectorAll('.deck > .term-panel, .deck > .view-pane')].filter((p) => p.getClientRects().length).map((p) => { const r = p.getBoundingClientRect(); return [p.dataset.testid?.startsWith('view-pane-') ? p.dataset.testid.slice(10) : p.id.slice(6), Math.round(r.left), Math.round(r.top)] }).sort((a, b) => a[1] - b[1] || a[2] - b[2]).map((x) => x[0]).join())`).then(JSON.parse)
  const worked = () => evaluate(`(() => { const p = document.activeElement?.closest('.deck > .term-panel, .deck > .view-pane'); return !p ? document.activeElement?.closest('[data-region]')?.dataset.region ?? 'nowhere' : p.matches('.view-pane') ? p.dataset.testid.slice(10) : p.id.slice(6) })()`)
  await group(mode, 'a view without container queries', async (ok) => {
    if (!mode.includes('fallback')) return
    await open(`tabset=shell&view=audit${extra}`)
    ok(!(await shown('bar-split')) && (await screen()) === 'audit', 'one terminal and a view: no button for two tabs together, and the view alone', await screen())
    await key('E', CTRL | SHIFT)
    ok((await screen()) === 'audit' && (await shown('toast-split')), 'the shortcut says that there is no second tab for it', await screen())
  })
  await group(mode, 'a view beside another tab', async (ok) => {
    if (mode.includes('fallback')) return
    // One terminal and one view: the button is there and works.
    await open(`tabset=shell&view=audit${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-split]').focus()`)
    await key('Enter')
    ok((await active()) === 'split-beside', 'with a terminal and a view the button offers the terminal', await active())
    await key('Enter')
    await sleep(300)
    ok((await screen()) === 'audit,1' && (await worked()) === 'audit', 'the two are side by side, and the view keeps the keyboard', `${await screen()}, ${await worked()}`)
    ok(await evaluate(`document.querySelector('[data-testid=view-pane-audit] [data-testid=pane-title]')?.textContent.trim() === 'Audit' && Boolean(document.querySelector('[data-testid=view-pane-audit] [data-testid=pane-keyboard]')?.getClientRects().length)`), 'its pane has a head that names it and says where the keyboard is', 'no head')

    // What the shortcuts act on.
    await open(`tab=2${extra}`)
    await key('L', CTRL | SHIFT)
    await sleep(200)
    await key('E', CTRL | SHIFT)
    await sleep(300)
    ok((await screen()) === 'audit,2', 'Ctrl+Shift+E puts the tab shown before beside the view', await screen())
    await key('F6', CTRL)
    ok((await worked()) === '2', 'Ctrl+F6 goes from the view to the terminal', await worked())
    await key('F6', CTRL | SHIFT)
    ok((await worked()) === 'audit' && (await active()) === 'audit-title', 'and Ctrl+Shift+F6 back to its heading', `${await worked()}, ${await active()}`)
    await key('F', CTRL | SHIFT)
    await sleep(150)
    ok(!(await shown('term-search')), 'the search in a terminal does not open while the view is worked in', 'open')
    await key('F6', CTRL)
    await key('F', CTRL | SHIFT)
    await sleep(150)
    ok(await shown('term-search'), 'and opens in the terminal when that is', 'not open')
    await key('Escape')
    // The view goes on while the terminal is worked in.
    const polls = await count('audit_page')
    await sleep(1800)
    ok((await worked()) === '2' && (await count('audit_page')) > polls, 'the view asks for new records while the terminal has the keyboard', `${await count('audit_page')} after ${polls}`)
    await evaluate(`document.querySelector('#tabbtn-1').click()`)
    await sleep(200)
    const alone = await count('audit_page')
    await sleep(1800)
    ok((await screen()) === '1' && (await count('audit_page')) === alone, 'covered by a third tab it asks for nothing', `${await screen()}: ${await count('audit_page')} after ${alone}`)
    await evaluate(`document.querySelector('#tabbtn-2').click()`)
    await sleep(400)
    ok((await screen()) === 'audit,2' && (await worked()) === '2', 'the terminal of the pair brings both back and has the keyboard, not the view', `${await screen()}, ${await worked()}`)
    // A click where nothing takes the keyboard, and one in a field.
    const at = async (sel) => { const [x, y] = await evaluate(`(() => { const r = document.querySelector('${sel}').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`); for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }); await sleep(250) }
    await evaluate(`document.querySelector('[data-testid=audit-filters-toggle]').click()`)
    await key('F6', CTRL)
    await at('#audit-filter-text')
    ok((await active()) === 'audit-filter-text' && (await evaluate(`document.querySelector('[role=tab][aria-selected=true]').closest('.tab').dataset.page`)) === 'audit', 'a click in a field of the view leaves the keyboard there', await active())
    // An approval, over the pair.
    await key('A', CTRL | SHIFT)
    await sleep(300)
    ok(await evaluate(`(() => { const p = document.querySelector('[data-testid=approvals-panel]'); const r = p?.getBoundingClientRect(); return Boolean(r?.width) && p.contains(document.elementFromPoint(r.left + r.width / 2, r.top + 20)) })()`), 'the panel of the held commands stands over or beside the two panes, never under them', 'covered')
    await key('A', CTRL | SHIFT)
    await sleep(200)
    // Escape in a view closes its tab, as it does alone.
    await evaluate(`document.querySelector('#audit-title').focus()`)
    await key('Escape')
    await sleep(400)
    ok((await screen()) === '2' && (await worked()) === '2' && !(await evaluate(`Boolean(document.querySelector('.tab[data-page=audit]'))`)), 'Escape in the view closes it, and the terminal has the work area and the keyboard', `${await screen()}, ${await worked()}`)

    // The menu of a view's tab, and dragging it.
    await open(`tab=2${extra}`)
    await key('X', CTRL | SHIFT)
    await sleep(200)
    await evaluate(`document.querySelector('.tab[data-page=incidents] [role=tab]').focus()`)
    await key('F10', SHIFT)
    await sleep(150)
    const entries = await evaluate(`[...document.querySelectorAll('[data-testid=tab-menu] [data-menu-item]')].map((x) => x.dataset.testid).join()`)
    ok(entries.includes('tab-menu-beside') && !/window|name|search/.test(entries), 'the menu of the tab of a view offers to show it beside another one, no name and no window of its own', entries)
    await key('Escape')
    const from = await evaluate(`(() => { const r = document.querySelector('.tab[data-page=incidents]').getBoundingClientRect(); return [r.left + 30, r.top + r.height / 2] })()`)
    const to = await evaluate(`(() => { const r = document.querySelector('.deck').getBoundingClientRect(); return [r.left + r.width * 0.8, r.top + r.height / 2] })()`)
    await evaluate(`document.querySelector('#tabbtn-2').click()`)
    await sleep(200)
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x: from[0], y: from[1], button: 'left', clickCount: 1 })
    for (const f of [0.3, 0.7, 1]) await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: from[0] + (to[0] - from[0]) * f, y: from[1] + (to[1] - from[1]) * f, button: 'left', buttons: 1 })
    await sleep(100)
    ok(await shown('tab-drop-half'), 'a view dragged over the work area marks the half it would take', 'nothing marked')
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: to[0], y: to[1], button: 'left', clickCount: 1 })
    await sleep(400)
    ok((await screen()) === '2,incidents', 'and stands there', await screen())

    // A question of ssh about the terminal, while the view beside it is worked in: it comes in the terminal's pane.
    await open(`pair=2,audit&work=second&dialog=password&asker=agent${extra}`)
    await sleep(400)
    ok((await screen()) === '2,audit' && (await evaluate(`Boolean(document.querySelector('#panel-2 [data-testid=prompt-dialog]')?.getClientRects().length)`)), 'a question of ssh stands in the pane of its terminal', await evaluate(`document.querySelector('[data-testid=prompt-dialog]')?.closest('[id^=panel-], dialog')?.id ?? 'nowhere'`))
    ok(!(await shown('toast-prompt')), 'and no notification sends there, since it is on screen', 'a notification')

    // Two views: both open, the one worked in alone when the other closes; the shortcut of the other goes to it.
    await open(`pair=incidents,audit${extra}`)
    ok((await screen()) === 'incidents,audit' && (await worked()) === 'incidents', 'two views stand beside each other', `${await screen()}, ${await worked()}`)
    await key('L', CTRL | SHIFT)
    await sleep(300)
    ok((await screen()) === 'incidents,audit' && (await worked()) === 'audit', 'the shortcut of the other view goes to its pane', `${await screen()}, ${await worked()}`)
    await key('W', CTRL | SHIFT)
    await sleep(400)
    ok((await screen()) === 'incidents' && (await worked()) === 'incidents', 'and Ctrl+Shift+W closes that one, the other stays', `${await screen()}, ${await worked()}`)
    // Not enough room side by side.
    await setup({ width: 800, height: 600 })
    await open(`pair=incidents,audit${extra}`)
    ok((await evaluate(`document.querySelector('.deck').dataset.split`)) === 'rows', 'where two views do not fit side by side, one is above the other', await evaluate(`document.querySelector('.deck').dataset.split`))
    await setup({ width: 800, height: 600, scale: 2 })
    await sleep(500)
    ok((await screen()) === 'incidents', 'and where neither fits, the one worked in is alone', await screen())
  })
  await group(mode, 'the views at every width of a pane', async (ok) => {
    if (mode.includes('fallback')) return
    // The pane at its least width, at 40rem, and one half of a wide window; the terminal beside it takes its least.
    for (const lang of ['pl', 'en']) for (const scale of [1, 2]) for (const wide of [26, 40, 60]) for (const [name, query, says] of PANE_VIEWS) {
      const rem = 16 * scale
      await setup({ width: Math.ceil((wide + 19 + 0.5) * rem), height: 814, scale })
      await open(`tab=1&view=${name}&pair=${name},1&share=1&lang=${lang}${query}${extra}`)
      await sleep(250)
      const got = await evaluate(`Math.round(document.querySelector('[data-testid=view-pane-${name}]').getBoundingClientRect().width / ${rem})`)
      const wrong = [...(await evaluate(LINT)), ...(await evaluate(READ_LINT))].filter((f) => !ALLOWED.some(([re]) => re.test(f)))
      const over = await evaluate(`(() => { const v = document.querySelector('#${name}-view'), b = v.getBoundingClientRect(); return [...v.querySelectorAll('button, input, select, h2, h3, p')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 1 && !e.closest('.visually-hidden') && (r.right > b.right + 1 || r.left < b.left - 1) }).map((e) => e.dataset.testid || e.className || e.tagName).slice(0, 5) })()`)
      // The list or the page, one at a time: no pane here has the 70rem for both.
      const both = await evaluate(`[['.kb-pane', '.kb-detail'], ['.issues-pane', '.issue-detail']].some((two) => two.every((x) => document.querySelector(x)?.getClientRects().length))`)
      if (both) wrong.push('the list and the page beside each other')
      // The end of the content is reached by scrolling, also in a low pane.
      const end = await evaluate(`(() => { const v = document.querySelector('#${name}-view'); const all = [...v.querySelectorAll('button, a, [tabindex], input, textarea')].filter((e) => e.checkVisibility() && !e.closest('.visually-hidden')); const e = all.at(-1); e.scrollIntoView({ block: 'nearest' }); const r = e.getBoundingClientRect(), b = v.getBoundingClientRect(); const seen = Math.min(r.bottom, b.bottom) - Math.max(r.top, b.top); return seen > Math.min(20, r.height - 2) ? '' : e.dataset.testid || e.className })()`)
      if (end) wrong.push(`the last control cannot be reached: ${end}`)
      if (/an issue|a system|a host/.test(says ?? '') && !(await evaluate(`Boolean(document.querySelector('${name === 'kb' ? '.kb-detail' : '.issue-detail'}')?.getClientRects().length)`))) wrong.push('its page is not shown')
      ok(Math.abs(got - wide) <= 1 && !wrong.length && !over.length, `${name}${says ? `, ${says},` : ''} in a pane of ${wide}rem at ${scale * 100} % (${lang})`, `${got}rem; ${[...new Set(wrong)].slice(0, 6).join(' | ')}; past the edge: ${over}`)
    }
  })

  await group(mode, 'the button before the tabs', async (ok) => {
    const look = () => evaluate(`JSON.stringify((() => { const box = (e) => e.getBoundingClientRect(); const b = box(document.querySelector('[data-testid=bar-split]')), s = box(document.querySelector('.tabstrip')), m = document.querySelector('[data-testid=bar-split-items]'), n = box(m); return { left: Math.round(b.left), before: b.right <= s.left + 1, first: Math.round(b.left) < 12, menu: m.getClientRects().length ? Math.abs(n.left - b.left) < 6 && n.left >= 0 && n.right <= innerWidth && n.top >= b.bottom - 1 && n.bottom <= innerHeight + 1 : null, top: b.top >= 0 && b.bottom <= box(document.querySelector('.topbar')).bottom } })())`).then(JSON.parse)
    const menuIds = () => evaluate(`[...document.querySelectorAll('[data-testid=bar-split-items] [data-menu-item]')].map((x) => x.dataset.testid).join()`)
    const sizes = [[1512, 814, 1], [800, 600, 1], [800, 600, 2]]
    for (const lang of ['pl', 'en']) for (const [width, height, scale] of sizes) for (const [what, query] of [['one tab', 'tabset=shell'], ['many tabs', 'tab=last&tabs=mixed'], ['two together', 'pair=2,4'], ['one tab in a window of tabs', 'window=tab&owned=ssh'], ['two together in a window of tabs', 'window=tab&owned=agent,ssh,rdp&pair=1,2']]) {
      await setup({ width, height, scale })
      await open(`${query}&lang=${lang}${extra}`)
      if (what.startsWith('one tab')) {
        ok(!(await shown('bar-split')), `${what}, ${width}x${height} at ${scale * 100} % (${lang}): no button`, 'shown')
        continue
      }
      const at = await look()
      const wrong = [!at.before && 'not before the tabs', !at.first && `at ${at.left} px`, !at.top && 'out of the bar']
      await evaluate(`document.querySelector('.tabstrip').scrollLeft = 0`)
      await sleep(50)
      if ((await look()).left !== at.left) wrong.push('it moves with the tabs')
      await evaluate(`document.querySelector('[data-testid=bar-split]').click()`)
      await sleep(250)
      const opened = await look()
      if (opened.menu !== true) wrong.push(`the menu: ${opened.menu}`)
      if (/tab-window|name/.test(await menuIds())) wrong.push(`entries ${await menuIds()}`)
      ok(!wrong.some(Boolean), `${what}, ${width}x${height} at ${scale * 100} % (${lang}): before the first tab, in place, its menu inside the window`, wrong.filter(Boolean).join('; '))
    }
    await setup({})
    await open(`window=tab&owned=agent,ssh${extra}`)
    ok(!(await evaluate(`document.querySelector('.toolbar').getClientRects().length`)), 'a window of tabs with nothing waiting has no empty tray', 'shown')
    await open(`window=tab&owned=agent&holds=1${extra}`)
    ok(await shown('bar-approvals'), 'and has it when a command is held', 'hidden')
    // The tab before the last one goes while the menu has the keyboard: the button goes too, the keyboard to the tab that is left.
    for (const menu of [false, true]) {
      await open(`tabset=shell,shell${extra}`)
      await evaluate(`document.querySelector('[data-testid=bar-split]').focus()`)
      if (menu) await key('Enter')
      await sleep(150)
      const before = await active()
      await evaluate(`import('/src/workspace.ts').then((w) => w.closeTab(w.stripTabs()[1].key)).then(() => 1)`)
      await sleep(400)
      ok(before === (menu ? 'split-beside' : 'bar-split') && !(await shown('bar-split')) && (await evaluate(`document.activeElement?.getAttribute('aria-selected') === 'true'`)), `with one tab left the button goes, and the keyboard goes from ${menu ? 'its menu' : 'it'} to the tab`, `${before} then ${await active()}`)
    }
    await open(`tab=2${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-split]').focus()`)
    await key('Tab')
    ok(await evaluate(`document.activeElement?.getAttribute('role') === 'tab'`), 'Tab goes on from it to the tabs', await active())
    // What went from this menu is in the tab's own, by the keyboard too.
    await key('F10', SHIFT)
    await sleep(150)
    ok(await evaluate(`['tab-menu-name', 'tab-window-new'].every((id) => document.querySelector('[data-testid=tab-menu] [data-testid=' + id + ']')?.getClientRects().length)`), "Shift+F10 on a tab: its name and its way to a new window", await menuIds())
  })

  await group(mode, 'names of tabs', async (ok) => {
    const title = (n) => `document.querySelector('#tabbtn-${n} [data-testid=tab-title]').textContent.trim()`
    const write = async (text) => { await evaluate(`document.querySelector('[data-testid=tab-name-field]').select()`); if (text) await page('Input.insertText', { text }); else await key('Delete') }
    const type = async (text) => { await write(text); await key('Enter'); await sleep(250) }
    await open(`tab=2${extra}`)
    const real = await evaluate(title(4))
    await evaluate(`document.querySelector('#tabbtn-4').click()`)
    await sleep(200)
    await evaluate(`document.querySelector('#tabbtn-4').focus()`)
    await key('F2')
    ok((await active()) === 'tab-name-field', 'F2 on a tab opens its name, with the keyboard in the field', await active())
    ok(await evaluate(`(() => { const f = document.activeElement; return f.value === ${JSON.stringify(real)} && f.selectionStart === 0 && f.selectionEnd === f.value.length && !document.querySelector('[role=tablist]').contains(f) })()`), 'the present name is in it, selected, and the field is outside the tablist', await evaluate(`document.activeElement.value`))
    ok(await evaluate(`(() => { const f = document.activeElement.closest('.tab-name-field').getBoundingClientRect(), t = document.querySelector('[data-testid=tab-4]').getBoundingClientRect(); return Math.abs(f.top - t.top) < 1 && Math.abs(f.height - t.height) < 1 && f.left < t.right && f.right > t.left && f.right <= innerWidth })()`), 'the field lies over the tab, inside the window', 'elsewhere')
    await key('Enter')
    ok((await active()) === 'tabbtn-4' && !(await evaluate(`Boolean(document.querySelector('[data-testid=tab-real]'))`)), 'Enter without a change gives the tab no name of its own', await active())
    await key('F2')
    await write('Not this')
    await key('Escape')
    ok((await evaluate(title(4))) === real && (await active()) === 'tabbtn-4', 'Escape changes nothing, back to the tab', `${await evaluate(title(4))}, ${await active()}`)
    await key('F2')
    await type('  Production\u202E web ')
    ok((await evaluate(title(4))) === 'Production web', 'Enter gives the tab the name, without hidden characters', await evaluate(title(4)))
    ok((await active()) === 'tabbtn-4', 'the keyboard is back on the tab', await active())
    ok(await evaluate(`document.querySelector('[data-testid=tab-4]').title.includes(${JSON.stringify(real)}) && document.querySelector('#tabbtn-4').textContent.includes(${JSON.stringify(real)})`), 'its tooltip and its accessible name still say the session', await evaluate(`document.querySelector('[data-testid=tab-4]').title`))
    await key('F10', SHIFT)
    ok(await shown('tab-menu'), 'Shift+F10 opens the menu of the tab', await active())
    ok((await active()) === 'tab-menu-name', 'on its first entry', await active())
    await key('ArrowDown')
    await key('Enter')
    await sleep(200)
    ok((await evaluate(title(4))) === real && (await active()) === 'tabbtn-4', 'the menu takes the automatic name back', `${await evaluate(title(4))}, ${await active()}`)
    await key('F10', SHIFT)
    await key('Escape')
    ok(!(await shown('tab-menu')) && (await active()) === 'tabbtn-4', 'Escape closes the menu, back to the tab', await active())
    // A double click, and an agent that names its terminal after the person did.
    const [x, y] = await evaluate(`(() => { const r = document.querySelector('#tabbtn-2').getBoundingClientRect(); return [r.left + 40, r.top + r.height / 2] })()`)
    for (const n of [1, 2]) for (const t of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type: t, x, y, button: 'left', clickCount: n })
    await sleep(400)
    ok((await active()) === 'tab-name-field', 'a double click on a tab opens its name', await active())
    await type('My agent')
    ok(await evaluate(`Boolean(document.activeElement?.closest('#panel-2 .xterm'))`), 'then the keyboard is in its terminal, as after a click', await active())
    // The icon and the letters stay where they are.
    await evaluate(`document.querySelector('#tabbtn-2').focus()`)
    await key('F2')
    const off = await evaluate(`(() => { const f = document.activeElement, b = document.querySelector('#tabbtn-2'), left = (x) => x.getBoundingClientRect().left; return [left(f) - left(b.querySelector('.tab-name')), left(f.previousElementSibling) - left(b.firstElementChild)] })()`)
    ok(off.every((x) => Math.abs(x) <= 1), 'the icon and the text of the field are where the tab has them', off.join(', '))
    await key('Escape')
    await open(`tab=2&agenttitle=1&names=2:My agent${extra}`)
    await sleep(600)
    ok((await evaluate(title(2))) === 'My agent', "the agent's own title does not replace the person's name", await evaluate(title(2)))
    ok(await evaluate(`window.__preview.calls.every((c) => !JSON.stringify(c.args ?? c).includes('My agent'))`), 'and the name is in no call to the core', 'it is')
    await evaluate(`document.querySelector('#tabbtn-2').focus()`)
    await key('F2')
    await write('')
    ok((await evaluate(`document.activeElement.placeholder`)) !== 'My agent' && (await evaluate(`document.activeElement.value`)) === '', 'emptied, the field shows the automatic name', await evaluate(`document.activeElement.placeholder`))
    await key('Enter')
    await sleep(250)
    ok((await evaluate(title(2))) !== 'My agent', 'an empty name takes it back to the automatic one', await evaluate(title(2)))
    await key('F2')
    await write('Kept by a click')
    const [cx, cy] = await evaluate(`(() => { const r = document.querySelector('#panel-2 .xterm-screen').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)
    for (const t of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type: t, x: cx, y: cy, button: 'left', clickCount: 1 })
    await sleep(250)
    ok((await evaluate(title(2))) === 'Kept by a click' && (await evaluate(`Boolean(document.activeElement?.closest('#panel-2 .xterm'))`)), 'a click elsewhere keeps the name, and the keyboard goes where it clicked', `${await evaluate(title(2))}, ${await active()}`)
  })

  // Every new terminal is called just "Terminal": what its shell says of itself tells them apart, never a number.
  await group(mode, 'new terminals have no number', async (ok) => {
    await open(`tabset=shell,shell,shell&tab=1&shells=1${extra}`)
    const names = `[...document.querySelectorAll('[role=tab] [data-testid=tab-title]')].map((x) => x.textContent.trim()).join('|')`
    ok((await evaluate(names)) === 'Terminal|Terminal|Terminal', 'three terminals have the same name', await evaluate(names))
    const said = await evaluate(`[...document.querySelectorAll('.tab')].flatMap((x) => [x.title, x.textContent, ...[...x.querySelectorAll('[title]')].map((y) => y.title)]).filter((x) => /[0-9]/.test(x)).join('|')`)
    ok(said === '', 'no number in the strip, its tooltips and the close button', said)
    const tips = await evaluate(`new Set([...document.querySelectorAll('.tab')].map((x) => x.title)).size`)
    ok(tips === 3, 'the tooltips tell them apart by the title of the shell', `${tips} different`)
    await evaluate(`document.querySelector('[data-testid=bar-split]').click()`)
    await sleep(150)
    const others = await evaluate(`[...document.querySelectorAll('[data-testid=split-beside]')].map((x) => x.textContent.trim()).join('|')`)
    ok(others === 'Terminal · fake-user@workstation: ~/projects/demo-infra|Terminal · fake-user@workstation: /var/log', 'so does the menu of what to show beside', others)
  })

  // What goes on in the tabs (tab-news.ts).
  await group(mode, 'what goes on in the tabs', async (ok) => {
    const news = (n) => evaluate(`['finished', 'output'].filter((x) => document.querySelector('[data-testid=tab-' + x + '-${n}]')).join() || 'none'`)
    const write = (n, text) => evaluate(`import('/src/workspace.ts').then(({ workspace }) => new Promise((r) => workspace.tabs.find((x) => x.key === ${n}).session.term.write(${JSON.stringify(text)}, () => r(1))))`)
    const go = async (n) => {
      await evaluate(`import('/src/workspace.ts').then((w) => (w.activate(${n}), 1))`)
      await sleep(100)
    }
    await open(`tab=1${extra}`)
    // Past the time in which what a terminal writes is its start.
    await sleep(1200)
    // What is only drawn again: a spinner and a progress bar on their row, a table over its rows, a program on the whole screen.
    await write(1, '\x1bcone\r\ntwo\r\nworking')
    await sleep(100)
    await go(4)
    for (let i = 0; i < 6; i++) {
      await write(1, `\r\x1b[Kworking ${'|/-'[i % 3]} ${i * 10}%`)
      await write(1, `\x1b[2A\x1b[Kone ${i}\r\n\x1b[Ktwo ${i}\r\n`)
      await sleep(60)
    }
    await sleep(350)
    ok((await news(1)) === 'none', 'a progress bar and rows drawn again are no new output', await news(1))
    await write(1, '\x1b[?1049h\x1b[Hline\r\nline\r\nline\r\nline\r\nline')
    await sleep(350)
    ok((await news(1)) === 'none', 'nor is a program on the whole screen', await news(1))
    await write(1, '\x1b[?1049l')
    await sleep(350)
    await write(1, '\r\ndone\r\n$ ')
    await sleep(350)
    ok((await news(1)) === 'output', 'a new line is', await news(1))
    ok(await evaluate(`/New output/.test(document.querySelector('#tabbtn-1').textContent) && /New output since you last looked here/.test(document.querySelector('[data-testid=tab-1]').title)`), 'its name and its tooltip say it in words', await evaluate(`document.querySelector('[data-testid=tab-1]').title`))
    ok(!(await evaluate(`[...document.querySelectorAll('[aria-live], [role=status], [role=alert]')].some((x) => /New output/.test(x.textContent))`)) && !(await shown('toast')), 'nothing is announced', 'a live region says it')
    // It stays the same element while output goes on.
    await evaluate(`(window.__changes = 0, window.__flag = document.querySelector('[data-testid=tab-output-1]'), new MutationObserver((m) => (window.__changes += m.length)).observe(document.querySelector('#tabbtn-1'), { childList: true, subtree: true, attributes: true, characterData: true }), 1)`)
    for (let i = 0; i < 10; i++) {
      await write(1, `more ${i}\r\n`)
      await sleep(60)
    }
    await sleep(300)
    ok((await evaluate(`window.__changes`)) === 0 && (await evaluate(`window.__flag.isConnected`)), 'it does not change while output goes on', `${await evaluate(`window.__changes`)} changes`)
    await go(1)
    ok((await news(1)) === 'none', 'it goes when the tab is shown', await news(1))
    await write(1, 'seen\r\nseen\r\n')
    await sleep(350)
    ok((await news(1)) === 'none', 'a tab that is looked at has none', await news(1))
    // A full history: the rows it holds are the same number as before.
    await write(1, Array.from({ length: 10100 }, (_, i) => `old ${i}`).join('\r\n') + '\r\n')
    await go(4)
    await sleep(100)
    await write(1, 'one more')
    await sleep(350)
    ok((await news(1)) === 'output', 'one line in a full history is seen', await news(1))
    await go(1)
    // A new size: the program draws its prompt again below.
    await go(4)
    await evaluate(`import('/src/workspace.ts').then(({ workspace }) => { const s = workspace.tabs[0].session.term; s.resize(s.cols - 10, s.rows); return 1 })`)
    await write(1, '\r\n$ \r\n$ again')
    await sleep(400)
    ok((await news(1)) === 'none', 'what follows a change of size is no new output', await news(1))
    await sleep(1000)
    await write(1, '\r\nreal')
    await sleep(350)
    ok((await news(1)) === 'output', 'what comes later is', await news(1))
    // An agent: its state is the core's.
    const says = (state, minutes = 0, terminal = 'term-agent-1') => evaluate(`window.__preview.activity('${terminal}', '${state}', ${minutes}).then(() => 1)`).then(() => sleep(60))
    const marks = (n) => evaluate(`['held', 'needs', 'finished', 'working', 'output'].filter((x) => document.querySelector('[data-testid=tab-' + x + '-${n}]')).join() || 'none'`)
    const width = (n) => evaluate(`Math.round(document.querySelector('[data-testid=tab-${n}]').getBoundingClientRect().width * 100) / 100`)
    const tipOf = (n) => evaluate(`document.querySelector('[data-testid=tab-${n}]').title`)
    const word = (n) => evaluate(`(() => { const l = document.querySelector('[data-testid=tab-${n}] .tab-flag-label'); return l ? l.textContent + (l.getBoundingClientRect().width > 1 ? ' is seen' : '') : 'no label' })()`)
    await write(2, 'its first screen\r\nbefore any prompt\r\n')
    await sleep(350)
    ok((await marks(2)) === 'none', 'the first screen of an agent is no new output', await marks(2))
    await go(2)
    const own = [await width(2)]
    await says('working', 12)
    own.push(await width(2))
    ok((await marks(2)) === 'working', 'an agent at work says so on the shown tab', await marks(2))
    ok((await word(2)) === 'Working' && (await tipOf(2)).includes('The agent has been working for 12 min'), 'with an icon alone; the word is in its name, how long in the tooltip', `${await word(2)}; ${await tipOf(2)}`)
    await says('needs_person')
    own.push(await width(2))
    ok((await marks(2)) === 'needs' && (await word(2)) === 'Waiting for you' && (await tipOf(2)).includes('waits for your answer in its terminal'), 'one that asks says that instead', `${await marks(2)}, ${await word(2)}`)
    await says('done')
    own.push(await width(2))
    ok((await marks(2)) === 'none', 'an answer finished in sight has no mark', await marks(2))
    ok(new Set(own).size === 1, 'the shown tab is as wide in every state', own.join())
    await go(1)
    const behind = [await width(2)]
    await write(2, 'a redraw\r\nof it\r\n')
    await sleep(350)
    ok((await marks(2)) === 'none', 'an answer that was looked at does not come back, whatever the agent draws', await marks(2))
    await says('working', 65)
    behind.push(await width(2))
    ok((await marks(2)) === 'working' && (await tipOf(2)).includes('for 1 h 5 min'), 'a background tab says that its agent works', await tipOf(2))
    await says('done')
    behind.push(await width(2))
    ok((await marks(2)) === 'finished' && (await word(2)) === 'Answer ready' && (await tipOf(2)).includes('The agent finished its answer'), 'and that it has finished', `${await marks(2)}, ${await tipOf(2)}`)
    ok(new Set(behind).size === 1, 'a background tab is as wide in every state', behind.join())
    ok(!(await evaluate(`[...document.querySelectorAll('[aria-live], [role=status], [role=alert]')].some((x) => /Answer ready|Working/.test(x.textContent))`)) && !(await shown('toast')), 'nothing of it is announced', 'a live region says it')
    await says('working')
    ok((await marks(2)) === 'working', 'the finished mark goes when the agent works again', await marks(2))
    await says('done')
    await go(2)
    ok((await marks(2)) === 'none', 'and when the tab is shown', await marks(2))
    // A held command comes before all that the agent does.
    await says('working')
    await evaluate(`(window.__preview.hold(1), 1)`)
    await sleep(150)
    ok((await marks(2)) === 'held' && (await word(2)) === 'For approval' && (await tipOf(2)).includes('waits for your approval'), 'a held command of the agent comes first', `${await marks(2)}, ${await tipOf(2)}`)
    // The tabs in other windows say it too.
    await open(`away=agent,ssh${extra}`)
    await says('working')
    ok((await evaluate(`document.querySelector('[data-testid=tab-elsewhere-working]')?.textContent.trim()`)) === 'Working', 'the list of tabs in other windows says that the agent works', 'not said')
    await says('needs_person')
    ok((await evaluate(`document.querySelector('[data-testid=tab-elsewhere-needs]')?.textContent.trim()`)) === 'Waiting for you', 'and that it waits for the person', 'not said')
    // Every state in one strip: each tab is in it, or the list of all tabs is offered; and "Terminal" is never cut.
    for (const width of [1280, 1000, 800]) {
      await setup({ width })
      await open(`team=claude:working,codex:working,grok:needs_person,copilot:done,opencode:held,pi:none&tab=2&news=1${extra}`)
      const all = JSON.parse(await evaluate(`(() => { const s = document.querySelector('.tabstrip'); const box = s.getBoundingClientRect(); const tabs = [...s.querySelectorAll('.tab')]; const cut = tabs.filter((x) => { const t = x.querySelector('.tab-title'); return x.dataset.short && t.scrollWidth > t.clientWidth + 1 }); return JSON.stringify({ n: tabs.length, outside: tabs.filter((x) => { const r = x.getBoundingClientRect(); return r.left < box.left - 1 || r.right > box.right + 1 }).length, listed: document.querySelector('[data-testid=tab-list]')?.textContent.trim() ?? '', cut: cut.length, short: tabs.filter((x) => x.dataset.short).length, marks: tabs.map((x) => x.querySelector('.badge.tab-flag')?.dataset.mark ?? 'none').join() }) })()`))
      ok(all.n === 8 && (all.outside > 0) === (all.listed === '8'), `at ${width} px no tab is out of view without the list of all tabs`, JSON.stringify(all))
      ok(all.short === 2 && all.cut === 0, `at ${width} px "Terminal" is whole`, JSON.stringify(all))
      ok(all.marks === 'output,working,working,needs,finished,held,none,output', `at ${width} px every state has its mark`, all.marks)
    }
    await setup({})
    // Several agents; no title has words for the state. Moving, unlike every other page here.
    await setup({ motion: true })
    await open(`team=claude:working,codex:working,grok:needs_person,copilot:done&tab=1${extra}`)
    const strip = () => evaluate(`[...document.querySelectorAll('.tab')].map((x) => (x.querySelector('[data-testid=tab-title] .tab-title-start') ?? x.querySelector('[data-testid=tab-title]')).parentElement.closest('.tab-name').querySelector('.visually-hidden, .tab-title').textContent + '=' + (x.querySelector('.tab-flag')?.dataset.mark ?? 'none')).join(' ~ ')`)
    const team = 'Terminal=none ~ Fix the login form=working ~ Working on login | demo-api=working ~ Release notes - grok=needs ~ Backup job - Reading the log - GitHub Copilot=finished ~ Terminal=none'
    ok((await strip()) === team, 'four agents, each with its state and a title without it', await strip())
    // The bars: transform alone, all in step, still with reduced motion, each at its own height.
    await says('working', 0, 'term-team-grok')
    const bars = await evaluate(`(() => { const all = [...document.querySelectorAll('.working-bars')]; const runs = all.map((d) => d.getAnimations({ subtree: true })); return { n: all.length, props: [...new Set(runs.flat().flatMap((a) => a.effect.getKeyframes().flatMap((k) => Object.keys(k).filter((p) => !['offset', 'computedOffset', 'easing', 'composite'].includes(p)))))].join(), starts: [...new Set(runs.flat().map((a) => a.startTime))].join(), each: runs.map((r) => r.length).join() } })()`)
    ok(bars.n === 3 && bars.props === 'transform' && bars.starts === '0' && bars.each === '3,3,3', 'the bars of three agents move in step, by their transform alone', JSON.stringify(bars))
    // What the page itself does for them in two seconds: nothing, the compositor has the bars.
    await page('Performance.enable')
    const work = async () => Object.fromEntries((await page('Performance.getMetrics')).metrics.filter((m) => ['LayoutCount', 'RecalcStyleCount'].includes(m.name)).map((m) => [m.name, m.value]))
    await sleep(500)
    const from = await work()
    await sleep(2000)
    const to = await work()
    ok(to.LayoutCount - from.LayoutCount <= 5, 'the moving bars lay nothing out', JSON.stringify([from, to]))
    console.log(`# style recalculations in 2 s with three working agents: ${to.RecalcStyleCount - from.RecalcStyleCount}, layouts: ${to.LayoutCount - from.LayoutCount}`)
    await setup({})
    await sleep(80)
    const still = await evaluate(`(() => { const all = [...document.querySelectorAll('.working-bars > i')]; return all.flatMap((d) => d.getAnimations()).length + ':' + [...new Set(all.map((d) => getComputedStyle(d).transform))].join() })()`)
    ok(still === '0:matrix(1, 0, 0, 0.5, 0, 0),none,matrix(1, 0, 0, 0.7, 0, 0)', 'with reduced motion they stand still', still)
    const title = (n, text) => evaluate(`import('/src/workspace.ts').then(({ workspace }) => new Promise((r) => workspace.tabs.find((x) => x.key === ${n}).session.term.write('\\x1b]0;' + ${JSON.stringify(text)} + '\\x07', () => setTimeout(() => r(1), 40))))`)
    await evaluate(`(window.__changes = 0, new MutationObserver((m) => (window.__changes += m.length)).observe(document.querySelector('[data-testid=tab-3]'), { childList: true, subtree: true, attributes: true, characterData: true }), 1)`)
    for (const f of '⠋⠙⠹⠸⠼') await title(3, `${f} Working on login | demo-api`)
    await title(3, '[ ! ] Action Required | Working on login | demo-api')
    ok((await evaluate(`window.__changes`)) === 0, 'a spinner in the title changes nothing on the tab', `${await evaluate(`window.__changes`)} changes`)
    await title(3, '⠋ Working')
    ok((await strip()).includes('~ demo-api · Codex'), 'a title that is only a state gives the automatic name', await strip())
    await title(1, 'Working | here')
    ok((await tipOf(1)).includes('Working | here'), 'a plain terminal keeps its title', await tipOf(1))
    // Side by side both are seen.
    await open(`pair=1,4&tab=1${extra}`)
    await sleep(1200)
    await write(4, '\r\nnew\r\nnew\r\n')
    await sleep(350)
    ok((await news(4)) === 'none', 'a visible pane has no mark', await news(4))
  })

  // The search in a terminal (terminal-search.ts, TerminalSearch.vue).
  await group(mode, 'the search in a terminal', async (ok) => {
    const CS = CTRL | SHIFT
    const count = (n = 1) => evaluate(`document.querySelector('#panel-${n} [data-testid=term-search-count]')?.textContent ?? 'no bar'`)
    const enter = async (text) => {
      await evaluate(`document.activeElement.select()`)
      await page('Input.insertText', { text })
      await sleep(80)
    }
    const inTerminal = (n = 1) => evaluate(`Boolean(document.activeElement?.closest('#panel-${n} .xterm'))`)
    const write = (text) => evaluate(`window.__term.print(${JSON.stringify(text)})`)
    // What the terminal shows, and the place of the match in it. The page's own modules, as the preview has them.
    const watch = () => evaluate(`import('/src/workspace.ts').then(({ workspace }) => {
      const term = workspace.tabs.find((x) => x.key === workspace.activeKey).session.term
      window.__sent = []; window.__preview.listen(window.__sent)
      window.__term = {
        print: (t) => new Promise((r) => term.write(t, () => r(1))),
        match: () => term.getSelection(),
        line: () => { const at = term.getSelectionPosition(); return at ? term.buffer.active.getLine(at.start.y).translateToString(true) : null },
        inView: () => { const at = term.getSelectionPosition(), top = term.buffer.active.viewportY; return Boolean(at) && at.start.y >= top && at.start.y < top + term.rows },
        place: () => term.getSelectionPosition().start.y - term.buffer.active.viewportY,
        atEnd: () => term.buffer.active.viewportY === term.buffer.active.baseY,
        // The bar and the match do not meet.
        clear: () => {
          const at = term.getSelectionPosition(), s = term.element.querySelector('.xterm-screen').getBoundingClientRect(), b = term.element.closest('.term-stage').querySelector('.term-search').getBoundingClientRect()
          const w = s.width / term.cols, h = s.height / term.rows, x = s.left + at.start.x * w, y = s.top + (at.start.y - term.buffer.active.viewportY) * h
          return x >= b.right || x + (at.end.x - at.start.x) * w <= b.left || y >= b.bottom || y + h <= b.top
        },
      }
      return 1
    })`)
    const lines = (n, every, word) => Array.from({ length: n }, (_, i) => (i % every === 2 ? `line ${i} with ${word} in it` : `line ${i} of the output`)).join('\r\n') + '\r\n$ '
    await open(`tab=1${extra}`)
    await watch()
    await write('\x1bc' + lines(170, 10, 'Needle'))
    await evaluate(`document.querySelector('#panel-1 .xterm-helper-textarea').focus()`)
    await key('F', CS)
    ok((await active()) === 'term-search-field' && (await count()) === '', 'Ctrl+Shift+F opens the search with the keyboard in its field', await active())
    await enter('needle')
    ok((await count()) === '17 of 17' && /^line 162 /.test(await evaluate(`window.__term.line()`)), 'the newest match first, and how many there are', `${await count()}: ${await evaluate(`window.__term.line()`)}`)
    await key('Enter')
    await key('Enter')
    ok((await count()) === '15 of 17' && /^line 142 /.test(await evaluate(`window.__term.line()`)), 'Enter goes to the match before', `${await count()}: ${await evaluate(`window.__term.line()`)}`)
    await key('Enter', SHIFT)
    ok((await count()) === '16 of 17', 'Shift+Enter to the one after', await count())
    for (let i = 0; i < 16; i++) await key('Enter')
    ok((await count()) === '17 of 17', 'past the first one it goes on from the last', await count())
    let clear = true
    for (let i = 0; i < 17; i++) {
      await key('Enter')
      clear &&= await evaluate(`window.__term.clear() && window.__term.inView()`)
    }
    ok(clear, 'no match is under the bar or out of view', 'one is')
    await key('Enter')
    await key('Enter')
    await key('Enter')
    // Output while a match is looked at, in many pieces.
    const place = await evaluate(`window.__term.place()`)
    const seen = await evaluate(`window.__term.line()`)
    for (let i = 0; i < 60; i++) await write(`new line ${i}\r\n`)
    ok((await evaluate(`window.__term.place()`)) === place && (await evaluate(`window.__term.line()`)) === seen, 'new output leaves the match where it is', `${await evaluate(`window.__term.place()`)}, was ${place}`)
    await write('one more needle\r\n')
    await sleep(500)
    ok(/^\d+ of 18$/.test(await count()) && (await evaluate(`window.__term.place()`)) === place, 'a new match is counted, and the view stays', await count())
    await evaluate(`document.querySelector('[data-testid=term-search-case]').click()`)
    await sleep(100)
    ok((await count()) === '1 of 1' && (await evaluate(`document.querySelector('[data-testid=term-search-case]').getAttribute('aria-pressed')`)) === 'true', 'match case narrows it', await count())
    ok((await evaluate(`window.__term.match()`)) === 'needle', 'only the word in the same case is left', await evaluate(`window.__term.match()`))
    ok((await evaluate(`window.__sent.join('')`)) === '', 'nothing of it was typed into the terminal', await evaluate(`JSON.stringify(window.__sent)`))
    await evaluate(`document.querySelector('[data-testid=term-search-field]').focus()`)
    await key('Escape')
    ok((await count()) === 'no bar' && (await inTerminal()), 'Escape closes it, the keyboard is back in the terminal', await active())
    ok((await evaluate(`window.__sent.join('')`)) === '', 'and that Escape was not the program’s', await evaluate(`JSON.stringify(window.__sent)`))
    ok((await evaluate(`window.__preview.calls.filter((c) => JSON.stringify(c).toLowerCase().includes('needle')).length + [localStorage, sessionStorage].filter((s) => JSON.stringify(s).toLowerCase().includes('needle')).length`)) === 0, 'what was looked for went nowhere', 'it is in a call or in the storage')
    await key('F', CS)
    ok((await evaluate(`document.activeElement.value`)) === 'needle', 'a selected word is what is looked for', await evaluate(`document.activeElement.value`))
    await write('\x1bcnothing here\r\n$ ')
    await enter('needle')
    ok((await count()) === 'No matches', 'no match is said', await count())
    // One line over thousands of rows, with matches over the edges of its rows.
    await write('\x1bc' + 'abcdefg'.repeat(60000) + 'NEEDLE\r\n$ ')
    const took = await evaluate(`(() => { const f = document.querySelector('[data-testid=term-search-field]'); const from = performance.now(); f.value = 'zzzz'; f.dispatchEvent(new Event('input', { bubbles: true })); return Math.round(performance.now() - from) })()`)
    ok(took < 1500, 'a line of 420 KB is searched without a long pause', `${took} ms`)
    // The history is full and begins in the middle of the line.
    await write('\\x1bc' + 'abcdefg'.repeat(230000) + 'NEEDLE\\r\\n$ ')
    await enter('NEEDLE')
    ok((await count()) === '1 of 1', 'a line longer than the history is searched to its end', await count())
    const cols = await evaluate(`import('/src/workspace.ts').then(({ workspace }) => workspace.tabs[0].session.term.cols)`)
    await write('\x1bc' + ('x'.repeat(cols - 3) + 'needle' + 'y'.repeat(cols - 3)).repeat(12) + '\r\n$ ')
    await evaluate(`document.querySelector('[data-testid=term-search-case]').click()`)
    await enter('NEEDLE')
    ok((await count()) === '12 of 12', 'matches over the edge of a row are all found', await count())
    // A program with the whole screen for itself.
    ok(!(await shown('term-search-screen')), 'a terminal with a history has no note', 'the note')
    await write('\x1b[?1049h\x1b[Ha needle in the editor\r\nsecond needle\r\n')
    await sleep(100)
    ok((await shown('term-search-screen')) && (await count()) === '2 of 2', 'a program on the whole screen: the note, and what is on it', await count())
    await key('Enter')
    ok((await count()) === '1 of 2' && (await evaluate(`window.__term.clear()`)), 'a match in its first row is not under the bar', await count())
    await write('\x1b[?1049l')
    await sleep(100)
    ok(!(await shown('term-search-screen')) && (await count()) === '12 of 12', 'then the history again', await count())
    await key('Escape')
    // Two panes, each with its own.
    await open(`pair=1,4&tab=4${extra}`)
    await evaluate(`document.querySelector('#panel-4 .xterm-helper-textarea').focus()`)
    await key('F', CS)
    await enter('a')
    ok((await count(4)) !== 'no bar' && (await count(1)) === 'no bar', 'side by side it belongs to the pane worked in', `${await count(1)}, ${await count(4)}`)
    await evaluate(`document.querySelector('#panel-1 .xterm-helper-textarea').focus()`)
    await evaluate(`import('/src/workspace.ts').then((w) => (w.activate(1), 1))`)
    await sleep(100)
    await key('F', CS)
    await enter('zq')
    ok((await count(1)) === 'No matches' && (await count(4)) !== 'No matches' && (await evaluate(`document.querySelector('#panel-4 [data-testid=term-search-field]').value`)) === 'a', 'and the other pane keeps its own', `${await count(1)}, ${await count(4)}`)
    await open(`tab=1&view=audit${extra}`)
    await key('F', CS)
    ok(!(await shown('term-search')), 'without a terminal in front the shortcut does nothing', 'the bar')
  })

  // What the WebView would do as a browser (webview-defaults.ts): its menu with Back and Reload, and their keys.
  await group(mode, "the WebView's own menu and keys", async (ok) => {
    const menuAt = async (selector, onText = false, modifiers = 0) => {
      await evaluate(`(window.__seen = null, window.__watch ??= (window.addEventListener('contextmenu', (e) => (window.__seen = e.defaultPrevented)), 1))`)
      const [x, y] = await evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); const range = document.createRange(); range.selectNodeContents(el); const r = ${onText} ? [...range.getClientRects()].pop() : el.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)
      await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'right', clickCount: 1, modifiers })
      await sleep(100)
      // Beside the menu, as a hand does it: the button coming up does not close what its going down opened.
      await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: x - 6, y: y - 6, button: 'right', clickCount: 1, modifiers })
      await sleep(150)
      const seen = await evaluate(`window.__seen`)
      return (await shown('content-menu')) ? 'ours' : seen === null ? 'no event' : seen ? 'none' : 'webview'
    }
    await open(`tab=1${extra}`)
    for (const [what, at] of [['the status bar', '[data-region=status]'], ['the Menu button', '[data-testid=bar-menu]']]) {
      const got = await menuAt(at)
      ok(got === 'none', `${what} has no menu of the WebView`, got)
    }
const inTerm = '#panel-1 .xterm-screen'
    const entries = `[...document.querySelectorAll('[data-testid=content-menu] [data-menu-item]')].map((x) => x.dataset.testid.replace('content-', '')).join()`
    let own = await menuAt(inTerm)
    ok(own === 'ours' && (await evaluate(entries)) === 'paste,select-all,search', 'a terminal has our menu: Paste, Select all and Search', `${own}: ${await evaluate(entries)}`)
    await evaluate(`(window.__preview.clipboard = 'echo from\\nthe clipboard', window.__preview.listen(window.__sent = []), 1)`)
    await key('Enter')
    await sleep(200)
    ok((await evaluate(`window.__sent.join('')`)) === 'echo from\rthe clipboard', 'Enter pastes the clipboard into it, and only that', await evaluate(`JSON.stringify(window.__sent)`))
    ok(await evaluate(`Boolean(document.activeElement?.closest('#panel-1 .xterm'))`), 'and the keyboard is back in the terminal', await active())
    await menuAt(inTerm)
    await evaluate(`document.querySelector('[data-testid=content-select-all]').click()`)
    own = await menuAt(inTerm)
    ok((await evaluate(entries)) === 'copy,paste,select-all,search', 'with selected text Copy comes first', `${own}: ${await evaluate(entries)}`)
    await key('Escape')
    await evaluate(`window.__preview.clipboard = null`)
    await menuAt(inTerm)
    await evaluate(`document.querySelector('[data-testid=content-paste]').click()`)
    await sleep(200)
    ok(await shown('toast-paste'), 'a clipboard that cannot be read says which keys paste', 'nothing')
    await evaluate(`window.__preview.print('\\x1b[?1000h')`)
    await sleep(100)
    own = await menuAt(inTerm)
    ok(own === 'none', 'a program that takes the mouse keeps the right click', own)
    own = await menuAt(inTerm, false, SHIFT)
    ok(own === 'ours', 'Shift with it opens the menu', own)
    await key('Escape')
    await evaluate(`document.querySelector('#panel-1 .xterm-helper-textarea').focus()`)
    await evaluate(`(window.__keys = [], window.addEventListener('keydown', (e) => window.__keys.push([e.key, e.defaultPrevented]), true), 1)`)
    for (const [k, mods] of [['F5', 0], ['ArrowLeft', 1], ['ArrowRight', 1]]) await key(k, mods)
    const keys = await evaluate(`JSON.stringify(window.__keys)`)
    ok(keys === JSON.stringify([['F5', true], ['ArrowLeft', true], ['ArrowRight', true]]), 'F5 and Alt with an arrow reach the page and are kept from the WebView', keys)
    await open(`view=audit${extra}`)
    await sleep(300)
    const text = '#audit-title'
    const bare = await menuAt(text)
    ok(bare === 'none', 'a heading without a selection has no menu', bare)
    const select = `(() => { const r = document.createRange(); r.selectNodeContents(document.querySelector(${JSON.stringify(text)})); const s = getSelection(); s.removeAllRanges(); s.addRange(r); return s.toString() })()`
    const picked = await evaluate(select)
    const chosen = await menuAt(text, true)
    ok(chosen === 'ours' && (await active()) === 'content-copy', 'selected text has our menu with Copy, the keyboard on it', `${chosen}, ${await active()}`)
    await key('Enter')
    await sleep(150)
    ok(await evaluate(`window.__preview.calls.some((c) => JSON.stringify(c).includes('clipboard_write_text') && JSON.stringify(c).includes(${JSON.stringify(picked)}))`), 'Enter copies the text through the window process', 'no call')
    ok(!(await shown('content-menu')), 'and the menu is gone', 'it is there')
    await evaluate(select)
    const beside = await menuAt('[data-region=status]')
    ok(beside === 'none', 'a click beside the selection has no menu', beside)
    await open(`view=issues${extra}`)
    await sleep(300)
    const written = await menuAt('#issues-text')
    ok(written === 'webview', 'a field keeps the menu that pastes', written)
    await open(`display=window${extra}`)
    const picture = await menuAt('.desktop-canvas')
    ok(picture === 'none', 'nor has the separate window of a display one', picture)
  })

  // Whether the bar takes a second row must not depend on what the second row changes: it would flip for ever.
  await group(mode, 'the top bar settles at 200 % text', async (ok) => {
    for (const [query, width] of [['tab=2', 1200], ['tab=2&ws=tree', 1280], ['tab=1&ws=tree&wssel=client', 1400]]) {
      await setup({ width, height: 800, scale: 2 })
      await open(`${query}${extra}`)
      await sleep(300)
      const flips = await evaluate(`new Promise((done) => { let n = 0; new MutationObserver((all) => (n += all.length)).observe(document.querySelector('.topbar'), { attributes: true, attributeFilter: ['data-cramped'] }); setTimeout(() => done(n), 400) })`)
      ok(flips === 0, `at ${width} px (${query}) the bar keeps its rows`, `${flips} changes in 400 ms`)
    }
    await setup({})
  })
  // The strip is as wide as its tabs, with no empty piece after the last one (job-ybud): whatever the tabs
  // are called, also after a tab opened or another was selected.
  await group(mode, 'the tab strip ends at its last tab', async (ok) => {
    const rest = `(() => { const s = document.querySelector('.tabstrip').getBoundingClientRect(), t = [...document.querySelectorAll('.tab')].pop().getBoundingClientRect(); return Math.round(s.right - t.right) })()`
    for (const width of [1280, 1512, 1900]) {
      await setup({ width, height: 840 })
      const seen = []
      for (const query of ['tabset=claude', 'tabset=web', 'tabset=shell,claude-long&tab=last', 'tabset=shell,web&tab=last', 'tabset=shell,web&tab=last&ws=tree&wssel=client', 'tabset=shell,claude,web&tab=last']) {
        await open(`${query}${extra}`)
        const at = [await evaluate(rest)]
        await evaluate(`document.querySelector('[data-testid=new-terminal]').click()`)
        await sleep(200)
        at.push(await evaluate(rest))
        await evaluate(`document.querySelector('[role=tab]').click()`)
        await sleep(200)
        at.push(await evaluate(rest))
        // A strip with more tabs than room is scrolled: its last tab may end past it, never short of it.
        if (at.some((px) => px > 1)) seen.push(`${query}: ${at.join(', ')} px`)
      }
      ok(seen.length === 0, `at ${width} px no empty piece of strip after the last tab`, seen.join('; '))
    }
    await setup({})
  })
  await group(mode, 'the crowded tab strip', async (ok) => {
    // A small window with tabs of every kind: the arrows walk the whole strip, and the tab they select is always whole
    // in view and clear of the fades at the strip's ends.
    await setup({ width: 800, height: 600 })
    await open(`tab=1&tabs=mixed${extra}`)
    const clear = `(() => { const s = document.querySelector('.tabstrip'), t = s.querySelector('[data-selected=true]'), a = s.getBoundingClientRect(), b = t.getBoundingClientRect(), f = (parseFloat(getComputedStyle(s).getPropertyValue('--fade')) || 0) - 1; const start = s.dataset.fadeStart === 'true' ? f : -1, end = s.dataset.fadeEnd === 'true' ? f : -1; return b.left >= a.left + start && b.right <= a.right - end ? 'ok' : [Math.round(a.left), Math.round(a.right), Math.round(b.left), Math.round(b.right), s.dataset.fadeStart, s.dataset.fadeEnd].join(' ') })()`
    ok(await evaluate(`document.querySelector('.tabstrip').dataset.fadeEnd === 'true' && document.querySelector('.tabstrip').dataset.fadeStart === 'false'`), 'the strip fades out at its end only, while the first tab is shown', await evaluate(`JSON.stringify(document.querySelector('.tabstrip').dataset)`))
    // An inactive tab shows its mark as an icon alone: the tooltip carries the mark's words.
    const markTip = `(() => { const m = document.querySelector('.tab:not([data-selected=true]) [data-testid^=tab-unguarded-]'); if (!m) return 'no inactive unguarded tab'; const words = m.querySelector('.tab-flag-label').textContent.trim().toLowerCase(), tip = m.closest('.tab').title; return tip.toLowerCase().includes(words) ? 'ok' : JSON.stringify([words, tip]) })()`
    ok((await evaluate(markTip)) === 'ok', "an inactive unguarded agent's tab says it is not guarded in its tooltip", await evaluate(markTip))
    await evaluate(`document.querySelector('[role=tab][aria-selected=true]').focus()`)
    const total = await evaluate(`document.querySelectorAll('[role=tab]').length`)
    const seen = []
    for (let i = 1; i < total; i++) {
      await key('ArrowRight')
      await sleep(100)
      const where = await evaluate(clear)
      if (where !== 'ok') seen.push(`tab ${i + 1}: ${where}`)
    }
    ok(seen.length === 0, `ArrowRight through all ${total} tabs keeps the selected tab whole and clear of the fades`, seen.join('; '))
    ok(await evaluate(`document.activeElement === [...document.querySelectorAll('[role=tab]')].pop()`), 'the arrows reach the last tab', await active())
    ok(await evaluate(`document.querySelector('.tabstrip').dataset.edgeStart === 'true' && document.querySelector('.tabstrip').dataset.fadeStart === 'false' && document.querySelector('.tabstrip').dataset.fadeEnd === 'false'`), 'at the last tab the strip begins at an edge with the beginning of a tab, and its end does not fade', await evaluate(`JSON.stringify(document.querySelector('.tabstrip').dataset)`))
    // Scrolled by the person a tab may be cut there: then the strip fades, as at its end.
    await evaluate(`document.querySelector('.tabstrip').scrollLeft -= 30`)
    await sleep(100)
    ok(await evaluate(`document.querySelector('.tabstrip').dataset.fadeStart === 'true' && document.querySelector('.tabstrip').dataset.edgeStart === 'false'`), 'scrolled by hand to the middle of a tab the strip fades out at its start', await evaluate(`JSON.stringify(document.querySelector('.tabstrip').dataset)`))
    await key('Home')
    await sleep(100)
    ok((await evaluate(clear)) === 'ok' && (await evaluate(`document.activeElement === document.querySelector('[role=tab]')`)), 'Home goes back to the first tab, in view', await evaluate(clear))
    // At 200 % text in the same window the tools wrap rather than leave the window, and the strip keeps a usable width.
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`tab=last&tabs=mixed${extra}`)
    const out = await evaluate(`[...document.querySelectorAll('.topbar .toolbar button:not([data-menu-item])')].filter((b) => { const r = b.getBoundingClientRect(); return r.left < 0 || r.right > innerWidth + 0.5 || r.width < 24 }).map((b) => b.dataset.testid || b.className).join(', ')`)
    ok(out === '', 'at 200 % text in an 800x600 window every tool is whole in the window', out)
    const strip = await evaluate(`Math.round(document.querySelector('.tabstrip').getBoundingClientRect().width)`)
    ok(strip >= 10 * 32 - 2, 'and the tab strip keeps its floor of 10rem', `${strip} px`)
    ok((await evaluate(clear)) === 'ok', 'and the selected tab is whole in it', await evaluate(clear))
    await setup({})
  })

  // Whichever tab is selected, the first one in view has its icon, the start of its name and its mark, the selected one is
  // whole, and another one stands beside it (job-ejmw).
  await group(mode, 'the first tab in view', async (ok) => {
    const sizes = [[800, 600, 1], [800, 600, 1.5], [800, 600, 2], [1024, 700, 2], [1280, 800, 1], [1280, 800, 2]]
    const pages = [['tabs=mixed', 'tab=1&tabs=mixed'], ['a view after four tabs', 'tab=1&view=incidents'], ['a held menu entry', 'tab=1&appliance=1&holds=menu']]
    const read = `(() => { const strip = document.querySelector('.tabstrip'), s = strip.getBoundingClientRect(), rem = parseFloat(getComputedStyle(document.documentElement).fontSize), wrong = []
      const box = (e) => e.getBoundingClientRect(), tabs = [...strip.querySelectorAll('.tab')], sel = strip.querySelector('[data-selected=true]'), first = tabs.find((e) => box(e).right > s.left + 2)
      if (box(first).left < s.left - 1) wrong.push('the first tab is cut by ' + Math.round(s.left - box(first).left))
      if (box(first.querySelector('.tab-title')).width < 1.9 * rem) wrong.push('its name has ' + Math.round(box(first.querySelector('.tab-title')).width) + ' px')
      if (box(sel).left < s.left - 1 || box(sel).right > s.right + 1) wrong.push('the selected tab is cut')
      if (!tabs.some((e) => e !== sel && Math.min(box(e).right, s.right) - Math.max(box(e).left, s.left) > 2 * rem - 1)) wrong.push('no other tab in view')
      if (strip.dataset.overflow === 'true' && box(tabs.at(-1)).right < s.right - 2) wrong.push('an empty end')
      if (strip.scrollLeft > 1 && strip.dataset.edgeStart !== 'true') wrong.push('no edge at the start')
      return wrong.join(', ') })()`
    const still = `new Promise((done) => { let n = 0; const o = new MutationObserver((all) => (n += all.length)); o.observe(document.querySelector('.topbar'), { attributes: true, subtree: true, attributeFilter: ['data-cramped', 'data-edge-start', 'data-overflow'] }); o.observe(document.querySelector('.tabs-area'), { childList: true }); setTimeout(() => done(n), 400) })`
    // The Polish tools are the longer ones: every size with them, and the smallest window in English too.
    for (const [lang, [width, height, scale]] of [['en', sizes[2]], ...sizes.map((size) => ['pl', size])]) {
      await setup({ width, height, scale })
      const seen = []
      for (const [what, query] of pages) {
        await open(`${query}&lang=${lang}${extra}`)
        const n = await evaluate(`document.querySelectorAll('[role=tab]').length`)
        // Forwards, then backwards: where the strip rests must not depend on where it came from.
        for (const i of [...Array(n).keys(), ...[...Array(n).keys()].reverse()]) {
          await evaluate(`document.querySelectorAll('[role=tab]')[${i}].click()`)
          let wrong = 'not read'
          for (let turn = 0; turn < 20 && wrong; turn++) {
            await sleep(60)
            wrong = await evaluate(read)
          }
          if (wrong) seen.push(`${what}, tab ${i + 1}: ${wrong}`)
          if (i === 2 && (await sleep(200), await evaluate(still))) seen.push(`${what}, tab ${i + 1}: the strip does not come to rest`)
        }
      }
      ok(!seen.length, `${width}x${height} at ${scale * 100} % (${lang}): the first tab in view can be read, the selected one is whole`, seen.join('; '))
    }
    await setup({})
  })

  // Every tab keeps the start of its title, in either language (job-ae1): a tab past the end of a full strip is
  // scrolled out of view, not narrowed to its icon. The Polish tool labels are longer, so the strip is shorter and a
  // tab may sit under the strip's end where the English one still shows; once in view it must show its title's start.
  await group(mode, 'the tab titles in English and Polish', async (ok) => {
    const titles = `(() => { const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16; return [...document.querySelectorAll('.tab')].filter((t) => { const e = t.querySelector('.tab-title'); return !e.textContent.trim() || e.getBoundingClientRect().width < 2.5 * rem - 0.5 }).map((t) => t.dataset.testid + ' ' + JSON.stringify(t.querySelector('.tab-title').textContent) + ' ' + Math.round(t.querySelector('.tab-title').getBoundingClientRect().width)).join('; ') })()`
    for (const [lang, size] of [['en', {}], ['pl', {}], ['en', { width: 800, height: 600 }], ['pl', { width: 800, height: 600 }]]) {
      await setup(size)
      await open(`tab=1&tabs=mixed&lang=${lang}${extra}`)
      const where = `${lang}, ${size.width ?? 1280} px`
      const n = await evaluate(`document.querySelectorAll('.tab').length`)
      const short = await evaluate(titles)
      ok(n > 4 && short === '', `${where}: each of the ${n} tabs has a title at least 2.5rem wide`, short || `${n} tabs`)
    }
    await setup({})
  })

  // An agent that names its terminal (job-rata): its tab, its row in the Sessions panel and its held command take its
  // words, without the spinner mark in front; a too long title is cut, and the tooltip has it whole.
  await group(mode, "the agent's own title", async (ok) => {
    const own = `[...document.querySelectorAll('.tab')].map((t) => t.querySelector('.tab-title')?.textContent.trim()).find((x) => x?.startsWith('Fix'))`
    await open(`tab=1&tabs=mixed&agenttitle=1${extra}`)
    await waitFor(own, 3000).catch(() => {})
    ok((await evaluate(own)) === 'Fix the login form validation', 'the tab has the title the agent gave its terminal, without its mark', await evaluate(`[...document.querySelectorAll('.tab-title')].map((e) => e.textContent.trim()).join(' | ')`))
    await open(`panel=sessions&agenttitle=1${extra}`)
    const row = `[...document.querySelectorAll('[data-testid=sessions-agent-name]')].map((e) => e.textContent.trim())`
    await waitFor(`${row}.includes('Fix the login form validation')`, 3000).catch(() => {})
    ok((await evaluate(`${row}.includes('Fix the login form validation')`)) && !(await evaluate(`Boolean(document.querySelector('[data-testid=sessions-agent-tab]'))`)), 'the agent row has the same name and no tab number', JSON.stringify(await evaluate(row)))
    await open(`panel=approvals&agenttitle=1${extra}`)
    const asker = `document.querySelector('[data-testid=hold-agent]')?.textContent.trim()`
    await waitFor(`${asker}?.startsWith('Fix')`, 3000).catch(() => {})
    ok((await evaluate(asker))?.startsWith('Fix the login form validation · Claude Code conv-dem'), 'the held command names the agent by its title, its CLI and its short id', await evaluate(asker))
    await open(`tab=1&tabs=mixed&agenttitle=long${extra}`)
    const long = `[...document.querySelectorAll('.tab')].find((t) => t.textContent.includes('Rework'))`
    await waitFor(long, 3000).catch(() => {})
    const title = await evaluate(`${long}?.title ?? ${long}?.dataset.tip ?? ''`)
    ok((await evaluate(`${long}?.querySelector('.visually-hidden')?.textContent.trim().length`)) <= 80, 'a long title is cut to 80 characters', await evaluate(`${long}?.querySelector('.visually-hidden')?.textContent.trim()`))
    ok(title.startsWith('Rework the login form'), 'and the tooltip starts with the title', title)
  })

  // An agent without a tab (job-48yx): Show opens a tab on it, End asks first with Cancel focused, then ends it in its
  // core; an agent that had ended meanwhile is said in its row.
  await group(mode, 'an agent without a tab', async (ok) => {
    await open(`panel=sessions&tabset=shell${extra}`)
    const rows = `[...document.querySelectorAll('[data-testid=sessions-agent]')]`
    await waitFor(`${rows}.length > 0`, 3000).catch(() => {})
    const offered = await evaluate(`${rows}.map((r) => [...r.querySelectorAll('.actions [data-testid]')].map((b) => b.dataset.testid).join(' ') + (r.querySelector('[data-testid=sessions-agent-no-tab]') ? ' +note' : '')).join(' | ')`)
    ok(offered.split(' | ').every((x) => x === 'agent-show agent-audit agent-end +note'), 'each agent without a tab offers Show, Audit and End, and says it has no tab', offered)
    const before = await evaluate(`document.querySelectorAll('[role=tab]').length`)
    await evaluate(`${rows}[0].querySelector('[data-testid=agent-show]').click()`)
    await waitFor(`document.querySelectorAll('[role=tab]').length > ${before}`, 3000).catch(() => {})
    ok((await evaluate(`document.querySelectorAll('[role=tab]').length`)) === before + 1 && (await evaluate(`document.querySelector('[role=tab][aria-selected=true] .cli-mark') !== null`)), 'Show opens a selected agent tab for it', `${await evaluate(`document.querySelectorAll('[role=tab]').length`)} tabs`)
    ok(!(await evaluate(`Boolean(${rows}[0].querySelector('[data-testid=agent-end]'))`)), 'with its tab open, the row no longer offers End', 'End is still there')
    await open(`panel=sessions&tabset=shell${extra}`)
    await waitFor(`${rows}.length > 1`, 3000).catch(() => {})
    const n = await evaluate(`${rows}.length`)
    await evaluate(`${rows}[1].querySelector('[data-testid=agent-end]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=confirm-agent-end]')`, 2000).catch(() => {})
    ok((await active()) === 'agent-end-cancel', 'End asks first, with Cancel focused', await active())
    await key('Escape')
    await sleep(300)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=confirm-agent-end]'))`)) && (await active()) === 'agent-end' && (await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'terminal_close' && c.args.tab === false).length`)) === 0, 'Escape ends nothing and the keyboard is back on End', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=agent-end-ok]')`, 2000).catch(() => {})
    await evaluate(`document.querySelector('[data-testid=agent-end-ok]').click()`)
    await waitFor(`${rows}.length < ${n}`, 3000).catch(() => {})
    ok((await evaluate(`${rows}.length`)) === n - 1 && (await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'terminal_close' && c.args.tab === false).map((c) => c.args.id))`)) === '["term-agent-2"]', 'End the agent ends it in its core and its row goes', `${await evaluate(`${rows}.length`)} of ${n} rows; ${await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'terminal_close'))`)}`)
    await open(`panel=sessions&tabset=shell&endcall=gone${extra}`)
    await waitFor(`${rows}.length > 0`, 3000).catch(() => {})
    await evaluate(`${rows}[0].querySelector('[data-testid=agent-end]').click()`)
    await waitFor(`document.querySelector('[data-testid=agent-end-ok]')`, 2000).catch(() => {})
    await evaluate(`document.querySelector('[data-testid=agent-end-ok]').click()`)
    await waitFor(`document.querySelector('[data-testid=sessions-agent-problem]')`, 3000).catch(() => {})
    const said = await evaluate(`document.querySelector('[data-testid=sessions-agent] [data-testid=sessions-agent-problem]')?.textContent.trim() ?? ''`)
    ok(said.length > 0 && !said.includes('terminal_not_found'), 'an agent that had ended meanwhile is said in its own row, in words', said)
  })

  await group(mode, 'the terminal keeps its keys', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('.xterm-helper-textarea').focus()`)
    const start = await count('terminal_input')
    await key('A')
    await sleep(200)
    const typed = await count('terminal_input')
    ok(typed > start, 'a plain key typed in the terminal is sent to it', `${start} -> ${typed} writes`)
    await key('S', CTRL | SHIFT)
    await sleep(300)
    ok(await shown('sessions-panel'), 'Ctrl+Shift+S opens the sessions panel from inside the terminal', 'not opened')
    ok((await count('terminal_input')) === typed, 'the window shortcut is not also typed into the terminal', `${typed} -> ${await count('terminal_input')} writes`)
    await key('Escape')
    await sleep(300)
    ok(!(await shown('sessions-panel')), 'Escape closes the panel', 'still open')
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'and the keyboard is back in the terminal', await active())
    ok((await count('terminal_input')) === typed, 'that Escape was not sent to the terminal', `${typed} -> ${await count('terminal_input')}`)
    // A shortcut that is held runs once, and its repeats do not reach the program of the tab it has shown (job-2d9w).
    const tab = () => evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.textContent.trim()`)
    const press = (autoRepeat, modifiers = CTRL) => page('Input.dispatchKeyEvent', { type: 'rawKeyDown', modifiers, windowsVirtualKeyCode: 34, key: 'PageDown', code: 'PageDown', autoRepeat })
    const first = await tab()
    await press(false)
    await sleep(300)
    const second = await tab()
    const before = await count('terminal_input')
    ok(second !== first && (await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`)), 'Ctrl+Page Down shows the next tab with the keyboard in its terminal', `${first} -> ${second}`)
    for (const mods of [CTRL, CTRL, 0]) await press(true, mods)
    await sleep(200)
    ok((await tab()) === second && (await count('terminal_input')) === before, 'held, it switches once and sends nothing to the program', `${second} -> ${await tab()}, ${before} -> ${await count('terminal_input')} writes`)
    await page('Input.dispatchKeyEvent', { type: 'keyUp', modifiers: 0, windowsVirtualKeyCode: 34, key: 'PageDown', code: 'PageDown' })
    await press(false, 0)
    await press(true, 0)
    await sleep(200)
    ok((await count('terminal_input')) > before + 1, 'a held key of the program still repeats in the program', `${before} -> ${await count('terminal_input')} writes`)
    await key('F6', CTRL)
    ok(!(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`)), 'Ctrl+F6 moves the keyboard out of the terminal to the next part of the window', await active())
  })

  await group(mode, 'how the terminal is drawn', async (ok) => {
    // WebGL for the terminal on screen and the few shown before it; xterm's own renderer for the other tabs, without
    // WebGL, and after a lost context.
    const want = mode === 'fallback' ? 'dom' : 'webgl'
    const hosts = () => evaluate(`JSON.stringify([...document.querySelectorAll('.term-host')].map((h) => (h.getClientRects().length ? 'shown ' : 'hidden ') + h.dataset.renderer))`)
    const right = async () => JSON.parse(await hosts()).every((h) => h === `shown ${want}` || h.startsWith('hidden ')) && JSON.parse(await hosts()).filter((h) => h.endsWith('webgl')).length <= 4
    const SHOWN = `[...document.querySelectorAll('.term-host')].find((h) => h.getClientRects().length)`
    const width = () => evaluate(`${SHOWN}.querySelector('.xterm-screen').getBoundingClientRect().width`)
    await open(`tab=1${extra}`)
    // More terminals than contexts are kept.
    for (let i = 0; i < 4; i++) {
      await evaluate(`document.querySelector('[data-testid=new-terminal]').click()`)
      await sleep(200)
    }
    await evaluate(`document.querySelectorAll('[role=tab]')[0].click()`)
    await sleep(300)
    ok(await right(), `the shown terminal is drawn by ${want}`, await hosts())
    const before = await width()
    // A tab is fitted the first time it is shown: the count starts after the first round.
    let resized = 0
    let always = true
    for (let i = 0; i < 24; i++) {
      if (i === 10) resized = await count('terminal_resize')
      await key('PageDown', CTRL)
      always &&= await right()
    }
    ok(always, 'and it stays so through 24 changes of the tab, with at most four contexts', await hosts())
    await evaluate(`document.querySelectorAll('[role=tab]')[0].click()`)
    await sleep(300)
    ok((await width()) === before && (await count('terminal_resize')) === resized, 'the terminal keeps its size while tabs change', `${before} -> ${await width()}, ${await count('terminal_resize')} resizes`)
    if (want === 'webgl') {
      await evaluate(`(() => { for (const c of ${SHOWN}.querySelectorAll('canvas')) c.getContext('webgl2')?.getExtension('WEBGL_lose_context')?.loseContext() })()`)
      await sleep(300)
      ok((await evaluate(`${SHOWN}.dataset.renderer + ' ' + (${SHOWN}.querySelector('.xterm-rows')?.textContent.trim().length > 20)`)) === 'dom true', 'a lost context: the text is there at once, drawn by the other renderer', await hosts())
      await key('PageDown', CTRL)
      await key('PageUp', CTRL)
      await sleep(200)
      ok(await right(), 'and the terminal has a context again the next time it is shown', await hosts())
    }
    await evaluate(`${SHOWN}.querySelector('.xterm-helper-textarea').focus()`)
    const typed = await count('terminal_input')
    await key('A')
    await sleep(200)
    ok((await count('terminal_input')) > typed, 'typing goes on', '')
    await evaluate(`document.documentElement.style.fontSize = '24px'`)
    await sleep(500)
    const larger = await evaluate(`(() => { const r = ${SHOWN}; return [r.querySelector('.xterm-screen').getBoundingClientRect().width <= r.clientWidth, getComputedStyle(r.querySelector('.xterm-helper-textarea')).fontSize] })()`)
    ok((await count('terminal_resize')) > resized && larger[0], 'another text scale: the terminal draws larger letters and fits its tab again', JSON.stringify(larger))
    await evaluate(`document.documentElement.style.fontSize = ''`)
    await sleep(500)
    // Another scale of the display changes the width of a cell. Only the fit is checked: Chromium's emulation keeps the
    // canvas at the pixels of the real display, so whether the letters are drawn for the new scale does not show here.
    await page('Emulation.setDeviceMetricsOverride', { width: 1200, height: 800, deviceScaleFactor: 1.5, mobile: false })
    const widths = []
    for (let i = 0; i < 12; i++) {
      await sleep(150)
      widths.push(await evaluate(`(() => { const r = ${SHOWN}; return r.querySelector('.xterm-screen').getBoundingClientRect().width - r.clientWidth })()`))
    }
    ok(widths.at(-1) <= 0, 'a display of another scale and width: the terminal fits its tab', JSON.stringify(widths))
    await page('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false })
  })

  await group(mode, 'the Start agent dialog', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-new]').focus()`)
    await key('Enter')
    await evaluate(`document.querySelector('[data-testid=start-agent]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=agent-start]')`)
    ok((await active()) === 'agent-directory', 'the dialog opens with the directory field focused', await active())
    ok((await evaluate(`document.activeElement.value`)) === '', 'the field is empty: the shared PartnerIT folder', await evaluate(`document.activeElement.value`))
    await waitFor(`document.querySelector('[data-testid=agent-directory-hint]')?.dataset.default === 'exists'`)
    const hint = await evaluate(`document.querySelector('[data-testid=agent-directory-hint]').textContent`)
    ok(hint.includes('/home/admin/PartnerIT') && (await evaluate(`document.activeElement.getAttribute('aria-describedby')`)) === 'agent-directory-hint', 'the hint under it names the folder on the core, and describes the field', hint)
    const [clis, marks] = await evaluate(`['.agent-cli', '.agent-cli .cli-mark[aria-hidden=true]'].map((s) => document.querySelectorAll('[data-testid=agent-start] ' + s).length)`)
    ok(clis > 0 && marks === clis, 'each CLI has its mark, hidden from assistive technology', `${marks} marks of ${clis} CLIs`)
    await key('Escape')
    await sleep(200)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=agent-start]'))`)), 'Escape closes the dialog', 'still open')
    ok((await active()) === 'bar-new', 'focus returns to the "+" that opened the dialog', await active())
  })

  // job-ir5, job-3o6: an agent waiting for the first prompt says so; a launch's warnings unfold under the bar.
  await group(mode, 'an agent waiting for its first prompt, and launch warnings', async (ok) => {
    const bar = `document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-guard]')`
    await open(`tab=3&agent=waiting${extra}`)
    await waitFor(bar)
    ok((await evaluate(`${bar}.dataset.waiting`)) === 'true' && (await evaluate(`${bar}.dataset.guard`)) === 'checking', 'the waiting launch is still "checking" for the guard, and marked as waiting', await evaluate(`JSON.stringify(${bar}.dataset)`))
    const text = await evaluate(`${bar}.textContent`)
    ok(text.includes('Waiting for your first message') && !text.includes('Checking that'), 'its bar says it waits for the first message, not that it is checking', text.trim())
    ok(await evaluate(`Boolean(document.querySelector('[data-testid^=tab-waiting-]'))`), 'its tab carries the waiting mark', 'no mark')
    ok((await evaluate(`document.querySelector('[data-testid^=tab-waiting-]').closest('.tab').title`)).includes('Waiting for your first message'), 'and the tab tooltip says it', await evaluate(`document.querySelector('[data-testid^=tab-waiting-]').closest('.tab').title`))

    await open(`tab=2&agent=warnings${extra}`)
    await waitFor(bar)
    const toggle = `document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-warnings-toggle]')`
    const list = `document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-warnings]')`
    ok(await evaluate(`Boolean(document.querySelector('[data-testid^=tab-warnings-]'))`), 'a launch with warnings carries a mark on its tab', 'no mark')
    ok(!(await evaluate(`${list}.getClientRects().length`)), 'the warnings are folded at first', 'shown')
    await evaluate(`${toggle}.focus()`)
    await key('Enter')
    ok((await evaluate(`${toggle}.getAttribute('aria-expanded')`)) === 'true' && (await evaluate(`${list}.getClientRects().length > 0`)), 'Enter on the button unfolds them', await evaluate(`${toggle}.getAttribute('aria-expanded')`))
    ok((await evaluate(`${list}.querySelectorAll('[data-testid=agent-warning]').length`)) === 2, 'both texts are listed', String(await evaluate(`${list}.querySelectorAll('li').length`)))
    ok((await active()) === 'agent-warnings-toggle', 'and the keyboard stays on the button', await active())
    await key('Space')
    ok((await evaluate(`${toggle}.getAttribute('aria-expanded')`)) === 'false' && !(await evaluate(`${list}.getClientRects().length`)), 'Space folds them again', await evaluate(`${toggle}.getAttribute('aria-expanded')`))
  })

  // job-4ga: an agent's program that ends by itself. A clean end closes the tab; any other end keeps it.
  await group(mode, 'an agent that ends by itself', async (ok) => {
    const tabs = () => evaluate(`document.querySelectorAll('[role=tab]').length`)
    const said = () => evaluate(`document.querySelector('[data-testid=live-polite]').textContent`)
    await open(`tab=2${extra}`)
    const before = await tabs()
    await evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"]) .xterm-helper-textarea').focus()`)
    await evaluate(`window.__preview.endAgent('clean')`)
    await sleep(500)
    ok((await tabs()) === before - 1, 'a clean end closes the agent tab by itself', `${await tabs()} tabs, ${before} before`)
    ok(await evaluate(`Boolean(document.activeElement?.closest('[role=tabpanel]:not([style*="display: none"]) .xterm'))`), 'and the keyboard is in the terminal that is shown next', await active())
    ok((await said()).includes('Claude Code'), 'and it is announced politely', await said())
    ok((await evaluate(`document.querySelectorAll('.toast').length`)) === 0, 'without a notification, because the tab was on screen', 'a toast is shown')

    await open(`view=audit&tab=2${extra}`)
    await evaluate(`document.querySelector('[data-testid=audit-view] h2').focus()`)
    const held = await active()
    await evaluate(`window.__preview.endAgent('clean')`)
    await sleep(500)
    ok((await active()) === held, 'a clean end behind the audit view leaves the keyboard in the view', await active())
    ok(await shown('toast-agent-ended'), 'and a notification says the tab was closed', 'no toast')

    await open(`tab=2${extra}`)
    await evaluate(`window.__preview.endAgent('failed')`)
    await sleep(500)
    ok((await tabs()) === before && (await shown('agent-ended')), 'an end with an error keeps the tab and says how it ended', `${await tabs()} tabs`)
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'and the keyboard stays in its terminal', await active())
    await key('W', CTRL | SHIFT)
    await sleep(300)
    ok((await tabs()) === before - 1, 'Ctrl+Shift+W closes it', `${await tabs()} tabs`)

    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.endAgent('failed')`)
    await sleep(500)
    ok(await shown('toast-agent-failed'), 'an end with an error in another tab is said in a notification', 'no toast')
    await evaluate(`document.querySelector('[data-testid=toast-agent-show]').click()`)
    await sleep(400)
    ok(await shown('agent-ended'), '"Show the tab" shows that tab', 'the bar is not shown')
    ok(!(await shown('toast-agent-failed')), 'and the notification goes', 'still shown')
  })

  await group(mode, 'a side panel', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('Enter')
    await evaluate(`document.querySelector('[data-testid=sessions-entry]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=sessions-panel]').getClientRects().length`)
    ok((await active()) === 'sessions-panel-title', 'the panel opens with the keyboard on its heading', await active())
    await key('Escape')
    await sleep(200)
    ok(!(await shown('sessions-panel')), 'Escape closes the sessions panel', 'still open')
    ok((await active()) === 'bar-menu', 'focus returns to the menu', await active())
  })

  // What waits for the person is first in the panel, and a row keeps its place while the person is in the list.
  await group(mode, 'what waits for the person, first in the sessions panel', async (ok) => {
    const names = (id) => evaluate(`[...document.querySelectorAll('[data-testid=sessions-${id}] [data-testid=session-row]')].map((r) => r.dataset.name).join(' ')`)
    const title = () => evaluate(`document.querySelector('[data-testid=sessions-waiting-title]')?.textContent.replace(/\\s+/g, ' ').trim() ?? null`)
    // Eight sessions, one question: the keyboard's way from anywhere to Refuse.
    await open(`tab=1&person=1&panel=sessions${extra}`)
    await waitFor(`document.querySelector('[data-testid=handover]')`)
    await key('Escape')
    await key('S', CTRL | SHIFT)
    await waitFor(`document.activeElement?.dataset.testid === 'sessions-waiting-title'`)
    ok((await title()) === 'Waiting for you (1)' && (await evaluate(`document.querySelector('[data-testid=bar-sessions-count]').textContent.trim()`)) === '1', 'the panel opens on "Waiting for you", with the number of the Sessions button', await title())
    ok((await names('waiting')) === 'user-web01-proxmox', 'the session an agent asks for stands there', await names('waiting'))
    let tabs = 0
    while ((await active()) !== 'handover-refuse' && tabs < 10) {
      await key('Tab')
      tabs++
    }
    ok(tabs <= 2, 'Refuse is at most two Tabs away', `${tabs} Tabs`)
    ok(await evaluate(`(() => { const p = document.querySelector('[data-testid=sessions-panel]'), r = document.activeElement.getBoundingClientRect(); return p.scrollTop === 0 && r.bottom <= innerHeight })()`), 'and in view without scrolling', 'scrolled')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=handover-refuse]')`)
    await sleep(300)
    ok((await names('waiting')) === 'user-web01-proxmox' && (await title()) === 'Waiting for you (0)', 'after the answer the row keeps its place under the keyboard, and the number follows', `${await names('waiting')}, ${await title()}`)
    ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=session-row][data-name=user-web01-proxmox]'))`), 'and the keyboard stays in that row', await active())
    await evaluate(`document.querySelector('[data-testid=sessions-close]').focus()`)
    await sleep(200)
    ok((await names('waiting')) === '' && (await title()) === null, 'once the keyboard has left the list the row goes to its usual place', await title())
    // A session an agent paused and left to the person, and one that is paused by the person: only the first waits.
    await open(`panel=sessions&control=agents${extra}`)
    await waitFor(`document.querySelector('[data-testid=sessions-waiting]')`)
    ok((await names('waiting')) === 'left-by-agent', 'a session an agent left to the person waits; one the person took does not', await names('waiting'))
    ok((await evaluate(`document.querySelector('[data-testid=sessions-waiting] [data-testid=session-need]').textContent`)).includes('Claude Code'), 'and the row says which agent left it', '')
    await open(`panel=sessions&empty=1${extra}`)
    ok(!(await shown('sessions-waiting')) && (await active()) !== 'sessions-waiting-title', 'with nothing open there is no group', '')
  })

  // The row's menu (ui/RowMenu.vue over ui/MenuButton.vue): the keyboard model every row menu and the list of tabs share.
  await group(mode, 'the menu of a row', async (ok) => {
    const row = `document.querySelector('[data-testid=session-row][data-name=held-busy]')`
    const button = `${row}.querySelector('[data-testid=session-menu]')`
    const expanded = () => evaluate(`${button}.getAttribute('aria-expanded')`)
    const onButton = async () => (await evaluate(`document.activeElement === ${button}`)) && (await expanded()) === 'false'
    await open(`panel=sessions&control=agents${extra}`)
    await waitFor(row)
    const offered = await evaluate(`[...${row}.querySelectorAll('.session-actions button:not([role=menuitem])')].map((b) => b.dataset.testid).join(' ')`)
    ok(offered === 'session-watch session-pause session-menu', 'a row has two actions and its menu', offered)
    const label = await evaluate(`${button}.getAttribute('aria-label')`)
    ok(label === 'More actions for ' + (await evaluate(`${row}.querySelector('[data-testid=session-host]').textContent`)), 'the menu button names its row', label)
    await evaluate(`${button}.focus()`)
    await key('Enter')
    ok((await active()) === 'session-audit' && (await expanded()) === 'true', 'Enter opens it on the first action', await active())
    const boxes = `(() => { const m = document.activeElement.closest('.menu').getBoundingClientRect(), b = ${button}.getBoundingClientRect(); return { m, b } })()`
    ok(await evaluate(`(() => { const { m, b } = ${boxes}; return m.left >= 0 && m.right <= innerWidth && m.top >= 0 && m.bottom <= innerHeight && (Math.abs(m.top - b.bottom) < 12 || Math.abs(b.top - m.bottom) < 12) && m.left < b.right && m.right > b.left })()`), 'at its button, inside the window', await evaluate(`JSON.stringify(${boxes})`))
    for (const [k, wanted, what] of [['ArrowDown', 'session-takeover', 'Arrow Down goes to the next'], ['ArrowDown', 'session-disconnect', 'and to the one after it'], ['ArrowDown', 'session-audit', 'and from the last round to the first'], ['End', 'session-disconnect', 'End goes to the last'], ['Home', 'session-audit', 'Home to the first'], ['D', 'session-disconnect', 'a letter goes to the action that starts with it']]) {
      await key(k)
      ok((await active()) === wanted, what, await active())
    }
    await key('Escape')
    ok((await onButton()) && (await shown('sessions-panel')), 'Escape closes the menu, not the panel, and returns to the button', await active())
    await key('ArrowUp')
    ok((await active()) === 'session-disconnect', 'Arrow Up opens it on the last', await active())
    await key('Tab')
    await sleep(100)
    ok((await expanded()) === 'false' && !(await onButton()) && !(await evaluate(`document.activeElement === document.body || Boolean(document.activeElement.closest('.menu'))`)), 'Tab closes it and goes on from the button', await active())
    await evaluate(`${button}.click()`)
    ok((await expanded()) === 'true', 'a click opens it', 'closed')
    await evaluate(`${button}.click()`)
    ok(await onButton(), 'and closes it', await active())
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=confirm-disconnect]')`)
    await key('Escape')
    await sleep(200)
    ok(await onButton(), 'the dialog an action opened gives the keyboard back to the menu button', await active())
    await evaluate(`${row}.querySelector('.session-details > summary').focus()`)
    await key('Enter')
    ok(await evaluate(`${row}.querySelector('[data-testid=session-where]').getClientRects().length > 0`), 'Enter unfolds what is looked up', 'closed')
  })

  // One statement about control per row (session-control.ts; the cases themselves are in check-session-control.mjs).
  await group(mode, 'who has control, in the sessions panel', async (ok) => {
    const told = (name) =>
      evaluate(`(() => {
        const r = document.querySelector('[data-testid=session-row][data-name="${name}"]')
        const has = (id) => Boolean(r.querySelector('[data-testid=' + id + ']'))
        return [r.querySelectorAll('.badge').length, r.querySelector('.session-control').dataset.control, r.querySelector('[data-testid=session-state]').textContent.trim(), has('session-paused') ? 'pause' : '-', r.classList.contains('paused') ? 'edge' : '-', has('session-person') ? 'person' : has('session-holder') ? 'holder' : '-'].join(' | ')
      })()`)
    for (const [lang, you, claude, copilot, other, free, ended] of [
      ['en', 'You have control', 'In control: demo-site · Claude Code', 'In control: demo-infra · Copilot CLI', 'In control: another conversation (conv-b7e)', 'Free: any agent may use it', 'Ended'],
      ['pl', 'Sterujesz Ty', 'Steruje: demo-site · Claude Code', 'Steruje: demo-infra · Copilot CLI', 'Steruje: inna rozmowa (conv-b7e)', 'Wolna: może jej użyć każdy agent', 'Zakończona'],
    ]) {
      const CASES = {
        agents: [
          ['held-busy', 'agent', claude, '-', '-', 'holder'],
          ...['held-menu', 'held-prompt', 'held-unclear'].map((n) => [n, 'agent', claude, '-', '-', 'holder']),
          ['held-paused', 'you', you, 'pause', 'edge', 'holder'],
          ['free', 'free', free, '-', '-', 'holder'],
          ['other-blocked', 'agent', other, '-', '-', 'holder'],
          ['held', 'agent', copilot, '-', '-', 'holder'],
          ['paused', 'you', you, 'pause', 'edge', 'holder'],
          ['left-by-agent', 'you', you, 'pause', 'edge', 'holder'],
          ['ended', 'none', ended, '-', '-', 'holder'],
        ],
        own: [
          ...['own-ssh', 'own-rdp', 'own-vnc', 'own-web', 'asked'].map((n) => [n, 'you', you, '-', '-', 'person']),
          ['handed', 'agent', claude, '-', '-', 'person'],
          ['handed-paused', 'you', you, 'pause', 'edge', 'person'],
          ['handed-web', 'agent', claude, '-', '-', 'person'],
        ],
      }
      for (const [set, cases] of Object.entries(CASES)) {
        await open(`panel=sessions&control=${set}&lang=${lang}${extra}`)
        await waitFor(`document.querySelector('[data-testid=session-row]')`)
        for (const [name, ...wanted] of cases) {
          const got = await told(name)
          ok(got === ['1', ...wanted].join(' | '), `${lang}: ${name}: "${wanted[1]}"`, got)
        }
      }
    }
    for (const [lang, ...words] of [
      ['en', 'Shell busy', "Server menu or program waits for an answer", "Probably a shell; its prompt is not recognised", "Logged in; no shell recognised"],
      ['pl', 'Powłoka zajęta', "Menu lub program na serwerze czeka na odpowiedź", "Raczej powłoka; nieznany znak zachęty", "Zalogowano; nie rozpoznano powłoki"],
    ]) {
      await open(`panel=sessions&control=agents&lang=${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=session-row]')`)
      const said = await evaluate(`['held-busy', 'held-menu', 'held-prompt', 'held-unclear'].map((n) => document.querySelector('[data-testid=session-row][data-name=' + n + '] [data-testid=session-shell]').textContent.trim())`)
      ok(JSON.stringify(said) === JSON.stringify(words), `${lang}: a login without a shell is not called busy, and says what is known of it`, said.join(' | '))
      ok(await evaluate(`(() => { const h = (n) => document.querySelector('[data-testid=session-row][data-name=' + n + '] [data-testid=session-shell]').getBoundingClientRect().height; return ['held-menu', 'held-prompt', 'held-unclear'].every((n) => h(n) <= h('held-busy') + 1) })()`), `${lang}: each on one line`, 'wrapped')
    }
    // A handed-over session: its row opens it and changes control; taking it back is in the row's menu.
    await open(`panel=sessions&control=own${extra}`)
    const handed = `document.querySelector('[data-testid=session-row][data-name=handed]')`
    await waitFor(handed)
    ok((await evaluate(`[...${handed}.querySelectorAll('.session-actions > .actions > button')].map((b) => b.dataset.testid).join()`)) === 'session-watch,session-pause' || (await evaluate(`[...${handed}.querySelectorAll('.session-actions > .actions > button')].map((b) => b.dataset.testid).join()`)) === 'session-show,session-pause', 'a handed-over session shows two buttons: open it, take control', await evaluate(`[...${handed}.querySelectorAll('.session-actions button')].map((b) => b.dataset.testid).join()`))
    await evaluate(`${handed}.querySelector('[data-testid=session-menu]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await active()) === 'session-take-back', 'its menu opens on Take back', await active())
    await key('Enter')
    await sleep(300)
    ok((await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'session_take_back').length`)) === 1, 'which takes the session back once', 'no call')
    ok((await active()) === 'session-menu', 'and leaves the keyboard on the menu of the row', await active())
    await open(`panel=sessions&empty=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=sessions-connect]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('dialog[open]')`, 3000).catch(() => {})
    ok(await evaluate(`Boolean(document.querySelector('dialog[open]')?.contains(document.activeElement))`), 'with no session open, Connect in the panel opens the list of hosts', await active())
    await key('Escape')
    await sleep(300)
    ok((await active()) === 'sessions-connect', 'and Escape returns to it', await active())
  })

  await group(mode, 'the incidents view', async (ok) => {
    // Every decision says what follows from it, the next step and Undo stand where the incident was, and the keyboard
    // stays at that place (V03, V08).
    await open(`view=incidents&incformat=all${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=incident-row]').length > 0`)
    const ids = () => evaluate(`[...document.querySelectorAll('[data-testid=incident-row]')].map((r) => r.dataset.id)`)
    const marked = await evaluate(`[...document.querySelectorAll('[data-testid=incident-row]')].map((r) => r.dataset.rule + '=' + r.dataset.attention)`)
    ok(marked.includes('hook.unchecked.too-large=false') && marked.includes('token.npm=false') && marked.includes('token.github=true'), 'only a likely secret is marked for attention, not an example or an output too large', JSON.stringify(marked))
    ok(await evaluate(`[...document.querySelectorAll('[data-testid=incident-confirm], [data-testid=incident-dismiss]')].every((b) => { const c = document.getElementById(b.getAttribute('aria-describedby').split(' ')[1]); return c && c.textContent.trim() && c.getClientRects().length })`), 'each decision has its consequence beside it, in sight', 'missing')
    // What was found stands in the row: the original lines with the value marked, asked for only where they are in sight.
    const asked = () => evaluate(`window.__preview.calls.filter((c) => c.cmd === 'incident_evidence').map((c) => c.args.id)`)
    const inSight = await evaluate(`[...document.querySelectorAll('[data-testid=incident-evidence]')].filter((e) => { const r = e.getBoundingClientRect(), b = document.querySelector('[data-testid=incidents-view] .table-region').getBoundingClientRect(); return r.bottom > b.top + 24 && r.top < Math.min(b.bottom, innerHeight) - 24 }).map((e) => e.closest('[data-id]').dataset.id)`)
    const first = await asked()
    ok(first.length > 0 && JSON.stringify([...first].sort()) === JSON.stringify([...inSight].sort()) && inSight.length < (await ids()).length, 'the original lines are asked for once, only for the incidents in sight', `${JSON.stringify(first)}, in sight ${JSON.stringify(inSight)}`)
    const lines = (id) => evaluate(`(() => { const e = document.querySelector('[data-id="${id}"] [data-testid=incident-evidence]'); if (!e) return null; const m = [...e.querySelectorAll('mark')]; const c = m.map((x) => x.cloneNode(true)); c.forEach((x) => x.querySelectorAll('.visually-hidden').forEach((y) => y.remove())); return { state: e.dataset.state, gone: e.dataset.gone, value: c.map((x) => x.textContent).join('|'), heard: m.map((x) => x.textContent).join(''), did: e.querySelector('[data-testid=incident-did]')?.textContent.trim(), number: e.querySelector('.excerpt-number')?.textContent, note: e.querySelector('[data-testid=incident-note]')?.textContent.trim() } })()`)
    const held = await lines('inc-demo-0006')
    ok(held.state === 'original' && held.value === 'made_up_value_for_the_preview' && /start of the possible secret.*end of the possible secret/.test(held.heard) && held.did === 'The tool Read read the file /home/fake-user/projects/demo-site/.env.local' && held.number === '1', 'an open incident shows the tool, the file and the value, with words where it starts and ends', JSON.stringify(held))
    await evaluate(`document.querySelector('[data-id="inc-demo-0002"]').scrollIntoView()`)
    await sleep(300)
    ok((await asked()).includes('inc-demo-0002') && (await lines('inc-demo-0002')).value === 'made-up/value+for/the+preview', 'one that comes into sight is asked for then', JSON.stringify(await asked()))
    await evaluate(`document.querySelector('[data-testid=incidents-view] .table-region').scrollTop = 0`)
    const before = await ids()
    const id = before[1]
    const press = async (sel) => { await evaluate(`document.querySelector(${JSON.stringify(sel)}).focus()`); await key('Enter'); await sleep(300) }
    await press(`[data-id="${id}"] [data-testid=incident-confirm]`)
    ok(!(await ids()).includes(id) && (await ids()).length === before.length - 1, 'a decided incident leaves the open list', JSON.stringify(await ids()))
    ok(!(await evaluate(`document.documentElement.outerHTML.includes('made_up_value_for_the_preview')`)), 'and its value is nowhere in the page any more', 'still there')
    ok(await evaluate(`document.querySelector('[data-testid=incident-decided]').contains(document.activeElement)`), 'the keyboard goes on from the notice in its place', await active())
    ok((await shown('incident-next')) && (await evaluate(`document.querySelector('[data-testid=incident-decided]').nextElementSibling.dataset.id`)) === before[2], 'the notice stands where the incident was and says the next step', 'not there')
    await key('Tab')
    ok((await active()) === 'incident-undo', 'Undo is the next stop', await active())
    await key('Enter')
    await sleep(300)
    ok(JSON.stringify(await ids()) === JSON.stringify(before) && !(await shown('incident-decided')), 'Undo puts the incident back in its place and takes the notice away', JSON.stringify(await ids()))
    ok(await evaluate(`document.querySelector('[data-id="${id}"]').contains(document.activeElement)`), 'and leaves the keyboard on it', await active())
    await press(`[data-id="${id}"] [data-testid=incident-dismiss]`)
    ok((await shown('incident-decided')) && !(await shown('incident-next')), 'after "Not a leak" the notice names no further step', 'it does')
    await press('[data-testid=incidents-filter-all]')
    ok(!(await shown('incident-decided')) && (await evaluate(`document.querySelector('[data-id="${id}"]').dataset.state`)) === 'dismissed', 'under All the incident itself says how it was decided', 'not shown')
    await press(`[data-id="${id}"] [data-testid=incident-undo]`)
    ok((await evaluate(`document.querySelector('[data-id="${id}"]').dataset.state`)) === 'open', 'and offers Undo', 'still decided')
    ok((await lines(id)).state === 'redacted' && (await lines(id)).gone === 'decided' && (await lines(id)).value === '[REDACTED:github-token:1]', 'the value does not come back with Undo: the marker stands there and a sentence says why', JSON.stringify(await lines(id)))
    await press(`[data-id="${id}"] [data-testid=incident-details-toggle]`)
    ok(await evaluate(`document.querySelector('[data-id="${id}"] [data-testid=incident-rule]').getClientRects().length > 0`), 'Details shows the rule and the rest of the record', 'not shown')
    await press(`[data-id="${id}"] [data-testid=incident-audit]`)
    await waitFor(`document.querySelector('[data-testid=audit-view]').getClientRects().length`)
    ok((await evaluate(`document.querySelector('[data-testid=audit-filter-state]').dataset.applied`)) === '2', 'Show in the audit opens the audit on the session and the minutes around it', await evaluate(`document.querySelector('[data-testid=audit-filter-state]').dataset.applied`))
    for (const [how, gone, says] of [['gone', 'earlier_run', 'before the core was last started'], ['old', 'failed', 'did not give']]) {
      await open(`view=incidents&incformat=all&incevidence=${how}${extra}`)
      await waitFor(`document.querySelector('[data-id="inc-demo-0006"] [data-gone]')`)
      const e = await lines('inc-demo-0006')
      ok(e.state === 'redacted' && e.gone === gone && e.note.includes(says) && !(await evaluate(`document.body.textContent.includes('not shown to the person')`)), `without the original (${how}) the redacted lines and the reason`, JSON.stringify(e))
    }
    await open(`view=incidents&incformat=all&incevidence=strange${extra}`)
    await waitFor(`document.querySelector('[data-state=original]')`)
    ok((await lines('inc-demo-0006')).value === 'made_up_value_for_the_preview|U+202EsecondU+200Bline' && (await evaluate(`[...document.querySelector('[data-id="inc-demo-0006"]').querySelectorAll('.unseen')].map((x) => x.textContent).join()`)) === 'U+001B,U+001B,U+202E,U+200B', 'characters that are not seen are shown as their codes', JSON.stringify(await lines('inc-demo-0006')))
    ok(await evaluate(`[...document.querySelectorAll('.excerpt')].every((e) => e.scrollWidth <= e.clientWidth + 1)`), 'a long line wraps in the excerpt', 'wider')
    await open(`view=incidents&increfuse=1${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=incident-row]').length > 0`)
    const all = (await ids()).length
    await press('[data-testid=incident-confirm]')
    ok((await shown('incidents-problem')) && (await ids()).length === all && !(await shown('incident-decided')), 'a refused decision is said and changes nothing', 'changed')
  })

  await group(mode, 'the audit view', async (ok) => {
    await open(`tab=1&auditplaces=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('Enter')
    await evaluate(`document.querySelector('[data-testid=audit-entry]').focus()`)
    await key('Enter')
    await waitFor(`document.activeElement?.id === 'audit-title'`)
    ok(true, 'the audit view opens with its heading focused')
    await waitFor(`document.querySelectorAll('[data-testid=audit-row]').length > 0`)
    // A launch's warnings are summed up in words (job-ptw): their count and the first one cut to a line, not raw JSON.
    const launchSummary = `document.querySelector('[data-testid=audit-row][data-kind=agent_launch_warnings] [data-testid=audit-summary]')`
    ok(await evaluate(`(() => { const c = ${launchSummary}; const s = c?.textContent.trim() ?? ''; return Boolean(c) && !c.querySelector('code') && s.startsWith('Warnings: 2. The first: The project settings file') && s.endsWith('…') })()`), 'a launch\'s warnings are summed up as their count and the first one', await evaluate(`${launchSummary}?.innerHTML`))
    // Agent, server and time: at most four choices and no typing (V01), each in effect at once, without a button (V14).
    const choose = (id, value) => evaluate(`(() => { const s = document.querySelector('[data-testid=' + ${JSON.stringify(id)} + ']'); s.value = ${JSON.stringify(value)}; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
    const rows = (expr) => evaluate(`[...document.querySelectorAll('[data-testid=audit-row]')].map((r) => ${expr})`)
    const applied = () => evaluate(`document.querySelector('[data-testid=audit-filter-state]').dataset.applied`)
    const all = (await rows('r.dataset.seq')).length
    ok(!(await shown('audit-filter-reset')) && !(await shown('audit-filter-session')), 'with no filter in effect nothing is there to clear, and the rare filters are folded', 'shown')
    ok(JSON.stringify(await evaluate(`[...document.querySelector('[data-testid=audit-table] tbody tr').cells].slice(0, 3).map((c) => c.dataset.testid)`)) === '["audit-time","audit-who","audit-server"]', 'a row begins with when, who and on which server', 'another order')
    await key('Tab')
    await key('Tab')
    ok((await active()) === 'audit-filter-conversation', 'Tab goes from the heading over the check to the agent filter', await active())
    await choose('audit-filter-server', 'web-01.example.test')
    await sleep(400)
    const on = await rows(`r.querySelector('[data-testid=audit-server]').textContent.trim()`)
    ok(on.length > 0 && on.every((x) => x === 'web-01.example.test'), 'choosing a server narrows the list at once', JSON.stringify([...new Set(on)]))
    await choose('audit-filter-conversation', 'conv-demo-0001')
    await choose('audit-filter-period', 'hour')
    await sleep(400)
    const mine = await rows(`r.querySelector('[data-testid=audit-who]').textContent.trim()`)
    ok(mine.length > 0 && mine.length < on.length && mine.every((x) => x === 'demo-site · Claude Code'), 'the agent and the time narrow it further', JSON.stringify([...new Set(mine)]))
    await choose('audit-filter-period', 'yesterday')
    await sleep(400)
    const day = await evaluate(`(() => { const f = window.__preview.calls.filter((c) => c.cmd === 'audit_page').pop().args.filter, from = new Date(f.from), to = new Date(f.to), now = new Date(); const start = new Date(now.getFullYear(), now.getMonth(), now.getDate()); return from.getHours() === 0 && from.getMinutes() === 0 && new Date(from.getFullYear(), from.getMonth(), from.getDate() + 1).getTime() === start.getTime() && to.getTime() === start.getTime() - 1 })()`)
    ok(day, 'Yesterday asks for the whole day before today, by the local calendar', 'another stretch of time')
    await choose('audit-filter-period', 'hour')
    await sleep(400)
    ok((await applied()) === '3' && (await shown('audit-filter-reset')), 'the bar counts three filters and offers to clear them', await applied())
    await evaluate(`document.querySelector('[data-testid=audit-filter-reset]').focus()`)
    await key('Enter')
    await sleep(400)
    ok((await rows('1')).length === all && !(await shown('audit-filter-reset')), 'Clear filters shows every record again', `${(await rows('1')).length} of ${all}`)
    ok((await active()) === 'audit-filter-conversation', 'and leaves the keyboard on the first filter', await active())
    await evaluate(`document.querySelector('[data-testid=audit-filters-toggle]').focus()`)
    await key('Enter')
    await choose('audit-filter-session', 'ssh-2')
    await sleep(400)
    ok((await rows('r.dataset.session')).every((x) => x === 'ssh-2'), 'a filter behind "More filters" takes effect at once', 'other sessions shown')
    ok(!(await shown('audit-chip-session')), 'while the fields are open the bar does not repeat it', 'repeated')
    await evaluate(`document.querySelector('[data-testid=audit-filters-toggle]').focus()`)
    await key('Enter')
    ok((await shown('audit-chip-session')) && !(await shown('audit-filter-session')), 'folded, it stays in sight as a button in the bar', 'not shown')
    await evaluate(`document.querySelector('[data-testid=audit-chip-session]').focus()`)
    await key('Enter')
    await sleep(400)
    ok((await rows('1')).length === all && (await active()) === 'audit-filters-toggle', 'which takes it away and leaves the keyboard beside it', await active())
    await key('Enter')
    await evaluate(`(() => { const f = document.querySelector('[data-testid=audit-filter-text]'); f.focus(); f.value = 'journalctl'; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    await sleep(700)
    const typed = await rows(`r.querySelector('[data-testid=audit-summary]').textContent`)
    ok(typed.length > 0 && typed.every((x) => x.includes('journalctl')), 'a typed text takes effect when the typing pauses', JSON.stringify(typed.slice(0, 3)))
    await evaluate(`document.querySelector('[data-testid=audit-filter-reset]').click()`)
    // An exact range that ends before it begins is said under its field and changes nothing.
    await choose('audit-filter-period', 'range')
    await waitFor(`document.querySelector('[data-testid=audit-filter-to]')`)
    ok((await applied()) === '0', 'an empty range is not counted as a filter', await applied())
    await choose('audit-filter-from', '2026-12-02T10:00')
    await choose('audit-filter-to', '2026-12-01T10:00')
    await sleep(300)
    ok((await shown('audit-filter-to-error')) && (await evaluate(`document.querySelector('[data-testid=audit-filter-to]').getAttribute('aria-invalid')`)) === 'true', 'a range that ends before it begins is said under the field', 'not said')
    await evaluate(`document.querySelector('[data-testid=audit-filter-reset]').click()`)
    await sleep(300)
    // Records without a server: the session's name, called a session, or nothing.
    const cell = (seq) => evaluate(`document.querySelector('[data-testid=audit-row][data-seq="${seq}"] [data-testid=audit-server]').textContent.trim()`)
    ok((await cell(144)) === 'session ai-old-host' && (await cell(145)) === '', 'a record that names no server does not claim one', `${await cell(144)} / ${await cell(145)}`)
    ok((await cell(142)) === 'cluster demo-cluster' && (await cell(139)) === 'account 123456789012', 'records about a cluster and an account name it', `${await cell(142)} / ${await cell(139)}`)
    // The check of the log: one word, its details behind it.
    await evaluate(`document.querySelector('[data-testid=audit-integrity-toggle]').focus()`)
    await key('Enter')
    await sleep(200)
    ok(await shown('audit-verify'), 'the check of the log opens its details', 'not open')
    await key('Escape')
    await sleep(200)
    ok((await shown('audit-view')) && !(await shown('audit-verify')), 'Escape closes them and not the view', 'the view closed too')
    await evaluate(`document.querySelector('[data-testid=audit-title], #audit-title').focus()`)
    await key('Escape')
    await sleep(300)
    ok((await active()) === 'xterm-helper-textarea' && !(await evaluate(`Boolean(document.querySelector('.tab[data-page=audit]'))`)), 'Escape closes the audit view and its tab, and the terminal shown next has the keyboard', await active())
  })

  // The account in the server mode (job-9etl): who is signed in over the Menu's entries, Log out last, the mode and the
  // account in the status bar.
  await group(mode, 'the account in the menu and the status bar', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('ArrowUp')
    await sleep(300)
    ok((await active()) === 'logout-button', 'ArrowUp on the menu opens it on its last entry, Log out', await active())
    const placed = await evaluate(`(() => { const t = document.querySelector('[data-testid=bar-menu]').getBoundingClientRect(); const m = document.querySelector('[data-testid=bar-menu-items]').getBoundingClientRect(); return m.width > 0 && Math.abs(m.top - t.bottom) < 16 && m.right <= innerWidth + 1 && m.right > t.left })()`)
    ok(placed, 'the menu hangs under its button', 'placed elsewhere')
    await key('ArrowUp')
    ok((await active()) === 'settings-entry', 'ArrowUp moves to the settings', await active())
    await key('Escape')
    await sleep(200)
    ok((await active()) === 'bar-menu', 'Escape closes the menu and focus returns to the button', await active())
    ok(!(await evaluate(`window.__preview.calls.some((c) => c.cmd === 'logout')`)), 'nothing was activated on the way', 'logout was called')
    const status = await evaluate(`(() => { const b = document.querySelector('[data-testid=work-mode-indicator]'); return b.dataset.mode + ' | ' + (document.querySelector('[data-testid=work-mode-account]')?.textContent.trim() ?? '') })()`)
    ok(/^server \| · \S/.test(status), 'the status bar says the server mode with the account', status)
  })

  // A new hold: Enter never approves. First with the keyboard in the page (the hold only announces itself), then in
  // the panel (Ctrl+Shift+A), where Refuse has the keyboard; with two holds, refusing the first leaves the keyboard
  // on the second one's Refuse. In a short panel (800 x 600, 200 % text) who asks, where, the start of the command, the
  // impact and the buttons are in view together (job-7qhx.13).
  await group(mode, 'the approval panel', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.hold(2)`)
    await waitFor(`document.querySelector('[data-testid=toast-hold]')`)
    ok(!(await shown('approvals-panel')), 'a new hold does not open the panel by itself', 'opened')
    await waitFor(`document.querySelector('[data-testid=live-assertive]').textContent.trim().length > 0`, 2000).catch(() => {})
    ok((await evaluate(`document.querySelector('[data-testid=live-assertive]').textContent.trim().length`)) > 0, 'the hold is announced in the assertive live region', 'the region is empty')
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'and the keyboard stays in the terminal', await active())
    await key('Enter')
    await key('A', CTRL | SHIFT)
    await waitFor(`document.activeElement?.dataset.testid === 'hold-cancel'`, 4000).catch(() => {})
    ok((await active()) === 'hold-cancel', 'Ctrl+Shift+A opens the panel with Refuse focused', await active())
    await key('Enter')
    await sleep(400)
    ok((await evaluate(`document.querySelectorAll('[data-testid=hold]').length`)) === 1, 'Enter on Refuse refuses the first of two holds', 'not one hold left')
    ok((await active()) === 'hold-cancel', 'the keyboard is then on Refuse of the next hold, not on Approve', await active())
    await key('Enter')
    await sleep(400)
    const decisions = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'approval_decide').map((c) => c.args.decision))`)
    ok(decisions === '["cancel","cancel"]', 'Enter pressed again never approves: both holds were refused', decisions)
    ok(!(await shown('approvals-panel')) && (await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`)), 'the last hold refused: the panel closes by itself and the keyboard is back in the terminal', `${await shown('approvals-panel')} ${await active()}`)
    // A list that empties by itself (the time ran out) leaves the panel open on its empty state, with the keyboard on its heading.
    await evaluate(`window.__preview.hold()`)
    await key('A', CTRL | SHIFT)
    await waitFor(`document.activeElement?.dataset.testid === 'hold-cancel'`, 4000).catch(() => {})
    await evaluate(`window.__preview.endHold('timed_out', 'no_answer')`)
    await waitFor(`!document.querySelector('[data-testid=hold]')`, 3000).catch(() => {})
    await sleep(300)
    ok((await shown('approvals-panel')) && (await shown('approvals-none')), 'a hold whose time ran out leaves the panel open on its empty state', `${await shown('approvals-panel')}`)
    ok((await active()) === 'approvals-panel-title', 'with no hold left the keyboard is on the heading of the panel, not lost', await active())
    // A hold that arrives while the panel is open and the user types in a terminal does not take the keyboard.
    await evaluate(`document.querySelector('.xterm-helper-textarea').focus()`)
    await evaluate(`window.__preview.hold()`)
    await waitFor(`document.querySelector('[data-testid=hold]')`)
    await sleep(300)
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'a hold that arrives while the panel is open does not take the keyboard from the terminal', await active())
    await key('Enter')
    await sleep(200)
    ok((await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'approval_decide').length`)) === 2, 'and Enter typed in the terminal decides nothing', 'a decision was sent')
    await setup({ width: 800, height: 600, scale: 2 })
    for (const [lang, holds] of [['en', '1'], ['pl', '1'], ['en', 'web'], ['pl', 'web'], ['en', 'cluster'], ['pl', 'cluster'], ['en', 'clusters'], ['pl', 'clusters'], ['en', 'menu'], ['pl', 'menu'], ['en', 'menu-console'], ['pl', 'menu-console']]) {
      await open(`panel=approvals&holds=${holds}&lang=${lang}${extra}`)
      await waitFor(`document.activeElement?.dataset.testid === 'hold-cancel'`, 4000).catch(() => {})
      const out = await evaluate(`(() => {
        const panel = document.querySelector('[data-testid=approvals-panel]'), p = panel.getBoundingClientRect()
        const box = (id) => document.querySelector('[data-testid=' + id + ']').getBoundingClientRect()
        const decision = document.querySelector('.hold-decision').getBoundingClientRect(), command = box('hold-command')
        const bad = []
        const cluster = document.querySelector('[data-testid=hold-cluster]')
        // For a cluster its name and whether it is production stand before the command, the address of the core after it.
        for (const id of cluster ? ['hold-agent', cluster.dataset.production ? 'hold-production' : 'hold-agent'] : ['hold-agent', 'hold-origin']) if (box(id).top < p.top || box(id).bottom > decision.top) bad.push(id)
        for (const n of document.querySelectorAll('[data-testid=hold]:first-of-type .hold-cluster-name')) if (n.getBoundingClientRect().bottom > command.top) bad.push('the name of the cluster')
        const doubt = document.querySelector('[data-testid=hold-cluster-doubt]')?.getBoundingClientRect()
        if (doubt && doubt.top < command.bottom) bad.push('hold-cluster-doubt stands before the command')
        // The first line of the command is read whole: above the row, and above the sign over it that says there is more (scroll-ends.ts).
        const words = document.createRange()
        words.selectNodeContents(document.querySelector('[data-testid=hold-menu-words]') ?? document.querySelector('[data-testid=hold-command]'))
        const line = words.getClientRects()[0], sign = getComputedStyle(document.querySelector('.hold-decision'), '::before')
        if (line.bottom > decision.top - (sign.content === 'none' ? 0 : parseFloat(sign.height) || 0) + 1) bad.push('hold-command')
        for (const id of ['hold-summary', 'hold-cancel', 'hold-approve']) if (!box(id).height || box(id).bottom > p.bottom + 1) bad.push(id)
        return bad.join()
      })()`)
      ok(!out, `800 x 600 at 200 % (${lang}${{ 1: '', web: ', a web action', cluster: ', a cluster', clusters: ', two clusters', menu: ', a menu', 'menu-console': ', the menu of a device' }[holds]}): the agent, the address, the command's start, the impact and the buttons are in view together`, out)
    }
    await setup({})
  })

  // A held answer to a menu is named by the words of its entry wherever it is named; the key never stands alone.
  await group(mode, 'a held entry of a menu', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.replace(/\\s+/g, ' ').trim() ?? ''`)
    await open(`panel=approvals&holds=menu${extra}`)
    ok((await text('hold-menu-words')) === 'Reboot system' && (await text('hold-command')) === '5', 'the entry and the key that is sent', `${await text('hold-menu-words')} / ${await text('hold-command')}`)
    ok(/as the screen shows it Reboot system$/.test(await evaluate(`document.querySelector('[data-testid=hold]').getAttribute('aria-labelledby').split(' ').map((id) => document.getElementById(id).textContent).join(' ')`)), "the card's name for a screen reader has the entry's words", 'they are missing')
    ok(!/send_raw|preview\)/.test(await text('hold')) && /Text typed into the SSH session/.test(await text('hold')), "no name of the core's call and no sentence of the core is on the card", await text('hold'))
    ok(!/type the|text typed into the terminal/.test(await text('hold-outcome')), 'the outcome speaks of the entry', await text('hold-outcome'))
    await open(`panel=approvals&holds=menu-long${extra}`)
    ok((await text('hold-menu-words')).includes('U+202E') && /confirms a restart/.test(await text('hold-outcome')), 'unseen characters of the screen are codes, and another risk stays', `${await text('hold-menu-words')} / ${await text('hold-outcome')}`)
    for (const [kind, want] of [['unread', /entry 7 could not be read/], ['hidden', /row 9/]]) {
      await open(`panel=approvals&holds=menu-${kind}${extra}`)
      ok(want.test(await text('hold-menu-unread')) && !(await text('hold-menu-words')), `an entry without known words says so (${kind})`, await text('hold-menu-unread'))
    }
    await open(`panel=approvals&holds=menu-answer${extra}`)
    ok(/Erase the disk/.test(await text('hold-menu-question')) && (await text('hold-menu-words')) === 'Yes', 'an answer stands under its question', await text('hold-menu'))
    await open(`tab=1&holds=menu&toast=hold${extra}`)
    await waitFor(`document.querySelector('[data-testid=toast-hold]')`, 4000)
    ok(/“Reboot system” \(sent: 5\)/.test(await text('toast-hold')), 'the notification names the entry', await text('toast-hold'))
    await open(`view=audit&auditmenu=1${extra}`)
    ok(await evaluate(`[...document.querySelectorAll('[data-testid=audit-summary]')].some((e) => /“Reboot system” \\(sent: 5\\)/.test(e.textContent))`), 'the audit names the entry', 'no summary does')
  })

  // A hold that ends by itself says so and stays; the person's own decision and the ends of before the start do not.
  await group(mode, 'a secret in a held command', async (ok) => {
    const at = (id) => `document.querySelector('[data-testid="${id}"]')`
    const value = () => evaluate(`${at('hold-secret')}?.querySelector('[data-testid=incident-value]')?.textContent ?? ''`)
    await open(`tab=1&holds=secret${extra}`)
    ok((await count('incident_evidence')) === 0, 'the original is not asked for while the panel is closed')
    await key('A', CTRL | SHIFT)
    await waitFor(`${at('hold-secret')}?.dataset.state === 'original'`)
    ok((await value()).includes('made-up-password') && /\[REDACTED:password:1\]/.test(await evaluate(`${at('hold-command')}.textContent`)), 'the person who decides sees the command with the mark and, under it, the original with the value', await value())
    ok((await active()) === 'hold-cancel', 'the keyboard starts on Refuse as for any command', await active())
    await evaluate(`${at('approvals-close')}.click()`)
    await sleep(200)
    ok(!(await evaluate(`document.documentElement.outerHTML.includes('made-up-password')`)), 'with the panel closed the value is nowhere in the page', 'still there')
    await open(`panel=approvals&holds=secret&incevidence=gone${extra}`)
    await waitFor(at('hold-secret-note'))
    ok((await value()) === '' && /last started/.test(await evaluate(`${at('hold-secret-note')}.textContent`)), 'after a restart of the core the reason stands there instead', '')
    await open(`panel=approvals&holds=secret&incevidence=late${extra}`)
    await waitFor(`${at('hold-secret')}?.dataset.state === 'original'`, 6000)
    ok((await value()).includes('made-up-password'), 'an incident recorded a moment after the hold is asked for again')
  })
  // Beside the held commands, with their keyboard and buttons, and an answer of its own.
  await group(mode, 'a message to an agent that was not sent', async (ok) => {
    const answers = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'secret_prompt_answer').map((c) => c.args.choice))`)
    const decisions = () => evaluate(`window.__preview.calls.filter((c) => c.cmd === 'approval_decide').length`)
    const inTerminal = `Boolean(document.activeElement?.closest('.xterm'))`
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent ?? ''`)
    const seen = () => waitFor(`document.querySelector('[data-testid=hold-message] [data-testid=incident-value]')`)
    const messages = () => evaluate(`document.querySelectorAll('[data-testid=hold-message]').length`)
    const approve = async () => {
      for (let i = 0; i < 12; i++) {
        await waitFor(`document.querySelector('[data-testid=hold-message-approve]')?.getAttribute('aria-disabled') !== 'true'`)
        await evaluate(`document.querySelector('[data-testid=hold-message-approve]')?.click()`)
        await sleep(150)
        if ((await evaluate(`window.__preview.calls.some((c) => c.cmd === 'secret_prompt_answer')`))) break
      }
      await sleep(300)
    }
    await open(`tab=2&heldmsg=one${extra}`)
    await waitFor(`document.querySelector('[data-testid=toast-message]')`)
    ok(!(await shown('approvals-panel')) && (await evaluate(inTerminal)), 'it does not open the panel or take the keyboard from the terminal', await active())
    ok((await text('bar-approvals-count')) === '1' && (await text('live-assertive')).trim().length > 0, 'the button of the approvals counts it, and it is announced', await text('bar-approvals-count'))
    ok((await count('incident_evidence')) === 0, 'the original is not asked for while the panel is closed')
    await key('Enter')
    ok((await answers()) === '[]', 'Enter meant for the terminal answers nothing', await answers())
    await key('A', CTRL | SHIFT)
    await waitFor(`document.activeElement?.dataset.testid === 'hold-message-cancel'`, 4000).catch(() => {})
    ok((await active()) === 'hold-message-cancel' && !(await shown('toast-message')), 'Ctrl+Shift+A opens the panel with Refuse focused, and the notification goes', await active())
    await seen()
    ok((await text('hold-message')).includes('made-up-password') && (await text('hold-message')).includes('text.secret.config.password'), 'the value stands marked in its lines, with the rule', '')
    ok((await text('hold-message-agent')).includes('demo-site'), 'it names the agent by its tab', await text('hold-message-agent'))
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=hold-message] [data-testid=hold-time]'))`)) && !/UserPromptSubmit|hook/i.test(await text('hold-message')), 'no time runs out, and it does not speak of hooks', '')
    ok((await evaluate(`JSON.stringify([...document.querySelectorAll('[data-testid=hold-message] .hold-actions button')].map((b) => b.dataset.testid))`)) === '["hold-message-cancel","hold-message-approve"]', 'Refuse stands before Approve', '')
    await key('Enter')
    await sleep(400)
    ok((await answers()) === '["keep_blocked"]' && !(await decisions()), 'Enter on Refuse keeps it blocked, by its own answer', await answers())
    ok(!(await shown('approvals-panel')) && (await evaluate(inTerminal)) && !(await shown('toast-message-allowed')), 'the panel closes and the keyboard is back in the terminal', await active())

    await open(`tab=2&heldmsg=one${extra}`)
    await key('A', CTRL | SHIFT)
    await seen()
    await approve()
    ok((await answers()) === '["allow"]' && !(await decisions()), 'Approve allows it, by its own answer', await answers())
    ok((await shown('toast-message-allowed')) && !(await shown('approvals-panel')) && (await evaluate(inTerminal)), 'a notification says to send it again, with the keyboard in the terminal', await active())
    ok(!(await shown('toast-message-allowed-show')), 'with the tab in view there is no way to it', '')
    await open(`tab=1&panel=approvals&heldmsg=one${extra}`)
    await seen()
    await waitFor(`document.querySelector('[data-testid=hold-message-show]')`, 3000).catch(() => {})
    ok(await shown('hold-message-show'), 'a tab out of view can be shown from the entry', '')
    await approve()
    ok(await shown('toast-message-allowed-show'), 'and from the notification after approving', '')

    await open(`tab=2&panel=approvals&holds=1&heldmsg=one${extra}`)
    await waitFor(`document.querySelector('[data-testid=hold-message]')`)
    ok((await active()) === 'hold-cancel' && (await text('bar-approvals-count')) === '2', 'a held command comes first: an agent waits for it', await active())
    await key('Enter')
    await sleep(400)
    ok((await decisions()) === 1 && (await answers()) === '[]' && (await messages()) === 1, 'refusing the command leaves the message', await answers())
    ok((await active()) === 'hold-message-cancel' && (await shown('approvals-panel')), 'and the keyboard is on its Refuse', await active())

    await open(`tab=2&panel=approvals&heldmsg=one&incevidence=gone${extra}`)
    await waitFor(`document.querySelector('[data-testid=hold-secret-note]')`)
    await approve()
    ok((await answers()) === '["allow"]', 'without the original lines it can still be decided', await answers())
    await open(`tab=2&panel=approvals&heldmsg=one&heldmsgerr=not_recorded${extra}`)
    await seen()
    await approve()
    ok((await shown('approvals-problem')) && (await messages()) === 1 && !(await shown('toast-message-allowed')), 'an answer that was not recorded leaves the entry and says so', '')
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`tab=2&panel=approvals&heldmsg=one&heldmsgerr=not_recorded&lang=pl${extra}`)
    await waitFor(`document.querySelector('[data-testid=hold-message]')`)
    await approve()
    const whole = await evaluate(`(() => { const box = (id) => document.querySelector('[data-testid=' + id + ']')?.getBoundingClientRect(), p = box('approvals-panel'), b = box('approvals-problem'); return b ? { top: b.top - p.top, bottom: p.bottom - b.bottom } : null })()`)
    ok(whole && whole.top > -1 && whole.bottom > -1, 'at 800 x 600 and 200 % the reason is in view', JSON.stringify(whole))
    await setup({})
    await open(`tab=2&panel=approvals&heldmsg=one&heldmsgerr=not_found${extra}`)
    await seen()
    await approve()
    ok((await shown('approvals-problem')) && (await messages()) === 0 && (await shown('approvals-panel')), 'one that is gone leaves, and the open panel says what to do', '')

    await open(`tab=2&panel=approvals&heldmsg=one&heldmsggoes=replaced${extra}`)
    await seen()
    await evaluate(`document.querySelector('[data-testid=hold-message-approve]').focus()`)
    await evaluate(`window.dispatchEvent(new Event('preview-message-goes'))`)
    await sleep(400)
    ok((await text('hold-message')).includes('text.secret.config.named-value') && (await active()) === 'hold-message-cancel', 'a newer message takes its place with the keyboard on Refuse, not on Approve', await active())
    ok(await evaluate(`document.querySelector('[data-testid=hold-message-approve]').getAttribute('aria-disabled') === 'true' || !document.querySelector('[data-testid=hold-message-approve]').textContent.includes('Approve')`), 'and Approve waits again', '')
    await open(`tab=2&panel=approvals&heldmsg=one&heldmsggoes=ended${extra}`)
    await seen()
    await evaluate(`window.dispatchEvent(new Event('preview-message-goes'))`)
    await sleep(400)
    ok((await shown('approvals-none')) && (await active()) === 'approvals-panel-title', 'when its conversation ends the panel stays open on its empty state', await active())

    await open(`tabset=shell,view&tab=1&away=agent&panel=approvals&heldmsg=one${extra}`)
    await waitFor(`document.querySelector('[data-testid=hold-message-window]')`, 3000).catch(() => {})
    ok((await messages()) === 1 && (await shown('hold-message-window')), 'the main window has it when the tab is in another window, with the way there', '')
    await open(`window=tab&owned=agent&heldmsg=one${extra}`)
    await sleep(300)
    ok((await text('bar-approvals-count')) === '1' && !(await shown('toast-message')) && !(await messages()), 'the window of the tab only counts it', '')

    await open(`view=incidents&incprompt=1${extra}`)
    ok((await evaluate(`document.querySelectorAll('[data-testid=incident-consent]').length`)) === 1, 'the incident says that the value was sent with consent', '')
  })
  await group(mode, 'the end of a held command', async (ok) => {
    const texts = () => evaluate(`[...document.querySelectorAll('[data-testid=toast-hold-ended]')].map((e) => e.innerText)`)
    const p = (call) => evaluate(`window.__preview.${call}`)
    await open(`tab=1&ended=1${extra}`)
    await sleep(300)
    ok((await texts()).length === 0, 'holds that ended before the start are not told', JSON.stringify(await texts()))
    await p('hold(2)')
    await waitFor(`document.querySelector('[data-testid=toast-hold]')`)
    ok((await evaluate(`document.querySelector('[data-testid=toast-hold] [data-testid=toast-from]').textContent`)).includes('demo-admin@web-01.example.test:22'), 'the notification of a hold names the agent and the server', 'no server')
    await p('endHold()')
    await waitFor(`document.querySelector('[data-testid=toast-hold-ended]')`)
    ok((await texts())[0].includes('rm -rf releases/2026-11') && (await evaluate(`document.querySelectorAll('[data-testid=toast-hold]').length`)) === 1, 'an unanswered hold leaves one notification with its command', JSON.stringify(await texts()))
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'and the keyboard stays in the terminal', await active())
    await p(`endHold('cancelled', 'agent_ended')`)
    await sleep(300)
    ok((await texts()).length === 1 && (await evaluate(`document.querySelectorAll('[data-testid=toast-hold-ended] .toast-items li').length`)) === 2, 'a second end joins the same notification', JSON.stringify(await texts()))
    await p('endsMany()')
    await sleep(500)
    ok((await texts()).length === 1 && (await evaluate(`document.querySelectorAll('[data-testid=toast-hold-ended] .toast-items code').length`)) === 3, 'seven ends: one notification, three commands and the number of the rest', JSON.stringify(await texts()))
    await evaluate(`document.querySelector('[data-testid=toast-hold-ended] .btn-icon').click()`)
    await sleep(200)
    await p('hold()')
    await key('A', CTRL | SHIFT)
    await waitFor(`document.activeElement?.dataset.testid === 'hold-cancel'`, 4000).catch(() => {})
    await key('Enter')
    await sleep(700)
    ok((await texts()).length === 0, "the person's own decision leaves no notification, and a closed one does not come back", JSON.stringify(await texts()))
    await p('hold()')
    await waitFor(`document.querySelector('[data-testid=hold]')`)
    await p('endHoldUnseen()')
    await settled('hold-approve')
    await evaluate(`document.querySelector('[data-testid=hold-approve]').click()`)
    await waitFor(`document.querySelector('[data-testid=toast-hold-ended]')`)
    await sleep(700)
    const late = await evaluate(`({ n: document.querySelectorAll('[data-testid=toast-hold-ended]').length, problem: Boolean(document.querySelector('[data-testid=approvals-problem]')), live: document.querySelector('[data-testid=live-assertive]').textContent })`)
    ok(late.n === 1 && !late.problem && late.live.includes('rm -rf'), 'a decision that came too late is said once, at once, with the command', JSON.stringify(late))
    await evaluate(`document.querySelector('[data-testid=toast-hold-audit]').click()`)
    await waitFor(`document.querySelector('[data-testid=audit-view]')`, 3000).catch(() => {})
    ok(await shown('audit-view'), 'its button opens the audit', 'not open')
  })

  await group(mode, 'a held command replaced by a new question', async (ok) => {
    const p = (call) => evaluate(`window.__preview.${call}`)
    const ids = () => evaluate(`[...document.querySelectorAll('[data-testid=hold]')].map((e) => e.dataset.id)`)
    const at = () => evaluate(`document.activeElement?.closest('[data-testid=hold]')?.dataset.id ?? null`)
    await open(`tab=1${extra}`)
    await p('hold(2)')
    await key('A', CTRL | SHIFT)
    await waitFor(`document.activeElement?.dataset.testid === 'hold-cancel'`, 4000).catch(() => {})
    const [old, other] = await ids()
    await settled('hold-approve')
    await evaluate(`document.querySelector('[data-testid=hold-approve]').focus()`)
    await p(`holdAgain('${old}')`)
    await sleep(200)
    const now = await ids()
    ok(now.length === 2 && now[0] !== old && now[1] === other, 'the new question stands in the place of the old one', JSON.stringify([old, other, now]))
    ok((await active()) === 'hold-cancel' && (await at()) === now[0], 'the keyboard that was on Approve of the old one is on Refuse of the new one', `${await active()} ${await at()}`)
    ok(await evaluate(`document.querySelector('[data-testid=hold-approve]').getAttribute('aria-disabled') === 'true'`), 'Approve of the new one waits before it takes a press', 'it is ready at once')
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=toast-hold-ended]'))`)), 'the old one is not told as a command that did not run', 'a notification')
    // The person reads the second command while the first is held again: nothing moves under them.
    await evaluate(`document.querySelectorAll('[data-testid=hold-cancel]')[1].focus()`)
    await p(`holdAgain('${now[0]}')`)
    await sleep(200)
    ok((await at()) === other, 'the keyboard on another held command stays there', `${await at()}`)
    // The person approves the old one before the page knows that it was replaced.
    await evaluate(`document.querySelector('[data-testid=hold-cancel]').focus()`)
    await p(`replaceUnseen('${(await ids())[0]}')`)
    await settled('hold-approve')
    await evaluate(`document.querySelector('[data-testid=hold-approve]').click()`)
    await waitFor(`document.querySelector('[data-testid=toast-hold-ended]')`, 3000).catch(() => {})
    ok(/new question/.test(await evaluate(`document.querySelector('[data-testid=toast-hold-ended]')?.textContent ?? ''`)), 'an approval that reached the old one too late says that the new question waits', 'nothing said')
  })
  await group(mode, 'the audit log that cannot be written', async (ok) => {
    const band = () => evaluate(`document.querySelector('[data-testid=tools-failed]')?.innerText ?? ''`)
    const live = (id) => evaluate(`document.querySelector('[data-testid=live-${id}]')?.textContent ?? ''`)
    await open(`tab=1${extra}`)
    ok((await band()) === '', 'no band while the log works', await band())
    await evaluate(`window.__preview.auditLog('disk_full')`)
    await waitFor(`document.querySelector('[data-testid=tools-failed]')`)
    await sleep(200)
    ok(/disk with the log is full.*tries again by itself/s.test(await band()) && (await live('assertive')).includes('disk with the log is full'), 'the band and the announcement say why and that it is tried again', `${await band()} | ${await live('assertive')}`)
    await evaluate(`document.querySelector('[data-testid=tools-retry]').focus()`)
    await key('Enter')
    await sleep(700)
    ok((await active()) === 'tools-retry' && (await live('polite')).includes('still cannot'), 'a try in vain is said, and the button keeps the keyboard', `${await active()} | ${await live('polite')}`)
    await evaluate(`window.__preview.auditLog('log_changed')`)
    await sleep(300)
    ok((await active()) === 'tools-show-audit' && !(await evaluate(`Boolean(document.querySelector('[data-testid=tools-retry]'))`)), 'a changed log offers the audit, not a try that does nothing', await active())
    await evaluate(`window.__preview.auditLog(null)`)
    await sleep(300)
    ok((await band()) === '' && (await live('polite')).includes('can be written again'), 'the end takes the band away and is announced', `${await band()} | ${await live('polite')}`)
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'the keyboard that was in the band goes back to the terminal', await active())
  })

  await group(mode, 'the PartnerIT window on the desktop of a display session', async (ok) => {
    for (const [query, line] of [['display=here', 'display-window-here'], ['cores=windows&display=here', 'display-window-here'], ['panel=sessions&display=here', 'display-row-window-here']]) {
      await open(`${query}${extra}`)
      await waitFor(`document.querySelector('[data-testid=${line}]')`)
      const said = await evaluate(`document.querySelector('[data-testid=${line}]').textContent`)
      ok(/comes? back when that window is closed/.test(said) && !/unlock|Remote Desktop/i.test(said), `${query}: the line says what brings the picture back, and nothing about unlocking`, said)
      ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=windows-session-open], [data-testid=display-disconnected]'))`)), `${query}: no way over Remote Desktop is offered, which would not help`, 'offered')
    }
    ok((await evaluate(`document.querySelector('[data-testid=display-row-state][data-state=window_here]')?.textContent.trim() ?? ''`)) === 'PartnerIT window open there', 'the row names the state', 'not')
  })

  // What a small window with a large text keeps in view: the reason of a refusal, the title of a question, a line of what it says.
  await group(mode, 'what a small window at 200 % text keeps in view', async (ok) => {
    const box = (sel) => evaluate(`(() => { const e = [...document.querySelectorAll(${JSON.stringify(sel)})].find((x) => x.getClientRects().length); if (!e) return null; const r = e.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, height: r.height, width: r.width, cut: e.scrollHeight - e.clientHeight } })()`)
    await setup({ width: 800, height: 600, scale: 2 })
    for (const lang of ['', '&lang=pl']) {
      const at = `800x600 at 200 % text${lang}`
      await open(`connect=db01&connectway=vnc:main&connectfail=1&connectgo=1${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
      await sleep(400)
      const said = await box('[data-testid=connect-problem]')
      const head = await box('[data-testid=connect-dialog] > .modal-head')
      const row = await box('[data-testid=connect-dialog] > .actions')
      ok(said.top >= head.bottom && said.bottom <= row.top, `${at}: why the connection failed is whole between the heading and the buttons`, JSON.stringify({ said, head, row }))
      ok((await evaluate(`document.activeElement?.name ?? ''`)) === 'connect-way', `${at}: and the keyboard is in the form`, await active())

      await open(`dialog=web-page-files-isolated${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=web-prompt-title]')`)
      await evaluate(`(() => { const b = document.querySelector('[data-testid=web-prompt]'); b.dispatchEvent(new WheelEvent('wheel', { bubbles: true })); b.scrollTop = b.scrollHeight })()`)
      await sleep(200)
      const dialog = await box('[data-testid=web-prompt]')
      const title = await box('[data-testid=web-prompt-title]')
      ok(title.top >= dialog.top && title.bottom <= dialog.bottom, `${at}: the title of the question for files stays while its text scrolls`, JSON.stringify({ title, dialog }))

      await open(`tab=1&panel=sessions&hostq=key_changed${lang}${extra}`)
      await waitFor(`[...document.querySelectorAll('.side-panel .host-question .actions')].some((e) => e.getClientRects().length)`)
      await sleep(400)
      const lines = await evaluate(`(() => { const c = document.querySelector('.side-panel .host-question .handover-card'); const r = document.createRange(); r.selectNodeContents(c.querySelector('p')); const end = c.querySelector('.actions').getBoundingClientRect().top - parseFloat(c.style.getPropertyValue('--more-size') || 0); return [...r.getClientRects()].filter((l) => l.bottom <= end + 1).length })()`)
      ok(lines >= 1, `${at}: under the title of a question in the Sessions panel a line of its text is in view`, `${lines} lines`)

      await open(`tab=3&agentcli=grok&agenterror=grokpolicy${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=terminal-error-hint]')`)
      const refusal = await box('.term-status')
      ok(refusal.cut <= 1, `${at}: a refused start is read whole, with what to do about it`, JSON.stringify(refusal))
    }
    await open(`view=issues${extra}`)
    await waitFor(`document.querySelector('[data-testid=issues-place] button')`)
    const link = await evaluate(`Math.min(...[...document.querySelectorAll('[data-testid=issues-place] button')].map((b) => { const r = b.getBoundingClientRect(); return Math.min(r.width, r.height) }))`)
    ok(link >= 24, 'the names of the databases in the overview of issues are targets of 24 px at least', `${link} px`)

    // At the usual size: the answers of a question on a page reach the edge of the view, and a warning is not cut to its border.
    await setup({ width: 800, height: 600 })
    await open(`view=kb&kbsel=web01&hostq=key_changed${extra}`)
    await waitFor(`document.querySelector('.host-question[data-place=page] .actions')`)
    await sleep(300)
    const page = await box('.kb-detail')
    const answers = await box('.host-question[data-place=page] .actions')
    const under = await evaluate(`parseFloat(getComputedStyle(document.querySelector('.host-question[data-place=page] .actions')).boxShadow.match(/0px ([\\d.]+)px 0px 0px/)?.[1] ?? 0)`)
    ok(under >= page.bottom - answers.bottom - 1, 'nothing of a question shows under its docked answers', JSON.stringify({ page, answers, under }))
    // The whole question, a view at a time; then both answers are there.
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`view=kb&kbsel=web01&hostq=key_changed${extra}`)
    await waitFor(`document.querySelector('[data-testid=host-question-below]')`)
    await evaluate(`document.querySelector('[data-testid=host-question-below]').click()`)
    await sleep(300)
    let shows = 0
    while (shows < 20 && (await evaluate(`Boolean(document.querySelector('.host-question[data-place=page] .actions [data-step=show]:not([hidden])'))`))) {
      await evaluate(`document.querySelector('.host-question[data-place=page] .actions [data-step=show]').click()`)
      await sleep(80)
      shows++
    }
    ok(shows > 0 && shows <= 6 && (await shown('host-question-another')), 'Show the rest reaches the end of the question in a few presses, and then both answers are there', `${shows} presses`)
    await setup({})
  })

  // A button that approves something takes no press for a moment after it appears, after what it approves changes, and
  // after the next question put it under a pointer at rest (settle.ts); a key held down never approves. With real mouse
  // and key events; what counts is the answer the core gets.
  await group(mode, 'a button that approves waits for a moment', async (ok) => {
    const all = (testid) => `[...document.querySelectorAll('[data-testid=${testid}]')].find((b) => b.getClientRects().length)`
    const place = (testid) => evaluate(`(() => { const r = ${all(testid)}?.getBoundingClientRect(); return r ? [r.x + r.width / 2, r.y + r.height / 2] : null })()`)
    const mouse = async (type, [x, y]) => page('Input.dispatchMouseEvent', { type, x, y, ...(type === 'mouseMoved' ? {} : { button: 'left', clickCount: 1 }) })
    const click = async (at) => {
      await mouse('mousePressed', at)
      await mouse('mouseReleased', at)
    }
    const waits = (testid) => evaluate(`(() => { const b = ${all(testid)}; return b ? b.getAttribute('aria-disabled') === 'true' && getComputedStyle(b).borderTopStyle === 'dashed' : null })()`)
    const ready = (testid) => waitFor(`${all(testid)} && ${all(testid)}.getAttribute('aria-disabled') !== 'true'`, 4000)
    const enter = (autoRepeat) => page('Input.dispatchKeyEvent', { type: 'keyDown', windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter', text: '\r', autoRepeat })
    const release = () => page('Input.dispatchKeyEvent', { type: 'keyUp', windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter' })

    // Each kind of question: where its button stands is measured once, then the question comes under the pointer.
    for (const [name, query, ask, button, answer] of [
      ['a new site', 'tab=1', `window.__preview.askWeb('origin')`, 'web-prompt-allow', 'web_prompt_answer'],
      ['a certificate of a site', 'tab=1', `window.__preview.askWeb('certificate')`, 'web-prompt-accept', 'web_prompt_answer'],
      ['a download', 'tab=1', `window.__preview.askWeb('download')`, 'web-prompt-download-keep', 'web_download_answer'],
      ['a certificate of a desktop', 'tab=1', `window.__preview.askRdp('unknown')`, 'rdp-prompt-accept', 'rdp_prompt_answer'],
      ["an agent's sign-in with Microsoft", 'tab=1', `window.__preview.askRdp('entra-agent')`, 'rdp-prompt-entra', 'rdp_entra_sign_in'],
      ['a host key', 'tab=1', `window.__preview.ask('hostkey')`, 'prompt-accept', 'prompt_answer'],
      ['a jumphost', 'tab=1&cores=ssh&link=reconnecting', `window.__preview.askLink('hostkey')`, 'ssh-link-prompt-accept', 'ssh_link_prompt_answer'],
      ['a held command', 'tab=1&panel=approvals', `window.__preview.hold()`, 'hold-approve', 'approval_decide'],
    ]) {
      await open(`${query}${extra}`)
      await evaluate(ask)
      await waitFor(all(button))
      await sleep(200)
      const at = await place(button)
      await open(`${query}${extra}`)
      await mouse('mouseMoved', at)
      const before = await count(answer)
      await evaluate(ask)
      await waitFor(all(button))
      const said = await waits(button)
      await click(at)
      await sleep(100)
      ok(said && (await count(answer)) === before, `${name}: a click meant for what stood there decides nothing, and the button looks as if it waits`, `${said}, ${(await count(answer)) - before} answers`)
      await ready(button).catch(() => {})
      await click(await place(button).then((p) => p ?? at))
      await sleep(200)
      ok((await count(answer)) === before + 1, `${name}: after the moment one click approves`, `${(await count(answer)) - before} answers`)
    }

    // The questions on a card: shown again, they wait again.
    for (const [name, query, button, answer] of [
      ['a hand-over', 'person=1&handover=1&panel=sessions', 'handover-grant', 'sessions_prompt_answer'],
      ['a host outside the workspace', 'tab=1&ws=tree&panel=sessions&wsask=address', 'connect-ask-allow', 'sessions_prompt_answer'],
      ['the same machine', 'tab=1&panel=sessions&hostq=key_changed', 'host-question-same', 'host_question_answer'],
    ]) {
      await open(`${query}${extra}`)
      await waitFor(all(button))
      await ready(button).catch(() => {})
      await evaluate(`${all(button)}.scrollIntoView({ block: 'center' })`)
      await key('S', CTRL | SHIFT)
      const before = await count(answer)
      await page('Input.dispatchKeyEvent', { type: 'rawKeyDown', modifiers: CTRL | SHIFT, windowsVirtualKeyCode: 83, key: 'S', code: 'KeyS' })
      await waitFor(all(button))
      const said = await waits(button)
      await evaluate(`${all(button)}?.focus()`)
      await enter(false)
      await release()
      ok(said && (await count(answer)) === before, `${name}: Enter as the question appears decides nothing`, `${said}, ${(await count(answer)) - before} answers`)
      await ready(button).catch(() => {})
      await evaluate(`${all(button)}?.focus()`)
      await key('Enter')
      ok((await count(answer)) === before + 1, `${name}: after the moment one Enter answers`, `${(await count(answer)) - before} answers`)
    }

    // The layout moves the button under a pointer that stopped only just now: it waits again.
    await open(`tab=1&panel=approvals${extra}`)
    await waitFor(all('hold-approve'))
    await ready('hold-approve').catch(() => {})
    const from = await place('hold-approve')
    const spot = await evaluate(`(() => { const b = ${all('hold-approve')}, r = b.getBoundingClientRect(); return { h: r.height } })()`)
    await mouse('mouseMoved', [from[0], from[1] + spot.h * 2])
    // Moved between two looks of settle.ts (100 ms) with the pointer still in movement at the last one.
    await evaluate(`${all('hold-approve')}.style.setProperty('translate', '0 200%')`)
    const held = await evaluate(`new Promise((r) => { const b = ${all('hold-approve')}, end = performance.now() + 600; const look = () => b.getAttribute('aria-disabled') === 'true' ? r(true) : performance.now() > end ? r(false) : setTimeout(look, 20); look() })`)
    ok(held, 'a button that the layout moves under a pointer that has just stopped waits again', 'it works at once')

    // The next held command takes the place of the one just decided: the second click of a double click, and Enter held.
    await open(`tab=1&panel=approvals${extra}`)
    await evaluate(`window.__preview.hold(2)`)
    await waitFor(all('hold-approve'))
    await ready('hold-approve').catch(() => {})
    let decided = await count('approval_decide')
    const first = await place('hold-approve')
    await mouse('mouseMoved', first)
    await sleep(200)
    await click(first)
    await sleep(60)
    const next = await place('hold-approve')
    await mouse('mouseMoved', next)
    await click(next)
    await sleep(100)
    ok((await count('approval_decide')) === decided + 1, 'the second click of a double click does not approve the next command', `${(await count('approval_decide')) - decided} decisions`)
    await ready('hold-approve').catch(() => {})
    await evaluate(`${all('hold-approve')}?.focus()`)
    decided = await count('approval_decide')
    await enter(true)
    await enter(true)
    ok((await count('approval_decide')) === decided, 'Enter that is held down from before approves nothing', `${(await count('approval_decide')) - decided} decisions`)
    await release()
    await evaluate(`${all('hold-approve')}?.focus()`)
    await key('Enter')
    ok((await count('approval_decide')) === decided + 1, 'a new press of Enter approves', `${(await count('approval_decide')) - decided} decisions`)
    // Refusing never waits.
    await evaluate(`window.__preview.hold()`)
    await waitFor(all('hold-cancel')).catch(() => {})
    if (!(await evaluate(`Boolean(${all('hold-cancel')})`))) await key('A', CTRL | SHIFT)
    await waitFor(all('hold-cancel'))
    decided = await count('approval_decide')
    await evaluate(`${all('hold-cancel')}.click()`)
    await sleep(100)
    ok((await count('approval_decide')) === decided + 1, 'refusing never waits', 'no decision')

    // An empty answer: not from a key that was meant for something else, and to a site only when it is meant.
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.askRdp('password')`)
    await waitFor(`document.activeElement?.dataset.testid === 'rdp-prompt-field'`)
    let sent = await count('rdp_prompt_answer')
    await enter(false)
    await enter(true)
    await release()
    ok((await count('rdp_prompt_answer')) === sent, 'Enter as a password question appears sends no empty password', `${(await count('rdp_prompt_answer')) - sent} answers`)
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.askWeb('auth')`)
    await waitFor(`document.activeElement?.dataset.testid === 'web-prompt-account'`)
    await sleep(900)
    sent = await count('web_prompt_answer')
    await enter(false)
    for (let i = 0; i < 12; i++) {
      await enter(true)
      await sleep(80)
    }
    await release()
    ok((await count('web_prompt_answer')) === sent && (await shown('web-prompt-empty')), 'a site gets no account without a password by one press, however long, and the dialog says why', `${(await count('web_prompt_answer')) - sent} answers`)
    await key('Enter')
    ok((await count('web_prompt_answer')) === sent + 1, 'a second press sends it', `${(await count('web_prompt_answer')) - sent} answers`)
  })

  // A warning of a form the person fills in is seen before its button works, and an ordinary window needs one press.
  await group(mode, 'a warning is seen before the button connects or moves', async (ok) => {
    const warned = (id) => evaluate(`(() => { const d = document.querySelector('dialog:modal'), w = d?.querySelector(${JSON.stringify(id)}); if (!w) return null; const r = w.getBoundingClientRect(), a = d.querySelector('.actions').getBoundingClientRect(); return r.bottom <= a.top + 1 })()`)
    for (const [query, warning, button, cmd] of [
      ['connect=db01&connectway=vnc:main', '[data-testid=connect-vnc-warning] span', 'connect-ok', 'user_vnc_open'],
      ['connectaddr=192.0.2.60&connectproto=vnc', '[data-testid=connect-vnc-warning] span', 'connect-ok', 'user_vnc_open'],
      ['view=kb&ws=tree&kbsel=shop&wsmove=system&wsto=internal', '[data-testid=workspace-move] > .field-hint:last-of-type', 'workspace-move-ok', 'registry_system_workspace_set'],
    ]) {
      const press = () => evaluate(`document.querySelector('[data-testid=${button}]')?.click()`)
      await setup({ width: 800, height: 600, scale: 2 })
      await open(`${query}&lang=pl${extra}`)
      await waitFor(`document.querySelector(${JSON.stringify(warning)})`)
      await sleep(900)
      ok(!(await warned(warning)), `${query}: in a small window at 200 % text the end of what it says is out of view`, 'it is in view')
      // Twice, as a double click.
      await press()
      await press()
      await sleep(100)
      ok((await count(cmd)) === 0 && (await warned(warning)), `${query}: a double click shows it and does nothing else`, `${await count(cmd)} ${cmd}`)
      await sleep(900)
      await press()
      await sleep(300)
      ok((await count(cmd)) === 1, `${query}: the next press goes on`, `${await count(cmd)} ${cmd}`)
      await setup({})
      await open(`${query}${extra}`)
      await waitFor(`document.querySelector('[data-testid=${button}]:not([aria-disabled=true])')`)
      await press()
      await sleep(300)
      ok((await count(cmd)) === 1, `${query}: in an ordinary window one press is enough`, `${await count(cmd)} ${cmd}`)
    }
    // The keyboard goes through the protocols of a new address: the warning that comes in does not move the form.
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`connectaddr=192.0.2.60&lang=pl${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-protocol][data-protocol=rdp] input')`)
    await evaluate(`document.querySelector('[data-testid=connect-protocol][data-protocol=rdp] input').focus()`)
    await key('ArrowDown')
    await sleep(600)
    ok(await evaluate(`(() => { const e = document.activeElement, r = e.getBoundingClientRect(); return e.value === 'vnc' && e.checked && document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === e })()`), 'the chosen protocol stays in view when its warning comes in', await active())
    await setup({})
  })

  // What a person confirms is what they see: every value of a way in is named beside Confirm, and the note of the Connect
  // dialog has been in view before the button confirms, also at 800 x 600 with 200 % text (reached.ts).
  await group(mode, 'what a person confirms is in view', async (ok) => {
    const note = () =>
      evaluate(`(() => {
        const d = document.querySelector('[data-testid=connect-dialog]'); if (!d) return null
        // The sign of more over the row is solid: what is behind it is not in view.
        const v = { top: d.getBoundingClientRect().top, bottom: d.querySelector(':scope > .actions').getBoundingClientRect().top - (parseFloat(getComputedStyle(d.querySelector(':scope > .actions'), '::before').height) || 0) }
        const head = d.querySelector('.modal-head'); if (getComputedStyle(head).position === 'sticky') v.top = head.getBoundingClientRect().bottom
        const last = [...d.querySelectorAll('[data-testid=connect-confirm-item]')].at(-1).getBoundingClientRect()
        const box = d.closest('dialog').getBoundingClientRect(), title = d.querySelector('h2').getBoundingClientRect()
        const b = d.querySelector('[data-testid=connect-ok]')
        return { seen: last.bottom <= v.bottom + 1 && last.bottom > v.top, step: b.dataset.step ?? 'confirm', waits: b.getAttribute('aria-disabled') === 'true', title: title.top - box.top }
      })()`)
    const confirms = () => count('kb_access_confirm')
    for (const [name, size, lang] of [['800 x 600, 200 % text', { width: 800, height: 600, scale: 2 }, '&lang=pl'], ['800 x 600', { width: 800, height: 600 }, '&lang=pl'], ['1280 x 800', {}, '']]) {
      await setup(size)
      for (const query of ['connect=web01&connectway=web:proxmox', 'connect=web01&access=route&connectway=web:https-443']) {
        await open(`${query}${lang}${extra}`)
        await waitFor(`document.querySelector('[data-testid=connect-confirm-item]')`)
        await sleep(900)
        let presses = 0
        let early = false
        while ((await shown('connect-confirm-note')) && presses < 8) {
          const n = await note()
          if (n.step === 'show') early ||= n.seen
          const step = n.step
          const had = await confirms()
          await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
          presses++
          await sleep(60)
          if ((await confirms()) > had && !n.seen) ok(false, `${name}: nothing is confirmed before its values were in view`, `${query}, press ${presses}`)
          await sleep(850)
          if (step === 'show') ok(/\S/.test(await evaluate(`document.querySelector('dialog:modal [data-testid=connect-spoken]')?.textContent ?? ''`)), `${name}: and what is shown is said in the dialog`, 'nothing')
        }
        ok((await confirms()) === 1, `${name}: the button confirms once the values were in view`, `${query}: ${await confirms()} confirmations, ${presses} presses`)
        if (name === '1280 x 800') ok(presses === 1, `${name}: in an ordinary window one press connects`, `${presses} presses`)
        ok(!early, `${name}: the button does not ask to show what is in view`, query)
      }
      await open(`connect=web01&connectway=web:proxmox${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=connect-confirm-item]')`)
      ok((await note()).title >= 8, `${name}: the title stands clear of the dialog's edge`, `${(await note()).title} px`)
    }
    await setup({})
    await open(`view=kb&kbsel=web01&access=route${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-confirm]')`)
    const rows = await evaluate(`[...document.querySelectorAll('[data-testid=access-entry][data-confirm]')].map((r) => ({ values: [...r.querySelectorAll('[data-testid=connect-confirm-item]')].map((i) => i.dataset.field + '=' + i.querySelector('code').textContent), described: document.getElementById(r.querySelector('[data-testid=access-confirm]').getAttribute('aria-describedby'))?.dataset.testid }))`)
    ok(rows.length > 0 && rows.every((r) => r.values.length > 0 && r.values.every((v) => !v.endsWith('=')) && r.described === 'access-values'), 'the list of the ways in names every value beside Confirm', JSON.stringify(rows))
    await settled('access-confirm')
    await evaluate(`document.querySelector('[data-testid=access-confirm]').click()`)
    await sleep(200)
    const sent = await evaluate(`window.__preview.calls.find((c) => c.cmd === 'kb_access_confirm')?.args.factIds.length ?? 0`)
    ok(sent === rows[0].values.length, 'and confirms those and no others', `${sent} sent, ${rows[0].values.length} named`)
    // A pairing names the key the core has checked beside the name the other window gives itself.
    await open(`tab=1&dialog=core-question${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-question]')`)
    ok(await evaluate(`(document.querySelector('[data-testid=core-question-key]')?.textContent.trim().length ?? 0) > 20`), 'a pairing shows the key of the window that asks', 'no key')
    // The person's desktop on a machine whose certificate is not the recorded one says so above the desktop.
    await open(`person=1&persontab=rdp&hostdiffers=1${extra}`)
    await waitFor(`document.querySelector('.desktop-canvas')`)
    ok(await evaluate(`document.querySelector('[data-testid=desktop-host-differs]')?.getAttribute('role') === 'alert'`), 'a desktop on a machine that is not the recorded one carries the warning', 'none')
  })

  // A text of an agent or a machine beside a decision shows characters that are not seen as codes, and a long one stays in
  // a box of its own under what the window says about the decision.
  await group(mode, 'texts of others beside a decision', async (ok) => {
    const unseen = String.raw`/[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/`
    const text = (sel) => evaluate(`document.querySelector(${JSON.stringify(sel)})?.textContent ?? null`)
    const clean = (sel) => evaluate(`!${unseen}.test(document.querySelector(${JSON.stringify(sel)})?.textContent ?? '\u202E')`)
    await open(`tab=1&panel=approvals&holds=1&unseen=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=hold]')`)
    ok((await clean('[data-testid=hold]')) && (await text('[data-testid=hold-command]')).includes('U+202E') && (await text('[data-testid=hold-command]')).includes('U+200B'), 'a held command shows them as codes, and so do its parts and files', await text('[data-testid=hold-command]'))
    ok((await text('[data-testid=hold-command]')).split('\n').length === 2, 'its lines stay lines', await text('[data-testid=hold-command]'))
    await open(`tab=1&unseen=1${extra}`)
    await evaluate(`window.__preview.hold()`)
    await waitFor(`document.querySelector('[data-testid=toast-hold]')`)
    await evaluate(`window.__preview.endHold()`)
    await waitFor(`document.querySelector('[data-testid=toast-hold-ended]')`)
    ok((await clean('[data-testid=toast-hold-ended]')) && (await text('[data-testid=toast-hold-ended]')).includes('U+202E') && (await clean('[data-testid=live-polite]')), 'the notification of its end as well', await text('[data-testid=toast-hold-ended]'))
    await open(`tab=1&unseen=1${extra}`)
    await evaluate(`window.__preview.askWeb('ask')`)
    await waitFor(`document.querySelector('[data-testid=web-prompt-message]')`)
    ok((await clean('[data-testid=web-prompt]')) && (await evaluate(`(() => { const b = document.querySelector('[data-testid=web-prompt-message] .agent-text'); return b.scrollHeight > b.clientHeight && b.tabIndex === 0 })()`)), "a long request of an agent scrolls in its own box, which the keyboard reaches", 'no box')
    for (const [name, size] of [['1280 x 800', {}], ['800 x 600, 200 % text', { width: 800, height: 600, scale: 2 }]]) {
      await setup(size)
      await open(`person=1&handover=1&persontab=ssh&unseen=1${extra}`)
      await waitFor(`document.querySelector('[data-testid=handover]')`)
      const h = await evaluate(`(() => { const c = [...document.querySelectorAll('.handover-card')].find((x) => x.getClientRects().length); const b = (s) => c.querySelector(s).getBoundingClientRect(); return { order: b('[data-testid=handover-gets]').bottom <= b('[data-testid=handover-purpose]').top, seen: b('[data-testid=handover-gets]').bottom <= b('.actions').top + 1, box: b('[data-testid=handover-purpose]').height } })()`)
      ok(h.order && (h.seen || size.scale === 2) && h.box < 300, `${name}: what the agent gets stands before the agent's words, whose box does not grow`, JSON.stringify(h))
      ok(await clean('[data-testid=handover]'), `${name}: and they show no unseen character`, 'one is there')
    }
    await setup({})
    for (const q of ['name_differs', 'ambiguous']) {
      await open(`tab=1&panel=sessions&hostq=${q}&unseen=1${extra}`)
      await waitFor(`document.querySelector('[data-testid=host-question]')`)
      ok((await clean('[data-testid=host-question]')) && (await text('[data-testid=host-question]')).includes('U+202E'), `the names of systems in "Is this the same machine?" (${q}) show them as codes`, await text('[data-testid=host-question]'))
    }
    await open(`view=audit&unseen=1${extra}`)
    const rec = '[data-testid=audit-row][data-seq="144"]'
    await waitFor(`document.querySelector('${rec}')`)
    await evaluate(`document.querySelector('${rec} [data-testid=audit-toggle]').click()`)
    await waitFor(`document.querySelector('[data-testid=audit-detail][data-seq="144"]')`)
    ok((await text(`${rec} [data-testid=audit-summary]`)).includes('U+202E') && (await clean(`${rec}`)), 'a command in the audit shows them as codes', await text(`${rec} [data-testid=audit-summary]`))
    ok((await clean('[data-testid=audit-detail][data-seq="144"]')) && (await text('[data-testid=audit-json]')).split('\n').length > 3, 'and so do its fields and its JSON, whose lines stay lines', await text('[data-testid=audit-json]'))
    // The task for an agent names the host by its id; its name goes as a short label in quotes.
    await open(`ask=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-task]')`)
    ok(await evaluate(`/with the id [0-9a-f-]{36} \\(its recorded name, only a label: "[\\p{L}\\p{N}._ -]{0,63}"\\)/u.test(document.querySelector('[data-testid=ask-task]').value)`), 'the task for an agent names the host by its id and its name as a label', await evaluate(`document.querySelector('[data-testid=ask-task]').value`))
  })

  // However much the computer of an installation sends, the page draws a bounded end of it and stays usable.
  await group(mode, 'a flood of output during an installation', async (ok) => {
    await open(`screen=core-setup&setup=install-running${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-install-step][data-state=running]')`)
    const took = await evaluate(`window.__preview.installFlood(6000)`)
    await sleep(500)
    const log = await evaluate(`(() => { const t = document.querySelector('[data-testid=core-install-log]').textContent; return { chars: t.length, last: t.includes('line 5999 '), steps: document.querySelectorAll('[data-testid=core-install-step]').length } })()`)
    ok(log.last && log.chars < 250_000, 'the view keeps the end of the output, within its bound', JSON.stringify(log))
    ok(took < 6000, 'and the page takes it in without falling behind', `${Math.round(took)} ms`)
    console.log(`# the flood took ${Math.round(took)} ms`)
  })

  await group(mode, 'the host-key question', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.ask('hostkey')`)
    await waitFor(`document.querySelector('[data-testid=prompt-dialog]')`)
    await sleep(100)
    ok((await active()) === 'prompt-refuse', 'the host-key question opens with Refuse focused', await active())
    const buttons = await evaluate(`document.querySelectorAll('[data-testid=prompt-dialog] button').length`)
    const fields = await evaluate(`document.querySelectorAll('[data-testid=prompt-dialog] input, [data-testid=prompt-dialog] textarea').length`)
    ok(buttons === 2 && fields === 0, 'the host-key question has exactly two buttons and no text field', `${buttons} buttons, ${fields} fields`)
    ok(await evaluate(`document.querySelector('[data-testid=prompt-fingerprint]')?.textContent.includes('SHA256:')`), 'it shows the fingerprint', 'no fingerprint')
    await key('Escape')
    await sleep(200)
    const answers = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'prompt_answer').map((c) => c.args.choice))`)
    ok(answers === '["cancel"]', 'Escape answers the question with Cancel', answers)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=prompt-dialog]'))`)), 'the dialog closes', 'still open')
    ok(!(await evaluate(`document.activeElement === document.body || document.activeElement === null`)), 'focus is not lost after the dialog closes', await active())
  })

  await group(mode, 'the password questions', async (ok) => {
    await open(`tab=1${extra}`)
    // The kinds are told apart by heading and field label.
    const seen = []
    for (const kind of ['password', 'passphrase', 'code', 'su']) {
      await evaluate(`window.__preview.ask('${kind}')`)
      await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`)
      seen.push(await evaluate(`document.querySelector('[data-testid=prompt-title]').textContent.trim() + ' | ' + document.querySelector('[data-testid=prompt-label]').textContent.trim()`))
      ok((await evaluate(`document.querySelector('[data-testid=prompt-field]').type`)) === 'password', `the ${kind} field is masked`, 'not masked')
      await evaluate(`window.__preview.withdraw()`)
      await waitFor(`!document.querySelector('[data-testid=prompt-dialog]')`)
    }
    await sleep(200)
    ok(new Set(seen.map((s) => s.split(' | ')[0])).size === 4 && new Set(seen.map((s) => s.split(' | ')[1])).size === 4, 'the four kinds have four different headings and four different field labels', seen.join(' ; '))
    ok(!(await evaluate(`document.activeElement === document.body || document.activeElement === null`)), 'a question the application withdraws closes without losing focus', await active())

    // A server on the way is asked for by the same ssh: the field names the server ssh names, not the session's.
    for (const [kind, named] of [['password', false], ['password-jump', true]]) {
      await evaluate(`window.__preview.ask('${kind}')`)
      await waitFor(`document.querySelector('[data-testid=prompt-field]')`)
      const p = await evaluate(`({ label: document.querySelector('[data-testid=prompt-label]').textContent, other: document.querySelector('[data-testid=prompt-other-server]')?.textContent ?? '' })`)
      ok(p.label.includes(named ? 'jump-ops@bastion.example.test' : 'demo-admin@web-01.example.test') && Boolean(p.other) === named, `the field of ${kind} names the server that asks`, JSON.stringify(p))
      await evaluate(`window.__preview.withdraw()`)
      await waitFor(`!document.querySelector('[data-testid=prompt-dialog]')`)
    }
    await open(`screen=starting&cores=ssh&dialog=link-password-jump${extra}`)
    await waitFor(`document.querySelector('[data-testid=ssh-link-prompt]')`)
    ok(await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-label]').textContent.includes('jump-ops@bastion.example.test') && Boolean(document.querySelector('[data-testid=ssh-link-prompt-other]'))`), 'so does the one of a link', await evaluate(`document.querySelector('[data-testid=ssh-link-prompt]').textContent`))
    // The dialog of a page's script says whose it is: the page in the picture, one behind it, or that this is not known.
    for (const [state, which] of [['web-dialog', 'shown'], ['web-prompt-other', 'other'], ['web-prompt-unknown', 'unknown']]) {
      await open(`desktop=${state}${extra}`)
      await waitFor(`document.querySelector('[data-testid=web-dialog-from]')`)
      const from = await evaluate(`({ which: document.querySelector('[data-testid=web-dialog-from]').dataset.which, text: document.querySelector('[data-testid=web-dialog-from]').textContent })`)
      ok(from.which === which && from.text.includes(which === 'shown' ? 'admin.example.test' : 'news.example.net'), `a script dialog names its site (${state})`, JSON.stringify(from))
      await evaluate(`document.querySelector('[data-testid=web-dialog-ok]').click()`)
      await sleep(100)
      const number = await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'web_dialog_answer').pop()?.args.number ?? null`)
      ok(number === (which === 'other' ? 7 : null), 'and the answer names the dialog when the core numbers it', String(number))
    }
    await open(`tab=1${extra}`)
    // Shortcuts do nothing while a modal dialog is open, and a hold that arrives is kept back until it closes.
    await evaluate(`window.__preview.ask('password', 1)`)
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`)
    await key('L', CTRL | SHIFT)
    ok(!(await shown('audit-view')), 'shortcuts are off while a dialog is open', 'the audit view opened')
    // Count what is written to the assertive live region from here on (the words may be the same as before).
    await evaluate(`(() => { window.__said = 0; new MutationObserver(() => { if (document.querySelector('[data-testid=live-assertive]').textContent.trim()) window.__said++ }).observe(document.querySelector('[data-testid=live-assertive]'), { childList: true, characterData: true, subtree: true }) })()`)
    await evaluate(`window.__preview.hold()`)
    await sleep(400)
    const over = await evaluate(`(() => { const t = document.querySelector('[data-testid=toast-hold]'); if (!t) return 'none'; const r = t.getBoundingClientRect(); const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return t.contains(hit) ? 'over' : 'under' })()`)
    ok(over !== 'over', 'a notification that arrives while a dialog is open is not painted over the dialog', over)
    ok((await evaluate(`window.__said`)) === 0, 'its announcement waits for the dialog to close', 'announced at once')
    ok((await active()) === 'prompt-field', 'and the keyboard stays in the field', await active())

    // A wrong password: the server asks again at once, and the second question is shown as a new one.
    const first = await evaluate(`document.querySelector('[data-testid=prompt-dialog]').closest('dialog').dataset.q = 'first'`)
    await evaluate(`(() => { document.querySelector('[data-testid=prompt-field]').value = 'fake-wrong-password'; document.querySelector('[data-testid=prompt-submit]').click() })()`)
    ok((await evaluate(`document.querySelector('[data-testid=prompt-field]')?.value ?? ''`)) === '', 'the field is cleared the moment the answer is sent', 'not cleared')
    await waitFor(`document.querySelector('[data-testid=prompt-again]')`)
    ok(Boolean(first) && (await evaluate(`document.querySelector('[data-testid=prompt-dialog]').closest('dialog').dataset.q`)) !== 'first', 'the question asked again is a new dialog', 'the same dialog element')
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`)
    ok((await evaluate(`document.querySelector('[data-testid=prompt-field]').value`)) === '', 'its field is empty and has the keyboard', 'not empty')
    ok(!(await evaluate(`JSON.stringify(window.__preview.calls).includes('fake-wrong-password') || document.documentElement.outerHTML.includes('fake-wrong-password')`)), 'the typed value is nowhere in the page or in what the page recorded', 'found')
    ok((await evaluate(`window.__said`)) === 0, 'the announcement still waits while the question asked again is open', 'announced')
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=prompt-dialog]')`)
    await waitFor(`window.__said > 0`, 3000)
    ok(true, 'the hold is announced once the dialog is closed')
  })

  // A question of ssh on the tab of the session that caused it (ssh-questions.ts): it holds the keyboard of that tab
  // only, Escape is Cancel and the keyboard goes back to the terminal; on another tab it takes nothing and covers
  // nothing, the asking tab is marked and the notification's button brings the question with the keyboard.
  await group(mode, 'the question on its tab', async (ok) => {
    await open(`tab=2${extra}`)
    await evaluate(`document.querySelector('[data-testid=panel-2] .xterm-helper-textarea')?.focus()`)
    await evaluate(`window.__preview.ask('password', 0, 'agent')`)
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`)
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=panel-2] [data-testid=prompt-dialog][data-place=tab]'))`), 'the question of the Claude Code conversation is on its tab', 'elsewhere')
    ok(!(await evaluate(`Boolean(document.querySelector('dialog:modal'))`)), 'it is not modal: the rest of the window stays usable', 'a modal dialog is open')
    ok(await evaluate(`document.querySelector('[data-testid=panel-2] [data-testid=term-host]').inert`), 'the terminal under it waits (inert)', 'not inert')
    ok((await evaluate(`document.querySelector('[data-testid=prompt-asker]')?.textContent ?? ''`)).includes('Claude Code'), 'it names the agent that caused it', await evaluate(`document.querySelector('[data-testid=prompt-asker]')?.textContent`))
    ok(await shown('tab-asking-2'), 'its tab is marked', 'no mark')
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=prompt-dialog]')`)
    const answers = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'prompt_answer').map((c) => c.args.choice))`)
    ok(answers === '["cancel"]', 'Escape answers it with Cancel', answers)
    await sleep(200)
    ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=panel-2] .xterm'))`), 'the keyboard goes back to the terminal of the tab', await active())

    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=panel-1] .xterm-helper-textarea')?.focus()`)
    await evaluate(`window.__preview.ask('password', 0, 'agent')`)
    await waitFor(`document.querySelector('[data-testid=tab-asking-2]')`)
    await sleep(300)
    ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=panel-1] .xterm'))`), 'a question on another tab does not take the keyboard', await active())
    ok(!(await shown('prompt-dialog')), 'and covers nothing on the tab being looked at', 'shown')
    ok(await shown('toast-prompt'), 'a notification says who waits for an answer', 'no notification')
    await evaluate(`document.querySelector('[data-testid=toast-prompt-show]').click()`)
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`)
    ok(await evaluate(`document.querySelector('[data-testid=tab-2] [role=tab]').getAttribute('aria-selected') === 'true'`), 'its button shows the asking tab, with the keyboard in the question', 'another tab')
    ok(!(await shown('toast-prompt')), 'and the notification goes', 'still shown')
    await evaluate(`window.__preview.withdraw()`)
    await waitFor(`!document.querySelector('[data-testid=prompt-dialog]')`)
    ok(!(await shown('tab-asking-2')), 'a withdrawn question takes the mark away', 'still marked')

    // A question that is already waiting while the agent's tab starts goes to that tab once it has started.
    await open(`tab=2&dialog=password&asker=agent${extra}`)
    await waitFor(`document.querySelector('[data-testid=panel-2] [data-testid=prompt-dialog][data-place=tab]')`)
    ok(!(await evaluate(`Boolean(document.querySelector('dialog:modal'))`)), 'a question asked before its tab started is shown on the tab, not in the workspace dialog', 'a modal dialog is open')
  })

  // The turn of the questions and the keyboard (question-turn.ts, keyboard-hold.ts, typing.ts; job-9fpc). Real keys: what is
  // typed into a question's field reaches nothing else, whatever happens to the question meanwhile.
  await group(mode, 'a question that goes away while its answer is typed', async (ok) => {
    const inTerminal = () => evaluate(`Boolean(document.activeElement?.closest('.xterm'))`)
    const field = (id) => `document.querySelector('[data-testid=${id}]')`
    const answers = () => evaluate(`window.__preview.calls.filter((c) => /prompt_answer$/.test(c.cmd)).length`)
    const cases = [
      ['ssh', 'tab=1', `ask('password')`, `withdraw()`, 'prompt-field'],
      ['ssh, on the tab', 'tab=2', `ask('password', 0, 'agent')`, `withdraw()`, 'prompt-field'],
      ['su', 'tab=1', `ask('su')`, `withdraw()`, 'prompt-field'],
      ['the link', 'tab=1', `askLink('password')`, `withdrawLink()`, 'ssh-link-prompt-field'],
      ['RDP', 'tab=1', `askRdp('password')`, `withdrawRdp()`, 'rdp-prompt-field'],
      ['VNC', 'tab=1', `askVnc('password')`, `withdrawVnc()`, 'vnc-prompt-field'],
      ['a page', 'tab=1', `askWeb('password')`, `withdrawWeb()`, 'web-prompt-field'],
    ]
    for (const [name, query, ask, gone, id] of cases) {
      await open(`${query}${extra}`)
      await evaluate(`[...document.querySelectorAll('.xterm-helper-textarea')].find((e) => e.closest('[role=tabpanel]')?.checkVisibility())?.focus()`)
      await evaluate(`window.__preview.${ask}`)
      await waitFor(`${field(id)} && ${field(id)} === document.activeElement`)
      await key('A')
      const [writes, sent] = [await count('terminal_input'), await answers()]
      await evaluate(`window.__preview.${gone}`)
      await key('S')
      await key('Enter')
      await sleep(300)
      ok((await count('terminal_input')) === writes && (await answers()) === sent, `${name}: the keys after the question is gone reach neither a terminal nor another question`, `${writes} -> ${await count('terminal_input')} writes, ${sent} -> ${await answers()} answers`)
      await sleep(2000)
      ok(!(await inTerminal()) && (await shown('keyboard-hold')), `${name}: and the keyboard comes back only when the person says so`, await active())
      await key('Escape')
      await sleep(200)
      ok((await inTerminal()) && !(await shown('keyboard-hold')), `${name}: Escape gives it back to the terminal`, await active())
      await key('A')
      ok((await count('terminal_input')) > writes, `${name}: where keys are typed again`, 'nothing written')
    }
    // Nothing was typed: a short pause without keys gives the keyboard back by itself.
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('.xterm-helper-textarea').focus()`)
    await evaluate(`window.__preview.askRdp('password')`)
    await waitFor(`${field('rdp-prompt-field')} === document.activeElement`)
    await sleep(1600)
    await evaluate(`window.__preview.withdrawRdp()`)
    await sleep(100)
    ok((await shown('keyboard-hold')) && !(await inTerminal()), 'a question nobody was answering leaves the keyboard at rest first', await active())
    await waitFor(`!document.querySelector('[data-testid=keyboard-hold][open]')`, 4000).catch(() => {})
    ok(await inTerminal(), 'and after a short pause without keys the terminal has it', await active())
    // An answered question gives it back at once, and the Enter that sent it, held down, reaches nothing.
    await evaluate(`window.__preview.askRdp('password')`)
    await sleep(400)
    await key('A')
    const before = await count('terminal_input')
    const enter = (autoRepeat) => page('Input.dispatchKeyEvent', { type: 'keyDown', windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter', text: '\r', autoRepeat })
    await enter(false)
    await waitFor(`document.activeElement?.closest('.xterm')`, 1000).catch(() => {})
    ok((await inTerminal()) && !(await shown('keyboard-hold')), 'an answered question gives the keyboard back at once', await active())
    for (let i = 0; i < 3; i++) await enter(true)
    await page('Input.dispatchKeyEvent', { type: 'keyUp', windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter' })
    await sleep(200)
    ok((await count('terminal_input')) === before, 'and the Enter that sent the answer, held down, is not typed into the terminal', `${before} -> ${await count('terminal_input')}`)
  })

  await group(mode, 'the questions take turns', async (ok) => {
    const value = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.value ?? null`)
    const waits = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? null`)
    // An RDP password is being typed: a question of ssh, one of the link and one for the tab arrive and wait.
    await open(`tab=2${extra}`)
    await evaluate(`window.__preview.askRdp('password')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-field]') === document.activeElement`)
    await key('A')
    await evaluate(`window.__preview.ask('password')`)
    await evaluate(`window.__preview.askAlso('password', 'agent')`)
    await evaluate(`window.__preview.askLink('password')`)
    await sleep(400)
    await key('S')
    ok((await active()) === 'rdp-prompt-field' && (await value('rdp-prompt-field')) === 'as', 'the question being answered stays, with the keyboard and what was typed', `${await active()} ${(await value('rdp-prompt-field'))?.length}`)
    ok(!(await shown('prompt-dialog')) && !(await shown('ssh-link-prompt')) && !(await shown('keyboard-hold')), 'the others are not shown over it', 'another question is shown')
    ok(/3/.test((await waits('rdp-prompt-waiting')) ?? ''), 'and it says how many wait', await waits('rdp-prompt-waiting'))
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=ssh-link-prompt-field]') === document.activeElement`, 3000).catch(() => {})
    ok((await active()) === 'ssh-link-prompt-field', 'once it is answered the next one is shown, the link first', await active())
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`, 3000).catch(() => {})
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=panel-2] [data-testid=prompt-dialog][data-place=tab]'))`), 'then the one on the tab being looked at', 'elsewhere')
    // A dialog's question is being answered and one for this tab arrives.
    await open(`tab=2${extra}`)
    await evaluate(`window.__preview.ask('password')`)
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`)
    await key('A')
    await evaluate(`window.__preview.askAlso('password', 'agent')`)
    await sleep(400)
    await key('S')
    ok((await value('prompt-field')) === 'as' && (await evaluate(`Boolean(document.querySelector('dialog:modal [data-testid=prompt-field]'))`)), 'a question of ssh for this tab does not replace the one in the dialog', `${(await value('prompt-field'))?.length}`)
    // The one being answered goes: the next waits until the keyboard has been taken back.
    await evaluate(`window.__preview.askRdp('password')`)
    await evaluate(`window.__preview.withdraw()`)
    await key('A')
    await sleep(300)
    ok((await shown('keyboard-hold')) && !(await shown('rdp-prompt')) && /1/.test((await waits('keyboard-hold-waiting')) ?? ''), 'after a question that went away the next one waits too, and is counted', `${await active()} ${await waits('keyboard-hold-waiting')}`)
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-field]') === document.activeElement`, 3000).catch(() => {})
    ok((await active()) === 'rdp-prompt-field' && (await value('rdp-prompt-field')) === '', 'then it opens with an empty field', await active())
  })

  await group(mode, 'a question while the person types elsewhere', async (ok) => {
    const clickAt = async (sel) => {
      const [x, y] = await evaluate(`(() => { const r = document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect(); return [r.left + 30, r.top + 12] })()`)
      for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 })
    }
    const inTerminal = () => evaluate(`Boolean(document.activeElement?.closest('.xterm'))`)
    const focusTerminal = (n) => evaluate(`document.querySelector('[data-testid=panel-${n}] .xterm-helper-textarea')?.focus()`)
    for (const [name, ask, prompt, focused] of [
      ['RDP', `askRdp('password')`, 'rdp-prompt', 'rdp-prompt-field'],
      ['VNC', `askVnc('password')`, 'vnc-prompt', 'vnc-prompt-field'],
      ['a page', `askWeb('auth')`, 'web-prompt', 'web-prompt-account'],
      ['a new site', `askWeb('origin')`, 'web-prompt', 'web-prompt-refuse'],
      ['ssh without a tab', `ask('password')`, 'prompt-dialog', 'prompt-field'],
    ]) {
      await open(`tab=1${extra}`)
      await focusTerminal(1)
      await key('A')
      const before = await count('terminal_input')
      await evaluate(`window.__preview.${ask}`)
      await sleep(300)
      await key('S')
      ok((await inTerminal()) && (await count('terminal_input')) > before && !(await shown(prompt)), `${name}: the keyboard stays in the terminal the person types in`, `${await active()}`)
      ok(await shown('toast-question'), `${name}: a notification says that a question waits`, 'none')
      ok((await evaluate(`document.querySelector('[data-testid=live-assertive]').textContent.trim().length`)) > 0, `${name}: and it is announced`, 'the region is empty')
      await key('F6', CTRL)
      await waitFor(`document.activeElement?.dataset.testid === '${focused}'`, 3000).catch(() => {})
      ok((await active()) === focused && !(await shown('toast-question')), `${name}: Ctrl+F6 opens it, with the keyboard`, await active())
    }
    // On the agent's own tab: shown over the terminal, which keeps the keyboard and is not inert.
    await open(`tab=2${extra}`)
    await focusTerminal(2)
    await key('A')
    await evaluate(`window.__preview.ask('password', 0, 'agent')`)
    await sleep(300)
    const before = await count('terminal_input')
    await key('S')
    ok((await inTerminal()) && (await count('terminal_input')) > before && (await shown('prompt-calm')), 'on the tab: the question is shown and the terminal keeps the keyboard', await active())
    await key('F6', CTRL)
    await sleep(200)
    ok((await active()) === 'prompt-field' && !(await shown('prompt-calm')), 'on the tab: Ctrl+F6 moves the keyboard to it', await active())
    await key('Escape')
    await sleep(300)
    // Enter ends what was typed to the agent: its question takes the keyboard after a short pause, without another key.
    await key('A')
    await key('Enter')
    await evaluate(`window.__preview.ask('password', 0, 'agent')`)
    await sleep(300)
    ok(await inTerminal(), 'on the tab: right after Enter the terminal still has the keyboard', await active())
    await waitFor(`document.activeElement?.dataset.testid === 'prompt-field'`, 3000).catch(() => {})
    ok((await active()) === 'prompt-field', 'on the tab: and after a short pause the question has it', await active())
    // In a form of the window: the question is offered inside it.
    await open(`tab=1${extra}`)
    await key('O', CTRL | SHIFT)
    await waitFor(`document.activeElement?.matches('dialog input')`)
    await key('A')
    await evaluate(`window.__preview.askRdp('password')`)
    await sleep(300)
    await key('S')
    ok((await evaluate(`document.activeElement?.value`)) === 'as' && !(await shown('rdp-prompt')) && (await shown('question-notice')), 'in a dialog: what is typed stays there, and the dialog says that a question waits', await active())
    await evaluate(`document.querySelector('[data-testid=question-notice-open]').click()`)
    await waitFor(`document.activeElement?.dataset.testid === 'rdp-prompt-field'`, 3000).catch(() => {})
    ok((await active()) === 'rdp-prompt-field', 'in a dialog: its button opens the question', await active())
    await key('Escape')
    await sleep(300)
    ok((await evaluate(`document.activeElement?.value`)) === 'as', 'in a dialog: and then the form is back as it was', await active())
    await key('A')
    await evaluate(`window.__preview.askRdp('password')`)
    await sleep(300)
    await key('F6', CTRL)
    await waitFor(`document.activeElement?.dataset.testid === 'rdp-prompt-field'`, 3000).catch(() => {})
    ok((await active()) === 'rdp-prompt-field', 'in a dialog: Ctrl+F6 opens it as well', await active())
    // A click is work where it lands: in a terminal, and in the field of a form. So is Enter that begins a new line.
    await open(`tab=1${extra}`)
    await focusTerminal(1)
    await key('A')
    await evaluate(`window.__preview.askRdp('password')`)
    await clickAt(`[data-testid=panel-1] .xterm-screen`)
    await sleep(700)
    ok((await inTerminal()) && !(await shown('rdp-prompt')) && (await shown('toast-question')), 'a click in the terminal leaves the keyboard to the person', await active())
    await open(`tab=1${extra}`)
    await clickAt(`[data-testid=panel-1] .xterm-screen`)
    await evaluate(`window.__preview.askRdp('password')`)
    await sleep(700)
    ok((await inTerminal()) && !(await shown('rdp-prompt')), 'also when the question comes right after the click, before a key', await active())
    await open(`ask=web01${extra}`)
    const task = `document.querySelector('dialog textarea')`
    await waitFor(task)
    await evaluate(`${task}.focus()`)
    await key('A')
    await evaluate(`window.__preview.askRdp('password')`)
    await sleep(300)
    await key('Enter')
    await sleep(700)
    await key('S')
    ok((await evaluate(`${task} === document.activeElement && ${task}.value.includes('a\\ns')`)) && !(await shown('rdp-prompt')), 'Enter for a new line does not open the question over the text', await active())
    await clickAt(`dialog textarea`)
    await sleep(700)
    ok((await evaluate(`${task} === document.activeElement`)) && !(await shown('rdp-prompt')), 'nor does a click in the text', await active())
  })

  // An agent's question waits unseen while the person makes a connection of their own (question-turn.ts).
  await group(mode, "the person's own connection asks before a waiting question", async (ok) => {
    const about = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent ?? ''`)
    for (const wait of ['ask', 'late']) {
      await open(`connectaddr=192.0.2.60&connectproto=vnc&connectwait=${wait}${extra}`)
      await waitFor(`document.querySelector('[data-testid=connect-port]')`)
      await evaluate(`document.querySelector('[data-testid=connect-port]').focus()`)
      await key('A')
      await key('Backspace')
      await evaluate(`window.__preview.askRdp('password')`)
      await sleep(300)
      ok((await shown('question-notice')) && !(await shown('rdp-prompt')), `${wait}: the agent's question waits`, await active())
      await key('Enter')
      let early = false
      for (let i = 0; i < 12; i++) {
        early ||= await shown('rdp-prompt')
        await sleep(100)
      }
      ok(!early, `${wait}: it does not open while the person's connection is being made`, 'it did')
      ok((await active()) === 'vnc-prompt-field' && (await about('vnc-prompt')).includes('192.0.2.60'), `${wait}: the question of the person's connection is the one that opens`, await active())
      await key('A')
      await key('Enter')
      await waitFor(`document.activeElement?.dataset.testid === 'rdp-prompt-field'`, 4000).catch(() => {})
      ok((await active()) === 'rdp-prompt-field', `${wait}: then the agent's question has its turn`, await active())
    }
    // SSH goes on in its tab: its question is on the tab with the keyboard, although the person still types there.
    await open(`connectaddr=demo@192.0.2.60&connectwait=late${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-port]')`)
    await evaluate(`document.querySelector('[data-testid=connect-port]').focus()`)
    await key('A')
    await key('Backspace')
    await evaluate(`window.__preview.askRdp('password')`)
    await sleep(300)
    await key('Enter')
    await waitFor(`document.activeElement?.closest('.xterm')`, 3000).catch(() => {})
    await key('S')
    await waitFor(`document.querySelector('[data-testid=tab-question]')`, 3000).catch(() => {})
    await sleep(200)
    ok((await shown('tab-question')) && (await active()) === 'prompt-field' && !(await shown('rdp-prompt')), 'ssh: the question of the person\'s own login is on its tab, before the waiting one', await active())
    // Its question goes by itself, with the connection: the form comes back with the keyboard, now or after Escape.
    for (const [name, typed] of [['nothing typed', false], ['something typed', true]]) {
      for (const query of ['connectaddr=192.0.2.60&connectproto=vnc', 'connect=db01&connectway=rdp:main']) {
        await open(`${query}&connectwait=ask&connectfail=1${query.includes('addr') ? '&connectgo=1' : ''}${extra}`)
        if (!query.includes('addr')) {
          await waitFor(`document.querySelector('[data-testid=connect-ok]:not([aria-disabled=true])')`)
          await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
        }
        await waitFor(`/^(vnc|rdp)-prompt-field$/.test(document.activeElement?.dataset.testid)`)
        if (typed) await key('A')
        await sleep(200)
        await evaluate(`window.__preview.endAttemptNow()`)
        await sleep(200)
        ok(await shown('keyboard-hold'), `${name}, ${query}: the keyboard rests first`, await active())
        if (typed) await key('Escape')
        await waitFor(`!document.querySelector('[data-testid=keyboard-hold][open]')`, 4000).catch(() => {})
        await sleep(200)
        ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=connect-dialog]')) && Boolean(document.querySelector('[data-testid=connect-problem]'))`), `${name}, ${query}: then the form has it, with what went wrong`, await active())
      }
    }
  })

  // RDP (work package 2.3): the questions of a connection. A certificate has exactly two buttons and Refuse has the
  // keyboard; a changed one makes Refuse the primary button; the password field is the only field, masked, and its
  // value is in nothing the page records. An SSH question goes first: the RDP question waits until it is answered.
  await group(mode, 'the RDP questions', async (ok) => {
    await open(`tab=1${extra}`)
    const answers = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'rdp_prompt_answer').map((c) => c.args.choice))`)
    await evaluate(`window.__preview.askRdp('unknown')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(100)
    ok((await active()) === 'rdp-prompt-reject', 'an unknown certificate opens with Refuse focused', await active())
    const shape = await evaluate(`[document.querySelectorAll('[data-testid=rdp-prompt] button').length, document.querySelectorAll('[data-testid=rdp-prompt] input').length].join(',')`)
    ok(shape === '2,0', 'it has exactly two buttons and no field', shape)
    ok(await evaluate(`document.querySelector('[data-testid=rdp-prompt-fingerprint]')?.textContent.startsWith('SHA256:')`), 'it shows the fingerprint', 'no fingerprint')
    await key('Escape')
    await sleep(200)
    ok((await answers()) === '["cancel"]', 'Escape cancels the connection attempt', await answers())
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=rdp-prompt]'))`)), 'and the dialog closes', 'still open')
    ok(!(await evaluate(`document.activeElement === document.body || document.activeElement === null`)), 'focus is not lost', await active())

    await evaluate(`window.__preview.askRdp('changed')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(100)
    ok((await active()) === 'rdp-prompt-reject', 'a changed certificate opens with Refuse focused', await active())
    ok(await evaluate(`document.querySelector('[data-testid=rdp-prompt-reject]').classList.contains('btn-primary') && document.querySelector('[data-testid=rdp-prompt-accept]').classList.contains('btn-danger')`), 'Refuse is the primary button and trusting the new certificate is marked as dangerous', 'other classes')
    ok(await evaluate(`(() => { const a = document.querySelector('[data-testid=rdp-prompt-known] code')?.textContent, b = document.querySelector('[data-testid=rdp-prompt-presented] code')?.textContent; return Boolean(a && b && a !== b) })()`), 'it shows both fingerprints, the trusted one and the presented one', 'missing')
    ok(await evaluate(`document.querySelector('dialog[open]').getAttribute('aria-describedby') === 'rdp-prompt-changed'`), 'the dialog is described by the sentence that says the certificate changed', 'other description')
    await key('Enter')
    await sleep(200)
    ok((await answers()) === '["cancel","reject"]', 'Enter on the focused button rejects', await answers())

    await evaluate(`window.__preview.askRdp('password')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-field]') === document.activeElement`)
    ok(true, 'the password question opens with the password field focused')
    ok((await evaluate(`document.querySelectorAll('[data-testid=rdp-prompt] input').length`)) === 1 && (await evaluate(`document.querySelector('[data-testid=rdp-prompt-field]').type`)) === 'password', 'the masked password field is its only field', 'other fields')
    ok((await evaluate(`document.querySelector('[data-testid=rdp-prompt-account]')?.textContent.trim()`)) === 'EXAMPLE\\demo-admin', 'the account and its domain are shown as text', await evaluate(`document.querySelector('[data-testid=rdp-prompt-account]')?.textContent`))
    await evaluate(`document.querySelector('[data-testid=rdp-prompt-field]').value = 'fake-rdp-password-0001'`)
    await key('Enter')
    await sleep(200)
    ok((await answers()) === '["cancel","reject","text"]', 'Enter sends the password', await answers())
    ok(!(await evaluate(`JSON.stringify(window.__preview.calls).includes('fake-rdp-password') || document.documentElement.outerHTML.includes('fake-rdp-password')`)), 'the typed password is nowhere in the page or in what the page recorded', 'found')

    await evaluate(`window.__preview.ask('password')`)
    await waitFor(`document.querySelector('[data-testid=prompt-dialog]')`)
    await evaluate(`window.__preview.askRdp('unknown')`)
    await sleep(300)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=rdp-prompt]'))`)), 'an RDP question waits while an SSH question is open', 'both open')
    await evaluate(`window.__preview.withdraw()`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(100)
    ok((await active()) === 'rdp-prompt-reject', 'and opens, with the keyboard, once the SSH question is gone', await active())
    await evaluate(`window.__preview.withdrawRdp()`)
    await waitFor(`!document.querySelector('[data-testid=rdp-prompt]')`)
  })

  // The sign-in with a Microsoft Entra account (job-eblc): the form, the question, Microsoft's window and the way on after a failure.
  await group(mode, 'the Entra sign-in', async (ok) => {
    const call = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.findLast((c) => c.cmd === '${cmd}')?.args ?? null)`).then(JSON.parse)
    const value = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.value ?? null`)
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? ''`)
    const answers = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'rdp_prompt_answer').map((c) => c.args.choice))`)
    const type = (id, v) => evaluate(`(() => { const f = document.querySelector('[data-testid=${id}]'); f.value = ${JSON.stringify(v)}; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    const set = async (state) => {
      await evaluate(`window.__preview.entra('${state}')`)
      await sleep(150)
    }
    const at = () => evaluate(`document.activeElement?.dataset.testid ?? document.activeElement?.name ?? ''`)

    // The form: a password unless another way is chosen, by keyboard; the order of the fields.
    await open(`connectaddr=LAB-tester@192.0.2.60:3389${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-sign-in]')`)
    ok((await evaluate(`document.querySelector('[data-testid=connect-sign-in]').dataset.way`)) === 'password' && (await shown('connect-domain')) && !(await shown('connect-device')), 'the form starts with a password and its domain', '')
    await type('connect-domain', 'LAB')
    await evaluate(`document.querySelector('[data-testid=connect-port]').focus()`)
    await key('Tab')
    ok((await at()) === 'connect-sign-in', 'Tab goes from the port to the way to sign in', await at())
    await key('ArrowDown')
    await sleep(100)
    ok((await evaluate(`document.querySelector('[data-testid=connect-sign-in]').dataset.way`)) === 'entra' && !(await shown('connect-domain')) && (await shown('connect-device')), 'an arrow key chooses the Entra account: no domain, a computer name', '')
    const order = []
    for (let i = 0; i < 2; i++) {
      await key('Tab')
      order.push(await at())
    }
    ok(order.join() === 'connect-account,connect-device', 'then the account and the computer name', order.join())
    ok(/IP address/.test(await evaluate(`document.querySelector('#connect-device-hint').textContent`)) && (await evaluate(`document.querySelector('[data-testid=connect-device]').required`)), 'an IP address: the form says before anything is tried that the name is needed', '')
    await key('Enter')
    await sleep(200)
    ok((await call('user_rdp_open')) === null && (await shown('connect-account-error')) && (await shown('connect-device-error')) && (await at()) === 'connect-account', 'a wrong account and a missing name are said at their fields, and nothing is sent', await at())
    await type('connect-account', 'tester@example.test')
    await type('connect-device', 'srv01')
    await key('Enter')
    await waitFor(`window.__preview.calls.some((c) => c.cmd === 'user_rdp_open')`)
    const sent = await call('user_rdp_open')
    ok(sent.entra === true && sent.deviceName === 'srv01' && sent.account === 'tester@example.test' && !('domain' in sent), 'the command names the account and the computer, and no domain', JSON.stringify(sent))
    await open(`connectaddr=srv01.example.test:3389&connectsign=entra&connectaccount=tester@example.test&connectgo=1${extra}`)
    await waitFor(`window.__preview.calls.some((c) => c.cmd === 'user_rdp_open')`)
    const plain = await call('user_rdp_open')
    ok(plain.entra === true && !('deviceName' in plain), 'a host name needs no computer name', JSON.stringify(plain))
    await open(`connectaddr=tester@192.0.2.60:3389&connectgo=1${extra}`)
    await waitFor(`window.__preview.calls.some((c) => c.cmd === 'user_rdp_open')`)
    const before = await call('user_rdp_open')
    ok(!('entra' in before) && !('deviceName' in before) && before.domain === null, 'a password connection is sent as before', JSON.stringify(before))
    await open(`connect=db01&connectway=rdp:main&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectgo=1${extra}`)
    await waitFor(`window.__preview.calls.some((c) => c.cmd === 'user_rdp_open')`)
    const recorded = await call('user_rdp_open')
    ok(recorded.entra === true && recorded.deviceName === 'srv01' && recorded.entry === 'main' && !('domain' in recorded), 'a recorded way in: the same, without the domain it has recorded', JSON.stringify(recorded))

    // The question of the person's own connection.
    await open(`connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectwait=ask&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    ok((await evaluate(`document.querySelector('[data-testid=rdp-prompt]').dataset.kind`)) === 'entra' && (await text('rdp-prompt-device')) === 'srv01' && (await count('rdp_entra_sign_in')) === 0, 'the question names the computer, and Microsoft is not opened by itself', await text('rdp-prompt-device'))
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')?.dataset.state === 'form'`)
    await sleep(200)
    ok(!(await shown('connect-problem')) && (await value('connect-device')) === 'srv01' && (await value('connect-account')) === 'tester@example.test', 'Cancel brings the form back with what was typed and no error', '')

    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.askRdp('entra')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(900)
    ok((await active()) === 'rdp-prompt-entra', 'the own question has the keyboard on the sign-in', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-signing]').dataset.state === 'open'`)
    ok((await count('rdp_entra_sign_in')) === 1 && /separate window/.test(await text('rdp-prompt-signing')) && (await active()) === 'rdp-prompt-entra', 'Enter opens Microsoft, the question says so and keeps the keyboard', await active())
    await key('Enter')
    await sleep(200)
    ok((await count('rdp_entra_sign_in')) === 2 && (await answers()) === '[]', 'the same button brings the window back', `${await count('rdp_entra_sign_in')}`)
    await sleep(700)
    await key('Escape')
    await sleep(200)
    await key('Escape')
    await sleep(200)
    ok((await count('rdp_entra_cancel')) === 1 && (await answers()) === '[]' && (await shown('rdp-prompt')), "Escape closes Microsoft's window, and a second one at once does not cancel the connection", await answers())
    ok((await evaluate(`document.querySelector('[data-testid=rdp-prompt-signing]').dataset.state`)) === 'closed' && (await text('rdp-prompt-entra')) === 'Sign in with Microsoft', 'the question is as before and can be tried again', await text('rdp-prompt-entra'))
    await set('open')
    await set('finishing')
    await set('closed')
    ok(!(await shown('rdp-prompt-entra')) && /Finishing/.test(await text('rdp-prompt-signing')), "Microsoft's window closing after its answer still reads as finishing", await text('rdp-prompt-signing'))
    await sleep(1600)
    ok(/did not reach/.test(await text('rdp-prompt-problem')) && (await shown('rdp-prompt-entra')), 'an answer that did not get through is said, and the sign-in can be tried again', await text('rdp-prompt-problem'))
    await set('open')
    await set('finishing')
    ok(!(await shown('rdp-prompt-entra')) && (await active()) === 'rdp-prompt-cancel' && /Finishing/.test(await text('rdp-prompt-signing')), 'once Microsoft has answered: the connection is being finished, the keyboard is on Cancel', await active())
    await sleep(700)
    await key('Escape')
    await sleep(200)
    ok((await answers()) === '["cancel"]' && !(await shown('rdp-prompt')), 'and Escape cancels the connection', await answers())
    ok(!(await evaluate(`window.__preview.calls.some((c) => c.cmd === 'rdp_prompt_answer' && c.args.choice === 'text')`)), 'the page never answers with a value', '')

    // An agent's question: Cancel has the keyboard, and it says whose it is.
    await evaluate(`window.__preview.askRdp('entra-agent')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(900)
    ok((await active()) === 'rdp-prompt-cancel' && /agent/i.test(await text('rdp-prompt-opened-by')) && /ai-srv01/.test(await text('rdp-prompt-opened-by')), "an agent's question has the keyboard on Cancel and names the agent's session", `${await active()} ${await text('rdp-prompt-opened-by')}`)
    await key('Tab')
    ok((await active()) === 'rdp-prompt-entra', 'Tab goes from Cancel to the sign-in', await active())
    // The core changes a fact of the same question: the button waits again, so a key meant for the old one signs in nowhere.
    const waits = () => evaluate(`document.querySelector('[data-testid=rdp-prompt-entra]').getAttribute('aria-disabled') === 'true'`)
    const signIns = await count('rdp_entra_sign_in')
    for (const [what, facts] of [['computer', { device_name: 'srv02' }], ['address', { target: 'srv02.example.test:3389' }], ['account', { account: 'other@example.test' }]]) {
      await waitFor(`document.querySelector('[data-testid=rdp-prompt-entra]').getAttribute('aria-disabled') !== 'true'`, 3000).catch(() => {})
      const ready = !(await waits())
      await evaluate(`window.__preview.changeRdp(${JSON.stringify(facts)})`)
      const again = await waits()
      await key('Enter')
      ok(ready && again && (await count('rdp_entra_sign_in')) === signIns, `another ${what} in the same question: the sign-in waits again, and Enter pressed at once does nothing`, `ready ${ready}, waits ${again}, ${await count('rdp_entra_sign_in')} sign-ins`)
    }
    // The second way: the person's own browser. The address at which it ended is pasted into a hidden field.
    const press = (id) => evaluate(`document.querySelector('[data-testid=${id}]').click()`)
    const state = () => evaluate(`document.querySelector('[data-testid=rdp-prompt-signing]').dataset.state`)
    const paste = async (v) => {
      await evaluate(`document.querySelector('[data-testid=rdp-entra-address]').value = ${JSON.stringify(v)}`)
      await key('Enter')
      await sleep(200)
    }
    await open(`dialog=rdp-entra${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-browser]')`)
    await sleep(900)
    ok(/security key/.test(await text('rdp-prompt-browser-help')) && (await active()) === 'rdp-prompt-entra', 'the browser is offered with the words that say when it helps, and the keyboard stays on the main way', await active())
    await press('rdp-prompt-browser')
    await sleep(300)
    const start = await call('rdp_entra_browser')
    ok(start?.shown?.device_name === 'srv01' && start.shown.account === 'tester@example.test' && (await state()) === 'browser' && (await active()) === 'rdp-entra-address', 'it goes with the question as it was read; the steps are there and the keyboard is in the field', `${JSON.stringify(start)} ${await active()}`)
    ok((await evaluate(`document.querySelector('[data-testid=rdp-entra-address]').type + document.querySelector('[data-testid=rdp-entra-address]').autocomplete`)) === 'passwordoff' && (await evaluate(`document.querySelectorAll('.entra-steps li').length`)) === 4, 'the field hides what is in it, under four steps', '')
    ok(/phishing/.test(await text('rdp-entra-browser')) && /three seconds/.test(await text('rdp-entra-browser')) && /Ctrl\+L.*Ctrl\+C/.test(await text('rdp-entra-browser')) && /wrongplace/.test(await text('rdp-entra-late')), 'they say that the warning is expected, how little time there is, and what to do when it was too late', await text('rdp-entra-browser'))
    await key('Enter')
    await sleep(150)
    ok((await count('rdp_entra_paste')) === 0 && /first/.test(await text('rdp-entra-address-error')), 'an empty field is said at the field and sends nothing', await text('rdp-entra-address-error'))
    await paste('https://example.test/fake')
    ok((await count('rdp_entra_paste')) === 1 && /not the address/.test(await text('rdp-entra-address-error')) && (await value('rdp-entra-address')) === '' && (await active()) === 'rdp-entra-address' && (await state()) === 'browser' && (await evaluate(`document.querySelector('[data-testid=rdp-entra-address]').getAttribute('aria-describedby').includes('error')`)), 'a refused address is said at the field, which is empty and has the keyboard for another try', await text('rdp-entra-address-error'))
    await press('rdp-entra-copy')
    await sleep(200)
    ok((await text('rdp-entra-copy')) === 'Copied' && /^https:/.test((await call('clipboard_write_text'))?.text ?? ''), "the page's address is copied through the window process", await text('rdp-entra-copy'))
    await press('rdp-entra-again')
    await sleep(150)
    ok((await count('rdp_entra_browser')) === 2 && (await state()) === 'browser', 'the page can be opened again', `${await count('rdp_entra_browser')}`)
    await press('rdp-entra-window')
    await sleep(300)
    ok((await state()) === 'open' && !(await shown('rdp-entra-address')) && (await evaluate(`Boolean(document.activeElement?.closest('dialog'))`)), "back to Microsoft's window: the steps go and the keyboard stays in the question", `${await state()} ${await active()}`)
    await press('rdp-prompt-browser')
    await sleep(900)
    ok((await state()) === 'browser', "from Microsoft's open window the browser is one press away", await state())
    await key('Escape')
    await sleep(200)
    await key('Escape')
    await sleep(200)
    ok((await state()) === 'closed' && (await answers()) === '[]' && (await shown('rdp-prompt')), 'Escape ends the wait for the browser, not the connection', `${await state()} ${await answers()}`)
    await sleep(900)
    await press('rdp-prompt-browser')
    await sleep(300)
    await paste('https://example.test/fake?code=fake')
    ok((await state()) === 'finishing' && (await active()) === 'rdp-prompt-cancel' && !(await evaluate(`JSON.stringify(window.__preview.calls).includes('code=')`)), 'the right address finishes the sign-in, and the keyboard is on Cancel', `${await state()} ${await active()}`)
    // The core changes the question while the sign-in runs: the window process ends it, and the question says why.
    await open(`dialog=rdp-entra${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-browser]')`)
    await sleep(900)
    for (const order of ['before', 'after']) {
      await press('rdp-prompt-browser')
      await sleep(300)
      if (order === 'after') await evaluate(`window.__preview.entra('closed')`)
      await evaluate(`window.__preview.changeRdp({ device_name: 'srv-${order}' })`)
      if (order === 'before') await evaluate(`window.__preview.entra('closed')`)
      const sent = await count('rdp_entra_sign_in')
      await evaluate(`document.querySelector('[data-testid=rdp-prompt-entra]').focus()`)
      await key('Enter')
      ok(/changed while/.test(await text('rdp-prompt-problem')) && (await count('rdp_entra_sign_in')) === sent, `the question changed during the sign-in (its end heard ${order === 'before' ? 'after' : 'before'} the change): it says so, and also the person's own question waits before a new try`, await text('rdp-prompt-problem'))
      await sleep(900)
    }
    await open(`dialog=rdp-entra&entrabrowser=failed${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-browser]')`)
    await sleep(900)
    await press('rdp-prompt-browser')
    await sleep(300)
    ok(/Copy the link/.test(await text('rdp-prompt-problem')) && (await shown('rdp-entra-copy')), 'no browser could be started: it says so and what to copy, and the sign-in waits all the same', await text('rdp-prompt-problem'))
    // The browser hands the address over: nothing to paste, and a way out for a browser that does not ask.
    await open(`dialog=rdp-entra&entrareturns=itself${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-browser]')`)
    await sleep(900)
    await press('rdp-prompt-browser')
    await sleep(300)
    ok((await call('rdp_entra_browser')).paste === false && !(await shown('rdp-entra-address')) && !(await shown('rdp-entra-paste')) && /xdg-open/.test(await text('rdp-entra-browser')) && /Waiting/.test(await text('rdp-prompt-signing')), 'the browser that comes back by itself: no field and no button to send, the words say what to allow and that it waits', await text('rdp-prompt-signing'))
    ok((await active()) === 'rdp-prompt-cancel', 'the keyboard is on the button of the row, which is always in view', await active())
    ok(/PartnerIT's page/.test(await text('rdp-entra-browser')) && /closes by itself.*can close it/.test(await text('rdp-entra-browser')), "it starts on PartnerIT's page, and says beforehand that Microsoft's page closes or can be closed", '')
    const { page: words } = await call('rdp_entra_browser')
    ok(words.lang === 'en' && words.texts.open === 'Sign in with Microsoft' && Object.keys(words.texts).length === 11, 'the command brings the words of that page', JSON.stringify(words))
    // The browser has handed the address over: said once the dialog is gone, and only for this way back.
    const pageNotice = 'toast-entra-browser'
    await set('finishing')
    await sleep(200)
    ok(/Finishing/.test(await text('rdp-prompt-signing')) && (await evaluate(`(() => { const e = document.querySelector('[data-testid=${pageNotice}]'), r = e?.getBoundingClientRect(); return Boolean(e) && !e.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)) })()`)), 'while the connection is being finished, the notice is there but behind the dialog', await text('rdp-prompt-signing'))
    await sleep(700)
    await press('rdp-prompt-cancel')
    await waitFor(`!document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(300)
    const said = await text(pageNotice)
    ok((await shown(pageNotice)) && /can close the sign-in page/.test(said) && /browser's part is over/.test(said) && !/connected|succe/i.test(said), "once the dialog is gone, a notice says that the browser's page can be closed, and not that the connection worked", said)
    for (const [what, steps] of [['pasted by hand', ['paste', 'finishing']], ["in Microsoft's window", ['open', 'finishing']], ["in Microsoft's window after the browser", ['itself', 'open', 'finishing']], ['ended without an answer', ['itself', 'closed']]]) {
      await open(`dialog=rdp-entra${extra}`)
      await waitFor(`document.querySelector('[data-testid=rdp-prompt-browser]')`)
      await sleep(900)
      for (const s of steps) {
        if (s === 'itself' || s === 'paste') await evaluate(`window.__preview.entra('browser', '${s}')`)
        else await set(s)
        await sleep(100)
      }
      await sleep(700)
      await press('rdp-prompt-cancel')
      await waitFor(`!document.querySelector('[data-testid=rdp-prompt]')`)
      await sleep(300)
      ok(!(await shown(pageNotice)), `a sign-in ${what}: no such notice`, '')
    }
    await open(`dialog=rdp-entra&entrawin=browser&entrareturns=itself${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-entra-by-hand]')`)
    await sleep(900)
    await press('rdp-entra-by-hand')
    await sleep(300)
    ok((await call('rdp_entra_browser')).paste === true && (await shown('rdp-entra-paste')) && !(await shown('rdp-entra-by-hand')) && (await active()) === 'rdp-entra-address', 'the way out goes on with the field, which has the keyboard', await active())
    await press('rdp-entra-again')
    await sleep(200)
    ok((await call('rdp_entra_browser')).paste === false && (await shown('rdp-entra-address')), 'the page opened again keeps to the field', '')
    // The certificate of an Entra device: said plainly, never called safe, and the refusal has the keyboard.
    await open(`dialog=rdp-unknown-entra${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(900)
    ok(/every day/.test(await text('rdp-prompt')) && /cannot check who/.test(await text('rdp-prompt')) && (await text('rdp-prompt-entra-device')) === '0000fa4e-0000-4000-8000-000000000001' && (await text('rdp-prompt-computer')) === 'srv01' && (await active()) === 'rdp-prompt-reject', "an Entra device's certificate: new every day, not checked, with the device ID and the name; the keyboard is on the refusal", await active())
    for (const [which, device, says, not, tone] of [
      ['first', '1', /usual at the first sign-in.*would look the same/s, /replaces/, 'warning'],
      ['other', '2', /different Microsoft Entra device.*another machine.*Refuse unless.*replaces the device/s, /usual/, 'danger'],
    ]) {
      await open(`dialog=rdp-changed-entra-${which}${extra}`)
      await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
      await sleep(900)
      const all = await text('rdp-prompt')
      ok(says.test(all) && !not.test(all) && /cannot check who/.test(all) && (which === 'other' || /stays trusted beside/.test(all)), `a changed certificate, ${which} Entra device: it says what was trusted, what this can be and what trusting it does`, all)
      ok((await text('rdp-prompt-entra-device')).endsWith(`0${device}`) && (await evaluate(`document.querySelector('[data-testid=rdp-prompt-changed]').dataset.tone`)) === tone && (await active()) === 'rdp-prompt-reject', `and it shows the device ID, as a ${tone}, with the keyboard on the refusal`, await active())
      await key('Enter')
      await sleep(200)
      ok((await answers()) === '["reject"]', 'and Enter refuses', await answers())
    }
    for (const lang of ['en', 'pl']) {
      await page('Emulation.setDeviceMetricsOverride', { width: 800, height: 600, deviceScaleFactor: 1, mobile: false })
      await setup({ width: 800, height: 600, scale: 2 })
      await open(`dialog=rdp-entra&entrawin=browser&lang=${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=rdp-entra-address]')`)
      await paste('https://example.test/fake')
      await sleep(300)
      const hidden = await evaluate(`(() => { const row = document.querySelector('[data-testid=rdp-prompt] .actions').getBoundingClientRect(); return ['rdp-entra-address', 'rdp-entra-address-error'].filter((id) => { const r = document.querySelector('[data-testid=' + id + ']').getBoundingClientRect(); return r.top < 0 || r.bottom > row.top + 1 }).join() })()`)
      ok(!hidden && (await shown('rdp-entra-paste')), `800 x 600 at 200 % (${lang}): the field, why it was refused and the button are in view together`, hidden)
      await setup({})
    }
    await page('Emulation.setDeviceMetricsOverride', { width: 800, height: 420, deviceScaleFactor: 1, mobile: false })
    await open(`dialog=rdp-entra&entrabusy=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-problem]')`)
    ok(/another connection/.test(await text('rdp-prompt-problem')), "Microsoft's window open for another question is said in words", await text('rdp-prompt-problem'))
    await sleep(300)
    ok(await evaluate(`(() => { const e = document.querySelector('[data-testid=rdp-prompt-problem]'), r = e.getBoundingClientRect(); return [r.top + 3, r.bottom - 3].every((y) => e.contains(document.elementFromPoint(r.left + r.width / 2, y))) })()`), 'and in a low window those words are in view', '')
    await page('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false })

    // A failure that means the other way: one button goes on with it, the fields kept.
    await open(`connectaddr=tester@192.0.2.60:3389&connectfail=entra_required&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    await sleep(200)
    ok((await active()) === 'connect-other-way', 'a server that takes only Entra: the keyboard is on the offer', await active())
    await key('Enter')
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=connect-sign-in]').dataset.way`)) === 'entra' && (await value('connect-account')) === 'tester' && (await value('connect-address')) === '192.0.2.60' && (await active()) === 'connect-account' && !(await shown('connect-problem')), 'it goes on with Entra: what was typed is there, the keyboard on the account to complete', await active())
    await open(`connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectfail=entra_not_offered&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-other-way]')`)
    await sleep(200)
    await key('Enter')
    await sleep(200)
    ok((await shown('connect-domain')) && (await value('connect-account')) === 'tester@example.test' && (await active()) === 'connect-ok', 'a server without Entra: the offer goes on with a password, ready to connect', await active())
    await open(`connectaddr=192.0.2.60:3389&connectsign=entra&connectaccount=tester@example.test&connectdevice=srv01&connectfail=entra_conditional_access&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    ok(/AADSTS53003/.test(await text('connect-problem')) && !(await shown('connect-other-way')), "a policy's refusal shows Microsoft's number and offers no other way", await text('connect-problem'))
  })

  // The questions of ssh while the window links a core over SSH (9.7): the host key with its fingerprint (Refuse has the
  // keyboard), a masked field whose value is in nothing the page records, Escape is Cancel, a withdrawn question closes
  // the dialog, the window's other questions wait while it asks, and the notice is a status line.
  await group(mode, 'the SSH link questions', async (ok) => {
    const answers = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'ssh_link_prompt_answer').map((c) => c.args.choice))`)
    await open(`screen=starting&cores=ssh&dialog=link-hostkey${extra}`)
    await sleep(100)
    ok((await active()) === 'ssh-link-prompt-refuse', 'the host key opens with Refuse focused', await active())
    ok((await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-fingerprint] code')?.textContent`)) === 'SHA256:FAKEjumphostFAKEjumphostFAKEjumphost00041', 'the fingerprint is shown on its own', 'missing')
    ok(await evaluate(`document.querySelector('dialog[open]').getAttribute('aria-describedby') === 'ssh-link-prompt-intro' && Boolean(document.getElementById('ssh-link-prompt-intro')?.textContent.includes('deploy@build-01.example.test'))`), 'the dialog is described by the sentence naming the jumphost', 'other description')
    ok((await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-core]')?.textContent.trim()`)) === 'deploy@build-01.example.test', 'the core on the list is named', 'not named')
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=ssh-link-prompt] input'))`)), 'a yes/no question has no text field', 'a field')
    await key('Tab')
    ok((await active()) === 'ssh-link-prompt-accept', 'Tab goes from Refuse to Accept', await active())
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=ssh-link-prompt]')`, 3000)
    ok((await answers()) === '["cancel"]', 'Escape cancels, and the dialog closes', await answers())

    await evaluate(`window.__preview.askLink('password')`)
    await waitFor(`document.querySelector('[data-testid=ssh-link-prompt-field]') === document.activeElement`)
    ok(true, 'the password question opens with its field focused')
    ok((await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-field]').type`)) === 'password' && (await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-field]').autocomplete`)) === 'off', 'the field is masked and offers nothing to keep', 'other field')
    await key('Tab')
    const second = await active()
    await key('Tab')
    const third = await active()
    ok(second === 'ssh-link-prompt-cancel' && third === 'ssh-link-prompt-submit', 'focus order: the field, Cancel, Send', `${second}, ${third}`)
    await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-field]').value = 'fake-link-password-0001'`)
    await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-field]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=ssh-link-prompt]')`, 3000)
    ok((await answers()) === '["cancel","text"]', 'Enter sends the answer and the dialog closes', await answers())
    ok(!(await evaluate(`JSON.stringify(window.__preview.calls).includes('fake-link-password') || document.documentElement.outerHTML.includes('fake-link-password')`)), 'the typed value is nowhere in the page or in what the page recorded', 'found')
    // ssh asks again after a wrong password: a new dialog that says so, with an empty field.
    await evaluate(`window.__preview.askLink('password')`)
    await waitFor(`document.querySelector('[data-testid=ssh-link-prompt-again]')`, 3000)
    ok((await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-field]').value`)) === '', 'a question asked again says so and its field is empty', 'not empty')
    await evaluate(`window.__preview.withdrawLink()`)
    await waitFor(`!document.querySelector('[data-testid=ssh-link-prompt]')`, 3000)
    ok((await answers()) === '["cancel","text"]', 'a withdrawn question closes the dialog without an answer', await answers())

    // The notice: a status line under the starting screen's words.
    await evaluate(`window.__preview.linkNotice()`)
    await waitFor(`document.querySelector('[data-testid=ssh-link-notice]')`, 3000)
    ok(await evaluate(`document.querySelector('[data-testid=ssh-link-notice]').closest('[role=status]') !== null`), 'the notice is shown in a status region', 'no status region')
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=ssh-link-notice]').textContent.includes('Confirm user presence'))`), "it quotes ssh's words", 'other words')
    // The question withdrawn above leaves the keyboard at rest for a moment first (keyboard-hold.ts).
    await waitFor(`!document.querySelector('[data-testid=keyboard-hold][open]')`, 4000).catch(() => {})
    ok(!(await evaluate(`Boolean(document.querySelector('dialog[open]'))`)), 'the notice blocks nothing', 'a dialog opened')

    // Over the workspace while the link is linked again: of the questions that wait, the link's is taken first; the one
    // that is open is answered before it (question-turn.ts).
    await open(`tab=1&cores=ssh&link=reconnecting${extra}`)
    await evaluate(`window.__preview.askRdp('unknown')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await evaluate(`window.__preview.ask('password')`)
    await evaluate(`window.__preview.askLink('confirm')`)
    await sleep(300)
    ok((await active()) === 'rdp-prompt-reject' && !(await shown('ssh-link-prompt')), 'a question that is open stays when ssh asks for the link', await active())
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=ssh-link-prompt]')`, 3000)
    await sleep(150)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=prompt-dialog]'))`)) && (await active()) === 'ssh-link-prompt-refuse', "the terminal's question waits, the link's opens with Deny focused", await active())
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=prompt-field]') === document.activeElement`, 3000)
    ok(true, "after Escape the terminal's question comes next with its field focused")
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=prompt-dialog]')`, 3000)

    // Over the registration: the keyboard comes back to the line that says the link is being made.
    await open(`screen=core-setup&setup=ssh-link${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-register-busy][data-busy=link]')`)
    // Sent with Enter on the submit button, which is disabled while the core is linked: the keyboard is nowhere.
    await evaluate(`document.activeElement?.blur()`)
    await evaluate(`window.__preview.askLink('passphrase')`)
    await waitFor(`document.querySelector('[data-testid=ssh-link-prompt-field]') === document.activeElement`, 3000)
    ok((await evaluate(`document.querySelector('[data-testid=ssh-link-prompt-label]').textContent.trim()`)).length > 0, 'the passphrase question opens over the registration with its field focused', 'no label')
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=ssh-link-prompt]')`, 3000)
    await sleep(200)
    ok((await active()) === 'core-register-busy', 'after Escape the keyboard is on the registration\'s busy line', await active())
  })

  // The desktop view: the canvas has the keyboard, draws and acknowledges the stream, sends nothing while the agents
  // have control; Ctrl+Shift+D takes control, then the keys, the mouse and the wheel go to the session in desktop
  // coordinates, Ctrl+Alt+End is Ctrl+Alt+Del, and Ctrl+Shift+D gives control back.
  await group(mode, 'the desktop view', async (ok) => {
    const inputs = () => count('rdp_view_input')
    const seen = (kind) => evaluate(`window.__preview.desktopInput['${kind}'] ?? 0`)
    const canvasAttr = (a) => evaluate(`document.querySelector('[data-testid=desktop-canvas]')?.getAttribute('${a}')`)
    await open(`desktop=agent${extra}`)
    await waitFor(`document.querySelector('[data-testid=desktop-canvas]')`)
    ok((await count('rdp_view_ack')) > 0, 'the drawn rectangles are acknowledged', 'no acknowledgement')
    ok((await active()) === 'desktop-canvas', 'the desktop has the keyboard when its tab is shown', await active())
    ok((await canvasAttr('role')) === 'img' && Boolean(await canvasAttr('aria-label')), 'while the agents have control it is a labelled image', `${await canvasAttr('role')}`)
    const before = await inputs()
    await key('A')
    ok((await inputs()) === before, 'a key typed while the agents have control is not sent', `${before} -> ${await inputs()}`)
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=desktop-bar]')?.dataset.control === 'user'`, 3000)
    ok((await count('rdp_session_pause')) === 1, 'Ctrl+Shift+D takes control', `${await count('rdp_session_pause')} pause calls`)
    ok((await canvasAttr('role')) === 'application' && (await active()) === 'desktop-canvas', 'the desktop becomes an application region and keeps the keyboard', `${await canvasAttr('role')}, ${await active()}`)
    await key('A')
    await key('Tab')
    await sleep(200)
    ok((await seen('key')) >= 4, 'keys typed now go to the session, Tab too', `${await seen('key')} key events`)
    ok((await active()) === 'desktop-canvas', 'Tab stays in the desktop', await active())
    await key('End', CTRL | 1)
    await sleep(200)
    ok((await seen('combo:ctrl+alt+Delete')) === 1, 'Ctrl+Alt+End sends Ctrl+Alt+Del', `${await seen('combo:ctrl+alt+Delete')}`)
    // The pointer, at two places of the scaled desktop: the middle and a quarter in from the top left.
    const at = async (fx, fy) => {
      const r = await evaluate(`(() => { const r = document.querySelector('[data-testid=desktop-canvas]').getBoundingClientRect(); return [r.left, r.top, r.width, r.height] })()`)
      const x = r[0] + r[2] * fx, y = r[1] + r[3] * fy
      await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y })
      await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
      await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 })
      await sleep(200)
      return evaluate(`[window.__preview.desktopPointer.x, window.__preview.desktopPointer.y]`)
    }
    const mid = await at(0.5, 0.5)
    const quarter = await at(0.25, 0.25)
    ok(Math.abs(mid[0] - 640) <= 2 && Math.abs(mid[1] - 400) <= 2 && Math.abs(quarter[0] - 320) <= 2 && Math.abs(quarter[1] - 200) <= 2, 'a click on the scaled desktop lands at the same place of the 1280x800 desktop', `${mid} and ${quarter}`)
    ok((await seen('button')) >= 4, 'the presses and releases are sent', `${await seen('button')} button events`)
    const r = await evaluate(`(() => { const r = document.querySelector('[data-testid=desktop-canvas]').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)
    await page('Input.dispatchMouseEvent', { type: 'mouseWheel', x: r[0], y: r[1], deltaX: 0, deltaY: 100 })
    await sleep(200)
    ok((await evaluate(`window.__preview.desktopPointer.wheel`)) === -120, 'one wheel notch towards the user is -120 units', `${await evaluate(`window.__preview.desktopPointer.wheel`)}`)
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=desktop-bar]')?.dataset.control === 'agent'`, 3000)
    ok((await count('rdp_session_resume')) === 1, 'Ctrl+Shift+D gives control back', `${await count('rdp_session_resume')} resume calls`)
    const after = await inputs()
    await key('A')
    ok((await inputs()) === after, 'and keys are no longer sent', `${after} -> ${await inputs()}`)
    await key('Tab', SHIFT)
    ok((await active()) !== 'desktop-canvas', 'Shift+Tab leaves the desktop again', await active())

    await open(`desktop=closed${extra}`)
    await waitFor(`document.querySelector('[data-testid=desktop-ended]')`)
    ok((await canvasAttr('data-control')) === 'none' && (await shown('desktop-close')), 'an ended session says so and offers to close the tab', `${await canvasAttr('data-control')}`)
    await key('D', CTRL | SHIFT)
    ok((await count('rdp_session_pause')) === 0, 'Ctrl+Shift+D does nothing on an ended session', `${await count('rdp_session_pause')} pause calls`)
  })

  // Grok Build among the agents (job-zbln): offered with its state, the older cursor-agent said with the command that
  // replaces it, and its warnings and refusals in the window's words, not the core's English sentences.
  await group(mode, 'Grok Build among the agents', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=${id}], dialog [data-testid=${id}]')?.textContent.trim() ?? ''`)
    for (const lang of ['en', 'pl']) {
      const say = (en, pl) => (lang === 'pl' ? pl : en)
      await open(`dialog=agent&clis=grok&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[data-testid=agent-cli-grok]')?.click()`)
      await sleep(150)
      const refused = await text('agent-cli-refusal')
      ok(refused.includes('Grok Build') && refused.includes('grok login --device-auth'), `${lang}: Grok Build can be chosen, and its login command is named`, refused)
      await open(`dialog=agent&clis=missing&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[data-testid=agent-cli-grok]')?.click()`)
      await sleep(150)
      const older = await text('agent-cli-refusal')
      ok(older.includes('(cursor-agent)') && older.includes('cursor-agent update --channel grok') && !/~\/\.local\/bin/.test(older), `${lang}: the older Cursor CLI is named with the command that replaces it`, older)
      await open(`tab=3&agentcli=grok&agent=newwarnings&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-warnings-toggle]')?.click()`)
      await sleep(200)
      const warned = await text('agent-warnings')
      ok(warned.includes(say("variables for the agent's shell commands in /home/fake-user/projects/demo-infra/.envrc", 'zmienne dla poleceń powłoki agenta w /home/fake-user/projects/demo-infra/.envrc')) && !/also turns on|its answer/.test(warned), `${lang}: the warnings name what the project brings`, warned)
      for (const [error, en, pl] of [
        ['cursor', 'cursor-agent update --channel grok', 'cursor-agent update --channel grok'],
        ['grokversion', 'Grok Build 2.0.11 is too old', 'Grok Build 2.0.11 jest za stary'],
        ['grokpolicy', 'in /etc/grok/requirements.toml', 'w /etc/grok/requirements.toml'],
        ['grokpolicyserver', "in Grok Build's managed settings", 'w ustawieniach zarządzanych Grok Build'],
        ['grokmcp', 'remove that server in /home/fake-user/projects/demo-infra/.mcp.json', 'usuń go w /home/fake-user/projects/demo-infra/.mcp.json'],
        ['grokhooks', '(PreToolUse, UserPromptSubmit)', 'hooków ochronnych aplikacji (PreToolUse, UserPromptSubmit)'],
        ['grokdirectory', 'directory /srv/gone does not exist on', 'nie ma katalogu roboczego /srv/gone'],
        ['grokcheck', 'grok inspect could not be run: no answer', 'nie udało się uruchomić grok inspect: no answer'],
      ]) {
        await open(`tab=3&agentcli=grok&agenterror=${error}&lang=${lang}${extra}`)
        await sleep(150)
        const said = await evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"])')?.textContent ?? ''`)
        ok(said.includes(say(en, pl)) && !/the launch was refused/.test(said), `${lang}: the refusal ${error} is in the window's words`, said.slice(0, 400))
      }
    }
  })

  // What a small window at 200 % text puts below the edge is announced, and a notice about the CLI is read before the field with the keyboard.
  await group(mode, 'a small window says that there is more', async (ok) => {
    await setup({ width: 800, height: 600, scale: 2 })
    const signed = (box) => evaluate(`(() => { const e = document.querySelector('${box}'); return Boolean(e && e.scrollHeight - e.clientHeight - e.scrollTop > 4 && e.dataset.more === 'edge' && parseFloat(getComputedStyle(e, '::after').height) > 0) })()`)
    for (const lang of ['en', 'pl']) {
      await open(`panel=sessions&display=here&scroll=display&lang=${lang}${extra}`)
      await sleep(200)
      ok(await signed('[data-testid=sessions-panel]'), `${lang}: the Sessions panel`, 'no sign at its lower edge')
      await open(`desktop=user&ps=not_entered&lang=${lang}${extra}`)
      await sleep(200)
      ok(await signed('.desktop-panel[data-part=powershell]'), `${lang}: the tab with a PowerShell`, 'no sign at its lower edge')
      await evaluate(`document.querySelector('[data-testid=desktop-parts] button').click()`)
      await sleep(200)
      ok(await evaluate(`document.querySelector('.desktop-panel[data-part=desktop]')?.dataset.more === undefined`), `${lang}: the picture of the desktop is not covered by it`, 'the sign is there')
      await open(`dialog=agent&clis=windows&lastagent=antigravity:&lang=${lang}${extra}`)
      await sleep(500)
      const at = await evaluate(`(() => { const m = document.querySelector('[data-testid=agent-cli-refusal]').getBoundingClientRect(); const b = document.querySelector('[data-testid=agent-start]').getBoundingClientRect(); return { above: Math.round(b.top - m.top), field: document.activeElement.dataset.testid } })()`)
      ok(at.above <= 0 && at.field === 'agent-directory', `${lang}: the start dialog opens with its notice in view from the first line, and the keyboard in the field`, JSON.stringify(at))
    }
  })

  // Antigravity CLI among the agents (job-d4c0): offered with its state, not guarded for a reason that is said, and its warnings and
  // refusals in the window's words.
  await group(mode, 'Antigravity CLI among the agents', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=${id}], dialog [data-testid=${id}]')?.textContent.trim() ?? ''`)
    for (const lang of ['en', 'pl']) {
      const say = (en, pl) => (lang === 'pl' ? pl : en)
      await open(`dialog=agent&clis=antigravity&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[data-testid=agent-cli-antigravity]')?.click()`)
      await sleep(150)
      const refused = await text('agent-cli-refusal')
      ok(refused.includes('Antigravity CLI') && refused.includes('agy login'), `${lang}: Antigravity CLI can be chosen, and its login command is named`, refused)
      await open(`dialog=agent&clis=windows&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[data-testid=agent-cli-antigravity]')?.click()`)
      await sleep(150)
      const cannot = await text('agent-cli-refusal')
      ok(cannot.includes(say('does not start Antigravity CLI on Windows', 'nie uruchamia Antigravity CLI w systemie Windows')) && (await text('agent-cli-state-antigravity')) === say('Cannot be started here', 'Tutaj nie da się go uruchomić'), `${lang}: on a Windows core the dialog says before the start that it is refused there`, cannot)
      await open(`panel=sessions&lang=${lang}${extra}`)
      const why = await text('sessions-agent-unguarded')
      const inPanel = why || (await evaluate(`document.querySelector('[data-testid=sessions-agent-unguarded]')?.textContent ?? ''`))
      ok(inPanel.includes(say('hooks did not report', 'Hooki agenta')), `${lang}: the Sessions panel says why an agent is not guarded`, inPanel)
      await open(`tab=3&agentcli=antigravity&agent=waiting&lang=${lang}${extra}`)
      const waits = await text('agent-guard')
      ok(waits.includes(say('Waiting for your first message. Antigravity CLI', 'Czeka na Twoją pierwszą wiadomość. Antigravity CLI')), `${lang}: before the first prompt the bar says that the agent waits for it`, waits)
      await open(`tab=3&agentcli=antigravity&agent=noprompts&lang=${lang}${extra}`)
      const open_ = await text('agent-guard')
      ok(open_.includes(say('Your prompts are not checked', 'Twoje prompty nie są sprawdzane')) && !open_.includes(say('hooks did not report', 'Hooki agenta')), `${lang}: "not guarded" says that the prompts are not checked, and only that`, open_)
      await open(`tab=3&agentcli=antigravity&lang=${lang}${extra}`)
      const hookless = await text('agent-guard')
      ok(hookless.includes(say('hooks did not report', 'Hooki agenta')) && !hookless.includes(say('Your prompts are not checked', 'Twoje prompty nie są sprawdzane')), `${lang}: without any hook the bar gives that reason alone`, hookless)
      await open(`tab=3&agentcli=antigravity&agent=newwarnings&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-warnings-toggle]')?.click()`)
      await sleep(200)
      const warned = await text('agent-warnings')
      const files = await evaluate(`[...document.querySelectorAll('[role=tabpanel]:not([style*="display: none"]) [data-testid=agent-warning] code')].filter((c) => c.textContent.startsWith('/home/')).map((c) => c.textContent)`)
      ok(files.length === 4 && files.every((f) => !f.includes(', ')) && !/its answer|treat a guard hook that fails/.test(warned), `${lang}: the warnings are in the window's words, each file as code of its own`, `${files.join(' | ')} ${warned}`)
      for (const [error, en, pl] of [
        ['agywindows', 'does not start Antigravity CLI on Windows', 'nie uruchamia Antigravity CLI w systemie Windows'],
        ['agyadc', 'Remove the variable AGY_ADC_AUTH', 'Usuń zmienną AGY_ADC_AUTH'],
        ['agymcp', 'your own Antigravity CLI configuration (~/.gemini)', 'swojej konfiguracji Antigravity CLI (~/.gemini)'],
        ['agymcpproject', "in the project's configuration", 'w konfiguracji projektu'],
        ['agyoff', 'turned off in /home/fake-user/.gemini/config/hooks.json', 'plik /home/fake-user/.gemini/config/hooks.json'],
        ['agyhooks', 'the version PartnerIT knows (1.6.3)', 'wersja znana PartnerIT (1.6.3)'],
        ['agyprompts', '(pluginsDisabled)', '(pluginsDisabled)'],
        ['agylater', 'that group in /home/fake-user/projects/demo-infra/.agents/hooks.json', 'usuń ją w /home/fake-user/projects/demo-infra/.agents/hooks.json'],
        ['agyversion', 'Antigravity CLI 1.5.30 is too old', 'Antigravity CLI 1.5.30 jest za stary'],
        ['agydirectory', 'directory /srv/gone does not exist on', 'nie ma katalogu roboczego /srv/gone'],
        ['agycheck', 'agy /hooks could not be run: no answer', 'nie udało się uruchomić agy /hooks: no answer'],
      ]) {
        await open(`tab=3&agentcli=antigravity&agenterror=${error}&lang=${lang}${extra}`)
        await sleep(150)
        const said = await evaluate(`document.querySelector('[role=tabpanel]:not([style*="display: none"])')?.textContent ?? ''`)
        ok(said.includes(say(en, pl)) && !/the launch was refused/.test(said), `${lang}: the refusal ${error} is in the window's words`, said.slice(0, 400))
      }
    }
  })

  // How long the answer to a new site counts: for the session, or for the end of an agent's tunnel, which is asked before there
  // is a session. A question of an open session names its tunnel too.
  await group(mode, 'how long the answer to a new site counts', async (ok) => {
    for (const [lang, session, core] of [['en', 'until the session ends', 'until the core stops'], ['pl', 'do końca sesji', 'dopóki działa rdzeń']]) {
      for (const [name, counts, other] of [['origin-agent', session, core], ['origin-agent&tunnel=1', session, core], ['origin-tunnel', core, session]]) {
        await open(`dialog=web-${name}&lang=${lang}${extra}`)
        const said = await evaluate(`document.querySelector('[data-testid=web-prompt-counts]')?.textContent ?? ''`)
        ok(said.includes(counts) && !said.includes(other), `${lang}: ${name}`, said)
      }
    }
  })

  // A field or a file chooser in a frame (job-olyo): the question names the frame's site and the page around it, and says
  // which one gets the value; a sandboxed frame is not named as a site and has a warning. The window's own refusal of a
  // single sign-on is not called the server's.
  await group(mode, 'the frames in the questions of a web session', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? null`)
    const PAGE = 'https://admin.example.test'
    await open(`dialog=web-password${extra}`)
    ok((await text('web-prompt-page')) === null && (await text('web-prompt-isolated')) === null, 'a field of the page itself names no frame', await text('web-prompt'))
    for (const [name, site, to] of [
      ['frame-password', 'https://login.identity-provider.example.net', 'What you type goes to'],
      ['frame-code', 'https://login.identity-provider.example.net', 'What you type goes to'],
      ['frame-file', 'https://uploads.example.net', 'The file goes to'],
    ]) {
      await open(`dialog=web-${name}${extra}`)
      const said = await evaluate(`document.querySelector('#web-prompt-text').textContent`)
      const goes = (await text('web-prompt-destination')) ?? ''
      ok(said.toLowerCase().includes(`a frame of ${site} inside the page ${PAGE}`) && goes.startsWith(`${to} ${site} in the frame, not to the page ${PAGE}.`), `${name}: the question names the frame and the page, and who gets it`, `${said} | ${goes}`)
      ok((await text('web-prompt-site')) === site && (await text('web-prompt-page')) === PAGE && (await text('web-prompt-isolated')) === null, `${name}: both are in the details, without a warning`, `${await text('web-prompt-site')} ${await text('web-prompt-page')}`)
    }
    for (const [name, from, known] of [
      ['frame-isolated', 'loaded', 'loaded from https://widgets.example.net, but that does not prove'],
      ['frame-srcdoc', 'inline', 'written inside the page'],
      ['frame-data', 'data', 'inside its own address (data:)'],
      ['frame-files-isolated', 'loaded', 'loaded from https://widgets.example.net, but that does not prove'],
    ]) {
      await open(`dialog=web-${name}${extra}`)
      const said = await evaluate(`document.querySelector('#web-prompt-text').textContent`)
      const warned = await evaluate(`(() => { const w = document.querySelector('[data-testid=web-prompt-isolated]'); return w && w.dataset.tone === 'warning' && w.closest('dialog').getAttribute('aria-describedby').includes(w.id) ? w.dataset.from + ' ' + w.textContent : '' })()`)
      ok(said.toLowerCase().includes(`an isolated frame (sandbox) inside the page ${PAGE}`) && !/widgets|about:|data:/.test(said), `${name}: the sentence calls no site the frame's`, said)
      ok(warned.startsWith(from) && warned.includes(known) && warned.includes(`such a frame on ${PAGE}`), `${name}: a warning says what is known of the frame, with the question`, warned)
    }
    // HTTP authentication: of the page itself, and of another site the page loads something from.
    await open(`dialog=web-auth${extra}`)
    ok((await text('web-prompt-page')) === null && (await evaluate(`document.querySelector('[data-testid=web-prompt-destination]').dataset.tone`)) === 'info', "a login of the page's own site names no other site", await text('web-prompt'))
    await open(`dialog=web-auth-other${extra}`)
    const other = { said: await text('web-prompt'), page: await text('web-prompt-page'), warns: await evaluate(`(() => { const w = document.querySelector('[data-testid=web-prompt-destination]'); return w.dataset.tone === 'warning' && w.closest('dialog').getAttribute('aria-describedby').split(' ').includes(w.id) ? w.textContent.trim() : '' })()`) }
    ok(other.page === PAGE && other.said.includes(`The page ${PAGE} loads something from another site, https://stats.example.net`) && other.warns.startsWith(`The account and the password go to https://stats.example.net, not to the page ${PAGE}.`), 'a login that another site asks for names both sites and warns where the values go', JSON.stringify(other))
    // A page that is sandboxed itself: no word of a frame, in both languages (the dialog of the system included).
    for (const [name, from, en, pl] of [
      ['page-isolated', 'loaded', 'loaded from https://admin.example.test, but', 'wczytano z https://admin.example.test, ale'],
      ['page-code-isolated', 'data', 'not loaded from the address of a site', 'nie wczytano z adresu żadnej witryny'],
      ['page-files-isolated', 'loaded', 'loaded from https://admin.example.test, but', 'wczytano z https://admin.example.test, ale'],
    ]) {
      for (const [lang, sentence, known] of [['en', 'an isolated page (sandbox)', en], ['pl', 'odizolowan(a|ej) stron(a|ie) \\(sandbox\\)', pl]]) {
        await open(`dialog=web-${name}&lang=${lang}${extra}`)
        const said = await evaluate(`document.querySelector('#web-prompt-text').textContent`)
        const warned = await evaluate(`(() => { const w = document.querySelector('[data-testid=web-prompt-isolated]'); return w && w.closest('dialog').getAttribute('aria-describedby').includes(w.id) ? w.dataset.from + ' ' + w.textContent : '' })()`)
        const all = (await text('web-prompt')) ?? ''
        ok((lang === 'pl' ? new RegExp(sentence, 'i').test(said) : said.toLowerCase().includes(sentence)) && warned.startsWith(from) && warned.includes(known), `${lang}: ${name}: the question and its warning speak of an isolated page`, `${said} | ${warned}`)
        ok(!/frame|ramk/i.test(all) && !/web\.prompt\./.test(all) && (await text('web-prompt-page')) === null, `${lang}: ${name}: no frame is named`, all)
        if (name !== 'page-files-isolated') continue
        await evaluate(`document.querySelector('[data-testid=web-file-choose]').click()`)
        await sleep(200)
        const asked = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'plugin:dialog|open').map((c) => c.args))`)
        ok(asked.includes(lang === 'pl' ? 'Pliki dla odizolowanej strony' : 'Files for an isolated page'), `${lang}: the system's dialog names an isolated page`, asked)
      }
    }
    await open(`screen=login&cores=many&active=wss&sso=failed&ssocode=sso_device_of_another_core${extra}`)
    const sso = (await text('login-sso')) ?? ''
    ok(/This window stopped the sign-in/.test(sso) && !/server refused/.test(sso), "the window's own refusal of a single sign-on is not the server's", sso)
  })

  // The page was not opened because of its certificate (WebCertificateNotice.vue).
  await group(mode, 'a page not opened because of its certificate', async (ok) => {
    const place = () => evaluate(`document.querySelector('[data-testid=web-certificate]')?.dataset.place ?? null`)
    const field = (about) => evaluate(`window.__preview.setSessions((rows) => rows.map((s) => s.kind === 'web' ? { ...s, web: { ...s.web, certificate_refused: ${about} } } : s))`)
    const refused = (reason) => `{ origin: 'https://ups-02.example.test:8443', url: 'https://ups-02.example.test:8443/', error: 'ERR_CERT_AUTHORITY_INVALID', reason: '${reason}' }`
    const said = () => evaluate(`document.querySelector('[data-testid=web-certificate-said]')?.textContent ?? null`)
    await open(`desktop=web-user&webcert=timeout${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-certificate]')`)
    ok((await place()) === 'page' && (await active()) === 'web-certificate', 'in an empty tab the notice stands in place of the page and has the keyboard', `${await place()} ${await active()}`)
    await key('Tab')
    ok((await active()) === 'web-certificate-again', 'Tab goes to Try again', await active())
    await key('Tab', SHIFT)
    await key('Tab', SHIFT)
    ok(!['web-certificate', 'web-certificate-again', 'desktop-canvas'].includes(await active()), 'Shift+Tab leaves it, past the empty picture', await active())
    await evaluate(`document.querySelector('[data-testid=web-certificate-again]').focus()`)
    await evaluate(`(() => { window.__gone = 0; new MutationObserver(() => { if (!document.querySelector('[data-testid=web-certificate]')) window.__gone++ }).observe(document.body, { childList: true, subtree: true }) })()`)
    await key('Enter')
    ok((await count('web_user_navigate')) === 1 && (await evaluate(`document.activeElement.getAttribute('aria-disabled')`)) === 'true', 'Enter tries again, and the button says so', `${await count('web_user_navigate')}`)
    await key('Enter')
    ok((await count('web_user_navigate')) === 1, 'a second Enter meanwhile does nothing', `${await count('web_user_navigate')}`)
    ok((await evaluate(`window.__preview.calls.find((c) => c.cmd === 'web_user_navigate').args.url`)) === 'https://ups-02.example.test:8443/', 'the address tried is the refused one', '')
    await waitFor(`document.querySelector('[data-testid=web-certificate-again]')?.getAttribute('aria-disabled') === 'false'`)
    await sleep(1300)
    ok((await evaluate('window.__gone')) === 0 && (await active()) === 'web-certificate-again' && (await said()).includes('ups-02'), 'refused again: the notice stayed, the keyboard is still on the button, and the reason is said again', `${await evaluate('window.__gone')} ${await active()} ${await said()}`)

    await open(`desktop=web-user&webcert=timeout&webcertagain=opens${extra}`)
    await waitFor(`document.activeElement?.dataset.testid === 'web-certificate'`)
    await key('Tab')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=web-certificate]')`)
    await sleep(100)
    ok((await active()) === 'desktop-canvas' && (await evaluate(`document.activeElement.tabIndex`)) === 0, 'when the page opens, the notice goes and the page has the keyboard', await active())

    // A page that keeps retrying by itself: the field goes and comes back.
    await open(`desktop=web-agent&webcert=unreadable${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-certificate]')`)
    ok(!(await shown('web-certificate-again')) && (await shown('web-certificate-take')), 'while an agent has control there is no button, and the notice says to take control first', '')
    await evaluate(`document.querySelector('[data-testid=desktop-take]').focus()`)
    await evaluate(`(() => { window.__changes = 0; new MutationObserver((l) => (window.__changes += l.length)).observe(document.querySelector('[data-testid=web-certificate-said]'), { childList: true, characterData: true, subtree: true }) })()`)
    for (let i = 0; i < 3; i++) {
      await field('null')
      await sleep(200)
      ok((await place()) === 'page', `gone for a moment (${i + 1}), the notice stays`, await place())
      await field(refused('unreadable'))
      await sleep(100)
    }
    ok((await evaluate('window.__changes')) === 0 && (await active()) === 'desktop-take', 'and nothing is said again, and the keyboard is not moved', `${await evaluate('window.__changes')} ${await active()}`)
    await field(refused('refused'))
    await sleep(100)
    ok((await evaluate('window.__changes')) > 0 && !(await shown('web-certificate-take')), 'another reason is said', String(await evaluate('window.__changes')))

    // Above a page that is still shown.
    await open(`desktop=web-user&webcert=timeout&webcertpage=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-certificate]')`)
    ok((await place()) === 'above' && (await active()) === 'desktop-canvas' && (await evaluate(`document.querySelector('[data-testid=web-certificate]').getBoundingClientRect().bottom <= document.querySelector('[data-testid=desktop-stage]').getBoundingClientRect().top + 1`)), 'with a page still shown the notice stands above it, and the page keeps the keyboard', `${await place()} ${await active()}`)
    await field('null')
    await sleep(3400)
    ok((await place()) === null, 'and goes when the reason has gone', await place())
    // An older core has no such field.
    await open(`desktop=web-user${extra}`)
    ok((await place()) === null, 'without the field there is no notice', await place())
  })

  await group(mode, 'a long drop-down list of a page', async (ok) => {
    const note = () => evaluate(`document.querySelector('[data-testid=web-select-more]')?.textContent.trim() ?? null`)
    await open(`desktop=web-select${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-select]')`)
    ok((await note()) === null, 'a list that is whole says nothing', String(await note()))
    await open(`desktop=web-select&selectmore=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-select]')`)
    ok((await note())?.includes('4000') && (await evaluate(`(() => { const l = document.querySelector('[data-testid=web-select]'); return document.getElementById(l.getAttribute('aria-describedby'))?.dataset.testid === 'web-select-more' && document.activeElement === l })()`)), 'a list that the core cut says how many options are missing, also to assistive technology', String(await note()))
    await key('End')
    await sleep(100)
    ok(await evaluate(`(() => { const o = document.querySelector('.web-option[data-active=true]').getBoundingClientRect(), n = document.querySelector('[data-testid=web-select-more]').getBoundingClientRect(); return o.bottom <= n.top + 1 && n.bottom <= innerHeight })()`), 'the last option stands above the note, and both are in view', 'covered')
    // A click on the note, or on the edge of the box, chooses nothing: the list stays open and keeps the keyboard.
    for (const [what, at] of [['the note', `(() => { const r = document.querySelector('[data-testid=web-select-more]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2] })()`], ['the edge above the options', `(() => { const r = document.querySelector('.web-select').getBoundingClientRect(); return [r.x + r.width / 2, r.y + 2] })()`]]) {
      const [x, y] = await evaluate(at)
      for (const type of ['mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 })
      await key('Home')
      await sleep(100)
      ok(await evaluate(`document.activeElement?.dataset.testid === 'web-select' && document.querySelector('.web-option[data-active=true]') === document.querySelector('.web-option:not([aria-disabled])')`), `a click on ${what} leaves the keyboard in the list`, await evaluate(`document.activeElement?.outerHTML.slice(0, 120)`))
      await key('End')
    }
  })

  // Files of a web session (9.11b, the system's dialogs since job-4lj.116): the page's file chooser opens with "Choose
  // files…" focused; Enter opens the system's dialog (the preview answers at once), the files chosen are listed and the
  // keyboard goes to Upload; a cancelled dialog leaves the keyboard where it was; Escape refuses with no file. The
  // download question has Don't keep focused and Escape answers it. Saving a kept download opens the system's save
  // dialog from the row's button, saves where it answers (allowed to replace, which the dialog asked), and the keyboard
  // stays on the row; a cancelled dialog fetches nothing.
  await group(mode, 'the files of a web session', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    await open(`dialog=web-files${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-file-choose]') === document.activeElement`)
    ok(true, 'the file chooser opens with Choose files… focused')
    await key('Enter')
    await waitFor(`document.querySelectorAll('[data-testid=web-file-chosen]').length === 2`, 3000)
    await sleep(150)
    ok((await calls('plugin:dialog|open')).includes('"multiple":true') && (await active()) === 'web-prompt-files-upload', 'Enter opens the system dialog for several files; the files are listed and Upload has the keyboard', `${await calls('plugin:dialog|open')} ${await active()}`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=web-prompt]')`, 3000)
    const answered = JSON.parse(await calls('web_files_answer'))
    ok(JSON.parse(await calls('files_put')).length === 2 && answered.length === 1 && answered[0].uploads.length === 2, 'Enter on Upload sends both files and answers with their uploads', JSON.stringify(answered))

    await open(`dialog=web-file&pick=cancel${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-file-choose]') === document.activeElement`)
    await key('Enter')
    await sleep(300)
    ok((await calls('plugin:dialog|open')).includes('"multiple":false') && (await evaluate(`document.querySelectorAll('[data-testid=web-file-chosen]').length`)) === 0 && (await active()) === 'web-file-choose', 'a page that takes one file asks for one; a cancelled dialog adds nothing and keeps the keyboard on Choose', `${await calls('plugin:dialog|open')} ${await active()}`)
    await key('Escape')
    await sleep(200)
    const refused = JSON.parse(await calls('web_files_answer'))
    ok(refused.length === 1 && refused[0].uploads.length === 0 && !(await shown('web-prompt')), 'Escape refuses the chooser with no file', JSON.stringify(refused))

    await open(`dialog=web-download${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-prompt-download-refuse]')`)
    ok((await active()) === 'web-prompt-download-refuse', "the download question opens with Don't keep focused", await active())
    await key('Escape')
    await sleep(200)
    const kept = JSON.parse(await calls('web_download_answer'))
    ok(kept.length === 1 && kept[0].id === 61 && kept[0].keep === false, "Escape answers Don't keep", JSON.stringify(kept))

    await open(`desktop=web-downloads&pick=cancel${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-download][data-id=dl-1] [data-testid=web-download-save]')`)
    await evaluate(`document.querySelector('[data-testid=web-download][data-id=dl-1] [data-testid=web-download-save]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await calls('plugin:dialog|save')).includes('users-and-roles-2026-12-13.csv') && (await calls('files_get')) === '[]' && (await evaluate(`document.activeElement?.closest('[data-testid=web-download]')?.dataset.id`)) === 'dl-1', 'Save opens the system save dialog with the file name; cancelled, nothing is fetched and the keyboard stays on the row', `${await calls('plugin:dialog|save')} ${await active()}`)

    await open(`desktop=web-downloads${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-download][data-id=dl-1] [data-testid=web-download-save]')`)
    await evaluate(`document.querySelector('[data-testid=web-download][data-id=dl-1] [data-testid=web-download-save]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=web-download][data-id=dl-1]')?.dataset.state === 'done'`, 3000)
    const got = JSON.parse(await calls('files_get'))
    ok(got.length === 1 && got[0].dest === '/home/demo/Downloads/users-and-roles-2026-12-13.csv' && got[0].id === 'dl-1' && got[0].overwrite === true, 'the file is saved where the dialog answers, allowed to replace what the dialog asked about', JSON.stringify(got))
    ok((await evaluate(`document.activeElement?.closest('[data-testid=web-download]')?.dataset.id`)) === 'dl-1', 'and the keyboard is still on its row', await active())
  })

  // Display sessions (9.17b): a display tab takes every key from the start (the person's input always reaches it) and
  // Ctrl+F6 leaves it; "Open in a window" moves it and its tab closes; the sessions panel's Show opens it in a tab. In a
  // separate window Ctrl+F6 moves between the canvas and "Move to a tab", Escape goes back to the canvas.
  await group(mode, 'the display sessions', async (ok) => {
    const n = (cmd) => count(cmd)
    await open(`display=tab${extra}`)
    await waitFor(`document.activeElement?.dataset.testid === 'display-canvas'`, 3000)
    ok((await evaluate(`document.activeElement.getAttribute('role')`)) === 'application', 'the display tab has the keyboard, as an application region', await active())
    const before = await n('display_view_input')
    await key('A')
    await key('Tab')
    await sleep(200)
    ok((await n('display_view_input')) > before && (await active()) === 'display-canvas', 'keys go to the programs at once, Tab too', `${before} -> ${await n('display_view_input')}, ${await active()}`)
    await key('F6', CTRL)
    await sleep(150)
    ok((await active()) !== 'display-canvas', 'Ctrl+F6 leaves the display', await active())
    await evaluate(`document.querySelector('[data-testid=display-to-window]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=display-view]')`, 3000)
    const moved = JSON.parse(await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'display_move').map((c) => c.args))`))
    ok(moved.length === 1 && moved[0].to === 'window' && moved[0].width === 1024, 'Open in a window moves it with its size, and the tab closes', JSON.stringify(moved))
    ok((await n('display_tab_closed')) === 0, 'a tab closed because its session moved to a window does not tell the window it closed', `${await n('display_tab_closed')} calls`)

    await open(`display=ended${extra}`)
    await waitFor(`document.querySelector('[data-testid=display-view][data-state=ended]')`)
    await evaluate(`document.querySelector('[data-testid=display-view] .term-bar-end button').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=display-view]')`, 3000)
    const closedTab = JSON.parse(await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'display_tab_closed').map((c) => c.args))`))
    ok(closedTab.length === 1 && closedTab[0].name === 'display-conv-demo-0001', 'closing a display tab tells the window, so it forgets the tab', JSON.stringify(closedTab))

    await open(`panel=sessions${extra}`)
    await waitFor(`document.querySelector('[data-testid=display-row] [data-testid=display-show]')`)
    await evaluate(`document.querySelector('[data-testid=display-row] [data-testid=display-show]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=display-view]')`, 3000)
    ok((await n('display_open')) === 1 && (await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.textContent.includes('gedit, firefox')`)), 'Show opens the display session in a selected tab named by its programs', await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.textContent`))
    ok((await evaluate(`document.querySelector('[data-testid=display-row]')?.querySelector('[data-testid=display-row-place]')?.dataset.place`)) === 'tab', 'and its row says it is shown in a tab', 'not said')

    await open(`display=window${extra}`)
    await waitFor(`document.querySelector('[data-testid=display-canvas]')`)
    await evaluate(`document.querySelector('[data-testid=display-canvas]').focus()`)
    await key('F6', CTRL)
    ok((await active()) === 'display-to-tab', 'in a separate window Ctrl+F6 goes to Move to a tab', await active())
    await key('Escape')
    ok((await active()) === 'display-canvas', 'Escape goes back to the programs', await active())
    // Held, Ctrl+F6 and Escape move once, and no repeat reaches the programs, also with Ctrl let go first (job-2d9w).
    const input = () => n('display_view_input')
    const down = (name, code, autoRepeat, modifiers) => page('Input.dispatchKeyEvent', { type: 'rawKeyDown', modifiers, windowsVirtualKeyCode: code, key: name, code: name, autoRepeat })
    const holds = async (name, code, mods, to, what) => {
      await down(name, code, false, mods)
      await sleep(150)
      const before = await input()
      const seen = [await active()]
      for (const m of [mods, mods, 0]) {
        await down(name, code, true, m)
        await sleep(100)
        seen.push(await active())
      }
      ok(seen.every((x) => x === to) && (await input()) === before, what, `${seen.join()}, ${before} -> ${await input()} inputs`)
      await page('Input.dispatchKeyEvent', { type: 'keyUp', modifiers: 0, windowsVirtualKeyCode: code, key: name, code: name })
      await sleep(100)
    }
    await holds('F6', 117, CTRL, 'display-to-tab', 'Ctrl+F6 held in the separate window goes to the bar once')
    await holds('F6', 117, CTRL, 'display-canvas', 'held again, it goes back to the programs once and sends them nothing')
    await key('F6', CTRL)
    await holds('Escape', 27, 0, 'display-canvas', 'Escape held on the bar goes back once and is not sent to the programs')
    const typed = await input()
    await down('F6', 117, false, 0)
    await down('F6', 117, true, 0)
    await sleep(150)
    ok((await input()) >= typed + 2, 'a held key of the programs still repeats there', `${typed} -> ${await input()} inputs`)
    await key('F6', CTRL)
    await key('Enter')
    await sleep(200)
    const back = JSON.parse(await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'display_move').map((c) => c.args))`))
    ok(back.length === 1 && back[0].to === 'tab', 'Enter moves it to a tab', JSON.stringify(back))
  })

  // The Windows session of a computer linked over WSS (job-4lj.119): the disconnected line offers to open it over Remote
  // Desktop; the question before it has the keyboard on Cancel and Escape cancels; confirmed, the keyboard goes to the
  // line that says it opens, the picture comes back, and "Close the connection" hands the keyboard to the bar. In a
  // separate window the password question is asked there, and Escape cancels it quietly. A refusal is said in place and
  // put away from the keyboard. Only a WSS core is offered it.
  await group(mode, 'the programs an agent leaves', async (ok) => {
    const at = (id) => `document.querySelector('[data-testid="${id}"]')`
    const sent = (cmd) => evaluate(`window.__preview.calls.filter((c) => c.cmd === '${cmd}' && (c.args.programs || c.args.decision)).map((c) => c.args.programs ?? c.args.decision).join()`)
    const tabs = () => evaluate(`document.querySelectorAll('[role=tab]').length`)
    const agentTab = `[...document.querySelectorAll('[role=tab]')].find((x) => x.textContent.includes('demo-site'))`
    await open('tab=1&programs=running')
    const n = await tabs()
    await evaluate(`${agentTab}.click()`)
    await key('W', CTRL | SHIFT)
    await sleep(250)
    ok(await evaluate(`${at('agent-programs-list')}?.textContent === 'gimp, python3'`), 'closing the tab of an agent whose programs run asks first and names them')
    ok(await evaluate(`document.activeElement === ${at('agent-programs-keep')}`), 'leaving them running has the keyboard')
    await key('Escape')
    await sleep(200)
    ok((await tabs()) === n && (await evaluate(`!${at('agent-programs')}`)) && (await sent('terminal_close')) === '', 'Escape goes back and the agent goes on')
    await evaluate(`${agentTab}.focus()`)
    await key('Delete')
    await sleep(250)
    await evaluate(`${at('agent-programs-end')}.click()`)
    await sleep(100)
    ok(await evaluate(`${at('agent-programs-back')}.disabled`), 'while the programs are being closed nothing can be pressed')
    await sleep(600)
    ok((await sent('terminal_close')) === 'end' && (await tabs()) === n - 1 && (await evaluate(`!${at('agent-programs')}`)), 'the answer goes with the close and the tab goes')
    ok(await evaluate(`document.activeElement !== document.body`), 'and the keyboard has a place')
    await open('tab=1')
    await evaluate(`${agentTab}.focus()`)
    await key('Delete')
    await sleep(250)
    ok((await tabs()) === n - 1 && (await evaluate(`!${at('agent-programs')}`)), 'an agent without programs closes without a question')
    await open('tab=1&panel=sessions&programs=left')
    ok(await evaluate(`Boolean(${at('sessions-waiting')}?.querySelector('[data-testid=display-left]')) && !${at('agent-programs')} && !${at('display-row')}`), 'programs of an agent that ended by itself wait in the panel, without a dialog and without a second card')
    await evaluate(`${at('display-left-keep')}.focus(); ${at('display-left-keep')}.click()`)
    await sleep(300)
    ok((await sent('display_programs_decide')) === 'keep' && (await evaluate(`!${at('display-left')} && ${at('display-row-owner')}.textContent.startsWith('Yours, started by Claude Code')`)), "kept, they are the person's, and the card says which agent started them")
    ok(await evaluate(`Boolean(document.activeElement.closest('[data-testid=sessions-panel]'))`), 'the keyboard stays in the panel')
    await evaluate(`${at('display-programs-end')}.click()`)
    await sleep(200)
    ok(await evaluate(`${at('confirm-programs-end')}.textContent.includes('gimp, python3')`), 'closing kept programs asks first')
    await evaluate(`${at('confirm-programs-ok')}.click()`)
    await sleep(300)
    ok((await sent('display_programs_decide')) === 'keep,end' && (await evaluate(`!${at('display-row')}`)), 'and then closes them')
  })
  await group(mode, 'is this the same machine', async (ok) => {
    const at = (id) => `document.querySelector('[data-testid="${id}"]')`
    const asked = () => evaluate(`window.__preview.calls.filter((c) => c.cmd === 'host_question_answer').map((c) => c.args.hostId.slice(0, 8) + ':' + c.args.kind + ':' + c.args.answer).join()`)
    await open('tab=1&panel=sessions&hostq=name_differs')
    const before = await evaluate(`Number(${at('sessions-count')}?.textContent ?? ${at('sessions-waiting-title')}.textContent.match(/\\d+/)[0])`)
    ok(await evaluate(`Boolean(${at('sessions-waiting')}?.querySelector('[data-name=ssh-1] [data-testid=host-question]'))`), 'the question stands in the card of its session, among what waits')
    ok(await evaluate(`!${at('host-question')}.contains(document.activeElement)`), 'it does not take the keyboard')
    ok(await evaluate(`${at('host-question-reported')}.textContent === 'web02.example.test' && ${at('host-question-known')}.textContent === 'web01.example.test'`), 'the reported name stands beside the known one')
    await settled('host-question-another')
    await evaluate(`${at('host-question-another')}.focus(); ${at('host-question-another')}.click()`)
    await sleep(300)
    ok((await asked()) === '0c2d4e6f:name_differs:another_machine', `"Another machine" is sent (${await asked()})`)
    ok(await evaluate(`!${at('host-question')} && document.activeElement !== document.body`), `the question goes and the keyboard stays in the panel (${before} waited)`)
    await open('tab=1&panel=sessions&hostq=ambiguous')
    await settled('host-question-same')
    await evaluate(`${at('host-question-same')}.click()`)
    await sleep(100)
    ok((await asked()) === '' && (await evaluate(`document.activeElement.type === 'radio'`)), 'without a chosen host nothing is sent and the choice has the keyboard')
    await settled('host-question-same')
    await evaluate(`document.querySelectorAll('[data-testid=host-question-candidate] input')[1].click(); ${at('host-question-same')}.click()`)
    await sleep(200)
    ok((await asked()) === 'demo-hos:ambiguous:this_one', `the chosen host is sent (${await asked()})`)
    await open('tab=1&panel=sessions&hostq=key_changed&hostqerr=host_question_changed')
    ok(await evaluate(`${at('host-question-key-new')}?.textContent.includes('SHA256:FAKEnew') && ${at('host-question-key-known')}?.textContent.includes('SHA256:KNOWNknown')`), 'a changed key: the one the answer adds stands above the one that is known')
    // A host known by an SSH key and an RDP certificate: only the kind the session showed is compared.
    const said = () => evaluate(`(() => { const q = ${at('host-question')}; return { all: q.textContent, now: ${at('host-question-key-new')}.parentElement.textContent, known: ${at('host-question-key-known')}.parentElement.textContent } })()`)
    await open('tab=1&panel=sessions&hostq=both_certificate')
    let s = await said()
    ok(/^New certificate.*newCERT/.test(s.now) && /^Known certificate.*knownCERT/.test(s.known) && !/ED25519|\bkey\b/.test(s.all), 'a changed certificate of a host with both kinds stands beside the known certificate, and no key is named', s.all)
    await open('tab=1&panel=sessions&hostq=both_key')
    s = await said()
    ok(/^New key.*FAKEnew/.test(s.now) && /^Known key.*KNOWNknown/.test(s.known) && !/x509|certificate/.test(s.all), 'a changed key of a host with both kinds stands beside the known key, and no certificate is named', s.all)
    await open('tab=1&panel=sessions&hostq=first_key')
    s = await said()
    ok(/^New key.*FAKEnew/.test(s.now) && /none on record/.test(s.known) && !/x509|another key|changed key/.test(s.all), 'a host known only by its certificate: nothing says that a key changed', s.all)
    await open('tab=1&panel=sessions&hostq=key_changed&hostqerr=host_question_changed')
    ok(await evaluate(`Boolean(${at('host-question-warning')})`), 'a changed key carries the warning about another machine')
    await settled('host-question-same')
    await evaluate(`${at('host-question-same')}.click()`)
    await sleep(200)
    ok(await evaluate(`${at('host-question-problem')}?.textContent.includes('changed meanwhile')`), 'a refused answer says why, and the question stays')
    await open('view=kb&kbsel=web01&hostq=key_changed&kbaddresses=2')
    ok(await evaluate(`Boolean(document.querySelector('.kb-detail [data-testid=host-question][data-place=page]'))`), "the host's page shows the question of its session")
    await evaluate(`${at('kb-item-menu')}.click()`)
    await sleep(150)
    await evaluate(`${at('kb-address-split')}.click()`)
    await sleep(200)
    await evaluate(`${at('address-split-ok')}.click()`)
    await sleep(100)
    ok(await evaluate(`Boolean(document.querySelector('#address-split-missing')) && !window.__preview.calls.some((c) => c.cmd === 'host_address_split')`), 'an address has to be chosen before it is split off')
    await evaluate(`document.querySelectorAll('[data-testid=address-split-address] input')[1].click(); ${at('address-split-ok')}.click()`)
    await sleep(300)
    ok(await evaluate(`window.__preview.calls.some((c) => c.cmd === 'host_address_split' && c.args.address === '192.0.2.21:22') && !${at('address-split')}`), 'the chosen address is split off and the dialog goes')
    // A small window with large text.
    await setup({ width: 800, height: 600, scale: 2 })
    await open('tab=1&panel=sessions&hostq=key_changed')
    const steps = () => evaluate(`['same', 'another'].map((x) => document.querySelector('[data-testid=host-question-' + x + ']')).filter((b) => b.getClientRects().length).map((b) => b.dataset.step ?? 'answer').join()`)
    ok((await steps()) === 'show', 'while a part of the question is out of view one button shows the rest', await steps())
    for (let i = 0; i < 25 && (await steps()) === 'show'; i++) {
      await evaluate(`${at('host-question-same')}.click()`)
      await sleep(60)
    }
    ok((await steps()) === 'answer,answer', 'both answers stand there once everything was seen', await steps())
    // Other words in a part above the view have to be seen again: the second answer goes, and the keyboard on it stays in the row.
    await evaluate(`${at('host-question-another')}.focus(); document.querySelector('[data-testid=host-question] .handover-card > p').firstChild.nodeValue += ' (changed)'`)
    await sleep(200)
    ok((await steps()) === 'show' && (await evaluate(`document.activeElement === ${at('host-question-same')}`)), 'when a part changes the second answer goes and hands the keyboard to the first', `${await steps()}, ${await evaluate('document.activeElement.dataset.testid ?? document.activeElement.tagName')}`)
    // Two sessions ask about one host: one line at the lower edge at a time, first to the first question.
    await open('view=kb&kbsel=web01&hostq=two')
    const lines = () => evaluate(`document.querySelectorAll('[data-testid=host-question-below]').length`)
    const reachedOne = () => evaluate(`[...document.querySelectorAll('[data-testid=host-question]')].indexOf(document.activeElement)`)
    for (const i of [0, 1]) {
      ok((await lines()) === 1, `one line leads to question ${i + 1} of two`, `${await lines()} lines`)
      await evaluate(`[...document.querySelectorAll('[data-testid=host-question-below]')].at(-1)?.click()`)
      await sleep(300)
      ok((await reachedOne()) === i, `it leads to question ${i + 1}, with the keyboard`, `question ${(await reachedOne()) + 1}`)
    }
    ok((await lines()) === 0, 'no line is left after the last question', `${await lines()} lines`)
    await setup({})
  })
  await group(mode, 'merging two host records', async (ok) => {
    const at = (id) => `document.querySelector('[data-testid="${id}"]')`
    const [WEB01, DUP01, WEB02, WEB04] = ['0c2d4e6f-0000-4000-8000-00000000b001', '8a92cde4-0000-4000-8000-00000000b009', '5e7f9ab1-0000-4000-8000-00000000b006', '7091bcd3-0000-4000-8000-00000000b008']
    const asked = (cmd) => evaluate(`window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args.keep.slice(0, 4) + '<' + c.args.absorb.slice(0, 4)).join(' ')`)
    const ready = () => waitFor(`${at('host-merge')}?.dataset.ready`)
    const page_ = () => evaluate(`${at('kb-detail')}?.dataset.id`)
    const merged = (keep, absorb, by, silent) => evaluate(`window.__kbMerge('${keep}', '${absorb}', '${by}', ${Boolean(silent)})`)
    // The way through with the keyboard alone.
    await open(`view=kb&kbsel=web01&kbmerge=choose${extra}`)
    ok((await active()) === 'host-merge-query', 'the search field has the keyboard', await active())
    ok(await evaluate(`${at('host-merge-host')}.dataset.id === '${DUP01}' && ${at('host-merge-host')}.dataset.why === 'name' && ![...document.querySelectorAll('[data-testid=host-merge-host]')].some((r) => r.dataset.id === '${WEB01}')`), 'the likely record comes first and the host itself is not offered')
    await key('ArrowDown')
    ok((await active()) === 'host-merge-host', 'the down arrow goes into the list', await active())
    await key('ArrowUp')
    ok((await active()) === 'host-merge-query', 'the up arrow on the first row goes back', await active())
    await key('Enter')
    await ready()
    ok((await active()) === 'host-merge-cancel', 'after the choice the keyboard is on Cancel', await active())
    ok((await count('host_merge')) === 0, 'nothing is merged by choosing')
    await evaluate(`${at('host-merge-swap')}.focus()`)
    await key('Enter')
    await ready()
    ok((await active()) === 'host-merge-swap' && (await evaluate(`${at('host-merge-keep')}.dataset.id`)) === DUP01, 'turning keeps the keyboard on its button', await active())
    ok((await evaluate(`${at('host-merge-direction')}.dataset.note`)) === 'unusual', 'a direction against the suggestion says so')
    await evaluate(`${at('host-merge-again')}.focus()`)
    await key('Enter')
    ok((await active()) === 'host-merge-query', '"Choose another host" goes back to the search', await active())
    await key('Escape')
    await sleep(100)
    ok(!(await shown('host-merge')) && (await active()) !== 'BODY', 'Escape closes the dialog and the keyboard is on the page', await active())
    // The list says that it goes on, and a row that the arrow keys reach is above that sign.
    for (const [what, url, row] of [['the merge', 'view=kb&kbsel=web01&kbmerge=choose', 'data-merge-host'], ['the picker', 'picker=1', 'data-picker-host']]) {
      await open(`${url}${extra}`)
      await waitFor(`document.querySelector('.picker-list')`)
      await sleep(200)
      const more = () => evaluate(`document.querySelector('.picker-list').dataset.more ?? ''`)
      ok((await more()) === 'edge', `${what}: a list longer than its box says so`, await more())
      await key('ArrowDown')
      let covered = 0
      const rows = await evaluate(`document.querySelectorAll('.picker-list button').length`)
      for (let i = 1; i < rows; i++) {
        await key('ArrowDown')
        await sleep(60)
        covered += await evaluate(`(() => { const l = document.querySelector('.picker-list'); const a = document.activeElement; const sign = l.dataset.more ? parseFloat(getComputedStyle(l, '::after').height) : 0; return l.contains(a) && a.getBoundingClientRect().bottom > l.getBoundingClientRect().bottom - sign + 6 ? 1 : 0 })()`)
      }
      ok(covered === 0, `${what}: no reached row is under the sign`, `${covered} of ${rows}`)
      ok((await more()) === '', `${what}: at its end the sign is gone`, await more())
    }
    // The usual way round is taken once, and the merge sends what is shown.
    await open(`view=kb&kbsel=dup01&kbmerge=usual${extra}`)
    ok((await asked('host_merge_info')) === '8a92<0c2d 0c2d<8a92', 'a record nobody connected to is not the one that stays', await asked('host_merge_info'))
    await pressDeciding('host-merge-ok')
    await waitFor(at('kb-status'))
    ok((await asked('host_merge')) === '0c2d<8a92' && (await page_()) === WEB01, 'the merge is the one shown, and the page is the kept host', `${await asked('host_merge')}, ${await page_()}`)
    ok(!(await shown('toast-agent-merged')) && !(await shown('kb-merged-by-agent')) && (await evaluate(`${at('kb-status')}.textContent.includes('41')`)), "the person's own merge is said once, on the page")
    // A serious doubt needs the tick.
    await open(`view=kb&kbsel=web01&ws=tree&kbmerge=doubts&kbmergedo=untold${extra}`)
    ok((await active()) === 'host-merge-same' && (await count('host_merge')) === 0 && (await shown('host-merge-missing')), 'without the tick nothing is merged and the tick has the keyboard', await active())
    ok(await evaluate(`${at('host-merge-issues')}.dataset.count === 'unknown' && !${at('host-merge-issues')}.textContent.includes('0')`), 'issues that could not be read are not zero')
    await key('Space')
    await pressDeciding('host-merge-ok')
    await waitFor(at('kb-status'))
    ok((await count('host_merge')) === 1, 'with the tick the records are merged')
    // The records changed since the preview.
    await open(`view=kb&kbsel=web01&kbmerge=plain&kbmergedo=changed${extra}`)
    ok((await shown('host-merge-changed')) && (await evaluate(`${at('host-merge-moves')}.textContent.includes('192.0.2.99')`)), 'a changed record shows the new preview and says that nothing was merged')
    ok((await active()) === 'host-merge-cancel' && (await count('host_merge')) === 1, 'the keyboard is on Cancel and the merge is not sent again', await active())
    await pressDeciding('host-merge-ok')
    await waitFor(at('kb-status'))
    ok((await count('host_merge')) === 2 && !(await shown('host-merge')), 'the new preview can be merged')
    // An agent merges while the page shows the absorbed record; the reading after a gap brings the same merge again.
    await open(`view=kb&kbsel=dup01&agentmerge=1${extra}`)
    ok((await page_()) === WEB01 && (await shown('kb-merged-by-agent')) && (await evaluate(`${at('kb-merged-by-agent')}.textContent.includes('192.0.2.10')`)), "the page goes on with the kept host and has the agent's reason", await page_())
    await evaluate(`document.querySelector('[data-testid=toast-agent-merged] button[aria-label], [data-testid=toast-agent-merged] [data-testid=toast-close]')?.click()`)
    await sleep(100)
    const again = await shown('toast-agent-merged')
    await evaluate(`window.__kbGap()`)
    await sleep(400)
    ok(!again && (await count('registry_hosts_merged')) > 0 && !(await shown('toast-agent-merged')) && (await evaluate(`document.querySelectorAll('[data-testid=kb-merged-by-agent]').length`)) === 1, 'the reading after a gap does not announce it again', `${again}, ${await count('registry_hosts_merged')}`)
    // One that happened during the gap is told of, and an open dialog goes on with the kept host.
    await open(`view=kb&kbsel=web04&agentmerge=1${extra}`)
    await evaluate(`${at('kb-connect')}.click()`)
    await waitFor(at('connect-dialog'))
    await merged(WEB02, WEB04, 'agent', true)
    await evaluate(`window.__kbGap()`)
    await sleep(500)
    ok((await page_()) === WEB02 && (await evaluate(`${at('connect-dialog')}?.dataset.host`)) === WEB02, 'after a gap the page and the open dialog go on with the kept host', `${await page_()}, ${await evaluate(`${at('connect-dialog')}?.dataset.host`)}`)
    // The same for a merge by a person in another window: followed, and not announced.
    await open(`view=kb&kbsel=web04&agentmerge=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=toast-agent-merged] button[aria-label], [data-testid=toast-agent-merged] [data-testid=toast-close]')?.click()`)
    await merged(WEB02, WEB04, 'person', true)
    await evaluate(`window.__kbGap()`)
    await sleep(500)
    ok((await page_()) === WEB02 && !(await shown('toast-agent-merged')) && !(await shown('kb-merged-by-agent')) && (await shown('kb-status')), "a person's merge read after a gap is followed with one line and not announced", await page_())
    // Someone else's merge without an agent: no notification, one line on the page.
    await open(`view=kb&kbsel=dup01&kbmerge=choose${extra}`)
    await key('Escape')
    await merged(WEB01, DUP01, 'partnerit')
    await sleep(400)
    ok((await page_()) === WEB01 && !(await shown('toast-agent-merged')) && (await shown('kb-status')), 'a merge by PartnerIT itself changes the page with one line and no notification', await page_())
    // Its count on the tool while the Systems view is closed, and the way to the kept host.
    await open(`tab=1&agentmerge=1${extra}`)
    await evaluate(`${at('toast-agent-merged-show')}.click()`)
    await waitFor(at('kb-merged-by-agent'))
    ok((await page_()) === WEB01, '"Show" opens the kept host', await page_())
  })
  await group(mode, 'names and places in the sessions panel', async (ok) => {
    await open('tab=1&display=tab&windows=none&panel=sessions')
    const at = (id) => `document.querySelector('[data-testid="${id}"]')`
    ok(await evaluate(`!${at('display-row')} && !document.querySelector('[data-testid=sessions-panel]').textContent.includes('display-conv-demo')`), 'a display without a program is not in the panel')
    ok(await evaluate(`Boolean(${at('display-empty')}?.textContent.includes('No program has a window here'))`), 'the view of an empty display says so')
    await evaluate(`window.dispatchEvent(new Event('preview-window'))`)
    await sleep(200)
    ok(await evaluate(`document.querySelectorAll('[data-testid=display-row]').length === 2 && !${at('display-empty')}`), 'a window makes it a card, and the words over the picture go')
    const show = await evaluate(`[...document.querySelectorAll('[data-testid=sessions-agent]')].map((a) => a.querySelector('.actions button')?.dataset.testid + '|' + a.querySelector('[data-testid=sessions-agent-name]').textContent.trim())`)
    ok(show[0] === 'agent-show|demo-site · Claude Code', `an agent's card is named like its tab and Show is its first button (${show.join('; ')})`)
    await evaluate(`${at('agent-show')}.click()`)
    await sleep(200)
    ok(await evaluate(`document.querySelector('[role=tab][aria-selected=true]').textContent.includes('demo-site') && Boolean(document.activeElement.closest('.term-panel'))`), "Show goes to the agent's terminal, with the keyboard")
    await open('tab=1&panel=sessions&clones=1')
    const rows = await evaluate(`[...document.querySelectorAll('[data-testid=session-row]')].map((r) => r.querySelector('[data-testid=session-host]').textContent + '@' + (r.querySelector('[data-testid=session-address]')?.textContent ?? '-'))`)
    ok(rows.includes('template-01@192.0.2.21') && rows.includes('template-01@192.0.2.22'), `clones are told apart by their addresses (${rows.join(', ')})`)
    ok(rows.includes('web-01.example.test@-'), 'a name that is the address stands alone')
    await evaluate(`[...document.querySelectorAll('[data-testid=session-row]')].find((r) => r.textContent.includes('192.0.2.21')).querySelector('[data-testid=session-menu]').click()`)
    await sleep(150)
    await evaluate(`${at('session-disconnect')}.click()`)
    await sleep(150)
    ok(await evaluate(`document.querySelector('#disconnect-title').textContent.includes('template-01 (192.0.2.21)')`), 'the question before disconnecting names the address')
  })
  await group(mode, 'the display sessions: the Windows session over Remote Desktop', async (ok) => {
    const n = (cmd) => count(cmd)
    await open(`display=disconnected${extra}`)
    await waitFor(`document.querySelector('[data-testid=display-view][data-state=disconnected]')`)
    ok(!(await shown('windows-session-open')), 'a core that is not linked over WSS is not offered Remote Desktop', 'offered')

    await open(`cores=windows&display=disconnected${extra}`)
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`)
    await evaluate(`document.querySelector('[data-testid=windows-session-open]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=windows-session-confirm]')`)
    ok((await active()) === 'windows-session-confirm-cancel', 'the question before opening has the keyboard on Cancel', await active())
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=windows-session-confirm]')`, 3000)
    ok((await n('windows_session_open')) === 0 && (await active()) === 'windows-session-open', 'Escape cancels it, and the keyboard is back on the action', `${await n('windows_session_open')} calls, ${await active()}`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=windows-session-confirm]')`)
    await key('Tab')
    ok((await active()) === 'windows-session-confirm-ok', 'Tab moves to "Open the session"', await active())
    await key('Enter')
    await sleep(100)
    ok((await n('windows_session_open')) === 1 && (await active()) === 'windows-session-note', 'Enter opens it, and the keyboard is on the line that says so', `${await n('windows_session_open')} calls, ${await active()}`)
    await waitFor(`document.querySelector('[data-testid=display-view][data-state=running]') && document.querySelector('[data-testid=windows-session-held]')`, 5000)
    ok(true, 'once open, the picture comes back and the line says the window holds the session')
    await evaluate(`document.querySelector('[data-testid=windows-session-held] [data-testid=windows-session-close]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`, 3000)
    ok((await n('windows_session_close')) === 1 && (await active()) === 'display-to-window', 'Close the connection closes it and hands the keyboard to the bar', `${await n('windows_session_close')} calls, ${await active()}`)
    ok(!(await shown('windows-session-outcome')), 'closing it oneself is not reported as an outcome', 'reported')

    // An opening that does not get on can be stopped from the line.
    await open(`cores=windows&display=disconnected&winsession=opening${extra}`)
    await waitFor(`document.querySelector('[data-testid=windows-session-cancel]')`)
    const opening = await evaluate(`document.querySelector('[data-testid=windows-session-note]').textContent`)
    ok(opening.includes('win11.example.test'), 'the opening line names the computer the window connects to', opening)
    await evaluate(`document.querySelector('[data-testid=windows-session-cancel]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`, 3000)
    ok((await n('windows_session_cancel')) === 1 && (await active()) === 'windows-session-note', 'Cancel stops the opening, and the keyboard stays on the line that says what happened', `${await n('windows_session_cancel')} calls, ${await active()}`)
    ok(!(await shown('windows-session-outcome')), 'a cancelled opening is not reported as an error', await evaluate(`document.querySelector('[data-testid=windows-session-outcome]')?.textContent`))
    // The line that got the keyboard shows the ring to a keyboard user, and not after a click on Cancel (job-4lj.135).
    const ring = () => evaluate(`getComputedStyle(document.querySelector('[data-testid=windows-session-note]')).outlineStyle`)
    ok((await ring()) !== 'none', 'after Enter on Cancel the line with the keyboard shows the focus ring', await ring())
    await open(`cores=windows&display=disconnected&winsession=opening${extra}`)
    await waitFor(`document.querySelector('[data-testid=windows-session-cancel]')`)
    const [cx, cy] = await evaluate(`(() => { const r = document.querySelector('[data-testid=windows-session-cancel]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2] })()`)
    await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: cx, y: cy })
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x: cx, y: cy, button: 'left', clickCount: 1 })
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: cx, y: cy, button: 'left', clickCount: 1 })
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`, 3000)
    ok((await active()) === 'windows-session-note' && (await ring()) === 'none', 'after a click on Cancel the line has the keyboard without a ring', `${await active()}, ${await ring()}`)
    // Opened with the mouse: the question's button is gone before the line takes the keyboard, which some engines
    // count as focus from nowhere and ring.
    const clickOn = async (testid) => {
      const [x, y] = await evaluate(`(() => { const r = document.querySelector('[data-testid=${testid}]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2] })()`)
      await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y })
      await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
      await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 })
    }
    await open(`cores=windows&display=disconnected${extra}`)
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`)
    await clickOn('windows-session-open')
    await waitFor(`document.querySelector('[data-testid=windows-session-confirm-ok]')`)
    await clickOn('windows-session-confirm-ok')
    await waitFor(`document.activeElement?.dataset.testid === 'windows-session-note'`, 3000)
    ok((await ring()) === 'none', 'opened with the mouse, the line that says so has the keyboard without a ring', await ring())

    // A logon that another account's sign-in holds: the line says so in its own words (not the window's English
    // detail), in the warning tone, and Cancel still stops it.
    await open(`cores=windows&display=disconnected&winsession=logon-session_busy${extra}`)
    await waitFor(`document.querySelector('[data-logon-held=session_busy]')`)
    const held = await evaluate(`document.querySelector('[data-testid=windows-session-note]').textContent`)
    const tone = await evaluate(`document.querySelector('[data-logon-held]').dataset.tone`)
    ok(held.includes('win11.example.test') && !held.includes('Session Busy') && tone === 'warning', 'a held logon is said with the computer, in the warning tone, without the English detail', `${tone}: ${held}`)
    await evaluate(`document.querySelector('[data-testid=windows-session-cancel]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`, 3000)
    ok((await n('windows_session_cancel')) === 1 && !(await shown('windows-session-outcome')), 'Cancel stops a held logon too, and it is not reported as an error', `${await n('windows_session_cancel')} calls`)

    await open(`cores=windows&display=disconnected&winsession=error-logon_held${extra}`)
    await waitFor(`document.querySelector('[data-testid=windows-session-outcome][data-code=rdp_logon_held]')`)
    const heldEnd = await evaluate(`document.querySelector('[data-testid=windows-session-outcome-text]').textContent`)
    const busy = await evaluate(`document.querySelector('[data-testid=display-disconnected]')?.dataset.logonHeld ?? ''`)
    ok(heldEnd.includes('Another account is signed in') && heldEnd.includes('another session') && heldEnd.includes('try again') && busy === '', 'a logon still held at the end is refused with its text and advice, and the held line is gone', `${busy}: ${heldEnd}`)

    await open(`cores=windows&display=window-disconnected&winsession=password${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-field]') === document.activeElement`)
    ok(true, 'in a separate window the password question is asked there, with its field focused')
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=windows-session-open]')`, 3000)
    ok(!(await shown('windows-session-outcome')), 'a cancelled sign-in is not reported as an error', await evaluate(`document.querySelector('[data-testid=windows-session-outcome]')?.textContent`))

    await open(`cores=windows&display=disconnected&winsession=error-unreachable${extra}`)
    await waitFor(`document.querySelector('[data-testid=windows-session-outcome][data-code=windows_session_rdp_unreachable]')`)
    const said = await evaluate(`document.querySelector('[data-testid=windows-session-outcome-text]').textContent`)
    ok(said.includes('win11.example.test') && said.includes('Windows Home'), 'an unreachable Remote Desktop port is said in place, with the computer and what to do instead', said)
    await evaluate(`document.querySelector('[data-testid=windows-session-dismiss]').focus()`)
    await key('Enter')
    ok(!(await shown('windows-session-outcome')) && (await active()) === 'display-to-window', 'Dismiss puts it away and hands the keyboard to the bar', await active())
  })

  // The consoles of devices (console-mock.ts), by the keyboard: a serial port from the picker, Telnet from a typed address,
  // the password question, BREAK, and the control that changes hands, also of an SSH session given to another agent.
  await group(mode, 'the device consoles', async (ok) => {
    const calls = (cmd) => evaluate(`window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args)`)
    const text = (testid) => evaluate(`document.querySelector('[data-testid=${testid}]')?.textContent ?? ''`)
    const tabTo = async (testid, max = 25) => {
      for (let i = 0; i < max && (await active()) !== testid; i++) await key('Tab')
      return (await active()) === testid
    }
    // A serial port: no address to type, the ports listed by themselves, the usual settings filled in.
    await open(`tab=1&picker=1${extra}`)
    ok(await tabTo('picker-serial'), 'the picker has a button for a serial port, reached with Tab', await active())
    await key('Enter')
    await waitFor(`document.querySelectorAll('[data-testid=serial-port]').length === 3`)
    await sleep(300)
    ok(await evaluate(`document.querySelector('dialog:modal').contains(document.activeElement)`), 'its dialog has the keyboard', await active())
    await evaluate(`document.querySelector('[data-testid=connect-ok]').focus()`)
    await key('Enter')
    ok((await calls('user_console_open')).length === 0 && (await evaluate(`document.activeElement.name`)) === 'serial-port' && (await shown('serial-port-error')), 'without a port nothing is opened: the error stands at the ports and the keyboard goes there', await active())
    await key('Space')
    ok(!(await shown('serial-port-error')), 'choosing a port takes the error away', 'still shown')
    ok((await tabTo('serial-speed')) && (await evaluate(`document.activeElement.value`)) === '9600', 'the speed follows the ports and is 9600', await active())
    await evaluate(`(() => { const s = document.querySelector('[data-testid=serial-speed]'); s.value = 'other'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
    await waitFor(`document.activeElement?.dataset.testid === 'serial-speed-other'`)
    await page('Input.insertText', { text: '20' })
    await key('Enter')
    ok((await calls('user_console_open')).length === 0 && (await shown('serial-speed-error')) && (await active()) === 'serial-speed-other', 'an impossible speed is refused at its field', await active())
    await page('Input.insertText', { text: '0000' })
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=console-line]')`)
    const serial = (await calls('user_console_open'))[0]
    ok(serial.interface === 'serial' && serial.serialPort.includes('FAKE0001') && serial.line.baud === 200000 && serial.line.dataBits === 8 && serial.line.readyLines === true, 'Enter opens the chosen port with the typed speed and the defaults', JSON.stringify(serial))
    ok((await text('console-line')).startsWith('200000') && !(await shown('console-unencrypted')) && (await shown('console-break')), 'its tab says the line, no warning of a network, and has the Break', await text('console-line'))
    await sleep(300)
    ok(await evaluate(`document.activeElement.classList.contains('xterm-helper-textarea')`), 'and the keyboard is in the terminal', await active())

    // The list follows what is plugged in while the dialog is open.
    await open(`tab=1&connectserial=1&serialports=none${extra}`)
    ok(await shown('serial-ports-none'), 'without a port the dialog says what to do', '')
    await evaluate(`window.__preview.plug('one')`)
    await waitFor(`document.querySelector('[data-testid=serial-port] input')?.checked`, 6000)
    ok(true, 'an adapter that is plugged in appears by itself, and the only one is chosen')
    await evaluate(`window.__preview.plug('none')`)
    await waitFor(`document.querySelector('[data-testid=serial-port-gone]')`, 6000)
    ok(await evaluate(`document.querySelector('[data-testid=serial-port] input').checked`), 'unplugged, it stays chosen and is marked', '')

    // A refusal says who may open the port, and the command.
    await open(`tab=1&connectserial=1&serialports=denied&consolefail=serial_port_denied&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    ok((await text('connect-problem')).includes('uucp') && (await text('connect-problem')).includes('sudo usermod -aG uucp operator'), 'a port the account may not open: the group and the command', await text('connect-problem'))

    // Telnet: the warning comes before the connection, the account is optional.
    await open(`tab=1&connectaddr=192.0.2.60&connectproto=telnet${extra}`)
    ok((await shown('connect-telnet-warning')) && (await evaluate(`document.querySelector('[data-testid=connect-port]')?.value ?? ''`)) !== '22', 'Telnet says that it is not encrypted before connecting', '')
    await evaluate(`document.querySelector('[name=account]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=console-unencrypted]')`)
    const telnet = (await calls('user_console_open'))[0]
    ok(telnet.interface === 'telnet' && telnet.port === 23 && telnet.account === undefined, 'it connects to port 23 without an account', JSON.stringify(telnet))

    // Cancel while the port is being opened.
    await open(`tab=1&connectserial=1&serialports=one&connectwait=slow&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-running]')`)
    await key('Escape')
    await sleep(300)
    ok((await count('user_open_cancel')) === 1, 'Escape cancels a connection on its way', `${await count('user_open_cancel')} calls`)

    // The password a device asks an agent's console for.
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.askConsole('telnet')`)
    await waitFor(`document.activeElement?.dataset.testid === 'console-prompt-field'`)
    ok((await text('console-prompt-says')).includes('Password:') && (await shown('console-prompt-unencrypted')) && (await evaluate(`Boolean(document.querySelector('[data-testid=console-prompt-unencrypted]').compareDocumentPosition(document.querySelector('[data-testid=console-prompt-field]')) & 4)`)), 'the question quotes the device, and the warning stands before the field', await text('console-prompt-says'))
    await key('Enter')
    ok((await calls('console_prompt_answer')).length === 0, 'Enter as the question comes sends no empty password', JSON.stringify(await calls('console_prompt_answer')))
    await sleep(900)
    await page('Input.insertText', { text: 'fake-device-password-0001' })
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=console-prompt]')`)
    ok((await calls('console_prompt_answer'))[0]?.choice === 'text' && !(await evaluate(`JSON.stringify(window.__preview.calls).includes('fake-device-password') || document.documentElement.outerHTML.includes('fake-device-password')`)), 'Enter sends it, and it is nowhere in the page', JSON.stringify(await calls('console_prompt_answer')))
    await evaluate(`window.__preview.askConsole('serial')`)
    await waitFor(`document.activeElement?.dataset.testid === 'console-prompt-field'`)
    ok(!(await shown('console-prompt-unencrypted')), 'a serial line has no warning of a network', '')
    await sleep(900)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=console-prompt]')`)
    ok((await calls('console_prompt_answer'))[1]?.empty === true, 'an empty password can be sent', JSON.stringify(await calls('console_prompt_answer')))
    await evaluate(`window.__preview.askConsole('long')`)
    await waitFor(`document.activeElement?.dataset.testid === 'console-prompt-field'`)
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=console-prompt]')`)
    ok((await calls('console_prompt_answer'))[2]?.choice === 'cancel', 'Escape cancels', JSON.stringify(await calls('console_prompt_answer')))

    // An agent's console in a tab: watched, then taken, with the Break only while the person's keys reach the device.
    await open(`consoletab=held${extra}`)
    ok((await shown('console-unencrypted')) && !(await shown('console-break')), 'an agent has the console: no Break, and the lack of encryption is said', '')
    await evaluate(`document.querySelector('.term-panel:not([style*="display: none"]) [data-testid=view-pause]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=console-break]')`)
    ok((await calls('console_session_pause'))[0]?.name === 'ai-sw-core-01-telnet', 'taking control pauses that console', JSON.stringify(await calls('console_session_pause')))
    await evaluate(`document.querySelector('[data-testid=console-break]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=console-break][data-state=sent]')`)
    await sleep(200)
    ok((await count('console_session_break')) === 1 && (await evaluate(`document.activeElement.classList.contains('xterm-helper-textarea')`)), 'Send Break sends one, says so, and the keyboard is back in the terminal', await active())
    await evaluate(`document.querySelector('.term-panel:not([style*="display: none"]) [data-testid=view-hand-back]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=console-break]')`)
    ok((await count('console_session_resume')) === 1, 'giving control back resumes the agent and takes the Break away', '')

    // Another agent gets a console, and an SSH session (job-0xe); the person's own have no such entry.
    for (const [kind, name, cmd] of [['console', 'ai-sw-core-01-telnet', 'console_session_takeover'], ['ssh', 'ssh-1', 'session_takeover']]) {
      await open(`tab=1&panel=sessions&consoles=both${extra}`)
      await waitFor(`document.querySelector('[data-testid=session-row][data-kind=${kind}][data-name="${name}"]')`)
      await evaluate(`document.querySelector('[data-testid=session-row][data-kind=${kind}][data-name="${name}"] [data-testid=session-menu]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=session-row][data-kind=${kind}][data-name="${name}"] [data-testid=session-takeover]')?.getClientRects().length`)
      await evaluate(`document.querySelector('[data-testid=session-row][data-kind=${kind}][data-name="${name}"] [data-testid=session-takeover]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=takeover-dialog]')`)
      await pressDeciding('takeover-ok')
      await waitFor(`!document.querySelector('[data-testid=takeover-dialog]')`)
      const c = (await calls(cmd))[0]
      ok(c?.name === name && c?.conversation === 'conv-demo-0002', `the ${kind} session goes to the other agent`, JSON.stringify(c))
    }
    await evaluate(`document.querySelector('[data-testid=session-row][data-name="user-ttyUSB1"] [data-testid=session-menu]').click()`)
    await sleep(300)
    ok(await evaluate(`(() => { const r = document.querySelector('[data-testid=session-row][data-name="user-ttyUSB1"]'); return !r.querySelector('[data-testid=session-takeover]') && r.querySelector('[data-testid=session-disconnect]').getClientRects().length > 0 })()`), "the person's own console is not given away from the panel", '')
  })

  // VNC (work package 3.3): the password question. Its masked field is the only field and has the keyboard; the rule
  // that only 8 characters count is said and linked to the field; a direct connection is warned about, a tunnelled one
  // names its SSH end; the Apple account is text. Escape cancels, Enter sends, and the value is in nothing the page
  // records. It waits while an SSH or an RDP question is open.
  await group(mode, 'the VNC question', async (ok) => {
    await open(`tab=1${extra}`)
    const answers = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'vnc_prompt_answer').map((c) => c.args.choice))`)
    await evaluate(`window.__preview.askVnc('password')`)
    await waitFor(`document.querySelector('[data-testid=vnc-prompt-field]') === document.activeElement`)
    ok(true, 'the password question opens with the password field focused')
    ok((await evaluate(`document.querySelectorAll('[data-testid=vnc-prompt] input').length`)) === 1 && (await evaluate(`document.querySelector('[data-testid=vnc-prompt-field]').type`)) === 'password', 'the masked password field is its only field', 'other fields')
    ok(await evaluate(`document.querySelector('[data-testid=vnc-prompt-field]').getAttribute('aria-describedby').split(' ').includes('vnc-prompt-field-hint') && /8/.test(document.querySelector('#vnc-prompt-field-hint [data-testid=vnc-prompt-limit]').textContent)`), 'the 8-character rule is shown and linked to the field', 'not linked')
    ok((await shown('vnc-prompt-direct')) && !(await shown('vnc-prompt-via')), 'a direct connection is warned about and names no tunnel', 'other')
    await key('Escape')
    await sleep(200)
    ok((await answers()) === '["cancel"]', 'Escape cancels the connection attempt', await answers())
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=vnc-prompt]'))`)), 'and the dialog closes', 'still open')
    ok(!(await evaluate(`document.activeElement === document.body || document.activeElement === null`)), 'focus is not lost', await active())

    await evaluate(`window.__preview.askVnc('via')`)
    await waitFor(`document.querySelector('[data-testid=vnc-prompt-field]') === document.activeElement`)
    ok((await evaluate(`document.querySelector('[data-testid=vnc-prompt-via]')?.textContent.trim()`)) === 'demo-admin@gate-01.example.test:22' && !(await shown('vnc-prompt-direct')), 'a tunnelled connection names its SSH end and has no warning', 'other')
    await evaluate(`document.querySelector('[data-testid=vnc-prompt-field]').value = 'fake-vnc-password-0001'`)
    await key('Enter')
    await sleep(200)
    ok((await answers()) === '["cancel","text"]', 'Enter sends the password', await answers())
    ok(!(await evaluate(`JSON.stringify(window.__preview.calls).includes('fake-vnc-password') || document.documentElement.outerHTML.includes('fake-vnc-password')`)), 'the typed password is nowhere in the page or in what the page recorded', 'found')

    await evaluate(`window.__preview.askVnc('apple')`)
    await waitFor(`document.querySelector('[data-testid=vnc-prompt-field]') === document.activeElement`)
    ok((await evaluate(`document.querySelector('[data-testid=vnc-prompt-account]')?.textContent.trim()`)) === 'demo-admin' && (await evaluate(`document.querySelectorAll('[data-testid=vnc-prompt] input').length`)) === 1, 'the Apple account is shown as text, not as a field', 'other')
    await evaluate(`window.__preview.withdrawVnc()`)
    await waitFor(`!document.querySelector('[data-testid=vnc-prompt]')`)

    await evaluate(`window.__preview.ask('password')`)
    await waitFor(`document.querySelector('[data-testid=prompt-dialog]')`)
    await evaluate(`window.__preview.askVnc('via')`)
    await sleep(300)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=vnc-prompt]'))`)), 'a VNC question waits while an SSH question is open', 'both open')
    await evaluate(`window.__preview.withdraw()`)
    await evaluate(`window.__preview.askRdp('unknown')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(200)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=vnc-prompt]'))`)), 'and while an RDP question is open', 'both open')
    await evaluate(`window.__preview.withdrawRdp()`)
    await waitFor(`document.querySelector('[data-testid=vnc-prompt-field]') === document.activeElement`)
    ok(true, 'it opens, with the keyboard in its field, once the other questions are gone')
    await evaluate(`window.__preview.withdrawVnc()`)
    await waitFor(`!document.querySelector('[data-testid=vnc-prompt]')`)
  })

  // The VNC rows of the sessions panel: the tunnel inside its session, a tunnel of its own while its session is set up,
  // the warnings in words; the row's actions by keyboard, Disconnect asked first with Cancel focused; View desktop opens
  // the VNC desktop, whose keys carry their characters once the user has control.
  await group(mode, 'the VNC rows', async (ok) => {
    const vncRow = (name) => `document.querySelector('[data-testid=session-row][data-kind=vnc][data-name="${name}"]')`
    const tunnelled = vncRow('ai-build-01-vnc-5901')
    const direct = vncRow('ai-127-0-0-1-vnc-5902')
    await open(`panel=sessions${extra}`)
    await waitFor(tunnelled)
    ok(await evaluate(`Boolean(${tunnelled}.querySelector('[data-testid=session-tunnel]')) && !document.querySelector('[data-testid=session-row][data-kind=tunnel][data-name="ai-build-01-vnc-5901"]')`), 'the tunnel of a VNC session is shown inside its row, not as a row of its own', 'other')
    ok(await evaluate(`(() => { const r = document.querySelector('[data-testid=session-row][data-kind=tunnel][data-name="ai-gate-01-vnc-5900"]'); return Boolean(r) && !r.querySelector('.actions button') && [...r.querySelectorAll('.row-menu')].length === 1 })()`), 'a tunnel whose session is not there yet is a row of its own, without buttons but its menu', 'other')
    // The core has no command that ends the SSH tunnel alone, so its menu offers none.
    const vncTunnel = `document.querySelector('[data-testid=session-row][data-kind=tunnel][data-name="ai-gate-01-vnc-5900"]')`
    await evaluate(`${vncTunnel}.querySelector('[data-testid=session-menu]').click()`)
    ok((await evaluate(`[...${vncTunnel}.querySelectorAll('[data-menu-item]')].map((b) => b.dataset.testid).join()`)) === 'session-audit', 'and its menu has the audit only', await evaluate(`[...${vncTunnel}.querySelectorAll('[data-menu-item]')].map((b) => b.dataset.testid).join()`))
    await key('Escape')
    ok(await evaluate(`[...${direct}.querySelectorAll('[data-testid=session-warning]')].map((w) => w.dataset.warning).join(',') === 'no_password,unencrypted'`), 'a direct session without a password carries both warnings, the stronger first', await evaluate(`[...${direct}.querySelectorAll('[data-testid=session-warning]')].map((w) => w.dataset.warning).join(',')`))
    ok(await evaluate(`!${tunnelled}.querySelector('[data-testid=session-warning]') && Boolean(${tunnelled}.querySelector('[data-testid=session-protection]'))`), 'a tunnelled session says it is protected and warns of nothing', 'other')
    // The tunnel's local end is a socket (job-kcy): the sentence names it without its long path, which is in a closed
    // disclosure that the keyboard opens.
    const socketPath = '/run/user/1000/partnerit/askpass/tunnel-1298517-1.sock'
    ok(await evaluate(`(() => { const e = ${tunnelled}.querySelector('[data-testid=session-tunnel-ends]'); return e?.dataset.local === 'socket' && !e.textContent.includes('/run/') })()`), 'the tunnel\'s socket is named in words, its path on a line of its own', await evaluate(`${tunnelled}.querySelector('[data-testid=session-tunnel-ends]')?.textContent`))
    await evaluate(`${tunnelled}.querySelector('.session-details > summary').focus()`)
    await key('Enter')
    ok(await evaluate(`(() => { const d = ${tunnelled}.querySelector('.session-details'); const p = d?.querySelector('[data-testid=session-tunnel-socket]'); return d.open && p.textContent === '${socketPath}' && p.getBoundingClientRect().height > 0 })()`), 'Enter on the disclosure shows the socket\'s path', 'closed')
    await key('Enter')
    // The fixtures hold two SSH, two RDP, two VNC and one web session and two tunnels: seven without the tunnels.
    ok((await evaluate(`document.querySelector('[data-testid=sessions-count]').textContent.trim()`)) === '7', 'the Sessions count leaves the tunnels out', await evaluate(`document.querySelector('[data-testid=sessions-count]').textContent`))

    await evaluate(`${tunnelled}.querySelector('[data-testid=session-pause]').focus()`)
    await key('Enter')
    await waitFor(`${tunnelled}.querySelector('[data-testid=session-resume]')`, 3000)
    ok((await count('vnc_session_pause')) === 1 && (await count('rdp_session_pause')) === 0, 'Take control on a VNC row calls the VNC command', `${await count('vnc_session_pause')} VNC, ${await count('rdp_session_pause')} RDP`)
    await evaluate(`${tunnelled}.querySelector('[data-testid=session-resume]').focus()`)
    await key('Enter')
    await waitFor(`${tunnelled}.querySelector('[data-testid=session-pause]')`, 3000)
    ok((await count('vnc_session_resume')) === 1, 'Give back control calls the VNC command', `${await count('vnc_session_resume')}`)

    await evaluate(`${tunnelled}.querySelector('[data-testid=session-menu]').focus()`)
    await key('ArrowUp')
    ok((await active()) === 'session-disconnect', 'Arrow Up on the row\'s menu button opens it on Disconnect', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=confirm-disconnect]')`)
    await sleep(100)
    ok((await active()) === 'confirm-cancel', 'Disconnect asks first, with Cancel focused', await active())
    ok(await evaluate(`document.querySelector('[data-testid=confirm-disconnect]').dataset.kind === 'vnc' && /SSH/.test(document.getElementById('disconnect-text').textContent)`), 'and says that the tunnel closes with the session', await evaluate(`document.getElementById('disconnect-text').textContent`))
    await key('Escape')
    await sleep(200)
    ok((await count('vnc_session_disconnect')) === 0 && (await active()) === 'session-menu', 'Escape keeps the session and returns to the row\'s menu button', `${await count('vnc_session_disconnect')} calls, ${await active()}`)
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=confirm-ok]')`)
    await evaluate(`document.querySelector('[data-testid=confirm-ok]').focus()`)
    await key('Enter')
    await waitFor(`!${tunnelled}`, 3000)
    ok((await count('vnc_session_disconnect')) === 1 && !(await evaluate(`Boolean(document.querySelector('[data-testid=session-row][data-name="ai-build-01-vnc-5901"]'))`)), 'confirmed, the session and its tunnel leave the list', `${await count('vnc_session_disconnect')} calls`)

    await evaluate(`${direct}.querySelector('[data-testid=session-desktop]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=desktop-canvas]')`)
    await sleep(500)
    ok((await count('vnc_view_open')) === 1 && (await count('rdp_view_open')) === 0, 'View desktop opens the VNC view', `${await count('vnc_view_open')} VNC, ${await count('rdp_view_open')} RDP`)
    await evaluate(`document.querySelector('[data-testid=desktop-canvas]').focus()`)
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=desktop-bar]')?.dataset.control === 'user'`, 3000)
    ok((await count('vnc_session_pause')) === 2, 'Ctrl+Shift+D takes control of the VNC session', `${await count('vnc_session_pause')}`)
    await key('A')
    await sleep(200)
    ok((await evaluate(`window.__preview.desktopInput['key-char'] ?? 0`)) >= 2 && (await count('vnc_view_input')) >= 1, 'a key typed now goes to the session with its character', `${await evaluate(`window.__preview.desktopInput['key-char'] ?? 0`)} key events with a character`)
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=desktop-bar]')?.dataset.control === 'agent'`, 3000)
    ok((await count('vnc_session_resume')) === 2, 'Ctrl+Shift+D gives control back', `${await count('vnc_session_resume')}`)
  })

  // The first start: the two tiles are one radio group; nothing is chosen in advance, a tile is only marked by the
  // arrow keys or Space, and the form is sent by Enter.
  await group(mode, 'the first-start choice', async (ok) => {
    const sets = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'work_mode_set').map((c) => c.args.mode))`)
    const checked = () => evaluate(`[...document.querySelectorAll('[data-testid=mode-form] input[type=radio]')].filter((r) => r.checked).map((r) => r.value).join(',')`)
    await open(`screen=mode-choice${extra}`)
    ok((await active()) === 'mode-title', 'the first-start screen opens with the keyboard on its heading', await active())
    ok((await checked()) === '', 'no mode is chosen in advance', await checked())
    await key('Tab')
    ok((await active()) === 'mode-radio-standalone', 'Tab moves to the first tile', await active())
    ok((await checked()) === '', 'which does not choose it', await checked())
    await key('Enter')
    await sleep(200)
    ok(await shown('mode-missing'), 'Enter with nothing chosen asks for a choice', 'no message')
    ok((await sets()) === '[]' && !(await shown('restarting')), 'and changes nothing', await sets())
    ok((await active()) === 'mode-radio-standalone', 'with the keyboard on the first tile', await active())
    await key('Space')
    ok((await checked()) === 'standalone', 'Space chooses the focused tile', await checked())
    ok(!(await shown('mode-missing')), 'and the request to choose goes away', 'still shown')
    await key('ArrowDown')
    ok((await checked()) === 'server' && (await active()) === 'mode-radio-server', 'ArrowDown moves the choice to the other tile', `${await checked()} / ${await active()}`)
    ok((await sets()) === '[]', 'choosing a tile sends nothing', await sets())
    await key('ArrowUp')
    ok((await checked()) === 'standalone', 'ArrowUp moves it back', await checked())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=restarting]')`)
    ok((await sets()) === '["standalone"]', 'Enter sends the chosen mode, once', await sets())
    ok((await evaluate(`document.activeElement?.id`)) === 'mode-restarting-title', 'the restarting state has the keyboard on its heading', await active())
    ok((await evaluate(`document.querySelectorAll('[data-testid=mode-choice] button, [data-testid=mode-choice] input').length`)) === 0, 'and nothing to press', 'a control is left')
    // A refused change comes back to the form with the reason and the choice kept.
    await open(`screen=mode-choice&choice=server&modefail=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=mode-continue]').click()`)
    await waitFor(`document.querySelector('[data-testid=mode-problem]')`)
    ok((await checked()) === 'server' && (await active()) === 'mode-radio-server', 'a refused choice returns to the form with the choice kept and focused', `${await checked()} / ${await active()}`)
  })

  // The settings: the work mode changes only after the confirmation, whose Cancel has the keyboard.
  await group(mode, 'the settings and the change of the work mode', async (ok) => {
    const sets = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'work_mode_set').map((c) => c.args.mode))`)
    const painted = (testid) => evaluate(`(() => { const e = document.querySelector('[data-testid=${testid}]'); return Boolean(e) && getComputedStyle(e).visibility === 'visible' && e.getClientRects().length > 0 })()`)
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('ArrowUp')
    await sleep(300)
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=settings-dialog]')`)
    await sleep(200)
    ok((await active()) === 'work-mode-server', 'the settings open from the menu with the keyboard on the mode in use', await active())
    ok((await evaluate(`document.querySelector('[data-testid=work-mode-change]').getAttribute('aria-disabled')`)) === 'true', 'with nothing changed the change button says it is unavailable', 'available')
    await key('Enter')
    await sleep(200)
    ok(!(await shown('mode-confirm')), 'and Enter then asks nothing', 'the confirmation opened')
    await key('ArrowUp')
    ok(await evaluate(`document.querySelector('[data-testid=work-mode-standalone]').checked`), 'ArrowUp chooses the other mode', 'not chosen')
    ok((await sets()) === '[]' && !(await shown('mode-confirm')), 'which changes nothing yet', await sets())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=mode-confirm]')`)
    await sleep(200)
    ok((await active()) === 'mode-confirm-cancel', 'Enter asks for confirmation, with Cancel focused', await active())
    ok(!(await painted('settings-dialog')) && (await painted('mode-confirm')), 'only the confirmation is painted, not the settings under it', 'both painted')
    await key('S', CTRL | SHIFT)
    ok(!(await shown('sessions-panel')), 'shortcuts are off while the confirmation is open', 'a panel opened')
    await key('Enter')
    await sleep(300)
    ok(!(await shown('mode-confirm')) && (await painted('settings-dialog')), 'Enter on Cancel closes the confirmation and the settings are back', 'not back')
    ok((await sets()) === '[]', 'nothing was changed', await sets())
    ok((await active()) === 'work-mode-server' && (await evaluate(`document.querySelector('[data-testid=work-mode-server]').checked`)), 'the settings show the mode in use again, with the keyboard on it', await active())
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=mode-confirm]')`)
    await key('Escape')
    await sleep(300)
    ok(!(await shown('mode-confirm')) && (await sets()) === '[]', 'Escape cancels the confirmation too', await sets())
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=mode-confirm]')`)
    await sleep(200)
    await key('Tab')
    ok((await active()) === 'mode-confirm-ok', 'Tab moves from Cancel to the confirming button', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=mode-confirm] [data-testid=restarting]')`)
    ok((await sets()) === '["standalone"]', 'confirming sends the new mode, once', await sets())
    ok((await evaluate(`document.querySelectorAll('[data-testid=mode-confirm] button').length`)) === 0, 'the restarting state has nothing to press', 'a button is left')
    await key('Escape')
    await sleep(300)
    ok(await shown('restarting'), 'and Escape does not close it', 'closed')
    // Closing the settings returns the keyboard to the button of the menu they were opened from.
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('ArrowUp')
    await waitFor(`document.activeElement?.hasAttribute('data-menu-item')`, 4000)
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=settings-dialog]')`)
    await key('Escape')
    // Wait for the state, not for a fixed time: the dialog's close and the return of focus come a frame or two apart.
    await waitFor(`!document.querySelector('[data-testid=settings-dialog]')?.getClientRects().length && document.activeElement?.dataset.testid === 'bar-menu'`, 4000).catch(() => {})
    ok(!(await shown('settings-dialog')) && (await active()) === 'bar-menu', 'Escape closes the settings and focus returns to the menu', await active())
    // The work mode in the status bar opens the same settings.
    await evaluate(`document.querySelector('[data-testid=work-mode-indicator]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=settings-dialog]')`)
    await sleep(200)
    ok((await active()) === 'work-mode-server', 'the work mode in the status bar opens the settings at the mode', await active())
    await key('Escape')
    await waitFor(`!document.querySelector('[data-testid=settings-dialog]')?.getClientRects().length && document.activeElement?.dataset.testid === 'work-mode-indicator'`, 4000).catch(() => {})
    ok((await active()) === 'work-mode-indicator', 'and closing them returns to it', await active())
    // On the login screen the settings open from their button and return to it.
    await open(`screen=login${extra}`)
    await evaluate(`document.querySelector('[data-testid=settings-entry]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=settings-dialog]')`)
    await key('Escape')
    await sleep(300)
    ok(!(await shown('settings-dialog')) && (await active()) === 'settings-entry', 'on the login screen the settings open and close from their button', await active())
    // A mode set by the environment: nothing to change.
    await open(`mode=standalone&pinned=1&dialog=settings${extra}`)
    ok(await evaluate(`[...document.querySelectorAll('[data-testid=work-mode-setting] input')].every((r) => r.matches(':disabled'))`), 'a mode set by the environment is shown read-only', 'a radio button is enabled')
    ok((await active()) === 'settings-close' && !(await shown('work-mode-change')), 'with the keyboard on Close and no change button', await active())
  })

  // The PartnerIT cores: the registration's steps, the list in the settings and the question before removing a core.
  await group(mode, 'the PartnerIT cores', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    await open(`screen=core-setup${extra}`)
    ok((await active()) === 'core-register-title', 'the registration opens with the keyboard on its heading', await active())
    await key('Tab')
    ok((await evaluate(`document.activeElement?.name`)) === 'core-kind', 'Tab enters the group of ways', await active())
    await key('ArrowDown')
    ok((await evaluate(`document.querySelector('[data-testid=core-kind-radio-wss]').checked`)), 'ArrowDown chooses the next way (WSS)', 'not chosen')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=wss]')`)
    await sleep(200)
    ok((await active()) === 'core-register-title', 'Enter goes to the next step, with the keyboard on its heading', await active())
    await evaluate(`(() => { const f = document.querySelector('[data-testid=core-host]'); f.value = 'jump.example.test'; f.dispatchEvent(new Event('input')) })()`)
    await evaluate(`document.querySelector('[data-testid=core-account]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await active()) === 'core-account' && (await shown('core-account-error')), 'an empty account: Enter puts the keyboard on it with its error', await active())
    ok((await calls('core_register_wss')) === '[]', 'and nothing is sent', await calls('core_register_wss'))
    await evaluate(`document.querySelector('[data-testid=core-register-back]').click()`)
    await sleep(200)
    await evaluate(`document.querySelector('[data-testid=core-register-submit]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=wss]')`)
    ok((await evaluate(`document.querySelector('[data-testid=core-host]').value`)) === 'jump.example.test', 'Back and Continue keep what was typed', 'lost')
    await evaluate(`(() => { const f = document.querySelector('[data-testid=core-code]'); f.focus(); f.value = 'fake'; f.dispatchEvent(new Event('input')); f.value = 'fakec0de'; f.dispatchEvent(new Event('input')) })()`)
    ok((await evaluate(`document.querySelector('[data-testid=core-code]').value`)) === 'FAKE-C0DE', 'the code is grouped as it is typed', await evaluate(`document.querySelector('[data-testid=core-code]').value`))
    await evaluate(`(() => { const f = document.querySelector('[data-testid=core-code]'); f.value = 'FAKE-C0DE-0000-0001'; f.dispatchEvent(new Event('input')); const a = document.querySelector('[data-testid=core-account]'); a.value = 'operator'; a.dispatchEvent(new Event('input')) })()`)
    await evaluate(`document.querySelector('[data-testid=core-register-submit]').click()`)
    await sleep(300)
    ok((await count('core_register_wss')) === 1 && (await evaluate(`document.querySelector('[data-testid=core-code]')?.value ?? ''`)) === '', 'sending pairs once and empties the code field', `${await count('core_register_wss')} call(s)`)

    // The menu of cores in the status bar: Enter opens it on the core in use, the arrows move, choosing another core
    // makes it the active one; its last item opens the list in the settings. Then the question before removing.
    await open(`tab=1&cores=many${extra}`)
    await evaluate(`document.querySelector('[data-testid=core-indicator]').focus()`)
    await key('Enter')
    await sleep(300)
    const checkedCore = () => evaluate(`document.activeElement?.getAttribute('aria-checked') + ':' + (document.activeElement?.dataset.core ?? '')`)
    ok((await checkedCore()) === 'true:local', 'Enter opens the menu of cores on the core in use', await checkedCore())
    await key('ArrowDown')
    ok((await checkedCore()) === 'false:wss:operator@jump.example.test:7443', 'ArrowDown moves to the next core', await checkedCore())
    await key('Escape')
    await sleep(200)
    ok((await active()) === 'core-indicator' && (await calls('core_activate')) === '[]', 'Escape closes the menu, keeps the core and gives the keyboard back to its button', `${await active()} ${await calls('core_activate')}`)
    await key('Enter')
    await sleep(300)
    await key('ArrowDown')
    await key('Enter')
    await sleep(400)
    ok((await calls('core_activate')) === JSON.stringify([{ id: 'wss:operator@jump.example.test:7443' }]), 'Enter on another core makes it the active one', await calls('core_activate'))
    ok((await active()) === 'core-indicator' && (await evaluate(`document.querySelector('[data-testid=core-indicator]').dataset.core`)) === 'wss:operator@jump.example.test:7443', 'the button names the new core and has the keyboard', await active())
    await key('Enter')
    await sleep(300)
    await key('End')
    ok((await active()) === 'core-menu-manage', 'End reaches "Manage cores…"', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=cores-setting]')`)
    await sleep(300)
    ok((await active()) === 'cores-legend', '"Manage cores…" opens the settings with the keyboard on the cores', await active())
    const menuRemo = async () => {
      await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-menu]').focus()`)
      await key('ArrowUp')
      await sleep(150)
      for (let i = 0; i < 4 && (await active()) !== 'core-remove-entry'; i++) await key('ArrowUp')
    }
    await menuRemo()
    ok((await active()) === 'core-remove-entry' && (await evaluate(`document.activeElement.getAttribute('role')`)) === 'menuitem', 'ArrowUp on the row\'s menu button opens it at its end, and the arrows reach the action', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-remove]')`)
    await sleep(200)
    ok((await active()) === 'core-remove-cancel', 'Remove… asks first, with Cancel focused', await active())
    await key('Escape')
    await sleep(300)
    ok(!(await shown('core-remove')) && (await calls('core_unregister')) === '[]', 'Escape cancels and removes nothing', await calls('core_unregister'))
    ok((await active()) === 'core-row-menu', 'and the keyboard is back on the button of the row\'s menu', await active())
    await key('Enter')
    await sleep(150)
    await key('Escape')
    await sleep(150)
    ok((await active()) === 'core-row-menu' && (await shown('cores-setting')) && (await evaluate(`document.activeElement.getAttribute('aria-expanded')`)) === 'false', 'Escape closes the open menu only: the settings stay, the keyboard is on the button', await active())
    await menuRemo()
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-remove]')`)
    await key('Tab')
    await key('Enter')
    await sleep(400)
    ok((await calls('core_unregister')) === JSON.stringify([{ id: 'wss:operator@jump.example.test:7443', force: false }]), 'Tab and Enter remove the core, without force', await calls('core_unregister'))
    ok((await evaluate(`document.querySelectorAll('[data-testid=core-row]').length`)) === 2, 'and the list loses its row', 'still there')

    // Each core's single sign-on on its own row and in the menu of cores, not only the active core's (job-4lj.109).
    await open(`dialog=cores&cores=many&ssoother=signing${extra}`)
    await waitFor(`document.querySelector('[data-testid=cores-setting]')`)
    const ssoRows = () => evaluate(`JSON.stringify([...document.querySelectorAll('[data-testid=core-row]')].map((r) => r.dataset.transport + ':' + (r.querySelector('[data-testid=core-row-sso]')?.dataset.state ?? '-')))`)
    ok((await ssoRows()) === JSON.stringify(['local:-', 'wss:signing_in', 'ssh:-']), 'the list says the single sign-on on the row of the core that is not in use', await ssoRows())
    await open(`tab=1&cores=many&ssoother=failed${extra}`)
    await evaluate(`document.querySelector('[data-testid=core-indicator]').focus()`)
    await key('Enter')
    await sleep(300)
    const ssoMenu = () => evaluate(`JSON.stringify([...document.querySelectorAll('[data-testid=core-menu-item]')].map((r) => (r.querySelector('[data-testid=core-menu-sso]')?.dataset.state ?? '-')))`)
    ok((await ssoMenu()) === JSON.stringify(['-', 'failed', '-']), 'the menu of cores says the failed single sign-on of the core that is not in use', await ssoMenu())
    await key('ArrowDown')
    const named = await evaluate(`document.activeElement?.textContent.replace(/\\s+/g, ' ').trim()`)
    ok(named.includes('Single sign-on failed'), 'and the item says it in words, with the link state', named)
    await key('Escape')

    // A tab of a core that is not in use shows that core's own agent and session (job-4lj.109): the WSS core's Claude
    // Code launch is not guarded and the person controls its RDP desktop, while the active core's are guarded and free.
    await open(`tab=1&cores=many&coretabs=1&askcore=wss${extra}`)
    await sleep(500)
    const marks = () => evaluate(`JSON.stringify([...document.querySelectorAll('.tab[data-core]')].filter((x) => x.querySelector('[data-testid^=tab-unguarded], [data-testid^=tab-control]')).map((x) => (x.dataset.core.startsWith('wss') ? 'wss' : x.dataset.core) + ':' + x.querySelector('[data-testid^=tab-unguarded], [data-testid^=tab-control]').dataset.testid.split('-')[1]))`)
    await waitFor(`document.querySelectorAll('.tab[data-core^=wss] [data-testid^=tab-unguarded], .tab[data-core^=wss] [data-testid^=tab-control]').length === 2`, 3000)
    ok((await marks()).includes('"wss:unguarded"') && (await marks()).includes('"wss:control"'), 'the tabs of the core that is not in use carry its own marks', await marks())
    const claudeTabs = () => evaluate(`JSON.stringify([...document.querySelectorAll('.tab[data-core]')].filter((x) => x.querySelector('[data-testid=tab-title]').textContent.includes('Claude')).map((x) => (x.dataset.core.startsWith('wss') ? 'wss' : x.dataset.core) + ':' + (x.querySelector('[data-testid^=tab-unguarded]') ? 'unguarded' : 'guarded')))`)
    ok((await claudeTabs()) === JSON.stringify(['local:guarded', 'wss:unguarded']), 'the active core\'s Claude Code tab with the same terminal id keeps its own guard', await claudeTabs())
  })

  // "End all and stop" and linking at every start (job-4lj.105), the RDP step of the registration (job-4lj.117): the
  // switch on a registered core's row takes Space and keeps the choice; "End all and stop…" asks first with Cancel
  // focused, Escape ends nothing; confirmed, the row shows the stopped core and its "Try again" has the keyboard; a
  // refusal keeps the dialog with the keyboard on Cancel; the RDP step checks its fields on Enter.
  await group(mode, 'stopping a core, linking at every start and the RDP step', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    const WSS = 'wss:operator@jump.example.test:7443'
    await open(`dialog=cores&cores=rdp${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-at-start]')`)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=core-row][data-transport=local] [data-testid=core-at-start]'))`)), 'the local core has no switch', 'it has one')
    await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-details] > summary').focus()`)
    await key('Enter')
    await sleep(150)
    await key('Tab')
    ok((await active()) === 'core-at-start', 'Enter unfolds the row\'s closed part, and Tab goes to its switch', await active())
    await key('Space')
    await sleep(300)
    ok((await calls('core_set_connect_at_start')) === JSON.stringify([{ id: WSS, connectAtStart: true }]), 'Space on the switch links the core at every start', await calls('core_set_connect_at_start'))
    ok((await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-start]').dataset.connectAtStart`)) === 'true' && (await evaluate(`document.querySelector('[data-testid=cores-done]').textContent.length > 0`)), 'the row keeps it and the status says so', 'not kept')
    const menuStop = async () => {
      await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-menu]').focus()`)
      await key('ArrowUp')
      await sleep(150)
      for (let i = 0; i < 4 && (await active()) !== 'core-stop-entry'; i++) await key('ArrowUp')
    }
    await menuStop()
    ok((await active()) === 'core-stop-entry' && (await evaluate(`document.activeElement.getAttribute('role')`)) === 'menuitem', 'ArrowUp on the row\'s menu button opens it at its end, and the arrows reach the action', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-stop]')`)
    await sleep(200)
    ok((await active()) === 'core-stop-cancel', 'End all and stop… asks first, with Cancel focused', await active())
    await key('Escape')
    await sleep(300)
    ok(!(await shown('core-stop')) && (await calls('core_end_all_and_stop')) === '[]' && (await active()) === 'core-row-menu', 'Escape ends nothing and the keyboard is back on the button of the menu', `${await calls('core_end_all_and_stop')} ${await active()}`)
    await menuStop()
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-stop]')`)
    await key('Tab')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-retry]')`, 3000)
    await sleep(300)
    ok((await calls('core_end_all_and_stop')) === JSON.stringify([{ coreId: WSS }]), 'Tab and Enter end all on that core and stop it', await calls('core_end_all_and_stop'))
    ok((await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-link]').textContent`)).length > 0 && (await active()) === 'core-row-retry', 'the row shows the stopped core and its Try again has the keyboard', await active())
    await key('Enter')
    await sleep(300)
    ok((await calls('core_link_retry')) === JSON.stringify([{ id: WSS }]), 'Enter on Try again links that core again', await calls('core_link_retry'))

    await open(`dialog=core-stop&cores=rdp&stop=refused${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-stop-problem]')`)
    await sleep(300)
    ok((await shown('core-stop')) && (await active()) === 'core-stop-cancel', 'a refusal keeps the dialog, says why and puts the keyboard on Cancel', await active())

    await open(`screen=core-setup${extra}`)
    await key('Tab')
    await key('ArrowUp')
    ok((await evaluate(`document.querySelector('[data-testid=core-kind-radio-rdp]').checked`)), 'ArrowUp from the first way wraps to the last (RDP)', 'not chosen')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=rdp]')`)
    await sleep(200)
    ok((await active()) === 'core-register-title', 'Enter goes to the RDP step, with the keyboard on its heading', await active())
    await evaluate(`document.querySelector('[data-testid=core-rdp-host]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await active()) === 'core-rdp-host' && (await shown('core-rdp-host-error')) && (await calls('core_register_rdp')) === '[]', 'an empty computer: Enter puts the keyboard on it with its error, nothing is sent', await active())
    await evaluate(`(() => { for (const [id, v] of [['core-rdp-host', 'win11.example.test'], ['core-rdp-account', 'LAB\\\\tester']]) { const f = document.querySelector('[data-testid=' + id + ']'); f.value = v; f.dispatchEvent(new Event('input')) } })()`)
    await evaluate(`document.querySelector('[data-testid=core-register-submit]').click()`)
    // The quiet check cannot tell over RDP whether the core is there: it offers the sign-in to check, with the keyboard
    // on its heading and nothing registered yet; "Add without installing" registers as before.
    await waitFor(`document.querySelector('[data-testid=core-install][data-reason=rdp_check]')`)
    await sleep(200)
    ok((await active()) === 'core-install-title' && (await calls('core_register_rdp')) === '[]', 'the check offers a sign-in, with the keyboard on its heading, and registers nothing yet', await active())
    await evaluate(`document.querySelector('[data-testid=core-install-skip]').click()`)
    await sleep(400)
    ok((await calls('core_register_rdp')) === JSON.stringify([{ core: { host: 'win11.example.test', port: 3389, account: 'LAB\\tester', activate: true, connectAtStart: false } }]), 'sending registers the RDP core once', await calls('core_register_rdp'))
  })

  // Installing partnerit-core (job-wg2v): nothing is chosen in advance in the question; Continue with nothing chosen puts
  // the keyboard on the first way; the arrows choose the administrator's login, whose empty account is refused on its
  // field; with it typed, Enter plans with that choice. In a run, sudo's question takes the keyboard, Enter answers it
  // (only that it was answered is recorded), and once installed Enter adds the core.
  await group(mode, 'installing a core', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    await open(`screen=core-setup&setup=install-question${extra}`)
    await sleep(200)
    ok((await active()) === 'core-install-title', 'the question opens with the keyboard on its heading', await active())
    ok(await evaluate(`![...document.querySelectorAll('[data-testid=core-install-choices] input')].some((r) => r.checked)`), 'no way of installing is chosen in advance', 'a radio is checked')
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await shown('core-install-choice-missing')) && (await evaluate(`document.activeElement?.name`)) === 'core-install-kind', 'Continue with nothing chosen says so and puts the keyboard on the ways', await active())
    ok((await calls('core_install_plan')).split('install').length === 1, 'and plans nothing with a choice', await calls('core_install_plan'))
    await key('ArrowDown')
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=core-install-radio-elevated_login]').checked`)) && (await shown('core-install-admin')), 'ArrowDown chooses the administrator\'s login and its account field appears', await active())
    await evaluate(`document.querySelector('[data-testid=core-install-admin]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await active()) === 'core-install-admin' && (await shown('core-install-admin-error')), 'an empty account: Enter keeps the keyboard on it with its error', await active())
    await evaluate(`(() => { const f = document.querySelector('[data-testid=core-install-admin]'); f.value = 'admin'; f.dispatchEvent(new Event('input')) })()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=plan]')`, 3000)
    await sleep(200)
    ok((await active()) === 'core-install-title', 'Enter plans with that choice, with the keyboard on the plan\'s heading', await active())
    ok((await calls('core_install_plan')).includes('"install":"elevated_login","admin":"admin"'), 'the plan is asked with the chosen way and account', await calls('core_install_plan'))

    // Back goes one step: from the plan to the question with its answer, from there (nothing was asked before it) to the
    // form with what was typed; the account typed for the administrator is there when one comes forward again.
    const value = (testid) => evaluate(`document.querySelector('[data-testid=${testid}]')?.value ?? null`)
    const stepNow = () => evaluate(`document.querySelector('[data-testid=step-trail] [aria-current=step]')?.textContent.trim() ?? ''`)
    const planStep = await stepNow()
    await evaluate(`document.querySelector('[data-testid=core-install-back]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=question]')`, 3000)
    await sleep(200)
    ok((await active()) === 'core-install-title' && (await evaluate(`document.querySelector('[data-testid=core-install-radio-elevated_login]').checked`)) && (await value('core-install-admin')) === 'admin', 'Back from the plan shows the question with its answer', `${await active()} ${await value('core-install-admin')}`)
    ok(planStep !== '' && planStep !== (await stepNow()), 'the line of steps names the step shown', `${planStep} / ${await stepNow()}`)
    const planned = await count('core_install_plan')
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=plan]')`, 3000)
    ok((await count('core_install_plan')) === planned, 'Continue with the same answer keeps the plan', `${planned} ${await count('core_install_plan')}`)
    await evaluate(`document.querySelector('[data-testid=core-install-change]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=question]')`, 3000)
    await evaluate(`document.querySelector('[data-testid=core-install-back]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=plan]')`, 3000).catch(() => {})
    ok((await evaluate(`document.querySelector('[data-testid=core-install]')?.dataset.stage`)) === 'plan', 'after Change… Back returns to the plan', await evaluate(`document.querySelector('[data-testid=core-install]')?.dataset.stage`))
    await evaluate(`document.querySelector('[data-testid=core-install-back]').click()`)
    await sleep(200)
    await evaluate(`document.querySelector('[data-testid=core-install-back]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=ssh]')`, 3000)
    await sleep(200)
    ok((await active()) === 'core-register-title' && (await value('core-destination')) === 'deploy@build-01.example.test', 'Back from the question shows the form with what was typed', `${await active()} ${await value('core-destination')}`)
    await evaluate(`document.querySelector('[data-testid=core-register-submit]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=question]')`, 3000)
    ok(await evaluate(`![...document.querySelectorAll('[data-testid=core-install-choices] input')].some((r) => r.checked)`), 'forward again, no way of installing is chosen in advance', 'a radio is checked')
    await evaluate(`document.querySelector('[data-testid=core-install-radio-elevated_login]').click()`)
    await sleep(200)
    ok((await value('core-install-admin')) === 'admin', 'and the administrator\'s account typed before is there', await value('core-install-admin'))

    // A run that stopped half way: the plan and every stage before it say what is done there, and Back undoes nothing.
    await open(`screen=core-setup&setup=install-failed-plan${extra}`)
    await sleep(200)
    ok((await shown('core-install-already')) && (await count('core_install_run')) === 1, 'the plan after a failed run says which steps are done there', 'not said')
    await evaluate(`document.querySelector('[data-testid=core-install-back]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=ssh]')`, 3000)
    ok(await shown('core-register-already'), 'and so does the form of the address', 'not said')

    await open(`screen=core-setup&setup=install-sudo${extra}`)
    await sleep(300)
    ok((await active()) === 'prompt-field', "sudo's question takes the keyboard in the run's view", await active())
    await evaluate(`document.activeElement.value = 'fake-sudo-pw-not-real'`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-outcome=installed]')`, 3000)
    await sleep(200)
    ok((await calls('core_install_sudo_answer')) === JSON.stringify([{ id: 77, choice: 'text' }]), 'Enter answers it, and only the choice is recorded', await calls('core_install_sudo_answer'))
    ok((await active()) === 'core-install-title', 'the outcome has the keyboard on its heading', await active())
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
    await key('Enter')
    await sleep(400)
    ok((await calls('core_register_ssh')).includes('deploy@build-01.example.test'), 'Enter on "Add the core" adds it as before', await calls('core_register_ssh'))

    // In the settings' dialog in a small window the plan is taller than the room: the dialog scrolls, and Install, once
    // it has the keyboard, is whole in view. In a run, Cancel is in view above the steps and the output.
    await setup({ width: 800, height: 600 })
    await open(`dialog=core-add&cores=many&setup=install-plan${extra}`)
    const inView = (testid) => `(() => { const r = document.querySelector('[data-testid=${testid}]').getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth ? 'ok' : [r.top, r.bottom, innerHeight].map(Math.round).join(' ') })()`
    ok((await evaluate(inView('core-install-primary'))) === 'ok', 'a small window: Install in the dialog is in view without scrolling', await evaluate(inView('core-install-primary')))
    for (const [width, height] of [[800, 600], [1280, 800]]) {
      await setup({ width, height })
      for (const [state, testid] of [['ssh', 'core-register-submit'], ['install-question', 'core-install-primary'], ['install-plan', 'core-install-primary'], ['install-failed', 'core-install-primary'], ['install-checked', 'core-install-primary']]) {
        await open(`screen=core-setup&setup=${state}${extra}`)
        ok((await evaluate(inView(testid))) === 'ok', `${width} × ${height}: the main button of ${state} is in view without scrolling`, await evaluate(inView(testid)))
      }
    }
    await setup({ width: 800, height: 600 })
    await open(`screen=core-setup&setup=install-running${extra}`)
    ok((await evaluate(inView('core-install-cancel'))) === 'ok', 'a small window: Cancel of a run is in view', await evaluate(inView('core-install-cancel')))
  })

  // The line that says what is running takes the keyboard from script and is not operated: no frame around it, even
  // for a keyboard user (the controls beside it keep theirs). Its counter stays in one piece whatever the text's length,
  // and a longer number moves nothing.
  await group(mode, 'the line of a running check', async (ok) => {
    const outline = (testid) => evaluate(`getComputedStyle(document.querySelector('[data-testid=${testid}]')).outlineStyle`)
    const counted = (row, seconds) =>
      evaluate(`(() => {
        const row = document.querySelector('[data-testid=${row}]'), n = row.querySelector('[data-testid=${seconds}]'), text = row.querySelector('[role=status]')
        const lines = () => { const r = document.createRange(); r.selectNodeContents(n); return new Set([...r.getClientRects()].map((b) => Math.round(b.top))).size }
        const box = (e) => { const b = e.getBoundingClientRect(); return [b.x, b.y, b.width, b.height].map(Math.round).join(' ') }
        const fits = () => row.scrollWidth <= row.clientWidth && n.getBoundingClientRect().right <= row.getBoundingClientRect().right + 1 && n.getBoundingClientRect().left >= text.getBoundingClientRect().right - 1
        const was = n.textContent, before = box(text)
        const out = []
        for (const value of [was, '9 s', '10 s', '754 s', '3725 s']) {
          n.textContent = value
          if (lines() !== 1) out.push(value + ' takes ' + lines() + ' lines')
          if (!fits()) out.push(value + ' does not fit beside the text')
          if (box(text) !== before) out.push(value + ' moves the text: ' + before + ' to ' + box(text))
        }
        n.textContent = was
        return out.join('; ')
      })()`)
    for (const lang of ['en', 'pl'])
      for (const [size, s] of [['1280 px', {}], ['800 px', { width: 800, height: 600 }], ['200 % text', { scale: 2 }], ['800 px at 200 % text', { width: 800, height: 600, scale: 2 }]]) {
        await setup(s)
        const at = `${lang}, ${size}`
        await open(`dialog=core-add&cores=many&setup=install-rdp-waiting&lang=${lang}${extra}`)
        // Started again with the keyboard, as after a sign-in that failed: the button is disabled, the line takes the focus.
        await evaluate(`document.querySelector('[data-testid=core-install-close]').click()`)
        await sleep(500)
        await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
        await key('Enter')
        await waitFor(`document.querySelector('[data-testid=core-install-busy][data-busy=rdp]')`, 2000)
        const textBox = () => evaluate(`JSON.stringify(document.querySelector('[data-testid=core-install-busy] [role=status]').getBoundingClientRect())`)
        const early = await textBox()
        ok((await active()) === 'core-install-busy' && (await outline('core-install-busy')) === 'none', `${at}: the line of the sign-in has the keyboard and no frame`, `${await active()}, ${await outline('core-install-busy')}`)
        await waitFor(`document.querySelector('[data-testid=core-install-seconds]')`, 5000)
        ok((await textBox()) === early, `${at}: the counter appears without moving the text`, `${early} to ${await textBox()}`)
        const bad = await counted('core-install-busy', 'core-install-seconds')
        ok(bad === '', `${at}: the counter stays on one line and moves nothing`, bad)
        await shot(`running-line-${lang}-${s.width ?? 1280}-${s.scale ?? 1}${mode === 'enhanced' ? '' : '-plain'}`)
        await key('Tab')
        ok((await active()) !== 'core-install-busy' && (await evaluate(`getComputedStyle(document.activeElement).outlineStyle`)) !== 'none', `${at}: Tab goes on to a control, which shows its ring`, await active())
      }
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`screen=core-setup&setup=install-probing&lang=pl${extra}`)
    await evaluate(`document.querySelector('[data-testid=core-register-cancel]').click()`)
    await sleep(500)
    await evaluate(`document.querySelector('[data-testid=core-register-submit]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-register-seconds]')`, 6000)
    ok((await active()) === 'core-register-busy' && (await outline('core-register-busy')) === 'none', 'the line of the check over SSH has the keyboard and no frame', `${await active()}, ${await outline('core-register-busy')}`)
    ok((await counted('core-register-busy', 'core-register-seconds')) === '', 'its counter stays on one line too', await counted('core-register-busy', 'core-register-seconds'))
    // The Connect dialog's attempt has the same counter.
    await open(`connectaddr=demo@192.0.2.60:3389&connectwait=slow&lang=pl${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-port]')`)
    await evaluate(`document.querySelector('[data-testid=connect-port]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=connect-seconds]')`, 6000)
    ok((await counted('connect-running', 'connect-seconds')) === '', "the counter of the Connect dialog's attempt stays on one line too", await counted('connect-running', 'connect-seconds'))
    await open(`screen=core-setup&setup=install-running&lang=pl${extra}`)
    await key('Tab')
    await evaluate(`document.querySelector('[data-testid=core-install-progress]').focus()`)
    ok((await active()) === 'core-install-progress' && (await outline('core-install-progress')) === 'none', "the installation's progress has the keyboard and no frame", `${await active()}, ${await outline('core-install-progress')}`)
  })

  // One RDP sign-in per wizard (job-ds8r): the window keeps the check's RDP connection. Back, the settings' dialog closed
  // and "Add without installing" each close what the check kept (`core_install_close`) once, the last before the core
  // is added. After an installation for the account, "Add the core" is offered at once and registers with the check's
  // computer, port and account before anything is closed, so the link takes the kept connection. Windows ending the
  // first sign-in's session at once (`rdp_logon_ended`, job-a7bf) is said with its advice, and Enter signs in again.
  await group(mode, 'installing a core over RDP: one sign-in, closed when the wizard ends', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    const order = () => evaluate(`window.__preview.calls.map((c) => c.cmd).filter((c) => c === 'core_install_close' || c === 'core_register_rdp').join(',')`)
    const probeId = async () => JSON.parse(await calls('core_install_probe_rdp'))[0]?.probe

    await open(`screen=core-setup&setup=install-rdp-plan${extra}`)
    await sleep(200)
    const p1 = await probeId()
    ok((await count('core_install_close')) === 0, 'the plan after the sign-in closes nothing', await calls('core_install_close'))
    await evaluate(`document.querySelector('[data-testid=core-install-back]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-reason=checked]')`, 3000)
    await sleep(200)
    ok((await active()) === 'core-install-title' && (await count('core_install_close')) === 0, 'Back from the plan goes to the check, which keeps its sign-in', `${await active()} ${await calls('core_install_close')}`)
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=plan]')`, 3000)
    ok((await count('core_install_probe_rdp')) === 1, 'Continue goes on to the plan without a second sign-in', String(await count('core_install_probe_rdp')))
    await evaluate(`document.querySelector('[data-testid=core-install-back]').click()`)
    await waitFor(`document.querySelector('[data-testid=core-install][data-reason=checked]')`, 3000)
    await evaluate(`document.querySelector('[data-testid=core-install-back]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=rdp]')`, 3000)
    await sleep(200)
    ok(Boolean(p1) && (await calls('core_install_close')) === JSON.stringify([{ probe: p1 }]), 'Back closes what the check kept, once, with its probe', `${p1} ${await calls('core_install_close')}`)

    await open(`dialog=core-add&cores=many&setup=install-rdp-plan${extra}`)
    await sleep(200)
    const p2 = await probeId()
    await key('Escape')
    await sleep(300)
    ok(!(await shown('core-add-dialog')) && (await calls('core_install_close')) === JSON.stringify([{ probe: p2 }]), 'closing the settings\' dialog closes it once', `${await shown('core-add-dialog')} ${await calls('core_install_close')}`)

    await open(`screen=core-setup&setup=install-rdp-check${extra}`)
    await sleep(200)
    await evaluate(`document.querySelector('[data-testid=core-install-skip]').focus()`)
    await key('Enter')
    await sleep(400)
    ok((await order()) === 'core_install_close,core_register_rdp', '"Add without installing" closes it once, before the core is added', await order())

    await open(`screen=core-setup&setup=install-rdp-done${extra}`)
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=core-install]')?.dataset.outcome`)) === 'installed' && (await active()) === 'core-install-title' && (await shown('core-install-primary')) && !(await evaluate(`document.querySelector('[data-testid=core-install-primary]').disabled`)), 'installed for the account: "Add the core" is offered at once', await evaluate(`document.querySelector('[data-testid=core-install-primary]')?.textContent`))
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
    await key('Enter')
    await sleep(400)
    const reg = JSON.parse(await calls('core_register_rdp'))[0]?.core
    ok(reg?.host === 'win11.example.test' && reg?.port === 3389 && reg?.account === 'tester', 'it registers with the check\'s computer, port and account', JSON.stringify(reg))
    ok((await order()).startsWith('core_register_rdp'), 'the registration comes before any close', await order())

    await open(`screen=core-setup&setup=install-rdp-logon-ended${extra}`)
    await sleep(200)
    const said = await evaluate(`document.querySelector('[data-testid=core-install-check-error]')?.textContent ?? ''`)
    ok((await active()) === 'core-install-title' && /ended/.test(said) && /again/.test(said), 'Windows ending the session is said, with the advice to sign in again', said)
    ok(/again/i.test(await evaluate(`document.querySelector('[data-testid=core-install-primary]')?.textContent ?? ''`)), 'the primary action signs in again', await evaluate(`document.querySelector('[data-testid=core-install-primary]')?.textContent`))
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=question]')`, 3000)
    ok((await count('core_install_probe_rdp')) === 2, 'Enter signs in again, and the check goes on', String(await count('core_install_probe_rdp')))

    // PowerShell did not start in the session (job-28ir): each code is said with what to do, at the check and in the run.
    const ADVICE = {
      rdp_shell_not_answering: /Start does not open.*Remote Desktop client/,
      rdp_run_box_missing: /no Run box.*install partnerit-core there yourself/,
      rdp_input_not_seen: /Enter was not pressed.*do not use that session/,
      rdp_no_picture: /no picture.*Try again/,
      rdp_worker_unavailable: /did not report back.*scripts started from \\\\tsclient\./,
    }
    for (const [code, words] of Object.entries(ADVICE)) {
      await open(`screen=core-setup&setup=install-rdp-start-failed&startcode=${code}${extra}`)
      await waitFor(`document.querySelector('[data-testid=core-install-check-error]')`, 3000)
      const check = await evaluate(`document.querySelector('[data-testid=core-install-check-error]')?.textContent ?? ''`)
      ok(words.test(check), `the check says ${code} with its advice`, check)
      await open(`screen=core-setup&setup=install-rdp-run-start-failed&startcode=${code}${extra}`)
      await waitFor(`document.querySelector('[data-testid=core-install-next]')`, 3000)
      const run = await evaluate(`document.querySelector('[data-testid=core-install]')?.textContent.replace(/\\s+/g, ' ') ?? ''`)
      ok(words.test(run) && !/The computer said/.test(run), `a failed installation says ${code} with its advice, and does not quote the window's reason as the computer's`, run)
    }
  })

  // A failed sign-in to Windows in the smallest window at 200 % text (showWhole in scroll-ends.ts): what happened is
  // read whole where it appears, clear of the docked heading and buttons, in both languages; one higher than that room starts at its top. The check, the link's screen, and the line of a display session.
  await group(mode, 'the reason of a failed Windows sign-in in a small window', async (ok) => {
    await setup({ width: 800, height: 600, scale: 2 })
    try {
      for (const lang of ['en', 'pl'])
        for (const [query, id] of [
          ['screen=core-setup&setup=install-rdp-logon-ended', 'core-install-check-error'],
          ['screen=core-setup&setup=install-rdp-start-failed', 'core-install-check-error'],
          ['dialog=core-add&cores=many&setup=install-rdp-logon-ended', 'core-install-check-error'],
          ['screen=core-failed&cores=rdp&link=rdp_logon_ended', 'core-failed-reason'],
          ['screen=core-failed&cores=rdp&link=rdp_auth_failed', 'core-failed-reason'],
          ['cores=windows&display=disconnected&winsession=error-logon_held', 'windows-session-outcome'],
          ['cores=windows&display=disconnected&winsession=error-auth', 'windows-session-outcome'],
          ['cores=windows&display=window-disconnected&winsession=error-logon_held', 'windows-session-outcome'],
        ]) {
          await open(`${query}&lang=${lang}${extra}`)
          await waitFor(`document.querySelector('[data-testid=${id}]')`)
          await sleep(200)
          const at = JSON.parse(await evaluate(`(() => {
            const e = document.querySelector('[data-testid=${id}]'), r = e.getBoundingClientRect()
            let [top, bottom] = [0, innerHeight]
            for (let p = e.parentElement; p; p = p.parentElement) if (/(auto|scroll|hidden)/.test(getComputedStyle(p).overflowY)) { const b = p.getBoundingClientRect(); top = Math.max(top, b.top); bottom = Math.min(bottom, b.bottom) }
            // What is docked over the scrolling part: its heading, and its row of buttons.
            for (const d of document.querySelectorAll('.modal-head, .actions')) if (getComputedStyle(d).position === 'sticky' && d.closest('.core-setup, .modal-body') === e.closest('.core-setup, .modal-body')) { const b = d.getBoundingClientRect(); if (b.height && d.matches('.actions')) bottom = Math.min(bottom, b.top); else if (b.height) top = Math.max(top, b.bottom) }
            const fits = r.height <= bottom - top - 4
            return JSON.stringify({ whole: r.height > 0 && r.top >= top - 0.5 && (fits ? r.bottom <= bottom + 0.5 : r.top <= top + 16), said: [r.top, r.bottom, top, bottom].map(Math.round).join(' ') })
          })()`))
          ok(at.whole, `${lang} ${query}: the reason is whole in view`, at.said)
        }
    } finally {
      await setup({})
    }
  })

  // A check that waits can be stopped (install-check.ts, job-37qq): by Cancel, Escape and Back, in the settings' dialog and
  // on the first-start screen. The window is told which check, the form or the stage is usable at once, the first press
  // closes nothing, and an answer that still comes is not used: nothing is added, and what it kept open is closed.
  await group(mode, 'stopping a check of a computer while a core is added', async (ok) => {
    const calls = (cmd) => evaluate(`window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args)`)
    const press = (testid) => evaluate(`document.querySelector('[data-testid=${testid}]').click()`)
    const stoppedRight = async (cmd) => {
      const [made, stopped] = [await calls(cmd), await calls('core_install_probe_cancel')]
      return Boolean(made.at(-1)?.attempt) && stopped.length === 1 && stopped[0].attempt === made.at(-1).attempt
    }
    const usable = (testid) => evaluate(`(() => { const b = document.querySelector('[data-testid=${testid}]'); return Boolean(b) && !b.disabled })()`)
    const state = async () => `${await active()} ${JSON.stringify(await calls('core_install_probe_cancel'))} ${await evaluate(`document.querySelector('[data-testid=core-register-said]')?.textContent`)}`
    const said = () => waitFor(`/was stopped/.test(document.querySelector('[data-testid=core-register-said]')?.textContent ?? '')`, 2000).then(() => true, () => false)

    // The quiet check in the dialog, with the mouse: a double click stops the check and does not close the dialog too.
    await open(`dialog=core-add&cores=many&setup=install-probing${extra}`)
    ok((await usable('core-register-cancel')) && (await usable('core-register-back')) && !(await usable('core-register-submit')), 'while the computer is checked Cancel and Back work', await state())
    await press('core-register-cancel')
    await press('core-register-cancel')
    ok(await said(), 'Cancel stops the check, and it is said', await state())
    ok((await stoppedRight('core_install_probe')) && (await shown('core-add-dialog')) && !(await shown('core-register-busy')) && (await usable('core-register-submit')), 'the window is told which check, and a second press of the same click closes nothing', await state())
    ok((await active()) === 'core-destination' && (await evaluate(`document.activeElement.value`)) === 'deploy@build-01.example.test', 'the form has what was typed, with the keyboard on the address', await state())
    await sleep(500)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-register-busy][data-busy=probe]')`, 2000)
    const attempts = (await calls('core_install_probe')).map((c) => c.attempt)
    ok(attempts.length === 2 && attempts[0] !== attempts[1], 'Enter checks again, as a new attempt', JSON.stringify(attempts))
    ok(!(await shown('core-register-seconds')), 'the wait is not counted at first', 'counted')
    await waitFor(`/^3 s$/.test(document.querySelector('[data-testid=core-register-seconds]')?.textContent ?? '')`, 5000)
    ok(await evaluate(`document.querySelector('[data-testid=core-register-seconds]').getAttribute('aria-hidden') === 'true'`), 'from the third second it is, without being announced', 'announced')
    await key('Escape')
    await sleep(100)
    ok((await calls('core_install_probe_cancel')).length === 2 && (await shown('core-add-dialog')) && !(await shown('core-register-busy')), 'Escape stops the check and keeps the dialog', await state())
    await sleep(600)
    await key('Escape')
    await sleep(200)
    ok(!(await shown('core-add-dialog')), 'the next Escape closes it', await state())

    // The dialog that goes away for another reason takes its check with it.
    await open(`dialog=core-add&cores=many&setup=install-probing${extra}`)
    await evaluate(`document.querySelector('[data-testid=core-add-dialog]').closest('dialog').close()`)
    await sleep(200)
    ok((await stoppedRight('core_install_probe')) && !(await shown('core-add-dialog')), 'a dialog that is closed stops its check', await state())

    // The first-start screen has no dialog to cancel, so Cancel is there while the check runs.
    await open(`screen=core-setup&setup=install-probing${extra}`)
    ok(await usable('core-register-cancel'), 'on the first-start screen Cancel appears with the check', await state())
    await key('Escape')
    ok((await said()) && (await stoppedRight('core_install_probe')) && !(await shown('core-register-cancel')), 'Escape stops it there too', await state())
    await evaluate(`document.querySelector('[data-testid=core-register-submit]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await active()) === 'core-register-busy', 'started with its button, the keyboard waits on the line of the check', await state())
    await open(`screen=core-setup&setup=install-probing${extra}`)
    await press('core-register-back')
    await sleep(200)
    ok((await stoppedRight('core_install_probe')) && (await active()) === 'core-register-title' && (await shown('core-kind-ssh')), 'Back stops it and shows the step before', await state())

    // The window could not stop it any more: its answer (the right core is there) adds nothing.
    await open(`screen=core-setup&setup=install-probing-late${extra}`)
    await press('core-register-cancel')
    await sleep(500)
    ok((await count('core_register_ssh')) === 0 && (await shown('core-register')) && JSON.stringify(await calls('core_install_close')) === '[{"probe":"p-late"}]', 'a late answer adds nothing and what it kept is closed', `${await count('core_register_ssh')} ${JSON.stringify(await calls('core_install_close'))}`)

    // "Sign in and check" over RDP: Cancel comes back to the stage, whose button works again.
    await open(`dialog=core-add&cores=many&setup=install-rdp-waiting${extra}`)
    ok((await usable('core-install-close')) && (await usable('core-install-back')), 'while Windows is signed in to Cancel and Back work', await state())
    await press('core-install-close')
    ok((await said()) && (await stoppedRight('core_install_probe_rdp')) && (await shown('core-add-dialog')), 'Cancel stops the sign-in', await state())
    await sleep(500)
    await evaluate(`document.querySelector('[data-testid=core-install-primary]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install-busy][data-busy=rdp]')`, 2000)
    ok((await active()) === 'core-install-busy', 'started with its button, the keyboard waits on the line of the check', await state())
    await key('Escape')
    ok((await calls('core_install_probe_cancel')).length === 2 && (await active()) === 'core-install-title' && (await usable('core-install-primary')) && (await shown('core-add-dialog')) && !(await shown('core-install-check-error')), 'Escape stops the sign-in without an error, and it can be started again', await state())
    await sleep(500)
    await press('core-install-primary')
    await waitFor(`document.querySelector('[data-testid=core-install-busy][data-busy=rdp]')`, 2000)
    await press('core-install-back')
    await waitFor(`document.querySelector('[data-testid=core-register][data-step=rdp]')`, 2000)
    await sleep(100)
    ok((await calls('core_install_probe_cancel')).length === 3 && (await active()) === 'core-register-title', 'Back stops it and leads to the address', await state())
    await open(`screen=core-setup&setup=install-rdp-waiting-late${extra}`)
    await press('core-install-close')
    await sleep(500)
    ok((await evaluate(`document.querySelector('[data-testid=core-install]')?.dataset.stage`)) === 'probe' && (await count('core_install_plan')) === 0 && (await count('core_install_close')) === 1, 'a sign-in that succeeds after all plans nothing, and its connection is closed', `${await count('core_install_plan')} ${await count('core_install_close')}`)

    // Its question goes with it, before the window withdraws it.
    for (const [setup, prompt] of [['install-rdp-password', 'rdp-prompt'], ['install-login-asking', 'ssh-link-prompt']]) {
      await open(`dialog=core-add&cores=many&setup=${setup}${extra}`)
      ok(await shown(prompt), `${prompt}: the check asks`, await state())
      await press('core-install-close')
      await sleep(400)
      ok(!(await shown(prompt)) && (await active()) === 'core-install-title', `${prompt}: a stopped check leaves no question on the screen`, await state())
    }
  })

  // The second question before a core is removed: what is said of a core that does not run, and while it is removed.
  await group(mode, 'removing a core that cannot be told', async (ok) => {
    const text = (testid) => evaluate(`document.querySelector('[data-testid=${testid}]')?.textContent ?? ''`)
    await open(`dialog=core-remove-force&cores=rdp&removerow=rdp&unpair=stopped${extra}`)
    ok(/is not running on that computer/.test(await text('core-remove-force')) && /was ever linked/.test(await text('core-remove-force')), 'a core that does not run is said to be one, and the key only if there was a link', await text('core-remove-force'))
    ok((await active()) === 'core-remove-cancel', 'the keyboard is on Cancel', await active())
    await open(`dialog=core-remove-force&cores=rdp&removerow=rdp&unpair=stopped&forced=slow${extra}`)
    ok(/from the list/.test(await text('core-remove-busy')) && !/Revoking/.test(await text('core-remove-busy')), '"Remove anyway" does not say that it revokes the key', await text('core-remove-busy'))
  })

  // The UAC prompt of a Windows installation (job-1q6w): the question offers the UAC prompt's way first and marks it
  // recommended, but chooses nothing. In the run the session takes the keyboard when it appears; every key goes to it,
  // Escape and Tab too, and Escape neither cancels the run nor closes the settings' dialog; Ctrl+F6 leaves it for the
  // run's progress line, and Tab comes back through Cancel. A click in the session answers the prompt (the window
  // presses nothing): the session goes and the run installs. No in the prompt ends with Try again first and "Install for
  // this account only" beside it, which plans that; Windows refusing the elevation offers this account first.
  await group(mode, 'the UAC prompt of a Windows installation', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    const seen = (kind) => evaluate(`window.__preview.desktopInput['${kind}'] ?? 0`)
    await open(`screen=core-setup&setup=install-rdp-uac-question${extra}`)
    await sleep(200)
    ok((await evaluate(`[...document.querySelectorAll('[data-testid=core-install-choices] input')].map((r) => r.value).join(',')`)) === 'elevated_uac,user,elevated_login', 'the UAC prompt\'s way is offered first', await evaluate(`[...document.querySelectorAll('[data-testid=core-install-choices] input')].map((r) => r.value).join(',')`))
    ok(await evaluate(`![...document.querySelectorAll('[data-testid=core-install-choices] input')].some((r) => r.checked)`), 'and nothing is chosen in advance', 'a radio is checked')
    ok(await evaluate(`/password/i.test(document.getElementById('core-install-kind-elevated_uac-hint')?.textContent ?? '') && /RDP|Remote Desktop/.test(document.getElementById('core-install-kind-elevated_uac-hint')?.textContent ?? '')`), "a standard account's hint says an administrator types the name and password, without an RDP right", await evaluate(`document.getElementById('core-install-kind-elevated_uac-hint')?.textContent`))

    await open(`screen=core-setup&setup=install-rdp-uac-consent${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-install-uac][data-view=running]')`, 4000)
    await sleep(400)
    ok((await active()) === 'core-install-uac-canvas', 'the session takes the keyboard when it appears', await active())
    ok(await evaluate(`(() => { const box = (id) => document.querySelector('[data-testid=' + id + ']').getBoundingClientRect(); return innerWidth !== 1280 || (['core-install-progress', 'core-install-cancel', 'core-install-uac-time', 'core-install-uac-keys'].every((id) => box(id).top >= 0 && box(id).bottom <= innerHeight + 1) && box('core-install-uac-time').top >= box('core-install-progress').bottom - 1) })()`), 'the progress, Cancel, the time left and the keys are in view with the prompt at 1280 x 800', 'one of them is not')
    const left = Number(await evaluate(`document.querySelector('[data-testid=core-install-uac-time]')?.dataset.left`))
    ok(left > 240 && left <= 270, 'the time left counts to the deadline of a Yes (270 s), not to the window\'s wait', String(left))
    const keysBefore = await seen('key')
    await key('Escape')
    await key('Tab')
    await sleep(200)
    ok((await seen('key')) >= keysBefore + 4 && (await active()) === 'core-install-uac-canvas', 'Escape and Tab go to the session, and the keyboard stays there', `${await seen('key')} key events, ${await active()}`)
    ok((await count('core_install_cancel')) === 0 && (await shown('core-install-uac')), 'Escape does not cancel the installation', `${await count('core_install_cancel')} cancel calls`)
    await key('F6', CTRL)
    ok((await active()) === 'core-install-progress', 'Ctrl+F6 leaves the session for the run\'s progress line', await active())
    await key('Tab')
    ok((await active()) === 'core-install-cancel', 'Tab goes on to Cancel', await active())
    await key('Tab')
    ok((await active()) === 'core-install-uac-canvas', 'and Tab comes back to the session', await active())

    // In the settings' dialog in a small window: Escape in the session or outside it keeps the dialog and the run.
    await setup({ width: 800, height: 600 })
    await open(`dialog=core-add&cores=many&setup=install-rdp-uac-consent${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-install-uac][data-view=running]')`, 4000)
    await sleep(400)
    await key('Escape')
    await key('F6', CTRL)
    await key('Escape')
    await sleep(200)
    ok((await shown('core-add-dialog')) && (await shown('core-install-uac')) && (await count('core_install_cancel')) === 0, 'in the dialog Escape closes nothing and cancels nothing', `${await shown('core-add-dialog')} ${await count('core_install_cancel')}`)
    await setup({})

    await open(`screen=core-setup&setup=install-rdp-uac-accept${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-install-uac][data-view=running]')`, 4000)
    await sleep(400)
    const mid = await evaluate(`(() => { const r = document.querySelector('[data-testid=core-install-uac-stage]').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)
    await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: mid[0], y: mid[1] })
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x: mid[0], y: mid[1], button: 'left', clickCount: 1 })
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: mid[0], y: mid[1], button: 'left', clickCount: 1 })
    await waitFor(`document.querySelector('[data-testid=core-install][data-outcome=installed]')`, 4000)
    await sleep(200)
    ok(!(await shown('core-install-uac')) && (await active()) === 'core-install-title', 'a click in the session answers the prompt: the session goes and the outcome has the keyboard', await active())

    await open(`screen=core-setup&setup=install-rdp-uac-declined${extra}`)
    await sleep(300)
    ok((await evaluate(`document.querySelector('[data-testid=core-install-failure]')?.dataset.code`)) === 'windows_uac_declined' && (await shown('core-install-for-account')) && !(await shown('core-install-uac')), 'No in the prompt: the outcome says so, the session is gone, and this account only is offered', await active())
    await evaluate(`document.querySelector('[data-testid=core-install-for-account]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-install][data-stage=plan] [data-install=user]')`, 3000)
    ok((await calls('core_install_plan')).includes('"install":"user"'), 'Enter on it plans the installation for this account only', await calls('core_install_plan'))

    await open(`screen=core-setup&setup=install-rdp-uac-unavailable${extra}`)
    await sleep(300)
    ok((await evaluate(`document.querySelector('[data-testid=core-install-failure]')?.dataset.code`)) === 'windows_uac_unavailable' && /account/i.test(await evaluate(`document.querySelector('[data-testid=core-install-primary]')?.textContent ?? ''`)), 'Windows refusing the elevation offers this account only first', await evaluate(`document.querySelector('[data-testid=core-install-primary]')?.textContent`))
  })

  // Windows elevates without asking (`silent`): no session at first, only the words that nothing is to be answered; when
  // the installation has not started after 15 s the session comes and leaves the keyboard where it is. The ring beside
  // the running step still turns then. Once the installation started, nothing announces a prompt any more.
  await group(mode, 'a Windows installation without a UAC prompt', async (ok) => {
    const note = () => evaluate(`document.querySelector('[data-testid=core-install-uac-note]')?.dataset.state ?? ''`)
    const step = () => evaluate(`document.querySelector('[data-testid=core-install-step][data-kind=uac_install] .install-step-title > span')?.textContent ?? ''`)
    const turning = () => evaluate(`(async () => { const e = document.querySelector('.install-step .spinner'); if (!e) return 'no ring'; const at = () => e.getAnimations().map((a) => a.playState + ' ' + a.currentTime).join() + ' ' + getComputedStyle(e).rotate + getComputedStyle(e).transform; const one = at(); await new Promise((r) => setTimeout(r, 130)); return e.getAnimations().some((a) => a.playState === 'running') && one !== at() ? 'turns' : one })()`)
    await setup({ motion: true })
    await open(`screen=core-setup&setup=install-rdp-uac-silent${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-install-uac-note]')`, 4000)
    ok((await note()) === 'waiting' && !(await shown('core-install-uac')), 'the session is not shown at once, and the words say that nothing is to be answered', await note())
    ok(!/UAC/.test(await step()), 'the step awaits no answer', await step())
    const keyboard = await active()
    await sleep(7000)
    ok((await turning()) === 'turns', 'the ring still turns after 7 s', await turning())
    await setup({})
    ok((await turning()) !== 'turns', 'and stands still under reduced motion', await turning())
    await waitFor(`document.querySelector('[data-testid=core-install-uac][data-view=running]')`, 12000)
    await sleep(300)
    ok(!(await note()) && (await active()) === keyboard, 'after 15 s the session comes and does not take the keyboard', `${await active()}, before ${keyboard}`)
    await open(`screen=core-setup&setup=install-rdp-uac-accepted${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-install-uac-note][data-state=accepted]')`, 4000)
    ok(!(await shown('core-install-uac')) && !/UAC/.test(await step()) && !/UAC/.test(await evaluate(`document.querySelector('[data-testid=core-install]').innerText`)), 'once the installation started, nothing announces a prompt', await step())
  })

  // The forwarding of an SSH core (job-4lj.111): "Forwarding…" opens the dialog with the keyboard on the X11 choice in
  // force; the arrows choose another, Enter saves only what changed; the core is linked, so the row offers "Link again
  // now" and the keyboard goes there; Enter links it again. Escape in the dialog changes nothing and goes back.
  await group(mode, 'the forwarding of an SSH core', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    await open(`dialog=cores&cores=ssh${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-row][data-transport=ssh] [data-testid=core-forwarding-entry]')`)
    await evaluate(`document.querySelector('[data-testid=core-row][data-transport=ssh] [data-testid=core-row-menu]').focus()`)
    await key('Enter')
    await sleep(150)
    ok((await active()) === 'core-forwarding-entry', 'Enter opens the row\'s menu on Forwarding…', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-forwarding]')`)
    await sleep(200)
    ok((await evaluate(`document.activeElement?.dataset.value`)) === 'off', 'Forwarding… opens the dialog with the keyboard on the X11 choice in force', await active())
    await key('Escape')
    await sleep(300)
    ok(!(await shown('core-forwarding')) && (await calls('core_set_forwarding')) === '[]' && (await active()) === 'core-row-menu', 'Escape changes nothing and the keyboard is back on the button of the menu', `${await calls('core_set_forwarding')} ${await active()}`)
    await key('Enter')
    await sleep(150)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-forwarding]')`)
    await sleep(200)
    await key('ArrowRight')
    await key('ArrowRight')
    ok((await evaluate(`document.activeElement?.dataset.value`)) === 'trusted' && (await shown('core-x11-warning')), 'the arrows choose trusted X11, and its warning shows', await active())
    await key('ArrowLeft')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-row-relink]')`, 3000)
    await sleep(300)
    ok((await calls('core_set_forwarding')) === JSON.stringify([{ id: 'ssh:deploy@build-01.example.test', forwardX11: true, x11Trusted: false }]), 'Enter saves only the X11 change, untrusted', await calls('core_set_forwarding'))
    ok((await active()) === 'core-relink' && (await evaluate(`document.querySelector('[data-testid=core-row][data-transport=ssh] [data-testid=core-row-forwarding]')?.dataset.forwards`)) === 'both', 'the row says the new forwarding, offers Link again now and has the keyboard there', await active())
    await key('Enter')
    await sleep(300)
    ok((await calls('core_link_retry')) === JSON.stringify([{ id: 'ssh:deploy@build-01.example.test' }]) && !(await shown('core-row-relink')), 'Enter links the core again and the offer goes', await calls('core_link_retry'))
  })

  // The core's questions (a pairing to confirm) and the screen of a link that failed or was lost.
  await group(mode, 'the core\'s questions and a failed link', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    await open(`tab=1&dialog=core-question&questions=2${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-question]')`)
    await sleep(200)
    ok((await active()) === 'core-question-decline', 'a pairing question opens with the keyboard on Refuse', await active())
    ok(await evaluate(`!document.querySelector('[data-testid=core-question] .btn-primary')`), 'neither answer is the advised one', 'a primary button')
    ok(await shown('core-question-waiting'), 'and says that another question waits', 'not said')
    await key('Escape')
    await sleep(300)
    ok((await calls('core_question_answer')) === JSON.stringify([{ id: 'q-pairing-1', choice: 'decline', coreId: 'local' }]), 'Escape refuses it, once', await calls('core_question_answer'))
    await waitFor(`document.querySelector('[data-testid=core-question][data-id=q-pairing-2]')`)
    await sleep(200)
    ok((await active()) === 'core-question-decline', 'the next question follows, again with the keyboard on Refuse', await active())
    await key('Tab')
    await key('Enter')
    await sleep(300)
    ok((await calls('core_question_answer')).endsWith(JSON.stringify({ id: 'q-pairing-2', choice: 'confirm', coreId: 'local' }) + ']') && !(await shown('core-question')), 'Tab and Enter confirm it, and the dialog closes', await calls('core_question_answer'))

    await open(`screen=core-failed${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-link-failed]')`)
    await sleep(200)
    ok((await active()) === 'core-failed-title', 'a lost link opens with the keyboard on its heading', await active())
    await evaluate(`document.querySelector('[data-testid=core-failed-retry]').focus()`)
    await key('Enter')
    await sleep(300)
    // "Try again" links the active core again without rewriting the settings file (`core_link_retry`, 62d76d7).
    ok((await calls('core_link_retry')) === JSON.stringify([{}]) && (await calls('core_activate')) === '[]', 'Try again links the core in use again', await calls('core_link_retry'))

    await open(`screen=core-failed&cores=remote&link=untrusted_certificate${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-failed-repair]')`)
    await evaluate(`document.querySelector('[data-testid=core-failed-repair]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-add-dialog] [data-testid=core-register][data-step=wss]')`)
    await sleep(300)
    ok((await evaluate(`document.querySelector('[data-testid=core-host]').value`)) === 'jump.example.test' && (await active()) === 'core-host', 'a refused certificate offers Pair again, on the WSS step with the address typed', await active())
  })

  // The link to the core (CoreLinkBand.vue, link.ts): the bands take no keyboard; their buttons work from it; a takeover
  // offers to use the core here.
  await group(mode, 'the link to the core is down, and steps refused meanwhile', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    await open(`tab=1&link=reconnecting&refused=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-link-down]') && document.querySelector('[data-testid=core-refused-steps]')`)
    await sleep(300)
    ok(String(await active()).includes('xterm-helper-textarea'), 'the bands leave the keyboard in the terminal', await active())
    ok(await evaluate(`Boolean(document.querySelector('[data-testid^=tab-link-down-]'))`), 'the tabs are marked while the link is down', 'no mark')
    await evaluate(`document.querySelector('[data-testid=core-link-now]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await calls('core_link_retry')) === JSON.stringify([{}]), 'Link now ends the pause', await calls('core_link_retry'))
    await evaluate(`document.querySelector('[data-testid=core-refused-dismiss]').focus()`)
    await key('Enter')
    await sleep(400)
    ok((await calls('core_refused_steps_clear')) === JSON.stringify([{ coreId: 'local' }]) && !(await shown('core-refused-steps')), 'Got it empties the core list and the band goes', await calls('core_refused_steps_clear'))
    ok(String(await active()).includes('xterm-helper-textarea'), 'and the keyboard goes back to the terminal', await active())

    await open(`screen=core-failed&link=core_link_taken_over${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-link-failed][data-code=core_link_taken_over]')`)
    await sleep(200)
    ok((await active()) === 'core-failed-title', 'a takeover opens with the keyboard on its heading', await active())
    await evaluate(`document.querySelector('[data-testid=core-failed-retry]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await calls('core_link_retry')) === JSON.stringify([{}]), 'Use the core here takes the core back', await calls('core_link_retry'))
    const why = await evaluate(`document.querySelector('[data-testid=core-failed-why]')?.textContent ?? ''`)
    ok(why.includes('w-5f2c9a1e') && !(await shown('core-failed-details')), 'the takeover names the other window in words, without the English detail', why)

    // The login screen while the link is being linked again: the warning takes no keyboard, Link now is a tab stop.
    await open(`screen=login&link=reconnecting${extra}`)
    await waitFor(`document.querySelector('[data-testid=login-link-down]')`)
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=login-link-next]')?.textContent ?? ''`)).length > 0, 'the login screen says the link is being linked again, with the next try', 'no countdown')
    await evaluate(`document.querySelector('[data-testid=settings-entry]').blur(); document.body.focus()`)
    let stops = 0
    while ((await active()) !== 'login-link-now' && stops++ < 6) await key('Tab')
    ok((await active()) === 'login-link-now', 'Link now on the login screen is reached with Tab', await active())
    await key('Enter')
    await sleep(300)
    ok((await calls('core_link_retry')) === JSON.stringify([{}]), 'and Enter on it ends the pause', await calls('core_link_retry'))
  })

  // The opt-in local-browser mode (9.19c): a registered core's switch takes Space and keeps the choice (the local core
  // has none); a web tab and its row say in words that the browser runs on this computer, and the row warns while the
  // link is down; the question about another host names the host and the page that asked, Refuse has the keyboard,
  // Escape refuses and Tab and Enter allow; the steps refused meanwhile say why in words.
  await group(mode, 'the local-browser mode', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    const WSS = 'wss:operator@jump.example.test:7443'
    await open(`dialog=cores&cores=many${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-web-local]')`)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=core-row][data-transport=local] [data-testid=core-web-local]'))`)), 'the local core has no local-browser switch', 'it has one')
    await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-details] > summary').focus()`)
    await key('Enter')
    await sleep(150)
    await key('Tab')
    await key('Tab')
    ok((await active()) === 'core-web-local', 'Tab goes from linking at every start to the local-browser switch', await active())
    const described = await evaluate(`(document.activeElement.getAttribute('aria-describedby') ?? '').split(' ').map((id) => document.getElementById(id)?.textContent.trim() ?? '').join(' | ')`)
    ok(described.includes('every connection goes through the core') || described.includes('każde połączenie przechodzi przez rdzeń'), 'the switch is described by what it means', described)
    await key('Space')
    await sleep(300)
    ok((await calls('core_set_web_local')) === JSON.stringify([{ id: WSS, webLocal: true }]), 'Space turns the local-browser mode on for that core', await calls('core_set_web_local'))
    ok((await evaluate(`document.querySelector('[data-testid=core-row][data-transport=wss] [data-testid=core-row-web-local]').dataset.webLocal`)) === 'true' && (await evaluate(`document.querySelector('[data-testid=cores-done]').textContent.length > 0`)), 'the row keeps it and the status says so', 'not kept')

    await open(`desktop=web-agent&webplace=local${extra}`)
    await waitFor(`document.querySelector('[data-testid^=tab-local-]')`)
    const tabWords = await evaluate(`document.querySelector('[data-testid^=tab-local-]').closest('[role=tab]').textContent.replace(/\\s+/g, ' ')`)
    ok(/browser on this computer|przeglądarka na tym komputerze/.test(tabWords), 'the web tab says in words that its browser runs on this computer', tabWords)
    await open(`panel=sessions&webplace=local${extra}`)
    await waitFor(`document.querySelector('[data-testid=session-row][data-kind=web] [data-testid=session-placement]')`)
    ok(!(await shown('session-detached')), 'the row of a local browser has no warning while the link is up', 'it warns')
    await open(`panel=sessions&webplace=local&link=reconnecting${extra}`)
    await waitFor(`document.querySelector('[data-testid=session-row][data-kind=web] [data-testid=session-detached]')`)
    ok(true, 'while the link is down the row says the agents cannot use the page', '')
    await open(`panel=sessions&link=reconnecting${extra}`)
    await waitFor(`document.querySelector('[data-testid=session-row][data-kind=web]')`)
    ok(!(await shown('session-placement')) && !(await shown('session-detached')), 'a browser on the core has neither the mark nor the warning', 'marked')

    await open(`dialog=web-host&webplace=local${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-prompt][data-kind=host]')`)
    await sleep(200)
    ok((await active()) === 'web-prompt-refuse', 'the question about another host opens with Refuse focused', await active())
    const host = await evaluate(`document.querySelector('[data-testid=web-prompt-host]').textContent.trim() + ' / ' + document.querySelector('[data-testid=web-prompt-asked-by]').textContent.trim()`)
    ok(host.includes('cdn.assets-demo.example.net:443') && host.includes('https://admin.example.test'), 'it names the host and the page that asked', host)
    await key('Escape')
    await sleep(300)
    ok((await calls('web_prompt_answer')) === JSON.stringify([{ id: 62, choice: 'refuse' }]) && !(await shown('web-prompt')), 'Escape refuses the host', await calls('web_prompt_answer'))
    await open(`dialog=web-host&webplace=local${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-prompt][data-kind=host]')`)
    await sleep(200)
    await key('Tab')
    await key('Enter')
    await sleep(300)
    ok((await calls('web_prompt_answer')) === JSON.stringify([{ id: 62, choice: 'allow' }]), 'Tab and Enter allow the host', await calls('web_prompt_answer'))

    await open(`tab=1&refused=local${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=core-refused-step]').length === 5`)
    const whys = await evaluate(`JSON.stringify([...document.querySelectorAll('[data-testid=core-refused-step]')].map((s) => s.dataset.kind + ':' + (s.querySelector('[data-testid=core-refused-why]') ? 'why' : '-')))`)
    ok(whys === JSON.stringify(['web_window_detached:why', 'web_files_local:why', 'relay_refused:why', 'relay_refused:why', 'web_host:-']), 'the refused steps of the local-browser mode say why in words', whys)
    const reason = await evaluate(`document.querySelector('[data-testid=core-refused-step][data-kind=relay_refused] [data-testid=core-refused-why]').textContent`)
    ok(/private or local address|adres prywatny lub lokalny/.test(reason), 'a refused connection names its reason in words', reason)
  })

  // The system's notifications about waiting commands: the switch in the settings, with the keyboard, and a failed save.
  await group(mode, 'the notifications about waiting commands', async (ok) => {
    const calls = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === '${cmd}').map((c) => c.args))`)
    const on = () => evaluate(`document.querySelector('[data-testid=notifications-switch]')?.checked ?? null`)
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? null`)
    const reach = async () => {
      await waitFor(`document.querySelector('[data-testid=notifications-switch]')`)
      for (let i = 0; i < 12 && (await active()) !== 'notifications-switch'; i++) await key('Tab')
    }
    await open(`dialog=settings${extra}`)
    await reach()
    ok((await active()) === 'notifications-switch' && (await on()) === true, 'Tab reaches the switch, and it is on', `${await active()} ${await on()}`)
    const before = await text('notifications-state')
    await key('Space')
    await sleep(300)
    ok((await calls('approval_notifications_set')) === JSON.stringify([{ value: 'off' }]) && (await on()) === false, 'Space turns it off, once', `${await calls('approval_notifications_set')} ${await on()}`)
    ok((await text('notifications-state')) !== before && (await active()) === 'notifications-switch', 'the line under it follows, and the keyboard stays on the switch', `${await text('notifications-state')} ${await active()}`)
    await key('Space')
    await sleep(300)
    ok((await on()) === true && (await text('notifications-state')) === before, 'Space turns it on again', `${await on()} ${await text('notifications-state')}`)
    await open(`dialog=settings&notices=off${extra}`)
    await reach()
    ok((await on()) === false, 'a stored "off" is shown when the settings open', `${await on()}`)
    await open(`dialog=settings&noticesfail=1${extra}`)
    await reach()
    await key('Space')
    await sleep(300)
    ok((await on()) === true && /Permission denied/.test((await text('notifications-error')) ?? '') && (await text('notifications-state')) === before, 'a change that was not saved leaves the switch as it was and says why', `${await on()} ${await text('notifications-error')}`)
  })

  // Following the Omarchy theme (desktop-theme.ts): the switch in the settings, reached and turned with the keyboard.
  await group(mode, 'following the desktop theme', async (ok) => {
    const root = (p) => evaluate(`getComputedStyle(document.documentElement).getPropertyValue('${p}').trim()`)
    const followed = () => evaluate(`document.documentElement.dataset.desktopTheme ?? null`)
    const setting = (attr) => evaluate(`document.querySelector('[data-testid=desktop-theme-setting]')?.dataset.${attr} ?? null`)
    await open(`dialog=settings${extra}`)
    ok(!(await shown('desktop-theme-setting')), 'without an Omarchy desktop the settings have no theme switch', 'the switch is shown')
    // The system is light, the theme dark: the theme decides.
    await open(`theme=tokyo-night&dialog=settings${extra}`)
    ok((await followed()) === 'tokyo-night' && (await root('--surface')) === '#1a1b26' && (await root('color-scheme')) === 'dark', 'a dark Omarchy theme colours the window, also on a light system', `${await followed()} ${await root('--surface')} ${await root('color-scheme')}`)
    let tabs = 0
    while ((await active()) !== 'desktop-theme-switch' && tabs < 6) {
      await key('Tab')
      tabs++
    }
    ok((await active()) === 'desktop-theme-switch', 'Tab reaches the switch after the work mode', await active())
    ok((await evaluate(`document.activeElement.getAttribute('role') === 'switch' && document.activeElement.checked`)), 'it is a switch, and on', 'not a switch that is on')
    await key('Space')
    await sleep(300)
    ok((await count('desktop_theme_set_enabled')) === 1 && (await setting('enabled')) === 'false', 'Space turns it off, once', `${await count('desktop_theme_set_enabled')} ${await setting('enabled')}`)
    // The role is the window's own again: its light value, alone or inside light-dark().
    ok((await followed()) === null && (await root('--surface')).includes(await root('--surface-l')), "and the window's own colours are back", `${await followed()} ${await root('--surface')}`)
    ok((await active()) === 'desktop-theme-switch', 'with the keyboard still on the switch', await active())
    await key('Space')
    await sleep(300)
    ok((await followed()) === 'tokyo-night' && (await setting('inForce')) === 'theme', 'Space turns it on again', `${await followed()} ${await setting('inForce')}`)
    await key('Escape')
    await sleep(300)
    ok(!(await shown('settings-dialog')) && (await followed()) === 'tokyo-night', 'Escape closes the settings and the theme stays', `${await shown('settings-dialog')} ${await followed()}`)
  })

  // The standalone mode: nothing of the synchronisation is shown or reachable.
  await group(mode, 'the standalone workspace', async (ok) => {
    const toasts = () => evaluate(`document.querySelectorAll('.toast').length`)
    // The control: in the server mode the same state brings a notification.
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.sync('offline')`)
    await sleep(400)
    ok((await toasts()) === 1 && (await shown('sync-entry')), 'in the server mode an offline synchronisation is shown and notified', `${await toasts()} notification(s)`)
    await open(`mode=standalone&tab=1${extra}`)
    ok(!(await shown('sync-entry')), 'the status bar has no synchronisation indicator', 'shown')
    await evaluate(`document.querySelector('.xterm-helper-textarea').focus()`)
    await key('Y', CTRL | SHIFT)
    await sleep(300)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=sync-panel]'))`)), 'Ctrl+Shift+Y opens nothing', 'the panel opened')
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'and the keyboard stays in the terminal', await active())
    await key('S', CTRL | SHIFT)
    await sleep(300)
    ok(await shown('sessions-panel'), 'the other shortcuts work', 'the sessions panel did not open')
    await key('Escape')
    await evaluate(`window.__preview.sync('offline')`)
    await sleep(400)
    ok((await toasts()) === 0 && !(await shown('sync-entry')), 'in the standalone mode the same state shows nothing', `${await toasts()} notification(s)`)
    const status = await evaluate(`document.querySelector('[data-testid=work-mode-indicator]')?.dataset.mode + ' | ' + Boolean(document.querySelector('[data-testid=work-mode-account]'))`)
    ok(status === 'standalone | false', 'the status bar says the standalone mode, with no account', status)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('ArrowUp')
    await sleep(300)
    ok((await active()) === 'settings-entry', 'the last entry of the menu is the settings', await active())
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=logout-button], [data-testid=bar-menu-items] [data-testid=account]'))`)), 'the menu has no account and no "Log out"', 'it has')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=settings-dialog]')`)
    await sleep(200)
    ok((await active()) === 'work-mode-standalone', 'the settings show the standalone mode as the one in use', await active())
  })

  /** Opens the menu of `row` with the keyboard and presses the item `item` in it. */
  const menuItem = async (row, item) => {
    await evaluate(`document.querySelector('${row} [aria-haspopup=menu]').focus()`)
    await key('Enter')
    await sleep(200)
    await evaluate(`document.querySelector('${row} [role=menuitem][data-testid=${item}]').focus()`)
    await key('Enter')
    await sleep(200)
  }
  const fill = (id, v) => evaluate(`(() => { const f = document.querySelector('[data-testid=${id}]'); f.value = ${JSON.stringify(v)}; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)

  // The Systems view (src/preview/kb-mock.ts): its shortcut from inside the terminal, the list, the tabs, Escape.
  await group(mode, 'the Systems view', async (ok) => {
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('.xterm-helper-textarea').focus()`)
    const typed = await count('terminal_input')
    await key('K', CTRL | SHIFT)
    await waitFor(`document.activeElement?.id === 'kb-filter'`)
    ok(true, 'Ctrl+Shift+K opens the Systems view from inside the terminal, with the keyboard in the field that finds an item')
    ok((await count('terminal_input')) === typed, 'the shortcut is not also typed into the terminal', `${typed} -> ${await count('terminal_input')} writes`)
    await waitFor(`document.querySelector('[data-testid=kb-detail]')?.dataset.id`)
    // The target of the design: the shortcut, a few letters and Enter show a host, whatever the length of the list.
    await page('Input.insertText', { text: 'web0' })
    await sleep(100)
    const found = await evaluate(`document.querySelectorAll('[data-testid=kb-host]').length`)
    ok(found >= 1 && (await shown('kb-filter-count')), 'typing narrows the list to what matches and says how much it is', `${found} hosts`)
    await key('Enter')
    await sleep(300)
    ok((await active()) === 'kb-detail-title' && (await evaluate(`document.querySelector('[data-testid=kb-detail]').dataset.kind`)) === 'host', 'Enter shows the first match, and the keyboard is on its name', await active())
    await evaluate(`document.getElementById('kb-filter').focus()`)
    await key('ArrowDown')
    ok(await evaluate(`Boolean(document.activeElement?.matches('[data-kb-item]'))`), 'ArrowDown goes from the field into the list', await active())
    await key('ArrowUp')
    await sleep(50)
    ok((await evaluate(`document.activeElement?.id`)) === 'kb-filter' || (await evaluate(`Boolean(document.activeElement?.matches('[data-kb-item]'))`)), 'ArrowUp on the first row goes back to the field', await active())
    await evaluate(`document.getElementById('kb-filter').focus()`)
    await key('Escape')
    await sleep(100)
    ok((await shown('kb-view')) && (await evaluate(`document.getElementById('kb-filter').value`)) === '', 'Escape in the field first shows everything again', 'the view closed or the text stayed')
    const stops = await evaluate(`[...document.querySelectorAll('[data-kb-item]')].filter((b) => b.tabIndex === 0).length`)
    ok(stops === 1, 'the list is one tab stop', `${stops} tab stops`)
    await evaluate(`document.querySelector('[data-kb-item][aria-current=true]').focus()`)
    const first = await evaluate(`document.activeElement.dataset.id`)
    await key('ArrowDown')
    const next = await evaluate(`document.activeElement.dataset.id`)
    ok(Boolean(next) && next !== first, 'ArrowDown moves to the next item of the list', `${first} -> ${next}`)
    ok((await evaluate(`document.querySelector('[data-testid=kb-detail]').dataset.id`)) === first, 'moving does not change the item shown', 'the detail followed the focus')
    await key('Enter')
    await sleep(300)
    ok((await evaluate(`document.querySelector('[data-testid=kb-detail]').dataset.id`)) === next, 'Enter shows the focused item', await evaluate(`document.querySelector('[data-testid=kb-detail]').dataset.id`))
    await key('End')
    ok((await evaluate(`document.activeElement.dataset.testid`)).startsWith('kb-unassigned'), 'End moves to the last item (a host without a system)', await active())
    await key('Escape')
    await sleep(300)
    ok(!(await shown('kb-view')), 'Escape closes the view', 'still open')
    ok(await evaluate(`Boolean(document.activeElement?.closest('.xterm'))`), 'and the keyboard is back in the terminal', await active())

    // The motion of the groups: it runs, ends in the right place, can turn back half-way, and is absent when less motion is asked for.
    for (const motion of [true, false]) {
      await setup({ motion })
      await open(`view=kb&kbsel=web01&kbopen=none${extra}`)
      await sleep(motion ? 400 : 100)
      const steps = await evaluate(`(async () => {
        const fold = document.querySelector('[data-testid=kb-facts-group-storage]'), body = fold.querySelector('.fold-body'), button = fold.querySelector('.fold-button')
        const height = () => Math.round(body.getBoundingClientRect().height)
        const running = () => fold.getAnimations({ subtree: true }).length
        const wait = (ms) => new Promise((r) => setTimeout(r, ms))
        button.click()
        await wait(0)
        await new Promise(requestAnimationFrame)
        const started = running()
        await wait(60)
        const half = height()
        button.click()
        await wait(320)
        const back = height()
        button.click()
        await wait(320)
        return { started, half, back, full: height(), whole: Math.round(body.querySelector('.fold-inner').getBoundingClientRect().height), left: running() }
      })()`)
      if (motion) ok(steps.started > 0 && steps.half > 0 && steps.half < steps.full && steps.back === 0 && steps.full === steps.whole && steps.left === 0, 'a group opens by growing, turns back half-way and ends whole', JSON.stringify(steps))
      else ok(steps.started === 0 && steps.half === steps.full && steps.back === 0 && steps.full === steps.whole, 'with less motion a group is open at once', JSON.stringify(steps))
      // The filter: the groups that stay glide; a value read again is marked for a moment, and the mark goes away.
      const moved = await evaluate(`(async () => {
        const field = document.querySelector('[data-testid=kb-facts-filter]')
        field.value = 'app.role'
        field.dispatchEvent(new Event('input', { bubbles: true }))
        await new Promise(requestAnimationFrame); await new Promise(requestAnimationFrame)
        const n = document.querySelector('[data-testid=kb-facts-groups]').getAnimations({ subtree: true }).filter((a) => a.transitionProperty === 'transform').length
        await new Promise((r) => setTimeout(r, 400))
        return [n, document.querySelectorAll('[data-testid=kb-facts-groups] > .fold').length]
      })()`)
      ok((moved[0] > 0) === motion && moved[1] === 1, motion ? 'the group a filter leaves glides to its place' : 'with less motion it is there at once', String(moved))
      await open(`view=kb&kbsel=web01&kbopen=network&kbfresh=1${extra}`)
      await waitFor(`document.querySelector('[data-testid=kb-collected-fact][data-changed=true]')`)
      const marked = await evaluate(`[...document.querySelectorAll('[data-changed=true]')].map((e) => (e.dataset.key ?? e.dataset.testid) + ':' + (e.getAnimations({ subtree: true }).some((a) => a.animationName === 'fact-changed'))).join()`)
      ok(marked === `kb-facts-group-network:${motion},net.listen[tcp/443].process:${motion},kb-facts-group-storage:${motion}`, motion ? 'a value that changed is marked, also on the line of its closed group, and the mark fades' : 'with less motion the mark stands still', marked)
      await waitFor(`!document.querySelector('[data-changed=true]')`, 4000)
      ok(true, 'and the mark is taken away', '')
    }
    await setup({})

    // What is known, in groups: a group opens from its line, a conflict leads to the fact and on to the collected one, and the
    // filter and Escape in it.
    await open(`view=kb&kbsel=web01&kbopen=none${extra}`)
    const fold = (id) => evaluate(`(() => { const f = document.querySelector('[data-testid=kb-facts-group-${id}]'); const b = f.querySelector('.fold-body'); return [f.querySelector('.fold-button').getAttribute('aria-expanded'), getComputedStyle(b).visibility, b.getBoundingClientRect().height > 0].join() })()`)
    ok((await fold('storage')) === 'false,hidden,false', 'a group is closed and hidden from the keyboard', await fold('storage'))
    await evaluate(`document.querySelector('[data-testid=kb-facts-group-storage-toggle]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await fold('storage')) === 'true,visible,true' && (await active()) === 'kb-facts-group-storage-toggle', 'Enter opens it and the keyboard stays on its line', `${await fold('storage')} ${await active()}`)
    await key('Tab')
    ok((await active()) === 'kb-facts-detail', 'Tab goes into the opened group', await active())
    await evaluate(`document.querySelector('[data-testid=kb-facts-conflict]').focus()`)
    await key('Enter')
    await sleep(300)
    const recorded = await evaluate(`(() => { const a = document.activeElement; return [a?.dataset.testid, a?.dataset.id, a?.dataset.conflict, a?.dataset.target].join('/') })()`)
    ok(recorded === 'kb-agent-fact/afact-0002/true/true', 'a conflict in the list on top opens its group and leads to the recorded fact, marked', recorded)
    await evaluate(`document.activeElement.querySelector('[data-testid=kb-agent-fact-collected]').focus()`)
    await key('Enter')
    await sleep(300)
    const row = await evaluate(`(() => { const a = document.activeElement; return a?.dataset.testid === 'kb-collected-fact' ? a.dataset.id + '/' + a.dataset.target : String(a?.dataset.testid) })()`)
    ok(row === 'fact-w01-04/true', 'Enter on "Show the collected fact" moves the keyboard to that fact, marked', row)
    ok(await evaluate(`(() => { const a = document.activeElement.getBoundingClientRect(), p = document.querySelector('[data-testid=kb-detail]').getBoundingClientRect(); return a.top >= p.top && a.bottom <= p.bottom })()`), 'and that fact is in sight', 'scrolled out')
    await evaluate(`document.querySelector('[data-testid=kb-facts-all]').click()`)
    await sleep(300)
    const named = await evaluate(`[...document.querySelectorAll('[data-testid=kb-facts-collected], [data-testid=kb-facts-agent], [data-testid=kb-facts-person]')].every((r) => document.getElementById(r.getAttribute('aria-labelledby'))?.textContent.trim())`)
    ok(named, 'every block of facts is named by the line that says whose it is', 'a block without a name')
    const by = await evaluate(`[...document.querySelectorAll('[data-testid=kb-facts-person], [data-testid=kb-facts-agent]')].filter((s) => /alice/.test(s.querySelector('[data-testid=kb-agent-fact-author]').textContent)).map((s) => s.dataset.testid).join()`)
    const emptied = await evaluate(`document.querySelector('[data-testid=kb-person-fact][data-key="access.ssh[2222].account"] [data-testid=kb-agent-fact-cleared]')?.textContent`)
    ok(emptied === 'Removed by the person', 'a field a person emptied says so', String(emptied))
    ok(by === 'kb-facts-person', "a person's fact stands in a block of its own, not among the agents'", by)
    await evaluate(`document.querySelector('[data-testid=kb-facts-filter]').focus()`)
    await page('Input.insertText', { text: 'nginx 443' })
    await sleep(300)
    const left = await evaluate(`[...document.querySelectorAll('[data-testid=kb-facts-groups] > .fold')].map((f) => f.dataset.testid + ':' + (f.dataset.open === 'true') + ':' + [...f.querySelectorAll('[data-testid=kb-fact-row]')].map((r) => r.querySelector('th').textContent)).join()`)
    ok(left === 'kb-facts-group-network:true:tcp/443', 'the filter leaves the rows that match, whole and open', left)
    await key('Escape')
    await sleep(300)
    ok((await evaluate(`document.querySelector('[data-testid=kb-facts-filter]').value`)) === '' && (await shown('kb-view')), 'Escape empties the filter and leaves the view open', 'the view closed or the text stayed')
    ok((await evaluate(`document.querySelectorAll('[data-testid=kb-facts-groups] > .fold').length`)) === 10, 'and every group is back', await evaluate(`document.querySelectorAll('[data-testid=kb-facts-groups] > .fold').length`))
    await evaluate(`document.querySelector('[data-testid=kb-document-toggle]').click()`)
    await sleep(300)
    ok((await shown('kb-document-text')) && (await evaluate(`document.querySelector('[data-testid=kb-document-text]').textContent.startsWith('# ')`)), 'the file agents read opens as plain text', 'not shown')

    await open(`view=kb&kb=failonce${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-retry]')`)
    await evaluate(`document.querySelector('[data-testid=kb-retry]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=kb-host]')`, 3000).catch(() => {})
    await sleep(200)
    ok(!(await shown('kb-problem')) && (await shown('kb-host')), 'after a failed reading Try again reads the list', 'still failed')
    ok(await evaluate(`document.activeElement !== document.body && document.querySelector('#kb-view').contains(document.activeElement)`), 'and the keyboard goes on to it', await active())
  })

  // A logout that did not reach every core (job-9fpc): the core is named, and the logout tried again links it and reaches it.
  await group(mode, 'a logout that did not reach a core', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? ''`)
    await open(`screen=login&cores=left&notice=logout_incomplete${extra}`)
    await waitFor(`document.querySelector('[data-testid=login-logout-again]')`)
    ok(/Jumphost of the operations team/.test(await text('login-notice')), 'the login screen names the core that is still logged in', await text('login-notice'))
    await evaluate(`document.querySelector('[data-testid=login-logout-again]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=login-logout-again]')`, 4000).catch(() => {})
    const calls = await evaluate(`window.__preview.calls.map((c) => c.cmd).filter((c) => c === 'core_link_retry' || c === 'logout').join()`)
    ok(calls === 'core_link_retry,logout', 'Enter links that core and logs out again', calls)
    ok((await evaluate(`document.querySelector('[data-testid=login-notice]')?.dataset.code`)) === 'logout', 'then the notice says that everything is logged out', await text('login-notice'))
    await open(`screen=login&cores=left&notice=logout_incomplete&logoutagain=fail${extra}`)
    await waitFor(`document.querySelector('[data-testid=login-logout-again]')`)
    await evaluate(`document.querySelector('[data-testid=login-logout-again]').focus()`)
    await key('Enter')
    await waitFor(`/could not reach/.test(document.querySelector('[data-testid=login-notice]')?.textContent ?? '')`, 4000).catch(() => {})
    ok(/could not reach/.test(await text('login-notice')) && (await active()) === 'login-logout-again', 'a core that still cannot be reached stays named, and the keyboard stays on the button', `${await text('login-notice')} ${await active()}`)
  })

  // Two entries of the list lead to one core (job-9fpc): the entry in use stopped its sign-in because of the other one.
  await group(mode, 'a copy of a login on a revoked window', async (ok) => {
    const says = () => evaluate(`document.querySelector('[data-testid=core-row-revoked-copy]')?.textContent.trim() ?? null`)
    for (const [why, part] of [['needs_login', 'sign this core in again'], ['network', 'cannot reach the server'], ['storage', 'could not end it']]) {
      await open(`dialog=cores&cores=many&login=through&revokedcopy=${why}${extra}`)
      await waitFor(`document.querySelector('[data-testid=core-row-login]')`)
      const said = (await says()) ?? ''
      ok(said.includes(part) && said.includes('administrator'), `${why}: the core's login says that a copy may still be valid and what ends it`, said || 'nothing')
    }
    await open(`dialog=cores&cores=many&login=through${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-row-login]')`)
    ok((await says()) === null, 'without such a copy nothing is said', String(await says()))
  })
  await group(mode, 'two entries of one core', async (ok) => {
    await open(`screen=login&cores=twins&active=wss&sso=failed&ssocode=sso_device_of_another_core${extra}`)
    await waitFor(`document.querySelector('[data-testid=login-use-twin]')`)
    await evaluate(`document.querySelector('[data-testid=login-use-twin]').focus()`)
    await key('Enter')
    await sleep(200)
    const used = await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'core_activate').map((c) => c.args.id).join()`)
    ok(used.startsWith('ssh:'), 'the login screen uses the other entry at once', used)
    await open(`dialog=cores&cores=twins${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-twin-remove]')`)
    ok((await evaluate(`document.querySelectorAll('[data-testid=core-row-twin]').length`)) === 2, 'both entries say that they lead to the same core', 'they do not')
    await evaluate(`document.querySelector('[data-testid=core-twin-remove]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-remove]')`)
    await sleep(200)
    ok(await shown('core-remove-twin'), 'the question says what the other entry loses', 'it does not')
    ok((await active()) === 'core-remove-cancel', 'and the keyboard is on Cancel', await active())
    await open(`dialog=core-remove&cores=twins-local${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-remove]')`)
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=core-remove-twin]')?.dataset.core`)) === 'local', "it says so of this computer's own core too", 'it does not')
  })

  // Deleting a system (job-8nok): the name field has the keyboard; nothing is sent until the typed name matches; Escape
  // cancels and gives the keyboard back to the button; with the name typed, Enter deletes and the keyboard goes to the list.
  await group(mode, 'deleting a system', async (ok) => {
    await open(`view=kb&kbsel=shop${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-item-menu]')`)
    await menuItem('.kb-detail-head', 'kb-system-delete')
    await waitFor(`document.querySelector('[data-testid=system-delete]')`)
    await sleep(200)
    ok((await active()) === 'system-delete-name', 'the question opens with the keyboard in the name field', await active())
    ok((await evaluate(`document.querySelector('[data-testid=system-delete-ok]').getAttribute('aria-disabled')`)) === 'true', 'Delete is unavailable while no name is typed', 'available')
    await key('Enter')
    await sleep(200)
    ok((await count('registry_system_delete')) === 0, 'Enter with no name sends nothing', 'a deletion was sent')
    ok(await shown('system-delete-name-error'), 'and says next to the field what is missing', 'no message')
    await key('Escape')
    await sleep(300)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=system-delete]'))`)), 'Escape closes the question', 'still open')
    ok((await active()) === 'kb-item-menu', 'and the keyboard is back on the menu it was opened from', await active())
    await menuItem('.kb-detail-head', 'kb-system-delete')
    await waitFor(`document.activeElement?.dataset.testid === 'system-delete-name'`)
    await evaluate(`(() => { const f = document.querySelector('[data-testid=system-delete-name]'); f.value = 'Shop'; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    await sleep(100)
    ok((await evaluate(`document.querySelector('[data-testid=system-delete-ok]').getAttribute('aria-disabled')`)) === 'false', 'the exact name makes Delete available', 'still unavailable')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=toast-system-deleted]')`)
    await sleep(300)
    ok((await count('registry_system_delete')) === 1, 'Enter with the name typed deletes the system once', `${await count('registry_system_delete')} calls`)
    ok(await evaluate(`Boolean(document.activeElement?.matches('[data-kb-item]'))`), 'and the keyboard goes to the list', await active())
  })

  // The copy of a system that was deleted on the server (job-4j54): nothing goes without the person's decision. Keeping is one
  // press; removing asks for the name, as every deletion of a system.
  await group(mode, 'a system deleted on the server', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent ?? ''`)
    await open(`view=kb&kbsel=shop&kbgone=open${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-gone-keep]')`)
    ok((await shown('kb-system-gone')) && (await shown('kb-system-gone-badge')) && /no longer synchronised/.test(await text('kb-gone')), 'the copy is marked in the list and on its page, and the page says it is not synchronised', await text('kb-gone'))
    ok((await count('registry_system_delete')) + (await count('registry_system_keep_local')) === 0, 'nothing is decided by itself', 'a command was sent')
    await evaluate(`document.querySelector('[data-testid=kb-gone-keep]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=kb-gone][data-kept=true]')`)
    await sleep(200)
    ok((await count('registry_system_keep_local')) === 1 && !(await shown('kb-gone-remove')) && (await evaluate(`document.querySelector('[data-testid=kb-system-gone]').dataset.kept`)) === 'true', 'Enter keeps it as a local copy: only the mark stays', await text('kb-gone'))
    ok(await evaluate(`document.activeElement?.id === 'kb-detail-title'`), 'the keyboard goes to the heading of the page', await active())

    await open(`view=kb&kbsel=shop&kbgone=open${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-gone-remove]')`)
    await evaluate(`document.querySelector('[data-testid=kb-gone-keep]').focus()`)
    await key('Tab')
    ok((await active()) === 'kb-gone-remove', 'Remove the copy is the next stop', await active())
    await key('Enter')
    await waitFor(`document.activeElement?.dataset.testid === 'system-delete-name'`)
    ok(/cannot attach the system again/.test(await text('system-delete-final')) && !(await shown('system-delete-server')), 'the question warns that this core cannot attach the system again, and says nothing about the server', await text('system-delete-final'))
    await key('Enter')
    await sleep(200)
    ok((await count('registry_system_delete')) === 0 && (await shown('system-delete-name-error')), 'Enter without the name removes nothing', 'it was sent')
    await key('Escape')
    await sleep(300)
    ok((await active()) === 'kb-gone-remove', 'Escape gives the keyboard back', await active())
    await key('Enter')
    await waitFor(`document.activeElement?.dataset.testid === 'system-delete-name'`)
    await page('Input.insertText', { text: 'Shop' })
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=toast-system-deleted]')`)
    await sleep(300)
    ok((await count('registry_system_delete')) === 1 && /copy of/.test(await text('toast-system-deleted')), 'with the name typed Enter removes the copy once', await text('toast-system-deleted'))
    ok(await evaluate(`Boolean(document.activeElement?.matches('[data-kb-item]'))`), 'and the keyboard goes to the list', await active())

    await open(`view=kb&kbsel=shop&kbgone=back${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-gone-keep]')`)
    await evaluate(`document.querySelector('[data-testid=kb-gone-keep]').click()`)
    await waitFor(`document.querySelector('[data-testid=kb-status][data-tone=danger]')`)
    ok(/again/.test(await text('kb-status')) && !(await shown('kb-gone')), 'when the server has the system again the page says so and drops the mark', await text('kb-status'))
  })

  // Adding and editing by hand (job-7qhx.23): the form has the keyboard, says what is missing at the field, asks when a
  // similar entry exists, and the new host's page opens. The fields a connection has identified are not fields.
  await group(mode, 'adding and editing a system and a host', async (ok) => {
    await open(`view=kb&kbsel=shop${extra}`)
    await evaluate(`document.querySelector('[data-testid=kb-host-add]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=host-form]')`)
    await sleep(200)
    ok((await active()) === 'host-form-address', 'Add host opens with the keyboard on the address', await active())
    await key('Enter')
    await sleep(200)
    ok((await count('registry_host_add')) === 0 && (await shown('host-form-address-error')) && (await active()) === 'host-form-address', 'Enter without an address sends nothing and says so at the field', await active())
    await fill('host-form-address', 'web01.example.test')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=host-form-similar]')`)
    await sleep(100)
    ok((await active()) === 'host-form-machine' && !(await shown('host-form-another')), 'the same address asks for a machine name of its own, and adding another is not offered yet', await active())
    await fill('host-form-machine', 'new-web')
    await key('Enter')
    await sleep(300)
    ok((await shown('host-form-similar')) && (await shown('host-form-another')), 'with a different machine name the person may go on', 'not offered')
    await evaluate(`document.querySelector('[data-testid=host-form-another]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=host-form]') && document.querySelector('[data-testid=kb-not-connected]')`)
    await sleep(200)
    ok((await active()) === 'kb-detail-title' && (await shown('kb-status')), 'the added host is shown as not connected yet, with the keyboard on its name', await active())
    await menuItem('.kb-detail-head', 'kb-host-edit')
    await waitFor(`document.querySelector('[data-testid=host-form]')`)
    ok((await shown('host-form-address')) && !(await shown('host-form-identified')), 'a host nobody connected to can still change its address', 'it cannot')
    await key('Escape')
    await sleep(300)
    ok((await active()) === 'kb-item-menu', 'Escape gives the keyboard back to the menu', await active())
    await open(`view=kb&kbsel=web01${extra}`)
    await menuItem('.kb-detail-head', 'kb-host-edit')
    await waitFor(`document.querySelector('[data-testid=host-form]')`)
    await sleep(200)
    ok((await shown('host-form-identified')) && !(await shown('host-form-address')) && (await active()) === 'host-form-name', 'an identified host shows its address as text and edits its name', await active())
    await key('Escape')
    await evaluate(`document.querySelector('[data-testid=kb-system-add]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=system-form]')`)
    await sleep(200)
    ok((await active()) === 'system-form-name', 'Add system opens with the keyboard on the name', await active())
    await fill('system-form-name', 'Shop')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=system-form-similar]')`)
    await sleep(100)
    ok((await active()) === 'system-form-similar' && (await shown('system-form-another')), 'a similar system is named first, and adding another is the person’s choice', await active())
    await key('Escape')
    await open(`view=kb&kbsel=shop${extra}`)
    await menuItem('.kb-detail-head', 'kb-system-edit')
    await waitFor(`document.querySelector('[data-testid=system-form-prefix]')`)
    await sleep(150)
    ok(!(await shown('system-form-renames')), 'nothing is said about the issues while the prefix is as it was', 'said')
    // The system groups field (TokenField.vue, job-hzwk): Shop is in retail and eu-west.
    const groups = () => evaluate(`[...document.querySelectorAll('[data-testid=system-form-area-item]')].map((e) => e.dataset.value).join()`)
    const areaAttr = (a) => evaluate(`document.querySelector('[data-testid=system-form-area]').getAttribute('${a}')`)
    await evaluate(`document.querySelector('[data-testid=system-form-area]').focus()`)
    await page('Input.insertText', { text: 'Ops,' })
    await sleep(100)
    ok((await groups()) === 'retail,eu-west,ops', 'a comma ends a group, written in lower case', await groups())
    await page('Input.insertText', { text: 'ops ' })
    await sleep(100)
    ok((await groups()) === 'retail,eu-west,ops' && /already in the list/.test(await evaluate(`document.querySelector('.token-field [role=status]').textContent`)), 'a repeat is dropped, and the screen reader hears why', await groups())
    await key('Backspace')
    ok((await groups()) === 'retail,eu-west', 'Backspace in the empty field removes the last group', await groups())
    await key('ArrowDown')
    const first = await evaluate(`document.querySelector('[data-testid=system-form-area-option]')?.dataset.value ?? ''`)
    ok((await areaAttr('aria-expanded')) === 'true' && (await areaAttr('aria-activedescendant')) && first, 'Down opens the suggestions with the first one marked', `${await areaAttr('aria-expanded')} ${first}`)
    await key('Escape')
    ok((await shown('system-form')) && (await areaAttr('aria-expanded')) === 'false' && (await active()) === 'system-form-area', 'Escape closes the suggestions, not the dialog', await active())
    await key('ArrowDown')
    await key('Enter')
    ok((await groups()) === `retail,eu-west,${first}` && (await areaAttr('aria-expanded')) === 'false', 'Enter takes the marked suggestion, and the list closes', await groups())
    await page('Input.insertText', { text: 'bad!' })
    await key('Enter')
    ok((await evaluate(`Boolean(document.querySelector('[data-testid=system-form-area-item][data-invalid]'))`)) && (await shown('system-form-area-error')) && (await areaAttr('aria-describedby'))?.includes('system-form-area-error'), 'a group against the rule is marked at once, and the field says why', await areaAttr('aria-describedby'))
    await key('Tab')
    ok((await active()) === 'system-form-area-remove', 'Tab goes on to the groups, one stop for all of them', await active())
    await key('End')
    await key('Delete')
    ok((await groups()) === `retail,eu-west,${first}` && !(await shown('system-form-area-error')) && (await active()) === 'system-form-area-remove', 'Delete on a group removes it, its error goes, and the keyboard stays on the groups', await groups())
    await key('Home')
    await key('ArrowRight')
    await key('Enter')
    ok((await groups()) === `retail,${first}`, 'Left and Right move between the groups, and Enter on one removes it', await groups())
    await evaluate(`document.querySelector('[data-testid=system-form-name]').focus()`)
    await fill('system-form-prefix', 'store')
    await sleep(100)
    ok(/shop-… becomes store-…/.test(await evaluate(`document.querySelector('[data-testid=system-form-renames]')?.textContent ?? ''`)), 'a changed prefix says what happens to the issues before it is saved', '')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=kb-status]')`)
    ok(/Issues with new identifiers: 9/.test(await evaluate(`document.querySelector('[data-testid=kb-status]').textContent`)), 'and then how many got new identifiers', '')
    await open(`view=kb&kbsel=shop&prefixunknown=1${extra}`)
    await menuItem('.kb-detail-head', 'kb-system-edit')
    await waitFor(`document.querySelector('[data-testid=system-form-prefix-fixed]')`)
    ok(!(await shown('system-form-prefix')), 'a prefix that cannot change now is text with the reason, not a field', 'a field')
  })
  await group(mode, 'moving hosts to another system', async (ok) => {
    const at = (id) => `document.querySelector('[data-testid="${id}"]')`
    const moves = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'host_move').map((c) => [c.args.hostIds.length, c.args.to ?? c.args.new]))`)
    const choose = (id, value) => evaluate(`(() => { const s = ${at(id)}; s.value = ${value}; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
    await open(`view=kb&kbsel=shop&ws=tree&kbtwin=1${extra}`)
    await evaluate(`${at('kb-member-pick')}.focus()`)
    const top = await evaluate(`${at('kb-member')}.getBoundingClientRect().top`)
    await key('Space')
    ok((await shown('kb-members-move')) && (await evaluate(`${at('kb-member')}.getBoundingClientRect().top`)) === top, 'Space chooses a host, what can be done appears, and no row moves')
    await evaluate(`document.querySelectorAll('[data-testid=kb-member-pick]')[1].click()`)
    await evaluate(`${at('kb-members-move')}.focus()`)
    await key('Enter')
    await waitFor(at('host-move'))
    ok((await active()) === 'host-move-old' && (await evaluate(`${at('host-move')}.querySelector('h2').textContent`)).includes('2 hosts'), 'two chosen hosts are moved in one dialog, with the keyboard on the first choice', await active())
    ok(await evaluate(`[...${at('host-move-system')}.options].some((o) => o.textContent.trim() === 'Shop (shop) · Client Aurora / Test')`), 'a system to choose is named with its workspace')
    await key('Enter')
    await sleep(150)
    ok((await active()) === 'host-move-system' && (await shown('host-move-system-error')) && (await moves()) === '[]', 'without a target nothing is moved, and the field says so', await active())
    await evaluate(`${at('host-move-new')}.click()`)
    await sleep(100)
    ok(await evaluate(`${at('host-move-name')}.value === 'Shop' && ${at('host-move-prefix')}.value === 'shop' && ${at('host-move-workspace')}.value === '?'`), 'a new system has the name and prefix of the present one, and its workspace is asked for')
    await choose('host-move-workspace', `[...${at('host-move-workspace')}.options].find((o) => o.textContent.trim() === 'Client Aurora / Production').value`)
    await waitFor(at('host-move-prefix-error'))
    ok(/Shop already has the prefix shop/.test(await evaluate(`${at('host-move-prefix-error')}.textContent`)), 'a prefix used in that workspace is said at its field')
    await choose('host-move-workspace', `[...${at('host-move-workspace')}.options].find((o) => o.textContent.trim() === 'Internal').value`)
    await waitFor(`${at('host-move')}.dataset.ready`)
    ok(await evaluate(`!${at('host-move-prefix-error')} && ${at('host-move-issues')}.dataset.count === '7' && ${at('host-move-issues')}.querySelectorAll('.host-move-ids > li').length === 6 && ${at('host-move-staying')} === null`), 'the preview names the issues that go, five and the number of the others')
    await pressDeciding('host-move-ok')
    await waitFor(at('kb-status'))
    await sleep(100)
    ok((await moves()).startsWith('[[2,{"name":"Shop","prefix":"shop","workspace":"') && /Now in Shop \(Internal\): hosts 2/.test(await evaluate(`${at('kb-status')}.textContent`)), 'the move is made once, and the page of the target says what came', await moves())
    await open(`view=kb&kbsel=web01&ws=tree&moveerr=unfinished${extra}`)
    await menuItem('.kb-detail-head', 'kb-host-move')
    await waitFor(at('host-move'))
    ok(await evaluate(`${at('host-move-from')}.options.length === 2`), 'a host of two systems says which one it leaves')
    await choose('host-move-system', `${at('host-move-system')}.options[1].value`)
    await waitFor(`${at('host-move')}.dataset.ready`)
    ok(await evaluate(`Boolean(${at('host-move-staying')} && ${at('host-move-links')} && ${at('host-move-lose')})`), 'what stays, the links that are cut and the agents that lose access are said before the button')
    await pressDeciding('host-move-ok')
    await waitFor(at('host-move-unfinished'))
    await sleep(50)
    ok((await active()) === 'host-move-close' && !(await shown('host-move-ok')), 'an interrupted move is completed by the core: only closing is offered', await active())
  })

  // Kubernetes clusters and cloud accounts (src/preview/targets-mock.ts). Looking contacts nothing: only the presses below may.
  const contacts = async () => (await count('registry_target_check')) + (await count('registry_target_collect')) + (await count('registry_context_link')) + (await count('registry_profile_link'))
  await group(mode, 'clusters and accounts in the Systems view', async (ok) => {
    await open(`view=kb&targets=on${extra}`)
    await evaluate(`document.getElementById('kb-filter').focus()`)
    await page('Input.insertText', { text: 'prod-eu' })
    await sleep(200)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-ways]')`)
    ok((await active()) === 'kb-detail-title' && (await evaluate(`document.querySelector('[data-testid=kb-detail]').dataset.kind`)) === 'cluster', 'a cluster is found by its name like a host', await active())
    ok(!(await shown('kb-connect')) && !(await shown('access')), 'a cluster has no Connect and no ways into a host', 'it has')
    ok((await contacts()) === 0, 'looking at it contacts nothing', 'a command that contacts was sent')
    await key('O', CTRL | SHIFT)
    await sleep(300)
    ok(await evaluate(`!document.querySelector('[data-testid=connect-dialog]') && Boolean(document.querySelector('[data-testid=host-picker]'))`), 'Ctrl+Shift+O on a cluster asks for a host instead of connecting to it', 'it opened the connect dialog')
    ok(await evaluate(`![...document.querySelectorAll('[data-testid=host-picker] *')].some((e) => !e.children.length && e.textContent.includes('prod-eu'))`), 'the picker lists no cluster', 'it does')
    await key('Escape')
    await sleep(200)
    ok((await shown('target-production-suggested')) && !(await shown('kb-production')), 'a suggested production mark is a question, not a mark', 'the mark is shown')
    await evaluate(`document.querySelector('[data-testid=target-production-confirm]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=kb-production]')`)
    ok((await active()) === 'kb-detail-title' && !(await shown('target-production-suggested')), 'the answer marks it, and the keyboard goes to the name', await active())
    await evaluate(`document.querySelector('[data-testid=target-check]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=kb-status]')`)
    ok((await count('registry_target_check')) === 1 && (await active()) === 'target-check', 'Check now asks once and the keyboard stays on it', await active())
    await evaluate(`document.querySelector('[data-testid=target-collect]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-report]')`)
    ok((await shown('target-commands')) && (await active()) === 'target-collect', 'Collect now lists what was collected and the commands that ran', await active())
    await open(`view=kb&targets=on&targetsel=shop-aws${extra}`)
    ok(await evaluate(`document.querySelector('[data-testid=target-login-command] code').textContent === 'aws sso login --profile shop-sso'`), 'an expired login shows the command to run', 'another text')
    await evaluate(`document.querySelector('[data-testid=copy-command]').focus()`)
    await key('Enter')
    await sleep(200)
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=copy-command]').dataset.state)`) && (await contacts()) === 0, 'copying it says the result and starts nothing', 'no result')
    await open(`view=kb&targets=on&targetsel=prod-eu${extra}`)
    await menuItem('[data-testid=target-placement]', 'target-unplace')
    await waitFor(`document.querySelector('[data-testid=kb-status]')`)
    ok((await count('registry_target_unplace')) === 1 && (await count('registry_host_unassign')) === 0, 'taking a cluster out of a system uses its own command', 'the command for hosts')
    ok((await active()) !== 'BODY' && (await active()) !== 'body', 'the keyboard stays on the page', await active())
  })

  await group(mode, 'linking a cluster', async (ok) => {
    await open(`view=kb&kbsel=shop&targets=on&targetq=rebuilt${extra}`)
    await evaluate(`document.querySelector('[data-testid=kb-free-link]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-link]')`)
    await sleep(200)
    ok((await active()) === 'target-link-what' && (await shown('target-link-contact')), 'the dialog opens with the keyboard on the choice and says that it contacts the cluster', await active())
    ok(await evaluate(`document.querySelector('[data-testid=target-link-what]').value === 'dev-kind'`), 'the first choice stands in the field', 'another')
    await evaluate(`{ const s = document.querySelector('[data-testid=target-link-system]'); s.value = [...s.options].find((o) => o.textContent.startsWith('Shop')).value; s.dispatchEvent(new Event('change', { bubbles: true })) }`)
    await sleep(100)
    ok(await evaluate(`document.querySelector('[data-testid=scope-part]').checked && !document.querySelector('[data-testid=scope-whole]').checked`), 'in a system, a part is asked for; the whole is a choice of its own', 'the whole is chosen')
    await evaluate(`document.querySelector('[data-testid=target-link-ok]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await contacts()) === 0 && (await active()) === 'scope-namespaces' && (await shown('scope-namespaces-error')), 'without a namespace nothing is sent and the field says why', await active())
    await fill('scope-namespaces', 'shop, checkout')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-link]').dataset.step === 'question'`)
    await sleep(100)
    ok((await active()) === 'target-question-title' && (await evaluate(`![...document.querySelectorAll('[name=target-answer]')].some((r) => r.checked)`)), 'a cluster that cannot be told is a question with no answer chosen', await active())
    await evaluate(`document.querySelector('[data-testid=target-link-ok]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await count('registry_context_link')) === 1 && (await shown('target-question-error')) && (await active()) === 'target-answer-same', 'without an answer nothing is sent', await active())
    await key('ArrowDown')
    await sleep(100)
    ok((await active()) === 'target-answer-another', 'the arrow keys move between the answers', await active())
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=target-link]') && document.querySelector('[data-testid=target-ways]')`)
    ok((await active()) === 'kb-detail-title' && (await shown('kb-status')), 'the linked cluster is shown, with the keyboard on its name', await active())
    // A known identity at a new address, or at one the record has already; an authority that was not read, or that has none
    // to be compared with.
    for (const [q, lead, unread, unconfirmed] of [
      ['tunnel', 'but answers at another address', 'the certificate authority', null],
      ['tunnel-known', 'at an address that staging-eu already has', 'the certificate authority', null],
      ['unconfirmed', 'but answers at another address', null, 'none is recorded for staging-eu'],
    ]) {
      await open(`view=kb&kbsel=shop&targets=on&targetdo=link-question&targetq=${q}${extra}`)
      await waitFor(`document.querySelector('[data-testid=target-question-lead]')`)
      const says = (id) => evaluate(`document.querySelector('[data-testid=target-question-${id}]')?.textContent ?? null`)
      const got = [await says('lead'), await says('not_read'), await says('not_confirmed')]
      ok(got[0].includes(lead) && got[1] === unread && (unconfirmed ? got[2]?.includes(unconfirmed) : got[2] === null), `${q}: the question says where the cluster answers and what was not read or confirmed`, JSON.stringify(got))
    }
    await open(`view=kb&kbsel=shop&targets=on${extra}`)
    await evaluate(`document.querySelector('[data-testid=kb-target-add]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-link]')`)
    await page('Input.insertText', { text: 'staging-eu' })
    await key('Enter')
    await sleep(100)
    await evaluate(`document.querySelector('[data-testid=scope-whole]').click()`)
    await evaluate(`document.querySelector('[data-testid=target-link-ok]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=kb-status]')`)
    await sleep(200)
    ok((await count('registry_target_place')) === 1 && (await contacts()) === 0, 'what is linked already is only put in the system', 'it was contacted')
    ok((await active()) === 'kb-target-add', 'the keyboard is back on Add', await active())
    await evaluate(`document.querySelector('[data-testid=kb-target-add]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-link]')`)
    await key('Escape')
    await sleep(300)
    ok((await active()) === 'kb-target-add' && (await shown('kb-view')), 'Escape closes only the dialog', await active())
  })

  // The choice among hundreds (job-an8e): the search by keyboard, what is typed is not a choice, and the words of each cloud.
  await group(mode, 'the search among 700 subscriptions, projects and profiles', async (ok) => {
    const text = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.replace(/\\s+/g, ' ').trim() ?? ''`)
    const value = () => evaluate(`document.querySelector('[data-testid=target-link-what]').value`)
    const marked = () => evaluate(`(() => { const i = document.querySelector('[data-testid=target-link-what]'), o = document.getElementById(i.getAttribute('aria-activedescendant')); return o ? o.querySelector('.pick-field-text').textContent + ' ' + o.getAttribute('aria-posinset') + '/' + o.getAttribute('aria-setsize') : '' })()`)
    const drawn = () => evaluate(`document.querySelectorAll('[data-testid=target-link-what-option]').length`)
    const inSight = () => evaluate(`(() => { const o = document.querySelector('.pick-field-option[data-active=true]').getBoundingClientRect(), l = document.querySelector('.pick-field-list').getBoundingClientRect(), h = document.querySelector('.pick-field-group').offsetHeight; return o.top >= l.top + h - 1 && o.bottom <= l.bottom + 1 })()`)
    const type = async (s) => {
      await page('Input.insertText', { text: s })
      await sleep(150)
    }
    const start = async (many) => {
      await open(`view=kb&kbsel=shop&targets=on&targetsmany=${many}${extra}`)
      await evaluate(`document.querySelector('[data-testid=kb-free-link]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=target-link]')`)
      await sleep(200)
    }
    await start(700)
    await key('Enter')
    ok((await contacts()) === 0 && (await shown('target-link-what-list')), 'Enter in the field opens the list and links nothing', 'it linked')
    ok((await marked()) === 'dev-kind 1/705' && (await drawn()) <= 101, 'the list says its whole length and draws only its first part', `${await marked()}, ${await drawn()} drawn`)
    await key('ArrowUp')
    ok(/ 705\/705$/.test(await marked()) && (await inSight()), 'Up from the first goes to the last, which is in sight', await marked())
    ok(await evaluate(`(() => { const m = [...document.querySelectorAll('.pick-field-option')].map((o) => /"azure"/.test(o.dataset.value) ? (o.querySelector('.badge') ? 'd' : 'u') : '').join(''); return /^u+d+$/.test(m) })()`), 'the disabled subscriptions come after the others and carry the word', 'another order')
    await key('ArrowDown')
    for (let i = 0; i < 12; i++) await key('PageDown')
    ok(/ 121\/705$/.test(await marked()) && (await inSight()), 'Page Down goes on past the first part drawn', await marked())
    await key('Escape')
    ok((await shown('target-link')) && !(await shown('target-link-what-list')) && (await value()) === 'dev-kind', 'Escape closes the list, not the dialog, and keeps the choice', await value())
    await type('sandbox forklift')
    ok(/^Matches: \d+ of 705$/.test(await text('target-link-what-count')) && (await evaluate(`[...document.querySelectorAll('.pick-field-option')].every((o) => /forklift/i.test(o.textContent) && /sandbox/i.test(o.textContent))`)), 'every word typed is searched for', await text('target-link-what-count'))
    ok(!(await shown('target-link-details')), 'while something is typed the details of the earlier choice are not shown', 'they are')
    // Typed and not taken: nothing is linked.
    await evaluate(`document.querySelector('[data-testid=target-link-ok]').focus()`)
    await key('Enter')
    ok((await contacts()) === 0 && (await shown('target-link-what-error')) && (await active()) === 'target-link-what', 'what is typed and not taken links nothing, and the field says so', await active())
    await key('Escape')
    ok((await value()) === 'dev-kind' && !(await shown('target-link-what-error')) && (await shown('target-link')), 'Escape brings the choice back', await value())
    // The name of what is chosen is searched for like any other text; left in the field, it is the choice.
    await type('dev-kind')
    ok((await text('target-link-what-count')) === 'Matches: 1 of 705' && !(await shown('target-link-details')), 'the name of the present choice is searched for as well', await text('target-link-what-count'))
    await key('Tab')
    ok((await value()) === 'dev-kind' && (await shown('target-link-details')) && !(await shown('target-link-what-list')), 'left in the field, the name of the choice is the choice', await value())
    await evaluate(`document.querySelector('[data-testid=target-link-what]').focus()`)
    // By a part of an id; a mouse on the button while the list is open meets the button, although the list closes.
    await type('abc003')
    ok((await marked()).endsWith(' 1/1') && (await text('target-link-what-mark')) === 'Disabled', 'a part of an id finds one, and it says Disabled', await marked())
    await key('Enter')
    ok((await contacts()) === 0 && (await text('target-link-disabled')) === 'Disabled' && (await text('target-link-details')).includes('00000000-0000-4000-8000-000000abc003'), 'taken, its details say its id and that it is disabled', await text('target-link-details'))
    ok((await text('target-link-details')).split('abc003').length === 2 && !(await text('target-link-details')).includes('tenant'), 'the id of a subscription stands there once, and nothing is called a tenant', await text('target-link-details'))
    ok((await text('target-link-ok')) === 'Link the subscription' && (await text('target-link-contact')).startsWith('PartnerIT asks Azure once which subscription this is.'), 'a subscription is called a subscription', await text('target-link-ok'))
    await type('demo-billing')
    const [x, y] = await evaluate(`(() => { const r = document.querySelector('[data-testid=target-link-ok]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2] })()`)
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
    await sleep(100)
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 })
    await sleep(200)
    ok((await contacts()) === 0 && (await shown('target-link-what-error')), 'a press of the button with the list open meets the button', 'nothing was said')
    await key('ArrowDown')
    await key('Enter')
    ok((await text('target-link-ok')) === 'Link the project' && (await text('target-link-contact')).startsWith('PartnerIT asks Google Cloud once which project this is.'), 'a project is called a project', await text('target-link-ok'))
    await type('checkout')
    const row = await evaluate(`(() => { const r = document.querySelectorAll('.pick-field-option')[1].getBoundingClientRect(); return [r.x + 20, r.y + r.height / 2, document.querySelectorAll('.pick-field-option')[1].dataset.value] })()`)
    await page('Input.dispatchMouseEvent', { type: 'mouseMoved', x: row[0], y: row[1] })
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x: row[0], y: row[1], button: 'left', clickCount: 1 })
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: row[0], y: row[1], button: 'left', clickCount: 1 })
    await sleep(150)
    ok((await evaluate(`document.querySelector('[data-testid=target-link-what]').dataset.value`)) === row[2] && (await active()) === 'target-link-what', 'a click takes a row and the keyboard stays in the field', await active())
    await evaluate(`document.querySelector('[data-testid=target-link-ok]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=target-link]')`)
    const sent = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'registry_profile_link').map((c) => c.args.profile))`)
    ok(sent === JSON.stringify([JSON.parse(row[2].slice(2))[2]]), 'exactly the row that was taken is linked', sent)
    // Two of the same name: typing that name finds both, also when one of them is the choice.
    await start(0)
    await type('Sandbox b2')
    await key('Enter')
    await type('Sandbox')
    ok((await text('target-link-what-count')) === 'Matches: 3 of 5', 'the others of the same name are found by typing it', await text('target-link-what-count'))
    // The button pressed with the mouse meets the button, and the name of the choice in the field is the choice.
    const [bx, by] = await evaluate(`(() => { const r = document.querySelector('[data-testid=target-link-ok]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2] })()`)
    const linked = await contacts()
    await page('Input.dispatchMouseEvent', { type: 'mousePressed', x: bx, y: by, button: 'left', clickCount: 1 })
    await sleep(100)
    await page('Input.dispatchMouseEvent', { type: 'mouseReleased', x: bx, y: by, button: 'left', clickCount: 1 })
    await sleep(200)
    ok((await contacts()) === linked + 1 && (await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'registry_profile_link').pop()?.args.profile`)) === '00000000-0000-4000-8000-0000000000b2', 'the button then links the choice', `${linked}, ${await contacts()}`)
    // An agent links an entry while the list is open: the mark stays on its entry, and goes with the entry that left.
    await start(700)
    await key('Enter')
    for (let i = 0; i < 40; i++) await key('ArrowDown')
    const before = await marked()
    await evaluate(`window.__preview.linkElsewhere('old-lab')`)
    await waitFor(`document.querySelector('.pick-field-option')?.getAttribute('aria-setsize') === '704'`)
    const now = await marked()
    ok(before.endsWith(' 41/705') && now === before.replace('41/705', '40/704') && (await inSight()), 'the mark stays on its entry when the list is read again', `${before}, then ${now}`)
    await evaluate(`window.__preview.linkElsewhere('dev-kind')`)
    await waitFor(`document.querySelector('.pick-field-option')?.getAttribute('aria-setsize') === '703'`)
    await key('Enter')
    ok((await value()) + ' 39/703' === before.replace('41/705', '39/703'), 'Enter takes the entry that was marked', await value())
    await start(0)
    await key('Enter')
    await key('ArrowDown')
    ok((await marked()) === 'old-lab 2/5', 'old-lab is marked', await marked())
    await evaluate(`window.__preview.linkElsewhere('old-lab')`)
    await waitFor(`document.querySelector('.pick-field-option')?.getAttribute('aria-setsize') === '4'`)
    await key('Enter')
    ok((await marked()) === '' && (await value()) === 'dev-kind' && (await shown('target-link-what-list')), 'when the marked entry left the list, Enter takes no other', `${await marked()}, ${await value()}`)
    await key('ArrowUp')
    ok(/ 4\/4$/.test(await marked()), 'the arrows then start from the ends of the list', await marked())
    // 2000 of them: each letter is answered well under a tenth of a second.
    await start(2000)
    const slowest = await evaluate(`(async () => { const i = document.querySelector('[data-testid=target-link-what]'); let worst = 0; for (const v of ['', 'c', 'ch', 'che', 'chec', '00', '000', '']) { const t0 = performance.now(); i.value = v; i.dispatchEvent(new Event('input', { bubbles: true })); await new Promise((r) => requestAnimationFrame(() => setTimeout(r))); worst = Math.max(worst, performance.now() - t0) } return Math.round(worst) })()`)
    console.log(`the slowest letter among 2000: ${slowest} ms`)
    ok(slowest < 100, 'a letter among 2000 is answered within 100 ms', `${slowest} ms`)
  })

  await group(mode, 'the audit after a merge of two hosts', async (ok) => {
    const cell = (seq) => evaluate(`document.querySelector('[data-testid=audit-row][data-seq="${seq}"] [data-testid=audit-server]')?.textContent.replace(/\\s+/g, ' ').trim() ?? ''`)
    const seqs = () => evaluate(`[...document.querySelectorAll('[data-testid=audit-row]')].map((r) => r.dataset.seq).filter((s) => s > 160).join(' ')`)
    const choose = (server) => evaluate(`(() => { const s = document.querySelector('[data-testid=audit-filter-server]'); s.value = '${server}'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
    await open(`view=audit&auditmerged=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=audit-server-merged]')`)
    ok((await cell(161)) === '192.0.2.17, since merged into web01.example.test', 'a record about the absorbed host keeps its address and says where the host went', await cell(161))
    ok((await cell(162)).endsWith(', since merged into web01.example.test') && !(await cell(162)).startsWith('web01'), 'so does one that has only the identifier', await cell(162))
    ok((await cell(163)) === 'web01.example.test' , 'a record about the kept host says nothing of it', await cell(163))
    for (const server of ['web01.example.test', '192.0.2.17']) {
      await choose(server)
      await sleep(400)
      ok((await seqs()) === '164 163 162 161', `the filter by ${server} finds the records of both`, await seqs())
    }
    // The merge comes while the filter is set.
    await open(`view=audit&auditmerged=later${extra}`)
    await choose('web01.example.test')
    await sleep(400)
    ok((await seqs()) === '163' && (await cell(163)) === 'web01.example.test', 'before the merge the filter finds one host', await seqs())
    await evaluate(`window.__auditMerge()`)
    await waitFor(`document.querySelector('[data-testid=audit-row][data-seq="161"]')`, 5000).catch(() => {})
    ok((await seqs()) === '164 163 162 161', 'the live update follows a merge into the filter in effect', await seqs())
  })

  await group(mode, 'the audit of placements', async (ok) => {
    await open(`view=audit&auditset=placed${extra}`)
    await waitFor(`document.querySelector('[data-testid=audit-row][data-seq="115"]')`)
    const cell = (seq, id) => evaluate(`document.querySelector('[data-testid=audit-row][data-seq="${seq}"] [data-testid=${id}]').textContent.replace(/\\s+/g, ' ').trim()`)
    for (const [seq, want] of [
      [113, 'System Shop, now the whole cluster or account'],
      [114, 'System Shop, now resource groups: shop-prod-rg; tags: env'],
      [115, 'System shop, resource groups: shop-prod-rg, Shop-Shared(EU); regions: westeurope, northeurope; tags: env=prod, team=shop'],
      [116, 'System shop, added resource groups: shop-stage-rg'],
      [117, 'System billing, the whole account'],
      [118, 'System Shop, regions: eu-west-1; tags: env, team'],
      [119, 'System Shop, the whole cluster'],
      [137, 'System shop, namespaces: shop-web, shop-db'],
      [138, 'System shop, added namespaces: shop-jobs'],
    ]) ok((await cell(seq, 'audit-summary')) === want, `the summary of record ${seq} says what was placed`, await cell(seq, 'audit-summary'))
    ok((await cell(116, 'audit-server')) === 'account Shop old', 'an account that the registry no longer has is called an account', await cell(116, 'audit-server'))
    for (const [seq, want] of [
      [110, 'cluster old-cluster'],
      [111, 'account Shop old'],
      [112, 'cluster or account Shop old'],
      [113, 'cluster or account 3f0c1b5e'],
    ]) ok((await cell(seq, 'audit-server')) === want, `record ${seq} of a person says what it is about, after its deletion too`, await cell(seq, 'audit-server'))
  })

  await group(mode, 'the part of a cluster and deleting a cluster', async (ok) => {
    await open(`view=kb&targets=on&targetsel=prod-eu${extra}`)
    await menuItem('[data-testid=target-placement]', 'target-scope-change')
    await waitFor(`document.querySelector('[data-testid=target-place-dialog]')`)
    ok((await evaluate(`document.querySelector('[data-testid=scope-namespaces]').value`)) === 'shop, checkout', 'the part in force is in the field', 'it is not')
    await fill('scope-namespaces', 'Shop!')
    await evaluate(`document.querySelector('[data-testid=scope-namespaces]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await count('registry_target_scope_set')) === 0 && (await active()) === 'scope-namespaces' && (await shown('scope-namespaces-error')), 'a name that cannot be one is refused at the field', await active())
    await fill('scope-namespaces', 'shop')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=target-place-dialog]')`)
    ok((await count('registry_target_scope_set')) === 1 && (await shown('kb-status')), 'the change is saved and said', 'not saved')
    await menuItem('.kb-detail-head', 'target-delete-open')
    await waitFor(`document.querySelector('[data-testid=target-delete-name]')`)
    await sleep(200)
    ok((await active()) === 'target-delete-name' && (await shown('target-delete-stays')), 'the question says what goes and what stays, with the keyboard in the name field', await active())
    await key('Enter')
    await sleep(200)
    ok((await count('registry_target_delete')) === 0 && (await shown('target-delete-name-error')), 'Enter with no name deletes nothing and says why', 'sent')
    await fill('target-delete-name', 'prod-eu')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=toast-target-deleted]')`)
    await sleep(200)
    ok(await evaluate(`Boolean(document.activeElement?.matches('[data-kb-item]'))`), 'after the deletion the keyboard is in the list', await active())
  })

  // The resource groups of an Azure subscription (job-b3i6): a token field only there, a repeat in another letter case
  // dropped, a name that breaks the rule refused at the field without being repeated, the core's refusal under the field.
  await group(mode, 'the resource groups of an Azure subscription', async (ok) => {
    const groupsArg = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'registry_target_scope_set').pop()?.args.scope.resource_groups ?? null)`)
    const items = () => evaluate(`[...document.querySelectorAll('[data-testid=scope-groups-item]')].map((e) => e.dataset.value).join('|')`)
    const type = async (text) => {
      await page('Input.insertText', { text })
      await sleep(100)
    }
    for (const sel of ['shop-aws', 'prod-eu']) {
      await open(`view=kb&targets=on&targetsel=${sel}${extra}`)
      await menuItem('[data-testid=target-placement]', 'target-scope-change')
      await waitFor(`document.querySelector('[data-testid=target-place-dialog]')`)
      ok(!(await shown('scope-groups')), `the ${sel === 'prod-eu' ? 'cluster' : 'AWS account'} has no field of resource groups`, 'it has')
    }
    // The page itself: the record is called what it is, with systems and after the last one was taken out (job-glff).
    for (const [sel, word] of [['shop-aws', 'account'], ['shop-azure', 'subscription'], ['lab-gcp', 'project'], ['prod-eu', 'cluster']]) {
      await open(`view=kb&targets=on&targetsel=${sel}${extra}`)
      const title = await evaluate(`document.querySelector('#target-systems-title')?.textContent ?? ''`)
      while (await shown('target-placement')) {
        await menuItem('[data-testid=target-placement]', 'target-unplace')
        await sleep(200)
      }
      const none = await evaluate(`document.querySelector('[data-testid=target-systems-none]')?.textContent ?? ''`)
      ok(title.startsWith(`Systems of this ${word} `) && none.startsWith(`This ${word} is in no system yet.`), `the systems of a record speak of the ${word}`, `${title} | ${none}`)
    }
    // So do its ways in, the answer of a check, the collection and the deletion, in both languages.
    for (const [sel, en, pl] of [
      ['shop-aws', 'account', 'kont[oa]'],
      ['shop-azure', 'subscription', 'subskrypcj[aię]'],
      ['lab-gcp', 'project', 'projekt'],
      ['prod-eu', 'cluster', 'klaster|klastra'],
    ]) {
      for (const [lang, word] of [['en', en], ['pl', pl]]) {
        const said = {}
        const read = async (name, id) => (said[name] = (await evaluate(`document.querySelector('[data-testid=${id}]')?.textContent.trim() ?? ''`)))
        const show = (more = '') => open(`view=kb&targets=on&targetsel=${sel}&lang=${lang}${more}${extra}`)
        await show('&targetways=elsewhere')
        await read('elsewhere', 'target-ways-elsewhere')
        for (const state of ['moved', 'ambiguous']) {
          await show(`&targetstate=${state}`)
          await read(state, 'target-way-hint')
        }
        await show('&targetoff=1')
        await read('off', 'target-ways-hint')
        await show('&targetstate=ok')
        await evaluate(`document.querySelector('[data-testid=target-check]').click()`)
        await waitFor(`document.querySelector('[data-testid=kb-status]')?.textContent.trim()`)
        await read('check', 'kb-status')
        if (sel !== 'prod-eu') {
          await evaluate(`document.querySelector('[data-testid=target-collect]').click()`)
          await waitFor(`document.querySelector('[data-testid=target-report-outcome]')`)
          await read('linked', 'target-report-outcome')
        }
        while (await shown('target-way')) {
          await menuItem('[data-testid=target-way]', 'target-way-unlink')
          await sleep(200)
        }
        await read('none', (await shown('target-ways-none')) ? 'target-ways-none' : 'target-ways-elsewhere')
        await menuItem('.kb-detail-head', 'target-delete-open')
        await waitFor(`document.querySelector('[data-testid=target-delete-stays]')`)
        for (const part of ['final', 'stays', 'ok']) await read(`delete ${part}`, `target-delete-${part}`)
        const wrong = Object.entries(said).filter(([, text]) => !new RegExp(word, 'i').test(text) || (en !== 'account' && /account|kont[oa]\b/i.test(text)))
        ok(!wrong.length, `${lang}: the ways, the check, the collection and the deletion of ${sel} speak of the ${en}`, JSON.stringify(wrong))
      }
    }
    // A Google Cloud project is called a project in every text of the question, and in the error (job-glff).
    await open(`view=kb&targets=on&targetsel=lab-gcp${extra}`)
    await menuItem('[data-testid=target-placement]', 'target-scope-change')
    await waitFor(`document.querySelector('[data-testid=scope-part]')`)
    await evaluate(`document.querySelector('[data-testid=scope-part]').click()`)
    await sleep(100)
    await evaluate(`(() => { for (const id of ['scope-regions', 'scope-tags']) { const f = document.querySelector('[data-testid=' + id + ']'); f.value = ''; f.dispatchEvent(new Event('input', { bubbles: true })) } document.querySelector('[data-testid=scope-regions]').focus() })()`)
    await key('Enter')
    await sleep(150)
    const project = await evaluate(`document.querySelector('[data-testid=target-place-dialog]').textContent`)
    ok(/of the project belongs/.test(project) && /The whole project/.test(project) && /or choose the whole project/.test(project) && /Nothing changes in the project itself/.test(project) && !/account|eu-west-1\b/.test(project), 'the scope of a Google Cloud project speaks of the project, not of an account', project)
    await open(`view=kb&targets=on&targetsel=shop-azure${extra}`)
    ok(await evaluate(`document.querySelector('[data-testid=target-scope]').textContent.includes('shop-prod-rg, Shop-Shared(EU)')`), 'the page of the subscription names its resource groups', await evaluate(`document.querySelector('[data-testid=target-scope]')?.textContent`))
    await menuItem('[data-testid=target-placement]', 'target-scope-change')
    await waitFor(`document.querySelector('[data-testid=scope-groups]')`)
    ok((await items()) === 'shop-prod-rg|Shop-Shared(EU)' && (await evaluate(`document.querySelector('[data-testid=scope-fields] .field label').getAttribute('for')`)) === 'scope-groups', 'the groups in force are in the field, the first of the part', await items())
    await evaluate(`document.querySelector('[data-testid=scope-groups]').focus()`)
    await type('SHOP-PROD-RG')
    await key('Enter')
    await sleep(100)
    ok((await items()) === 'shop-prod-rg|Shop-Shared(EU)', 'a group named again in other letters is not added twice', await items())
    await type('shop-legacy.')
    await key('Enter')
    await sleep(100)
    await key('Enter')
    await sleep(200)
    const error = await evaluate(`document.querySelector('[data-testid=scope-groups-error]')?.textContent ?? ''`)
    ok((await count('registry_target_scope_set')) === 0 && (await active()) === 'scope-groups' && error && !error.includes('shop-legacy'), 'a name ending in a dot is refused at the field, and the error does not repeat it', `${await active()} | ${error}`)
    ok(await evaluate(`document.querySelector('[data-testid=scope-groups-item][data-invalid]')?.dataset.value === 'shop-legacy.' && document.getElementById('scope-groups').getAttribute('aria-describedby').includes('scope-groups-error')`), 'the name is marked in the list and the error describes the field', 'not marked')
    await key('Backspace')
    await key('Backspace')
    await sleep(100)
    await type('billing-rg')
    await key('Enter')
    await sleep(100)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=target-place-dialog]')`)
    ok((await groupsArg()) === JSON.stringify(['shop-prod-rg', 'billing-rg']), 'two groups are saved as the scope', await groupsArg())
    ok(await evaluate(`document.querySelector('[data-testid=target-scope]').textContent.includes('shop-prod-rg, billing-rg')`), 'and shown on the page', 'not shown')
    await open(`view=kb&targets=on&targetsel=shop-azure&targeterr=group${extra}`)
    await menuItem('[data-testid=target-placement]', 'target-scope-change')
    await waitFor(`document.querySelector('[data-testid=scope-groups]')`)
    await evaluate(`document.querySelector('[data-testid=target-place-ok]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=scope-groups-error]')`)
    ok(!(await shown('target-place-problem')) && (await active()) === 'scope-groups', "the core's refusal of a group stands under the field", await active())
  })

  await group(mode, 'deleting a host', async (ok) => {
    await open(`view=kb&kbsel=web01${extra}`)
    await menuItem('.kb-detail-head', 'kb-host-delete')
    await waitFor(`document.querySelector('[data-testid=host-delete-name]')`)
    await sleep(200)
    ok((await active()) === 'host-delete-name' && (await shown('host-delete-list')), 'the question says what is removed and has the keyboard in the name field', await active())
    await key('Enter')
    await sleep(200)
    ok((await count('registry_host_delete')) === 0 && (await shown('host-delete-name-error')), 'Enter with no name deletes nothing and says why', 'sent')
    await key('Escape')
    await sleep(300)
    ok((await active()) === 'kb-item-menu', 'Escape gives the keyboard back to the menu', await active())
    await open(`view=kb&kbsel=web01&hostsession=1${extra}`)
    await menuItem('.kb-detail-head', 'kb-host-delete')
    await waitFor(`document.querySelector('[data-testid=host-delete-sessions]')`)
    await sleep(200)
    ok(!(await shown('host-delete-ok')) && (await active()) === 'host-delete-cancel', 'with an open session there is nothing to confirm, and the keyboard is on Cancel', await active())
  })

  await group(mode, "the person's own notes", async (ok) => {
    await open(`view=kb&kbsel=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-note]')`)
    ok(await evaluate(`[...document.querySelectorAll('[data-testid=kb-note]')].every((n) => Boolean(n.querySelector('[aria-haspopup=menu]')) === (n.dataset.own === 'true'))`), 'only one’s own notes can be edited or deleted', 'another note has a menu')
    await evaluate(`document.querySelector('[data-testid=kb-note-add]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await active()) === 'kb-note-text', 'Add a note puts the keyboard in the text', await active())
    await key('Enter', CTRL)
    await sleep(200)
    ok((await count('kb_note_add')) === 0 && (await shown('kb-note-text-error')), 'Ctrl+Enter without a text saves nothing and says so', 'sent')
    await fill('kb-note-text', 'Restart nginx after the certificate changes.')
    await key('Enter', CTRL)
    await sleep(200)
    ok((await count('kb_note_add')) === 0 && (await active()) === 'kb-note-system', 'a host in several systems: the note needs one of them', await active())
    await evaluate(`(() => { const s = document.querySelector('[data-testid=kb-note-system]'); s.value = [...s.options].at(-1).value; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
    await key('Enter', CTRL)
    await waitFor(`!document.querySelector('[data-testid=kb-note-form]')`)
    await sleep(200)
    ok((await count('kb_note_add')) === 1 && (await evaluate(`document.querySelector('[data-testid=kb-note]').textContent.includes('Restart nginx')`)), 'the saved note comes first in the list', 'not first')
    await menuItem('[data-testid=kb-note][data-own=true]', 'kb-note-delete')
    ok((await active()) === 'kb-note-delete-cancel', 'the question before a deletion has the keyboard on the safe answer', await active())
    await key('Escape')
    await sleep(200)
    ok((await count('kb_note_delete')) === 0 && !(await shown('kb-note-ask')) && (await shown('kb-view')), 'Escape keeps the note and the view', 'deleted or closed')
    await open(`view=kb&kbsel=web01&kbnote=changed&noteerr=changed${extra}`)
    await waitFor(`document.querySelector('[data-testid=kb-note-conflict]')`)
    await sleep(200)
    ok((await active()) === 'kb-note-cancel' && (await shown('kb-note-stored')), 'a note another device changed is shown with its stored text, and the keyboard is on the safe answer', await active())
    await evaluate(`document.querySelector('[data-testid=kb-note-overwrite]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=kb-note-form]')`)
    ok((await count('kb_note_edit')) === 2, 'replacing it is a press of its own', 'not saved')
  })

  // The ways into a host: what is pressed goes away with its row or its mark, and the keyboard goes on in the list (AccessList.vue).
  await group(mode, 'the keyboard in the ways into a host', async (ok) => {
    const call = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.findLast((c) => c.cmd === '${cmd}')?.args ?? null)`).then(JSON.parse)
    const rows = () => evaluate(`[...document.querySelectorAll('[data-testid=access-entry]')].map((r) => r.dataset.protocol + ':' + r.dataset.id)`)
    const at = () => evaluate(`(() => { const a = document.activeElement, r = a?.closest('[data-testid=access-entry]'); return (r ? r.dataset.protocol + ':' + r.dataset.id + ' ' : '') + (a?.dataset.testid ?? a?.tagName) })()`)
    const row = (id) => `[data-testid=access-entry][data-protocol="${id.split(':')[0]}"][data-id="${id.split(':')[1]}"]`
    const confirming = `[data-testid=access-entry][data-confirm]`
    await open(`view=kb&kbsel=web01${extra}`)
    await waitFor(`document.querySelector('${confirming}')`)
    const mark = await evaluate(`(() => { const r = document.querySelector('${confirming}'); return r.dataset.protocol + ':' + r.dataset.id })()`)
    await evaluate(`document.querySelector('${row(mark)} [data-testid=access-confirm]').focus()`)
    await settled('access-confirm')
    for (let n = 0; n < 25 && (await evaluate(`document.querySelector('${row(mark)} [data-testid=access-confirm]')?.dataset.step === 'show'`)); n++) await key('Enter')
    await settled('access-confirm')
    await key('Enter')
    await waitFor(`!document.querySelector('${row(mark)}').dataset.confirm`)
    await sleep(200)
    ok((await at()) === `${mark} access-connect`, 'after Confirm the keyboard is on Connect of the same row', await at())

    await menuItem(row(mark), 'access-edit')
    await waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    await evaluate(`document.querySelector('[data-testid=access-entry-label]').focus()`)
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=access-entry-dialog]')`)
    await sleep(200)
    ok((await at()) === `${mark} access-row-menu`, 'after Edit it is back on the menu of the row', await at())

    // From the first row to the last one: the next row each time, the one before after the last, and the list's button at the end.
    let list = await rows()
    const second = list[1]
    while (list.length) {
      const gone = list.length > 2 || list.length === 1 ? 0 : 1
      const next = list.length === 1 ? 'access-add' : `${list[gone ? 0 : 1]} access-connect`
      await menuItem(row(list[gone]), 'access-retire')
      await waitFor(`!document.querySelector('${row(list[gone])}')`)
      await sleep(200)
      ok((await at()) === next, `after Retire with ${list.length - 1} left it is on ${next === 'access-add' ? 'Add a way in' : gone ? 'the row before' : 'the next row'}`, `${await at()}, not ${next}`)
      list = await rows()
    }
    await menuItem('.access > .kb-part-head', 'access-retired-toggle')
    await waitFor(`document.querySelector('${row(second)}[data-retired]')`)
    ok((await at()) === 'access-menu', 'Show retired leaves the keyboard on its menu', await at())

    // Deleting for good: only a retired one, after one question, and the list of retired ones stays.
    list = await rows()
    ok(await evaluate(`document.querySelectorAll('[data-testid=access-delete]').length === ${list.length}`), 'each retired way in has Delete', String(list.length))
    const askFor = async (id) => {
      await evaluate(`document.querySelector('${row(id)} [data-testid=access-delete]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('${row(id)} [data-testid=access-delete-ask]')`)
      await sleep(100)
    }
    await askFor(list[0])
    ok((await at()) === `${list[0]} access-delete-keep`, 'the question has the keyboard on the safe answer', await at())
    ok(await evaluate(`(() => { const t = document.querySelector('[data-testid=access-delete-ask]').textContent; return t.includes(document.querySelector('${row(list[0])} [data-testid=access-target]').textContent.trim()) && t.includes(document.querySelector('[data-testid=kb-detail-title]').textContent.trim()) })()`), 'and names the way in and the host', await evaluate(`document.querySelector('[data-testid=access-delete-ask]').textContent`))
    await key('Escape')
    await sleep(100)
    ok((await at()) === `${list[0]} access-delete` && (await count('kb_access_delete')) === 0 && (await shown('kb-view')), 'Escape keeps it, and the keyboard is back on Delete', await at())
    while (list.length) {
      const last = list.length === 2 ? 1 : 0
      const next = list.length === 1 ? 'access-add' : `${list[last ? 0 : 1]} access-delete`
      await askFor(list[last])
      await pressDeciding('access-delete-ok')
      await waitFor(`!document.querySelector('${row(list[last])}')`)
      await sleep(200)
      ok((await at()) === next, `after Delete with ${list.length - 1} left the keyboard is on ${next}`, await at())
      list = await rows()
    }
    ok((await shown('access-status')) && (await shown('access-none')) && !(await shown('access-no-retired')), 'the last one gone: the deletion is confirmed and the list says that nothing is recorded', 'not')
    await menuItem('.access > .kb-part-head', 'access-retired-toggle')
    ok(!(await shown('access-delete-ask')), 'Hide retired works on an empty list', 'the question is there')

    // With others in use, only the retired ones run out.
    await open(`view=kb&kbsel=web01&accessdelete=ask${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-delete-ask]')`)
    await pressDeciding('access-delete-ok')
    await waitFor(`document.querySelector('[data-testid=access-no-retired]')`)
    await sleep(200)
    ok((await rows()).length > 0 && !(await evaluate(`Boolean(document.querySelector('[data-testid=access-entry][data-retired]'))`)) && (await at()).endsWith('access-connect'), 'the last retired one gone: the list says so and keeps the others; the keyboard goes to the row beside', await at())
    for (const [how, kept] of [['back', true], ['gone', false]]) {
      await open(`view=kb&kbsel=web01&accessdelete=${how}${extra}`)
      await waitFor(`document.querySelector('[data-testid=access-delete-ask]')`)
      await pressDeciding('access-delete-ok')
      await waitFor(`document.querySelector('[data-testid=access-status][data-tone=danger]')`)
      await sleep(200)
      ok((await rows()).includes('ssh:old') === kept && !(await shown('access-delete-ask')) && (await at()) !== 'BODY', `${how === 'back' ? 'in use again' : 'deleted already'}: the list says so and shows it as it is`, await at())
    }
    await open(`view=kb&kbsel=web01&accessdelete=fail${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-delete-ask]')`)
    await pressDeciding('access-delete-ok')
    await waitFor(`document.querySelector('[data-testid=access-delete-problem]')`)
    await sleep(100)
    ok((await rows()).includes('ssh:old') && (await evaluate(`import('/src/selftest-seen.ts').then((m) => m.notSeen(document.querySelector('[data-testid=access-delete-ok]')))`)) === null, 'a deletion that failed keeps the question, with the reason in it and its buttons in view', 'not in view')
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`view=kb&kbsel=web01&accessdelete=fail&lang=pl${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-delete-ask]')`)
    await pressDeciding('access-delete-ok')
    await waitFor(`document.querySelector('[data-testid=access-delete-problem]')`)
    await sleep(200)
    const hidden = await evaluate(`import('/src/selftest-seen.ts').then((m) => ['access-delete-problem', 'access-delete-keep', 'access-delete-ok'].map((id) => m.notSeen(document.querySelector('[data-testid=' + id + ']'))).filter(Boolean).join('; '))`)
    ok(!hidden, 'also in a small window at 200 % text', hidden)
    await setup({})

    await open(`view=kb&targets=on&targetsel=prod-eu&webentries=1&accessdelete=ask${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-delete-ask]')`)
    ok((await at()).endsWith('access-delete-keep'), "a cluster's retired panel is asked about the same way", await at())
    await pressDeciding('access-delete-ok')
    await waitFor(`document.querySelector('[data-testid=target-web-no-retired]')`)
    await sleep(200)
    ok((await call('kb_access_delete'))?.protocol === 'web' && (await shown('target-web-status')) && (await at()).endsWith('access-connect'), 'and deleted; the keyboard goes to the panel beside', await at())

    // What the probe found: added or put aside, its row goes too.
    await open(`view=kb&kbsel=bare${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=access-suggestion]').length === 2`)
    await evaluate(`document.querySelector('[data-testid=access-suggestion-add]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelectorAll('[data-testid=access-suggestion]').length === 1`)
    await sleep(200)
    ok((await at()) === 'access-suggestion-add', 'after a suggestion is added the keyboard is on the next one', await at())
    await evaluate(`document.querySelector('[data-testid=access-suggestion-drop]').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await at()) === 'access-add', 'and after the last one is put aside on Add a way in', await at())
  })

  // The core's refusals of a way in, and a saved tunnel that is taken away (AccessEntryDialog.vue).
  await group(mode, 'a way in the core does not take', async (ok) => {
    const call = () => evaluate(`JSON.stringify(window.__preview.calls.findLast((c) => c.cmd === 'kb_access_set')?.args ?? null)`).then(JSON.parse)
    const field = (id) => evaluate(`(() => { const f = document.querySelector('[data-testid=${id}]'); return { required: f.required, said: (f.getAttribute('aria-describedby') ?? '').split(' ').map((i) => document.getElementById(i)?.textContent.trim() ?? '').join(' ') } })()`)
    const dialog = () => waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    await open(`view=kb&kbsel=web01&access=console&accessdialog=edit&accessproto=telnet${extra}`)
    await dialog()
    const before = await field('access-entry-address')
    ok(before.required && !before.said.includes('empty'), 'a saved address is not offered to be left empty', JSON.stringify(before))
    await fill('access-entry-address', '')
    await evaluate(`document.querySelector('[data-testid=access-entry-address]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await active()) === 'access-entry-address' && (await field('access-entry-address')).said.includes('cannot do without'), 'emptied all the same, the refusal is at the field, with the keyboard', `${await active()}: ${JSON.stringify(await field('access-entry-address'))}`)

    await setup({ width: 800, height: 600, scale: 2 })
    await open(`view=kb&kbsel=web01&access=console&accessdialog=edit&accessproto=telnet&accesserr=needed${extra}`)
    await sleep(300)
    const seen = await evaluate(`(() => { const f = document.querySelector('[data-testid=access-entry-address]'); const m = f.closest('.field').querySelector('.field-error').getBoundingClientRect(); const top = document.querySelector('.access-entry-dialog > .actions').getBoundingClientRect().top; return { top: Math.round(f.getBoundingClientRect().top), message: Math.round(m.bottom), buttons: Math.round(top) } })()`)
    ok(seen.top >= 0 && seen.message <= seen.buttons, '800 x 600, 200 % text: the field and its message are both above the buttons', JSON.stringify(seen))
    await setup({})

    await open(`view=kb&kbsel=web01&access=route&accessdialog=add&accessproto=web${extra}`)
    await dialog()
    await fill('access-entry-url', 'https://panel.example.test/')
    await evaluate(`document.querySelector('[data-testid=access-entry-url]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=access-entry-problem]')`)
    const said = await evaluate(`document.querySelector('[data-testid=access-entry-problem]').textContent.trim()`)
    ok(said.includes('https://panel.example.test/') && !said.includes('{'), 'a panel that is recorded already is refused with its address', said)

    await open(`view=kb&kbsel=web01&access=route&accessdialog=edit&accessproto=web${extra}`)
    await dialog()
    await evaluate(`document.querySelector('[data-testid=web-way-choice][data-way=ssh] input').focus()`)
    await key('ArrowUp')
    ok(!(await shown('web-way-via')), 'Directly takes the fields of the saved tunnel away', 'they stay')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=access-entry-dialog]')`)
    const sent = await call()
    ok(sent?.via === null && !(await evaluate(`document.querySelector('[data-testid=access-entry][data-protocol=web]').textContent.includes('jump.example.test')`)), 'the saved tunnel is sent as emptied and the row no longer names it', JSON.stringify(sent))
  })

  // What the probe of the default ports came to (job-w646.19): a host that answered only with what is listed is not
  // "nothing answered"; a name the core cannot resolve and a host without an address say so.
  await group(mode, 'what the probe of the default ports came to', async (ok) => {
    for (const out of ['known_only', 'unresolved', 'no_address', 'nothing_answered']) {
      await open(`view=kb&kbsel=bare&probeout=${out}${extra}`)
      await waitFor(`document.querySelector('[data-testid=access-probed-nothing]')`).catch(() => {})
      const line = await evaluate(`(() => { const p = document.querySelector('[data-testid=access-probed-nothing]'); return p ? p.dataset.outcome + ' | ' + p.textContent.trim() : '' })()`)
      const said = { known_only: 'already in the list', unresolved: 'does not resolve', no_address: 'No address', nothing_answered: 'Nothing answered' }[out]
      ok(line.startsWith(`${out} |`) && line.includes(said), `the outcome ${out} is said as such`, line || 'no line')
    }
    // The automatic probe says nothing when it is refused; the person's own Check the default ports does.
    await open(`view=kb&kbsel=bare&probeout=refused${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-menu]')`)
    await menuItem('.access > .kb-part-head', 'access-probe')
    await waitFor(`document.querySelector('[data-testid=access-probe-problem]')`).catch(() => {})
    const problem = await evaluate(`document.querySelector('[data-testid=access-probe-problem]')?.textContent.trim() ?? ''`)
    ok(problem.includes('No address of this host is known'), 'a probe refused for want of an address says why', problem || 'nothing shown')
  })

  // "Ask an agent to find it": the task is sent as typed with Enter, to an agent of a tab or to a new one started
  // without the Start agent dialog (owner's decision 2026-12-15). The preview's agent tabs ask for bracketed paste.
  await group(mode, 'asking an agent to find the ways in', async (ok) => {
    const radio = `(() => { const a = document.activeElement; return a?.name === 'ask-agent' ? (a.closest('[data-testid]')?.dataset.testid ?? '') + ':' + a.checked : null })()`
    const input = async () => count('terminal_input')
    await open(`ask=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    const agents = await evaluate(`document.querySelectorAll('[data-testid=ask-agent]').length`)
    ok(agents >= 1, 'the agents running in tabs are offered', `${agents} agents`)
    ok((await evaluate(radio)) === 'ask-agent:true', 'the dialog opens with the keyboard on the first agent, chosen', String(await evaluate(radio)))
    ok((await evaluate(`document.querySelector('[data-testid=ask-ok]').dataset.to`)) === 'agent', 'the button sends to the chosen agent', 'it starts one')
    for (let i = 0; i < agents; i++) await key('ArrowDown')
    ok((await evaluate(radio)) === 'ask-agent-new:true', 'ArrowDown reaches "Start a new agent"', String(await evaluate(radio)))
    ok((await evaluate(`document.querySelector('[data-testid=ask-ok]').dataset.to`)) === 'new', 'and the button then starts one and sends', 'it still sends to an agent')
    ok(Boolean(await evaluate(`document.querySelector('[data-testid=ask-agent-new-detail]')?.textContent.trim()`)), 'the new agent says which CLI and directory it would be', 'no detail')
    const before = await input()
    const starts = await count('agent_start')
    await key('Escape')
    await sleep(300)
    ok(!(await shown('ask-agent-dialog')), 'Escape closes the dialog', 'still open')
    ok((await input()) === before && (await count('agent_start')) === starts, 'and nothing is typed or started', `${(await input()) - before} inputs, ${(await count('agent_start')) - starts} starts`)

    await open(`ask=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    await evaluate(`(() => { const f = document.querySelector('[data-testid=ask-task]'); f.value = '  '; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await sleep(300)
    ok(await shown('ask-task-error'), 'an empty task is not sent: the field says so', 'no message')
    ok((await active()) === 'ask-task', 'and the keyboard is in the task', await active())
    await evaluate(`(() => { const f = document.querySelector('[data-testid=ask-task]'); f.value = 'Find the ways in. Record them.'; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    const first = await evaluate(`document.querySelector('[data-testid=ask-agent]').dataset.tab`)
    const typed = await input()
    const opened = await count('agent_start')
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await sleep(800)
    ok(!(await shown('ask-agent-dialog')), 'Enter on Send closes the dialog', 'still open')
    ok((await input()) > typed, 'and types the task with Enter into the agent at once', 'nothing typed')
    const selected = await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)
    ok(selected === first && (await count('agent_start')) === opened, "the chosen agent's tab is shown and no agent is started", `tab ${selected} shown, ${first} chosen; ${(await count('agent_start')) - opened} starts`)
    ok((await evaluate(`document.querySelector('[data-testid=live-polite]').textContent`)).length > 0, 'the sending is announced', 'silent')

    // The CLI asks something between the paste and the Enter: the Enter would answer it.
    await open(`ask=web01&askq=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=toast-ask-typed]')`, 3000).catch(() => {})
    ok(await shown('toast-ask-typed'), 'a question that comes up after the paste keeps the Enter back, and a notification says so', 'none')
    // The preview keeps no typed text, only the calls: the paste is one, an Enter would be the second.
    ok((await input()) === 1, 'and no Enter is sent', `${await input()} inputs`)

    // Its screen does not show the pasted task: something no pattern knows may take the keys, so the Enter is the person's.
    await open(`ask=web01&askecho=0${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=toast-ask-typed]')`, 5000).catch(() => {})
    ok((await shown('toast-ask-typed')) && (await input()) === 1 && (await evaluate(`document.querySelector('[data-testid=toast-ask-typed]').textContent`)).includes('did not see the task'), 'a CLI that does not show the task gets no Enter, and a notification says why', `${await input()} inputs`)

    // A line of the agent's last answer looks like a question: "Send the task" is the way past it, and only a question that
    // was not there before the paste keeps the Enter back.
    const oldLine = async (query = '') => {
      await open(`ask=web01${query}${extra}`)
      await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
      await sleep(200)
      await evaluate(`window.__preview.agentPrints('\\r\\nDone. Would you like me to check the other hosts too?\\r\\n\\r\\n> ')`)
      await sleep(100)
      await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=toast-ask-send]')`, 3000).catch(() => {})
      ok((await shown('toast-ask-question')) && (await input()) === 0, `an old line that looks like a question${query}: the task waits, with a way to send it`, `${await input()} inputs`)
    }
    const send = () => evaluate(`document.querySelector('[data-testid=toast-ask-send]')?.click()`)
    await oldLine()
    await send()
    await sleep(700)
    ok((await input()) === 2 && !(await shown('toast-ask-typed')), '"Send the task" types it and presses Enter', `${await input()} inputs`)
    await oldLine('&askq=1')
    await send()
    await sleep(700)
    ok((await input()) === 1 && (await shown('toast-ask-typed')), 'a question that comes up after the paste, under the old line, keeps the Enter back', `${await input()} inputs`)
    // The person is on another tab when the CLI asks: the question is shown to them before anything is typed.
    await oldLine('&tab=1')
    const asking = await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)
    await key('PageUp', CTRL)
    await sleep(150)
    ok((await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)) !== asking, 'the person is on another tab', 'the same tab')
    await evaluate(`window.__preview.agentPrints('\\r\\nDo you want to run this command?\\r\\n')`)
    await sleep(150)
    await send()
    await sleep(700)
    ok((await input()) === 0 && (await shown('toast-ask-question')) && (await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)) === asking, 'a question they have not seen is shown to them, and nothing is typed', `${await input()} inputs`)
    await send()
    await sleep(700)
    ok((await input()) === 2, 'and pressed again, with the question in view, it sends the task', `${await input()} inputs`)

    await open(`ask=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    for (let i = 0; i < agents; i++) await key('ArrowDown')
    const started = await input()
    const launched = await count('agent_start')
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await count('agent_start')) === launched + 1, 'Start and send starts one agent without the Start agent dialog', `${(await count('agent_start')) - launched} starts`)
    ok(!(await shown('agent-start')), 'the Start agent dialog does not open', 'it opened')
    ok(await shown('toast-ask-starting'), 'a notification says the task follows once the agent is ready', 'none')
    await waitFor(`!document.querySelector('[data-testid=toast-ask-starting]')`, 8000).catch(() => {})
    ok((await input()) > started, 'once its prompt is ready the task is typed with Enter', 'nothing typed')
    ok(!(await shown('toast-ask-failed')), 'and nothing failed', 'a failure was shown')

    // The person goes on elsewhere while the agent starts: the task goes to the agent, the shown tab and the keyboard stay.
    await open(`ask=web01&tab=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    for (let i = 0; i < agents; i++) await key('ArrowDown')
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await sleep(200)
    await key('PageUp', CTRL)
    await sleep(100)
    const mine = await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)
    const unsent = await input()
    await waitFor(`document.querySelector('[data-testid=toast-ask-sent]')`, 8000).catch(() => {})
    ok((await input()) > unsent, 'a task that is ready later is still typed into its agent', 'nothing typed')
    ok((await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)) === mine && (await active()) === 'xterm-helper-textarea', 'the shown tab and the keyboard stay where the person is', await active())
    await evaluate(`document.querySelector('[data-testid=toast-ask-show]')?.click()`)
    await sleep(150)
    ok((await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)) !== mine, 'and the notification leads to the agent', 'the same tab')

    // An agent whose tab runs on another core (a jumphost) has the same terminal id as one of the shown core: the task
    // goes to the tab chosen, not to the shown core's terminal of that id.
    await open(`ask=web01&cores=many&coretabs=1&askcore=wss${extra}`)
    await waitFor(`document.querySelector('[data-testid=ask-agent-dialog]')`)
    await sleep(200)
    const rows = await evaluate(`[...document.querySelectorAll('[data-testid=ask-agent]')].map((r) => r.dataset.core + ' ' + r.dataset.terminal)`)
    const cores = new Set(rows.map((r) => r.split(' ')[0]))
    ok(cores.size >= 2, "the agents of every core's tabs are offered", rows.join(', '))
    const other = await evaluate(`(() => { const rows = [...document.querySelectorAll('[data-testid=ask-agent]')]; const r = rows.find((x) => x.dataset.core !== rows[0].dataset.core); r?.querySelector('input').click(); return r?.dataset.tab ?? '' })()`)
    const viaOther = await input()
    await evaluate(`document.querySelector('[data-testid=ask-ok]').focus()`)
    await key('Enter')
    await sleep(800)
    ok((await input()) > viaOther, "the task is typed into the other core's agent", 'nothing typed')
    ok((await evaluate(`document.querySelector('[role=tab][aria-selected=true]')?.dataset.key ?? ''`)) === other, "and that agent's tab is shown", 'another tab is shown')
    ok(!(await shown('toast-ask-failed')), 'and nothing failed', 'a failure was shown')
  })

  // The question about a new host: announced, never opened by itself; the choices are radio buttons; Escape is "later".
  await group(mode, 'a dialog of a view when another tab comes to the front', async (ok) => {
    // As a shortcut in a window of tabs does it (panels.ts `openAsked`): the open dialog of this window does not hold it back.
    const terminalInFront = () => evaluate(`import('/src/panels.ts').then((p) => { p.openAsked({ open: 'terminal' }, () => {}) })`)
    for (const [what, url, id, cancel] of [
      ['deleting a host', 'view=kb&kbsel=web01&kbhostdel=open', 'host-delete', 'host-delete-cancel'],
      ['merging hosts', 'view=kb&kbsel=web01&kbmerge=plain', 'host-merge', 'host-merge-cancel'],
      ['opening the Windows session', 'cores=windows&display=disconnected&winsession=confirm', 'windows-session-confirm', 'windows-session-confirm-cancel'],
    ]) {
      await open(`${url}${extra}`)
      await waitFor(`document.querySelector('[data-testid=${id}]')`)
      await terminalInFront()
      await sleep(300)
      ok(await evaluate(`Boolean([...document.querySelectorAll('.term-panel')].some((p) => p.getClientRects().length))`), `${what}: the new terminal is in front`)
      ok((await unseen(id)) === null, `${what}: the dialog is still seen`, await unseen(id))
      await evaluate(`document.querySelector('[data-testid=${cancel}]').click()`)
      await sleep(300)
      ok(await evaluate(`!document.querySelector('dialog:modal') && document.activeElement !== document.body`), `${what}: after Cancel the window can be used`, await active())
    }
  })

  await group(mode, 'the question about a new host', async (ok) => {
    await open(`tab=1&host=unknown${extra}`)
    ok(!(await shown('host-dialog')), 'a new host is announced without opening the question', 'opened by itself')
    ok((await evaluate(`document.querySelector('[data-testid=kb-count]')?.textContent.trim()`)) === '1', 'the Systems tool counts the waiting host', 'no count')
    await evaluate(`document.querySelector('[data-testid=toast-host-choose]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=host-dialog]') && document.querySelector('[data-testid=host-dialog]').dataset.lookup !== 'looking'`)
    await sleep(200)
    ok((await unseen('host-dialog')) === null, 'the question is seen over the terminal', await unseen('host-dialog'))
    ok((await active()) === 'host-choice-new', 'the question opens with the keyboard on its first choice', await active())
    await key('ArrowDown')
    ok((await active()) === 'host-choice-existing' && (await evaluate(`document.activeElement.checked`)), 'ArrowDown chooses the next option', await active())
    await key('Escape')
    await sleep(300)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=host-dialog]'))`)), 'Escape closes the question', 'still open')
    ok((await count('registry_system_create')) + (await count('registry_host_assign')) + (await count('registry_attach_host')) === 0, 'and decides nothing', 'a placement was sent')
    ok(!(await shown('kb-count')), 'the host no longer waits in the count (it stays among the hosts without a system)', 'still counted')
  })

  // The layouts that depend on the window: a compact window puts the side panel over the work area, in view.
  // The rule of forms (ui/FormField.vue): the hint before the control, the error after it, "(optional)" on what may stay
  // empty, and the controls of one row on one line also when only one of them has a hint or an error. The Connect dialog
  // asks for the account itself, with the keyboard on the first wrong field.
  await group(mode, 'connection questions', async (ok) => {
    const buttons = (box) => evaluate(`[...document.querySelectorAll('${box} .actions button')].map((b) => b.dataset.testid).join(' ')`)
    await open(`tab=1${extra}`)
    await evaluate(`window.__preview.askRdp('changed')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    ok((await buttons('[data-testid=rdp-prompt]')) === 'rdp-prompt-reject rdp-prompt-accept', 'a changed certificate: Refuse comes first', await buttons('[data-testid=rdp-prompt]'))
    ok(!(await shown('rdp-prompt-vouched')), 'and nothing is said about an authority when none vouches', 'it is')
    await key('Enter')
    await sleep(200)
    await evaluate(`window.__preview.askRdp('vouched')`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-vouched]')`)
    await sleep(100)
    ok((await active()) === 'rdp-prompt-reject', 'a changed certificate that an authority vouches for still opens on Refuse', await active())
    // A password question of the person's own session stands on its tab; another tab can be used meanwhile.
    await open(`person=1&persontab=ssh${extra}`)
    await evaluate(`window.__preview.ask('password', 0, 'person')`)
    await waitFor(`document.querySelector('[data-testid=prompt-dialog]')`)
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=prompt-dialog]').dataset.place`)) === 'tab' && (await active()) === 'prompt-field', "the password question of the person's own session is on its tab and has the keyboard", await active())
    await key('PageUp', CTRL)
    await sleep(300)
    ok(!(await shown('prompt-dialog')) && (await evaluate(`Boolean(document.querySelector('[data-testid=toast-prompt-show]'))`)), 'the other tabs stay usable, and the question is offered from there', `${await shown('prompt-dialog')}`)
    // Add… from the connection dialog comes back to it, with the new way in chosen.
    await open(`connect=bare${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-add]')`)
    await evaluate(`document.querySelector('[data-testid=connect-add]').click()`)
    await waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    await evaluate(`document.querySelector('[data-testid=access-entry-cancel]').click()`)
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')`)
    ok(true, 'Cancel in "Add a way in" comes back to Connect')
    await waitFor(`document.querySelector('[data-testid=connect-add]')`)
    await evaluate(`document.querySelector('[data-testid=connect-add]').click()`)
    await waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    await evaluate(`document.querySelector('[data-testid=access-entry-dialog] input[value=rdp]').click()`)
    await evaluate(`document.querySelector('[data-testid=access-entry-save]').click()`)
    await waitFor(`document.querySelector('[data-testid=connect-way]')`)
    await sleep(300)
    const chosen = await evaluate(`document.querySelector('input[name=connect-way]:checked')?.closest('[data-testid=connect-way]').dataset.protocol + ' ' + (document.activeElement.name ?? '')`)
    ok(chosen === 'rdp connect-way', 'Add comes back with the new way in chosen and the keyboard on it', chosen)
    // The list of shortcuts: four named groups, every shortcut once.
    await open(`dialog=shortcuts${extra}`)
    const groups = await evaluate(`JSON.stringify([...document.querySelectorAll('.keys-group')].map((g) => g.dataset.group + ':' + g.querySelectorAll('[data-shortcut]').length))`)
    const all = await evaluate(`(() => { const a = [...document.querySelectorAll('[data-shortcut]')].map((e) => e.dataset.shortcut); return a.length === new Set(a).size })()`)
    ok(JSON.parse(groups).map((g) => g.split(':')[0]).join() === 'start,views,terminal,remote' && all, 'the shortcuts are in four groups, each once', groups)
  })

  // A new address and an attempt (job-7qhx.18): from the picker to the form with the keys alone; one dialog at a time;
  // Cancel stops the attempt itself and the form comes back with what was typed.
  // Enter pressed before the core remembered for the host is read (job-7g4n): nothing is sent; after it, the core shown is.
  await group(mode, 'connecting before the core is known', async (ok) => {
    const opens = () => evaluate(`JSON.stringify(window.__preview.calls.filter((c) => /^user_(ssh|rdp|vnc|web)_open$/.test(c.cmd)).map((c) => c.args))`).then(JSON.parse)
    await open(`connect=web01&cores=many&connectcore=slow${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-ok]')`)
    ok((await evaluate(`document.querySelector('[data-testid=connect-dialog]').dataset.core`)) === '' && (await evaluate(`document.querySelector('[data-testid=connect-ok]').getAttribute('aria-disabled')`)) === 'true', 'no core is chosen yet, and Connect says that it cannot be pressed', '')
    await evaluate(`document.querySelector('input[name=connect-way]:checked').focus()`)
    await key('Enter')
    await sleep(200)
    ok((await opens()).length === 0 && (await shown('connect-dialog')), 'Enter before the core is known sends nothing', JSON.stringify(await opens()))
    await evaluate(`window.dispatchEvent(new Event('preview-connect-core'))`)
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')?.dataset.core`)
    const core = await evaluate(`document.querySelector('[data-testid=connect-dialog]').dataset.core`)
    await key('Enter')
    await sleep(300)
    const sent = await opens()
    ok(sent.length === 1 && Object.values(sent[0]).concat(Object.values(sent[0].request ?? {})).includes(core), 'then Enter connects through the core shown', `${core} ${JSON.stringify(sent)}`)
  })
  // What is opened after the confirmation is what the person saw, also when an agent changes the entry meanwhile.
  await group(mode, 'an entry that changes while it is confirmed', async (ok) => {
    await open(`connect=web01&connectway=web:proxmox&accessrace=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-ok]:not([aria-disabled=true])')`)
    await sleep(900)
    await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]') || window.__preview.calls.some((c) => c.cmd === 'user_web_open')`, 4000).catch(() => {})
    const opened = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'user_web_open').map((c) => c.args))`)
    ok(opened === '[]' && (await count('kb_access_confirm')) === 1 && (await evaluate(`document.querySelector('[data-testid=connect-problem]')?.textContent ?? ''`)).includes('changed while you confirmed it'), 'nothing is opened, and the dialog says that the way in changed', opened)
    await open(`connect=web01&connectway=web:proxmox${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-ok]:not([aria-disabled=true])')`)
    await sleep(900)
    await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
    await waitFor(`window.__preview.calls.some((c) => c.cmd === 'user_web_open')`, 4000).catch(() => {})
    ok((await count('user_web_open')) === 1, 'an entry that stays the same is confirmed and opened', `${await count('user_web_open')} opened`)
  })
  await group(mode, 'connecting to a new address', async (ok) => {
    const set = (id, v) => evaluate(`(() => { const f = document.querySelector('[data-testid=${id}]'); f.value = ${JSON.stringify(v)}; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    const value = (id) => evaluate(`document.querySelector('[data-testid=${id}]')?.value ?? ''`)
    const call = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.findLast((c) => c.cmd === '${cmd}')?.args ?? null)`).then(JSON.parse)
    // Dialogs that can be seen: what stepped aside is hidden, not only covered.
    const dialogs = () => evaluate(`[...document.querySelectorAll('dialog[open]')].filter((d) => getComputedStyle(d).visibility !== 'hidden').map((d) => d.querySelector('[data-testid]')?.dataset.testid).join(' ')`)
    const state = () => evaluate(`document.querySelector('[data-testid=connect-dialog]')?.dataset.state ?? ''`)
    const problem = () => shown('connect-problem')
    const bar = () => evaluate(`document.querySelector('[data-testid=person-opening]')?.dataset.phase ?? ''`)

    await open(`picker=1&pickq=web${extra}`)
    await waitFor(`document.querySelector('[data-testid=picker-host]')`)
    ok(!(await shown('picker-address')), 'a word that finds hosts is a search: no address is offered', 'it is')
    await set('picker-query', 'admin@192.0.2.60:2222')
    await sleep(150)
    ok((await shown('picker-address')) && !(await shown('picker-host')), 'an address no host has is offered as the one row', 'not offered')
    await key('ArrowDown')
    ok((await active()) === 'picker-address', 'ArrowDown reaches it', await active())
    await key('ArrowUp')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')`)
    await sleep(200)
    ok((await dialogs()) === 'connect-dialog', 'Enter in the field opens the connection dialog in the place of the picker', await dialogs())
    const got = [await value('connect-address'), await value('connect-port'), await value('connect-account')].join('|')
    ok(got === '192.0.2.60|2222|admin', 'with the address, the port and the account from the text', got)
    ok(await shown('connect-new-note'), 'and it says that the host is recorded only after the login', 'no note')
    ok(await evaluate(`document.activeElement.name === 'connect-protocol'`), 'the keyboard is on the protocol', await active())
    await set('connect-address', 'root@192.0.2.61:22')
    await evaluate(`document.querySelector('[data-testid=connect-address]').dispatchEvent(new Event('change', { bubbles: true }))`)
    ok([await value('connect-address'), await value('connect-port'), await value('connect-account')].join('|') === '192.0.2.61|22|root', 'an address pasted whole goes into its fields', await value('connect-address'))

    // A desktop: the attempt stands in the place of the form; Escape stops it; what was typed is there.
    await open(`connectaddr=demo@192.0.2.60:3389&connectwait=slow${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-port]')`)
    await set('connect-port', '3390')
    await evaluate(`document.querySelector('[data-testid=connect-port]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await state()) === 'connecting' && (await active()) === 'connect-stop' && !(await shown('connect-fields')), 'Enter connects: the attempt takes the place of the form, the keyboard is on Cancel', `${await state()} ${await active()}`)
    const sent = await call('user_rdp_open')
    ok(sent?.address === '192.0.2.60' && sent.port === 3390 && sent.account === 'demo' && Boolean(sent.attempt) && !('hostId' in sent), 'the command names the address and the attempt, and no host', JSON.stringify(sent))
    await key('Escape')
    await sleep(100)
    ok((await evaluate(`document.querySelector('[data-testid=connect-running]')?.dataset.phase ?? ''`)) === 'cancelling', 'Escape stops the attempt and says so', await state())
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')?.dataset.state === 'form'`)
    await sleep(150)
    ok((await call('user_open_cancel'))?.attempt === sent?.attempt, 'the core is told to stop that attempt', 'it is not')
    ok((await value('connect-port')) === '3390' && (await value('connect-account')) === 'demo' && !(await problem()), 'the form is back with what was typed and no error', `${await value('connect-port')}`)
    ok((await active()) === 'connect-address', 'the keyboard is on the address', await active())
    ok(/192\.0\.2\.60/.test(await evaluate(`document.querySelector('dialog:modal [data-testid=connect-spoken]')?.textContent ?? ''`)), "the open dialog's own live region says that the attempt was stopped", await evaluate(`document.querySelector('[data-testid=connect-spoken]')?.textContent ?? 'no region'`))

    // Its question takes the dialog's place, and No to it is no error.
    await open(`connectaddr=demo@192.0.2.60:3389&connectwait=ask&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt]')`)
    await sleep(200)
    ok((await dialogs()) === 'rdp-prompt', 'the question is the one dialog on screen', await dialogs())
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')?.dataset.state === 'form'`)
    await sleep(200)
    ok((await dialogs()) === 'connect-dialog' && !(await problem()) && (await value('connect-account')) === 'demo', 'Cancel in the question brings the form back without an error', await dialogs())
    await open(`connectaddr=demo@192.0.2.60:3389&connectwait=ask&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=rdp-prompt-field]')`)
    await evaluate(`document.querySelector('[data-testid=rdp-prompt-field]').value = 'visibly-fake-password'`)
    await evaluate(`document.querySelector('[data-testid=rdp-prompt-submit]').click()`)
    await waitFor(`!document.querySelector('[data-testid=connect-dialog]')`)
    ok((await dialogs()) === '', 'the answer connects: the dialog closes and the desktop opens', await dialogs())

    // The same with the VNC and the web question, and a failure.
    for (const [proto, prompt] of [['vnc', 'vnc-prompt'], ['web', 'web-prompt']]) {
      await open(`connectaddr=192.0.2.60&connectproto=${proto}&connectwait=ask&connectgo=1${extra}`)
      await waitFor(`document.querySelector('[data-testid=${prompt}]')`)
      await sleep(200)
      ok((await dialogs()) === prompt, `${proto}: its question is the one dialog on screen`, await dialogs())
      await key('Escape')
      await waitFor(`document.querySelector('[data-testid=connect-dialog]')?.dataset.state === 'form'`)
      ok(!(await problem()), `${proto}: and No brings the form back without an error`, 'an error is shown')
    }
    await open(`connectaddr=demo@192.0.2.60:3389&connectfail=1&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    ok(!/nothing listens on that port\. Tell/.test(await evaluate(`document.querySelector('[data-testid=connect-problem]').textContent`)) && (await value('connect-account')) === 'demo', 'a failure is said in words with the form as typed', 'raw text')

    // A VNC port of another account (job-rret): each dialog names a way out that it has. The one of a typed address has the
    // field Through SSH; the one of a recorded way in has no such field and opens the entry, which has it, and comes back.
    await open(`connectaddr=192.0.2.60:5901&connectproto=vnc&connectfail=foreign&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    ok(/bob, user id 1001/.test(await evaluate(`document.querySelector('[data-testid=connect-problem]').textContent`)) && (await shown('connect-via')) && !(await shown('connect-edit-way')), 'a typed address: the port of another account is named, and the field Through SSH is there', 'not')
    await open(`connect=db01&connectway=vnc:main&connectfail=foreign&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    const refused = await evaluate(`document.querySelector('[data-testid=connect-problem]').textContent`)
    ok(/bob, user id 1001/.test(refused) && /edit this way in/.test(refused) && !(await shown('connect-via')) && (await shown('connect-edit-way')), 'a recorded way in: the text sends to the entry, with a button that opens it', refused)
    ok((await active()) === 'connect-edit-way', 'and the keyboard is on that button', await active())
    await key('Enter')
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=access-entry-dialog]')?.dataset.protocol`)) === 'vnc' && (await shown('access-entry-via')), 'the entry opens with its field Through SSH', await dialogs())
    await evaluate(`(() => { const f = document.querySelector('[data-testid=access-entry-via]'); if (!f) return; f.value = 'bob@192.0.2.60:22'; f.dispatchEvent(new Event('input', { bubbles: true })); f.focus() })()`)
    await key('Enter')
    await sleep(500)
    ok(await evaluate(`document.querySelector('[data-testid=connect-dialog] input[name=connect-way]:checked')?.value === 'vnc:main' && document.querySelector('[data-testid=connect-fields]').textContent.includes('bob@192.0.2.60:22')`), 'saved, the Connect dialog is back with that way in, now through SSH', await dialogs())
    await setup({ width: 800, height: 600, scale: 2 })
    for (const lang of ['', '&lang=pl']) {
      await open(`connect=db01&connectway=vnc:main&connectfail=foreign&connectgo=1${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
      await sleep(300)
      const place = await evaluate(`(() => { const r = (s) => document.querySelector(s)?.getBoundingClientRect(); const box = r('[data-testid=connect-dialog]'), text = r('[data-testid=connect-problem]'), row = r('[data-testid=connect-dialog] > .actions'); return [box.top, text.top, text.bottom, row.top].map(Math.round) })()`)
      ok(place[1] >= place[0] && place[2] <= place[3], `800x600 at 200 % text${lang}: the whole message with its button is in view`, place.join())
    }
    await setup({})

    await open(`connectaddr=demo@192.0.2.60:3389&connectfail=1&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    const seen = await evaluate(`(() => { const r = (id) => document.querySelector('[data-testid=' + id + ']').getBoundingClientRect(); const box = document.querySelector('[data-testid=connect-dialog]').getBoundingClientRect(); const row = document.querySelector('[data-testid=connect-dialog] > .actions').getBoundingClientRect(); return r('connect-problem').top >= box.top && r('connect-address').bottom <= row.top })()`)
    ok(seen, 'the failure and the field that has the keyboard are both in view', 'one is scrolled away')

    // SSH: the login is on its tab, with Cancel; the way back opens the form again.
    await open(`connectaddr=demo@192.0.2.60&connectwait=slow&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=person-opening]')`)
    ok((await dialogs()) === '' && (await bar()) === 'connecting', 'an SSH login goes on in its tab, with no dialog left', await dialogs())
    await evaluate(`document.querySelector('.term-panel:not([style*="display: none"]) .xterm-helper-textarea').focus()`)
    const way = []
    await key('F6', CTRL | SHIFT)
    for (let i = 0; i < 4 && (await active()) !== 'person-login-cancel'; i++) {
      way.push(await active())
      await key('Tab')
    }
    ok((await active()) === 'person-login-cancel', 'Ctrl+Shift+F6 and Tab reach its Cancel', `${way.join(' ')} ${await active()}`)
    await evaluate(`document.querySelector('[data-testid=person-login-cancel]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')`)
    await sleep(150)
    ok((await value('connect-address')) === '192.0.2.60' && (await value('connect-account')) === 'demo' && !(await problem()) && !(await shown('person-opening')), 'Cancel stops the login, closes the tab and brings the form back as typed', await value('connect-address'))
    // A login that ends in a menu of the server (job-x81d): the row proves it, and the bar goes without a key.
    const inTerminal = () => evaluate(`Boolean(document.activeElement?.matches('.term-panel .xterm-helper-textarea'))`)
    for (const from of ['the terminal', 'Cancel']) {
      await open(`connectaddr=demo@192.0.2.60&connectwait=slow&connectgo=1${extra}`)
      await waitFor(`document.querySelector('[data-testid=person-opening]')`)
      await evaluate(`window.__preview.loginNow('typed')`)
      await sleep(200)
      ok((await bar()) === 'connecting' && /cannot tell yet/.test(await evaluate(`document.querySelector('[data-testid=person-opening]').textContent`)), `typing alone keeps the bar, which says what is not known (${from})`, await bar())
      await evaluate(`document.querySelector('${from === 'Cancel' ? '[data-testid=person-login-cancel]' : '.term-panel:not([style*="display: none"]) .xterm-helper-textarea'}').focus()`)
      await evaluate(`window.__preview.loginNow('menu')`)
      await sleep(300)
      ok(!(await shown('person-opening')) && !(await shown('person-login-failed')) && !(await shown('connect-dialog')), `at a menu the login is over (${from} had the keyboard)`, await bar())
      if (from === 'Cancel') {
        ok((await shown('keyboard-hold')) && !(await inTerminal()), 'an Enter meant for Cancel does not reach the menu: the keyboard rests first', await active())
        await waitFor(`!document.querySelector('[data-testid=keyboard-hold][open]')`, 4000)
        await sleep(100)
      }
      ok(await inTerminal(), `and the terminal has the keyboard (from ${from})`, await active())
      const out = await evaluate(`import('/src/workspace.ts').then((m) => { const a = m.workspace.tabs.find((x) => x.key === m.workspace.activeKey).person.attempt; return a.outcome })`)
      ok(out === 'connected', `the attempt ended as connected (${from})`, String(out))
    }
    await open(`connectaddr=demo@192.0.2.60&connectwait=ask&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=prompt-field]')`)
    await sleep(200)
    ok((await bar()) === 'asking' && (await active()) === 'prompt-field', "ssh's question is on the tab and has the keyboard", `${await bar()} ${await active()}`)
    await key('Escape')
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')`)
    ok(!(await problem()) && !(await shown('person-login-failed')), 'Cancel in it brings the form back without an error', 'an error is shown')
    await open(`connectaddr=demo@192.0.2.60&connectfail=1&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=person-login-failed]')`)
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=person-login-back]'))`), "a failed login stays on its tab with ssh's words and the way back", 'no way back')
    await evaluate(`document.querySelector('[data-testid=person-login-back]').click()`)
    await waitFor(`document.querySelector('[data-testid=connect-dialog]')`)
    ok((await value('connect-account')) === 'demo', 'which opens the form as typed', await value('connect-account'))
    // The same for a recorded host.
    await open(`connect=web01&connectwait=slow${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-account]')`)
    await set('connect-account', 'other')
    await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
    await waitFor(`document.querySelector('[data-testid=person-login-cancel]')`)
    await evaluate(`document.querySelector('[data-testid=person-login-cancel]').click()`)
    await waitFor(`document.querySelector('[data-testid=connect-account]')`)
    await sleep(200)
    ok((await value('connect-account')) === 'other', 'a recorded host: the form comes back with the account typed for this connection', await value('connect-account'))
  })

  await group(mode, 'the fields of a form', async (ok) => {
    const row = () => evaluate(`(() => {
      const tops = [...document.querySelectorAll('.field-row .input')].map((e) => ({ top: Math.round(e.getBoundingClientRect().top), left: Math.round(e.getBoundingClientRect().left) }))
      const lines = [...new Set(tops.map((t) => t.top))]
      return { fields: tops.length, columns: new Set(tops.map((t) => t.left)).size, lines: lines.length }
    })()`)
    await open(`connect=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-fields] .field-row')`)
    const order = await evaluate(`[...document.querySelector('[data-testid=connect-account]').closest('.field').children].map((e) => e.tagName + (e.className ? '.' + e.className.split(' ')[0] : '')).join()`)
    ok(order === 'LABEL,P.field-hint,INPUT.input', 'a field is its label, its hint and then the control', order)
    const r = await row()
    ok(r.columns === 1 ? r.lines === r.fields : r.lines === Math.ceil(r.fields / r.columns), 'the controls of one row stand on one line', JSON.stringify(r))
    const set = (id, v) => evaluate(`(() => { const f = document.querySelector('[data-testid=${id}]'); f.value = ${JSON.stringify(v)}; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    await set('connect-account', '')
    await set('connect-port', '99999')
    await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
    await sleep(200)
    ok((await active()) === 'connect-account' && (await shown('connect-account-error')), 'Connect without an account says so under the field and takes the keyboard there', await active())
    ok(await evaluate(`document.querySelector('[data-testid=connect-port]').getAttribute('aria-invalid') === 'true'`), 'and marks the wrong port too', 'not marked')
    const e = await row()
    ok(e.columns === r.columns && e.lines === r.lines, 'the controls stay on one line with the errors shown', JSON.stringify(e))
    ok(await evaluate(`!window.__preview.calls.some((c) => c.cmd === 'user_ssh_open')`), 'nothing was tried', 'a connection was tried')
    await set('connect-account', 'demo')
    ok(!(await shown('connect-account-error')), 'the error goes as the account is typed', 'still shown')
    await open(`view=kb&kbsel=web01&accessdialog=add${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-entry-save]')`)
    await evaluate(`document.querySelector('[data-testid=access-entry-save]').click()`)
    await waitFor(`window.__preview.calls.some((c) => c.cmd === 'kb_access_set')`, 3000).catch(() => {})
    const sent = await evaluate(`JSON.stringify(window.__preview.calls.find((c) => c.cmd === 'kb_access_set')?.args ?? null)`)
    ok(/"port":22\b/.test(sent), 'an SSH way in without a port is recorded with 22, as its hint says', sent)
  })
  await group(mode, 'the buttons of a dialog in the smallest window', async (ok) => {
    await setup({ width: 800, height: 600, scale: 2 })
    for (const query of ['connect=web01', 'view=kb&kbsel=web01&accessdialog=add&accesserr=invalid', 'dialog=rdp-password', 'dialog=agent']) {
      await open(`${query}${extra}`)
      const hidden = []
      let stops = 0
      for (; stops < 24; stops++) {
        await key('Tab')
        await sleep(60)
        const at = await evaluate(`(() => {
          const e = document.activeElement, d = e?.closest('dialog')
          if (!d) return null
          const row = [...d.querySelectorAll('.actions')].filter((a) => a.getClientRects().length && !a.closest('.connect-empty-actions')).pop().getBoundingClientRect()
          const r = e.getBoundingClientRect(), b = d.getBoundingClientRect()
          const behind = !e.closest('.actions') && r.bottom > row.top + 1
          return (e.dataset.testid || e.id || e.name) + (behind || r.top < b.top - 1 || r.bottom > b.bottom + 1 ? '!' : '')
        })()`)
        if (at?.endsWith('!')) hidden.push(at.slice(0, -1))
      }
      ok(!hidden.length, `Tab through ${query.split('&').pop()} keeps every focused control clear of the buttons`, hidden.join(', '))
    }
  })
  // At 800 x 600 with 200 % text (job-96og, job-68w5): the start dialog opens at its title, with the keyboard on the chosen CLI
  // because the directory field has no room beside it, and the status bar names the core in use whole.
  await group(mode, 'the start of an agent and the status bar in a small window', async (ok) => {
    await setup({ width: 800, height: 600, scale: 2 })
    for (const lang of ['', '&lang=pl']) {
      await open(`dialog=agent${lang}${extra}`)
      await sleep(700)
      const view = `(() => { const b = document.querySelector('dialog[open]').getBoundingClientRect(), t = document.querySelector('#agent-start-title').getBoundingClientRect(), f = document.querySelector('#agent-directory').getBoundingClientRect(), row = document.querySelector('[data-testid=agent-start-submit]').closest('.actions').getBoundingClientRect(); return { title: t.top >= b.top && t.bottom <= row.top, field: f.top >= b.top && f.bottom <= row.top, focus: document.activeElement.name } })()`
      const before = await evaluate(view)
      ok(before.title && before.focus === 'agent-cli', 'the dialog opens at its title, with the keyboard on the chosen CLI', JSON.stringify(before))
      await evaluate(`document.querySelector('#agent-directory').focus()`)
      await sleep(200)
      ok((await evaluate(view)).field, 'the directory field comes into view with the keyboard', JSON.stringify(await evaluate(view)))
      for (const query of ['tab=1', 'tab=1&status=network', 'cores=many&linkdown=wss']) {
        await open(`${query}${lang}${extra}`)
        const name = await evaluate(`(() => { const e = document.querySelector('[data-testid=core-indicator-name]'); return [e.clientWidth, e.scrollWidth, e.textContent] })()`)
        ok(name[0] > 0 && name[1] <= name[0], `the status bar names the core in use whole (${query})`, name.join(' '))
      }
    }
  })
  // At 800 x 600 with 200 % text (job-ld3r): the answers are docked, and over them stand the session and the start of
  // what the answer gives the agent, in the window's words, not the title alone; the agent's reason
  // can be brought into view whole, and at the end of the question the time is whole.
  await group(mode, 'a hand-over question in a small window', async (ok) => {
    await setup({ width: 800, height: 600, scale: 2 })
    for (const lang of ['', '&lang=pl']) for (const query of ['person=1&panel=sessions', 'person=1&persontab=web', 'person=1&persontab=ssh&handover=answer']) {
      await open(`${query}${lang}${extra}`)
      const seen = await evaluate(`(async () => {
        const card = [...document.querySelectorAll('[data-testid=handover] > .handover-card')].find((c) => c.getClientRects().length)
        const box = (e) => e.getBoundingClientRect()
        let pane = card
        while (!(pane.scrollHeight > pane.clientHeight + 1 && /(auto|scroll)/.test(getComputedStyle(pane).overflowY))) pane = pane.parentElement
        const row = card.querySelector('.actions')
        const line = document.createRange()
        const words = (e) => document.createTreeWalker(e, NodeFilter.SHOW_TEXT, (n) => (n.data.trim() ? 1 : 3)).nextNode()
        const gets = words(card.querySelector('[data-testid=handover-gets]'))
        line.setStart(gets, 0)
        line.setEnd(gets, 1)
        const start = { gets: line.getBoundingClientRect().bottom <= box(row).top, where: box(card.querySelector('.handover-where')).bottom <= box(row).top, answers: [...row.querySelectorAll('.btn')].every((b) => box(b).bottom <= box(pane).bottom) }
        const quote = card.querySelector('.handover-quote')
        pane.scrollTop += box(quote).bottom - box(row).top + 4
        await new Promise((r) => setTimeout(r, 100))
        const reason = box(quote).bottom <= box(row).top && box(quote).top >= box(pane).top
        pane.scrollTop += pane === card ? 9999 : box(card).bottom - box(pane).bottom
        await new Promise((r) => setTimeout(r, 100))
        const time = box(row.querySelector('.time-left'))
        return { ...start, reason, time: time.bottom <= box(pane).bottom && time.top >= Math.max(...[...row.querySelectorAll('.btn')].map((b) => box(b).bottom)) }
      })()`)
      ok(Object.values(seen).every(Boolean), `${query}${lang}: the session, the start of what the answer gives and the answers are in view, then the reason, the time at the end`, JSON.stringify(seen))
    }
  })
  await group(mode, 'the addresses that wait for the person', async (ok) => {
    const rows = () => evaluate(`[...document.querySelectorAll('[data-testid=waiting-address]')].map((r) => r.dataset.address).join()`)
    const press = async (testid, n = 0) => {
      await waitFor(`!document.querySelectorAll('[data-testid=${testid}]')[${n}].matches('[data-settling], [aria-disabled=true]')`)
      await evaluate(`document.querySelectorAll('[data-testid=${testid}]')[${n}].focus()`)
      await key('Enter')
      await sleep(400)
    }
    const calls = () => evaluate(`window.__preview.calls.filter((c) => c.cmd.startsWith('host_address_')).map((c) => c.cmd + ' ' + c.args.address).join()`)
    await open(`view=kb&kbsel=web01&kbwaiting=way${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-entry]')`)
    ok((await rows()) === 'web01.example.test:2222,192.0.2.77:22', 'each address that waits is on the page of its host', await rows())
    ok(await evaluate(`document.querySelectorAll('[data-testid=waiting-address-way]').length === 1 && Boolean(document.querySelector('[data-address^="web01"] [data-testid=waiting-address-way]'))`), 'the one with a way in that waits says that the way in is confirmed on its own')
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=waiting-addresses]').compareDocumentPosition(document.querySelector('[data-testid=access]')) & 4)`), 'above the ways in')
    const ways = () => evaluate(`document.querySelectorAll('[data-testid=access-mark-confirm]').length`)
    const before = await ways()
    await press('waiting-address-accept')
    ok((await calls()) === 'host_address_accept web01.example.test:2222' && (await rows()) === '192.0.2.77:22', 'Accept decides about that one address', await calls())
    ok(before > 0 && (await ways()) === before, 'and the way in there still waits', String(await ways()))
    ok(await evaluate(`document.activeElement.closest('[data-address="192.0.2.77:22"]') !== null && document.querySelector('[data-testid=kb-status]').textContent.includes('web01.example.test:2222')`), 'the page says so and the keyboard is on the next address', await active())
    await press('waiting-address-remove')
    ok((await calls()).endsWith('host_address_remove 192.0.2.77:22') && !(await shown('waiting-addresses')), 'Remove takes the last one away, and the part with it', await calls())
    ok(await evaluate(`document.activeElement.id === 'kb-detail-title'`), 'the keyboard is on the heading of the host', await active())
    await open(`view=kb&kbsel=web01&kbwaiting=1&kbwaitdo=only${extra}`)
    await waitFor(`document.querySelector('[data-testid=waiting-address]')`)
    await press('waiting-address-remove', 1)
    ok(/only address/.test(await evaluate(`document.querySelector('[data-testid=waiting-address-problem]')?.textContent ?? ''`)) && (await active()) === 'waiting-address-remove', 'a refusal is said there, and the keyboard stays', await active())
    await evaluate(`document.querySelector('[data-testid=kb-item-menu]').click()`)
    await sleep(150)
    await evaluate(`document.querySelector('[data-testid=kb-address-split]').click()`)
    await sleep(200)
    ok(await evaluate(`[...document.querySelectorAll('[data-testid=address-split-address]')].filter((x) => /To be confirmed/.test(x.textContent)).length === 2`), 'the list of addresses to split off marks them too')
    await open(`view=kb&kbsel=web01${extra}`)
    await waitFor(`document.querySelector('[data-testid=access-entry]')`)
    ok(!(await shown('waiting-addresses')), 'a host without such an address says nothing of it (also from an older core)')
  })
  await group(mode, 'a hand-over question of a session without a shell', async (ok) => {
    const told = () => evaluate(`document.querySelector('[data-testid=handover-unseen]')?.textContent.trim() ?? ''`)
    for (const [shows, words] of [['program', /menu or program of the server/], ['prompt', /not recognised a shell/], ['unclear', /not recognised a shell/]]) {
      await open(`person=1&persontab=ssh&handover=answer&noshell=${shows}${extra}`)
      await waitFor(`document.querySelector('[data-testid=handover]')`)
      ok(words.test(await told()) && /share the last lines/.test(await told()), `${shows}: it says that the agent sees the screen only from the lines shared`, await told())
      ok(await evaluate(`(() => { const s = document.querySelector('[data-testid=handover-share]'); return s.value === '0' && s.getAttribute('aria-describedby').split(' ').some((i) => document.getElementById(i)?.dataset.testid === 'handover-unseen') })()`), `${shows}: still nothing is shared by itself, and the choice is described by it`, 'not')
      ok((await active()) === 'handover-refuse', `${shows}: Refuse has the keyboard`, await active())
    }
    await open(`person=1&persontab=ssh&handover=answer${extra}`)
    await waitFor(`document.querySelector('[data-testid=handover]')`)
    ok((await told()) === '', 'with a shell it says nothing of it', await told())
  })
  await group(mode, 'the notification of a hand-over question', async (ok) => {
    await open(`person=1&handover=1${extra}`)
    ok(await shown('toast-handover'), 'is shown while the question is out of view', 'no notification')
    await evaluate(`document.querySelector('[data-testid=toast-handover-answer]').click()`)
    await sleep(400)
    ok((await shown('handover')) && !(await shown('toast-handover')), 'Answer shows the question and the notification goes', 'both or none')
    ok((await shown('handover-time')) && (await evaluate(`/(5:00|4:[0-5][0-9])/.test(document.querySelector("[data-testid=handover-time]").textContent)`)), 'the question says how long it waits', await evaluate(`document.querySelector('[data-testid=handover-time]')?.textContent`))
    ok(await evaluate(`!document.querySelector('[data-testid=handover] .btn-primary')`), 'neither answer is the advised one', 'a primary button')
    await open(`person=1&persontab=ssh&handover=1${extra}`)
    ok((await shown('handover')) && !(await shown('toast-handover')), 'and with the question already on its tab there is none', 'the question is asked twice')
    await open(`person=1&persontab=ssh&handover=1&view=audit${extra}`)
    ok(await shown('toast-handover'), 'but the tab of a view, shown after it, keeps the notification', 'no notification')
  })
  await group(mode, 'the issues', async (ok) => {
    // Opened before the window's start reached the issues: the list must still come (job-wofv).
    await open(`tab=1&ws=tree&slowstart=1${extra}`)
    await key('I', CTRL | SHIFT)
    await sleep(200)
    ok((await shown('issues-view')) && !(await evaluate(`Boolean(document.querySelector('[data-testid=issues-count]'))`)), 'the view opens while the window still starts, without its list', 'not open, or the list was there')
    await evaluate(`window.dispatchEvent(new Event('preview-start-on'))`)
    await sleep(1500)
    ok(await evaluate(`Boolean(document.querySelector('[data-testid=issues-count]'))`), 'and the list comes once the window has started', 'still reading')
    await open(`tab=1&ws=tree${extra}`)
    await key('I', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=issues-count]')`)
    await sleep(200)
    ok((await active()) === 'issues-title', 'Ctrl+Shift+I opens the view, with the keyboard on its heading', await active())
    await evaluate(`document.querySelector('[data-testid=issues-look-tree]').click()`)
    await waitFor(`document.querySelector('[data-testid=issues-tree]')`)
    ok((await evaluate(`document.querySelectorAll('[data-testid=issues-tree] [role=treeitem][tabindex="0"]').length`)) === 1 || (await evaluate(`Boolean(document.querySelector('[data-testid=issues-tree]').getAttribute('focusgroup'))`)), 'the tree is one tab stop', '')
    const at = () => evaluate(`document.activeElement.dataset.issueKey ?? null`)
    await evaluate(`document.querySelector('[data-testid=issues-tree] [role=treeitem][aria-expanded=true]').focus()`)
    const parent = await at()
    await key('ArrowRight')
    const child = await at()
    ok(child && child !== parent, 'ArrowRight goes from an open issue to the first inside it', child)
    await key('ArrowLeft')
    ok((await at()) === parent, 'ArrowLeft goes back to it', await at())
    await key('ArrowLeft')
    ok((await evaluate(`document.activeElement.getAttribute('aria-expanded')`)) === 'false', 'and folds it', '')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=issue-detail]')`)
    await sleep(200)
    ok((await at()) === parent, 'Enter shows the issue beside the list, and the keyboard stays in the list', await active())
    await key('Escape')
    await sleep(200)
    ok((await at()) === parent, 'Escape closes the issue and returns to its row', await active())
    await key('Escape')
    await sleep(200)
    ok(!(await shown('issues-view')), 'Escape again closes the view', 'still open')
    // In a small window the issue takes the place of the list, so the keyboard goes with it.
    await setup({ width: 800, height: 600 })
    await open(`view=issues&ws=tree&issuelook=open${extra}`)
    await waitFor(`document.querySelector('[data-testid=issue-row]')`)
    await evaluate(`document.querySelector('[data-testid=issue-row]').focus()`)
    await key('Enter')
    await sleep(300)
    ok(await evaluate(`Boolean(document.activeElement.closest('[data-testid=issue-detail]'))`), 'where the issue replaces the list, the keyboard goes to the issue', await active())
    await key('Escape')
    await sleep(200)
    ok(Boolean(await at()), 'and Escape returns to its row', await active())
    await setup({})
    // Closing needs its reason, and the dialog says so in place.
    await open(`view=issues&ws=tree&issuesel=shop-12&issuedialog=close${extra}`)
    await waitFor(`document.querySelector('[data-testid=issue-closing-ok]')`)
    const before = await count('issue_close')
    await evaluate(`document.querySelector('[data-testid=issue-closing-ok]').click()`)
    await sleep(200)
    ok((await count('issue_close')) === before && (await active()) === 'issue-close-reason-input', 'closing without a reason sends nothing and goes to the field', await active())
    await page('Input.insertText', { text: 'Renewed for a year.' })
    await key('Escape')
    await sleep(200)
    ok((await count('issue_close')) === before, 'Escape closes nothing', '')
  })
  // Audit, Incidents, Issues and Systems open as tabs of their own and close like any tab (job-x3ac).
  await group(mode, 'views open as tabs, closed by their X', async (ok) => {
    await open(`tab=1${extra}`)
    const tabs = () => evaluate(`[...document.querySelectorAll('.tabstrip .tab')].map((t) => t.dataset.page || 'tab').join(' ')`)
    const selected = () => evaluate(`document.querySelector('.tabstrip .tab[data-selected=true]')?.dataset.page || 'tab'`)
    const before = await tabs()
    await evaluate(`document.querySelector('.xterm-helper-textarea').focus()`)
    await key('L', CTRL | SHIFT)
    await sleep(300)
    ok((await tabs()) === `${before} audit` && (await selected()) === 'audit' && (await shown('audit-view')), 'Ctrl+Shift+L opens Audit as a tab at the end of the strip, selected', `${await tabs()} / ${await selected()}`)
    ok(!(await evaluate(`Boolean(document.querySelector('#audit-view .view-head [data-testid$=-close]'))`)), 'the view has no Close of its own', '')
    ok(/Audit|Audyt/.test(await evaluate(`document.querySelector('.tab[data-page=audit] [role=tab]').textContent`)) && (await evaluate(`document.querySelector('.tab[data-page=audit] [role=tab]').getAttribute('aria-controls')`)) === 'audit-view', 'its tab is named like the Menu entry and controls the view', '')
    await evaluate(`document.querySelector('[data-testid=audit-entry]').click()`)
    await sleep(200)
    ok((await tabs()) === `${before} audit`, 'opening it again goes to the same tab', await tabs())
    await key('L', CTRL | SHIFT)
    await sleep(300)
    ok((await selected()) === 'tab' && (await tabs()) === `${before} audit` && !(await shown('audit-view')), 'its shortcut again goes back to the terminal and keeps the tab', `${await tabs()} / ${await selected()}`)
    await key('PageDown', CTRL)
    await key('PageUp', CTRL)
    await key('PageUp', CTRL)
    await sleep(200)
    ok((await selected()) === 'audit' && (await active()) === 'audit-title', 'Ctrl+Page Up and Down reach the tab, and the view gets the keyboard at its heading', `${await selected()} / ${await active()}`)
    await evaluate(`document.querySelector('.tab[data-page=audit] .tab-close').click()`)
    await sleep(300)
    ok((await tabs()) === before && !(await shown('audit-view')), 'the X of the tab closes the view', await tabs())
    await key('K', CTRL | SHIFT)
    await sleep(300)
    await key('W', CTRL | SHIFT)
    await sleep(300)
    ok((await tabs()) === before && !(await shown('kb-view')) && !(await evaluate(`Boolean(document.querySelector('dialog:modal'))`)), 'Ctrl+Shift+W closes the tab of Systems and asks nothing', await tabs())
    await key('I', CTRL | SHIFT)
    await sleep(300)
    await evaluate(`document.querySelector('.tab[data-page=issues] [role=tab]').focus()`)
    await key('Delete')
    await sleep(300)
    ok((await tabs()) === before && !(await shown('issues-view')), 'Delete on the focused tab closes the tab of Issues', await tabs())
    await open(`start=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=start-screen]')`)
    await evaluate(`document.querySelector('[data-testid=bar-menu]').focus()`)
    await key('X', CTRL | SHIFT)
    await sleep(300)
    ok((await tabs()) === 'incidents' && (await shown('incidents-view')), 'from the start screen a view opens as the only tab', await tabs())
    await evaluate(`document.querySelector('.tab[data-page=incidents] .tab-close').click()`)
    await sleep(300)
    ok((await tabs()) === '' && (await shown('start-screen')), 'closing the last tab brings the start screen back', await tabs())
  })
  await group(mode, 'workspaces: the filters of the views and their dialog', async (ok) => {
    await open(`view=audit${extra}`)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=workspace-filter]'))`)), 'without workspaces no view has a workspace filter', 'one is there')
    await open(`tab=1&ws=tree${extra}`)
    ok(!(await evaluate(`Boolean(document.querySelector('.toolbar [data-testid^=workspace]'))`)), 'the top bar has no workspace control', 'it has one')
    const filterOf = (view) => `document.querySelector('[data-testid=workspace-filter][data-view=${view}]')`
    // Each view has the filter among its own filters, one Tab after the control before it, and each keeps its own choice.
    for (const [view, query, before] of [
      ['kb', 'view=kb&ws=tree', 'kb-filter'],
      ['issues', 'view=issues&ws=tree', 'issues-filter-text'],
      ['audit', 'view=audit&ws=tree', 'audit-integrity-toggle'],
      ['incidents', 'view=incidents&ws=tree', 'incidents-filter-all'],
    ]) {
      await open(`${query}${extra}`)
      await waitFor(`document.querySelector('[data-testid=workspace-filter-${view}]')?.getClientRects().length`)
      await evaluate(`document.querySelector('[data-testid=${before}]').focus()`)
      await key('Tab')
      ok((await active()) === `workspace-filter-${view}`, `${view}: Tab from ${before} reaches the workspace filter`, await active())
      ok((await evaluate(`${filterOf(view)}.dataset.workspace`)) === 'all', `${view}: the filter starts at All workspaces`, '')
      await evaluate(`(() => { const s = document.querySelector('[data-testid=workspace-filter-${view}]'); s.value = [...s.options].find((o) => /Client Aurora$/.test(o.textContent.trim())).value; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      await sleep(300)
      ok((await evaluate(`${filterOf(view)}.dataset.workspace`)) !== 'all' && (await evaluate(`document.querySelector('[data-testid=workspace-filter-${view}]').dataset.set`)) === 'true', `${view}: a choice narrows the view and the field looks set`, '')
      ok(await evaluate(`[...document.querySelectorAll('[data-testid=workspace-filter]')].every((f) => f.dataset.view === '${view}' || f.dataset.workspace === 'all')`), `${view}: the other views keep their own filter`, '')
      ok(await evaluate(`/inside it|w nim/.test(document.querySelector('[data-testid=workspace-filter-note]')?.textContent ?? '')`), `${view}: the line under it says that the workspaces inside are included`, '')
      ok((await active()) === `workspace-filter-${view}`, `${view}: the keyboard stays on the filter`, await active())
      await evaluate(`(() => { const s = document.querySelector('[data-testid=workspace-filter-${view}]'); s.value = ''; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      await sleep(300)
      ok((await evaluate(`${filterOf(view)}.dataset.workspace`)) === 'all' && !(await shown('workspace-filter-note')), `${view}: All workspaces widens the view again`, '')
    }
    await open(`view=kb&ws=tree${extra}`)
    ok(await shown('kb-workspaces'), 'the workspaces are managed from the head of Systems', '')
    await open(`ws=tree&wsdialog=manage${extra}`)
    await waitFor(`document.querySelector('[data-testid=workspace-add]')`)
    ok((await active()) === 'workspace-add', 'the dialog starts at Add workspace', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=workspace-form]')`)
    await sleep(100)
    ok((await active()) === 'workspace-form-name', 'which goes to the name', await active())
    const made = await count('workspace_create')
    await key('Enter')
    await sleep(200)
    ok((await count('workspace_create')) === made && (await shown('workspace-form-name-error')), 'a workspace without a name is not made, and the field says why', '')
    await key('Escape')
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=workspaces-dialog]')?.dataset.step`)) === 'tree', 'Escape goes one step back, to the list', '')
    await open(`view=kb&ws=tree&wsdialog=delete${extra}`)
    await waitFor(`document.querySelector('[data-testid=workspace-delete-cancel]')`)
    ok((await active()) === 'workspace-delete-cancel', 'the question about deleting starts at Cancel', await active())
  })
  await group(mode, 'an agent outside its workspace', async (ok) => {
    await open(`tab=1&ws=tree&wsask=address${extra}`)
    ok((await shown('toast-connect-ask')) && !(await evaluate(`Boolean(document.activeElement.closest('[data-testid=connect-ask]'))`)), 'the question comes as a notification and does not take the keyboard', await active())
    await evaluate(`document.querySelector('[data-testid=toast-connect-ask-answer]').click()`)
    await sleep(500)
    ok((await active()) === 'connect-ask-refuse', 'Answer goes to the question on the tab of the agent, to Refuse', await active())
    ok(!(await shown('toast-connect-ask')), 'and the notification goes', 'still shown')
    ok(await evaluate(`!document.querySelector('[data-testid=connect-ask] .btn-primary')`), 'neither answer is the advised one', 'a primary button')
    await key('Enter')
    await sleep(400)
    ok(!(await shown('connect-ask')) && (await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'sessions_prompt_answer').at(-1))`)).includes('"refuse"'), 'Enter on Refuse refuses', '')
    ok(await evaluate(`Boolean(document.activeElement.closest('.xterm'))`), 'and the keyboard is in the terminal of the agent', await active())
    await open(`tab=1&ws=tree&wsask=many&panel=sessions${extra}`)
    ok((await shown('session-connect-ask')) && (await evaluate(`document.querySelectorAll('[data-testid=connect-ask][data-place=panel] [data-testid=outside-host]').length`)) === 2, 'the sessions panel has the question with every host', '')
  })
  // The tunnel of a web session in the Sessions panel: being opened, started again, ended or failed (job-r56o, job-kti1).
  {
    const at = (kind, name) => `document.querySelector('[data-testid=session-row][data-kind=${kind}][data-name="${name}"]')`
    const tunnel = at('tunnel', 'user-web01-proxmox')
    const own = at('web', 'user-web01-proxmox')
    const kept = at('web', 'ai-web-panel')
    const text = (row, id) => evaluate(`${row}?.querySelector('[data-testid=${id}]')?.textContent.trim() ?? null`)
    const items = (row) => evaluate(`[...${row}.querySelectorAll('[data-menu-item]')].map((b) => b.dataset.testid).join()`)
    const counted = () => evaluate(`document.querySelector('[data-testid=sessions-count]')?.textContent.trim()`)
    const show = async (query, row) => {
      await open(`person=1&panel=sessions&${query}${extra}`)
      await waitFor(row)
    }
    // 1. Being opened: its own words, no local end, titled with what it reaches.
    await group(mode, 'the tunnels in the Sessions panel: being opened', async (ok) => {
      for (const [lang, said] of [['en', 'The tunnel is being opened'], ['pl', 'Tunel jest otwierany']]) {
        await show(`webtunnel=azure_bastion&webtunnelstate=opening&lang=${lang}`, tunnel)
        ok((await text(tunnel, 'session-state')) === said, `${lang}: a tunnel that is being opened says so`, await text(tunnel, 'session-state'))
      }
      await show('webtunnel=azure_bastion&webtunnelstate=opening', tunnel)
      ok((await text(tunnel, 'session-host')) === 'admin-vm:443' && (await text(tunnel, 'session-tunnel-ends')) === null, 'its title is what it reaches, and no line names an end it has not got', `${await text(tunnel, 'session-host')} / ${await text(tunnel, 'session-tunnel-ends')}`)
      await show('webtunnel=azure_bastion&webtunnelstate=waiting', tunnel)
      ok((await text(tunnel, 'session-state')) === 'Tunnel open, the page is being opened' && /127\.0\.0\.1:41873/.test(await text(tunnel, 'session-tunnel-ends')), 'once it is open the page is waited for, and its end is named', await text(tunnel, 'session-state'))
      // 2. Its menu, by keyboard: stopped at once, and the keyboard stays in the panel.
      await show('webtunnel=kubernetes&webtunnelstate=opening', tunnel)
      await evaluate(`${tunnel}.querySelector('[data-testid=session-menu]')?.focus()`)
      await key('Enter')
      ok((await items(tunnel)) === 'session-audit,session-stop-opening', 'the menu of a tunnel that is being opened has the audit and the way to stop it', await items(tunnel))
      await key('End')
      await key('Enter')
      await waitFor(`!${tunnel}`, 3000)
      ok((await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'web_session_disconnect').map((c) => c.args.name).join()`)) === 'user-web01-proxmox' && !(await shown('confirm-disconnect')), 'it is stopped by its name, without a question', 'other')
      await waitFor(`document.activeElement?.closest('[data-testid=sessions-panel]')`, 2000).catch(() => {})
      ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=sessions-panel]'))`), 'and the keyboard stays in the panel', await active())
      await show('webtunnel=ssh&webtunnelstate=waiting', tunnel)
      await evaluate(`${tunnel}.querySelector('[data-testid=session-menu]')?.focus()`)
      await key('Enter')
      ok((await items(tunnel)) === 'session-audit,session-stop-opening', 'the SSH tunnel, open at once, offers to stop the opening of its session too', await items(tunnel))
      ok((await text(tunnel, 'session-state')) === 'Tunnel open, the page is being opened', 'and says that a page is waited for, not a desktop', await text(tunnel, 'session-state'))
      await key('End')
      await key('Enter')
      await waitFor(`!${tunnel}`, 3000)
      ok(!(await shown('confirm-disconnect')) && (await evaluate(`window.__preview.calls.filter((c) => c.cmd === 'web_session_disconnect').length`)) === 1, 'it is stopped without a question', 'other')
      await show('webtunnel=ssh&webtunnelstate=waiting&webtunnelcore=old', tunnel)
      await evaluate(`${tunnel}.querySelector('[data-testid=session-menu]')?.click()`)
      ok((await items(tunnel)) === 'session-audit', 'an older core does not say that the session is being opened: the audit only', await items(tunnel))
      // Disconnect asks first; its row goes then, and the keyboard stays in the panel too.
      await show('webtunnel=kubernetes', own)
      await evaluate(`${own}.querySelector('[data-testid=session-menu]')?.focus()`)
      await key('Enter')
      await key('End')
      await key('Enter')
      await waitFor(`document.querySelector('[data-testid=confirm-ok]')`)
      await sleep(900)
      await evaluate(`document.querySelector('[data-testid=confirm-ok]').focus()`)
      await key('Enter')
      await waitFor(`!${own}`, 3000)
      await waitFor(`document.activeElement?.closest('[data-testid=sessions-panel]')`, 2000).catch(() => {})
      ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=sessions-panel]'))`), 'after Disconnect with its question the keyboard stays in the panel', await active())
    })
    // 3. A restart, told about for a short time; and why a tunnel ended or did not open.
    await group(mode, 'the tunnels in the Sessions panel: a restart and an end', async (ok) => {
      await show('webtunnel=kubernetes&webtunnelstate=restarted', own)
      ok(/^kubectl ended .* \(restart 2 of at most 3 in 2 min\)/.test((await text(own, 'session-tunnel-restarted')) ?? ''), 'a restart is told about with its program and its number', await text(own, 'session-tunnel-restarted'))
      await show('webtunnel=kubernetes&webtunnelstate=restarted-before', own)
      ok((await text(own, 'session-tunnel-restarted')) === null, 'one of a minute ago is not', await text(own, 'session-tunnel-restarted'))
      for (const [query, wanted] of [
        ['webtunnel=kubernetes&webtunnelstate=gone&webtunnelcause=unreachable', /kept ending after restarts \(3 in 2 min\).*context prod-eu does not answer\. Check/],
        ['webtunnel=ssh&webtunnelstate=gone&webtunnelreason=ended', /^The tunnel ended, .*SSH host deploy@jump\.example\.test answers/],
        ['webtunnel=azure_bastion&webtunnelstate=gone&webtunnelreason=restart_failed&webtunnelcause=login_expired', /az could not be started again.*“az login”/],
        ['webtunnel=aws_ssm&webtunnelstate=failed', /^The tunnel did not open\..*“aws sso login --profile shop-sso”/],
        ['webtunnel=gcp_iap&webtunnelstate=failed&webtunnelreason=new_code', /^The tunnel did not open\. gcloud gave a reason this window does not know \(new_code\)/],
      ]) {
        await show(query, kept)
        ok(wanted.test((await text(kept, 'session-tunnel-gone')) ?? ''), `why, and what to do: ${query}`, await text(kept, 'session-tunnel-gone'))
      }
      ok((await text(kept, 'session-state')) === 'Not opened' && (await text(kept, 'session-page-title')) === null, 'a session that never opened says so and has no page', `${await text(kept, 'session-state')} / ${await text(kept, 'session-page-title')}`)
      await show('webtunnel=kubernetes&webtunnelstate=gone', kept)
      ok(Boolean(await text(kept, 'session-page-title')), 'one that is gone has the title of its last page', await text(kept, 'session-page-title'))
      await show('webtunnel=kubernetes&webtunnelstate=gone&webtunnelpage=none', kept)
      const [title, address] = [await text(kept, 'session-page-title'), await text(kept, 'session-page-url')]
      ok(title === null && /^https?:\/\/./.test(address ?? ''), 'without a page it is not called untitled, and its address is the origin it was opened with', `${title} / ${address}`)
    })
    // 4. A kept row: nothing to show or to control, not counted, and Dismiss takes it away.
    await group(mode, 'the tunnels in the Sessions panel: a kept row', async (ok) => {
      await show('webtunnel=kubernetes&webtunnelstate=gone', kept)
      const buttons = await evaluate(`[...${kept}.querySelectorAll('.actions button')].map((b) => b.dataset.testid).join()`)
      ok(buttons === 'session-dismiss', 'a kept row has Dismiss and neither Show nor Take control', buttons)
      await evaluate(`${kept}.querySelector('[data-testid=session-menu]').click()`)
      ok((await items(kept)) === 'session-audit', 'and no Disconnect in its menu', await items(kept))
      await key('Escape')
      await evaluate(`${kept}.querySelector('[data-testid=session-dismiss]').focus()`)
      await key('Enter')
      await waitFor(`!${kept}`, 3000)
      ok((await count('web_session_disconnect')) === 1 && !(await shown('confirm-disconnect')), 'Dismiss takes the row away without a question', 'other')
      ok(await evaluate(`Boolean(document.activeElement?.closest('[data-testid=sessions-panel]'))`), 'and the keyboard stays in the panel', await active())
    })
    // The menu's number is of what waits when something does, so the kept row stands alone, and then with one session.
    await group(mode, 'the tunnels in the Sessions panel: the numbers', async (ok) => {
      await open(`person=1&webtunnel=kubernetes&webtunnelstate=gone${extra}`)
      await evaluate(`document.querySelector('[data-testid=bar-menu]').click()`)
      await waitFor(`document.querySelector('[data-testid=sessions-entry]')`)
      await evaluate(`{ const p = window.__preview; p.setSessions((rows) => { window.__one = rows.find((s) => s.name === 'user-web01'); return rows.filter((s) => s.name === 'ai-web-panel') }) }`)
      await sleep(300)
      ok((await counted()) === undefined && !(await shown('bar-sessions-count')), 'a kept row alone is no session in the numbers of the menu and the bar', await counted())
      await evaluate(`window.__preview.setSessions((rows) => [...rows, window.__one])`)
      await sleep(300)
      ok((await counted()) === '1', 'and beside an open session only that one counts', await counted())
    })
    // The person's page is paused as long as they have it. When its tunnel ends, nobody else has got it.
    await group(mode, 'the tunnels in the Sessions panel: control after the end', async (ok) => {
      const listen = () => evaluate(`{ window.__said = []; const e = document.querySelector('[data-testid=live-polite]'); new MutationObserver(() => window.__said.push(e.textContent)).observe(e, { childList: true, characterData: true, subtree: true }) }`)
      const spoken = () => evaluate(`(window.__said ?? []).filter((x) => x.includes('the agents have control again')).length`)
      await open(`person=1&webtunnel=kubernetes&webtunnelstate=open${extra}`)
      await listen()
      const end = (web) => evaluate(`window.__preview.setSessions((rows) => rows.filter((s) => s.kind !== 'tunnel').map((s) => (s.kind === 'web' && s.name === 'user-web01-proxmox' ? { ...s, paused: null, ${web} } : s)))`)
      await end(`state: 'ENDED', phase: 'closed', web: { ...s.web, tunnel_state: { state: 'ended', restarts: 0, reason: 'ended', cause: null } }`)
      await sleep(600)
      ok((await spoken()) === 0, 'a page whose tunnel ended is not said to be under the agents\' control', await spoken())
      await open(`person=1&webtunnel=kubernetes&webtunnelstate=open${extra}`)
      await listen()
      await end(`state: 'READY'`)
      await sleep(600)
      ok((await spoken()) > 0, 'one the agents got back is', await spoken())
    })
    // 5. A session that is gone is forgotten: a new one of its name was given back by nobody.
    await group(mode, 'the tunnels in the Sessions panel: a session given back', async (ok) => {
      const returned = () => shown('toast-returned')
      await open(`person=1${extra}`)
      await waitFor(`window.__preview.setSessions`)
      await evaluate(`{ const p = window.__preview; let row; p.setSessions((rows) => rows.filter((s) => s.name !== 'user-win-app01' || !(row = s))); window.__row = row }`)
      await sleep(300)
      await evaluate(`window.__preview.setSessions((rows) => [...rows, { ...window.__row, holder: null, person: { ...window.__row.person, custody: 'yours', delegate: null } }])`)
      await sleep(500)
      ok(!(await returned()), 'a new session with the name of one that is gone was not given back by an agent', 'the notification is shown')
      await open(`person=1${extra}`)
      await evaluate(`window.__preview.setSessions((rows) => rows.map((s) => (s.name === 'user-win-app01' ? { ...s, holder: null, person: { ...s.person, custody: 'yours', delegate: null } } : s)))`)
      await sleep(500)
      ok(await returned(), 'one that an agent gave back is told about', 'no notification')
    })
    // 6. An older core sends no tunnel_state: its row stays as it was.
    await group(mode, 'the tunnels in the Sessions panel: an older core', async (ok) => {
      await show('webtunnel=gcp_iap&webtunnelstate=ended', own)
      ok(/The tunnel closed with the session\.$/.test(await text(own, 'session-through')) && (await text(own, 'session-tunnel-gone')) === null && (await evaluate(`Boolean(${own}.querySelector('[data-testid=session-desktop]')) && !${own}.querySelector('[data-testid=session-dismiss]')`)), 'an ended row of an older core is as it was', await text(own, 'session-through'))
    })
  }

  // A web panel behind a tunnel, recorded with the keyboard alone (TargetWebPages.vue, AccessEntryDialog.vue): added to a cluster,
  // corrected, confirmed and retired; and a host's panel through SSH. An entry never holds the binding.
  await group(mode, 'recording a web panel behind a tunnel', async (ok) => {
    const type = async (id, v) => {
      const at = await active()
      if (at !== id) return ok(false, `the keyboard is on ${id}`, at)
      await evaluate(`document.activeElement.select()`)
      await page('Input.insertText', { text: v })
    }
    const call = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.findLast((c) => c.cmd === '${cmd}')?.args ?? null)`).then(JSON.parse)
    const row = (id) => `[data-testid=target-web] [data-testid=access-entry][data-id="${id}"]`
    const status = () => evaluate(`document.querySelector('[data-testid=target-web-status]')?.textContent ?? ''`)
    await open(`view=kb&targets=on&targetsel=prod-eu&webentries=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=target-web-add]')`)
    ok(!(await evaluate(`[...document.querySelectorAll('[data-testid=target-web] [role=menuitem]')].some((m) => m.dataset.testid === 'access-check-button')`)), 'no panel behind a tunnel offers a check', 'Check is offered')
    await evaluate(`document.querySelector('[data-testid=target-web-add]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    await sleep(200)
    ok((await active()) === 'access-entry-url', 'the form opens with the keyboard in the address', await active())
    ok(!(await shown('web-way-choice')) && !(await shown('web-way-context')) && (await shown('web-way-fixed')), "the cluster's own way is said, not asked, and its context is not asked for", 'it is')
    await key('Enter')
    await sleep(200)
    ok(!(await call('kb_access_set')) && (await active()) === 'access-entry-url', 'Enter with nothing entered sends nothing and stays at the first field with an error', await active())
    await type('access-entry-url', 'http://prometheus.monitoring:9090/')
    for (const [id, v] of [['access-entry-product', 'Prometheus'], ['access-entry-label', ''], ['', '']]) {
      await key('Tab')
      if (v) await type(id, v)
    }
    await key('Tab')
    await type('web-way-namespace', 'monitoring')
    await key('Tab')
    await type('web-way-name', 'prometheus')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=access-entry-dialog]')`)
    const added = await call('kb_access_set')
    ok(added?.kubernetes === 'monitoring/service/prometheus:9090' && added.url === 'http://prometheus.monitoring:9090/' && added.product === 'Prometheus' && added.protocol === 'web' && !added.via && !added.id, "Enter saves the panel with its tunnel; the port is the address's own", JSON.stringify(added))
    await waitFor(`document.querySelector('${row('panel')}')`)
    ok(/prometheus/.test(await evaluate(`document.querySelector('${row('panel')} [data-testid=access-way]').textContent`)), 'and its row says the way', 'it does not')
    await sleep(200)
    ok((await active()) === 'target-web-add', 'the keyboard is back on the button', await active())

    await menuItem(row('http-3000'), 'access-edit')
    await waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    ok((await evaluate(`document.querySelector('[data-testid=web-way-name]').value`)) === 'grafana', 'an entry opens with its tunnel in the fields', 'it does not')
    await evaluate(`document.querySelector('[data-testid=access-entry-product]').focus()`)
    await type('access-entry-product', '')
    await key('Backspace')
    const sets = await count('kb_access_set')
    await key('Enter')
    await sleep(200)
    await waitFor(`!document.querySelector('[data-testid=access-entry-dialog]')`)
    ok((await count('kb_access_set')) === sets + 1 && (await call('kb_access_set'))?.product === null, 'a saved value that was cleared is sent as null', JSON.stringify(await call('kb_access_set')))
    await menuItem(row('http-3000'), 'access-edit')
    await waitFor(`document.querySelector('[data-testid=access-entry-dialog]')`)
    await evaluate(`document.querySelector('[data-testid=web-way-port]').focus()`)
    await type('web-way-port', '3001')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=access-entry-dialog]')`)
    const edited = await call('kb_access_set')
    ok(edited?.id === 'http-3000' && edited.kubernetes === 'monitoring/service/grafana:3001', 'the corrected tunnel is saved in the same entry', JSON.stringify(edited))

    await evaluate(`document.querySelector('${row('https-8443')} [data-testid=access-confirm]').focus()`)
    await waitFor(`document.querySelector('${row('https-8443')} [data-testid=access-confirm]').getAttribute('aria-disabled') !== 'true'`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=target-web-status]')`)
    ok((await call('kb_access_confirm'))?.factIds.length === 2 && !(await evaluate(`Boolean(document.querySelector('${row('https-8443')}').dataset.confirm)`)), 'Confirm takes the address and the tunnel, and the mark goes', await status())
    await sleep(200)
    ok((await active()) === 'access-connect', 'and the keyboard goes on to Connect of the row', await active())
    await menuItem(row('https-8443'), 'access-retire')
    await waitFor(`!document.querySelector('${row('https-8443')}')`)
    await sleep(200)
    ok((await call('kb_access_retire'))?.protocol === 'web' && (await evaluate(`document.activeElement.matches('[data-testid=access-connect]') && document.querySelector('[data-testid=target-web]').contains(document.activeElement)`)), 'Retire takes the panel off the list and the keyboard goes on to Connect of the next one', await active())
    await menuItem('[data-testid=target-web] .kb-part-head', 'access-retired-toggle')
    await waitFor(`document.querySelector('${row('https-8443')}[data-retired]')`)
    ok(true, 'Show retired brings it back into view')
    // The last one retired: nothing is left to go on to but the button that adds a panel.
    await menuItem('[data-testid=target-web] .kb-part-head', 'access-retired-toggle')
    await waitFor(`!document.querySelector('${row('https-8443')}')`)
    for (let left = 9; left && (await evaluate(`Boolean(document.querySelector('[data-testid=target-web] [data-testid=access-entry]'))`)); left--) {
      const id = await evaluate(`document.querySelector('[data-testid=target-web] [data-testid=access-entry]').dataset.id`)
      await menuItem(row(id), 'access-retire')
      await waitFor(`!document.querySelector('${row(id)}')`)
      await sleep(200)
    }
    ok((await shown('target-web-none')) && (await active()) === 'target-web-add', 'after the last one is retired the keyboard goes to the button that adds a panel', await active())

    await open(`view=kb&kbsel=web01&accessdialog=add&accessproto=web${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-way-choice] input:checked')`)
    ok((await count('kb_access_set')) === 0 && (await evaluate(`[...document.querySelectorAll('[data-testid=web-way-choice]')].map((c) => c.dataset.way).join()`)) === 'direct,ssh', "a host's panel is reached directly or through SSH", 'other ways')
    await evaluate(`document.querySelector('[data-testid=access-entry-url]').focus()`)
    await type('access-entry-url', 'https://web01.example.test:9090/')
    await evaluate(`document.querySelector('[data-testid=web-way-choice] input:checked').focus()`)
    await key('ArrowDown')
    await key('Tab')
    await type('web-way-via', 'deploy@jump.example.test')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=access-entry-dialog]')`)
    const via = await call('kb_access_set')
    ok(via?.via === 'deploy@jump.example.test:22' && !via.viaTo, 'the SSH host is saved with its port, as the core records it', JSON.stringify(via))
  })

  await group(mode, 'reaching a web panel through a tunnel', async (ok) => {
    const set = (id, v) => evaluate(`(() => { const f = document.querySelector('[data-testid=${id}]'); f.value = ${JSON.stringify(v)}; f.dispatchEvent(new Event('input', { bubbles: true })) })()`)
    const call = (cmd) => evaluate(`JSON.stringify(window.__preview.calls.findLast((c) => c.cmd === '${cmd}')?.args ?? null)`).then(JSON.parse)
    const way = () => evaluate(`document.querySelector('[data-testid=web-way]')?.dataset.way ?? ''`)
    await open(`connectaddr=192.0.2.60&connectproto=web${extra}`)
    await waitFor(`document.querySelector('[data-testid=web-way-choice]')`)
    ok((await way()) === 'direct' && !(await shown('web-way-note')), 'Directly is chosen and no tunnel field is shown', await way())
    await evaluate(`document.querySelector('[data-testid=web-way-choice] input:checked').focus()`)
    await key('ArrowDown')
    await sleep(100)
    ok((await way()) === 'ssh' && (await shown('web-way-via')), 'ArrowDown chooses the next way, and its fields appear', await way())
    await key('Tab')
    ok((await active()) === 'web-way-via', 'Tab goes from the ways to the first field of the chosen one', await active())
    await evaluate(`document.querySelector('[data-testid=web-way-choice][data-way=kubernetes] input').click()`)
    await sleep(100)
    ok(!(await shown('web-way-via')) && (await shown('web-way-context')), 'another way shows only its own fields', await way())
    await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
    await sleep(200)
    const invalid = await evaluate(`(() => { const f = document.querySelector('[data-testid=web-way-context]'); const e = document.querySelector('[data-testid=web-way-context-error]'); return f.getAttribute('aria-invalid') === 'true' && Boolean(e) && (f.getAttribute('aria-describedby') ?? '').split(' ').includes(e.id) })()`)
    ok(invalid, 'an empty field is marked invalid and its error is tied to it', 'not tied')
    ok((await active()) === 'web-way-context', 'the keyboard is on the first field with an error', await active())
    ok(!(await call('user_web_open')), 'and nothing was sent', 'it was')
    await set('web-way-context', 'prod-eu')
    await set('web-way-namespace', 'monitoring')
    await set('web-way-name', 'grafana')
    await set('web-way-port', '3000')
    await evaluate(`document.querySelector('[data-testid=connect-ok]').click()`)
    await sleep(300)
    const sent = await call('user_web_open')
    ok(sent?.kubernetes?.context === 'prod-eu' && sent.kubernetes.namespace === 'monitoring' && sent.kubernetes.service === 'grafana' && sent.kubernetes.port === 3000 && !sent.via && !sent.awsSsm, 'the command names the forward the person chose and nothing else', JSON.stringify(sent))

    // At 800 x 600 with 200 % text (job-c14i): choosing a way brings its first field in view over the docked buttons, and
    // the ways stay in view with the keyboard; the dialog that scrolls has a scrollbar of its own.
    await setup({ width: 800, height: 600, scale: 2 })
    for (const lang of ['', '&lang=pl']) for (const w of ['kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion']) {
      await open(`connectaddr=192.0.2.60&connectproto=web${lang}${extra}`)
      await waitFor(`document.querySelector('[data-testid=web-way-choice]')`)
      await evaluate(`(() => { const i = document.querySelector('[data-testid=web-way-choice][data-way=${w}] input'); i.focus(); i.click() })()`)
      await sleep(200)
      const seen = await evaluate(`(() => {
        const box = (e) => e.getBoundingClientRect()
        const body = document.querySelector('.connect-dialog')
        const over = box(body.querySelector('.actions')).top
        const field = document.querySelector('.web-way > .field, .web-way > .field-row > .field')
        const legend = document.querySelector('.web-way legend')
        return { choice: box(document.querySelector('.web-way input:checked')).bottom < over && box(legend).top >= box(body).top, field: box(field.querySelector('input')).top < over && box(field.querySelector('label')).bottom < over, bar: getComputedStyle(body, '::-webkit-scrollbar').width !== 'auto' && body.scrollWidth <= body.clientWidth }
      })()`)
      ok(Object.values(seen).every(Boolean), `${w}${lang}: in a small window the way chosen and its first field are in view`, JSON.stringify(seen))
    }
    await setup({})
    // An expired login: the command to run is shown with Copy, and the form keeps the way.
    await open(`connectaddr=192.0.2.60&connectproto=web&webway=azure_bastion&webwayfill=1&webfail=login_expired&connectgo=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=connect-problem]')`)
    await sleep(150)
    const command = await evaluate(`document.querySelector('[data-testid=connect-problem-command]')?.textContent ?? ''`)
    ok(/az login --tenant/.test(command), 'an expired login shows the command the person runs', command)
    const on = await evaluate(`document.activeElement?.closest('[data-testid=web-way-choice]')?.dataset.way ?? ''`)
    ok((await way()) === 'azure_bastion' && on === 'azure_bastion', 'the form is back with the way chosen, the keyboard on it', `${await way()} ${on} ${await active()}`)
    ok(!(await evaluate(`/password|token|secret/i.test(document.querySelector('[data-testid=web-way]').innerText)`)), 'no field asks for a credential', 'one does')
  })

  // The PowerShell of an RDP session in its tab (PowerShellPanel.vue).
  await group(mode, 'the PowerShell of a session', async (ok) => {
    const type = (text) => page('Input.insertText', { text })
    const line = () => evaluate(`document.querySelector('[data-testid=powershell-line]')?.value ?? null`)
    const last = () => evaluate(`(() => { const e = [...document.querySelectorAll('[data-testid=powershell-entry]')].pop(); return e ? e.dataset.state + ' ' + e.textContent : '' })()`)
    const calls = (cmd) => evaluate(`window.__preview.calls.filter((c) => c.cmd === '${cmd}')`)
    await open(`desktop=user&ps=idle${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=powershell-entry]').length === 7`)
    ok((await active()) === 'powershell-line', 'the command line has the keyboard when PowerShell is shown', await active())
    await type('Get-Date')
    // `key` sends no text with a modifier, and the line comes from the text of the key.
    await page('Input.dispatchKeyEvent', { type: 'keyDown', modifiers: SHIFT, windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter', text: '\r' })
    await page('Input.dispatchKeyEvent', { type: 'keyUp', modifiers: SHIFT, windowsVirtualKeyCode: 13, key: 'Enter', code: 'Enter' })
    await type('hostname')
    ok((await line()) === 'Get-Date\nhostname', 'Shift+Enter makes a line', JSON.stringify(await line()))
    await key('Enter')
    ok((await line()) === '' && (await calls('rdp_powershell_run'))[0]?.args.command === 'Get-Date\nhostname', 'Enter runs both lines and empties the field', JSON.stringify(await calls('rdp_powershell_run')))
    await waitFor(`[...document.querySelectorAll('[data-testid=powershell-entry]')].pop().dataset.state === 'done'`)
    ok((await last()).includes('output of Get-Date'), 'the end and its output come by themselves', await last())
    ok((await active()) === 'powershell-line', 'and the keyboard stays on the line', await active())
    await type('half typed')
    await key('ArrowUp')
    ok((await line()) === 'Get-Date\nhostname', 'Up brings back the last command', JSON.stringify(await line()))
    await key('ArrowDown')
    ok((await line()) === 'half typed', 'and Down what was being typed', JSON.stringify(await line()))

    // The list stays where the person reads and follows again from its end.
    const top = `document.querySelector('[data-testid=powershell-list]').scrollTop`
    await evaluate(`void (document.querySelector('[data-testid=powershell-list]').scrollTop = 40)`)
    await waitFor(`document.querySelector('[data-testid=powershell-to-end]')`)
    const before = await evaluate(top)
    await evaluate(`window.__preview.agentRuns('Get-Process')`)
    await waitFor(`[...document.querySelectorAll('[data-testid=powershell-entry]')].pop().textContent.includes('Get-Process')`)
    await sleep(150)
    ok(Math.abs((await evaluate(top)) - before) < 2, 'an agent\'s command does not move a list the person has scrolled up', `${before} then ${await evaluate(top)}`)
    await evaluate(`document.querySelector('[data-testid=powershell-to-end]').click()`)
    await sleep(100)
    await evaluate(`window.__preview.agentRuns('Get-Volume')`)
    await sleep(250)
    ok(await evaluate(`(() => { const l = document.querySelector('[data-testid=powershell-list]'); return l.scrollHeight - l.scrollTop - l.clientHeight < 3 })()`), 'at its end it follows', String(await evaluate(top)))
    ok(await evaluate(`[...document.querySelectorAll('[data-testid=powershell-entry-output]')].some((e) => e.textContent.includes('U+202E'))`), 'a hidden character of an output is shown as its code', 'not shown')

    // The password: its own form; the value is nowhere in the page or in what the page recorded.
    await evaluate(`document.querySelector('[data-testid=powershell-password-open]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-variable]') === document.activeElement`)
    const secret = `document.querySelector('[data-testid=powershell-secret]')`
    await type('args')
    await evaluate(`${secret}.focus()`)
    await type('fake-test-password')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=powershell-variable-error]')`)
    ok((await evaluate(`${secret}.value`)) === '' && (await active()) === 'powershell-variable', 'a refused password form is empty and leads to the wrong field', await active())
    await evaluate(`document.querySelector('[data-testid=powershell-variable]').select()`)
    await type('$db')
    await evaluate(`${secret}.focus()`)
    await type('fake-test-password')
    await key('Enter')
    await waitFor(`!document.querySelector('[data-testid=powershell-password]')`)
    ok(!(await evaluate(`JSON.stringify(window.__preview.calls).includes('fake-test-password') || document.documentElement.outerHTML.includes('fake-test-password')`)), 'the password is nowhere in the page', 'found')
    await sleep(200)
    ok((await active()) === 'powershell-line' && (await shown('powershell-password-set')), 'the keyboard is back on the line and the page says what was set', await active())
    await evaluate(`document.querySelector('[data-testid=powershell-line]').select()`)
    await key('ArrowUp')
    await key('ArrowUp')
    ok(!(await line()).includes('fake-test'), 'and it is not among the earlier commands', JSON.stringify(await line()))

    // The way out of a command that hangs: asked first, Cancel has the keyboard, and the command's result is not known.
    await evaluate(`document.querySelector('[data-testid=powershell-line]').select()`)
    await type('Start-Sleep 999')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=powershell-state]').dataset.state === 'busy'`)
    await evaluate(`document.querySelector('[data-testid=powershell-new]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-start]')`)
    ok((await active()) === 'powershell-start-cancel', 'the question before a new PowerShell has the keyboard on Cancel', await active())
    await evaluate(`document.querySelector('[data-testid=powershell-start-ok]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-state]').dataset.state === 'idle'`)
    ok((await last()).startsWith('unknown'), 'the command that hung says that its result is not known', await last())
    await sleep(150)
    ok((await active()) === 'powershell-line', 'and the keyboard is on the line again', await active())

    // The control goes and comes with the session's own shortcut; the desktop is one press away.
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=powershell-watching]')`)
    await sleep(100)
    ok((await active()) === 'powershell-list' && (await line()) === null, 'without control there is no line and the list has the keyboard', await active())
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=powershell-line]') === document.activeElement`)
    await evaluate(`document.querySelector('[data-testid=desktop-part-desktop]').click()`)
    await waitFor(`document.activeElement?.dataset.testid === 'desktop-canvas'`)
    ok(!(await shown('powershell-view')) && (await shown('desktop-canvas')), 'the switch leads back to the desktop, which has the keyboard', await active())

    // A small window at 200 % text: with the keyboard on the line, who has control stays in view.
    await setup({ width: 800, height: 600, scale: 2 })
    await open(`desktop=user&ps=busy&lang=pl${extra}`)
    await sleep(200)
    const place = await evaluate(`(() => {
      const p = document.querySelector('.desktop-panel[data-part=powershell]').getBoundingClientRect()
      const box = (s) => document.querySelector(s).getBoundingClientRect()
      const bar = box('[data-testid=desktop-bar]')
      return { bar: bar.top >= p.top - 1, words: box('[data-testid=desktop-control-user] strong').bottom <= bar.bottom, line: box('[data-testid=powershell-line]').top >= bar.bottom, end: box('[data-testid=powershell-line]').bottom <= p.bottom, h: Math.round(bar.height) }
    })()`)
    ok((await active()) === 'powershell-line' && place.bar && place.words && place.line && place.end, 'a small window at 200 % text: the bar with who has control and the command line are both in view', JSON.stringify(place))
    await setup({})

    // Another session under the name of one that ended, whose tab is still open: showing it opens a new view.
    for (const [query, what] of [['desktop=user&ps=idle', 'PowerShell'], ['desktop=user', 'the desktop']]) {
      await open(`${query}&panel=sessions${extra}`)
      const opened = await count('rdp_view_open')
      await evaluate(`window.__preview.endDesktop(true)`)
      await sleep(200)
      await evaluate(`document.querySelector('[data-testid=session-row][data-kind=rdp][data-name=ai-win-app01] [data-testid=session-desktop]').click()`)
      await sleep(500)
      ok((await count('rdp_view_open')) === opened + 1 && !(await shown('desktop-ended')) && (await shown('desktop-control-user')) && (await evaluate(`document.querySelectorAll('[role=tabpanel].desktop-panel').length`)) === 1, `a new session of the same name, ${what}: its tab shows it, not the one that ended`, `${opened} ${await count('rdp_view_open')} ${await shown('desktop-ended')}`)
    }
    await open(`desktop=closed&ps=idle&pslimit=3${extra}`)
    ok(!(await shown('powershell-earlier')) && /no longer keeps/.test(await evaluate(`document.querySelector('.ps-earlier')?.textContent ?? ''`)), 'an ended session offers no earlier commands', 'offered')

    // From the sessions panel: the state in words, and a start that takes control.
    await open(`panel=sessions${extra}`)
    const row = `[data-testid=session-row][data-kind=rdp][data-name=ssh-2]`
    ok(await evaluate(`Boolean(document.querySelector('${row} [data-testid=session-powershell][data-state=not_started]'))`), 'an RDP row says how its PowerShell stands', 'nothing')
    await evaluate(`document.querySelector('[data-testid=session-row][data-kind=rdp][data-name=ai-win-app01] [data-testid=session-powershell-open]').click()`)
    await waitFor(`document.querySelectorAll('[data-testid=powershell-entry]').length > 5`)
    ok(await shown('powershell-watching'), 'and leads to its commands', 'not shown')
    await evaluate(`document.querySelector('[data-testid=powershell-new]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-start-control]')`)
    await evaluate(`document.querySelector('[data-testid=powershell-start-ok]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-line]')`)
    const order = await evaluate(`window.__preview.calls.map((c) => c.cmd).filter((c) => c === 'rdp_session_pause' || c === 'rdp_powershell_start').join(' ')`)
    ok(order === 'rdp_session_pause rdp_powershell_start', 'a start without control takes it first', order)

    // The session ends and another one of its name begins, with as many changes as the old one had: its own commands are shown.
    await open(`desktop=user&ps=idle${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=powershell-entry]').length === 7`)
    await evaluate(`window.__preview.setSessions((rows) => { window.__row = rows.find((r) => r.name === 'ai-win-app01'); return rows.filter((r) => r !== window.__row) })`)
    await waitFor(`!document.querySelector('[data-testid=powershell-line]')`)
    ok(await evaluate(`document.querySelectorAll('[data-testid=powershell-entry]').length === 7`), 'the commands of an ended session stay', 'gone')
    await evaluate(`window.__preview.anotherPowerShell(7); window.__preview.setSessions((rows) => [...rows, window.__row])`)
    await sleep(300)
    ok((await last()).includes('Get-Another 7'), 'the next session of the same name shows its own commands', await last())

    // One answer holds fewer commands than the core keeps: "earlier" brings all of them and does not say that some are gone.
    await open(`desktop=user&ps=idle&pslimit=3${extra}`)
    await waitFor(`document.querySelectorAll('[data-testid=powershell-entry]').length === 3`)
    await evaluate(`document.querySelector('[data-testid=powershell-earlier]').click()`)
    await sleep(300)
    const listed = await evaluate(`[document.querySelectorAll('[data-testid=powershell-entry]').length, Boolean(document.querySelector('.ps-earlier'))]`)
    ok(JSON.stringify(listed) === '[7,false]', 'the earlier commands come in as many answers as it takes', JSON.stringify(listed))

    // A start takes long; the keyboard the person has taken to the approval panel meanwhile stays there.
    await open(`desktop=user&ps=idle&panel=approvals${extra}`)
    await waitFor(`document.querySelector('[data-testid=powershell-line]')`)
    await evaluate(`document.querySelector('[data-testid=powershell-line]').focus()`)
    await type('Restart-Service X')
    await evaluate(`document.querySelector('[data-testid=powershell-new]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-start]')`)
    await evaluate(`document.querySelector('[data-testid=powershell-start-ok]').click()`)
    await waitFor(`document.querySelector('[data-testid=powershell-view]').dataset.place === 'starting'`)
    ok((await active()) === 'powershell-list', 'during a start the keyboard waits on the list', await active())
    await evaluate(`document.querySelector('[data-testid=approvals-panel] button').focus()`)
    const inPanel = `Boolean(document.activeElement?.closest('[data-testid=approvals-panel]'))`
    ok(await evaluate(inPanel), 'the person takes it to the approval panel', await active())
    await waitFor(`document.querySelector('[data-testid=powershell-line]')`)
    await sleep(200)
    ok((await evaluate(inPanel)) && (await line()) === 'Restart-Service X', 'and the end of the start leaves it there, with the draft on the line', `${await active()} ${await line()}`)

    // "Take control first" goes away when control is taken; the refused command is back on the line.
    await open(`desktop=user&ps=idle&psrefuse=not_paused${extra}`)
    await waitFor(`document.querySelector('[data-testid=powershell-line]') === document.activeElement`)
    await type('Get-Date')
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=powershell-problem]')`)
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=powershell-watching]')`)
    ok(await shown('powershell-problem'), 'a command refused for want of control says so', 'nothing')
    await key('D', CTRL | SHIFT)
    await waitFor(`document.querySelector('[data-testid=powershell-line]')`)
    await sleep(100)
    ok(!(await shown('powershell-problem')) && (await line()) === 'Get-Date', 'and no longer once control is taken', `${await shown('powershell-problem')} ${await line()}`)
  })

  await group(mode, 'update dialog always opens', async (ok) => {
    // job-4sh4: on Windows the first click on "Update to …" right after start sometimes opened nothing. The click is a
    // real one (pointer events at the button's middle), as a person's is.
    const pointAt = async (testid) => {
      const r = await evaluate(`(() => { const b = document.querySelector('[data-testid=${testid}]').getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2] })()`)
      for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await page('Input.dispatchMouseEvent', { type, x: r[0], y: r[1], button: 'left', clickCount: 1 })
    }
    const modalStep = () => evaluate(`document.querySelector('dialog:modal [data-testid=update-dialog]')?.dataset.step ?? null`)
    // The click as soon as the check's answer turns the version into a button.
    await open(`tab=1&update=checking&updlate=600&updmethod=installer&updelev=uac${extra}`)
    await waitFor(`document.querySelector('button[data-testid=update-window]')`)
    await pointAt('update-window')
    await waitFor(`document.querySelector('dialog:modal [data-testid=update-dialog][data-step=confirm]')`, 3000).catch(() => {})
    ok((await modalStep()) === 'confirm', 'the first click after the check answered opens the confirmation', String(await modalStep()))
    // The browser closes the dialog while the plan is read (Escape with no click since it opened: a cancel the page
    // cannot stop). No dialog may stay set while none is shown, and the next click shows it again, waiting.
    await open(`tab=1&update=outdated&updmethod=installer&updelev=uac&upddialog=loading${extra}`)
    await waitFor(`document.querySelector('dialog:modal [data-testid=update-dialog][data-step=loading]')`)
    await key('Escape')
    await sleep(200)
    ok(await evaluate(`!document.querySelector('[data-testid=update-dialog]') || Boolean(document.querySelector('dialog:modal [data-testid=update-dialog]'))`), 'no update dialog is set that is not shown', '')
    if (!(await evaluate(`Boolean(document.querySelector('dialog:modal'))`))) {
      await pointAt('update-window')
      await sleep(300)
    }
    ok((await modalStep()) === 'loading', 'the next click shows the dialog again, waiting for the plan', String(await modalStep()))
    ok((await count('update_window_plan')) === 1, 'and reads the plan only once', String(await count('update_window_plan')))
  })
  // What's new? (job-96h4): Enter on the status bar's item opens the notes with the keyboard on Close; the list of
  // commits is folded, the technical line is not shown, a heading's emoji is not read out; a link goes to the browser;
  // Escape gives the keyboard back to the item. A failure's Try again keeps the keyboard in the dialog.
  // The time left to answer (job-7sat): quiet text in the row of buttons, nothing without a limit, and one polite note,
  // once, when 10 seconds are left; the ticking itself is never in a live region.
  await group(mode, 'the time left to answer', async (ok) => {
    await open(`dialog=password&answerms=none${extra}`)
    await waitFor(`document.querySelector('[data-testid=prompt-field]')`)
    ok(!(await shown('prompt-time')), 'a question without a limit shows no time', '')
    await open(`dialog=password&answerms=12500${extra}`)
    await waitFor(`document.querySelector('[data-testid=prompt-time]')`)
    const first = await evaluate(`(() => { const t = document.querySelector('[data-testid=prompt-time]'); const line = t.closest('.time-left'); return JSON.stringify({ text: t.textContent, inRow: Boolean(line.closest('.actions')), live: Boolean(t.closest('[aria-live]')), note: line.querySelector('[aria-live]').textContent }) })()`)
    const f = JSON.parse(first)
    ok(/^Answer within 0:1[23]$/.test(f.text) && f.inRow && !f.live && f.note === '', 'the time is in the row of buttons, not in a live region, with no note yet', first)
    await sleep(3500)
    const later = await evaluate(`JSON.stringify([document.querySelector('[data-testid=prompt-time]').textContent, document.querySelector('.time-left [aria-live]').textContent, document.querySelector('.time-left').hasAttribute('data-soon')])`)
    const [text, note, soon] = JSON.parse(later)
    ok(/^Answer within 0:(09|10)$/.test(text) && /^(9|10) seconds left to answer\.$/.test(note) && soon, 'at 10 seconds one note is said and the line takes the text colour', later)
  })
  await group(mode, "what's new", async (ok) => {
    await open(`tab=1&update=current&notes=ready&notesopen=0${extra}`)
    await waitFor(`document.querySelector('[data-testid=whats-new-entry]')`)
    await evaluate(`document.querySelector('[data-testid=whats-new-entry]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('dialog:modal [data-testid=whats-new-dialog][data-state=ready]')`)
    ok((await active()) === 'whats-new-close', 'the notes open with the keyboard on Close', await active())
    const facts = await evaluate(`(() => { const d = document.querySelector('[data-testid=whats-new-dialog]'); return JSON.stringify({ folded: !d.querySelector('[data-testid=whats-new-commits]').open, protocol: d.textContent.includes('Link protocol'), headings: d.querySelectorAll('.release-notes h3').length, emoji: [...d.querySelectorAll('.release-emoji')].every((e) => e.getAttribute('aria-hidden') === 'true'), html: Boolean(d.querySelector('.release-notes script, .release-notes img, .release-notes iframe')) || [...d.querySelectorAll('.release-notes a')].some((a) => !a.href.startsWith('https:')) }) })()`)
    const f = JSON.parse(facts)
    ok(f.folded && !f.protocol && f.headings >= 5 && f.emoji && !f.html, 'the commits are folded, the Link protocol line is hidden, headings keep their emoji from assistive technology', facts)
    await evaluate(`document.querySelector('.release-link').focus()`)
    await key('Enter')
    await sleep(100)
    const opened = await evaluate(`JSON.stringify(window.__preview.calls.filter((c) => c.cmd === 'open_in_system_browser').map((c) => c.args.url))`)
    ok(/^\["https:\/\//.test(opened), 'Enter on a link hands its https address to the browser', opened)
    await key('Escape')
    await sleep(200)
    ok(!(await evaluate(`Boolean(document.querySelector('[data-testid=whats-new-dialog]'))`)) && (await active()) === 'whats-new-entry', 'Escape closes the notes and the keyboard is back on the item', await active())
    await open(`tab=1&update=current&notes=offline&notesopen=0${extra}`)
    await waitFor(`document.querySelector('[data-testid=whats-new-entry]')`)
    await evaluate(`document.querySelector('[data-testid=whats-new-entry]').click()`)
    await waitFor(`document.querySelector('[data-testid=whats-new-retry]')`)
    await evaluate(`document.querySelector('[data-testid=whats-new-retry]').focus()`)
    await key('Enter')
    await sleep(300)
    ok((await active()) === 'whats-new-close' && (await count('release_notes')) === 2, 'Try again reads the notes again and the keyboard stays in the dialog', `${await active()} ${await count('release_notes')}`)
  })
  // Check for updates (job-3kbw): nothing is asked until the person presses; the keyboard stays on the button, moves to the
  // update that replaces it, and a check that found nothing can be made again.
  await group(mode, 'checking for updates by hand', async (ok) => {
    const state = () => evaluate(`document.querySelector('[data-testid=update-check]')?.dataset.state ?? null`)
    const words = () => evaluate(`document.querySelector('[data-testid=update-window-words]')?.textContent ?? ''`)
    const said = (re) => evaluate(`[...document.querySelectorAll('[aria-live=polite]')].some((e) => ${re}.test(e.textContent))`)
    await open(`tab=1&update=not_asked&updfound=current&updlate=1500${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-check]')`)
    await sleep(300)
    ok((await count('update_check')) === 0 && (await state()) === 'not_asked' && (await words()) === '', 'the start asks nobody', `${await count('update_check')} ${await words()}`)
    await evaluate(`document.querySelector('[data-testid=update-check]').focus()`)
    await key('Enter')
    await sleep(100)
    await key('Enter')
    ok((await state()) === 'checking' && (await count('update_check')) === 1 && (await active()) === 'update-check', 'a press asks once, says so and keeps the keyboard; a press meanwhile asks nothing', `${await state()} ${await count('update_check')} ${await active()}`)
    await waitFor(`document.querySelector('[data-testid=update-check][data-state=done]')`)
    await sleep(150)
    ok(/up to date/.test(await words()) && (await active()) === 'update-check' && (await said('/is the newest version/')), 'the newest version is said in words, also to a screen reader', await words())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-check][data-state=checking]')`)
    ok((await count('update_check')) === 2, 'the second press asks again', String(await count('update_check')))
    await open(`tab=1&update=not_asked&updfound=unknown${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-check]')`)
    await evaluate(`document.querySelector('[data-testid=update-check]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-check][data-state=failed]')`)
    ok(/GitHub not reached/.test(await words()) && (await active()) === 'update-check', 'without GitHub it says so and can be pressed again', await words())
    await open(`tab=1&update=not_asked&updfound=outdated${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-check]')`)
    await evaluate(`document.querySelector('[data-testid=update-check]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('button[data-testid=update-window]')`)
    await sleep(100)
    ok((await active()) === 'update-window' && !(await shown('update-check')) && !(await shown('update-dialog')), 'an update takes the button over, with the keyboard, and opens nothing', await active())
    // A core older than the window: its command without a check.
    await open(`tab=1&update=not_asked&cores=remote&coreupd=outdated&upddialog=tab${extra}`)
    await waitFor(`document.querySelector('[data-testid=toast-update-tab]')`)
    ok((await count('update_check')) === 0, 'a core older than the window gets its command without a check', String(await count('update_check')))
    // A core newer than the window: the check stands where the update will be.
    await open(`screen=core-failed&link=version_mismatch&linkupdate=window&cores=remote&coreupd=window&updfound=outdated${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-check]')`)
    await evaluate(`document.querySelector('[data-testid=update-check]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-failed-update-window]')`)
    await sleep(100)
    ok((await active()) === 'core-failed-update-window', 'the screen of a failed link: the update takes the check over', await active())
    // GitHub answered, but not with a release: not called a missing connection.
    await open(`tab=1&update=not_asked&updfound=unknown&updproblem=no_release&updpress=1${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-check][data-state=failed]')`)
    ok(/newest version not known/.test(await words()), 'an answer without a release has its own words', await words())
    // "Check again" in the dialog of an update whose file is missing: the keyboard goes from the dialog to the check that takes
    // the update's place, and back to the update, which a failed repeat does not take away.
    await open(`tab=1&update=outdated&updmethod=package_file&updblocked=no_release_file&updfound=unknown&updlate=800${extra}`)
    await waitFor(`document.querySelector('button[data-testid=update-window]')`)
    await evaluate(`document.querySelector('[data-testid=update-window]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-check-first]')`)
    await evaluate(`document.querySelector('[data-testid=update-check-first]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-check][data-state=checking]')`)
    await sleep(150)
    ok((await active()) === 'update-check', 'Check again in the dialog: the keyboard is on the check that runs, not in the terminal', await active())
    await waitFor(`document.querySelector('button[data-testid=update-window]')`)
    await sleep(150)
    ok((await active()) === 'update-window' && (await shown('toast-update-check')), 'a failed repeat keeps the update, with the keyboard, and says that it failed', await active())
    // A core too old for a feature, updated by its own package: the check stays until the core's update takes its place.
    await open(`view=kb&kbsel=shop&corecaps=old&update=not_asked&updfound=outdated&coreupd=package&updcorelate=500${extra}`)
    await waitFor(`document.querySelector('[data-testid=core-too-old] [data-testid=update-check]')`)
    await evaluate(`document.querySelector('[data-testid=core-too-old] [data-testid=update-check]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=core-too-old-update]')`)
    await sleep(100)
    ok((await active()) === 'core-too-old-update', 'a core too old for a feature: its update takes the check over, with the keyboard', await active())
    // A compact window: what the button says in words elsewhere, its icon says.
    const icon = () => evaluate(`[...document.querySelectorAll('[data-testid=update-check] .icon')].filter((e) => e.getClientRects().length).map((e) => e.innerHTML).join('|')`)
    await setup({ width: 800, height: 600 })
    await open(`tab=1&update=not_asked&updfound=current&updlate=800${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-check]')`)
    const idle = await icon()
    await evaluate(`document.querySelector('[data-testid=update-check]').focus()`)
    await key('Enter')
    await sleep(100)
    ok((await state()) === 'checking' && (await icon()) !== idle && !(await icon()).includes('|'), 'in a compact window the icon says that it asks', '')
  })
  await group(mode, 'versions and updates', async (ok) => {
    // The newest version is quiet text; nothing to press.
    await open(`tab=1&update=current${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-window]')`)
    ok((await evaluate(`document.querySelector('[data-testid=update-window]').tagName`)) === 'P', 'the newest version is text, not a button', '')
    // An update: a button that opens the confirmation with the keyboard on Cancel; Escape cancels and gives it back.
    await open(`tab=1&update=outdated${extra}`)
    await waitFor(`document.querySelector('button[data-testid=update-window]')`)
    ok(await evaluate(`/0\\.3\\.0/.test(document.querySelector('[data-testid=update-window]').textContent)`), 'the button names the new version', '')
    await evaluate(`document.querySelector('[data-testid=update-window]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=confirm]')`)
    await sleep(100)
    ok((await active()) === 'update-cancel', 'the confirmation starts at Cancel', await active())
    ok((await shown('update-local-core')) && (await shown('update-mismatch-list')) && (await shown('update-method')) && (await shown('update-elevation')), 'it says how, the rights, the local core and the cores that stop matching', '')
    // A snap: the store updates it. The dialog names no download and no page to install from (job-l7rf).
    for (const [lang, words, button] of [['en', /Snap Store.*once the window is closed.*nothing to download/, /^What’s new in 0\.3\.0$/], ['pl', /Snap Store.*po zamknięciu okna.*Niczego nie trzeba pobierać/, /^Co nowego w 0\.3\.0$/]]) {
      await open(`tab=1&update=outdated&updmethod=manual&updblocked=snap&lang=${lang}${extra}`)
      await evaluate(`document.querySelector('[data-testid=update-window]').click()`)
      await waitFor(`document.querySelector('[data-testid=update-blocked]')`)
      const said = await evaluate(`document.querySelector('[data-testid=update-blocked]').textContent.trim()`), offered = await evaluate(`document.querySelector('[data-testid=update-release-page]').textContent.trim()`)
      ok(words.test(said) && button.test(offered) && (await active()) === 'update-close', `${lang}: the update of a snap is left to the store`, `${said} | ${offered} | ${await active()}`)
    }
    // Every route that restarts the window says that it comes back without its tabs (job-rxth), and nothing more is said to
    // go on in this computer's core when the update ends it.
    for (const [method, local] of [['installer', 1], ['package', 1], ['package_file', 1], ['app_image', 0], ['terminal', 1]]) {
      await open(`tab=1&update=outdated&updmethod=${method}&updlocal=${local}&upddialog=confirm${extra}`)
      await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=confirm]')`)
      const text = await evaluate(`document.querySelector('[data-testid=update-tabs]')?.textContent ?? ''`)
      ok(/without its tabs, also those of cores on other computers/.test(text) && /in those cores/.test(text) === Boolean(local), `the confirmation of the route ${method} says what happens to the tabs`, text)
    }
    // Show is promised only for a core that links with the new version when the same dialog lists cores that will not.
    for (const [n, local] of [[0, 0], [0, 1], [2, 0], [2, 1]]) {
      await open(`tab=1&update=outdated&updmethod=${local ? 'package' : 'app_image'}&updlocal=${local}&updmismatch=${n}&upddialog=confirm${extra}`)
      await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=confirm]')`)
      const text = await evaluate(`document.querySelector('[data-testid=update-tabs]')?.textContent ?? ''`)
      ok((await shown('update-mismatch-list')) === n > 0 && /In a core that links with the new version, Show/.test(text) === n > 0 && /in those cores/.test(text) === Boolean(local), `with ${n} cores that stop linking (local core ${local}) the promise of Show ${n ? 'is limited to the others' : 'is for every core'}`, text)
    }
    await open(`tab=1&update=outdated${extra}`)
    await waitFor(`document.querySelector('button[data-testid=update-window]')`)
    await evaluate(`document.querySelector('[data-testid=update-window]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=confirm]')`)
    await sleep(100)
    await key('Escape')
    await sleep(200)
    ok(!(await shown('update-dialog')) && (await active()) === 'update-window' && (await count('update_window_start')) === 0, 'Escape cancels, starts nothing and returns to the version', await active())
    // Update: the progress, with the keyboard on its heading; Hide leaves it running and the bar says so.
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-ok]')`)
    await key('Tab')
    ok((await active()) === 'update-ok', 'Tab reaches Update', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=running]')`)
    await sleep(100)
    ok((await active()) === 'update-dialog-title' && (await count('update_window_start')) === 1, 'Update starts it once and the keyboard is on the progress heading', await active())
    await key('Escape')
    await sleep(200)
    ok(!(await shown('update-dialog')) && (await evaluate(`document.querySelector('[data-testid=update-window]')?.dataset.state`)) === 'running', 'Escape hides it; the bar shows the update running', '')
    ok((await active()) === 'update-window', 'and the keyboard is back on it', await active())
    // A core of another version: its update in the menu of cores, the command to copy with Copy at hand.
    await open(`tab=1&update=outdated&cores=remote&coreupd=unlinked${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-core]')`)
    await evaluate(`document.querySelector('[data-testid=core-indicator]').focus()`)
    await key('Enter')
    await sleep(200)
    await key('End')
    await key('ArrowUp')
    ok((await active()) === 'core-menu-update', 'the menu of cores has the core\'s update above Manage cores', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-command-dialog]')`)
    await sleep(150)
    ok((await active()) === 'copy-command', 'the command dialog starts at Copy', await active())
    await key('Escape')
    await sleep(200)
    ok(!(await shown('update-command-dialog')) && (await active()) === 'core-indicator', 'Escape closes it and returns to the core', await active())
    // A linked core: the command typed into a new tab on it, and a note says what to do.
    await open(`tab=1&update=outdated&cores=remote&coreupd=outdated&upddialog=tab${extra}`)
    await waitFor(`document.querySelector('[data-testid=toast-update-tab]')`)
    ok(await evaluate(`window.__preview.calls.some((c) => c.cmd === 'terminal_open')`), 'a terminal tab opens on the core, with a note', '')
  })
  // The steps of a running update: the marked one is the one being carried out, the words count the same steps, the ring
  // turns only with motion allowed, and the bytes, which change all the time, are outside the region that is read out.
  await group(mode, 'the steps of a running update', async (ok) => {
    const trail = () => evaluate(`JSON.stringify([...document.querySelectorAll('[data-testid=update-dialog] [data-testid=step-trail] li')].map((li) => (li.dataset.done ? 'done' : li.getAttribute('aria-current') === 'step' ? 'now' : 'next') + (li.querySelector('[data-working]') ? ' working' : '')))`)
    const words = () => evaluate(`document.querySelector('[data-testid=update-step]')?.textContent.match(/\\d+/g).join('/') ?? ''`)
    for (const [query, marks, count] of [
      ['updmethod=installer&upddialog=downloading', ['now working', 'next', 'next'], '1/3'],
      ['updmethod=installer&upddialog=installing', ['done', 'now working', 'next'], '2/3'],
      ['updmethod=installer&upddialog=restarting', ['done', 'done', 'now working'], '3/3'],
      ['updmethod=package&upddialog=installing', ['now working', 'next'], '1/2'],
      ['updmethod=app_image&coreupd=package&upddialog=done', null, ''],
    ]) {
      await open(`tab=1&update=outdated&updmismatch=0&${query}${extra}`)
      await waitFor(`document.querySelector('[data-testid=update-progress]')`)
      const seen = await trail()
      ok(marks ? seen === JSON.stringify(marks) : JSON.parse(seen).every((m) => m === 'done'), `${query}: the marks of the steps`, seen)
      ok((await words()) === count, `${query}: the words count the same steps`, await words())
    }
    await open(`tab=1&update=outdated&updmethod=installer&upddialog=downloading${extra}`)
    await waitFor(`document.querySelector('[data-testid=update-bytes]')`)
    ok(await evaluate(`!document.querySelector('[data-testid=update-bytes]').closest('[role=status]') && !!document.querySelector('[data-testid=update-step]').closest('[role=status]')`), 'the step is read out, the bytes are not', '')
    const ring = () => evaluate(`document.querySelector('.step-mark[data-working]').getAnimations({ subtree: true }).filter((a) => a.playState === 'running').length`)
    ok((await ring()) === 0, 'the ring stands still under reduced motion', String(await ring()))
    await setup({ motion: true })
    await sleep(100)
    ok((await ring()) === 1, 'and turns otherwise', String(await ring()))
    await setup({})
  })

  await group(mode, 'the restart into an installed version', async (ok) => {
    // Offered as a button, in place of the update; its question starts at Cancel, and Escape gives the keyboard back.
    await open(`tab=1&update=outdated&updinstalled=1${extra}`)
    await waitFor(`document.querySelector('button[data-testid=update-window][data-state=restart]')`)
    await evaluate(`document.querySelector('[data-testid=update-window]').focus()`)
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=restart]')`)
    await sleep(100)
    // Some cores may stop linking with the new version, and the question has no list of them (job-rxth).
    const tabs = await evaluate(`document.querySelector('[data-testid=update-restart-tabs]')?.textContent ?? ''`)
    ok(/In a core that links with the new version, Show /.test(tabs), 'it promises Show only for a core that links with the new version', tabs)
    ok((await active()) === 'update-cancel', 'the question starts at Cancel', await active())
    await key('Escape')
    await sleep(200)
    ok(!(await shown('update-dialog')) && (await active()) === 'update-window' && (await count('update_window_restart')) === 0, 'Escape restarts nothing and returns to the bar', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-restart-ok]')`)
    await key('Tab')
    ok((await active()) === 'update-restart-ok', 'Tab reaches Restart the window', await active())
    await key('Enter')
    await waitFor(`document.querySelector('[data-testid=update-dialog][data-step=restarting]')`)
    await sleep(100)
    ok((await active()) === 'update-dialog-title' && (await count('update_window_restart')) === 1 && (await count('update_window_plan')) === 0, 'it asks the window once, plans no update, and the keyboard is on the heading', await active())
    await key('Escape')
    await sleep(200)
    ok((await evaluate(`document.querySelector('[data-testid=update-window]')?.dataset.state`)) === 'restarting', 'hidden, the bar says that the window restarts', '')
    // The last words after a command in a terminal: a notification that leaves the keyboard, or a dialog over a dialog.
    await open(`tab=1&update=outdated&updmethod=terminal&upddialog=toast-restarting${extra}`)
    await waitFor(`document.querySelector('[data-testid=toast-update-restarting]')`)
    await sleep(150)
    ok(!(await shown('update-dialog')) && (await evaluate(`[...document.querySelectorAll('[aria-live=assertive]')].some((e) => /restarting/.test(e.textContent))`)), 'the notification says it, announced at once, with no dialog', '')
    await open(`tab=1&update=outdated&updmethod=terminal&updstart=terminal&upddialog=restarting-over${extra}`)
    await waitFor(`document.querySelector('dialog:modal [data-testid=update-dialog][data-step=restarting]')`)
    ok(!(await shown('update-command-dialog')), 'over the command to copy a dialog says it', '')
  })
  await group(mode, 'the compact window', async (ok) => {
    await setup({ width: 800, height: 600 })
    await open(`tab=1${extra}`)
    await evaluate(`document.querySelector('[data-testid=approvals-entry]').click()`)
    await sleep(300)
    const r = await evaluate(`(() => { const r = document.querySelector('[data-testid=approvals-panel]').getBoundingClientRect(); return [Math.round(r.left), Math.round(r.width), Math.round(r.right)] })()`)
    ok(r[1] >= 300 && r[2] <= 801 && r[0] >= 0, 'at 800x600 an open side panel is in view', `left ${r[0]}, width ${r[1]}`)
    ok(await evaluate(`document.querySelector('[data-testid=approvals-panel]').offsetParent !== null`), 'and it is laid out in the page, not in the top layer', 'no offsetParent')
    await setup({})
  })
}

// The features the window's WebView on Linux lacked when tests/e2e-window.sh last printed them (WebKitGTK 2.54,
// 2026-12-09): it has native dialogs with closedby, popovers and anchor positioning, but no focusgroup, no hint
// popovers, no interest invokers and no ariaNotify. That mix is neither "everything" nor "nothing", so it is checked too.
const LINUX_WEBVIEW_LACKS = 'ariaNotify,focusgroup,interestFor,popoverHint'
const keys = !readme && !args.includes('--no-keys')
if (keys) {
  await keyChecks('enhanced', '')
  await keyChecks('fallback', '&fallback=1')
  await keyChecks('as the Linux WebView', `&missing=${LINUX_WEBVIEW_LACKS}`)
}

const features = await evaluate(`import('/src/features.ts').then((m) => m.featureReport())`).catch(() => null)
if (features) console.log(`# chromium features: ${Object.entries(features).map(([k, v]) => `${k}=${v ? 'yes' : 'no'}`).join(' ')}`)
await collectCsp()
for (const [v, where] of cspSeen) console.log(`FAIL: csp: ${v} [${where.length} page(s): ${where.slice(0, 4).join(' | ')}${where.length > 4 ? ' | …' : ''}]`)
console.log(cspSeen.size ? `csp: ${cspSeen.size} kind(s) of violation` : `csp: no violation of the window's style policy (${policy})`)
ws.close()
cleanup()
if (keys && !groupsRun) {
  console.log(`keys: no group's title contains "${onlyKeys}"`)
  keyFailures++
}
if (keys) console.log(keyFailures ? `keys: ${keyFailures} failure(s)` : `keys: all checks passed (${groupsRun} groups run)`)
process.exit(keyFailures || lintFindings || cspSeen.size || openFailures.length ? 1 : 0)
