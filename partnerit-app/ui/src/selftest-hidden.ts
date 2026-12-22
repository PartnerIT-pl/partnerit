// The window self-test's check of a desktop tab that was hidden while its session changed (job-7328, the owner's report
// of 2026-12-22: an RDP tab lost its picture after another tab was shown and the RDP tab again; the same was reported for
// web panels, job-7vpp). Shared by the RDP, VNC and web cases.
//
// Two ways a picture can be lost. The stream: rectangles dropped or not merged while the hidden view acknowledged
// nothing; the page's canvas then holds an old or partial picture, which `getImageData` shows. The screen: WebKitGTK
// shows a canvas whose element was `display: none` without its picture when nothing was drawn into it between hiding
// and showing (seen with WebKitGTK 2.54 in a nested Xvnc and in a headless sway with the GPU); the canvas still holds the
// picture, so only a capture of the screen shows it. The page therefore tells the script when to capture the window
// (`selftest_signal` "shot-<case>-<moment>-<x>-<y>-<width>-<height>", the canvas's place in the window) and the script
// compares the captures (tests/e2e-window.sh, `hidden_shots_driver` and `check_hidden_shots`).
//
// The steps: a still desktop's tab hidden and shown again (captured before and after); then the agent types into the
// desktop's terminal through its tool while the tab is hidden (the audit log holds the call), the tab is shown again,
// and the picture drawn then must not be blank and must be the one a view opened afresh on the session draws (in the
// canvas and on the screen).
import { invoke } from '@tauri-apps/api/core'
import { api, type AuditFilter } from './api'
import { closeTab, openViewTab, workspace, type DesktopTab } from './workspace'

interface CallResult {
  text: string
  is_error: boolean
}

export interface HiddenKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
}

/**
 * A shell command for the test desktops' terminal (bash): a screen of cells of random colours (256-colour backgrounds).
 * Without the letter q: the VNC case checks that no q typed ever reaches its X session.
 */
export const NOISE = "; for i in {1..6000}; do printf '\\e[48;5;%dm  ' $((RANDOM % 256)); done; printf '\\e[0m\\n'"
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const pixels = (c: HTMLCanvasElement) => c.getContext('2d')!.getImageData(0, 0, c.width, c.height)

/** How many pixels differ clearly (lossy parts of the picture stay within the tolerance); every one for another size. */
export function differ(a: ImageData, b: ImageData): number {
  if (a.width !== b.width || a.height !== b.height) return a.width * a.height
  let n = 0
  for (let i = 0; i < a.data.length; i += 4) {
    if (Math.abs(a.data[i] - b.data[i]) > 48 || Math.abs(a.data[i + 1] - b.data[i + 1]) > 48 || Math.abs(a.data[i + 2] - b.data[i + 2]) > 48) n++
  }
  return n
}

/** Distinct colours among sampled pixels (a blank canvas has one). */
function colours(p: ImageData): number {
  const seen = new Set<number>()
  for (let i = 0; i < p.data.length && seen.size < 8; i += 4 * 97) seen.add((p.data[i] << 16) | (p.data[i + 1] << 8) | p.data[i + 2])
  return seen.size
}

/** The WebView's GL renderer (a software one in a nested X server, the GPU's on a desktop): says which canvas path ran. */
function renderer(): string {
  try {
    const gl = document.createElement('canvas').getContext('webgl')
    if (!gl) return 'no WebGL'
    const ext = gl.getExtension('WEBGL_debug_renderer_info')
    const r = String(ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER))
    gl.getExtension('WEBGL_lose_context')?.loseContext()
    return r
  } catch (e) {
    return `WebGL failed: ${e}`
  }
}

/** Asks the script to capture the window now, with the canvas's place in it, and leaves it the time to do it. */
export async function shot(name: string, canvas: HTMLCanvasElement): Promise<void> {
  const r = canvas.getBoundingClientRect()
  const px = (v: number) => Math.round(v * devicePixelRatio)
  await invoke('selftest_signal', { name: `shot-${name}-${px(r.left)}-${px(r.top)}-${px(r.width)}-${px(r.height)}` })
  await sleep(2500)
}

/** A still desktop's (or page's) tab hidden and shown again: captured before and after for the script. */
export async function hiddenStillStep(k: HiddenKit, what: string, name: string, tab: () => DesktopTab | undefined, moment: string, hideMs: number): Promise<void> {
  await k.step(`job-7328: ${what}: a still picture's tab hidden for ${hideMs / 1000} s and shown again (${moment}; the script compares the screen before and after)`, async () => {
    const t = tab()!
    const canvas = () => document.querySelector<HTMLCanvasElement>(`[data-testid=panel-${t.key}] [data-testid=desktop-canvas]`)!
    await settledView(k, t, 'the picture to be drawn')
    await shot(`${name}-${moment}-before`, canvas())
    const panel = document.querySelector<HTMLElement>(`[data-testid=panel-${t.key}]`)!
    const drawn = t.desktop.stats.rects
    openViewTab('audit')
    await k.waitFor('the tab to be hidden', () => panel.offsetParent === null, 5000)
    await sleep(hideMs)
    document.getElementById(`tabbtn-${t.key}`)!.click()
    await k.waitFor('the tab to be shown', () => workspace.activeKey === t.key && panel.offsetParent !== null, 5000)
    await sleep(500)
    await shot(`${name}-${moment}-still`, canvas())
    return `${t.desktop.stats.rects - drawn} messages drawn meanwhile; renderer ${renderer()}`
  })
}

/** Waits until a view has drawn nothing new for `quiet` ms. */
async function settledView(k: HiddenKit, t: DesktopTab, label: string, quiet = 1500): Promise<void> {
  let last = -1
  let since = performance.now()
  await k.waitFor(label, () => {
    const n = t.desktop.stats.rects
    if (n !== last) {
      last = n
      since = performance.now()
    }
    return performance.now() - since >= quiet
  }, 30000)
}

const auditFilter: AuditFilter = { conversation: null, sessions: [], session_keys: [], servers: [], kinds: [], outcomes: [], text: null, from: null, to: null }

/**
 * The two steps. `tab()` is the session's desktop tab; `show()` opens it from the session's row ("Show"); `tool` is the
 * agent's typing tool (`tmux_rdp_type`, `tmux_vnc_type`).
 */
export async function hiddenTabSteps(k: HiddenKit, what: string, name: string, session: () => string, tab: () => DesktopTab | undefined, show: () => void, tool: string, long = true): Promise<void> {
  const { step, waitFor } = k
  // Repeated, because the owner saw the loss only some of the times; and once for longer.
  for (const m of ['short1', 'short2', 'short3']) await hiddenStillStep(k, what, name, tab, m, 1500)
  if (long) await hiddenStillStep(k, what, name, tab, 'long', 30000)
  const canvasOf = (t: DesktopTab) => document.querySelector<HTMLCanvasElement>(`[data-testid=panel-${t.key}] [data-testid=desktop-canvas]`)
  const settled = (t: DesktopTab, label: string) => settledView(k, t, label)
  let drawnBack: ImageData | null = null

  await step(`job-7328: ${what}: another tab is shown while the agent types into the desktop, then the desktop tab again`, async () => {
    const t = tab()!
    await settled(t, 'the desktop to be drawn')
    const before = pixels(canvasOf(t)!)
    openViewTab('audit')
    const panel = document.querySelector<HTMLElement>(`[data-testid=panel-${t.key}]`)!
    await waitFor('the desktop tab to be hidden', () => panel.offsetParent === null, 5000)
    const head = (await api.auditPage(auditFilter, null, 1, null)).head_seq
    // One character at a time, each a change of the desktop: more updates than the view lets go unacknowledged.
    const r = await k.call(tool, { text: `echo partnerit-hidden-tab-${Date.now() % 100000}-abcdefghijklmnop`, session: session() })
    if (r.is_error) throw new Error(`${tool} failed: ${r.text.slice(0, 300)}`)
    const records = (await api.auditPage(auditFilter, null, 50, head)).records.filter((x) => x.seq > head && JSON.stringify(x).includes(tool))
    if (!records.length) throw new Error(`no audit record of ${tool} after #${head}`)
    await sleep(1000)
    const hidden = t.desktop.stats.rects
    document.getElementById(`tabbtn-${t.key}`)!.click()
    await waitFor('the desktop tab to be shown', () => workspace.activeKey === t.key && panel.offsetParent !== null, 5000)
    await settled(t, 'the desktop to be drawn after coming back')
    drawnBack = pixels(canvasOf(t)!)
    await shot(`${name}-back`, canvasOf(t)!)
    if (colours(drawnBack) < 2) throw new Error('the picture drawn after coming back is blank (one colour)')
    const changed = differ(before, drawnBack)
    if (changed === 0) throw new Error('the picture after coming back is the picture before the typing')
    return `${records[0].kind} #${records[0].seq}; ${t.desktop.stats.rects - hidden} messages drawn after coming back; ${changed} pixels changed by the typing; renderer ${renderer()}`
  })

  await step(`job-7328: ${what}: the picture after coming back is the one a new view of the session draws`, async () => {
    if (!drawnBack) throw new Error('the step before drew nothing')
    await closeTab(tab()!.key)
    await waitFor('the desktop tab to close', () => !tab(), 5000)
    show()
    const fresh = await waitFor('the desktop tab again', () => tab(), 5000)
    await waitFor('frames drawn', () => fresh.desktop.stats.rects > 0, 30000)
    await settled(fresh, 'the new view to be drawn')
    await shot(`${name}-fresh`, canvasOf(fresh)!)
    const off = differ(drawnBack, pixels(canvasOf(fresh)!))
    // The terminal's cursor may blink between the two pictures: a cell of 11 pt text is well under 400 pixels.
    if (off > 400) throw new Error(`${off} pixels of the picture drawn after coming back differ from the session now`)
    return `${off} pixels differ`
  })
}

/**
 * The owner's later report (2026-12-22, a local core): after a tab switch or a new page the first picture took over ten
 * seconds. The step changes the session much while its tab is hidden for `hideMs` (pictures of hundreds of KB wait,
 * unacknowledged, in the link's window), shows the tab and times the key picture asked for at the show, then opens a new
 * view of the session and times its first picture. Acknowledgements held that long can take the link's measured rate
 * down (job-7yv9); measured here they did not delay the key picture.
 */
export async function heldStep(k: HiddenKit, what: string, tab: () => DesktopTab | undefined, change: () => Promise<string>, show: () => void, hideMs = 10000): Promise<void> {
  const limit = 3000
  await k.step(`job-7328: ${what}: after a large change while its tab was hidden ${hideMs / 1000} s, the key picture comes within ${limit / 1000} s of the show, and a new view's first picture too`, async () => {
    const t = tab()!
    await settledView(k, t, 'the picture to be drawn')
    openViewTab('audit')
    const panel = document.querySelector<HTMLElement>(`[data-testid=panel-${t.key}]`)!
    await k.waitFor('the tab to be hidden', () => panel.offsetParent === null, 5000)
    const changed = await change()
    await sleep(hideMs)
    const keys = t.desktop.stats.keys
    const drawn = t.desktop.stats.rects
    const at = performance.now()
    document.getElementById(`tabbtn-${t.key}`)!.click()
    await k.waitFor('the key picture after the show', () => t.desktop.stats.keys > keys, 60000)
    const keyMs = Math.round(performance.now() - at)
    const held = t.desktop.stats.rects - drawn
    await settledView(k, t, 'the picture to be drawn after the show')
    // A new view of the session on the same core.
    await closeTab(t.key)
    await k.waitFor('the tab to close', () => !tab(), 5000)
    const opened = performance.now()
    show()
    const fresh = await k.waitFor('the new tab', () => tab(), 5000)
    await k.waitFor('the new view\'s key picture', () => fresh.desktop.stats.keys > 0, 60000)
    const openMs = Math.round(performance.now() - opened)
    await settledView(k, fresh, 'the new view to be drawn')
    const said = `${changed}; key picture ${keyMs} ms after the show (${held} messages drawn by then); a new view's key picture ${openMs} ms after Show`
    if (keyMs > limit || openMs > limit) throw new Error(said)
    return said
  })
}

