// The window self-test's display-window case (job-4lj.58), kept apart from selftest.ts, which only dispatches to it.
// Started with the stored login, free (no agent, no container): the self-test's core runs the display session itself
// (its Xvnc, on the computer of the test). Through the test-only direct call an agent opens its display session and
// starts a program in it (`sleep`, which has no window: the program's name is what the window is titled and its
// choice of place remembered by). Then the real separate windows of src-tauri/src/display_windows.rs are checked
// through the window system, which the page cannot see itself (`selftest_display_windows`: the labels, titles and inner
// sizes of the `display-<n>` windows; `selftest_display_window_close`: the person's close button):
//   - shown in a window, the session has a real window `display-<n>` titled with its program and PartnerIT, and no tab;
//   - the window follows the desktop: when the core resizes the display, the window's page fits it to the new width
//     and to the height plus its bar (`display_window_fit` from DisplayWindow.vue);
//   - `display_window_fit` called with a size gives the window exactly that inner size;
//   - `display_move` to a tab destroys the window and opens the session's tab; back to a window opens a new window and
//     closes the tab;
//   - the person closing the window destroys it: the session leaves the places, gets no tab, and goes on in the core.
// Last, the agent's display session is closed.
import { invoke } from '@tauri-apps/api/core'
import { api, type DisplayShown, type DisplayView } from './api'
import { programNames, showDisplay, sizeOf } from './display'
import { displayTab } from './workspace'

interface CallResult {
  text: string
  is_error: boolean
}

/** What selftest.ts lends the case. */
export interface DisplayKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  tr: (key: string, named?: Record<string, unknown>) => string
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
}

/** A separate window as the window system has it (src-tauri/src/selftest_tools.rs). */
interface WindowState {
  label: string
  title: string
  width: number
  height: number
  visible: boolean
}

/** The program started in the display session: it has no window, so the core does not size the display to it. */
const PROGRAM = 'sleep'
/** The size the core sets the display to, and the size `display_window_fit` is asked for (logical pixels). */
const RESIZED = { width: 720, height: 460 }
const FITTED = { width: 640, height: 400 }

const windows = () => invoke<WindowState[]>('selftest_display_windows')
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
/** Sizes of the window system are whole pixels; a scale factor may leave a fraction. */
const same = (a: number, b: number) => Math.abs(a - b) < 1
const sizeText = (w: WindowState | undefined) => (w ? `${w.width}x${w.height}` : 'no window')

export async function displayCase(k: DisplayKit): Promise<void> {
  const { step, call, waitForAsync } = k
  let view: DisplayView | undefined
  let shown: DisplayShown | undefined
  let first = ''
  let bar = 0

  /** The window `label` once `ok` holds for it (the last state seen goes into the error). */
  const windowWhere = async (what: string, label: string, ok: (w: WindowState) => boolean, ms = 20000) => {
    let last: WindowState | undefined
    try {
      return await waitForAsync(what, async () => {
        last = (await windows()).find((w) => w.label === label)
        return last && ok(last) ? last : null
      }, ms)
    } catch {
      throw new Error(`timed out waiting for ${what}; the window is ${last ? `${sizeText(last)} titled "${last.title}"` : 'not there'}`)
    }
  }
  const noWindows = (what: string) =>
    waitForAsync(what, async () => {
      const left = await windows()
      return left.length === 0 ? 'none' : null
    }, 20000).catch(async () => {
      throw new Error(`timed out waiting for ${what}; left: ${(await windows()).map((w) => w.label).join(', ')}`)
    })

  await step('a display session of an agent runs a program in the core', async () => {
    await k.workspaceOpens()
    const opened = await call('tmux_display_open', {})
    if (opened.is_error) throw new Error(`tmux_display_open: ${opened.text}`)
    const run = await call('tmux_display_run', { command: `${PROGRAM} 600` })
    if (run.is_error) throw new Error(`tmux_display_run: ${run.text}`)
    view = await waitForAsync('the session to list its program', async () => (await api.displaySessions()).find((d) => programNames(d).includes(PROGRAM)), 30000)
    k.report.display_session = { name: view.name, desktop: `${view.width}x${view.height}` }
    return `session ${view.name}, desktop ${view.width}x${view.height}`
  })
  if (!view) return
  const name = view.name

  await step('shown in a separate window: a real window display-<n> titled with the program, and no tab', async () => {
    if (await windows().then((w) => w.length)) throw new Error('a display window exists before the session is shown')
    shown = await showDisplay(k.tr, view!, 'window')
    if (shown.place !== 'window' || !/^display-\d+$/.test(shown.window ?? '')) throw new Error(`display_open answered ${JSON.stringify(shown)}`)
    first = shown.window!
    // The window opens with the program's title (display_windows.rs); its page then names the core as well (DisplayWindow.vue).
    const w = await windowWhere('the window to carry its title', first, (w) => w.title.startsWith(`${PROGRAM} – `) && w.title.endsWith(' – PartnerIT'))
    if (!w.visible) throw new Error(`the window ${first} is not visible`)
    const all = await windows()
    if (all.length !== 1) throw new Error(`${all.length} display windows: ${all.map((x) => x.label).join(', ')}`)
    const places = await api.displayPlaces()
    const place = places.find((p) => p.name === name)
    if (place?.place !== 'window' || place.window !== first) throw new Error(`display_places says ${JSON.stringify(place)}`)
    await sleep(500)
    if (displayTab(name, shown.core)) throw new Error('the main window opened a tab for the session as well')
    k.report.display_window_title = w.title
    return `${first} "${w.title}", ${sizeText(w)}`
  })
  if (!shown || !first) return
  const core = shown.core

  await step('the window follows the desktop: resized by the core, it takes the new width and the height plus its bar', async () => {
    const size = await api.displayResize(name, RESIZED.width, RESIZED.height, core)
    if (size.width !== RESIZED.width || size.height !== RESIZED.height) throw new Error(`display_resize answered ${size.width}x${size.height}`)
    const w = await windowWhere(`the window to be ${RESIZED.width} wide and its bar above ${RESIZED.height}`, first, (w) => same(w.width, RESIZED.width) && w.height > RESIZED.height && w.height - RESIZED.height < 200)
    bar = Math.round(w.height - RESIZED.height)
    return `${sizeText(w)}: the desktop ${RESIZED.width}x${RESIZED.height} and a bar of ${bar}`
  })

  await step('display_window_fit gives the window exactly the requested inner size', async () => {
    await api.displayWindowFit(name, FITTED.width, FITTED.height, core)
    const w = await windowWhere(`the window to be ${FITTED.width}x${FITTED.height}`, first, (w) => same(w.width, FITTED.width) && same(w.height, FITTED.height))
    return sizeText(w)
  })

  await step('moving the session to a tab destroys the window and opens the session\'s tab', async () => {
    const moved = await api.displayMove(name, 'tab', undefined, core)
    if (moved.place !== 'tab' || moved.window) throw new Error(`display_move answered ${JSON.stringify(moved)}`)
    await noWindows('the window to be destroyed')
    await k.waitFor('the session\'s tab in the main window', () => displayTab(name, core), 20000)
    const place = (await api.displayPlaces()).find((p) => p.name === name)
    if (place?.place !== 'tab') throw new Error(`display_places says ${JSON.stringify(place)}`)
    return `${first} is gone, the session is in a tab`
  })

  let second = ''
  await step('moved back to a window: a new window display-<n> and no tab', async () => {
    const moved = await api.displayMove(name, 'window', sizeOf(view), core)
    second = moved.window ?? ''
    if (moved.place !== 'window' || !/^display-\d+$/.test(second) || second === first) throw new Error(`display_move answered ${JSON.stringify(moved)} (the first window was ${first})`)
    const w = await windowWhere('the new window to carry its title', second, (w) => w.title.startsWith(`${PROGRAM} – `))
    const all = await windows()
    if (all.length !== 1) throw new Error(`${all.length} display windows: ${all.map((x) => x.label).join(', ')}`)
    await k.waitFor('the tab to close', () => !displayTab(name, core), 20000)
    return `${second} "${w.title}", ${sizeText(w)}`
  })

  await step('the person closing the window destroys it: the session is not shown anywhere and goes on in the core', async () => {
    if (!second) throw new Error('no second window to close')
    await invoke('selftest_display_window_close', { label: second })
    await noWindows('the window to be destroyed')
    await waitForAsync('display_places to forget the session', async () => ((await api.displayPlaces()).some((p) => p.name === name) ? null : 'gone'), 10000)
    await sleep(500)
    if (displayTab(name, core)) throw new Error('the main window opened a tab for the session')
    const still = (await api.displaySessions(core)).find((d) => d.name === name)
    if (!still) throw new Error('the session ended with its window')
    return `${second} is gone; the session ${name} still runs`
  })

  await step('the agent closes its display session', async () => {
    const closed = await call('tmux_display_close', {})
    if (closed.is_error) throw new Error(`tmux_display_close: ${closed.text}`)
    await waitForAsync('the session to end', async () => ((await api.displaySessions(core)).some((d) => d.name === name) ? null : 'ended'), 20000)
    if ((await windows()).length) throw new Error('a display window is left')
  })
}
