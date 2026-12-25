// The window self-test's RDP case (work package 2.3, the page), kept apart from selftest.ts, which only dispatches to
// it. Started with the stored login, against the local xrdp container of tests/xrdp (tests/e2e-window.sh passes it in
// PARTNERIT_SELFTEST_RDP_TARGET/PORT/PASSWORD as `tester@127.0.0.1`, its port and the image's visibly fake password),
// free (no agent): through the test-only direct call an agent connects; the page answers the certificate question
// (Refuse has the keyboard, Trust is clicked) and the password question (the account shown, the password typed into
// the field and in nothing the page keeps); the sessions panel shows the RDP row; "Show" opens the desktop in a
// tab, which draws and acknowledges the stream while the agents have control, and sends nothing the user types then
// (Rust refuses it too); "Take control" gives the user the control (bar, tab mark, row), F7, F8 and F9 typed into the
// desktop and a middle click are sent (the script reads the container's input log for them, and for the absence of
// F10, typed before), Ctrl+Shift+D gives control back, and Disconnect, confirmed, ends the session: the desktop says so.
import { approve } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import { api, asApiError } from './api'
import { services } from './services'
import { workspace } from './workspace'
import { pressInRowMenu, pressTool } from './selftest-menu'
import { NOISE, heldStep, hiddenStillStep, hiddenTabSteps } from './selftest-hidden'

interface CallResult {
  text: string
  is_error: boolean
}

/** What selftest.ts lends the case. */
export interface RdpKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  tr: (key: string, named?: Record<string, unknown>) => string
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
}

const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** A key pressed and released on the desktop, as the WebView delivers it. */
function press(target: HTMLElement, code: string, key: string, mods: { ctrlKey?: boolean; shiftKey?: boolean } = {}): void {
  for (const type of ['keydown', 'keyup']) target.dispatchEvent(new KeyboardEvent(type, { code, key, bubbles: true, cancelable: true, ...mods }))
}

export async function rdpCase(k: RdpKit): Promise<void> {
  const { step, waitFor, tr } = k
  const target = await invoke<{ target: string; port: number; password: string }>('selftest_rdp_target')
  const [account, host] = target.target.split('@')
  let name = ''
  let pending: Promise<CallResult> | null = null
  const row = () => document.querySelector<HTMLElement>('[data-testid=session-row][data-kind=rdp]')
  const inRow = (id: string) => row()?.querySelector<HTMLElement>(`[data-testid=${id}]`) ?? null
  const desktop = () => workspace.desktops.find((d) => d.kind === 'rdp' && d.name === name)
  const bar = () => byId('desktop-bar')
  const canvas = () => byId('desktop-canvas') as HTMLCanvasElement | null
  const result: Record<string, unknown> = {}
  k.report.rdp = result

  await step('the workspace opens from the stored login and the RDP layer answers', async () => {
    await k.workspaceOpens()
    await k.waitForAsync('the RDP layer', () => api.rdpPromptsPending().then(() => true, () => false), 20000)
  })

  await step('an agent connects: the certificate question opens with Refuse focused, and Trust is chosen', async () => {
    pending = k.call('tmux_rdp_connect', { host, port: target.port, account })
    const d = await waitFor('the certificate question', () => {
      const p = byId('rdp-prompt')
      return p && p.dataset.kind === 'certificate_unknown' ? p : null
    }, 30000)
    const reject = byId('rdp-prompt-reject')
    await waitFor('Refuse to have the keyboard', () => document.activeElement === reject, 3000)
    const fingerprint = byId('rdp-prompt-fingerprint')?.textContent?.trim() ?? ''
    if (!fingerprint) throw new Error('no fingerprint is shown')
    if (d.querySelectorAll('input').length !== 0) throw new Error('the certificate question has a text field')
    await approve(byId('rdp-prompt-accept'))
    return fingerprint
  })

  await step('the password question shows the account, takes the password and keeps it nowhere', async () => {
    await waitFor('the password question', () => byId('rdp-prompt')?.dataset.kind === 'password', 30000)
    const shown = byId('rdp-prompt-account')?.textContent?.trim()
    if (shown !== account) throw new Error(`the account reads "${shown}"`)
    const field = byId('rdp-prompt-field') as HTMLInputElement | null
    if (!field || field.type !== 'password') throw new Error('there is no hidden password field')
    await waitFor('the password field to have the keyboard', () => document.activeElement === field, 3000)
    if (document.querySelectorAll('[data-testid=rdp-prompt] input:not([type=password])').length) throw new Error('the account is an editable field')
    field.value = target.password
    await approve(byId('rdp-prompt-submit'))
    if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
    await waitFor('the question to close', () => !byId('rdp-prompt'), 10000)
    if (JSON.stringify(services).includes(target.password) || document.documentElement.outerHTML.includes(target.password)) {
      throw new Error('the typed password is in the page')
    }
    return `"${shown}"`
  })

  await step('the sessions panel shows the RDP session with its kind, host, desktop size and holder', async () => {
    pressTool('sessions-entry')
    const r = await waitFor('the RDP row', () => row(), 30000)
    name = r.dataset.name ?? ''
    await waitFor('the holder of the row', () => inRow('session-holder')?.dataset.kind === 'selftest', 10000)
    await waitFor('the desktop size', () => inRow('session-desktop-size')?.textContent?.trim(), 30000)
    const kind = document.getElementById(`session-rdp-${name}-kind`)?.textContent?.trim()
    if (kind !== tr('sessions.kind.rdp')) throw new Error(`the row's kind reads "${kind}"`)
    if (inRow('session-state')?.dataset.state !== 'READY') throw new Error(`the row's state is ${inRow('session-state')?.dataset.state}`)
    result.session = name
    return `${name}: ${inRow('session-host')?.textContent?.trim()}, ${inRow('session-desktop-size')?.textContent?.trim()}`
  })

  await step('Show opens the desktop in a tab: drawn, acknowledged, the agents have control', async () => {
    ;(inRow('session-desktop') as HTMLButtonElement).click()
    const tab = await waitFor('the desktop tab', () => desktop(), 5000)
    await waitFor('rectangles drawn', () => tab.desktop.stats.rects > 0, 30000)
    // Rectangles can arrive while the state still says "starting": wait for the state instead of reading a snapshot.
    await waitFor('the view to be running', () => tab.desktop.state.status === 'running' || tab.desktop.state.status === 'error' || tab.desktop.state.status === 'ended', 15000)
    if (tab.desktop.state.status !== 'running') throw new Error(`the view is ${tab.desktop.state.status}: ${JSON.stringify(tab.desktop.state.error)}`)
    if (bar()?.dataset.control !== 'agent' || !byId('desktop-control-agent')) throw new Error(`the bar says ${bar()?.dataset.control}`)
    const c = canvas()!
    if (c.getAttribute('role') !== 'img' || !c.getAttribute('aria-label')) throw new Error('the desktop is not a labelled image')
    // Not one flat colour: the session's desktop is in the canvas (the X session may still be starting at first).
    const colours = () => {
      const px = c.getContext('2d')!.getImageData(0, 0, c.width, c.height).data
      const seen = new Set<number>()
      for (let i = 0; i < px.length && seen.size < 8; i += 4 * 97) seen.add((px[i] << 16) | (px[i + 1] << 8) | px[i + 2])
      return seen.size
    }
    await waitFor('the desktop to be drawn (more than one colour in the canvas)', () => colours() >= 2, 30000)
    return `${c.width}x${c.height}, ${colours()} colours sampled, ${tab.desktop.stats.rects} messages (${tab.desktop.stats.palette} palette, ${tab.desktop.stats.jpeg} JPEG, ${tab.desktop.stats.copy} copies, ${tab.desktop.stats.refs} cached blocks)`
  })

  await step('keys typed while the agents have control are not sent, and the core drops those sent on the view anyway', async () => {
    const tab = desktop()!
    const before = tab.desktop.stats.sent
    canvas()!.focus()
    press(canvas()!, 'F10', 'F10')
    await sleep(300)
    if (tab.desktop.stats.sent !== before) throw new Error(`${tab.desktop.stats.sent - before} events were sent`)
    // Input travels on the view's stream, which has no answer: the window takes it and the core drops it while the
    // agents have control. The script checks afterwards that F10 never reached the session.
    const taken = await api.rdpViewInput(name, [{ type: 'key', code: 'F10', down: true }, { type: 'key', code: 'F10', down: false }]).then(
      () => 'taken',
      (e) => asApiError(e).data?.kind ?? asApiError(e).code,
    )
    if (taken !== 'taken') throw new Error(`the window refused the direct input: ${taken}`)
    return 'sent on the view'
  })

  await step('the agent\'s connect completes', async () => {
    const r = await pending!
    if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
    return r.text.slice(0, 120)
  })

  await step('Take control: the bar, the tab and the row say that the user has control, and the desktop has the keyboard', async () => {
    ;(byId('desktop-take') as HTMLButtonElement).click()
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user' && byId('desktop-control-user'), 10000)
    const key = desktop()!.key
    if (!byId(`tab-control-${key}`)) throw new Error('the tab has no control mark')
    await waitFor('the row to say paused', () => inRow('session-state')?.dataset.state === 'PAUSED', 10000)
    await waitFor('the desktop to have the keyboard', () => document.activeElement === canvas(), 3000)
    if (canvas()!.getAttribute('role') !== 'application') throw new Error('the desktop is not an application region')
    return `"${byId('desktop-control-user')!.textContent?.trim()}"`
  })

  await step('keys and a click on the desktop are sent to the session', async () => {
    const tab = desktop()!
    const c = canvas()!
    const before = tab.desktop.stats.sent
    for (const n of [7, 8, 9]) press(c, `F${n}`, `F${n}`)
    const r = c.getBoundingClientRect()
    const at = { clientX: r.left + r.width / 2, clientY: r.top + r.height / 2, bubbles: true, cancelable: true, pointerId: 1, isPrimary: true }
    c.dispatchEvent(new PointerEvent('pointermove', at))
    c.dispatchEvent(new PointerEvent('pointerdown', { ...at, button: 1, buttons: 4 }))
    c.dispatchEvent(new PointerEvent('pointerup', { ...at, button: 1, buttons: 0 }))
    await waitFor('the events to be sent', () => tab.desktop.stats.sent >= before + 9, 5000)
    await sleep(300)
    if (tab.desktop.state.problem) throw new Error(`the session refused the input: ${JSON.stringify(tab.desktop.state.problem)}`)
    result.sent = tab.desktop.stats.sent - before
    return `${tab.desktop.stats.sent - before} events`
  })

  await step('Ctrl+Shift+D gives control back to the agents', async () => {
    press(canvas()!, 'KeyD', 'D', { ctrlKey: true, shiftKey: true })
    await waitFor('the bar to say the agents have control', () => bar()?.dataset.control === 'agent', 10000)
    await waitFor('the row to say ready', () => inRow('session-state')?.dataset.state === 'READY', 10000)
    return `"${byId('desktop-control-agent')!.textContent?.trim()}"`
  })

  // job-7328: a desktop tab hidden while the agent changes the desktop shows the desktop as it is when shown again.
  await hiddenTabSteps(k, 'RDP', 'rdp', () => name, desktop, () => (inRow('session-desktop') as HTMLButtonElement).click(), 'tmux_rdp_type', false)
  // 10 s, not 30 s as for VNC and the web, after a key of the agent: the xrdp test container's session ends 30 s after
  // the server last sent something, with the tab shown or not (job-klg8: the liveness probe gets no answer).
  await step('the agent types a space, so the xrdp session does not end while its tab is hidden (job-klg8)', async () => {
    const r = await k.call('tmux_rdp_type', { text: ' ', session: name })
    if (r.is_error) throw new Error(`tmux_rdp_type failed: ${r.text.slice(0, 300)}`)
  })
  await hiddenStillStep(k, 'RDP', 'rdp', desktop, 'long', 10000)

  // The terminal filled with cells of random colours while the tab is hidden: pictures of hundreds of KB held, as a
  // photo or a wallpaper gives (job-7328; the plain terminal's pictures are a few KB and never reach the pacing).
  await heldStep(k, 'RDP', desktop, async () => {
    for (const [tool, args] of [['tmux_rdp_type', { text: NOISE, session: name }], ['tmux_rdp_key', { keys: ['Return'], session: name }]] as const) {
      const r = await k.call(tool, args)
      if (r.is_error) throw new Error(`${tool} failed: ${r.text.slice(0, 300)}`)
    }
    return 'the terminal filled with cells of random colours'
  }, () => (inRow('session-desktop') as HTMLButtonElement).click())

  await step('Disconnect, confirmed, ends the session: the desktop says so and the row leaves', async () => {
    pressInRowMenu(row(), 'session-disconnect')
    await waitFor('the confirmation', () => byId('confirm-disconnect')?.dataset.kind === 'rdp', 5000)
    await approve(byId('confirm-ok'))
    await waitFor('the desktop to say the session ended', () => byId('desktop-ended'), 15000)
    await waitFor('the row to leave', () => !row(), 15000)
    const tab = desktop()!
    result.rects = tab.desktop.stats.rects
    result.reason = tab.desktop.state.reason
    return `"${byId('desktop-ended')!.textContent?.trim()}"`
  })
}
