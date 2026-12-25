// The window self-test's VNC case (work package 3.3, the page), kept apart from selftest.ts, which only dispatches to
// it. Started with the stored login, free (no agent), against two local containers that tests/e2e-window.sh starts:
// the TigerVNC image of tests/vnc (a direct connection to a loopback port) and the VNC-over-SSH image of tests/vnc-ssh
// (a connection through an SSH tunnel). The window has no target command of its own for VNC yet, so the script passes
// both through the SSH target of the self-test (`selftest_ssh_target`):
//   PARTNERIT_SELFTEST_SSH_TARGET    `<ssh account>@<host>`: the SSH end of the tunnel (`tester@127.0.0.1`)
//   PARTNERIT_SELFTEST_SSH_PORT      the published VNC port of the direct container
//   PARTNERIT_SELFTEST_SSH_PASSWORD  `<vnc password> <ssh password> <ssh port>`: the images' visibly fake passwords and
//                                    the published SSH port of the tunnel container
// Through the test-only direct call an agent connects directly: the VNC question says the connection is direct and
// unencrypted and that only 8 characters count, the password is typed and kept nowhere; the sessions panel shows the
// VNC row with its warning; "Show" opens the VNC desktop in a tab that draws while the agents have control and
// sends nothing typed then (Rust refuses it too); "Take control" gives the user the control, a click and typed text
// reach the desktop's terminal (the script reads the file the typed command writes), Ctrl+Shift+D gives control back,
// and Disconnect, confirmed, ends the session with its translated end. Then an agent connects through the tunnel: the
// SSH questions of the tunnel are answered, the VNC question names the tunnel's SSH end, the row shows the tunnel
// inside it and no warning, and Disconnect ends the session and its tunnel.
import { approve } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import { api, asApiError } from './api'
import { services } from './services'
import { workspace } from './workspace'
import { pressInRowMenu, pressTool } from './selftest-menu'
import { NOISE, heldStep, hiddenTabSteps } from './selftest-hidden'

interface CallResult {
  text: string
  is_error: boolean
}

/** What selftest.ts lends the case. */
export interface VncKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  tr: (key: string, named?: Record<string, unknown>) => string
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
}

/** The command the user types into the desktop's terminal; the script reads the file it writes. */
export const VNC_TYPED_MARK = 'partnerit-vnc-typed-by-user'
const TYPED = `echo ${VNC_TYPED_MARK} > /tmp/partnerit-vnc/user-typed.txt`

const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** `KeyboardEvent.code` of a character of TYPED on a US layout (VNC sends the character's keysym from `key`). */
function codeOf(c: string): string {
  if (/[a-z]/i.test(c)) return `Key${c.toUpperCase()}`
  if (/[0-9]/.test(c)) return `Digit${c}`
  return { ' ': 'Space', '-': 'Minus', '>': 'Period', '/': 'Slash', '.': 'Period', _: 'Minus' }[c] ?? 'Unidentified'
}

/** A key pressed and released on the desktop, as the WebView delivers it. */
function press(target: HTMLElement, code: string, key: string, mods: { ctrlKey?: boolean; shiftKey?: boolean } = {}): void {
  for (const type of ['keydown', 'keyup']) target.dispatchEvent(new KeyboardEvent(type, { code, key, bubbles: true, cancelable: true, ...mods }))
}

export async function vncCase(k: VncKit): Promise<void> {
  const { step, waitFor, tr } = k
  const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
  const [vncPassword, sshPassword, sshPort] = target.password.split(' ')
  const sshTarget = target.target
  const directPort = target.port
  const secrets = [vncPassword, sshPassword]
  let name = ''
  let pending: Promise<CallResult> | null = null
  const row = (n = name, kind = 'vnc') => document.querySelector<HTMLElement>(`[data-testid=session-row][data-kind=${kind}][data-name="${n}"]`)
  const anyRow = (kind: string) => document.querySelector<HTMLElement>(`[data-testid=session-row][data-kind=${kind}]`)
  const inRow = (id: string) => row()?.querySelector<HTMLElement>(`[data-testid=${id}]`) ?? null
  const desktop = () => workspace.desktops.find((d) => d.kind === 'vnc' && d.name === name)
  const bar = () => byId('desktop-bar')
  const canvas = () => byId('desktop-canvas') as HTMLCanvasElement | null
  const result: Record<string, unknown> = {}
  k.report.vnc = result
  const leaked = () => secrets.some((s) => s && (JSON.stringify(services).includes(s) || document.documentElement.outerHTML.includes(s)))

  /** Types the password into the VNC question and sends it; the field must be cleared at once. */
  async function answerVnc(): Promise<void> {
    const field = byId('vnc-prompt-field') as HTMLInputElement | null
    if (!field || field.type !== 'password') throw new Error('there is no hidden password field')
    await waitFor('the password field to have the keyboard', () => document.activeElement === field, 3000)
    if (document.querySelectorAll('[data-testid=vnc-prompt] input').length !== 1) throw new Error('the question has more than one field')
    field.value = vncPassword
    await approve(byId('vnc-prompt-submit'))
    if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
    await waitFor('the question to close', () => !byId('vnc-prompt'), 10000)
    if (leaked()) throw new Error('a typed password is in the page')
  }

  await step('the workspace opens from the stored login and the VNC layer answers', async () => {
    await k.workspaceOpens()
    await k.waitForAsync('the VNC layer', () => api.vncPromptsPending().then(() => true, () => false), 20000)
  })

  await step('an agent connects directly: the question says it is unencrypted and that 8 characters count', async () => {
    pending = k.call('tmux_vnc_connect', { host: '127.0.0.1', port: directPort })
    const d = await waitFor('the VNC question', () => byId('vnc-prompt'), 30000)
    if (d.dataset.kind !== 'password' || d.dataset.via !== 'direct') throw new Error(`the question is ${d.dataset.kind}, ${d.dataset.via}`)
    if (!byId('vnc-prompt-direct')) throw new Error('no warning about the unencrypted connection')
    const limit = byId('vnc-prompt-limit')?.textContent?.trim() ?? ''
    if (limit !== tr('vnc.prompt.limit')) throw new Error(`the 8-character rule reads "${limit}"`)
    if (byId('vnc-prompt-target')?.textContent?.trim() !== `127.0.0.1:${directPort}`) throw new Error(`the server reads ${byId('vnc-prompt-target')?.textContent}`)
    await answerVnc()
    return `"${byId('vnc-prompt-title')?.textContent ?? tr('vnc.prompt.kind.password')}"`
  })

  await step('the agent\'s direct connect completes', async () => {
    const r = await pending!
    if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
    return r.text.slice(0, 120)
  })

  await step('the sessions panel shows the VNC session with its warning, security, desktop size and holder', async () => {
    pressTool('sessions-entry')
    const r = await waitFor('the VNC row', () => anyRow('vnc'), 30000)
    name = r.dataset.name ?? ''
    await waitFor('the holder of the row', () => inRow('session-holder')?.dataset.kind === 'selftest', 10000)
    await waitFor('the desktop size', () => inRow('session-desktop-size')?.textContent?.trim(), 30000)
    const kind = document.getElementById(`session-vnc-${name}-kind`)?.textContent?.trim()
    if (kind !== tr('sessions.kind.vnc')) throw new Error(`the row's kind reads "${kind}"`)
    const warnings = [...r.querySelectorAll<HTMLElement>('[data-testid=session-warning]')].map((w) => w.dataset.warning)
    if (warnings.join(',') !== 'unencrypted') throw new Error(`the row's warnings are [${warnings}]`)
    if (inRow('session-security')?.dataset.security !== 'VNC authentication') throw new Error(`the security is ${inRow('session-security')?.dataset.security}`)
    if (inRow('session-state')?.dataset.state !== 'READY') throw new Error(`the row's state is ${inRow('session-state')?.dataset.state}`)
    result.session = name
    return `${name}: ${inRow('session-host')?.textContent?.trim()}, ${inRow('session-desktop-size')?.textContent?.trim()}`
  })

  await step('Show opens the VNC desktop in a tab: drawn, acknowledged, the agents have control', async () => {
    ;(inRow('session-desktop') as HTMLButtonElement).click()
    const tab = await waitFor('the desktop tab', () => desktop(), 5000)
    await waitFor('rectangles drawn', () => tab.desktop.stats.rects > 0 && tab.desktop.state.status !== 'starting', 30000)
    if (tab.desktop.state.status !== 'running') throw new Error(`the view is ${tab.desktop.state.status}: ${JSON.stringify(tab.desktop.state.error)}`)
    if (bar()?.dataset.control !== 'agent') throw new Error(`the bar says ${bar()?.dataset.control}`)
    const c = canvas()!
    if (c.getAttribute('role') !== 'img' || !c.getAttribute('aria-label')) throw new Error('the desktop is not a labelled image')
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
    press(canvas()!, 'KeyQ', 'q')
    await sleep(300)
    if (tab.desktop.stats.sent !== before) throw new Error(`${tab.desktop.stats.sent - before} events were sent`)
    // Input travels on the view's stream, which has no answer: the window takes it and the core drops it while the
    // agents have control. The script checks afterwards that the q never reached the session.
    const taken = await api.vncViewInput(name, [{ type: 'key', code: 'KeyQ', key: 'q', down: true }, { type: 'key', code: 'KeyQ', key: 'q', down: false }]).then(
      () => 'taken',
      (e) => asApiError(e).data?.kind ?? asApiError(e).code,
    )
    if (taken !== 'taken') throw new Error(`the window refused the direct input: ${taken}`)
    return 'sent on the view'
  })

  await step('Take control: the bar, the tab and the row say that the user has control, and the desktop has the keyboard', async () => {
    ;(byId('desktop-take') as HTMLButtonElement).click()
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user' && byId('desktop-control-user'), 10000)
    if (!byId(`tab-control-${desktop()!.key}`)) throw new Error('the tab has no control mark')
    await waitFor('the row to say paused', () => inRow('session-state')?.dataset.state === 'PAUSED', 10000)
    await waitFor('the desktop to have the keyboard', () => document.activeElement === canvas(), 3000)
    if (canvas()!.getAttribute('role') !== 'application') throw new Error('the desktop is not an application region')
    return `"${byId('desktop-control-user')!.textContent?.trim()}"`
  })

  await step('a click and the keys of a command typed on the desktop are sent to the session', async () => {
    const tab = desktop()!
    const c = canvas()!
    const before = tab.desktop.stats.sent
    // Into the terminal of the test desktop (top left, 100 columns by 30 rows), then the command and Enter, twice
    // (a first key may arrive before the terminal has the focus; writing the file twice changes nothing).
    const r = c.getBoundingClientRect()
    const at = { clientX: r.left + r.width * 0.2, clientY: r.top + r.height * 0.2, bubbles: true, cancelable: true, pointerId: 1, isPrimary: true }
    for (let round = 0; round < 2; round++) {
      c.dispatchEvent(new PointerEvent('pointermove', at))
      c.dispatchEvent(new PointerEvent('pointerdown', { ...at, button: 0, buttons: 1 }))
      c.dispatchEvent(new PointerEvent('pointerup', { ...at, button: 0, buttons: 0 }))
      await sleep(300)
      tab.desktop.combo('ctrl+u')
      for (const ch of TYPED) press(c, codeOf(ch), ch, { shiftKey: ch === '>' || ch === '_' })
      press(c, 'Enter', 'Enter')
      await sleep(1500)
    }
    if (tab.desktop.state.problem) throw new Error(`the session refused the input: ${JSON.stringify(tab.desktop.state.problem)}`)
    result.sent = tab.desktop.stats.sent - before
    if (tab.desktop.stats.sent - before < TYPED.length * 2) throw new Error(`only ${tab.desktop.stats.sent - before} events were sent`)
    return `${tab.desktop.stats.sent - before} events`
  })

  await step('Ctrl+Shift+D gives control back to the agents', async () => {
    press(canvas()!, 'KeyD', 'D', { ctrlKey: true, shiftKey: true })
    await waitFor('the bar to say the agents have control', () => bar()?.dataset.control === 'agent', 10000)
    await waitFor('the row to say ready', () => inRow('session-state')?.dataset.state === 'READY', 10000)
    return `"${byId('desktop-control-agent')!.textContent?.trim()}"`
  })

  // job-7328: a desktop tab hidden while the agent changes the desktop shows the desktop as it is when shown again.
  await hiddenTabSteps(k, 'VNC', 'vnc', () => name, desktop, () => (inRow('session-desktop') as HTMLButtonElement).click(), 'tmux_vnc_type')

  // The terminal filled with cells of random colours while the tab is hidden: pictures of hundreds of KB held, as a
  // photo or a wallpaper gives (job-7328; the plain terminal's pictures are a few KB and never reach the pacing).
  await heldStep(k, 'VNC', desktop, async () => {
    for (const [tool, args] of [['tmux_vnc_type', { text: NOISE, session: name }], ['tmux_vnc_key', { keys: ['Return'], session: name }]] as const) {
      const r = await k.call(tool, args)
      if (r.is_error) throw new Error(`${tool} failed: ${r.text.slice(0, 300)}`)
    }
    return 'the terminal filled with cells of random colours'
  }, () => (inRow('session-desktop') as HTMLButtonElement).click())

  await step('Disconnect, confirmed, ends the session: the desktop says why in words and the row leaves', async () => {
    pressInRowMenu(row(), 'session-disconnect')
    await waitFor('the confirmation', () => byId('confirm-disconnect')?.dataset.kind === 'vnc', 5000)
    await approve(byId('confirm-ok'))
    await waitFor('the desktop to say the session ended', () => byId('desktop-ended'), 15000)
    await waitFor('the row to leave', () => !row(), 15000)
    const tab = desktop()!
    const end = byId('desktop-end')?.textContent?.trim() ?? ''
    if (tab.desktop.state.code !== 'client_disconnected') throw new Error(`the end's code is ${tab.desktop.state.code}`)
    if (end !== tr('desktop.end.client_disconnected')) throw new Error(`the end reads "${end}"`)
    result.rects = tab.desktop.stats.rects
    result.code = tab.desktop.state.code
    return `"${end}" (${tab.desktop.state.reason})`
  })

  await step('an agent connects through an SSH tunnel: the tunnel\'s questions, then the VNC question names its SSH end', async () => {
    const via = `${sshTarget}:${sshPort}`
    pending = k.call('tmux_vnc_connect', { display: 1, via: { target: sshTarget, port: Number(sshPort) } })
    const answered: string[] = []
    const end = performance.now() + 45000
    while (!byId('vnc-prompt')) {
      if (performance.now() > end) throw new Error(`no VNC question; answered: ${answered.join(', ')}`)
      const d = byId('prompt-dialog')
      if (d?.dataset.kind === 'host_key_unknown') {
        await approve(byId('prompt-accept'))
        answered.push('host key')
        await waitFor('the host key window to close', () => byId('prompt-dialog') !== d || !byId('prompt-dialog'))
      } else if (d?.dataset.kind === 'password') {
        const field = byId('prompt-field') as HTMLInputElement
        field.value = sshPassword
        await approve(byId('prompt-submit'))
        answered.push('SSH password')
        await waitFor('the password window to close', () => byId('prompt-dialog') !== d || !byId('prompt-dialog'))
      }
      await sleep(100)
    }
    const d = byId('vnc-prompt')!
    if (d.dataset.via !== 'tunnel' || byId('vnc-prompt-direct')) throw new Error(`the question is ${d.dataset.via}, with the direct warning: ${Boolean(byId('vnc-prompt-direct'))}`)
    const shown = byId('vnc-prompt-via')?.textContent?.trim()
    if (shown !== via) throw new Error(`the tunnel reads "${shown}", expected "${via}"`)
    await answerVnc()
    const r = await pending
    if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
    return `answered: ${answered.join(', ')}; via ${shown}`
  })

  await step('the tunnelled session\'s row shows its tunnel inside it and no warning', async () => {
    const r = await waitFor('a tunnelled VNC row', () => [...document.querySelectorAll<HTMLElement>('[data-testid=session-row][data-kind=vnc]')].find((x) => x.querySelector('[data-testid=session-tunnel]')), 30000)
    name = r.dataset.name ?? ''
    if (r.querySelector('[data-testid=session-warning]')) throw new Error('the tunnelled row carries a warning')
    if (!r.querySelector('[data-testid=session-protection]')) throw new Error('the row does not say it is protected')
    if (row(name, 'tunnel')) throw new Error('the tunnel is also a row of its own')
    const ends = r.querySelector('[data-testid=session-tunnel-ends]')?.textContent?.trim()
    result.tunnel = ends
    return `${name}: ${ends}`
  })

  await step('Disconnect, confirmed, ends the tunnelled session and its tunnel', async () => {
    pressInRowMenu(row(), 'session-disconnect')
    await waitFor('the confirmation', () => byId('confirm-disconnect')?.dataset.kind === 'vnc', 5000)
    const text = document.getElementById('disconnect-text')?.textContent?.trim()
    if (text !== tr('vnc.confirm.textTunnel')) throw new Error(`the confirmation reads "${text}"`)
    await approve(byId('confirm-ok'))
    await waitFor('the session and its tunnel to leave', () => !document.querySelector(`[data-testid=session-row][data-name="${name}"]`), 15000)
    await waitFor('the tunnel to leave the data', () => !services.sessions.some((s) => s.name === name), 15000)
    if (leaked()) throw new Error('a typed password is in the page')
  })
}
