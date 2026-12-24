// The window self-test's direct case (job-w646, the owner's request of 2026-12-16), kept apart from selftest.ts, which only
// dispatches to it. Started with the stored login, free (no agent, no model call), against the four test containers that
// tests/e2e-window.sh starts at once: sshd (tests/sshd), xrdp (tests/xrdp), TigerVNC (tests/vnc) and the test pages
// (tests/web). It drives the real window through the person's flow:
//   1. The host enters the registry the way it does in use: an agent connects (through the test-only direct call) and
//      disconnects. The Systems view lists it among the hosts without a system; showing its ways in starts the automatic
//      probe of the default ports once, and what the page says of it agrees with what the core found.
//   2. The person adds the ways in with Add... (SSH, RDP, VNC, a web panel, and an SSH entry on a closed port); the list
//      shows each as the person wrote it; Check of each says what answers (the greeting) and marks the silent one.
//   3. An address the registry does not have, typed into the picker: Cancel during a VNC attempt that nothing answers, and
//      during an SSH login that asks, brings the form back as typed and leaves nothing; then the same form logs in (the
//      key is the recorded host's, so no second host appears) and the person ends the session with exit.
//   4. Connect from the host's row opens the person's SSH terminal (the window's own password question), Ctrl+Shift+O and
//      the picker open the connection dialog for RDP and the VNC desktop and a web panel in a tab each; "Open in your
//      browser" is offered for the local core and `web_open_external` returns the address (the system browser is not
//      started).
//   5. The Sessions panel shows the four sessions as the person's.
//   6. An agent meets the person's SSH session (its own connect is refused) and asks for it with `session_request`: the
//      window shows the question and the row says it was asked; Allow hands it over; the agent's command runs in the
//      person's session; the person takes it back from the row and the agent's next call is told so.
//   7. Disconnect, confirmed, ends the four sessions.
// The agents' side is the test-only direct call (`call`); everything the person does is a click, a typed field or a
// shortcut on the page. The targets come from the environment through `selftest_ssh_target`, `selftest_rdp_target`,
// `selftest_vnc_target` and `selftest_web_target`.
import { approve } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import { asApiError } from './api'
import { services } from './services'
import { closeTab, workspace } from './workspace'
import { closeViewTab, pressInRowMenu, pressTool } from './selftest-menu'

interface CallResult {
  text: string
  is_error: boolean
}

/** What selftest.ts lends the case. */
export interface DirectKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>, second?: boolean) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
  /** The text a terminal's buffer holds. */
  terminalText: (tab: (typeof workspace.tabs)[number]) => string
  /** Types text into a terminal as the person's keys do. */
  type: (tab: (typeof workspace.tabs)[number], text: string) => void
}

interface Target {
  target: string
  port: number
  password: string
}

const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)
const shown = (el: Element | null | undefined): el is HTMLElement => !!el && (el as HTMLElement).getClientRects().length > 0
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** Sets a text field the way typing does, so the form's model sees it. */
function fill(testid: string, value: string): void {
  const el = byId(testid) as HTMLInputElement | null
  if (!el) throw new Error(`no field ${testid}`)
  el.value = value
  el.dispatchEvent(new Event('input', { bubbles: true }))
}

/** A key combination as the WebView delivers it to the window's shortcut handler. */
function shortcut(code: string, key: string): void {
  document.body.dispatchEvent(new KeyboardEvent('keydown', { code, key, ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true }))
}

export async function directCase(k: DirectKit): Promise<void> {
  const { step, call, waitFor, waitForAsync } = k
  const ssh = await invoke<Target>('selftest_ssh_target')
  const rdp = await invoke<Target>('selftest_rdp_target')
  const vnc = await invoke<Target>('selftest_vnc_target')
  const web = await invoke<{ url: string }>('selftest_web_target')
  const [sshAccount, sshHost] = ssh.target.split('@')
  const [rdpAccount] = rdp.target.split('@')
  // The core keeps the address as an origin without its empty path.
  const webUrl = web.url.split(' ')[0].replace(/\/$/, '')
  const bare = (u: string) => u.replace(/\/$/, '')
  const CLOSED_PORT = 1
  const secrets = [ssh.password, rdp.password, vnc.password]
  const result: Record<string, unknown> = {}
  k.report.direct = result
  let hostId = ''
  const sessionOf: Record<string, string> = {}
  let request: Promise<CallResult> | null = null

  const leaked = () => secrets.some((s) => s && (JSON.stringify(services).includes(s) || document.documentElement.outerHTML.includes(s)))

  /** Answers the questions of an SSH connect (the host key, the password) until `done` says the connect is through. */
  async function answerSsh(done: () => boolean): Promise<string[]> {
    const asked: string[] = []
    for (let i = 0; i < 4 && !done(); i++) {
      const d = await waitFor('a question of ssh or the end of the connect', () => (done() ? byId('app') ?? document.body : byId('prompt-dialog')), 30000).catch(() => null)
      const q = byId('prompt-dialog')
      if (!d || !q) {
        if (!done()) throw new Error(`no question appeared and the connect did not finish; the core's queue: ${JSON.stringify(services.prompts.questions.map((x) => ({ id: x.id, kind: x.kind, session: x.session })))}`)
        break
      }
      const kind = q.dataset.kind ?? ''
      asked.push(kind)
      if (kind === 'host_key_unknown') {
        // A question that comes before its tab stands in the window's dialog first and then moves to the tab, where its
        // button waits again (settle.ts): it is read again there.
        const moved = await approve(byId('prompt-accept')).then(() => false, (e) => {
          if (q.isConnected) throw e
          return true
        })
        if (moved) {
          asked.pop()
          continue
        }
      } else if (kind === 'password') {
        const field = byId('prompt-field') as HTMLInputElement | null
        if (!field || field.type !== 'password') throw new Error('there is no hidden password field')
        await waitFor('the password field to have the keyboard', () => document.activeElement === field, 3000)
        field.value = ssh.password
        byId('prompt-submit')!.click()
        if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
      } else {
        throw new Error(`unexpected question ${kind}`)
      }
      await waitFor('the question to close', () => byId('prompt-dialog') !== q, 10000)
      if (leaked()) throw new Error('a typed password is in the page')
    }
    return asked
  }

  async function openSystems(): Promise<void> {
    if (!shown(byId('kb-view'))) pressTool('kb-entry')
    await waitFor('the Systems view', () => shown(byId('kb-view')), 10000)
  }
  async function showHost(): Promise<HTMLElement> {
    await openSystems()
    const row = await waitFor('the host in the list', () => document.querySelector<HTMLElement>(`[data-id="${hostId}"][data-testid^=kb-]`) && (document.querySelector<HTMLElement>(`[data-testid=kb-unassigned-host][data-id="${hostId}"]`) ?? document.querySelector<HTMLElement>(`[data-testid=kb-host][data-id="${hostId}"]`)), 10000)
    // A narrow window shows the list or the host: a host chosen already is still behind the list until its row is pressed.
    if (byId('kb-detail')?.dataset.id !== hostId || !shown(byId('access'))) row.click()
    await waitFor('the host shown with its ways in', () => byId('kb-detail')?.dataset.id === hostId && shown(byId('access')), 10000)
    return byId('access')!
  }
  const entryRows = () => [...document.querySelectorAll<HTMLElement>('[data-testid=access-entry]')]
  const entryOf = (protocol: string, port?: number) =>
    entryRows().find((e) => e.dataset.protocol === protocol && (port === undefined || e.querySelector('[data-testid=access-target]')?.textContent?.trim().endsWith(`:${port}`) || e.querySelector('[data-testid=access-target]')?.textContent?.trim() === `${webUrl}`))

  async function addEntry(protocol: string, fields: Record<string, string>): Promise<void> {
    byId('access-add')!.click()
    await waitFor('the entry dialog', () => byId('access-entry-dialog'), 5000)
    ;(document.querySelector(`[data-testid=access-entry-protocol][data-protocol=${protocol}] input`) as HTMLInputElement).click()
    await waitFor('the dialog to show the protocol', () => byId('access-entry-dialog')?.dataset.protocol === protocol, 3000)
    await sleep(80)
    for (const [id, v] of Object.entries(fields)) fill(`access-entry-${id}`, v)
    byId('access-entry-save')!.click()
    await waitFor('the entry dialog to close', () => !byId('access-entry-dialog'), 10000)
  }

  /** The connection dialog of the host with the entry of `protocol` (and port) chosen. */
  async function openConnectFromRow(protocol: string, port?: number): Promise<HTMLElement> {
    await showHost()
    const row = await waitFor(`the ${protocol} entry`, () => entryOf(protocol, port), 5000)
    // A person comes from a button, which gets the keyboard back when the form closes; the question must still take it
    // (job-g1m9: with a known host key it can appear before the terminal has started).
    byId('bar-menu')!.focus()
    ;(row.querySelector('[data-testid=access-connect]') as HTMLButtonElement).click()
    return connectDialogReady(protocol, port)
  }
  async function connectDialogReady(protocol: string, port?: number): Promise<HTMLElement> {
    const d = await waitFor('the connection dialog', () => byId('connect-dialog'), 5000)
    await waitFor('the ways in in the dialog', () => document.querySelectorAll('[data-testid=connect-way]').length > 0, 10000)
    // The way of the row is chosen; with the picker the person chooses it (a radio click).
    const way = [...document.querySelectorAll<HTMLElement>('[data-testid=connect-way]')].find(
      (w) => w.dataset.protocol === protocol && (port === undefined || w.querySelector('.access-target')?.textContent?.trim().endsWith(`:${port}`) || protocol === 'web'),
    )
    if (!way) throw new Error(`the dialog lists no ${protocol} way`)
    const radio = way.querySelector('input') as HTMLInputElement
    if (!radio.checked) radio.click()
    await waitFor('the way to be chosen', () => (byId('connect-fields')?.dataset.protocol ?? '') === protocol, 3000)
    return d
  }
  /** Connect. The dialog stays until the connection is open: RDP, VNC and web ask their questions meanwhile, so the
   *  caller answers them and then waits for the dialog to go (`dialogGone`). */
  async function connectClick(): Promise<void> {
    // In a small window the values that are confirmed are brought into view first, by the same button.
    for (let i = 0; i < 6 && byId('connect-ok')?.dataset.step === 'show'; i++) {
      byId('connect-ok')!.click()
      await new Promise((r) => setTimeout(r, 200))
    }
    await approve(byId('connect-ok'))
  }
  async function dialogGone(): Promise<void> {
    await waitFor('the connection dialog to close or say why not', () => !byId('connect-dialog') || byId('connect-problem'), 60000)
    if (byId('connect-problem')) throw new Error(`the connection dialog says "${byId('connect-problem')!.textContent?.trim()}"`)
  }
  const personTab = () => workspace.tabs.find((t) => t.person)
  const desktopTab = (kind: string) => workspace.desktops.find((d) => d.kind === kind)
  const sessionRow = (kind: string) => document.querySelector<HTMLElement>(`[data-testid=session-row][data-kind=${kind}]`)
  const inRow = (kind: string, id: string) => sessionRow(kind)?.querySelector<HTMLElement>(`[data-testid=${id}]`) ?? null
  const openSessions = async () => {
    if (!shown(byId('sessions-panel'))) pressTool('sessions-entry')
    await waitFor('the sessions panel', () => shown(byId('sessions-panel')), 5000)
  }

  await step('the workspace opens from the stored login and the tools start', async () => {
    await k.workspaceOpens()
    await waitForAsync('the services', async () => (await invoke<{ running: boolean }>('selftest_ssh_state')).running, 20000)
    const unassigned = await invoke<unknown[]>('registry_hosts_unassigned')
    if (unassigned.length) throw new Error(`the registry has ${unassigned.length} host(s) before the first connect`)
    return 'no host recorded yet'
  })

  await step('an agent connects and disconnects: the host enters the registry', async () => {
    let finished = false
    const pending = call('tmux_ssh_connect', { target: ssh.target, port: ssh.port }).finally(() => (finished = true))
    const asked = await answerSsh(() => finished)
    const r = await pending
    if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
    const d = await call('tmux_ssh_disconnect', {})
    if (d.is_error) throw new Error(`disconnect failed: ${d.text.slice(0, 300)}`)
    const rows = await invoke<{ host_id: string; address: string | null }[]>('registry_hosts_unassigned')
    const host = rows.find((h) => (h.address ?? '').endsWith(`:${ssh.port}`))
    if (!host) throw new Error(`the host is not among the hosts without a system: ${JSON.stringify(rows)}`)
    hostId = host.host_id
    return `host ${hostId.slice(0, 8)}; questions: ${asked.join(', ') || 'none'}`
  })

  await step('the Systems view shows the host\'s ways in; the automatic probe of the default ports runs once and its outcome agrees with the core', async () => {
    await showHost()
    await waitFor('the automatic probe to finish', () => !byId('access-probing') && byId('access')?.dataset.probe === 'done', 30000)
    const raw = await invoke<{ results: { port: number; protocol: string; status: string }[]; skipped: boolean }>('access_probe_defaults', { hostId })
    const answering = raw.results.filter((r) => r.status === 'answers').map((r) => r.protocol)
    const suggested = [...document.querySelectorAll<HTMLElement>('[data-testid=access-suggestion]')].map((s) => s.dataset.protocol!)
    const nothing = byId('access-probed-nothing')
    // What answers on this computer's default ports depends on the workstation; the page must say what the core found.
    if (answering.length) {
      if (suggested.sort().join() !== [...new Set(answering)].sort().join()) throw new Error(`the core found ${answering} answering, the page suggests ${suggested}`)
    } else {
      if (suggested.length) throw new Error(`nothing answers, yet the page suggests ${suggested}`)
      if (!nothing || nothing.dataset.outcome !== 'nothing_answered') throw new Error(`nothing answers, the page says "${nothing?.dataset.outcome}": ${nothing?.textContent?.trim()}`)
    }
    result.probe = { answering, suggested, outcome: nothing?.dataset.outcome ?? 'found' }
    return `answering ${JSON.stringify(answering)}; suggestions ${JSON.stringify(suggested)}; "${nothing?.textContent?.trim() ?? 'suggestions listed'}"`
  })

  await step('Add... records an SSH, an RDP, a VNC and a web way in, and an SSH entry on a closed port; the list shows each as written', async () => {
    // Suggestions the probe found on this workstation (if any) are put aside: the ways below are the person's own.
    for (const drop of [...document.querySelectorAll<HTMLElement>('[data-testid=access-suggestion-drop]')]) drop.click()
    await addEntry('ssh', { address: sshHost, port: String(ssh.port), account: sshAccount })
    await addEntry('rdp', { address: '127.0.0.1', port: String(rdp.port), account: rdpAccount })
    await addEntry('vnc', { address: '127.0.0.1', port: String(vnc.port) })
    await addEntry('web', { url: webUrl, product: 'Test pages' })
    await addEntry('ssh', { address: sshHost, port: String(CLOSED_PORT), account: sshAccount })
    await waitFor('five entries', () => byId('access')?.dataset.count === '5', 10000)
    const text = (p: string, port?: number) => entryOf(p, port)?.querySelector('[data-testid=access-target]')?.textContent?.trim()
    const got = [text('ssh', ssh.port), text('rdp', rdp.port), text('vnc', vnc.port), text('web'), text('ssh', CLOSED_PORT)]
    const want = [`${sshHost}:${ssh.port}`, `127.0.0.1:${rdp.port}`, `127.0.0.1:${vnc.port}`, webUrl, `${sshHost}:${CLOSED_PORT}`]
    if (got.join('|') !== want.join('|')) throw new Error(`the list reads ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)
    if (!entryOf('ssh', ssh.port)?.querySelector('[data-testid=access-account]')?.textContent?.includes(sshAccount)) throw new Error('the SSH entry does not show its account')
    if (entryRows().some((e) => e.dataset.source !== 'person')) throw new Error(`an entry is not the person's: ${entryRows().map((e) => e.dataset.source)}`)
    return got.join(', ')
  })

  await step('Check of each entry says what answers; the silent entry is marked', async () => {
    const out: string[] = []
    const check = async (protocol: string, port: number | undefined, status: string) => {
      const row = entryOf(protocol, port)!
      pressInRowMenu(row, 'access-check-button')
      await waitFor(`the check of the ${protocol} entry`, () => entryOf(protocol, port)?.querySelector('[data-testid=access-check]'), 20000)
      const after = entryOf(protocol, port)!
      if (after.dataset.check !== status) throw new Error(`${protocol}${port ? `:${port}` : ''} checked as ${after.dataset.check} ("${after.querySelector('[data-testid=access-check]')?.textContent?.trim()}"), expected ${status}`)
      out.push(`${protocol}: ${after.querySelector('[data-testid=access-check]')?.textContent?.trim()}`)
      await waitFor('the check to be over', () => !byId('access-checking'), 10000)
    }
    await check('ssh', ssh.port, 'answers')
    await check('rdp', rdp.port, 'answers')
    await check('vnc', vnc.port, 'answers')
    await check('web', undefined, 'answers')
    await check('ssh', CLOSED_PORT, 'no_answer')
    if (!entryOf('ssh', CLOSED_PORT)?.querySelector('[data-testid=access-mark-silent]')) throw new Error('the silent entry has no mark')
    if (entryOf('ssh', ssh.port)?.querySelector('[data-testid=access-mark-silent]')) throw new Error('the answering entry is marked silent')
    return out.join('; ')
  })

  /** Types an address no recorded host has into the picker and takes the row that offers it. */
  async function typeAddress(text: string): Promise<void> {
    if (shown(byId('kb-view'))) closeViewTab('kb')
    await waitFor('the Systems view to be closed', () => !shown(byId('kb-view')), 5000)
    shortcut('KeyO', 'O')
    await waitFor('the picker', () => byId('picker-query'), 5000)
    fill('picker-query', text)
    const row = await waitFor('the typed address offered', () => byId('picker-address'), 10000)
    if (!row.textContent?.includes(text)) throw new Error(`the row reads "${row.textContent?.trim()}"`)
    row.click()
    await waitFor('the dialog of the new address', () => byId('connect-dialog')?.dataset.new === 'true' && byId('connect-dialog')?.dataset.state === 'form', 5000)
    if (byId('host-picker')) throw new Error('the picker is still open under the dialog')
  }
  const fieldValue = (id: string) => (byId(id) as HTMLInputElement | null)?.value
  const formBack = () => waitFor('the form to come back', () => byId('connect-dialog')?.dataset.state === 'form', 20000)
  const hostCount = async () => (await invoke<unknown[]>('registry_hosts_unassigned')).length
  const webPort = Number(new URL(webUrl).port)

  await step('a typed address: Cancel during an attempt that nothing answers brings the form back as typed and leaves nothing', async () => {
    // The web server waits for the client to speak first, and so does a VNC client: the attempt waits until it is stopped.
    await typeAddress(`127.0.0.1:${webPort}`)
    if (!byId('connect-new-note')?.textContent?.trim()) throw new Error('the dialog does not say when the host is recorded')
    ;(document.querySelector('[data-testid=connect-protocol][data-protocol=vnc] input') as HTMLInputElement).click()
    await waitFor('the VNC fields', () => byId('connect-fields')?.dataset.protocol === 'vnc', 3000)
    await connectClick()
    await waitFor('the attempt in the place of the form', () => byId('connect-dialog')?.dataset.state === 'connecting' && byId('connect-stop'), 5000)
    if (byId('connect-fields')) throw new Error('the form is still there while the attempt runs')
    await sleep(1000)
    if (byId('connect-dialog')?.dataset.state !== 'connecting') throw new Error(`the attempt ended by itself: "${byId('connect-problem')?.textContent?.trim()}"`)
    byId('connect-stop')!.click()
    await formBack()
    if (byId('connect-problem')) throw new Error(`a cancel shows an error: "${byId('connect-problem')!.textContent?.trim()}"`)
    if (fieldValue('connect-address') !== '127.0.0.1' || fieldValue('connect-port') !== String(webPort)) throw new Error(`the form came back with ${fieldValue('connect-address')}:${fieldValue('connect-port')}`)
    if (workspace.desktops.length || services.sessions.some((s) => s.kind === 'vnc')) throw new Error('the cancelled attempt left a desktop')
    if ((await hostCount()) !== 1) throw new Error('the cancelled attempt recorded a host')
    byId('connect-cancel')!.click()
    await waitFor('the dialog to close', () => !byId('connect-dialog'), 5000)
    return `127.0.0.1:${webPort}, stopped`
  })

  await step('a typed address: Cancel during an SSH login that asks closes its tab and brings the form back; the same form then logs in', async () => {
    await typeAddress(`${sshAccount}@localhost:${ssh.port}`)
    const typed = () => [fieldValue('connect-address'), fieldValue('connect-port'), fieldValue('connect-account')].join('|')
    const want = `localhost|${ssh.port}|${sshAccount}`
    if (typed() !== want) throw new Error(`the form reads ${typed()}, expected ${want}`)
    await connectClick()
    await dialogGone()
    await waitFor("ssh's question on the tab", () => byId('prompt-dialog')?.dataset.place === 'tab' && byId('person-opening')?.dataset.phase === 'asking', 30000)
    if ((await hostCount()) !== 1) throw new Error('a host is recorded before the login')
    byId('person-login-cancel')!.click()
    await formBack()
    if (typed() !== want) throw new Error(`the form came back with ${typed()}`)
    if (byId('connect-problem')) throw new Error(`a cancel shows an error: "${byId('connect-problem')!.textContent?.trim()}"`)
    await waitFor('nothing left of the attempt', () => !personTab() && !byId('prompt-dialog') && !services.prompts.questions.length && !services.sessions.some((s) => s.kind === 'ssh'), 10000)
    await connectClick()
    await dialogGone()
    const tab = await waitFor('the person\'s terminal tab', () => personTab(), 10000)
    const atPrompt = () => /[$#]\s*$/.test(k.terminalText(tab).trimEnd())
    const asked = await answerSsh(atPrompt)
    await waitFor('a prompt', atPrompt, 30000)
    await waitFor('the bar to say that the session is the person\'s', () => byId('person-yours') && !byId('person-opening'), 10000)
    // The machine is the recorded host (its key): the login is recorded there and adds no second host.
    if ((await hostCount()) !== 1) throw new Error('the login added a second host for the same machine')
    k.type(tab, 'exit\r')
    await waitFor('the session to end', () => tab.session.state.status === 'ended', 20000)
    if (byId('person-login-failed')) throw new Error('a session that ended with exit is called a failed login')
    await closeTab(tab.key)
    await waitFor('the session to leave the list', () => !services.sessions.some((s) => s.kind === 'ssh'), 10000)
    return `questions: ${asked.join(', ') || 'none'}`
  })

  await step('Connect on the SSH way opens the person\'s terminal; the window asks the password, and typing reaches the host', async () => {
    await openConnectFromRow('ssh', ssh.port)
    if (!byId('connect-core-line') && !byId('connect-core')) throw new Error('the dialog does not say which core the connection goes through')
    await connectClick()
    await dialogGone()
    const tab = await waitFor('the person\'s terminal tab', () => personTab(), 10000)
    // `user_ssh_open` answers once the session exists; the login (and its questions) goes on in the terminal.
    const atPrompt = () => /[$#]\s*$/.test(k.terminalText(tab).trimEnd())
    const asked = await answerSsh(atPrompt)
    await waitFor('the terminal to run', () => {
      if (tab.session.state.status === 'error') throw new Error(`terminal failed: ${JSON.stringify(tab.session.state.error)}`)
      return tab.session.state.status === 'running'
    }, 30000)
    await waitFor('a prompt', atPrompt, 30000)
    k.type(tab, 'echo DIRECT_$((6*7))\r')
    await waitFor('the output of the typed command', () => k.terminalText(tab).split('\n').some((l) => l.trim() === 'DIRECT_42'), 20000)
    sessionOf.ssh = tab.person!.name!
    if (!sessionOf.ssh.startsWith('user-')) throw new Error(`the session is named ${sessionOf.ssh}`)
    return `${sessionOf.ssh}; questions: ${asked.join(', ') || 'none'}`
  })

  await step('Ctrl+Shift+O opens the picker; choosing the host opens its connection dialog; Connect on the RDP way opens the desktop', async () => {
    // The Systems view closed with the connection; the shortcut from the terminal opens the picker.
    if (shown(byId('kb-view'))) closeViewTab('kb')
    await waitFor('the Systems view to be closed', () => !shown(byId('kb-view')), 5000)
    shortcut('KeyO', 'O')
    await waitFor('the picker', () => byId('host-picker'), 5000)
    const hostBtn = await waitFor('the host in the picker', () => document.querySelector<HTMLElement>(`[data-testid=picker-host][data-id="${hostId}"]`), 10000)
    hostBtn.click()
    await connectDialogReady('rdp', rdp.port)
    await connectClick()
    await waitFor('the certificate question', () => {
      const p = byId('rdp-prompt')
      return p && p.dataset.kind === 'certificate_unknown' ? p : null
    }, 30000)
    if (!byId('rdp-prompt-fingerprint')?.textContent?.trim()) throw new Error('no fingerprint is shown')
    await approve(byId('rdp-prompt-accept'))
    await waitFor('the password question', () => byId('rdp-prompt')?.dataset.kind === 'password', 30000)
    if (byId('rdp-prompt-account')?.textContent?.trim() !== rdpAccount) throw new Error(`the account reads "${byId('rdp-prompt-account')?.textContent?.trim()}"`)
    const field = byId('rdp-prompt-field') as HTMLInputElement
    field.value = rdp.password
    byId('rdp-prompt-submit')!.click()
    if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
    await waitFor('the question to close', () => !byId('rdp-prompt'), 10000)
    await dialogGone()
    const tab = await waitFor('the desktop tab', () => desktopTab('rdp'), 60000)
    // The first picture comes on its own channel and may arrive before the answer that sets the view running.
    await waitFor('rectangles drawn', () => tab.desktop.stats.rects > 0 && tab.desktop.state.status !== 'starting', 60000)
    if (tab.desktop.state.status !== 'running') throw new Error(`the view is ${tab.desktop.state.status}: ${JSON.stringify(tab.desktop.state.error)}`)
    sessionOf.rdp = tab.name
    if (leaked()) throw new Error('a typed password is in the page')
    return `${tab.name}: ${tab.desktop.stats.rects} messages`
  })

  await step('Connect on the VNC way warns that VNC is not encrypted, asks the VNC password and opens the desktop', async () => {
    await openConnectFromRow('vnc', vnc.port)
    if (!byId('connect-vnc-warning')) throw new Error('the dialog does not warn that VNC is not encrypted')
    await connectClick()
    const q = await waitFor('the VNC question', () => byId('vnc-prompt'), 30000)
    if (q.dataset.kind !== 'password') throw new Error(`the question is ${q.dataset.kind}`)
    const field = byId('vnc-prompt-field') as HTMLInputElement
    field.value = vnc.password
    byId('vnc-prompt-submit')!.click()
    if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
    await waitFor('the question to close', () => !byId('vnc-prompt'), 10000)
    await dialogGone()
    const tab = await waitFor('the desktop tab', () => desktopTab('vnc'), 30000)
    await waitFor('rectangles drawn', () => tab.desktop.stats.rects > 0 && tab.desktop.state.status !== 'starting', 30000)
    if (tab.desktop.state.status !== 'running') throw new Error(`the view is ${tab.desktop.state.status}: ${JSON.stringify(tab.desktop.state.error)}`)
    sessionOf.vnc = tab.name
    if (leaked()) throw new Error('a typed password is in the page')
    return `${tab.name}: ${tab.desktop.stats.rects} messages`
  })

  await step('Connect on the web way opens the panel in a tab of the window; "Open in your browser" is offered and returns the address', async () => {
    await openConnectFromRow('web')
    // The dialog chooses its core once the window has read the core remembered for the host (a call of its own, which
    // may answer after the ways in): the button for the local core is decided by that choice.
    await waitFor('the dialog to choose its core', () => byId('connect-dialog')?.dataset.core, 10000)
    if (!shown(byId('connect-external'))) {
      const cores = await invoke<{ cores: { id: string; transport: string; link?: { state?: string } | null }[] }>('cores_list')
      const select = byId('connect-core') as HTMLSelectElement | null
      throw new Error(`"Open in your browser" is not offered for the local core (the dialog chose "${byId('connect-dialog')?.dataset.core}"; core line "${byId('connect-core-line')?.textContent?.trim() ?? ''}", the select ${select ? `"${select.value}" of ${[...select.options].map((o) => o.value)}` : 'none'}; cores ${cores.cores.map((c) => `${c.id}/${c.transport}/${c.link?.state ?? '-'}`).join(', ')}; button ${byId('connect-external') ? 'hidden' : 'absent'})`)
    }
    const external = await invoke<{ url: string }>('web_open_external', { hostId, entry: entryOf('web')!.dataset.id })
    if (bare(external.url) !== webUrl) throw new Error(`web_open_external answered ${external.url}, expected ${webUrl}`)
    // The window checks the address again before it starts a browser: a bad scheme is refused (and no browser is started here).
    const refused = await invoke('open_in_system_browser', { url: 'file:///etc/hostname' }).then(
      () => 'opened',
      (e) => asApiError(e).code,
    )
    if (refused !== 'url_scheme_not_allowed') throw new Error(`open_in_system_browser answered ${refused} to a file address`)
    await connectClick()
    // A person who opens a site is not asked whether the site may be opened; if the window asks anyway, say so and allow.
    await waitFor('the page or a question', () => desktopTab('web') ?? byId('web-prompt'), 30000)
    if (byId('web-prompt')) {
      result.web_asked = byId('web-prompt')!.dataset.kind
      await approve(byId('web-prompt-allow'))
    }
    await dialogGone()
    const tab = await waitFor('the web tab', () => desktopTab('web'), 30000)
    await waitFor('the page to be drawn', () => tab.desktop.stats.rects > 0, 60000)
    sessionOf.web = tab.name
    return `${tab.name}: ${external.url}${result.web_asked ? ` (the window asked: ${result.web_asked})` : ''}`
  })

  await step('the Sessions panel shows the four sessions as the person\'s own', async () => {
    await openSessions()
    const out: string[] = []
    for (const kind of ['ssh', 'rdp', 'vnc', 'web']) {
      const row = await waitFor(`the ${kind} row`, () => sessionRow(kind), 20000)
      if (row.dataset.name !== sessionOf[kind]) throw new Error(`the ${kind} row is ${row.dataset.name}, expected ${sessionOf[kind]}`)
      await waitFor(`the ${kind} row to be the person's`, () => inRow(kind, 'session-person')?.dataset.state === 'yours', 10000)
      if (inRow(kind, 'session-holder')) throw new Error(`the ${kind} row names an agent as holder`)
      const state = inRow(kind, 'session-state')?.dataset.state
      // A person's web page starts under the person's control (the session is paused for agents, design 6.2); a terminal
      // and a desktop are ready.
      const expected = kind === 'web' ? 'PAUSED' : 'READY'
      if (state !== expected) throw new Error(`the ${kind} row is ${state}, expected ${expected}`)
      // Whatever the state, the row says that the person has control, and marks no pause (nobody was paused).
      if (inRow(kind, 'session-person')?.dataset.control !== 'you') throw new Error(`the ${kind} row says "${inRow(kind, 'session-state')?.textContent?.trim()}"`)
      if (inRow(kind, 'session-paused') || row.classList.contains('paused')) throw new Error(`the ${kind} row shows a pause`)
      out.push(`${kind}: ${row.dataset.name} ${inRow(kind, 'session-person')?.textContent?.trim()}`)
    }
    return out.join('; ')
  })

  await step('an agent\'s own connect to the host is refused while the person holds a session', async () => {
    const r = await call('tmux_ssh_connect', { target: ssh.target, port: ssh.port })
    if (!r.is_error || !r.text.includes('person_session_open')) throw new Error(`the connect answered: ${r.text.slice(0, 300)}`)
    return r.text.slice(0, 160)
  })

  await step('an agent asks for the person\'s SSH session: the window shows the question and the row says it was asked', async () => {
    request = call('session_request', { protocol: 'ssh', session: sessionOf.ssh, purpose: 'Read the logs of the target (window self-test)' })
    request.catch(() => undefined)
    const q = await waitFor('the hand-over question', () => [...document.querySelectorAll<HTMLElement>('[data-testid=handover]')].find(shown), 20000)
    if (!byId('handover-purpose')?.textContent?.includes('Read the logs of the target')) throw new Error('the question does not quote the agent\'s purpose')
    if (!byId('handover-where')?.textContent?.includes(sessionOf.ssh) && !q.textContent?.includes(sessionOf.ssh)) throw new Error('the question does not name the session')
    await waitFor('the row to say it was asked', () => inRow('ssh', 'session-person')?.dataset.state === 'requested', 10000)
    // Said once: by a notification while the question is out of view (further down the panel, under a view), and by the
    // question itself once its heading is on screen, when the notification goes (HandoverQuestion.vue).
    const onScreen = () =>
      [...document.querySelectorAll<HTMLElement>('[data-testid=handover] .handover-title')].some((h) => {
        const r = h.getBoundingClientRect()
        return r.width > 0 && Boolean(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest('[data-testid=handover]'))
      })
    if (onScreen()) await waitFor('the notification to go, with the question on screen', () => !byId('toast-handover'), 5000)
    else if (!byId('toast-handover')) throw new Error('no notification of a question that is out of view')
    return `"${byId('handover-gets')?.textContent?.trim()}"`
  })

  await step('Allow hands the session over: the agent\'s command runs in the person\'s session and the row says it is with the agent', async () => {
    const grant = [...document.querySelectorAll<HTMLElement>('[data-testid=handover-grant]')].find(shown)
    if (!grant) throw new Error('no visible Allow button')
    await approve(grant)
    const r = await request!
    if (r.is_error || !/grant/i.test(r.text)) throw new Error(`session_request answered: ${r.text.slice(0, 300)}`)
    await waitFor('the row to say it is with the agent', () => inRow('ssh', 'session-person')?.dataset.state === 'delegated', 10000)
    const run = await call('tmux_ssh_run', { session: sessionOf.ssh, command: 'echo delegate-ran-it' })
    if (run.is_error || !run.text.includes('delegate-ran-it')) throw new Error(`the agent's command answered: ${run.text.slice(0, 300)}`)
    return `${r.text.slice(0, 80)}; the command ran`
  })

  await step('the person takes the session back from the menu of its row; the agent\'s next call is told so', async () => {
    await openSessions()
    pressInRowMenu(sessionRow('ssh'), 'session-take-back')
    await waitFor('the row to be the person\'s again', () => inRow('ssh', 'session-person')?.dataset.state === 'yours', 10000)
    const r = await call('tmux_ssh_run', { session: sessionOf.ssh, command: 'echo after-take-back' })
    if (!r.is_error || !r.text.includes('person_session_open') || !/took session.*back/.test(r.text)) throw new Error(`the agent's next call answered: ${r.text.slice(0, 300)}`)
    return r.text.slice(0, 200)
  })

  await step('Disconnect, confirmed, ends each of the four sessions', async () => {
    await openSessions()
    for (const kind of ['web', 'vnc', 'rdp', 'ssh']) {
      pressInRowMenu(sessionRow(kind), 'session-disconnect')
      await waitFor('the confirmation', () => byId('confirm-disconnect'), 5000)
      byId('confirm-ok')!.click()
      await waitFor(`the ${kind} row to leave`, () => !sessionRow(kind), 20000)
    }
    if (leaked()) throw new Error('a typed password is in the page')
    return 'all four rows left'
  })
}
