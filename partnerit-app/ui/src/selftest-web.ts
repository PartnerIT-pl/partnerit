// The window self-test's web case (work package 8.4, the page), kept apart from selftest.ts, which only dispatches to
// it. Started with the stored login, free (no agent), against the test pages container of tests/web that
// tests/e2e-window.sh starts (`PARTNERIT_SELFTEST_WEB_URL`, read through `selftest_web_target`: the container's HTTP
// address, a space, and its HTTPS address, whose certificate is a self-signed test one). The pages hold only visibly
// fake values; the login page accepts the account `admin` with the password `FAKE-password-123`.
//
// Through the test-only direct call an agent opens a web session on the test pages (`http://127.0.0.1:<port>`) and goes
// to the login page under another origin (`http://localhost:<port>`): the window asks about the new site, the case
// checks the question and allows it. The sessions panel shows the web row (page title, address, purpose, tabs); "Show
// page" opens the page in a tab that draws while the agents drive, sends nothing typed then (Rust refuses it too) and
// shows the address read-only. The agent clicks the User field; the user takes control, types the account as key
// events, copies it to the clipboard (kept in memory by the self-test, never the desktop's) and pastes it back over
// itself, and gives control back with Ctrl+Shift+D; the agent's status lists the field as edited by the user. The agent
// then tries to type into the password field: the window asks the user, the case checks that the dialog says the value
// goes to the page and not to the agent, types the password, and the field is cleared at once. The agent signs in and
// the page answers "ok" (so the user's typed account and password reached the page). The user takes control again and
// navigates with the window's own controls (the commands web_user_*): an address typed into the address bar, an address
// on the HTTPS port (the certificate question is asked, checked and answered), Back, a new tab, the first tab selected
// and the second closed; at each step the tab strip and the address agree with `web_tabs`, and with one tab left there
// is no close button. Then (job-7vpp) the user takes control and gives it back, another tab is shown while the agent
// presses a button of the events page six times, and the page's tab is shown again: the picture drawn then is the one a
// view opened afresh on the page shows, and the agent's next click is in the audit log. Then (job-5fx) the agent opens
// the page behind HTTP basic authentication: the window asks for the account and the password (the realm, the scheme,
// the warning about plain HTTP), the case types the fake ones and the page loads.
// The agent puts the keyboard on the widgets page's Fruit list and asks the user (`tmux_web_ask_user`): the
// dialog quotes the agent's words, "Do it in the page" gives the user control and leaves the request above the page; the
// keyboard leaves the list, a click on the list opens the window's own listbox over it, beta is chosen with the arrow
// keys and Enter, and "Done" gives control back, which is the agent's answer `done`; the page shows `select=b`. The user
// then opens the page's alert, confirm and prompt from the keyboard and answers each in the strip above the page; the
// page shows `confirm=true` and the prompt's answer. Last, the agent clicks Delete on the table page: the click is held,
// the approval panel shows the session and the site, the element's picture and the action in words; Refuse sends
// nothing and the repeat with the approval id is refused; a second attempt, approved, runs once and the same approval is
// refused again. Disconnect, confirmed, ends the session with its translated end, and the row leaves. The password is in
// neither the page nor its data.
import { approve } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import { api, asApiError, type WebTabs } from './api'
import { services } from './services'
import { closeTab, openViewTab, workspace } from './workspace'
import { pressBeside, pressInRowMenu, pressTool } from './selftest-menu'
import { heldStep, hiddenStillStep } from './selftest-hidden'

interface CallResult {
  text: string
  is_error: boolean
}

/** What selftest.ts lends the case. */
export interface WebKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  tr: (key: string, named?: Record<string, unknown>) => string
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
}

/** The test page's visibly fake password (tests/web/server.py) and the account the user types. */
const PASSWORD = 'FAKE-password-123'
const ACCOUNT = 'admin'

const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** A key pressed and released on the page, as the WebView delivers it. */
function press(target: HTMLElement, code: string, key: string, mods: { ctrlKey?: boolean; shiftKey?: boolean } = {}): void {
  for (const type of ['keydown', 'keyup']) target.dispatchEvent(new KeyboardEvent(type, { code, key, bubbles: true, cancelable: true, ...mods }))
}

/** The text of a tool's result with JSON unescaped, for reading snapshot lines. */
function plain(r: CallResult): string {
  try {
    return JSON.stringify(JSON.parse(r.text), null, 1).replace(/\\"/g, '"').replace(/\\n/g, '\n')
  } catch {
    return r.text
  }
}

/** The reference of the element named `name` in a snapshot (`- <role> "<name>" ... [ref=<reference>]`). */
function refOf(r: CallResult, name: string): string {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const m = new RegExp(`- [\\w ]+ "${escaped}"[^\\n]*?\\[ref=([^\\]]+)\\]`).exec(plain(r))
  if (!m) throw new Error(`no element "${name}" in the snapshot: ${plain(r).slice(0, 600)}`)
  return m[1]
}

export async function webCase(k: WebKit): Promise<void> {
  const { step, call, waitFor, tr } = k
  const target = await invoke<{ url: string }>('selftest_web_target')
  const [httpBase, httpsBase = ''] = target.url.split(' ')
  const base = httpBase.replace(/\/$/, '')
  const secure = httpsBase.replace(/\/$/, '')
  const port = new URL(base).port
  const other = `http://localhost:${port}`
  let name = ''
  let pending: Promise<CallResult> | null = null
  const row = () => document.querySelector<HTMLElement>(`[data-testid=session-row][data-kind=web][data-name="${name}"]`)
  const inRow = (id: string) => row()?.querySelector<HTMLElement>(`[data-testid=${id}]`) ?? null
  const page = () => workspace.desktops.find((d) => d.kind === 'web' && d.name === name)
  const bar = () => byId('desktop-bar')
  const canvas = () => byId('desktop-canvas') as HTMLCanvasElement | null
  const result: Record<string, unknown> = {}
  k.report.web = result
  const leaked = () => JSON.stringify(services).includes(PASSWORD) || document.documentElement.outerHTML.includes(PASSWORD)
  const ok = async (tool: string, args: Record<string, unknown>) => {
    const r = await call(tool, { session: name, ...args })
    if (r.is_error) throw new Error(`${tool} failed: ${r.text.slice(0, 400)}`)
    return r
  }

  await step('the workspace opens from the stored login and the window finds a browser', async () => {
    await k.workspaceOpens()
    const s = await api.webStatus()
    if (!s.browser.available) throw new Error(`no browser: ${JSON.stringify(s.browser)}`)
    result.browser = s.browser.kind
    return `${s.browser.kind} at ${s.browser.path}`
  })

  await step('an agent opens a web session on the test pages', async () => {
    const r = await call('tmux_web_open', { url: `${base}/`, purpose: 'Window self-test of the web page' })
    if (r.is_error) throw new Error(`open failed: ${r.text.slice(0, 400)}`)
    const m = /"session"\s*:\s*"([^"]+)"/.exec(r.text)
    if (!m) throw new Error(`no session in the result: ${r.text.slice(0, 300)}`)
    name = m[1]
    result.session = name
    return name
  })

  await step('a new site asks the user: the question names the site and the agent as its cause; Allow lets it open', async () => {
    pending = call('tmux_web_navigate', { session: name, url: `${other}/login` })
    const d = await waitFor('the question about the new site', () => byId('web-prompt'), 30000)
    if (d.dataset.kind !== 'origin') throw new Error(`the question is ${d.dataset.kind}`)
    const shown = byId('web-prompt-origin')?.textContent?.trim()
    if (shown !== other) throw new Error(`the site reads "${shown}", expected ${other}`)
    if (byId('web-prompt-cause')?.dataset.cause !== 'api') throw new Error(`the cause is ${byId('web-prompt-cause')?.dataset.cause}`)
    if (document.activeElement !== byId('web-prompt-refuse')) throw new Error('Refuse does not have the keyboard')
    await approve(byId('web-prompt-allow'))
    await waitFor('the question to close', () => !byId('web-prompt'), 10000)
    const r = await pending
    if (r.is_error) throw new Error(`navigate failed: ${r.text.slice(0, 400)}`)
    return `"${byId('web-prompt-title')?.textContent ?? tr('web.prompt.kind.origin')}" ${shown}`
  })

  await step('the sessions panel shows the web row: its page, purpose, tabs, state and holder', async () => {
    pressTool('sessions-entry')
    await waitFor('the web row', () => row(), 30000)
    await waitFor('the holder of the row', () => inRow('session-holder')?.dataset.kind === 'selftest', 10000)
    await waitFor('the row to show the login page', () => inRow('session-page-url')?.textContent?.includes('/login'), 15000)
    const kind = document.getElementById(`session-web-${name}-kind`)?.textContent?.trim()
    if (kind !== tr('sessions.kind.web')) throw new Error(`the row's kind reads "${kind}"`)
    if (inRow('session-tabs')?.dataset.count !== '1') throw new Error(`the row counts ${inRow('session-tabs')?.dataset.count} tabs`)
    if (!inRow('session-purpose')?.textContent?.includes('Window self-test')) throw new Error(`the purpose reads "${inRow('session-purpose')?.textContent}"`)
    if (inRow('session-state')?.dataset.state !== 'READY') throw new Error(`the row's state is ${inRow('session-state')?.dataset.state}`)
    return `${inRow('session-page-title')?.textContent?.trim()} · ${inRow('session-page-url')?.textContent?.trim()}`
  })

  await step('Show opens the page in a tab: drawn, acknowledged, the agents drive, the address is read-only', async () => {
    ;(inRow('session-desktop') as HTMLButtonElement).click()
    const tab = await waitFor('the page tab', () => page(), 5000)
    await waitFor('frames drawn', () => tab.desktop.stats.rects > 0 && tab.desktop.state.status !== 'starting', 30000)
    if (tab.desktop.state.status !== 'running') throw new Error(`the view is ${tab.desktop.state.status}: ${JSON.stringify(tab.desktop.state.error)}`)
    if (bar()?.dataset.control !== 'agent') throw new Error(`the bar says ${bar()?.dataset.control}`)
    const c = canvas()!
    if (c.getAttribute('role') !== 'img' || !c.getAttribute('aria-label')) throw new Error('the page is not a labelled image')
    const address = byId('web-address') as HTMLInputElement
    if (!address.readOnly) throw new Error('the address can be edited while the agents drive')
    if (byId('web-back')?.getAttribute('aria-disabled') !== 'true') throw new Error('Back is not disabled while the agents drive')
    if (byId('web-go')) throw new Error('the address has an Open button while the agents drive')
    await waitFor('the address to show the login page', () => address.value.includes('localhost') && address.value.includes('/login'), 10000)
    const colours = () => {
      const px = c.getContext('2d')!.getImageData(0, 0, c.width, c.height).data
      const seen = new Set<number>()
      for (let i = 0; i < px.length && seen.size < 8; i += 4 * 97) seen.add((px[i] << 16) | (px[i + 1] << 8) | px[i + 2])
      return seen.size
    }
    await waitFor('the page to be drawn (more than one colour in the canvas)', () => colours() >= 2, 30000)
    result.frames = tab.desktop.stats.rects
    return `${c.width}x${c.height}, ${tab.desktop.stats.rects} frames, address ${address.value}`
  })

  await step('keys typed while the agents drive are not sent, and the core drops those sent on the view anyway', async () => {
    const tab = page()!
    const before = tab.desktop.stats.sent
    canvas()!.focus()
    press(canvas()!, 'KeyQ', 'q')
    await sleep(300)
    if (tab.desktop.stats.sent !== before) throw new Error(`${tab.desktop.stats.sent - before} events were sent`)
    // Input travels on the view's stream, which has no answer: the window takes it and the core drops it while the
    // agents drive (the services' `web_view_input` refuses it; its tests cover the refusal).
    const taken = await api.webViewInput(name, [{ type: 'key', code: 'KeyQ', key: 'q', down: true }, { type: 'key', code: 'KeyQ', key: 'q', down: false }]).then(
      () => 'taken',
      (e) => asApiError(e).data?.kind ?? asApiError(e).code,
    )
    if (taken !== 'taken') throw new Error(`the window refused the direct input: ${taken}`)
    return 'sent on the view'
  })

  let userRef = ''
  let passwordRef = ''
  await step('the agent reads the login page and clicks the User field', async () => {
    const snap = await ok('tmux_web_snapshot', {})
    userRef = refOf(snap, 'User')
    passwordRef = refOf(snap, 'Password')
    await ok('tmux_web_click', { reference: userRef })
    return `User [ref=${userRef}], Password [ref=${passwordRef}]`
  })

  await step('Take control: the bar and the row say the user has control, the address is editable, the page has the keyboard', async () => {
    ;(byId('desktop-take') as HTMLButtonElement).click()
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user' && byId('desktop-control-user'), 10000)
    await waitFor('the row to say paused', () => inRow('session-state')?.dataset.state === 'PAUSED', 10000)
    await waitFor('the page to have the keyboard', () => document.activeElement === canvas(), 3000)
    if (canvas()!.getAttribute('role') !== 'application') throw new Error('the page is not an application region')
    if ((byId('web-address') as HTMLInputElement).readOnly) throw new Error('the address is still read-only')
    return `"${byId('desktop-control-user')!.textContent?.trim()}"`
  })

  await step('the user types the account into the User field as key events', async () => {
    const tab = page()!
    const before = tab.desktop.stats.sent
    for (const ch of ACCOUNT) press(canvas()!, `Key${ch.toUpperCase()}`, ch)
    await sleep(800)
    if (tab.desktop.state.problem) throw new Error(`the session refused the input: ${JSON.stringify(tab.desktop.state.problem)}`)
    const sent = tab.desktop.stats.sent - before
    if (sent < ACCOUNT.length * 2) throw new Error(`only ${sent} events were sent`)
    result.sent = sent
    return `${sent} events`
  })

  await step('Ctrl+C in the page fills the clipboard only after a press of the person, and a paste reaches the page', async () => {
    const tab = page()!
    const last = () => invoke<string | null>('selftest_clipboard_last')
    // With the Ctrl key itself, as a keyboard sends it: the core knows a held modifier only from its own key.
    const ctrl = (code: string, key: string) => {
      const control = (type: string) => canvas()!.dispatchEvent(new KeyboardEvent(type, { code: 'ControlLeft', key: 'Control', ctrlKey: type === 'keydown', bubbles: true, cancelable: true }))
      control('keydown')
      press(canvas()!, code, key, { ctrlKey: true })
      control('keyup')
    }
    canvas()!.focus()
    await waitFor('the window to have the keyboard', () => document.hasFocus(), 5000)
    // The page counts the person's own presses from trusted events, which a script cannot make: `noteInput` stands in.
    const before = await last()
    tab.desktop.copyGate.reset()
    ctrl('KeyA', 'a')
    ctrl('KeyC', 'c')
    await sleep(1500)
    if ((await last()) !== before) throw new Error('a copy without a press of the person changed the clipboard')
    const copied = async (text: string) => {
      tab.desktop.copyGate.noteInput(performance.now())
      ctrl('KeyA', 'a')
      ctrl('KeyC', 'c')
      for (let i = 0; i < 50 && (await last()) !== text; i++) await sleep(100)
      if ((await last()) !== text) throw new Error(`the clipboard holds ${JSON.stringify(await last())}, not ${JSON.stringify(text)}`)
    }
    // Over the selected text of the field.
    const paste = (text: string) => {
      const data = new DataTransfer()
      data.setData('text/plain', text)
      canvas()!.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }))
    }
    await copied(ACCOUNT)
    // Another text, copied back from the page: the page has it.
    const other = 'pasted zażółć 1'
    paste(other)
    await copied(other)
    paste(ACCOUNT)
    await copied(ACCOUNT)
    if (tab.desktop.state.problem) throw new Error(`the clipboard failed: ${JSON.stringify(tab.desktop.state.problem)}`)
    return 'copied and pasted'
  })

  await step('Ctrl+Shift+D gives control back, and the agent sees the field as edited by the user', async () => {
    press(canvas()!, 'KeyD', 'D', { ctrlKey: true, shiftKey: true })
    await waitFor('the bar to say the agents drive', () => bar()?.dataset.control === 'agent', 10000)
    await waitFor('the row to say ready', () => inRow('session-state')?.dataset.state === 'READY', 10000)
    const status = await ok('tmux_web_status', {})
    if (!/"edited_by_user"\s*:\s*\[\s*\{/.test(status.text) || !plain(status).includes('"User"')) throw new Error(`the status lists no edited User field: ${status.text.slice(0, 500)}`)
    return 'User listed as edited by the user'
  })

  await step('the agent types into the password field: the window asks the user, who types the password', async () => {
    pending = call('tmux_web_type', { session: name, reference: passwordRef, text: 'not-a-password' })
    const d = await waitFor('the password question', () => byId('web-prompt'), 30000)
    if (d.dataset.kind !== 'secret' || d.dataset.variant !== 'password') throw new Error(`the question is ${d.dataset.kind}/${d.dataset.variant}`)
    const destination = byId('web-prompt-destination')?.textContent?.trim()
    if (destination !== tr('web.prompt.secret.destination')) throw new Error(`the destination reads "${destination}"`)
    if (byId('web-prompt-site')?.textContent?.trim() !== other) throw new Error(`the site reads "${byId('web-prompt-site')?.textContent}"`)
    const field = byId('web-prompt-field') as HTMLInputElement | null
    if (!field || field.type !== 'password' || field.autocomplete !== 'off') throw new Error('there is no hidden password field without autocomplete')
    await waitFor('the password field to have the keyboard', () => document.activeElement === field, 3000)
    field.value = PASSWORD
    await approve(byId('web-prompt-submit'))
    if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
    await waitFor('the question to close', () => !byId('web-prompt'), 10000)
    const r = await pending
    if (!r.is_error || !r.text.includes('refused_field') || !/"user_answer"\s*:\s*"provided"/.test(r.text)) throw new Error(`the agent's result: ${r.text.slice(0, 400)}`)
    if (r.text.includes(PASSWORD)) throw new Error('the password is in the agent\'s result')
    if (leaked()) throw new Error('the password is in the page')
    return 'refused_field, user_answer provided'
  })

  await step('the agent signs in: the page accepts the account and the password the user typed', async () => {
    const snap = await ok('tmux_web_snapshot', {})
    await ok('tmux_web_click', { reference: refOf(snap, 'Sign in') })
    const end = performance.now() + 20000
    let text = ''
    while (performance.now() < end) {
      text = plain(await ok('tmux_web_snapshot', {}))
      if (text.includes('Signed in')) break
      await sleep(500)
    }
    if (!text.includes('Signed in') || !/\bok\b/.test(text)) throw new Error(`the page did not sign in: ${text.slice(0, 500)}`)
    if (text.includes(PASSWORD)) throw new Error('the password is in the snapshot')
    return 'Signed in: ok'
  })

  // ---- the user's own navigation: the address bar, Back and the page's tabs

  const address = () => byId('web-address') as HTMLInputElement
  const strip = () =>
    [...document.querySelectorAll<HTMLElement>('[data-testid=web-tab]')].map((e) => ({ tab: e.dataset.tab ?? '', current: e.dataset.current === 'true', el: e }))
  /** Waits until `web_tabs` satisfies `check` and the tab strip and the address bar show the same tabs and address. */
  async function agree(what: string, check: (t: WebTabs) => boolean): Promise<WebTabs> {
    let last = ''
    try {
      return await k.waitForAsync(what, async () => {
        const t = await api.webTabs(name)
        const shown = strip()
        const current = t.tabs.find((x) => x.tab === t.active)
        last = `web_tabs ${JSON.stringify(t)}; strip ${JSON.stringify(shown.map(({ tab, current }) => ({ tab, current })))}; address "${address()?.value}"; row "${inRow('session-page-url')?.textContent?.trim()}"; problem ${JSON.stringify(page()?.desktop.state.problem ?? null)}`
        const same = shown.length === t.tabs.length && t.tabs.every((x, i) => shown[i].tab === x.tab && shown[i].current === (x.tab === t.active))
        return same && current && address()?.value === current.url && check(t) ? t : null
      }, 20000)
    } catch (e) {
      throw new Error(`${(e as Error).message}; last seen: ${last}`)
    }
  }
  /** Types an address into the address bar and opens it with the Open button. */
  function typeAddress(url: string): void {
    const a = address()
    a.focus()
    a.value = url
    a.dispatchEvent(new Event('input', { bubbles: true }))
    byId('web-go')!.click()
  }
  const noProblem = () => {
    const p = page()?.desktop.state.problem
    if (p) throw new Error(`the page shows a problem: ${JSON.stringify(p)}`)
  }
  let firstTab = ''
  let secondTab = ''

  await step('the user takes control again: the address bar is editable, Back is enabled, the tab strip shows the one tab', async () => {
    ;(byId('desktop-take') as HTMLButtonElement).click()
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user', 10000)
    await waitFor('the address to be editable', () => !address().readOnly && byId('web-go'), 5000)
    if (byId('web-back')?.getAttribute('aria-disabled') === 'true') throw new Error('Back is still disabled')
    const t = await agree('one tab in web_tabs and in the strip', (x) => x.tabs.length === 1)
    firstTab = t.active ?? ''
    if (byId('web-tab-close')) throw new Error('the only tab has a close button')
    return `tab ${firstTab}: ${address().value}`
  })

  await step('an address typed into the address bar opens in the current tab (same site: no question)', async () => {
    typeAddress(`${other}/table`)
    await agree('the table page in web_tabs, the strip and the address', (t) => t.tabs.find((x) => x.tab === t.active)?.url.startsWith(`${other}/table`) === true)
    if (byId('web-prompt')) throw new Error(`a question was asked: ${byId('web-prompt')!.dataset.kind}`)
    noProblem()
    await waitFor('the row to show the table page', () => inRow('session-page-url')?.textContent?.includes('/table'), 10000)
    return address().value
  })

  await step('an address on the HTTPS port: the certificate question is asked and answered, and the page opens', async () => {
    if (!secure) throw new Error('the self-test has no HTTPS address of the test pages')
    typeAddress(`${secure}/widgets`)
    const d = await waitFor('the certificate question', () => byId('web-prompt'), 30000)
    if (d.dataset.kind !== 'certificate' || d.dataset.variant !== 'certificate') throw new Error(`the question is ${d.dataset.kind}/${d.dataset.variant}`)
    const site = byId('web-prompt-site')?.textContent?.trim()
    if (site !== secure) throw new Error(`the site reads "${site}", expected ${secure}`)
    const fingerprint = byId('web-prompt-fingerprint')?.textContent?.trim() ?? ''
    if (!/[0-9A-Fa-f:]{20,}|SHA256/.test(fingerprint)) throw new Error(`the fingerprint reads "${fingerprint}"`)
    await waitFor('Refuse to have the keyboard', () => document.activeElement === byId('web-prompt-reject'), 3000)
    await approve(byId('web-prompt-accept'))
    await waitFor('the question to close', () => !byId('web-prompt'), 10000)
    await agree('the HTTPS page in web_tabs, the strip and the address', (t) => t.tabs.find((x) => x.tab === t.active)?.url.startsWith(`${secure}/widgets`) === true)
    noProblem()
    return `certificate accepted; ${address().value}`
  })

  await step('Back returns the tab to the page before', async () => {
    byId('web-back')!.click()
    await agree('the table page again', (t) => t.tabs.find((x) => x.tab === t.active)?.url.startsWith(`${other}/table`) === true)
    noProblem()
    return address().value
  })

  await step('New tab opens a second tab, which becomes the current one', async () => {
    byId('web-tab-new')!.click()
    const t = await agree('two tabs, the second current', (x) => x.tabs.length === 2 && x.active === x.tabs[1].tab && x.tabs[0].tab === firstTab)
    secondTab = t.active ?? ''
    noProblem()
    if (document.querySelectorAll('[data-testid=web-tab-close]').length !== 2) throw new Error('not every tab has a close button')
    return `tabs ${t.tabs.map((x) => x.tab).join(', ')}; current ${secondTab}`
  })

  await step('selecting the first tab makes it the current one', async () => {
    const first = strip().find((x) => x.tab === firstTab)
    if (!first) throw new Error(`the strip has no tab ${firstTab}`)
    first.el.querySelector<HTMLButtonElement>('[data-testid=web-tab-select]')!.click()
    await agree('the first tab current', (t) => t.active === firstTab)
    noProblem()
    if (strip().find((x) => x.tab === firstTab)?.el.querySelector('[aria-current=true]') === null) throw new Error('the current tab has no aria-current')
    return address().value
  })

  await step('closing the second tab leaves one tab, and the one tab has no close button', async () => {
    const second = strip().find((x) => x.tab === secondTab)
    if (!second) throw new Error(`the strip has no tab ${secondTab}`)
    second.el.querySelector<HTMLButtonElement>('[data-testid=web-tab-close]')!.click()
    await agree('one tab left, the first', (t) => t.tabs.length === 1 && t.active === firstTab)
    noProblem()
    await waitFor('the close button to be gone', () => !byId('web-tab-close'), 5000)
    await waitFor('the row to count one tab', () => inRow('session-tabs')?.dataset.count === '1', 10000)
    return `tab ${firstTab}: ${address().value}`
  })

  await step('giving control back makes the address read-only and Back disabled again', async () => {
    ;(byId('desktop-give-back') as HTMLButtonElement).click()
    await waitFor('the bar to say the agents drive', () => bar()?.dataset.control === 'agent', 10000)
    await waitFor('the address to be read-only', () => address().readOnly && !byId('web-go'), 5000)
    if (byId('web-back')?.getAttribute('aria-disabled') !== 'true') throw new Error('Back is not disabled')
    return address().value
  })

  // job-7vpp (the owner's report of 2026-12-22): after "Give back control", another tab and back, the page showed an old
  // picture. A hidden tab stops acknowledging the view's pictures, so the browser stopped at its frames in flight and
  // skipped the later changes; once the tab was shown and caught up, it sent nothing new on a still page. Small changes
  // show it (a whole new page is a whole picture, which replaces the waiting ones on the link and lets the browser go
  // on): the agent presses a button that adds a letter to a line of the page, while the tab is hidden. The core now asks
  // the browser for the current page when the view caught up; the picture drawn after coming back must be that of a view
  // opened afresh on the same page.
  const pixels = (c: HTMLCanvasElement) => c.getContext('2d')!.getImageData(0, 0, c.width, c.height)
  /** How many pixels differ clearly (lossy parts of the picture stay within the tolerance); every one for another size. */
  const differ = (a: ImageData, b: ImageData) => {
    if (a.width !== b.width || a.height !== b.height) return a.width * a.height
    let n = 0
    for (let i = 0; i < a.data.length; i += 4) {
      if (Math.abs(a.data[i] - b.data[i]) > 48 || Math.abs(a.data[i + 1] - b.data[i + 1]) > 48 || Math.abs(a.data[i + 2] - b.data[i + 2]) > 48) n++
    }
    return n
  }
  /** Waits until the view has drawn nothing new for `quiet` ms. */
  const settled = async (what: string, quiet = 1500) => {
    let last = -1
    let since = performance.now()
    await waitFor(what, () => {
      const n = page()?.desktop.stats.rects ?? -1
      if (n !== last) {
        last = n
        since = performance.now()
      }
      return performance.now() - since >= quiet
    }, 20000)
  }
  let drawnBack: ImageData | null = null
  const auditFilter = { conversation: null, sessions: [], session_keys: [], servers: [], kinds: [] as string[], outcomes: [], text: null, from: null, to: null }

  await step('job-7vpp: Take control, Give back control, another tab while the agent presses a button, back: the page is drawn as it is now', async () => {
    const tab = page()!
    await ok('tmux_web_navigate', { url: `${other}/events` })
    await settled('the events page to be drawn')
    ;(byId('desktop-take') as HTMLButtonElement).click()
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user', 10000)
    ;(byId('desktop-give-back') as HTMLButtonElement).click()
    await waitFor('the bar to say the agents drive', () => bar()?.dataset.control === 'agent', 10000)
    await waitFor('the row to say ready', () => inRow('session-state')?.dataset.state === 'READY', 10000)
    openViewTab('audit')
    const panel = byId(`panel-${tab.key}`)!
    await waitFor('the page tab to be hidden', () => panel.offsetParent === null, 5000)
    // The agent changes the page in small steps while its tab is hidden: more pictures than the view lets go unacknowledged.
    const head = (await api.auditPage(auditFilter, null, 1, null)).head_seq
    const button = refOf(await ok('tmux_web_snapshot', {}), 'Click me')
    const presses = 6
    for (let i = 0; i < presses; i++) await ok('tmux_web_click', { reference: button })
    const clicks = await api.auditPage({ ...auditFilter, kinds: ['web_click'] }, null, 20, head)
    const mine = clicks.records.filter((r) => r.seq > head && (r.session === name || r.data.session === name)).length
    if (mine !== presses) throw new Error(`${mine} web_click records of session ${name} after ${head}, expected ${presses}`)
    await sleep(800)
    const hidden = tab.desktop.stats.rects
    document.getElementById(`tabbtn-${tab.key}`)!.click()
    await waitFor('the page tab to be shown', () => workspace.activeKey === tab.key && panel.offsetParent !== null, 5000)
    await settled('the page to be drawn after coming back')
    drawnBack = pixels(canvas()!)
    return `${tab.desktop.stats.rects - hidden} messages drawn after coming back`
  })

  await step('job-7vpp: the picture after coming back is the page as a new view of it shows it, and the agent works on the page', async () => {
    if (!drawnBack) throw new Error('the step before drew nothing')
    // A view opened afresh starts with the browser's current page: the reference.
    await closeTab(page()!.key)
    await waitFor('the page tab to close', () => !page(), 5000)
    ;(inRow('session-desktop') as HTMLButtonElement).click()
    const fresh = await waitFor('the page tab again', () => page(), 5000)
    await waitFor('frames drawn', () => fresh.desktop.stats.rects > 0 && fresh.desktop.state.status !== 'starting', 30000)
    await settled('the new view to be drawn')
    const off = differ(drawnBack, pixels(canvas()!))
    if (off > 20) throw new Error(`${off} pixels of the picture drawn after coming back differ from the page now`)
    // The agent's next action goes through: its record is in the audit log.
    const head = (await api.auditPage(auditFilter, null, 1, null)).head_seq
    await ok('tmux_web_click', { reference: refOf(await ok('tmux_web_snapshot', {}), 'Click me') })
    const clicked = await api.auditPage({ ...auditFilter, kinds: ['web_click'] }, null, 20, head)
    const record = clicked.records.find((r) => r.seq > head && (r.session === name || r.data.session === name))
    if (!record) throw new Error(`no web_click record of session ${name} after ${head}`)
    return `${off} pixels differ; web_click #${record.seq} ${JSON.stringify(record.data)}`
  })

  // job-7328: a still page's tab hidden and shown again keeps its picture on the screen (the script compares captures).
  for (const m of ['short1', 'short2', 'short3']) await hiddenStillStep(k, 'web', 'web', page, m, 1500)
  await hiddenStillStep(k, 'web', 'web', page, 'long', 30000)

  // Another page while the tab is hidden: a whole new picture held (job-7328).
  await heldStep(k, 'web', page, async () => {
    await ok('tmux_web_navigate', { url: `${other}/table` })
    return 'navigated to /table'
  }, () => (inRow('session-desktop') as HTMLButtonElement).click())

  // ---- HTTP authentication: the window asks for the account and the password, the page loads

  await step('the agent opens a page behind HTTP basic authentication: the window asks, the user types the account and the password, the page loads', async () => {
    pending = call('tmux_web_navigate', { session: name, url: `${other}/basic` })
    const d = await waitFor('the authentication question', () => byId('web-prompt'), 30000)
    if (d.dataset.kind !== 'auth' || d.dataset.variant !== 'auth') throw new Error(`the question is ${d.dataset.kind}/${d.dataset.variant}`)
    const site = byId('web-prompt-site')?.textContent?.trim()
    if (site !== other) throw new Error(`the site reads "${site}", expected ${other}`)
    if (byId('web-prompt-realm')?.textContent?.trim() !== 'partnerit-test') throw new Error(`the realm reads "${byId('web-prompt-realm')?.textContent}"`)
    if (byId('web-prompt-scheme')?.textContent?.trim().toLowerCase() !== 'basic') throw new Error(`the scheme reads "${byId('web-prompt-scheme')?.textContent}"`)
    if (!byId('web-prompt-plain')) throw new Error('basic authentication over plain HTTP is not warned about')
    const destination = byId('web-prompt-destination')?.textContent?.trim()
    if (destination !== tr('web.prompt.auth.destination', { origin: other })) throw new Error(`the destination reads "${destination}"`)
    const account = byId('web-prompt-account') as HTMLInputElement | null
    const field = byId('web-prompt-field') as HTMLInputElement | null
    if (!account || !field || field.type !== 'password' || field.autocomplete !== 'off') throw new Error('there is no account field and hidden password field without autocomplete')
    await waitFor('the account field to have the keyboard', () => document.activeElement === account, 3000)
    account.value = ACCOUNT
    field.value = PASSWORD
    await approve(byId('web-prompt-submit'))
    if (field.value !== '') throw new Error('the password field was not cleared when the answer was sent')
    await waitFor('the question to close', () => !byId('web-prompt'), 10000)
    const r = await pending
    if (r.is_error) throw new Error(`navigate failed: ${r.text.slice(0, 400)}`)
    if (r.text.includes(PASSWORD)) throw new Error('the password is in the agent\'s result')
    const text = plain(await ok('tmux_web_snapshot', {}))
    if (!text.includes('Basic auth passed') || !text.includes('You are in.')) throw new Error(`the page did not load: ${text.slice(0, 500)}`)
    if (text.includes(PASSWORD)) throw new Error('the password is in the snapshot')
    if (leaked()) throw new Error('the password is in the page')
    return `realm partnerit-test, basic over plain HTTP warned; "You are in."`
  })

  // ---- the agent's request to the user, done in the page: the window's own drop-down list

  /** A left click on the page's picture at picture pixel (x, y), as the WebView delivers it. */
  function clickAt(x: number, y: number): void {
    const c = canvas()!
    const r = c.getBoundingClientRect()
    const w = page()!.desktop.state.width
    const h = page()!.desktop.state.height
    const at = { clientX: r.left + ((x + 0.5) / w) * r.width, clientY: r.top + ((y + 0.5) / h) * r.height, pointerId: 1, isPrimary: true, pointerType: 'mouse', bubbles: true, cancelable: true }
    c.dispatchEvent(new PointerEvent('pointermove', { ...at, button: -1, buttons: 0 }))
    c.dispatchEvent(new PointerEvent('pointerdown', { ...at, button: 0, buttons: 1 }))
    c.dispatchEvent(new PointerEvent('pointerup', { ...at, button: 0, buttons: 0 }))
  }
  /** The listbox's key handler, as the keyboard reaches it. */
  const listKey = (key: string) => byId('web-select')!.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }))

  await step('the agent opens the widgets page and puts the keyboard on the Fruit list', async () => {
    await ok('tmux_web_navigate', { url: `${other}/widgets` })
    const snap = await ok('tmux_web_snapshot', {})
    const fruit = refOf(snap, 'Fruit')
    // Escape on a closed list does nothing: the key only moves the page's focus to it.
    await ok('tmux_web_key', { reference: fruit, key: 'Escape' })
    return `Fruit [ref=${fruit}]`
  })

  let asking: Promise<CallResult> | null = null
  let answered = false
  const ASK = 'Choose beta in the Fruit list, then give the page back.'
  await step('the agent asks the user (tmux_web_ask_user): the window shows its words, and "Do it in the page" gives the user control', async () => {
    asking = call('tmux_web_ask_user', { session: name, message: ASK, timeout_s: 300 })
    void asking.then(() => (answered = true))
    const d = await waitFor('the agent\'s request', () => byId('web-prompt'), 30000)
    if (d.dataset.kind !== 'ask_user') throw new Error(`the question is ${d.dataset.kind}`)
    const words = byId('web-prompt-message')?.textContent ?? ''
    if (!words.includes(ASK)) throw new Error(`the request reads "${words.trim()}"`)
    await waitFor('"Do it in the page" to have the keyboard', () => document.activeElement === byId('web-prompt-in-page'), 3000)
    byId('web-prompt-in-page')!.click()
    await waitFor('the request to leave the dialog', () => !byId('web-prompt'), 10000)
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user', 10000)
    const strip = await waitFor('the request above the page', () => byId('web-asked'), 5000)
    if (!byId('web-asked-message')?.textContent?.includes(ASK)) throw new Error(`the strip reads "${strip.textContent?.trim()}"`)
    const done = byId('desktop-give-back')?.textContent?.trim()
    if (done !== tr('web.ask.done')) throw new Error(`the give-back button reads "${done}", expected "${tr('web.ask.done')}"`)
    await waitFor('the row to show the request', () => inRow('session-asked'), 10000)
    await waitFor('the page to have the keyboard', () => document.activeElement === canvas(), 3000)
    if (answered) throw new Error('the agent\'s call returned before the user was done')
    return `"${words.trim()}"; the bar's button reads "${done}"`
  })

  await step('a click on the drop-down opens the window\'s list over it; the user chooses beta with the keyboard', async () => {
    const focused = await api.webSelectOptions(name)
    if (!focused?.bounds) throw new Error(`the Fruit list is not focused or has no box: ${JSON.stringify(focused)}`)
    if (byId('web-select')) throw new Error('the window\'s list is open before a click')
    const b = focused.bounds
    // The keyboard leaves the list first, so the click itself has to put it on the list and open it.
    press(canvas()!, 'Tab', 'Tab')
    await k.waitForAsync('the page\'s focus to leave the list', async () => ((await api.webSelectOptions(name)) === null ? true : null), 10000)
    clickAt(b.x + b.width / 2, b.y + b.height / 2)
    const list = await waitFor('the window\'s list', () => byId('web-select'), 10000)
    await waitFor('the list to have the keyboard', () => document.activeElement === list, 3000)
    const labels = [...list.querySelectorAll<HTMLElement>('[data-testid=web-option]')].map((o) => o.textContent?.trim())
    if (labels.join(',') !== 'alpha,beta,gamma,delta') throw new Error(`the list shows ${labels.join(', ')}`)
    const active = () => document.getElementById(list.getAttribute('aria-activedescendant') ?? '')?.dataset.index
    if (active() !== '0') throw new Error(`the active option is ${active()}, not the selected alpha`)
    listKey('ArrowDown')
    await waitFor('beta to be the active option', () => active() === '1', 3000)
    listKey('Enter')
    await waitFor('the list to close', () => !byId('web-select'), 5000)
    await waitFor('the page to have the keyboard again', () => document.activeElement === canvas(), 3000)
    noProblem()
    if (answered) throw new Error('the agent\'s call returned before the user was done')
    return `${labels.join(', ')}; beta chosen`
  })

  await step('"Done" gives control back and answers the agent\'s request: its call returns done, and the page shows beta', async () => {
    byId('desktop-give-back')!.click()
    await waitFor('the bar to say the agents drive', () => bar()?.dataset.control === 'agent', 10000)
    const r = await asking!
    if (r.is_error || !/"outcome"\s*:\s*"done"/.test(r.text)) throw new Error(`the agent's result: ${r.text.slice(0, 400)}`)
    await waitFor('the request to leave the page', () => !byId('web-asked'), 5000)
    await waitFor('the request to leave the row', () => !inRow('session-asked'), 10000)
    const text = plain(await ok('tmux_web_snapshot', {}))
    if (!/select=b\b/.test(text)) throw new Error(`the page does not show the choice: ${text.slice(0, 800)}`)
    return 'outcome done; the page logged select=b'
  })

  // ---- the page's script dialogs, answered in the strip above the page while the user has control

  /** The strip of the page's open script dialog of `kind`. */
  const dialogStrip = (kind: string) => waitFor(`the ${kind} dialog above the page`, () => (byId('web-dialog')?.dataset.kind === kind ? byId('web-dialog') : null), 15000)

  await step('the user opens alert, confirm and prompt from the keyboard, and answers each in the strip above the page', async () => {
    const snap = await ok('tmux_web_snapshot', {})
    await ok('tmux_web_key', { reference: refOf(snap, 'alert'), key: 'Escape' })
    ;(byId('desktop-take') as HTMLButtonElement).click()
    await waitFor('the bar to say the user has control', () => bar()?.dataset.control === 'user', 10000)
    await waitFor('the page to have the keyboard', () => document.activeElement === canvas(), 3000)

    press(canvas()!, 'Enter', 'Enter')
    const alert = await dialogStrip('alert')
    if (byId('web-dialog-message')?.textContent?.trim() !== 'FAKE alert text') throw new Error(`the alert reads "${byId('web-dialog-message')?.textContent}"`)
    if (byId('web-dialog-cancel')) throw new Error('an alert has a Cancel button')
    if (!alert.textContent?.includes(tr('web.dialog.kind.alert'))) throw new Error(`the strip reads "${alert.textContent?.trim()}"`)
    byId('web-dialog-ok')!.click()
    await waitFor('the alert to close', () => !byId('web-dialog'), 10000)
    noProblem()

    press(canvas()!, 'Tab', 'Tab')
    press(canvas()!, 'Enter', 'Enter')
    await dialogStrip('confirm')
    if (byId('web-dialog-message')?.textContent?.trim() !== 'Really?') throw new Error(`the confirm reads "${byId('web-dialog-message')?.textContent}"`)
    if (!byId('web-dialog-cancel')) throw new Error('a confirm has no Cancel button')
    byId('web-dialog-ok')!.click()
    await waitFor('the confirm to close', () => !byId('web-dialog'), 10000)
    noProblem()

    press(canvas()!, 'Tab', 'Tab')
    press(canvas()!, 'Enter', 'Enter')
    await dialogStrip('prompt')
    if (byId('web-dialog-message')?.textContent?.trim() !== 'Your name?') throw new Error(`the prompt reads "${byId('web-dialog-message')?.textContent}"`)
    const answer = await waitFor('the prompt\'s field with its default', () => {
      const f = byId('web-dialog-text') as HTMLInputElement | null
      return f && f.value === 'x' ? f : null
    }, 5000)
    answer.value = 'partnerit'
    byId('web-dialog-ok')!.click()
    if (answer.isConnected && answer.value !== '') throw new Error('the prompt\'s field was not cleared when the answer was sent')
    await waitFor('the prompt to close', () => !byId('web-dialog'), 10000)
    noProblem()

    ;(byId('desktop-give-back') as HTMLButtonElement).click()
    await waitFor('the bar to say the agents drive', () => bar()?.dataset.control === 'agent', 10000)
    const text = plain(await ok('tmux_web_snapshot', {}))
    if (!text.includes('confirm=true') || !text.includes('prompt=partnerit')) throw new Error(`the page does not show the answers: ${text.slice(0, 800)}`)
    return 'alert OK; confirm=true; prompt=partnerit'
  })

  // ---- a held web action: the approval panel with the site, the element's picture and the action in words

  const json = (r: CallResult): Record<string, unknown> => {
    try {
      return JSON.parse(r.text)
    } catch {
      // A pending answer (held, still running, waiting for the user; job-mltw): a headline, the JSON object, a next step.
      const start = r.text.indexOf('\n{')
      const end = r.text.lastIndexOf('\n}')
      if (start >= 0 && end > start) {
        try {
          return JSON.parse(r.text.slice(start + 1, end + 2))
        } catch {
          // not JSON after all
        }
      }
      return { text: r.text }
    }
  }
  /** The one pending hold in the approval panel, opened from its entry. */
  async function webHold(): Promise<HTMLElement> {
    const count = await waitFor('the count on Approvals beside the menu', () => byId('bar-approvals-count'), 30000)
    if (count.textContent?.trim() !== '1') throw new Error(`the entry counts "${count.textContent?.trim()}"`)
    pressBeside('bar-approvals')
    const panel = await waitFor('the approval panel', () => {
      const p = byId('approvals-panel')
      return p && p.offsetParent !== null ? p : null
    })
    const holds = panel.querySelectorAll<HTMLElement>('[data-testid=hold]')
    if (holds.length !== 1) throw new Error(`${holds.length} holds in the panel`)
    return holds[0]
  }
  async function checkWebHold(hold: HTMLElement): Promise<string> {
    const origin = hold.querySelector('[data-testid=hold-origin]')?.textContent?.trim() ?? ''
    if (!origin.includes(other) || !origin.includes(name)) throw new Error(`the origin reads "${origin}", expected the session and ${other}`)
    const img = await waitFor('the picture of the element', () => {
      if (hold.querySelector('[data-testid=hold-picture-none]')) throw new Error('the panel says the hold has no picture')
      const i = hold.querySelector<HTMLImageElement>('[data-testid=hold-picture] img')
      return i && i.complete && i.naturalWidth > 0 ? i : null
    }, 10000)
    if (!img.alt.includes('Delete')) throw new Error(`the picture's text reads "${img.alt}"`)
    const outcome = hold.querySelector<HTMLElement>('[data-testid=hold-outcome]')
    const what = tr('approvals.actionWeb.click_web_element')
    const said = outcome?.textContent?.trim() ?? ''
    if (outcome?.dataset.kind !== 'unmeasured' || !said.includes(what) || said.includes('click_web_element')) throw new Error(`the impact reads "${said}" (${outcome?.dataset.kind}), expected "${what}"`)
    const cancel = hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')
    await waitFor('Refuse to have the keyboard', () => document.activeElement === cancel, 3000)
    return `${origin}; picture ${img.naturalWidth}x${img.naturalHeight} "${img.alt}"; "${said}"`
  }
  const tableText = async () => plain(await ok('tmux_web_snapshot', {}))

  let deleteRef = ''
  let heldId = ''
  await step('the agent clicks Delete on the table page: the click is held, and the panel shows the site, the element\'s picture and the action in words', async () => {
    await ok('tmux_web_navigate', { url: `${other}/table` })
    deleteRef = refOf(await ok('tmux_web_snapshot', {}), 'Delete')
    const r = await call('tmux_web_click', { session: name, reference: deleteRef })
    const v = json(r)
    if (r.is_error || v.error !== 'held_for_approval') throw new Error(`the click returned: ${r.text.slice(0, 400)}`)
    heldId = String(v.approval)
    const hold = await webHold()
    if (hold.dataset.id !== heldId) throw new Error(`the panel holds ${hold.dataset.id}, the agent was told ${heldId}`)
    return `${heldId}: ${await checkWebHold(hold)}`
  })

  await step('Refuse: nothing reaches the page, and the repeat with the approval id is refused', async () => {
    const id = heldId
    const hold = await waitFor('the hold', () => document.querySelector<HTMLElement>(`[data-testid=hold][data-id="${id}"]`), 5000)
    hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')!.click()
    await waitFor('the panel to be empty', () => byId('approvals-none') && !byId('approvals-count') && !byId('bar-approvals-count'), 10000)
    byId('approvals-close')!.click()
    const repeat = await call('tmux_web_click', { session: name, reference: deleteRef, approval: id })
    if (!repeat.is_error) throw new Error(`the repeat after Refuse ran: ${repeat.text.slice(0, 300)}`)
    const text = await tableText()
    if (!text.includes('nothing deleted') || !text.includes('vm-001')) throw new Error(`the page changed: ${text.slice(0, 600)}`)
    return `${id} refused: ${String(json(repeat).error ?? repeat.text.slice(0, 80))}; "nothing deleted"`
  })

  await step('a second attempt, approved: the click runs once, and the same approval is not valid again', async () => {
    deleteRef = refOf(await ok('tmux_web_snapshot', {}), 'Delete')
    const r = await call('tmux_web_click', { session: name, reference: deleteRef })
    const v = json(r)
    if (r.is_error || v.error !== 'held_for_approval') throw new Error(`the click returned: ${r.text.slice(0, 400)}`)
    const id = String(v.approval)
    const hold = await webHold()
    await checkWebHold(hold)
    await approve(hold.querySelector<HTMLElement>('[data-testid=hold-approve]'))
    await waitFor('the panel to be empty', () => byId('approvals-none') && !byId('approvals-count') && !byId('bar-approvals-count'), 10000)
    byId('approvals-close')!.click()
    const repeat = await call('tmux_web_click', { session: name, reference: deleteRef, approval: id })
    if (repeat.is_error) throw new Error(`the approved repeat failed: ${repeat.text.slice(0, 400)}`)
    const again = await call('tmux_web_click', { session: name, reference: deleteRef, approval: id })
    if (!again.is_error) throw new Error('the approval was used twice')
    const text = await tableText()
    if (!/deleted vm-1\b/.test(text) || text.includes('vm-001') || !text.includes('vm-002')) throw new Error(`the page does not show exactly one deletion: ${text.slice(0, 600)}`)
    return `${id} used once: "deleted vm-1", vm-002 still there`
  })

  await step('Disconnect, confirmed, ends the session: the page says why in words and the row leaves', async () => {
    // The approvals took the place of the sessions panel and were closed: the row is in view again only when it is opened.
    if (!byId('sessions-panel')?.getClientRects().length) pressTool('sessions-entry')
    await waitFor('the row in the sessions panel', () => row()?.getClientRects().length, 5000)
    pressInRowMenu(row(), 'session-disconnect')
    await waitFor('the confirmation', () => byId('confirm-disconnect'), 5000)
    const text = document.getElementById('disconnect-text')?.textContent?.trim()
    if (text !== tr('web.confirm.text')) throw new Error(`the confirmation reads "${text}"`)
    await approve(byId('confirm-ok'))
    await waitFor('the page to say the session ended', () => byId('desktop-ended'), 15000)
    await waitFor('the row to leave', () => !row(), 15000)
    // The view's end message may arrive after the row left: wait for the code and for the page to show it.
    const code = await waitFor('the end code of the view', () => page()?.desktop.state.code, 15000)
    const tab = page()!
    await waitFor('the end text', () => byId('desktop-end')?.textContent?.trim(), 15000)
    const shown = byId('desktop-end')?.textContent?.trim() ?? ''
    if (code !== 'client_disconnected' && code !== 'browser_ended') throw new Error(`the end's code is ${code}`)
    if (shown !== tr(`desktop.end.${code}`)) throw new Error(`the end reads "${shown}"`)
    if (leaked()) throw new Error('the password is in the page')
    result.code = code
    return `"${shown}" (${tab.desktop.state.reason})`
  })
}
