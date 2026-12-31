// Scripted check of the window, started by main.ts only when Rust says so (feature `ui-selftest` and PARTNERIT_UI_SELFTEST=1).
// `PARTNERIT_SELFTEST_CASE` names the case; tests/e2e-window.sh runs one process per case, against the server fixture:
//   login    logged-out start, the real login in the window's login view (the test build fills the server's own page with
//            the test account; the redirect goes to the core through the view's navigation handler), the terminal panel
//            steps, logout
//   seed     login and leave without logging out (the stored login for the next case)
//   stored   start with the stored login: no login view; the new core takes the window's copy of its refresh token;
//            terminals available
//   revoke   start with the stored login; the script revokes it on the server; every terminal must end
//   leave    start with the stored login and log out (leaves a logged-out state for the next case)
//   offline  start with a valid ticket and no server
//   expired  start with an expired ticket and no server: the workspace opens with new work paused, a new terminal is
//            refused (ticket_expired)
//   ssh      start with the stored login; the tools against the local sshd container (PARTNERIT_SELFTEST_SSH_*), called
//            through the test-only direct call: the password window (host key with the accept button, the password
//            typed into the field, a cancelled password), `uptime`, `rm -rf` held in the approval panel (Refuse, then
//            Approve), logout ends the SSH layer and refuses the tools, a second login brings them back
//   login-cancel  a logged-out start whose login view nobody fills in: Log in shows the waiting state, Cancel closes the view
//            with "the login was cancelled", and the form is usable again (job-8vg.40)
//   login-timeout  a logged-out start whose core allows a login 0 seconds (timeout=0 of the test core's --test-login-tuning): the
//            login view is filled in, the core refuses the late completion, and the login screen says it did not finish in
//            time
//   login-refused  a login and a logout; at the next login the window holds the redirect of the login view before it goes to
//            the core (PARTNERIT_SELFTEST_LOGIN_HOLD=2), the script revokes the device on the server there, and the core's token
//            exchange is refused: the screen says the server refused the login; the next login registers a new device and opens
//            the workspace
//   login-address  a logged-out start without PARTNERIT_SERVER_URL, so the address field is editable: an empty address, one that
//            is not an address and one that is plain http to a remote host are refused with their own texts and start nothing; the
//            server's address typed in starts the login and is stored (the script reads settings.json)
//   login-grace  start with a valid ticket of 60 s and no server, with a short offline grace (tuning grace= of the core's login timers):
//            the ticket runs out and the status bar says new work is paused; after the grace the core's login is required again and
//            the window shows the login screen (an expired ticket ends no session in the core, so no end notice is given)
//   agent-missing  start with the stored login, a PATH without the agent CLIs and a bundled `bd` that fails its checksum (a copy in
//            PARTNERIT_SIDECAR_DIR): the tools are offered without `bd`; "Start agent" for each CLI says it is not installed, in the
//            tab, and leaves no process and no launch directory; the form's first default is exactly empty, the core's shared PartnerIT folder (job-8vg.49, job-1tvn)
//   agent-children  start with the stored login, the stand-in first on PATH and an empty HOME: closing a tab ends the program's child
//            processes too (its MCP bridge and a process it spawned in its group), not only the program; a launch in `~` is
//            guarded and writes nothing into that directory (the script lists it afterwards)
//   agent-revoke  start with the stored login and the stand-in; the script revokes the user's tokens on the server while a launch
//            runs: the end-all of the login ends the launch, its process, its launch directory and the MCP socket, and the login
//            screen says why
//   agent    start with the stored login; "Start agent" with the stand-in Claude Code of tests/window/stand-in (first
//            on PATH, no model call): the tools it lists, a guarded and a not-guarded launch, a missing directory,
//            closing a tab ends the launch and its process (exact pid), a launch that moves with `/cd` shows its
//            current directory, one that exits with code 3 keeps its tab and says so, one that exits with code 0
//            closes its tab by itself, logout ends a running launch, a second login offers the tools again
//            (PARTNERIT_SELFTEST_AGENT_WORKDIR)
//   sessions start with the stored login; the sessions panel against the local sshd container, free (no agent): through
//            the test-only direct call with two conversations: the panel shows the session with the first as holder and
//            its last command, the second is refused ("held by another agent") and the panel still shows the first,
//            a background job is in the job bar until it ends, Show is read-only until the user takes control,
//            keys typed while paused reach the session and keys typed otherwise do not, a paused session refuses the
//            first conversation's commands and still answers `tmux_ssh_status`, "Give back control" lets it run again (with
//            the note that the prompt was checked), Disconnect (confirmed) ends the session and leaves nothing
//   audit    start with the stored login; the audit view against the local sshd container, free (no agent): through the
//            test-only direct call a connect, a command, a destructive command held and cancelled, and a command with a
//            fake secret (assembled here from parts) that runs, and one that the guard refuses; then in the view: the records newest first with
//            readable kinds, the filters by session and by kind (the counts go to the report, where the script
//            checks them against the log file), an expanded row with every field and the raw JSON, the secret row with
//            its rule and no secret text anywhere in the page, a record appended while the view is open, the sessions
//            panel's Audit action, and the integrity line (its count goes to the report for the script's own check)
//   incidents  start with the stored login; the incidents inbox against the local sshd container, free (no agent): through
//            the test-only direct call a command with a fake secret (assembled here from parts) runs and is an incident, and a command
//            whose output holds another one is redacted; the inbox lists both with their rule, each value stands in
//            the original lines of its open incident and nowhere else in the page, and goes with the decision
//            (a second incident appears while the view is open), the first shows the sentence about a valid format (its
//            value has a correct checksum, made here) and the second none (unknown format), Confirm and Dismiss change their state with the user's
//            name, a second decision is refused
//   incidents-after  a new process with the stored login: both incidents are still there with their states, a second
//            decision is refused, and after the logout every command of the inbox and of the synchronisation is refused
//   sync     start with the stored login; the synchronisation against the local sshd container: after real activity the
//            indicator says "up to date" with nothing waiting, with the server stopped by the script (signals) it says
//            "offline" and the waiting count grows, after the server returns it drains, and the window ends with items
//            still waiting (a second outage)
//   sync-after  a new process with the stored login: the items left waiting are sent and the indicator says "up to date"
//   agent-paid  the real CLI of PARTNERIT_SELFTEST_AGENT_CLI with a first prompt: it connects to the sshd container and runs
//            uptime; the page answers the host key with the button, types the password and accepts a folder-trust
//            question in the terminal; closing the tab ends the CLI's process
//   mode-choice  a first start (no work mode stored, PARTNERIT_WORK_MODE unset, an own configuration directory): the choice
//            with its two tiles and nothing else, no work started and no login possible; the tiles are one group of
//            native radio buttons in a form (what the keyboard needs), "Continue" with nothing chosen asks for a
//            choice, choosing standalone and sending the form shows the "restarting" state (this build ends the work
//            and answers instead of restarting; the script then reads the mode from the settings file)
//   standalone  a start with the stored standalone mode: the workspace without a login, a terminal, nothing of the
//            synchronisation in the page (no indicator, no panel, a dead shortcut, no row in the list of shortcuts);
//            the script holds the audit log of the mode at the start, so the tools do not start: the workspace says so
//            and why, an agent launch is refused, Try again fails while the log is held and starts the tools once the
//            script lets it go (signal tools-release);
//            the settings with the mode in force; a change asks for confirmation, Cancel changes nothing, confirming
//            ends every terminal and shows the "restarting" state (the script then reads the settings file and the
//            audit record of the change)
//   mode-pinned  a start with PARTNERIT_WORK_MODE=standalone: the settings show the mode read-only, say who set it, and the
//            application refuses a change
//   kb       start with the stored login and an empty registry; through the test-only direct call a connect to the local
//            sshd container records a new host and opens no question by itself; its notification opens the question over a
//            terminal, where it must be seen, and Escape closes it; the Systems view lists the host among the
//            hosts without a system and opens its question with the server's answer; a wrong prefix is refused at its
//            field and nothing stored, then the new system is stored with the host; the view lists it with its host,
//            shows its document as the application gives it, stores a switched-off collector only on Save (checked
//            through kb_settings_get) and shows the host's settings read-only; Escape closes the view. Last, the
//            connect must have been announced (a notification and a count): asserted at the end, so a missing
//            announcement does not hide the rest
//   rdp      start with the stored login; the RDP questions, the panel's RDP row and the desktop view against the local
//            xrdp container (free, no agent): see selftest-rdp.ts
//   vnc      start with the stored login; the VNC question, the panel's VNC and tunnel rows and the VNC desktop view
//            against the local TigerVNC and VNC-over-SSH containers (free, no agent): see selftest-vnc.ts
//   web      start with the stored login; the question about a new site, the panel's web row, the page in a tab with the
//            user's control and typed keys, and the password question, against the local test pages container (free,
//            no agent): see selftest-web.ts
//   direct   start with the stored login; the direct connections against the local sshd, xrdp, TigerVNC and test pages
//            containers (free, no agent): see selftest-direct.ts
//   workspaces  start with the stored login; workspaces of systems and hosts, the isolation of an agent started in one and the
//            question before it connects outside it, against the local sshd container (free; the agent is the stand-in): see
//            selftest-workspaces.ts
//   workspace-protocols  the same question before an RDP, a VNC and a web connection (free): see selftest-workspace-protocols.ts
//   workspaces-shared, workspaces-peer  two windows of one organisation, each with a core and a person of its own, at the same
//            time: what one changes in the tree arrives in the other (free): see selftest-workspaces-shared.ts
//   workspace-paid  a real Claude Code in a workspace, one short run: see selftest-workspace-paid.ts
//   issues   start with the stored login; the view Issues with an issue of the person and one of an agent, and "Give to an
//            agent" (free, no container; the agent is the stand-in): see selftest-issues.ts
//   cluster  start with the stored login; the Kubernetes screens of Systems against a real API server (k3s in a local
//            container, a test core whose home holds a kubeconfig; free, no model call): see selftest-cluster.ts
//   core-replaced, update-terminal, update-outside, update-after  the window through an upgrade of its packages, driven
//                   by tests/e2e-update.sh (selftest-update.ts)
//   machines  two machines with one host key, and the programs of an agent that ends (selftest-machines.ts).
//   display-window  start with the stored login; the separate windows of display sessions (src-tauri/src/display_windows.rs):
//            an agent's display session shown in a real window display-<n> with its program in the title, the window
//            following the desktop's size and display_window_fit, display_move to a tab and back, and the person's close
//            (free, no agent, no container): see selftest-display.ts
//   entra    start with the stored login; the Microsoft sign-in view of an RDP connection (src-tauri/src/entra_view.rs) against a
//            fake authority at 127.0.0.1 (free, no agent, no container): see selftest-entra.ts
// Everything is read from the DOM, the xterm buffer and Rust (`terminal_list`, `selftest_leftovers`); nothing looks at
// the screen. The result goes to Rust (`selftest_report`), which prints it as one JSON object and ends the process.
import { machinesCase, type MachinesKit } from './selftest-machines'
import { approve, restShown } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import type { Terminal } from '@xterm/xterm'
import { api, listenCore, tabWindowsApi, type AgentEnded, type AgentView } from './api'
import { audit, POLL_MS } from './audit'
import { featureReport } from './features'
import { inbox } from './inbox'
import { cores } from './cores'
import { link } from './link'
import { moveRegion } from './keyboard'
import { toggleSide } from './panels'
import { app } from './state'
import { registry } from './registry'
import { agentOf, heard, services } from './services'
import { elsewhereTab, moveTab } from './tab-moves'
import { placedTab } from './tab-windows'
import { tools } from './tools'
import type { setupI18n } from './i18n'
import type { TerminalSession } from './terminal-session'
import { activate, closeTab, openAgentTab, openTab, tabCore, workspace, type Tab } from './workspace'
import { coreReplacedCase, updateAfterCase, updateOutsideCase, updateTerminalCase, type UpdateKit } from './selftest-update'
import { closeViewTab, pressBeside, pressInRowMenu, pressTool, toolInMenu } from './selftest-menu'
import { rdpCase } from './selftest-rdp'
import { notSeen, requestClose } from './selftest-seen'
import { vncCase } from './selftest-vnc'
import { webCase } from './selftest-web'
import { displayCase } from './selftest-display'
import { entraCase } from './selftest-entra'
import { directCase } from './selftest-direct'
import { clusterCase } from './selftest-cluster'
import { issuesCase } from './selftest-issues'
import type { ScopeKit } from './selftest-scope-kit'
import { workspacesCase } from './selftest-workspaces'
import { workspacePaidCase } from './selftest-workspace-paid'
import { workspaceProtocolsCase } from './selftest-workspace-protocols'
import { workspacesPeerCase, workspacesSharedCase } from './selftest-workspaces-shared'

type I18n = Awaited<ReturnType<typeof setupI18n>>

interface Step {
  name: string
  ok: boolean
  ms: number
  detail?: string
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))
// A deadline is only the point where a missing state is a failure, so it costs nothing when the state arrives. It is longer than
// the application's own 30 s wait for a launch's hooks (HOOK_TIMEOUT_S), so a loaded machine does not fail a check the product passes (job-26k).

async function waitFor<T>(what: string, fn: () => T | undefined | false | null, ms = 45000): Promise<T> {
  const end = performance.now() + ms
  for (;;) {
    const v = fn()
    if (v) return v
    if (performance.now() > end) throw new Error(`timed out waiting for ${what}`)
    await sleep(25)
  }
}

async function waitForAsync<T>(what: string, fn: () => Promise<T | undefined | false | null>, ms = 45000): Promise<T> {
  const end = performance.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (performance.now() > end) throw new Error(`timed out waiting for ${what}`)
    await sleep(100)
  }
}

/** Every line of the active buffer (scrollback and screen), right-trimmed. */
function bufferLines(term: Terminal): string[] {
  const b = term.buffer.active
  const out: string[] = []
  for (let i = 0; i < b.length; i++) out.push(b.getLine(i)?.translateToString(true) ?? '')
  return out
}

/** The lines as they were printed: a line that the terminal wrapped is put together again. */
function wholeLines(term: Terminal): string[] {
  const b = term.buffer.active
  const out: string[] = []
  for (let i = 0; i < b.length; i++) {
    const line = b.getLine(i)
    const text = line?.translateToString(true) ?? ''
    if (line?.isWrapped && out.length) out[out.length - 1] += text
    else out.push(text)
  }
  return out
}

function lastNonEmpty(term: Terminal): string {
  const lines = bufferLines(term)
  for (let i = lines.length - 1; i >= 0; i--) if (lines[i].trim()) return lines[i].trim()
  return ''
}

const hasLine = (term: Terminal, text: string) => bufferLines(term).some((l) => l.trim() === text)
const atPrompt = (term: Terminal) => /[$#]$/.test(lastNonEmpty(term))

/** Counts animation frames while it runs. */
function frameMonitor() {
  const stamps: number[] = []
  let on = true
  const tick = (t: number) => {
    if (!on) return
    stamps.push(t)
    requestAnimationFrame(tick)
  }
  requestAnimationFrame(tick)
  return () => {
    on = false
    const gaps = stamps.slice(1).map((t, i) => t - stamps[i])
    return { frames: stamps.length, longest_gap_ms: gaps.length ? Math.round(Math.max(...gaps)) : 0 }
  }
}

// A shell that does not depend on the owner's shell files: known prompt, no history file.
const SHELL = { argv: ['/usr/bin/env', 'bash', '--norc', '--noprofile'], env: { PS1: 'partnerit$ ', HISTFILE: '/dev/null' } }

async function openShell(): Promise<Tab> {
  const tab = openTab(SHELL)
  const s = tab.session
  await waitFor('the terminal to run', () => {
    if (s.state.status === 'error') throw new Error(`terminal failed: ${JSON.stringify(s.state.error)}`)
    return s.state.status === 'running'
  })
  await waitFor('a prompt', () => atPrompt(s.term))
  return tab
}

const type = (s: TerminalSession, text: string) => s.term.input(text, true)

/**
 * The window opens with the start screen and no terminal (owner's decision 7). This opens the first one as a person
 * does, with the screen's "New terminal" and the user's shell. The scripted steps replace it with the known test shell; closing it while its terminal is still being made would leave an unawaited close behind, so wait until it runs.
 */
async function firstTabRunning(): Promise<Tab> {
  const button = await waitFor('the start screen', () => document.querySelector<HTMLButtonElement>('[data-testid=start-screen] [data-testid=start-terminal]'))
  if (workspace.tabs.length) throw new Error(`the start screen is shown with ${workspace.tabs.length} open terminals`)
  button.click()
  const tab = await waitFor('the first tab', () => workspace.tabs[0])
  await waitFor('the start screen to give way to the terminal', () => !byId('start-screen'))
  await waitFor('the first tab to run', () => {
    if (tab.session.state.status === 'error') throw new Error(`terminal failed: ${JSON.stringify(tab.session.state.error)}`)
    return tab.session.state.status === 'running'
  })
  return tab
}

const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)

export async function runSelftest(i18n: I18n, langEnv: string | null, testCase: string | null): Promise<void> {
  const steps: Step[] = []
  // Which platform features this WebView offers (features.ts); report.mjs prints them on one line.
  const report: Record<string, unknown> = { case: testCase, lang_env: langEnv, steps, features: featureReport() }
  let failed = false

  // The Content-Security-Policy of the window (tauri.conf.json) is part of what the check proves: a violation seen
  // during a step fails that step. WebKitGTK offers no other channel for them than this event.
  const violations: string[] = []
  document.addEventListener('securitypolicyviolation', (e) => {
    violations.push(`${e.violatedDirective} blocked ${e.blockedURI || 'inline'}${e.sourceFile ? ` in ${e.sourceFile}:${e.lineNumber}` : ''}`)
  })

  async function step(name: string, fn: () => Promise<string | void>): Promise<void> {
    if (failed) return
    progress(name)
    const t0 = performance.now()
    const shown = restShown.length
    try {
      const said = await fn()
      const rest = restShown.slice(shown)
      const detail = rest.length ? `${said ? `${said}; ` : ''}the rest was shown first: ${rest.join('; ')}` : said
      // The event is queued as a task after the blocked action: let it arrive.
      await new Promise((resolve) => setTimeout(resolve, 0))
      if (violations.length) throw new Error(`the content security policy was violated: ${violations.splice(0).join('; ')}`)
      steps.push({ name, ok: true, ms: Math.round(performance.now() - t0), ...(detail ? { detail } : {}) })
    } catch (e) {
      failed = true
      const detail = e instanceof Error ? e.message : String(e)
      // The window's start-up error replaces every screen (App.vue): a step that fails under it names it.
      const appError = byId('app-error')?.textContent?.trim()
      steps.push({ name, ok: false, ms: Math.round(performance.now() - t0), detail: `${detail}${appError ? ` [the window shows its start-up error: "${appError}"]` : ''}${await notDrawn()}` })
    }
  }

  // job-4lj.100: a window on a desktop whose screen is off (power saving) or that is not shown gets no animation frames
  // from WebKitGTK, so whatever the page does in requestAnimationFrame (a terminal shown next takes the keyboard,
  // TerminalPanel.vue) never happens and a step times out with nothing that says why. A failed step therefore checks
  // whether a frame still comes and says so.
  async function notDrawn(): Promise<string> {
    const drawn = await new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), 1000)
      requestAnimationFrame(() => {
        clearTimeout(timer)
        resolve(true)
      })
    })
    return drawn
      ? ''
      : ' [the page got no animation frame within 1 s: the window is not being drawn (the screen is off or the window is not shown), so steps that wait for a frame cannot pass; run with PARTNERIT_E2E_NESTED=1]'
  }

  // Progress goes to Rust after every step and at the start of each one, so a hang shows where it stopped.
  const progress = (current: string) => void invoke('selftest_progress', { report: { ...report, current } }).catch(() => {})
  progress('start')

  let tab1!: Tab
  let tab2!: Tab

  const lang = (langEnv ?? '').toLowerCase().startsWith('pl') ? 'pl' : 'en'
  const tr = (key: string, named: Record<string, unknown> = {}) => i18n.global.t(key, named, { locale: lang })
  const leftovers = () => invoke<[number, boolean]>('selftest_leftovers')

  async function terminalSteps(): Promise<void> {
    await step('language follows LANG', async () => {
      const expected = (langEnv ?? '').toLowerCase().startsWith('pl') ? 'pl' : 'en'
      const label = toolInMenu('new-terminal').querySelector('.menu-label')?.textContent?.trim() ?? ''
      // Closes the menu of the "+" again, as a second press of its button does.
      byId('bar-new')!.click()
      const catalogue = i18n.global.getLocaleMessage(expected) as { terminal: { new: string } }
      report.lang = document.documentElement.lang
      report.label = label
      if (document.documentElement.lang !== expected) throw new Error(`page language ${document.documentElement.lang}, expected ${expected}`)
      if (label !== catalogue.terminal.new) throw new Error(`label "${label}" is not "${catalogue.terminal.new}"`)
      return `${expected}: "${label}"`
    })

    await step('terminal opens and shows a prompt', async () => {
      tab1 = await firstTabRunning()
      // The first terminal has the user's shell; replace it with the known test shell.
      await closeTab(tab1.key)
      tab1 = await openShell()
      return `prompt "${lastNonEmpty(tab1.session.term)}"`
    })

    await step('typed command produces output', async () => {
      type(tab1.session, 'echo MARK_$((6*7))\r')
      await waitFor('MARK_42', () => hasLine(tab1.session.term, 'MARK_42'))
    })

    await step('an emoji takes two columns', async () => {
      const s = tab1.session
      type(s, "printf '\\360\\237\\230\\216EMOJI_%s\\n' $((6*7))\r")
      const line = () => bufferLines(s.term).findIndex((l) => l.startsWith('\u{1F60E}EMOJI_42'))
      await waitFor('the line with the emoji', () => line() >= 0)
      const cells = s.term.buffer.active.getLine(line())!
      const width = cells.getCell(0)!.getWidth()
      const next = cells.getCell(2)!.getChars()
      if (width !== 2 || next !== 'E') throw new Error(`the emoji is ${width} wide and column 2 holds '${next}'`)
    })

    await step("a program's OSC 52 copy reaches the clipboard, only after the person's input", async () => {
      // The window keeps what the page wrote in memory while the self-test runs (src-tauri/src/clipboard.rs), so the person's
      // clipboard is neither changed nor read. `type` sends through `term.input`, which is no key of the person's: the page
      // notes the person's own keys and mouse buttons from trusted DOM events, which a script cannot make, so the step
      // stands in for them with `copyGate.noteInput` where it needs "a key was pressed".
      const s = tab1.session
      const last = () => invoke<string | null>('selftest_clipboard_last')
      const b64 = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)))
      s.focus()
      await waitFor('the window and the terminal to have the keyboard', () => document.hasFocus() && s.host!.contains(document.activeElement), 5000)
      const run = async (command: string, done: string) => {
        type(s, `${command}; echo ${done}_$((6*7))\r`)
        await waitFor(done, () => hasLine(s.term, `${done}_42`))
        await waitFor('the prompt', () => atPrompt(s.term), 15000)
        await sleep(300) // the call to the window process, if the copy was accepted
      }
      const before = await last()
      const text = 'Zażółć gęślą jaźń \u{1F60E} OSC52'
      const copy = (selection: string, payload: string) => `printf '\\033]52;${selection};${payload}\\007'`
      // No input of the person: the copy is not made.
      s.copyGate.reset()
      await run(copy('c', b64('NOINPUT_COPY')), 'NOINPUT')
      if ((await last()) !== before) throw new Error('a copy without the person\'s input changed the clipboard')
      // A query is never answered: a terminal's answer would arrive as input of the shell, which reads it here.
      s.copyGate.noteInput(performance.now())
      await run(`stty raw -echo; ${copy('c', '?')}; A=$(timeout 1 dd bs=1 count=1 2>/dev/null | wc -c); stty sane; echo ANSLEN_$A`, 'QUERY')
      await waitFor('the length of the answer', () => hasLine(s.term, 'ANSLEN_0') || hasLine(s.term, 'ANSLEN_1'))
      if (!hasLine(s.term, 'ANSLEN_0')) throw new Error('the terminal answered a query of the clipboard')
      if ((await last()) !== before) throw new Error('a query changed the clipboard')
      // With the person's input, from the focused terminal: the text, Polish letters and emoji intact.
      s.copyGate.noteInput(performance.now())
      await run(copy('c', b64(text)), 'COPIED')
      const got = await last()
      if (got !== text) throw new Error(`the clipboard holds ${JSON.stringify(got)}`)
      // An empty text never clears the clipboard, even with the person's input.
      s.copyGate.noteInput(performance.now())
      await run(copy('c', ''), 'EMPTYCOPY')
      if ((await last()) !== text) throw new Error('an empty copy changed the clipboard')
      return 'no input: unchanged; query: no answer; with input: the text arrived with Polish letters and an emoji'
    })

    await step('panel resize reaches the shell (stty size)', async () => {
      const s = tab1.session
      const host = s.host!
      const before = `${s.term.rows} ${s.term.cols}`
      host.style.flex = 'none'
      host.style.width = '480px'
      host.style.height = '260px'
      await waitFor('the view to be refitted', () => `${s.term.rows} ${s.term.cols}` !== before)
      await sleep(500) // debounce of the resize call plus the round trip
      const expected = `${s.term.rows} ${s.term.cols}`
      type(s, 'stty size\r')
      await waitFor('stty output', () => bufferLines(s.term).filter((l) => /^\d+ \d+$/.test(l.trim())).pop())
      const got = bufferLines(s.term).filter((l) => /^\d+ \d+$/.test(l.trim())).pop()!.trim()
      if (got !== expected) throw new Error(`stty printed ${got}, the view is ${expected}`)
      host.style.cssText = ''
      const small = s.term.cols
      await waitFor('the view to grow back', () => s.term.cols > small + 10, 5000)
      await sleep(500)
      return `${before} -> ${expected} (stty agrees) -> ${s.term.rows} ${s.term.cols} after restoring the panel`
    })

    await step('flood of 200000 lines', async () => {
      const s = tab1.session
      const term = s.term
      const stats0 = { ...s.stats }
      const stop = frameMonitor()
      const t0 = performance.now()
      type(s, 'seq 1 200000\r')
      await waitFor('the last line', () => hasLine(term, '200000'), 45000)
      await waitFor('the prompt after the flood', () => atPrompt(term), 15000)
      await sleep(100)
      const ms = Math.round(performance.now() - t0)
      const mon = stop()
      const b = term.buffer.active
      const lines = bufferLines(term)
      const lastIdx = lines.lastIndexOf('200000')
      const inView = lastIdx >= b.viewportY && lastIdx < b.viewportY + term.rows
      report.flood = {
        ms,
        ...mon,
        fps: ms ? Math.round((mon.frames / ms) * 10000) / 10 : 0,
        visibility: document.visibilityState,
        bytes: s.stats.bytes - stats0.bytes,
        chunks: s.stats.chunks - stats0.chunks,
        repaints: s.stats.repaints - stats0.repaints,
        lagged: s.stats.lagged - stats0.lagged,
      }
      if (!inView || b.viewportY !== b.baseY) throw new Error('the last line is not in the visible part at the bottom')
      // A frame count only means something in a visible window; a hidden one may get none.
      if (document.visibilityState === 'visible') {
        if (mon.frames < 5) throw new Error(`only ${mon.frames} animation frames during the flood`)
        if (mon.longest_gap_ms > 3000) throw new Error(`the page froze for ${mon.longest_gap_ms} ms`)
      }
      return `${ms} ms, ${mon.frames} frames, longest gap ${mon.longest_gap_ms} ms`
    })

    await step('second tab is independent', async () => {
      tab2 = await openShell()
      if (!tab1.session.id || !tab2.session.id || tab1.session.id === tab2.session.id) throw new Error('the tabs share a terminal')
      type(tab2.session, 'echo TWO_$((3*3))\r')
      await waitFor('TWO_9 in the second tab', () => hasLine(tab2.session.term, 'TWO_9'))
      if (hasLine(tab1.session.term, 'TWO_9')) throw new Error('output of the second tab appeared in the first')
      if (hasLine(tab2.session.term, '200000')) throw new Error('output of the first tab appeared in the second')
      // MARK_42 has scrolled out of the 10000-line scrollback by now; the end of the flood has not.
      if (!hasLine(tab1.session.term, '200000')) throw new Error('the first tab lost its output')
      return `${tab1.session.id} and ${tab2.session.id}`
    })

    await step('two tabs side by side: each terminal has its own size and keeps running', async () => {
      const panel = (tab: Tab) => byId(`panel-${tab.key}`)!
      const onScreen = (tab: Tab) => panel(tab).getClientRects().length > 0
      const size = (tab: Tab) => `${tab.session.term.rows} ${tab.session.term.cols}`
      const alone = tab2.session.term.cols
      byId('bar-split')!.click()
      document.querySelector<HTMLElement>(`[data-testid=split-beside][data-key="${tab1.key}"]`)!.click()
      await waitFor('both terminals on screen', () => onScreen(tab1) && onScreen(tab2))
      await waitFor('both terminals to get narrower', () => tab1.session.term.cols < alone && tab2.session.term.cols < alone)
      await waitFor('the keyboard in the terminal that had it', () => panel(tab2).contains(document.activeElement))
      await sleep(500) // debounce of the resize call plus the round trip
      const sizes: string[] = []
      for (const tab of [tab1, tab2]) {
        // The first one is written to while the other is the one worked in.
        type(tab.session, 'echo SIZE $(stty size)\r')
        const line = await waitFor('the size from the shell', () => bufferLines(tab.session.term).find((l) => /^SIZE \d+ \d+$/.test(l.trim())))
        if (line.trim() !== `SIZE ${size(tab)}`) throw new Error(`the shell says "${line.trim()}", its pane is ${size(tab)}`)
        sizes.push(size(tab))
      }
      const first = panel(tab2).getBoundingClientRect()
      const second = panel(tab1).getBoundingClientRect()
      if (first.right > second.left && first.bottom > second.top) throw new Error('the panes overlap')
      // The keyboard goes from pane to pane, and the tab that has it is the selected one.
      moveRegion(1)
      await waitFor('the keyboard in the other pane', () => panel(tab1).contains(document.activeElement) && workspace.activeKey === tab1.key)
      moveRegion(-1)
      await waitFor('the keyboard back in the first pane', () => panel(tab2).contains(document.activeElement) && workspace.activeKey === tab2.key)
      panel(tab2).querySelector<HTMLElement>('[data-testid=pane-alone]')!.click()
      await waitFor('one terminal alone again', () => onScreen(tab2) && !onScreen(tab1) && tab2.session.term.cols === alone)
      await sleep(500)
      return `${sizes.join(' and ')}; alone ${size(tab2)}`
    })

    await step('the search in a terminal: the matches are counted, the keys move between them and none reaches the shell', async () => {
      const { search, term } = tab2.session
      type(tab2.session, 'for i in 1 2 3; do echo FIND_$((i*11)); seq 1 60; done; echo FOUND_$((5*5))\r')
      await waitFor('the lines to look for', () => hasLine(term, 'FOUND_25'))
      const press = (el: HTMLElement, init: KeyboardEventInit) => el.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...init }))
      const line = () => term.buffer.active.getLine(term.getSelectionPosition()?.start.y ?? -1)?.translateToString(true).trim()
      tab2.session.focus()
      press(term.textarea!, { key: 'F', code: 'KeyF', ctrlKey: true, shiftKey: true })
      const field = await waitFor('the field of the search', () => document.querySelector<HTMLInputElement>(`#panel-${tab2.key} [data-testid=term-search-field]`))
      if (document.activeElement !== field) throw new Error('the field did not get the keyboard')
      field.value = 'FIND_'
      field.dispatchEvent(new Event('input', { bubbles: true }))
      // The command line has the word as well: before its three answers.
      await waitFor('the newest of the four matches', () => search.state.total === 4 && search.state.at === 4 && line() === 'FIND_33')
      press(field, { key: 'Enter' })
      press(field, { key: 'Enter' })
      if (line() !== 'FIND_11') throw new Error(`Enter twice stands at "${line()}"`)
      press(field, { key: 'Enter', shiftKey: true })
      if (line() !== 'FIND_22' || search.state.at !== 3) throw new Error(`Shift+Enter stands at "${line()}", ${search.state.at}`)
      // Output behind the search does not move the match out of view.
      const below = () => (term.getSelectionPosition()?.start.y ?? -1) - term.buffer.active.viewportY
      const place = below()
      await api.input(tab2.session.id!, 'seq 1 200; echo BEHIND_$((3*3))\r', tab2.session.core)
      await waitFor('output behind the search', () => hasLine(term, 'BEHIND_9'))
      await sleep(400)
      if (line() !== 'FIND_22' || below() !== place) throw new Error(`the match moved: "${line()}" at ${below()}, was ${place}`)
      press(field, { key: 'Escape' })
      await waitFor('the keyboard back in the terminal', () => !search.state.open && byId(`panel-${tab2.key}`)!.contains(document.activeElement))
      term.scrollToBottom()
      return `4 matches, the view held over 200 new lines`
    })

    await step('new output behind the shown tab marks its tab until it is shown', async () => {
      const mark = () => document.querySelector(`[data-testid=tab-output-${tab1.key}]`)
      activate(tab1.key)
      await waitFor('the first tab without a mark', () => !mark())
      // A change of its size as it was shown: what the shell draws again for it is no new output.
      await sleep(1200)
      activate(tab2.key)
      await sleep(600)
      if (mark()) throw new Error('the tab has the mark before anything was written')
      type(tab1.session, 'echo NEWS_$((6*6))\r')
      await waitFor('the output', () => hasLine(tab1.session.term, 'NEWS_36'))
      await waitFor('the mark of the first tab', mark)
      if (document.querySelector(`[data-testid=tab-output-${tab2.key}]`)) throw new Error('the shown tab has the mark')
      activate(tab1.key)
      await waitFor('the mark to go', () => !mark())
      activate(tab2.key)
      return 'marked, and gone when shown'
    })

    await step('a tab with a running program goes to a window of its own and back: the program runs on and no output is lost', async () => {
      const id = tab2.session.id!
      const keys = () => workspace.tabs.map((t) => t.key).join()
      const placed = () => placedTab(tabCore(tab2), { terminal: id })
      type(tab2.session, 'for i in $(seq 1 40); do echo TICK_$i; sleep 0.25; done; echo TICKS_$((6*7))\r')
      await waitFor('the program to run', () => hasLine(tab2.session.term, 'TICK_3'))
      const from = keys()
      document.getElementById(`tabbtn-${tab2.key}`)!.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 60, clientY: 40 }))
      ;(await waitFor('the entry of the tab menu', () => document.querySelector<HTMLElement>('[data-testid=tab-menu] [data-testid=tab-window-new]'))).click()
      const there = await waitFor('the tab in a window of its own', () => (/^tab-\d+$/.test(placed()?.window ?? '') ? placed()! : null), 30000)
      await waitFor('the tab to leave the main window', () => !workspace.tabs.some((t) => t.key === tab2.key))
      const live = (await api.list()).find((t) => t.id === id)
      if (!live?.live) throw new Error(`the terminal ended with the move: ${JSON.stringify(live)}`)
      // This window may not read it any more: only one window has the terminal.
      const refused = await api.resize(id, 80, 24, tab2.session.core ?? null).then(() => null, (e) => (e as { code?: string }).code ?? String(e))
      if (refused !== 'tab_elsewhere') throw new Error(`terminal_resize of a tab in another window gave ${refused}`)
      await sleep(2000)
      byId('bar-windows')!.click()
      ;(await waitFor('the entry that brings the tabs back', () => byId('tabs-bring-back'))).click()
      const back = await waitFor('the tab back in the main window', () => workspace.tabs.find((t) => t.session.id === id && t.session.state.status === 'running'), 30000)
      tab2 = back
      await waitFor('the program to end', () => hasLine(tab2.session.term, 'TICKS_42'), 30000)
      const ticks = bufferLines(tab2.session.term).map((l) => /^TICK_(\d+)$/.exec(l.trim())?.[1]).filter(Boolean).join()
      const all = Array.from({ length: 40 }, (_, i) => i + 1).join()
      if (ticks !== all) throw new Error(`the output is ${ticks}`)
      if (byId('bar-windows')) throw new Error('the bar still counts a tab in another window')
      activate(tab2.key)
      await sleep(500)
      return `${there.window}; tabs ${from} -> ${keys()}; 40 lines in order`
    })

    await step('closing a tab ends its terminal (list from Rust)', async () => {
      const id2 = tab2.session.id!
      const before = await api.list()
      if (!before.some((t) => t.id === id2 && t.live)) throw new Error('the second terminal is not live before the close')
      await closeTab(tab2.key)
      const after = await api.list()
      if (after.some((t) => t.id === id2)) throw new Error('the closed terminal is still in the core')
      if (!after.some((t) => t.id === tab1.session.id && t.live)) throw new Error('the first terminal is no longer live')
      return `${before.length} terminals before, ${after.length} after: ${JSON.stringify(before)}`
    })

    await step('exit shows the translated close reason', async () => {
      type(tab1.session, 'exit\r')
      const el = await waitFor('the close reason', () => document.querySelector(`[data-testid=panel-${tab1.key}] [data-testid=close-reason]`))
      const expected = i18n.global.t('terminal.closed.exited', { code: 0 })
      const text = el.textContent?.trim()
      if (text !== expected) throw new Error(`close reason "${text}", expected "${expected}"`)
      const info = (await api.list()).find((t) => t.id === tab1.session.id)
      if (!info || info.live || info.exit_code !== 0) throw new Error(`the core reports ${JSON.stringify(info)}`)
      report.close_reason = text
      return `"${text}"`
    })

    await step('closing the last tab leaves no terminal', async () => {
      await closeTab(tab1.key)
      const left = await api.list()
      if (left.length) throw new Error(`${left.length} terminals left in the core: ${JSON.stringify(left)}`)
    })
  }

  // ---- login steps

  async function loginScreenInSystemLanguage(): Promise<string> {
    // A missing login screen says where the window stopped: its screen and the state of its link to the core.
    await waitFor('the login screen', () => byId('login-screen')).catch((e) => {
      // `core` (the link's state) is in what Rust sends, though the page's type leaves it out.
      const link = (app.state as { core?: unknown } | null)?.core
      const error = byId('app-error')?.textContent
      throw new Error(`${(e as Error).message}; screen ${app.state?.screen}, link ${JSON.stringify(link)}${error ? `, page error "${error}"` : ''}`)
    })
    const label = byId('login-button')?.textContent?.trim() ?? ''
    report.lang = document.documentElement.lang
    if (document.documentElement.lang !== lang) throw new Error(`page language ${document.documentElement.lang}, expected ${lang}`)
    if (label !== tr('login.submit')) throw new Error(`the login button reads "${label}", expected "${tr('login.submit')}"`)
    if (byId('tabs')) throw new Error('the terminal workspace is shown before the login')
    return `${lang}: "${label}"`
  }

  async function startLogin(): Promise<string> {
    byId('login-button')!.click()
    const waiting = await waitFor('the waiting state', () => byId('login-waiting'))
    if (waiting.textContent?.trim() !== tr('login.waiting')) throw new Error(`waiting text "${waiting.textContent}"`)
    if (!byId('login-cancel')) throw new Error('there is no cancel button while waiting')
    return `"${waiting.textContent?.trim()}"`
  }

  async function workspaceOpens(): Promise<string> {
    await waitFor('the terminal workspace', () => byId('tabs'), 30000)
    return 'the workspace is shown'
  }

  async function accountShown(): Promise<string> {
    const roles = await waitFor('the roles of the account', () => byId('account-roles')?.textContent?.trim())
    if (!roles.includes(tr('role.manager'))) throw new Error(`roles "${roles}" do not include "${tr('role.manager')}"`)
    if (!byId('account')) throw new Error('the account line is missing')
    if (!byId('logout-button')) throw new Error('there is no log out button')
    // The status bar says the work mode with the account (job-9etl).
    const mode = byId('work-mode-indicator')
    if (mode?.dataset.mode !== 'server' || !byId('work-mode-account')?.textContent?.trim()) throw new Error(`the status bar shows the mode "${mode?.textContent?.trim()}"`)
    return roles
  }

  /** A terminal of the known test shell that runs a command. */
  async function terminalRuns(marker: string): Promise<string> {
    await closeTab((await firstTabRunning()).key)
    return furtherTerminalRuns(marker)
  }

  /** The same in a workspace that is open already. */
  async function furtherTerminalRuns(marker: string): Promise<string> {
    const tab = await openShell()
    type(tab.session, `echo ${marker}_$((6*7))\r`)
    await waitFor(`${marker}_42`, () => hasLine(tab.session.term, `${marker}_42`))
    return `${marker}_42 in ${tab.session.id}`
  }

  async function loginScreenWith(notice: string, ms = 20000): Promise<string> {
    const el = await waitFor('the login screen with its notice', () => byId('login-notice'), ms)
    if (el.dataset.code !== notice) throw new Error(`notice code ${el.dataset.code}, expected ${notice}`)
    const expected = tr(`login.notice.${notice}`)
    if (el.textContent?.trim() !== expected) throw new Error(`notice "${el.textContent?.trim()}", expected "${expected}"`)
    if (!byId('login-screen') || byId('tabs')) throw new Error('the window does not show the login screen alone')
    if (workspace.tabs.length) throw new Error(`${workspace.tabs.length} terminal views are left on the page`)
    return `"${expected}"`
  }

  /** The core outlives the end of the login; everything it ran (terminals, sessions, agents) ends with the login. */
  async function nothingLeftInTheCore(): Promise<string> {
    const children = await waitForAsync('the core\'s programs to end', async () => {
      const left = await invoke<number[]>('selftest_core_children')
      return left.length === 0 ? left : null
    }, 15000).catch(async () => invoke<number[]>('selftest_core_children'))
    if (children.length) throw new Error(`the core still runs ${children.length} programs (${children.join(', ')})`)
    return 'the core runs no program'
  }

  // ---- the SSH case: the tools through the test-only direct call, the password window and the approval panel

  interface CallResult {
    text: string
    is_error: boolean
  }
  interface SshState {
    running: boolean
    sessions: number
    ssh_processes: number
    askpass_socket: boolean
  }
  const call = (tool: string, args: Record<string, unknown> = {}, second = false) =>
    invoke<CallResult>('selftest_tool_call', { tool, arguments: args, second })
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
  const sshState = () => invoke<SshState>('selftest_ssh_state')
  const dialog = (kind: string, ms = 30000) =>
    waitFor(`the password window asking ${kind}`, () => {
      const d = byId('prompt-dialog')
      return d && d.dataset.kind === kind ? d : null
    }, ms)
  const run = async (command: string, approval?: string) => {
    const r = await call('tmux_ssh_run', approval ? { command, approval } : { command })
    return { r, v: json(r) }
  }

  async function typePassword(password: string): Promise<string> {
    const d = await dialog('password')
    const text = byId('prompt-text')?.textContent ?? ''
    if (!/password/i.test(text)) throw new Error(`the question reads "${text}"`)
    const field = byId('prompt-field') as HTMLInputElement | null
    if (!field || field.type !== 'password') throw new Error('there is no hidden password field')
    await waitFor('the password field to have the keyboard', () => document.activeElement === field, 3000)
    field.value = password
    await approve(byId('prompt-submit'))
    if (field.value !== '') throw new Error('the field was not cleared when the answer was sent')
    await waitFor('the password window to close', () => byId('prompt-dialog') !== d || !byId('prompt-dialog'))
    if (JSON.stringify(services).includes(password)) throw new Error('the typed password is in the page state')
    return `"${text.trim()}"`
  }

  /** Waits for exactly one pending hold, opens the panel when asked, returns the hold's element. */
  async function oneHold(open: boolean): Promise<HTMLElement> {
    const count = await waitFor('the count on Approvals beside the menu', () => byId('bar-approvals-count'), 30000)
    if (count.textContent?.trim() !== '1') throw new Error(`the entry counts "${count.textContent?.trim()}"`)
    if (open) pressBeside('bar-approvals')
    const panel = await waitFor('the approval panel', () => {
      const p = byId('approvals-panel')
      return p && p.offsetParent !== null ? p : null
    })
    const holds = panel.querySelectorAll<HTMLElement>('[data-testid=hold]')
    if (holds.length !== 1) throw new Error(`${holds.length} holds in the panel`)
    return holds[0]
  }

  /** The host of a test target `account@host`: the container's address, `127.0.0.1` on Linux, the workstation's
   * address as the Windows VM reaches it (job-lr45). */
  function targetHost(target: { target: string }): string {
    return target.target.slice(target.target.lastIndexOf('@') + 1)
  }

  async function checkHold(hold: HTMLElement, files: number, host: string): Promise<string> {
    const outcome = hold.querySelector<HTMLElement>('[data-testid=hold-outcome]')
    const expected = tr('approvals.outcome.remove_files', { files: String(files), size: '§' }).split('§')[0]
    if (outcome?.dataset.kind !== 'remove_files' || !outcome.textContent?.trim().startsWith(expected)) {
      throw new Error(`the measured impact reads "${outcome?.textContent?.trim()}" (${outcome?.dataset.kind}), expected "${expected}…"`)
    }
    const origin = hold.querySelector('[data-testid=hold-origin]')?.textContent ?? ''
    if (!origin.includes(host)) throw new Error(`the origin reads "${origin}"`)
    if (!/\d+:\d\d/.test(hold.querySelector('[data-testid=hold-time]')?.textContent ?? '')) throw new Error('no time left is shown')
    const cancel = hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')
    await waitFor('Refuse to have the keyboard', () => document.activeElement === cancel, 3000)
    return `${outcome.textContent?.trim()}; ${origin.trim()}`
  }

  async function sshCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    const dir = '/tmp/partnerit-win/build'
    let held = ''

    await step('the workspace opens from the stored login and the tools start', async () => {
      await workspaceOpens()
      await waitForAsync('the services', async () => (await sshState()).running, 20000).catch(() => undefined)
      const st = await sshState()
      if (!st.running) throw new Error('the services did not start after the login')
      return JSON.stringify(st)
    })

    await step('connect: the password window asks for the unknown host key, accepted with the button', async () => {
      const pending = call('tmux_ssh_connect', { target: target.target, port: target.port })
      await dialog('host_key_unknown')
      const purpose = byId('prompt-purpose')?.textContent ?? ''
      const session = byId('prompt-session')?.textContent ?? ''
      if (!purpose.includes(targetHost(target)) || !purpose.includes(String(target.port))) throw new Error(`the window says it is for "${purpose}"`)
      if (!byId('prompt-fingerprint')?.textContent?.includes('SHA256:')) throw new Error('no fingerprint is shown')
      if (byId('prompt-field')) throw new Error('the host key question has a text field')
      await waitFor('Refuse to have the keyboard', () => document.activeElement === byId('prompt-refuse'), 3000)
      await approve(byId('prompt-accept'))
      const typed = await typePassword(target.password)
      const r = await pending
      const v = json(r)
      if (r.is_error || typeof v.session !== 'string') throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
      return `${session.trim()}; ${typed}; session ${v.session}`
    })

    await step('tmux_ssh_run uptime returns real output', async () => {
      const { r, v } = await run('uptime')
      if (r.is_error || !/load average/.test(String(v.output))) throw new Error(r.text.slice(0, 300))
      return String(v.output).trim()
    })

    await step('a second connect whose password question is cancelled fails and leaves nothing', async () => {
      const before = await sshState()
      const pending = call('tmux_ssh_connect', { target: target.target, port: target.port, twin: true })
      await dialog('password')
      byId('prompt-cancel')!.click()
      const r = await pending
      const v = json(r)
      if (!r.is_error || v.reason !== 'cancelled_by_user') throw new Error(`the call returned: ${r.text.slice(0, 300)}`)
      const after = await waitForAsync('the cancelled ssh to end', async () => {
        const st = await sshState()
        return st.ssh_processes === before.ssh_processes ? st : null
      }, 10000).catch(() => undefined)
      const st = after ?? (await sshState())
      if (st.sessions !== 1 || st.ssh_processes !== 1) throw new Error(`left: ${JSON.stringify(st)}`)
      return `${v.reason}; ${JSON.stringify(st)}`
    })

    await step('rm -rf is held and the panel shows its measured file count', async () => {
      const { r, v } = await run(`rm -rf ${dir}`)
      if (r.is_error || v.error !== 'held_for_approval') throw new Error(r.text.slice(0, 300))
      held = String(v.approval)
      const hold = await oneHold(true)
      return `${held}: ${await checkHold(hold, 7, targetHost(target))}`
    })

    await step('Refuse: the directory stays and the repeat with the approval id is refused', async () => {
      const hold = await oneHold(false)
      hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')!.click()
      await waitFor('the panel to be empty', () => byId('approvals-none') && !byId('approvals-count') && !byId('bar-approvals-count'))
      // The person decided the last held command: the panel closes by itself and the keyboard leaves it (job-9sdo).
      await waitFor('the panel to close by itself', () => !services.panelOpen && !byId('approvals-panel')?.getClientRects().length, 3000)
      if (byId('approvals-panel')?.contains(document.activeElement)) throw new Error('the keyboard stayed in the closed panel')
      const repeat = await run(`rm -rf ${dir}`, held)
      if (!repeat.r.is_error || !/cancel/i.test(repeat.r.text)) throw new Error(`the repeat returned: ${repeat.r.text.slice(0, 300)}`)
      const { v } = await run(`test -d ${dir} && echo STILL_THERE`)
      if (!String(v.output).includes('STILL_THERE')) throw new Error(`the directory is gone: ${JSON.stringify(v)}`)
      return 'refused; the directory is there'
    })

    await step('Approve: the repeat runs once and the directory is gone', async () => {
      const { r, v } = await run(`rm -rf ${dir}`)
      if (r.is_error || v.error !== 'held_for_approval') throw new Error(r.text.slice(0, 300))
      held = String(v.approval)
      if (byId('approvals-panel')?.offsetParent !== null) throw new Error('the panel was open; the indicator is not tested')
      const hold = await oneHold(true)
      await checkHold(hold, 7, targetHost(target))
      await approve(hold.querySelector<HTMLElement>('[data-testid=hold-approve]'))
      await waitFor('the panel to be empty and closed', () => byId('approvals-none') && !services.panelOpen)
      const repeat = await run(`rm -rf ${dir}`, held)
      if (repeat.r.is_error) throw new Error(`the approved repeat failed: ${repeat.r.text.slice(0, 300)}`)
      const { v: gone } = await run(`test -e ${dir} || echo GONE`)
      if (!String(gone.output).includes('GONE')) throw new Error(`the directory is still there: ${JSON.stringify(gone)}`)
      const second = await run(`rm -rf ${dir}`, held)
      if (!second.r.is_error) throw new Error('the approval was used twice')
      return `${held} used once`
    })

    await step('an answer to a menu is held, and the card shows the words of its entry beside the key', async () => {
      // The risky word comes from two pieces, so that typing the menu is not held itself.
      const menu = await call('tmux_ssh_send_raw', { text: "clear; printf '1) Show the state\\n5) %s system\\n\\nEnter an option: ' Reb\"\"oot; read x" })
      if (menu.is_error) throw new Error(`the menu was not started: ${menu.text.slice(0, 300)}`)
      await waitForAsync('the menu on the screen', async () => (/5\) Reboot system/.test((await call('tmux_ssh_capture')).text) ? true : null), 10000)
      const r = await call('tmux_ssh_send_raw', { text: '5' })
      if (r.is_error || json(r).error !== 'held_for_approval') throw new Error(`the answer returned: ${r.text.slice(0, 300)}`)
      const hold = await oneHold(true)
      const text = (id: string) => hold.querySelector(`[data-testid=${id}]`)?.textContent?.trim() ?? ''
      if (text('hold-menu-words') !== 'Reboot system') throw new Error(`the entry reads "${text('hold-menu-words')}"`)
      if (!text('hold-command').startsWith('5') || text('hold-command').includes('Reboot')) throw new Error(`what is sent reads "${text('hold-command')}"`)
      hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')!.click()
      await waitFor('the panel to be empty', () => byId('approvals-none') && !byId('bar-approvals-count'))
      const left = await call('tmux_ssh_keys', { keys: ['C-c'] })
      if (left.is_error) throw new Error(`the menu was not left: ${left.text.slice(0, 300)}`)
      const { v } = await run('echo "chosen:[$x]"')
      if (!String(v.output).includes('chosen:[]')) throw new Error(`the refused answer was typed: ${JSON.stringify(v)}`)
      return 'Reboot system; refused, nothing typed'
    })

    await step('logout ends the SSH layer and the tools are refused', async () => {
      byId('approvals-close')?.click()
      byId('logout-button')!.click()
      await loginScreenWith('logout')
      const st = await sshState()
      if (st.running || st.ssh_processes !== 0 || st.askpass_socket) throw new Error(`left after the logout: ${JSON.stringify(st)}`)
      const refused = await call('partnerit_status').then(() => null, (e) => (e as { code?: string }).code ?? String(e))
      if (refused !== 'services_stopped') throw new Error(`a tool call after the logout gave ${refused}`)
      await nothingLeftInTheCore()
      return JSON.stringify(st)
    })

    await step('a second login brings the tools back', async () => {
      await startLogin()
      await workspaceOpens()
      await waitForAsync('the services', async () => (await sshState()).running, 20000)
      const pending = call('tmux_ssh_connect', { target: target.target, port: target.port })
      await typePassword(target.password)
      const r = await pending
      if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
      const { r: e, v } = await run('echo AGAIN_$((2*3))')
      if (e.is_error || !String(v.output).includes('AGAIN_6')) throw new Error(e.text.slice(0, 300))
      return 'AGAIN_6'
    })
  }

  // ---- the sessions case: the sessions panel, the pause and the view of a session (work package 1.9)

  async function sessionsCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    let name = ''
    const row = () => document.querySelector<HTMLElement>('[data-testid=session-row]')
    const inRow = (id: string) => row()?.querySelector<HTMLElement>(`[data-testid=${id}]`) ?? null
    const rowButton = (id: string) => {
      const b = inRow(id) as HTMLButtonElement | null
      if (!b) throw new Error(`there is no ${id} button in the row`)
      return b
    }
    const callJson = async (tool: string, args: Record<string, unknown>, second = false) => {
      const r = await call(tool, args, second)
      return { r, v: json(r) }
    }
    const view = () => workspace.tabs.find((t) => t.view === name)
    const bufferText = () => bufferLines(view()!.session.term).join('\n')
    /** A key pressed in the view's terminal. xterm reads the old `keyCode`, so it is sent along. */
    const pressInView = (key: string, keyCode: number) => {
      const input = view()!.session.host!.querySelector<HTMLElement>('.xterm-helper-textarea')!
      input.focus()
      for (const t of ['keydown', 'keyup']) input.dispatchEvent(new KeyboardEvent(t, { key, code: key, keyCode, bubbles: true, cancelable: true }))
    }
    /** The view's frame made smaller than the session's 220 × 50 screen, whatever the size of the window. */
    const shrinkView = async () => {
      const host = view()!.session.host!
      host.style.flex = 'none'
      host.style.width = '480px'
      host.style.height = '260px'
      await waitFor('the view to be larger than its tab', () => view()!.session.extent.overflows && host.scrollHeight > host.clientHeight + 100)
      return host
    }
    const exists = async (path: string) => {
      const { v } = await callJson('tmux_ssh_run', { command: `test -e ${path} && echo YES || echo NO` })
      return { v, yes: String(v.output).includes('YES') }
    }

    await step('the workspace opens from the stored login and the tools start', async () => {
      await workspaceOpens()
      await waitForAsync('the services', async () => (await sshState()).running, 20000)
      return 'services running'
    })

    await step('the panel is empty before any session', async () => {
      pressTool('sessions-entry')
      await waitFor('the sessions panel', () => {
        const p = byId('sessions-panel')
        return p && p.offsetParent !== null ? p : null
      })
      if (!byId('sessions-none') || byId('sessions-none')!.textContent?.trim() !== tr('sessions.none')) throw new Error('the empty text is missing')
      if (byId('sessions-count')) throw new Error('the entry shows a count with no session')
      return `"${tr('sessions.none')}"`
    })

    await step('conversation A connects and runs a command: the panel shows the session, its holder and the last command', async () => {
      const pending = call('tmux_ssh_connect', { target: target.target, port: target.port })
      // The known-hosts file may already hold the container's key (the ssh case ran before): then there is no question.
      const d = await waitFor('a question of ssh', () => byId('prompt-dialog'), 30000)
      if (d.dataset.kind === 'host_key_unknown') {
        await approve(byId('prompt-accept'))
      } else if (d.dataset.kind !== 'password') {
        throw new Error(`unexpected question ${d.dataset.kind}`)
      }
      if (d.dataset.kind !== 'password') await dialog('password')
      await typePassword(target.password)
      const r = await pending
      const v = json(r)
      if (r.is_error || typeof v.session !== 'string') throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
      name = v.session
      const { r: e, v: out } = await callJson('tmux_ssh_run', { command: 'echo MARK_A_$((6*7))' })
      if (e.is_error || !String(out.output).includes('MARK_A_42')) throw new Error(e.text.slice(0, 300))
      const el = await waitFor('the session row', () => row())
      const text = (id: string) => inRow(id)?.textContent?.trim() ?? ''
      await waitFor('the holder of the row', () => inRow('session-holder')?.dataset.kind === 'selftest')
      if (inRow('session-holder')!.dataset.id !== 'conv-cor') throw new Error(`the holder is ${inRow('session-holder')!.dataset.id}`)
      if (!text('session-holder').includes(tr('sessions.holder.selftest', { id: 'conv-cor' }))) throw new Error(`holder text "${text('session-holder')}"`)
      if (text('session-host') !== 'partnerit-e2e-window') throw new Error(`host "${text('session-host')}"`)
      if (inRow('session-system')?.dataset.assigned !== 'false' || text('session-system') !== tr('sessions.systemNone')) throw new Error(`system "${text('session-system')}"`)
      if (text('session-account') !== tr('sessions.account', { account: 'tester' })) throw new Error(`account "${text('session-account')}"`)
      if (inRow('session-state')?.dataset.state !== 'READY') throw new Error(`state ${inRow('session-state')?.dataset.state}`)
      if (inRow('session-holder')!.dataset.control !== 'agent') throw new Error(`the row says "${text('session-state')}"`)
      await waitFor('the last command of A', () => inRow('session-last')?.dataset.state === 'ok')
      if (!text('session-last').includes('MARK_A_$((6*7))')) throw new Error(`last command "${text('session-last')}"`)
      if (!text('session-lease') || !/\d+:\d\d/.test(text('session-lease'))) throw new Error(`lease "${text('session-lease')}"`)
      if (byId('sessions-count')?.textContent?.trim() !== '1') throw new Error('the entry does not count the session')
      const state = JSON.stringify(services.sessions)
      if (state.includes('MARK_A_42') || state.includes(target.password)) throw new Error('output or the password is in the page state of the sessions')
      void el
      return `${name}: ${text('session-where')}`
    })

    await step('conversation B is refused with "held by another agent" and the panel still shows A', async () => {
      const { r, v } = await callJson('tmux_ssh_run', { session: name, command: 'touch /tmp/partnerit-sessions-b' }, true)
      if (!r.is_error || v.error !== 'held_by_other_conversation') throw new Error(r.text.slice(0, 300))
      await sleep(1200)
      if (inRow('session-holder')?.dataset.id !== 'conv-cor') throw new Error('the panel no longer shows A as the holder')
      return String(v.message).split('\n')[0]
    })

    await step('a background job of A is in the job bar until it ends', async () => {
      const { r, v } = await callJson('tmux_ssh_start', { command: 'sleep 3; echo JOB_DONE' })
      if (r.is_error) throw new Error(r.text.slice(0, 300))
      const job = await waitFor('the job in the bar', () => inRow('session-job'))
      if (!job.textContent?.includes('sleep 3')) throw new Error(`job "${job.textContent}"`)
      const w = await callJson('tmux_ssh_wait', { job: String(v.job), timeout_s: 30 })
      if (w.r.is_error || w.v.exit_code !== 0) throw new Error(w.r.text.slice(0, 300))
      await waitFor('the job to leave the bar', () => !inRow('session-job') && !inRow('session-jobs'))
      return `${v.job} shown and gone`
    })

    await step('Show opens the session read-only and keys typed in the page do not reach it', async () => {
      // The view is opened while a command of A is running (job-8vg.52): a late viewer must not break it.
      const running = callJson('tmux_ssh_run', { session: name, command: 'sleep 3; echo WATCHED_$((40+2))' })
      await sleep(800)
      rowButton('session-watch').click()
      const tab = await waitFor('the view tab', () => view())
      await waitFor('the view to run', () => {
        if (tab.session.state.status === 'error') throw new Error(`the view failed: ${JSON.stringify(tab.session.state.error)}`)
        return tab.session.state.status === 'running'
      })
      // The paint of a late view is the screen as it is now: the command typed before the view opened is on it (older
      // lines may have scrolled off the 50 rows).
      await waitFor('the session screen in the view', () => bufferText().includes('echo WATCHED_$((40+2))'))
      const watched = await running
      if (watched.r.is_error || !String(watched.v.output).includes('WATCHED_42') || watched.v.exit_code !== 0) {
        throw new Error(`the command running while the view opened did not finish: ${watched.r.text.slice(0, 300)}`)
      }
      await waitFor('the output of that command in the view', () => bufferText().includes('WATCHED_42'))
      const bar = await waitFor('the view bar', () => byId('view-bar'))
      if (bar.dataset.writable !== 'false' || !byId('view-readonly')) throw new Error('the view is not shown as read-only')
      if (byId('view-readonly')!.textContent?.trim() !== tr('sessions.view.readonly', { name })) throw new Error('the read-only text differs')
      if (tab.session.term.cols !== 220 || tab.session.term.rows !== 50) throw new Error(`the view is ${tab.session.term.cols}x${tab.session.term.rows}, not the session's size`)
      type(tab.session, 'touch /tmp/partnerit-sessions-nopause\r')
      // The page does not send it; ask Rust directly as well: the place that keeps keys off an unpaused session.
      const refused = await api.input(tab.session.id!, 'touch /tmp/partnerit-sessions-nopause\r').then(() => null, (e) => (e as { code?: string }).code ?? String(e))
      if (refused !== 'session_not_paused') throw new Error(`terminal_input gave ${refused}`)
      await sleep(1500)
      const probe = await exists('/tmp/partnerit-sessions-nopause')
      if (probe.yes) throw new Error('keys typed while the agents may use the session reached it')
      return 'read-only; the typed text and the direct input did not arrive'
    })

    await step('read-only and larger than its tab, the view scrolls by Page Down and the arrows, and nothing reaches the session', async () => {
      const host = await shrinkView()
      await waitFor('the hint about the arrow keys', () => byId('view-scrolls'))
      const prompt = lastNonEmpty(view()!.session.term)
      host.scrollTo(0, 0)
      pressInView('PageDown', 34)
      const down = host.scrollTop
      if (down <= 0) throw new Error('Page Down did not scroll the view')
      pressInView('ArrowUp', 38)
      const up = host.scrollTop
      if (up >= down) throw new Error(`Arrow Up did not scroll the view back (${down} -> ${up})`)
      // At a prompt Arrow Up would bring the last command back: the line must stay as it was.
      await sleep(1500)
      const after = lastNonEmpty(view()!.session.term)
      if (after !== prompt) throw new Error(`the key reached the session: "${prompt}" became "${after}"`)
      host.style.cssText = ''
      return `0 -> ${down} -> ${up}; the prompt line is still "${after}"`
    })

    await step('Take control marks the session and refuses A, while tmux_ssh_status still works', async () => {
      rowButton('session-pause').click()
      await waitFor('the paused mark', () => inRow('session-paused'))
      if (!row()!.classList.contains('paused')) throw new Error('the row is not marked as paused')
      if (inRow('session-paused')!.textContent?.trim() !== tr('sessions.paused')) throw new Error('the paused text differs')
      if (inRow('session-state')!.textContent?.trim() !== tr('sessions.control.you')) throw new Error(`the paused row says "${inRow('session-state')!.textContent?.trim()}"`)
      const { r, v } = await callJson('tmux_ssh_run', { command: 'touch /tmp/partnerit-sessions-paused' })
      // A pause is a normal answer since job-mltw (nothing is sent; the first line says so), not an error.
      if (r.is_error || !r.text.startsWith('NOT SENT') || v.error !== 'paused_by_user' || v.state !== 'PAUSED_BY_USER') throw new Error(r.text.slice(0, 300))
      if (!/another route/.test(String(v.message)) || !/later/.test(String(v.message))) throw new Error(`message: ${v.message}`)
      const st = await callJson('tmux_ssh_status', {})
      if (st.r.is_error || st.v.paused_by_user !== true) throw new Error(st.r.text.slice(0, 300))
      return `${v.error}; status ${st.v.state}, paused_by_user ${st.v.paused_by_user}`
    })

    await step('while paused the view is writable and typed text reaches the session', async () => {
      const tab = view()!
      await waitFor('the writable view', () => byId('view-bar')?.dataset.writable === 'true' && byId('view-writable'))
      if (byId('view-writable')!.textContent?.trim() !== tr('sessions.view.writable', { name })) throw new Error('the writable text differs')
      type(tab.session, 'touch /tmp/partnerit-sessions-user\r')
      await waitFor('the typed command on the screen', () => bufferText().includes('touch /tmp/partnerit-sessions-user'))
      await api.input(tab.session.id!, 'echo DIRECT_$((6*7))\r')
      await waitFor('its output', () => bufferLines(tab.session.term).some((l) => l.trim() === 'DIRECT_42'))
      return 'typed text and a direct input ran'
    })

    await step('while paused the same arrow goes to the session and does not scroll the view', async () => {
      const { session } = view()!
      const host = await shrinkView()
      if (byId('view-scrolls')) throw new Error('the bar still says that the arrow keys scroll')
      // The screen full, so that the prompt is on its last row and there is room to scroll up; `true` is the last command.
      type(session, 'seq 1 60\r')
      await waitFor('the filled screen', () => hasLine(session.term, '60') && atPrompt(session.term))
      type(session, 'true\r')
      await waitFor('a free prompt', () => bufferLines(session.term).some((l) => /[$#] true$/.test(l.trim())) && atPrompt(session.term))
      // Typing brings the cursor into view; what follows it is over before the key is pressed.
      await waitFor('the view to show the prompt', () => host.scrollTop > 0)
      await sleep(1500)
      const at = { x: host.scrollLeft, y: host.scrollTop }
      pressInView('ArrowUp', 38)
      const line = await waitFor('the last command back at the prompt', () => (/[$#] true$/.test(lastNonEmpty(session.term)) ? lastNonEmpty(session.term) : null), 10000)
      if (host.scrollLeft !== at.x || host.scrollTop !== at.y) throw new Error(`the view scrolled from ${at.x},${at.y} to ${host.scrollLeft},${host.scrollTop}`)
      // The line is emptied again: A gets a free prompt back.
      type(session, '\x15')
      await waitFor('the empty prompt', () => atPrompt(session.term))
      host.style.cssText = ''
      return `"${line}"; the view stayed at ${at.x},${at.y}`
    })

    await step('Give back control lets A run again, and the result says the prompt was checked', async () => {
      byId('view-hand-back')!.click()
      await waitFor('the pause to end', () => !inRow('session-paused') && byId('view-bar')?.dataset.writable === 'false')
      if (!inRow('session-pause')) throw new Error('the row offers no Take control after it was given back')
      const user = await exists('/tmp/partnerit-sessions-user')
      if (!user.yes) throw new Error(`the file the user created is missing: ${JSON.stringify(user.v)}`)
      if (!String(user.v.notes ?? '').includes('the user had this session')) throw new Error(`no note after the hand back: ${JSON.stringify(user.v)}`)
      const nopause = await exists('/tmp/partnerit-sessions-nopause')
      if (nopause.yes) throw new Error('the text typed while not paused arrived')
      const paused = await exists('/tmp/partnerit-sessions-paused')
      if (paused.yes) throw new Error('a command arrived while the session was paused')
      const b = await exists('/tmp/partnerit-sessions-b')
      if (b.yes) throw new Error('the refused command of B arrived')
      return String(user.v.notes)
    })

    await step("a question of a session whose tab is in another window is that window's alone, and comes back with the tab", async () => {
      const key = view()!.key
      const core = tabCore(view()!)
      const placed = () => elsewhereTab(core, { kind: 'ssh', session: name })
      void moveTab(key, 'new')
      const there = await waitFor('the view in a window of its own', () => (/^tab-\d+$/.test(placed()?.window ?? '') ? placed()! : null), 30000)
      await waitFor('the view to leave the main window', () => !view())
      const pending = call('tmux_ssh_su', { session: name, account: 'root', purpose: 'window test' })
      const question = await waitFor('the question of su', () => heard.questions.find((q) => q.kind === 'su_password' && q.session === name), 30000)
      await waitFor('the mark that a question waits elsewhere', () => byId('bar-windows')?.classList.contains('tool-asks'))
      // The other window has had the time to ask it. Here it is not asked, and an answer from here is refused.
      await sleep(1500)
      if (byId('prompt-dialog') || services.prompts.questions.length) throw new Error('the main window asks it too')
      const claim = await tabWindowsApi.claim('ssh', question.id, there.id, core)
      if (claim.mine || claim.window !== there.window) throw new Error(`the question is held by ${JSON.stringify(claim)}`)
      const refused = await api.promptAnswer(question.id, 'cancel', undefined, core ?? undefined).then(() => null, (e) => (e as { code?: string }).code ?? String(e))
      if (refused !== 'question_elsewhere') throw new Error(`an answer from the main window gave ${refused}`)
      byId('bar-windows')!.click()
      ;(await waitFor('the entry that brings the tabs back', () => byId('tabs-bring-back'))).click()
      await waitFor('the view back in the main window', () => view()?.session.state.status === 'running', 30000)
      await dialog('su_password')
      if (document.querySelectorAll('[data-testid=prompt-dialog]').length !== 1) throw new Error('the question is shown more than once')
      byId('prompt-cancel')!.click()
      const r = await pending
      await waitFor('the question to go', () => !byId('prompt-dialog'))
      return `${there.window}; ${r.text.split('\n')[0].slice(0, 160)}`
    })

    await step('Disconnect asks first, then ends the session and leaves nothing', async () => {
      pressInRowMenu(row(), 'session-disconnect')
      const confirm = await waitFor('the confirmation', () => byId('confirm-disconnect'))
      byId('confirm-cancel')!.click()
      await waitFor('the confirmation to close', () => !byId('confirm-disconnect'))
      if (!row()) throw new Error('Cancel disconnected the session')
      pressInRowMenu(row(), 'session-disconnect')
      await waitFor('the confirmation again', () => byId('confirm-disconnect'))
      await approve(byId('confirm-ok'))
      void confirm
      await waitFor('the row to go', () => !row() && byId('sessions-none'))
      if (byId('sessions-count')) throw new Error('the entry still counts a session')
      await waitFor('the view to say the session ended', () => byId('view-gone') || view()?.session.state.status === 'ended')
      const after = await callJson('tmux_ssh_run', { command: 'true' })
      if (!after.r.is_error) throw new Error('a run after the disconnect succeeded')
      await closeTab(view()!.key)
      const st = await waitForAsync('nothing left of ssh', async () => {
        const s = await sshState()
        return s.sessions === 0 && s.ssh_processes === 0 ? s : null
      }, 10000)
      return JSON.stringify(st)
    })
  }

  // ---- the audit case: the audit view over the records of real calls (work package 1.8b)

  async function auditCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    const dir = '/tmp/partnerit-audit-dir'
    // A visibly fake token, assembled at run time so that the repository holds no secret-shaped literal.
    const stem = ['FaKe0ExAmPlE1q7W', '9z2X'].join('')
    const token = ['gh', 'p_', stem, 'auditCaseAbc0001'].join('')
    const out: Record<string, unknown> = {}
    report.audit = out
    let name = ''
    const rows = () => [...document.querySelectorAll<HTMLElement>('[data-testid=audit-row]')]
    const cell = (row: HTMLElement, id: string) => row.querySelector<HTMLElement>(`[data-testid=${id}]`)?.textContent?.trim() ?? ''
    const seqOf = (row: HTMLElement) => Number(row.dataset.seq)
    const viewShown = () => {
      const v = byId('audit-view')
      return v && v.offsetParent !== null ? v : null
    }
    const settled = () => !audit.loading
    const setSelect = (id: string, value: string) => {
      const el = byId(id) as HTMLSelectElement
      el.value = value
      el.dispatchEvent(new Event('change', { bubbles: true }))
    }
    /** Reads every older page, as a user pressing "Load older" would. */
    async function loadAll(): Promise<void> {
      for (let i = 0; i < 200; i++) {
        await waitFor('the list to settle', settled)
        const older = byId('audit-older') as HTMLButtonElement | null
        if (!older) return
        older.click()
        await sleep(30)
      }
      throw new Error('"Load older" never ended')
    }
    const resetFilters = async () => {
      byId('audit-filter-reset')!.click()
      await sleep(50)
      await waitFor('the list to settle', settled)
    }
    /** A changed filter takes effect by itself (job-7qhx.21): waits until the bar counts `n` filters and the list is read. */
    const filtersApplied = async (n: number) => {
      await waitFor(`the bar to count ${n} filter(s) in effect`, () => byId('audit-filter-state')?.dataset.applied === String(n), 3000)
      await sleep(100)
      await waitFor('the list to settle', settled)
    }
    /** The names a session's rows show: a session is renamed once after its login, and its key stays. */
    const sessionNames = (keys: string[]) => {
      const names = new Set<string>([name, ...keys])
      for (const s of audit.facets?.sessions ?? []) if (s.keys.some((k) => keys.includes(k))) names.add(s.name)
      return names
    }
    const kindLabel = (kind: string) => tr(`audit.kind.${kind}`)
    const rowOfKind = (kind: string) => rows().find((r) => r.dataset.kind === kind)

    await step('the workspace opens from the stored login and the tools start', async () => {
      await workspaceOpens()
      await waitForAsync('the services', async () => (await sshState()).running, 20000)
      return 'services running'
    })

    await step('a connect, a command, a held command that is cancelled, and a command with a fake secret that runs', async () => {
      const pending = call('tmux_ssh_connect', { target: target.target, port: target.port })
      const d = await waitFor('a question of ssh', () => byId('prompt-dialog'), 30000)
      if (d.dataset.kind === 'host_key_unknown') await approve(byId('prompt-accept'))
      else if (d.dataset.kind !== 'password') throw new Error(`unexpected question ${d.dataset.kind}`)
      if (d.dataset.kind !== 'password') await dialog('password')
      await typePassword(target.password)
      const connected = json(await pending)
      if (typeof connected.session !== 'string') throw new Error(`connect failed: ${JSON.stringify(connected).slice(0, 300)}`)
      name = connected.session
      const echo = await run('echo AUDIT_$((6*7))')
      if (echo.r.is_error || !String(echo.v.output).includes('AUDIT_42')) throw new Error(echo.r.text.slice(0, 300))
      const made = await run(`mkdir -p ${dir}/sub && touch ${dir}/sub/a ${dir}/sub/b`)
      if (made.r.is_error) throw new Error(made.r.text.slice(0, 300))
      const held = await run(`rm -rf ${dir}`)
      if (held.r.is_error || held.v.error !== 'held_for_approval') throw new Error(held.r.text.slice(0, 300))
      const hold = await oneHold(true)
      hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')!.click()
      await waitFor('the panel to be empty', () => byId('approvals-none') && !byId('approvals-count') && !byId('bar-approvals-count'))
      byId('approvals-close')!.click()
      const secret = await run(`echo ${token}`)
      if (secret.r.is_error || secret.r.text.includes(token)) throw new Error(`the command with the fake secret returned: ${secret.r.is_error ? 'an error' : 'its value'}`)
      // One that the guard does refuse: it would end the session's shell.
      const refused = await run('exit')
      if (!refused.r.is_error) throw new Error('the command that ends the shell was not refused')
      return `session ${name}; held ${String(held.v.approval)} cancelled; the secret command ran; exit refused`
    })

    await step('the Audit button opens a full-width view; the records are newest first with readable kinds', async () => {
      pressTool('audit-entry')
      const view = await waitFor('the audit view', viewShown)
      if (view.getBoundingClientRect().width < window.innerWidth - 2) throw new Error(`the view is ${view.getBoundingClientRect().width} px wide in a ${window.innerWidth} px window`)
      await waitFor('records', () => rows().length >= 10 && settled())
      const seqs = rows().map(seqOf)
      if (seqs.some((s, i) => i > 0 && s >= seqs[i - 1])) throw new Error(`the rows are not newest first: ${seqs.slice(0, 12).join(', ')}`)
      for (const row of rows()) {
        const kind = row.dataset.kind!
        const expected = i18n.global.te(`audit.kind.${kind}`, lang) ? kindLabel(kind) : kind
        if (cell(row, 'audit-toggle') !== expected) throw new Error(`the kind ${kind} reads "${cell(row, 'audit-toggle')}", expected "${expected}"`)
      }
      for (const kind of ['tool_call_started', 'tool_call_finished', 'approval_requested', 'ssh_command_blocked', 'secret_detected', 'ssh_command_sent']) {
        if (!rowOfKind(kind)) throw new Error(`no row of kind ${kind} in the first page`)
      }
      const started = rows().find((r) => r.dataset.kind === 'tool_call_started' && cell(r, 'audit-summary').includes('AUDIT_'))
      if (!started) throw new Error('the echo call is not listed')
      if (rowOfKind('approval_requested')!.dataset.outcome !== 'held') throw new Error('the held command does not show its outcome')
      if (rowOfKind('ssh_command_blocked')!.dataset.outcome !== 'refused') throw new Error('the refused command does not show its outcome')
      if (cell(rowOfKind('ssh_command_blocked')!, 'audit-outcome') !== tr('audit.outcome.refused')) throw new Error('the outcome text differs')
      if (cell(started, 'audit-who') !== tr('audit.who.agentUnknown', { id: 'conv-cor' })) throw new Error(`who reads "${cell(started, 'audit-who')}"`)
      // The command ran in the session, so its record names the server: the container's address with its port.
      const server = cell(rowOfKind('ssh_command_sent')!, 'audit-server')
      const host = target.target.split('@').pop()!
      if (server !== `${host}:${target.port}`) throw new Error(`the server of a sent command reads "${server}", expected "${host}:${target.port}"`)
      return `${rows().length} rows, newest ${seqs[0]}; server ${server}; view ${Math.round(view.getBoundingClientRect().width)} px wide`
    })

    await step('the filter by session narrows the list; the counts go to the script', async () => {
      await loadAll()
      const total = rows().length
      await waitFor('the session in the filter', () => (byId('audit-filter-session') as HTMLSelectElement).querySelector(`option[value="${name}"]`))
      setSelect('audit-filter-session', name)
      // Choosing an option is enough: there is no button that applies it.
      await filtersApplied(1)
      await waitFor('rows of the session', () => rows().length > 0)
      await loadAll()
      const keys = audit.facets?.sessions.find((s) => s.name === name)?.keys ?? []
      const n = rows().length
      if (n >= total) throw new Error(`the session filter shows ${n} of ${total} rows`)
      const known = sessionNames(keys)
      for (const r of rows()) {
        const s = r.dataset.session ?? ''
        if (!known.has(s)) throw new Error(`a row of session "${s}" in the list of ${name}`)
      }
      Object.assign(out, { session: name, session_keys: keys, session_rows: n, session_max_seq: seqOf(rows()[0]), unfiltered_rows: total })
      return `${n} of ${total} rows for ${name} (${keys.length} session key(s))`
    })

    await step('the filter by kind narrows the list; the counts go to the script', async () => {
      await resetFilters()
      const kinds = ['approval_requested', 'ssh_command_blocked']
      for (const k of kinds) {
        const box = await waitFor(`the ${k} checkbox`, () => byId(`audit-kind-${k}`) as HTMLInputElement | null)
        box.click()
      }
      await filtersApplied(1)
      await loadAll()
      const found = new Set(rows().map((r) => r.dataset.kind))
      if (found.size !== 2 || !kinds.every((k) => found.has(k))) throw new Error(`kinds in the list: ${[...found].join(', ')}`)
      Object.assign(out, { kinds, kinds_rows: rows().length, kinds_max_seq: seqOf(rows()[0]) })
      await resetFilters()
      return `${String(out.kinds_rows)} rows of ${kinds.join(' and ')}`
    })

    await step('an expanded row shows every field of the record and its raw JSON', async () => {
      await resetFilters()
      const blocked = await waitFor('a blocked command row', () => rowOfKind('ssh_command_blocked'))
      blocked.querySelector<HTMLButtonElement>('[data-testid=audit-toggle]')!.click()
      const detail = await waitFor('the detail', () => document.querySelector<HTMLElement>(`[data-testid=audit-detail][data-seq="${blocked.dataset.seq}"]`))
      const field = (k: string) => detail.querySelector<HTMLElement>(`[data-field="${k}"]`)?.textContent?.trim()
      for (const k of ['seq', 'ts', 'kind', 'conversation', 'session', 'data.rule', 'data.send', 'data.category', 'prev', 'hash']) {
        if (field(k) === undefined) throw new Error(`the field ${k} is not shown`)
      }
      const raw = JSON.parse(detail.querySelector('[data-testid=audit-json]')!.textContent ?? '')
      if (String(raw.seq) !== field('seq') || raw.kind !== field('kind') || raw.data.rule !== field('data.rule') || raw.hash !== field('hash')) {
        throw new Error('the raw JSON and the fields differ')
      }
      if (JSON.stringify(raw).includes(token)) throw new Error('the record holds the fake secret')
      blocked.querySelector<HTMLButtonElement>('[data-testid=audit-toggle]')!.click()
      await waitFor('the detail to close', () => !document.querySelector(`[data-testid=audit-detail][data-seq="${blocked.dataset.seq}"]`))
      return `seq ${raw.seq}, rule ${raw.data.rule}`
    })

    await step('the secret row shows the rule, the route and what it reached, and the fake secret is nowhere in the page', async () => {
      const box = await waitFor('the secret_detected checkbox', () => byId('audit-kind-secret_detected') as HTMLInputElement | null)
      box.click()
      await filtersApplied(1)
      if (rows().some((r) => r.dataset.kind !== 'secret_detected')) throw new Error('the kind filter shows other kinds')
      const row = await waitFor('a secret row', () => rows().find((r) => r.dataset.kind === 'secret_detected'))
      if (!row.querySelector('[data-testid=audit-secret-badge]')) throw new Error('the secret row is not marked')
      row.querySelector<HTMLButtonElement>('[data-testid=audit-toggle]')!.click()
      const detail = await waitFor('the detail', () => document.querySelector<HTMLElement>(`[data-testid=audit-detail][data-seq="${row.dataset.seq}"]`))
      const rule = detail.querySelector<HTMLElement>('[data-field="data.rule"]')?.textContent?.trim() ?? ''
      const route = detail.querySelector<HTMLElement>('[data-field="data.route"]')?.textContent?.trim() ?? ''
      if (!rule) throw new Error('the record has no rule')
      const summary = cell(row, 'audit-summary')
      if (!summary.includes(rule) || !summary.includes(tr(`audit.route.${route}`))) throw new Error(`the summary reads "${summary}"`)
      if (!detail.querySelector('[data-field="data.reached"]')) throw new Error('what the secret reached is not shown')
      const html = document.documentElement.outerHTML
      if (html.includes(token) || html.includes(stem)) throw new Error('the fake secret is in the page')
      if (JSON.stringify(audit).includes(stem) || JSON.stringify(services).includes(stem)) throw new Error('the fake secret is in the page state')
      out.secret_rule = rule
      out.secret_route = route
      return `rule ${rule}, route ${route}: "${summary}"`
    })

    await step('a record appended while the view is open appears without reopening; scrolled down, it waits behind a button', async () => {
      await resetFilters()
      const top = seqOf(rows()[0])
      const first = await run('echo AUDIT_LIVE_$((3*5))')
      if (first.r.is_error) throw new Error(first.r.text.slice(0, 200))
      const appeared = await waitFor('the new row', () => rows().find((r) => r.dataset.kind === 'tool_call_started' && cell(r, 'audit-summary').includes('AUDIT_LIVE_')), POLL_MS * 4 + 3000)
      if (seqOf(appeared) <= top) throw new Error('the new row is older than the top row')
      if (byId('audit-view')!.style.display === 'none') throw new Error('the view was closed')
      // Scrolled down: the user's list does not jump; the new records wait behind a button.
      audit.following = false
      const before = rows().map(seqOf)
      const second = await run('echo AUDIT_WAIT_$((4*5))')
      if (second.r.is_error) throw new Error(second.r.text.slice(0, 200))
      const waiting = await waitFor('the waiting button', () => byId('audit-waiting'), POLL_MS * 4 + 3000)
      if (rows().map(seqOf).join() !== before.join()) throw new Error('the list changed while the user was scrolled down')
      waiting.click()
      await waitFor('the waiting records in the list', () => rows().some((r) => cell(r, 'audit-summary').includes('AUDIT_WAIT_')))
      audit.following = true
      return `new row ${appeared.dataset.seq} after top ${top}; poll every ${POLL_MS} ms`
    })

    await step("the sessions panel's Audit action opens the view filtered to the session", async () => {
      closeViewTab('audit')
      await waitFor('the view to close', () => !viewShown())
      await resetFilters()
      pressTool('sessions-entry')
      await waitFor('the sessions panel', () => {
        const p = byId('sessions-panel')
        return p && p.offsetParent !== null ? p : null
      })
      const row = await waitFor('the session\'s row', () => document.querySelector<HTMLElement>('[data-testid=session-row]'))
      pressInRowMenu(row, 'session-audit')
      await waitFor('the audit view', viewShown)
      if (byId('sessions-panel')!.offsetParent !== null) throw new Error('the sessions panel stayed open over the table')
      await waitFor('the session filter', () => (byId('audit-filter-session') as HTMLSelectElement).value === name)
      await waitFor('rows of the session', () => rows().length > 0 && settled())
      const keys = audit.facets?.sessions.find((s) => s.name === name)?.keys ?? []
      const known = sessionNames(keys)
      for (const r of rows()) {
        const s = r.dataset.session ?? ''
        if (!known.has(s)) throw new Error(`a row of session "${s}"`)
      }
      return `${rows().length} rows of ${name}`
    })

    await step('the session ends and the integrity line says verified', async () => {
      await resetFilters()
      const end = await call('tmux_ssh_disconnect', { session: name })
      if (end.is_error) throw new Error(end.text.slice(0, 200))
      await waitForAsync('nothing left of ssh', async () => {
        const s = await sshState()
        return s.sessions === 0 && s.ssh_processes === 0 ? s : null
      }, 10000)
      // The live update shows the end of the session; then the log is not changing any more (apart from the
      // application's own end records after the report).
      await waitFor('the end of the session in the list', () => rows().some((r) => r.dataset.kind === 'session_closed'), POLL_MS * 4 + 3000)
      await sleep(POLL_MS + 500)
      byId('audit-verify')!.click()
      // The click starts the check at once; the line follows on the next render, so wait for the check itself.
      const line = await waitFor('the integrity line', () => {
        const l = byId('audit-integrity')
        return !audit.verify.running && l && l.dataset.state !== 'running' && l.dataset.state !== 'idle' ? l : null
      })
      const result = audit.verify.result
      if (line.dataset.state !== 'ok' || !result?.ok) throw new Error(`the integrity line reads "${line.textContent?.trim()}" (${line.dataset.state})`)
      const expected = tr('audit.integrity.ok', { count: result.count, head: result.last_hash })
      if (line.textContent?.trim() !== expected) throw new Error(`the integrity line reads "${line.textContent?.trim()}", expected "${expected}"`)
      out.verify = { count: result.count, last_seq: result.last_seq, last_hash: result.last_hash }
      return line.textContent!.trim()
    })
  }

  // ---- the incident and synchronisation cases (work package 5.5)

  const emptyFilter = { conversation: null, sessions: [], session_keys: [], servers: [], kinds: [], outcomes: [], text: null, from: null, to: null }
  /** The newest record of the audit log, as the audit view reads it. */
  const auditHead = async () => (await api.auditPage(emptyFilter, null, 1, null)).head_seq
  const incidentRows = () => [...document.querySelectorAll<HTMLElement>('[data-testid=incident-row]')]
  const incidentCell = (row: HTMLElement, id: string) => row.querySelector<HTMLElement>(`[data-testid=${id}]`)?.textContent?.trim() ?? ''
  const incidentsShown = () => {
    const v = byId('incidents-view')
    return v && v.offsetParent !== null ? v : null
  }
  /** The first characters of the user's id, as the account bar and the inbox show it. */
  const me = () => app.state?.account?.id ?? ''
  const myLabel = () => app.state?.account?.name || me()

  /** The filter is a pair of buttons (the redesign of job-4l4): press one and check that it, and only it, is pressed. */
  const setFilter = async (value: 'open' | 'all') => {
    const button = byId(`incidents-filter-${value}`) as HTMLButtonElement | null
    if (!button) throw new Error(`there is no "${value}" button in the incidents filter`)
    button.click()
    await waitFor(`the "${value}" filter to be pressed`, () => button.getAttribute('aria-pressed') === 'true')
    const other = byId(`incidents-filter-${value === 'open' ? 'all' : 'open'}`)
    if (other?.getAttribute('aria-pressed') !== 'false') throw new Error('both filter buttons read as pressed')
    if (byId('incidents-filter')?.dataset.value !== value) throw new Error(`the filter group reads ${byId('incidents-filter')?.dataset.value}`)
  }

  /** Connects to the container like a user: the host key (the first time) and the password. Returns the session. */
  async function connectSsh(target: { target: string; port: number; password: string }): Promise<string> {
    const pending = call('tmux_ssh_connect', { target: target.target, port: target.port })
    const d = await waitFor('a question of ssh', () => byId('prompt-dialog'), 30000)
    if (d.dataset.kind === 'host_key_unknown') await approve(byId('prompt-accept'))
    else if (d.dataset.kind !== 'password') throw new Error(`unexpected question ${d.dataset.kind}`)
    if (d.dataset.kind !== 'password') await dialog('password')
    await typePassword(target.password)
    const connected = json(await pending)
    if (typeof connected.session !== 'string') throw new Error(`connect failed: ${JSON.stringify(connected).slice(0, 300)}`)
    return connected.session
  }

  async function servicesRunning(): Promise<string> {
    await workspaceOpens()
    await waitForAsync('the services', async () => (await sshState()).running, 20000)
    return 'services running'
  }

  // ---- the incidents cases: the inbox, the decisions, the restart and the logout

  async function incidentsCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    // Visibly fake tokens, assembled at run time so that the repository holds no secret-shaped literal. The second is
    // typed to the remote shell in pieces, so that only its output holds it whole.
    const stem = ['FaKe0ExAmPlE1q7W', '9z2X'].join('')
    // The first token has the checksum of a classic GitHub token (the last 6 characters are the CRC-32 of the 30 before
    // them in base 62), computed here, so the window finds its format `valid`. The second has 40 characters instead
    // of 36, so nothing can be said about its format (`unknown`).
    const crc32 = (text: string) => {
      let crc = 0xffffffff
      for (const ch of text) {
        crc ^= ch.charCodeAt(0)
        for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
      }
      return (crc ^ 0xffffffff) >>> 0
    }
    const base62 = (n: number) => {
      const digits = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
      let out = ''
      do {
        out = digits[n % 62] + out
        n = Math.floor(n / 62)
      } while (n > 0)
      return out
    }
    const random1 = stem + 'incidentCa'
    const token1 = ['gh', 'p_', random1, base62(crc32(random1)).padStart(6, '0')].join('')
    const pieces = ['IncFake0Xq7', 'ZpL2mN8vB4', 'cR6tY1wQ9e', 'D5kS3Zm4T']
    const token2 = ['gh', 'p_', ...pieces].join('')
    /** The first characters tell the kind of a token and are the same in every one: the rule marks what follows them. */
    const KIND = 4
    const out: Record<string, unknown> = {}
    report.incidents = out
    let name = ''
    /** The page without the one place that may hold a secret: the original lines in the row of an open incident. */
    const noSecret = (where: string) => {
      const page = document.documentElement.cloneNode(true) as HTMLElement
      for (const e of page.querySelectorAll('[data-testid=incident-row][data-state=open] [data-testid=incident-evidence][data-state=original] [data-testid=incident-excerpt]')) e.remove()
      const html = page.outerHTML
      for (const x of [token1, token2, stem, pieces.slice(0, 2).join('')]) {
        if (html.includes(x)) throw new Error(`a fake secret is in the page (${where})`)
      }
      const state = JSON.stringify({ inbox, services })
      if (state.includes(stem) || state.includes(token2)) throw new Error(`a fake secret is in the page state (${where})`)
    }
    /** The marked value of an incident as the person reads it, without the words for screen readers. */
    const shownValue = (id: string | undefined) => {
      const marks = [...(incidentRows().find((r) => r.dataset.id === id)?.querySelectorAll('[data-testid=incident-value]') ?? [])]
      return marks.map((m) => [...m.childNodes].filter((n) => !(n instanceof HTMLElement && n.classList.contains('visually-hidden'))).map((n) => n.textContent).join('')).join('\n')
    }
    const entryCount = () => byId('bar-incidents-count')?.textContent?.trim() ?? ''

    await step('the workspace opens from the stored login and the tools start', servicesRunning)

    await step('a command with a fake secret runs through the tool path and the entry counts one open incident', async () => {
      name = await connectSsh(target)
      const ran = await run(`echo ${token1}`)
      if (ran.r.is_error || ran.r.text.includes(token1)) throw new Error(`the command with the fake secret returned: ${ran.r.is_error ? 'an error' : 'its value'}`)
      await waitFor('one open incident on the entry', () => entryCount() === '1')
      const list = (await api.incidentsList('open')).incidents
      if (list.length !== 1 || list[0].command !== 'ran') throw new Error(`the incidents say ${list.map((i) => i.command).join(', ')}`)
      return `session ${name}`
    })

    await step('the inbox lists it with its rule, who, where, what it reached and its state, the value stands in its lines and nowhere else', async () => {
      pressTool('incidents-entry')
      await waitFor('the incidents view', incidentsShown)
      const row = await waitFor('the incident row', () => (incidentRows().length === 1 ? incidentRows()[0] : null))
      const rule = row.dataset.rule ?? ''
      if (!rule || incidentCell(row, 'incident-rule') !== rule) throw new Error(`the rule cell reads "${incidentCell(row, 'incident-rule')}", the row says "${rule}"`)
      // An open incident offers its two decisions, each with what follows from it, and no state yet.
      const decisions = (['confirm', 'dismiss'] as const).map((d) => {
        const button = row.querySelector<HTMLElement>(`[data-testid=incident-${d}]`)
        return `${button?.textContent?.trim()}: ${button?.nextElementSibling?.textContent?.trim()}`
      })
      const said = (['confirm', 'dismiss'] as const).map((d) => `${tr(`incidents.choice.${d}.name`)}: ${tr(`incidents.choice.${d}.then`)}`)
      if (row.dataset.state !== 'open' || decisions.join() !== said.join() || row.querySelector('[data-testid=incident-state]')) {
        throw new Error(`the row is ${row.dataset.state} and offers "${decisions.join()}"`)
      }
      const who = incidentCell(row, 'incident-who')
      if (who !== tr('incidents.who.agentUnknown', { id: 'conv-cor' })) throw new Error(`who reads "${who}"`)
      const where = incidentCell(row, 'incident-where')
      if (!where.includes(tr('audit.route.command')) || !/ssh-[0-9a-f]{12}\b/.test(where)) throw new Error(`where reads "${where}"`)
      const reached = incidentCell(row, 'incident-reached')
      if (!/:/.test(reached) || incidentCell(row, 'incident-times') !== '1') throw new Error(`reached "${reached}", times "${incidentCell(row, 'incident-times')}"`)
      // The value has a correct checksum: the sentence about its format is under the incident's own.
      const hint = row.querySelector<HTMLElement>('[data-testid=incident-format]')
      if (!hint || hint.dataset.format !== 'valid') throw new Error(`the format sentence is ${hint ? `of format "${hint.dataset.format}"` : 'missing'}`)
      const sentence = (hint.textContent ?? '').replace(/\s+/g, ' ').trim()
      const expected = `${tr('incidents.format.valid')} ${tr('incidents.formatNote.valid')}`.replace(/\s+/g, ' ').trim()
      if (sentence !== expected) throw new Error(`the format sentence reads "${sentence}", the catalogue says "${expected}"`)
      await waitFor('the value in the original lines', () => shownValue(row.dataset.id) === token1.slice(KIND))
      const did = incidentCell(row, 'incident-did')
      if (did !== tr('incidents.did.ran.command', { tool: 'tmux_ssh_run' })) throw new Error(`what the tool did reads "${did}"`)
      noSecret('the inbox with one incident')
      out.first = { id: row.dataset.id, rule }
      return `${rule}; ${who}; ${where}; ${reached}; format ${hint.dataset.format}`
    })

    await step('a second incident appears while the view is open (the output of a command holds a secret)', async () => {
      const printed = await run(`printf '${'%s'.repeat(pieces.length + 2)}\\n' gh p_ ${pieces.map((p) => `'${p}'`).join(' ')}`)
      if (printed.r.is_error) throw new Error(`the command failed: ${printed.r.text.slice(0, 300)}`)
      if (printed.r.text.includes(token2)) throw new Error('the output was not redacted')
      if (!/\[REDACTED:/.test(String(printed.v.output))) throw new Error(`no marker in the output: ${String(printed.v.output).slice(0, 200)}`)
      const rows = await waitFor('two rows without reopening the view', () => (incidentRows().length === 2 ? incidentRows() : null), 15000)
      if (!incidentsShown()) throw new Error('the view was closed')
      const newest = rows[0]
      if (newest.dataset.id === (out.first as { id: string }).id) throw new Error('the new incident is not listed first')
      if (!incidentCell(newest, 'incident-where').includes(tr('audit.route.tool_result'))) throw new Error(`where reads "${incidentCell(newest, 'incident-where')}"`)
      // Nothing can be said about the format of the second value: no sentence under its rule.
      if (newest.querySelector('[data-testid=incident-format]')) throw new Error('the incident of a value of unknown format has a format sentence')
      if (rows[1].querySelector('[data-testid=incident-format]')?.getAttribute('data-format') !== 'valid') throw new Error('the first incident lost its format sentence')
      await waitFor('two open incidents on the entry', () => entryCount() === '2')
      await waitFor('the second value in its original lines', () => shownValue(newest.dataset.id) === token2.slice(KIND))
      noSecret('the inbox with two incidents')
      out.second = { id: newest.dataset.id, rule: newest.dataset.rule }
      return `${String(newest.dataset.rule)}, newest first`
    })

    await step('Confirm takes the first incident off the open list and the entry counts one; "all" shows it confirmed with the user\'s name', async () => {
      const first = out.first as { id: string }
      const row = incidentRows().find((r) => r.dataset.id === first.id)!
      row.querySelector<HTMLButtonElement>('[data-testid=incident-confirm]')!.click()
      await waitFor('the incident to leave the open list', () => {
        if (inbox.problem) throw new Error(`the decision failed: ${JSON.stringify(inbox.problem)}`)
        return !incidentRows().some((r) => r.dataset.id === first.id)
      })
      await waitFor('one open incident on the entry', () => entryCount() === '1')
      const notice = await waitFor('the notice in its place', () => byId('incident-decided'))
      if (!notice.textContent?.includes(tr('incidents.next')) || !notice.querySelector('[data-testid=incident-undo]')) throw new Error(`the notice reads "${notice.textContent?.trim()}"`)
      await setFilter('all')
      const after = await waitFor('the confirmed incident under "all"', () => incidentRows().find((r) => r.dataset.id === first.id && r.dataset.state === 'confirmed'))
      // The signed-in decider is named by the account's name, or its short id without one (job-22h).
      const prefix = tr('incidents.state.confirmed', { by: myLabel(), at: '§' }).split('§')[0]
      if (!me() || !incidentCell(after, 'incident-state').startsWith(prefix)) throw new Error(`the state reads "${incidentCell(after, 'incident-state')}", expected "${prefix}…"`)
      if (after.querySelector('[data-testid=incident-confirm]')) throw new Error('a decided incident still offers Confirm')
      if (document.documentElement.outerHTML.includes(token1)) throw new Error('the value of a decided incident is still in the page')
      return incidentCell(after, 'incident-state')
    })

    await step('Dismiss changes the second; the open filter then shows none', async () => {
      const second = out.second as { id: string }
      const row = incidentRows().find((r) => r.dataset.id === second.id)!
      row.querySelector<HTMLButtonElement>('[data-testid=incident-dismiss]')!.click()
      await waitFor('the incident to be dismissed', () => {
        if (inbox.problem) throw new Error(`the decision failed: ${JSON.stringify(inbox.problem)}`)
        return incidentRows().find((r) => r.dataset.id === second.id)?.dataset.state === 'dismissed'
      })
      await waitFor('no count on the entry', () => !byId('incidents-count') && !byId('bar-incidents-count'))
      await setFilter('open')
      await waitFor('the open filter to list none', () => incidentRows().length === 0 && byId('incidents-none')).catch(async (e) => {
        const direct = await Promise.race([api.incidentsList('open').then((l) => `direct ok ${l.incidents.length}`, (x) => `direct error ${JSON.stringify(x)}`), sleep(5000).then(() => 'direct call hangs')])
        throw new Error(direct + ' ' + `${e.message} (filter ${inbox.filter}, ${incidentRows().length} rows, loading ${inbox.loading}, problem ${JSON.stringify(inbox.problem)}, none ${!!byId('incidents-none')})`)
      })
      await setFilter('all')
      await waitFor('both incidents under "all"', () => incidentRows().length === 2)
      const states = incidentRows().map((r) => r.dataset.state).sort().join(',')
      if (states !== 'confirmed,dismissed') throw new Error(`the states are ${states}`)
      noSecret('the inbox after the decisions')
      return states
    })

    await step('a second decision on a decided incident is refused, and so is an unknown identifier', async () => {
      const refusal = async (fn: () => Promise<unknown>) => fn().then(() => 'accepted', (e) => (e as { code?: string }).code ?? String(e))
      const id = (out.first as { id: string }).id
      const again = await refusal(() => api.incidentDismiss(id))
      const unknown = await refusal(() => api.incidentConfirm('inc-does-not-exist'))
      if (again !== 'incident_decided') throw new Error(`a second decision gave ${again}`)
      if (unknown !== 'incident_not_found') throw new Error(`an unknown identifier gave ${unknown}`)
      return `${again}; ${unknown}`
    })

    await step('the session ends', async () => {
      if (document.querySelector('.tab[data-page=incidents]')) closeViewTab('incidents')
      const end = await call('tmux_ssh_disconnect', { session: name })
      if (end.is_error) throw new Error(end.text.slice(0, 200))
      await waitForAsync('nothing left of ssh', async () => {
        const st = await sshState()
        return st.sessions === 0 && st.ssh_processes === 0 ? st : null
      }, 10000)
    })
  }

  async function incidentsAfterCase(): Promise<void> {
    const out: Record<string, unknown> = {}
    report.incidents_after = out
    await step('the workspace opens from the stored login and the tools start', servicesRunning)

    await step('after the restart both incidents are there with their states and the user\'s name', async () => {
      const counts = await api.incidentsCounts()
      if (counts.open !== 0 || counts.total !== 2) throw new Error(`the counts are ${JSON.stringify(counts)}`)
      if (byId('incidents-count') || byId('bar-incidents-count')) throw new Error('the entry counts an open incident')
      pressTool('incidents-entry')
      await waitFor('the incidents view', incidentsShown)
      await setFilter('all')
      const rows = await waitFor('both incidents', () => (incidentRows().length === 2 ? incidentRows() : null))
      const states = rows.map((r) => r.dataset.state).sort()
      if (states.join() !== 'confirmed,dismissed') throw new Error(`the states are ${states.join()}`)
      for (const r of rows) {
        if (!r.dataset.rule || !incidentCell(r, 'incident-state').includes(myLabel())) throw new Error(`a row reads "${incidentCell(r, 'incident-state')}"`)
      }
      out.ids = rows.map((r) => r.dataset.id)
      const html = document.documentElement.outerHTML
      // The pieces of the second value stand apart in the command that put them together, which the incident names; joined they are the value.
      if (html.includes('FaKe0ExAmPlE1q7W') || html.includes('IncFake0Xq7ZpL2mN8vB4')) throw new Error('a fake secret is in the page')
      return states.join()
    })

    await step('a decision on a decided incident is still refused', async () => {
      const id = (out.ids as string[])[0]
      const code = await api.incidentConfirm(id).then(() => 'accepted', (e) => (e as { code?: string }).code ?? String(e))
      if (code !== 'incident_decided') throw new Error(`gave ${code}`)
      return code
    })

    await step('after the logout the commands of the inbox and of the synchronisation are refused', async () => {
      if (document.querySelector('.tab[data-page=incidents]')) closeViewTab('incidents')
      byId('logout-button')!.click()
      await loginScreenWith('logout')
      const ids = out.ids as string[]
      const codes: string[] = []
      for (const [what, fn] of [
        ['incidents_list', () => api.incidentsList('all')],
        ['incidents_counts', () => api.incidentsCounts()],
        ['incident_confirm', () => api.incidentConfirm(ids[0])],
        ['incident_dismiss', () => api.incidentDismiss(ids[1])],
        ['sync_status', () => api.syncStatus()],
        ['sync_send_now', () => api.syncSendNow()],
      ] as const) {
        const code = await (fn() as Promise<unknown>).then(() => 'accepted', (e) => (e as { code?: string }).code ?? String(e))
        if (!['not_logged_in', 'login_required', 'services_stopped'].includes(code)) throw new Error(`${what} gave ${code} after the logout`)
        codes.push(`${what}: ${code}`)
      }
      return codes.join('; ')
    })
  }

  // ---- the sync cases: the indicator, the outage, the drain and the restart

  interface Seen {
    state: string
    pending: number
    audit_acked: number
    audit_queued: number
    head: number
  }

  async function seen(): Promise<Seen> {
    const v = services.sync
    const a = v?.streams.find((s) => s.stream === 'audit')
    return { state: v?.state ?? 'none', pending: v?.pending ?? -1, audit_acked: a?.acked ?? -1, audit_queued: a?.queued ?? -1, head: await auditHead() }
  }

  /** Waits until everything the log holds has been sent: "up to date", nothing waiting, the server has the newest record. */
  async function upToDate(ms: number, whileWaiting?: () => Promise<void>): Promise<Seen> {
    const end = performance.now() + ms
    let last: Seen | null = null
    for (;;) {
      last = await seen()
      if (last.state === 'up_to_date' && last.pending === 0 && last.audit_acked === last.head && last.head > 0) return last
      if (performance.now() > end) throw new Error(`timed out waiting for "up to date": ${JSON.stringify(last)}`)
      if (whileWaiting) await whileWaiting()
      await sleep(250)
    }
  }

  async function syncCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    const stem = ['FaKe0ExAmPlE1q7W', '9z2X'].join('')
    const token = ['gh', 'p_', stem, 'syncCaseAbc00001'].join('')
    const out: Record<string, unknown> = {}
    report.sync = out
    let name = ''
    let n = 0
    const activity = async () => {
      const r = await run(`echo SYNC_${(n += 1)}_$((6*7))`)
      if (r.r.is_error) throw new Error(r.r.text.slice(0, 200))
    }
    const stateText = () => byId('sync-state')?.textContent?.trim() ?? ''
    const waitingText = () => byId('sync-waiting')?.textContent?.trim() ?? ''
    /** Real activity every few seconds until the condition holds (the first records may go out before the outage starts). */
    async function outage(signal: string): Promise<{ first: Seen; grown: Seen }> {
      await invoke('selftest_signal', { name: signal })
      let first: Seen | null = null
      let grown: Seen | null = null
      const end = performance.now() + 90000
      while (!grown) {
        await activity()
        const s = await seen()
        if (s.state === 'offline' && s.pending > 0) {
          if (!first) first = s
          else if (s.pending > first.pending) grown = s
        }
        if (performance.now() > end) throw new Error(`no offline state with a growing count: ${JSON.stringify({ first, last: s })}`)
        await sleep(1500)
      }
      return { first: first!, grown }
    }

    await step('the workspace opens from the stored login and the tools start', servicesRunning)

    await step('the indicator is in the bar and the window sends what its audit log holds', async () => {
      const entry = await waitFor('the synchronisation entry', () => byId('sync-entry'))
      // The number is there exactly while something waits.
      await waitFor('the entry to say its state and what waits', () => stateText() && waitingText() === (services.sync?.pending ? `· ${tr('sync.waiting', { n: services.sync.pending })}` : ''), 5000)
      if (!entry.dataset.pending) throw new Error(`the entry reads "${entry.textContent?.trim()}"`)
      out.start = await upToDate(60000)
      return JSON.stringify(out.start)
    })

    await step('after real activity and a command with a fake secret the indicator says up to date with nothing waiting', async () => {
      name = await connectSsh(target)
      await activity()
      const ran = await run(`echo ${token}`)
      if (ran.r.is_error) throw new Error('the command with the fake secret did not run')
      await waitFor('an open incident', () => (services.incidents.open === 1 ? true : null))
      const list = await api.incidentsList('open')
      if (list.incidents[0].command !== 'ran') throw new Error(`the incident says ${list.incidents[0].command}`)
      const id = list.incidents[0].id
      await api.incidentConfirm(id)
      out.incident_id = id
      const done = await upToDate(60000)
      if (stateText() !== tr('sync.state.up_to_date') || waitingText() !== '' || byId('sync-entry')?.dataset.pending !== '0') throw new Error(`the entry reads "${stateText()} ${waitingText()}"`)
      if (byId('sync-entry')!.dataset.state !== 'up_to_date' || byId('sync-entry')!.dataset.pending !== '0') throw new Error('the entry data differs from its words')
      byId('sync-entry')!.click()
      const panel = await waitFor('the synchronisation panel', () => {
        const p = byId('sync-panel')
        return p && p.offsetParent !== null ? p : null
      })
      for (const s of ['audit', 'incidents']) {
        const li = panel.querySelector<HTMLElement>(`[data-testid=sync-stream-${s}]`)
        if (!li || li.dataset.pending !== '0') throw new Error(`the ${s} line is ${li?.dataset.pending}`)
      }
      if (byId('sync-last')?.textContent?.trim() === tr('sync.never')) throw new Error('no last success is shown')
      const incidents = services.sync!.streams.find((x) => x.stream === 'incidents')!
      if (incidents.acked < 2) throw new Error(`the incident and its decision are not both sent: ${JSON.stringify(incidents)}`)
      out.synced = done
      return JSON.stringify(done)
    })

    await step('with the server stopped the indicator says offline and the waiting count grows', async () => {
      const { first, grown } = await outage('stop-server')
      if (stateText() !== tr('sync.state.offline')) throw new Error(`the entry reads "${stateText()}"`)
      if (!waitingText().includes(String(services.sync!.pending))) throw new Error(`the waiting count reads "${waitingText()}", the status says ${services.sync!.pending}`)
      if (byId('sync-say')?.textContent?.trim() !== tr('sync.say.offline')) throw new Error(`the panel says "${byId('sync-say')?.textContent?.trim()}"`)
      if (!/\d/.test(byId('sync-last')?.textContent ?? '') || byId('sync-last')?.textContent?.trim() === tr('sync.never')) throw new Error('the panel shows no last success')
      out.offline = { first: first.pending, grown: grown.pending }
      return `waiting ${first.pending} -> ${grown.pending}`
    })

    await step('after the server returns the queue drains and the indicator says up to date again', async () => {
      await invoke('selftest_signal', { name: 'start-server' })
      let clicks = 0
      const done = await upToDate(90000, async () => {
        // "Send now" while it waits out an outage: it must not fail and must not hurt the run.
        // The button stays focusable while it cannot run; `aria-disabled` says so (it replaced `disabled`).
        if (services.sync?.state === 'offline' && clicks < 3 && byId('sync-send-now') && byId('sync-send-now')!.getAttribute('aria-disabled') !== 'true') {
          clicks += 1
          byId('sync-send-now')!.click()
          await sleep(1500)
        }
      })
      if (stateText() !== tr('sync.state.up_to_date')) throw new Error(`the entry reads "${stateText()}"`)
      out.drained = { ...done, send_now_clicks: clicks }
      return `${JSON.stringify(done)}; Send now pressed ${clicks} time(s)`
    })

    await step('a second outage leaves items waiting when the window ends', async () => {
      const { grown } = await outage('stop-server-2')
      out.at_exit = grown
      byId('sync-close')?.click()
      return `waiting ${grown.pending}, newest record ${grown.head}`
    })
  }

  async function syncAfterCase(): Promise<void> {
    const out: Record<string, unknown> = {}
    report.sync_after = out
    await step('the workspace opens from the stored login and the tools start', servicesRunning)

    await step('the items left waiting by the last run are sent and the indicator says up to date', async () => {
      await waitFor('the first status', () => services.sync)
      out.first = await seen()
      const done = await upToDate(90000)
      out.done = done
      return `${JSON.stringify(out.first)} -> ${JSON.stringify(done)}`
    })

    await step('new activity after the restart is sent too', async () => {
      const r = await call('partnerit_status')
      if (r.is_error) throw new Error(r.text.slice(0, 200))
      const done = await upToDate(60000)
      out.after = done
      return JSON.stringify(done)
    })
  }

  // ---- the agent cases: "Start agent" with the stand-in (free) or the real CLI (paid)

  /** JSON with the keys of every object in order: the core's state is a JSON value (sorted keys), the event is a struct (declared order). */
  const sortedJson = (v: unknown): string => JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x))

  interface AgentState {
    running: boolean
    started: number
    alive: number[]
    launch_dirs: number
    mcp_socket: boolean
    tools: string[]
    hosts: number
    workdir: string | null
    cli: string | null
    model: string | null
    /** The launches as Rust sends them to the page. */
    agents: AgentView[]
    /** The latest launches whose program ended by itself. */
    ended: AgentEnded[]
  }
  const agentState = () => invoke<AgentState>('selftest_agent_state')

  // Input events that come from a real keyboard (the page's own are dispatched by script and are not trusted).
  const strayInput: string[] = []
  document.addEventListener('input', (e) => { if (e.isTrusted) strayInput.push((e as InputEvent).data ?? '?') }, true)

  /** Starts an agent through the form, as a user would. */
  async function startThroughForm(cli: 'claude' | 'copilot', directory: string, firstOpen = false): Promise<Tab> {
    const before = workspace.tabs.length
    pressTool('start-agent')
    await waitFor('the start form', () => byId('agent-start'))
    ;(byId(`agent-cli-${cli}`) as HTMLInputElement).click()
    const field = byId('agent-directory') as HTMLInputElement
    // The window opens on the owner's desktop and the form focuses this field, so a key pressed there can land in it. The
    // default is checked exactly (empty, the core's shared PartnerIT folder; later opens keep the last directory); a value that differs says whether it came from
    // real typing (an input event the page did not dispatch itself is `isTrusted`), so a stray key is told from a wrong default.
    if (firstOpen && field.value !== '') {
      throw new Error(`the directory field holds "${field.value}", expected an empty field${strayInput.length ? ` (real keyboard input reached the page meanwhile: ${strayInput.join(', ')})` : ''}`)
    }
    field.value = directory
    field.dispatchEvent(new Event('input'))
    byId('agent-start-submit')!.click()
    await waitFor('the form to close', () => !byId('agent-start'))
    const tab = await waitFor('the new tab', () => workspace.tabs.length > before && workspace.tabs[workspace.tabs.length - 1])
    if (tab.agent !== cli) throw new Error(`the new tab is not an agent tab of ${cli}`)
    return tab
  }

  /** Waits until the agent's terminal runs and its launch is known to the page. */
  async function agentRunning(tab: Tab, ms = 45000): Promise<AgentView> {
    await waitFor('the agent terminal to run', () => {
      if (tab.session.state.status === 'error') throw new Error(`the start failed: ${JSON.stringify(tab.session.state.error)}`)
      return tab.session.state.status === 'running'
    }, ms)
    return waitFor('the launch in the page', () => agentOf(tab.session.id), ms)
  }

  const guardShown = (tab: Tab) => document.querySelector<HTMLElement>(`[data-testid=panel-${tab.key}] [data-testid=agent-guard]`)
  const standInPid = (tab: Tab) => {
    const line = bufferLines(tab.session.term).find((l) => l.startsWith('PARTNERIT-STAND-IN: pid='))
    return line ? Number(line.trim().slice('PARTNERIT-STAND-IN: pid='.length)) : null
  }
  const tabTitle = (tab: Tab) => byId(`tab-${tab.key}`)?.querySelector('[data-testid=tab-title]')?.textContent?.trim() ?? ''

  /**
   * job-bu32: the stand-in's `/size` says how many rows and columns its terminal has and writes a marker on the last
   * row, as Claude Code draws its mode line under its status bar. The program's size must be the grid the tab draws,
   * and the whole last row of that grid must be on the screen: inside the terminal's frame and every box that clips
   * it, and not under anything else of the page. Returns what was measured.
   */
  /** A bar of the test's own above a tab's terminal, a few lines high; the caller removes it. */
  function squeeze(tab: Tab): HTMLElement {
    const panel = byId(`panel-${tab.key}`)!
    const bar = document.createElement('div')
    bar.className = 'term-bar'
    bar.style.blockSize = '4em'
    bar.dataset.testid = 'selftest-squeeze'
    panel.insertBefore(bar, panel.querySelector('.term-stage'))
    return bar
  }

  async function lastRowShown(tab: Tab): Promise<string> {
    const s = tab.session
    const term = s.term
    // The debounce of a refit and of the size sent to the core, and the core's round trip.
    await sleep(600)
    const sizes = () => bufferLines(term).filter((l) => l.startsWith('PARTNERIT-SIZE: '))
    const before = sizes().length
    type(s, '/size\r')
    const said = await waitFor('the size the program reads', () => sizes().length > before && sizes().pop()!, 10000)
    const [rows, cols] = said.slice('PARTNERIT-SIZE: '.length).trim().split(' ').map(Number)
    const b = term.buffer.active
    const last = () => b.getLine(b.baseY + term.rows - 1)?.translateToString(true) ?? ''
    await waitFor('the marker on the last row', () => last().includes('PARTNERIT-LAST-ROW'), 5000)
    const host = s.host!
    const screen = host.querySelector('.xterm-screen')!.getBoundingClientRect()
    const cellH = screen.height / term.rows
    const rowTop = screen.top + (term.rows - 1) * cellH
    const rowBottom = screen.top + term.rows * cellH
    // The lowest edge that still shows: the frame's content box and every ancestor that clips, and the window.
    const box = host.getBoundingClientRect()
    let shown = box.top + host.clientTop + host.clientHeight
    for (let p = host.parentElement; p && p !== document.body; p = p.parentElement) {
      if (getComputedStyle(p).overflowY === 'visible') continue
      const r = p.getBoundingClientRect()
      shown = Math.min(shown, r.top + p.clientTop + p.clientHeight)
    }
    shown = Math.min(shown, window.innerHeight)
    const at = document.elementFromPoint(screen.left + Math.min(3, term.cols / 2) * (screen.width / term.cols), (rowTop + rowBottom) / 2)
    const facts = `program ${rows}x${cols}, grid ${term.rows}x${term.cols}, cell ${cellH.toFixed(2)} px, last row ${rowTop.toFixed(1)}-${rowBottom.toFixed(1)}, shown to ${shown.toFixed(1)}, frame ${host.clientHeight} px, ${host.dataset.renderer}, dpr ${window.devicePixelRatio}`
    if (rows !== term.rows || cols !== term.cols) throw new Error(`the program's terminal is not the drawn grid: ${facts}`)
    if (b.viewportY !== b.baseY) throw new Error(`the terminal is not scrolled to its end (${b.viewportY} of ${b.baseY}): ${facts}`)
    if (rowBottom > shown + 0.5) throw new Error(`the last row is cut off at the bottom: ${facts}`)
    if (!at || !host.contains(at)) throw new Error(`the last row is under ${at ? `${at.tagName.toLowerCase()}.${[...at.classList].join('.')}` : 'nothing of the page'}: ${facts}`)
    return facts
  }

  async function agentCase(): Promise<void> {
    let workdir = ''
    let guarded!: Tab
    let unguarded!: Tab
    let pid1 = 0
    let pid2 = 0
    let squeezedWhileStarting: HTMLElement | null = null

    await step('the workspace opens and the MCP socket offers the SSH, approval and bd tools', async () => {
      await workspaceOpens()
      const st = await waitForAsync('the services', async () => {
        const s = await agentState()
        return s.running ? s : null
      }, 45000)
      workdir = st.workdir ?? ''
      if (!workdir) throw new Error('PARTNERIT_SELFTEST_AGENT_WORKDIR is not set')
      if (!st.mcp_socket) throw new Error('the MCP socket is not there')
      for (const tool of ['tmux_ssh_connect', 'approval_wait', 'bd', 'partnerit_status']) {
        if (!st.tools.includes(tool)) throw new Error(`the host does not offer ${tool}: ${st.tools.join(', ')}`)
      }
      return `${st.tools.length} tools`
    })

    await step('Start agent: the stand-in lists the tools through partnerit-core mcp-bridge and the launch is guarded', async () => {
      await closeTab((await firstTabRunning()).key)
      guarded = await startThroughForm('claude', `${workdir}/guarded`, true)
      await agentRunning(guarded)
      const titled = tr('agent.tabTitle', { name: 'guarded', cli: tr('agent.cli.claude') })
      await waitFor('the tab named after its folder and its CLI', () => tabTitle(guarded) === titled, 3000)
      const tools = await waitFor('the tool list in the terminal', () => {
        const lines = bufferLines(guarded.session.term)
        return lines.some((l) => l.startsWith('PARTNERIT-TOOLS:')) ? lines.filter((l) => l.startsWith('PARTNERIT-TOOL: ')).map((l) => l.slice('PARTNERIT-TOOL: '.length).trim()) : null
      }, 45000)
      for (const tool of ['tmux_ssh_connect', 'approval_wait', 'bd', 'tmux_web_open']) {
        if (!tools.includes(tool)) throw new Error(`the agent's tool list lacks ${tool}: ${tools.join(', ')}`)
      }
      pid1 = await waitFor('the stand-in pid', () => standInPid(guarded))
      const bar = await waitFor('the guarded state', () => {
        const el = guardShown(guarded)
        return el?.dataset.guard === 'guarded' ? el : null
      }, 45000)
      if (!bar.textContent?.includes(tr('agent.guard.guarded'))) throw new Error(`the bar reads "${bar.textContent?.trim()}"`)
      const st = await agentState()
      if (!st.alive.includes(pid1)) throw new Error(`the stand-in ${pid1} is not among the running agent programs ${st.alive}`)
      return `${tools.length} tools; pid ${pid1}; "${bar.textContent?.trim()}"`
    })

    await step("the agent's terminal shows its last row, also after a bar above it comes and goes and at 200 % text (job-bu32)", async () => {
      const first = await lastRowShown(guarded)
      // A bar that appears above the terminal (a launch's warnings, the hand-over of a session): the terminal gets shorter.
      const bar = squeeze(guarded)
      await waitFor('the terminal to get shorter under the bar', () => guarded.session.term.rows < Number(first.match(/grid (\d+)x/)![1]), 5000)
      const withBar = await lastRowShown(guarded)
      bar.remove()
      const rowsWithBar = guarded.session.term.rows
      await waitFor('the terminal to get taller again', () => guarded.session.term.rows > rowsWithBar, 5000)
      const after = await lastRowShown(guarded)
      // The system's text scale at 200 %: the bar above wraps and the letters grow.
      const size = guarded.session.term.options.fontSize
      document.documentElement.style.fontSize = '200%'
      try {
        await waitFor('the terminal to take the larger text', () => guarded.session.term.options.fontSize !== size, 5000)
        const large = await lastRowShown(guarded)
        return `${first}; with a bar: ${withBar}; without: ${after}; 200 %: ${large}`
      } finally {
        document.documentElement.style.fontSize = ''
        await waitFor('the terminal to take the normal text again', () => guarded.session.term.options.fontSize === size, 5000)
      }
    })

    await step('a launch without the session-start hook is shown plainly as not guarded', async () => {
      unguarded = await startThroughForm('claude', `${workdir}/unguarded`)
      // job-bu32: the frame gets shorter while the launch is still starting, before the page knows the terminal's id.
      if (unguarded.session.id === null) squeezedWhileStarting = squeeze(unguarded)
      const a = await agentRunning(unguarded)
      if (a.guard === 'guarded') throw new Error('a launch without hooks is shown as guarded')
      const bar = await waitFor('the not-guarded state', () => {
        const el = guardShown(unguarded)
        return el?.dataset.guard === 'not_guarded' ? el : null
      }, 45000)
      const view = agentOf(unguarded.session.id)!
      if (view.hooks || !view.tools) throw new Error(`hooks ${view.hooks}, tools ${view.tools}`)
      if (!bar.textContent?.includes(tr('agent.guard.noHooks'))) throw new Error(`the bar reads "${bar.textContent?.trim()}"`)
      const label = byId(`tab-unguarded-${unguarded.key}`)?.textContent?.trim()
      if (label !== tr('agent.guard.notGuardedShort')) throw new Error(`the tab label reads "${label}"`)
      pid2 = await waitFor('the second stand-in pid', () => standInPid(unguarded))
      return `"${bar.textContent?.trim()}"; tab "${label}"`
    })

    await step('a terminal whose frame got shorter while its agent started gives the program the size it draws (job-bu32)', async () => {
      if (!squeezedWhileStarting) throw new Error('the launch had its terminal before the frame could change: nothing was tested')
      const facts = await lastRowShown(unguarded)
      squeezedWhileStarting.remove()
      squeezedWhileStarting = null
      return facts
    })

    await step("an agent's card in the Sessions panel is named like its tab, and Show goes to its terminal", async () => {
      if (!byId('sessions-panel')?.getClientRects().length) pressTool('sessions-entry')
      const card = await waitFor("the first agent's card", () => document.querySelector<HTMLElement>(`[data-testid=sessions-agent][data-terminal="${guarded.session.id}"]`))
      const name = card.querySelector('[data-testid=sessions-agent-name]')?.textContent?.trim()
      if (name !== tabTitle(guarded)) throw new Error(`the card is named "${name}", the tab "${tabTitle(guarded)}"`)
      const first = card.querySelector<HTMLButtonElement>('.actions button')
      if (first?.dataset.testid !== 'agent-show') throw new Error(`the first button is ${first?.dataset.testid}`)
      first.click()
      await waitFor("the agent's tab to be shown", () => workspace.activeKey === guarded.key, 3000)
      pressTool('sessions-entry')
      activate(unguarded.key)
      return `"${name}"`
    })

    await step('after a gap in the link the host the core recorded meanwhile waits for a system, and the agents are still there', async () => {
      // The core records a host 1.5 s from now (`test_observe_host`) and the link is down for 4.5 s: the event
      // `registry_host_observed` is sent while the window is away and must be found again once the link is up.
      const name = `gaphost${Date.now() % 100000}`
      const missedBefore = link.missed
      const waits = () => registry.waiting.some((w) => w.machine_name === name)
      await invoke('selftest_observe_host', { name, afterMs: 1500 })
      await invoke('selftest_link_gap', { ms: 4500 })
      await waitFor('the link to be down', () => app.state?.core?.state !== 'linked', 10000)
      await sleep(2500)
      if (waits()) throw new Error('the host was announced during the gap: the gap did not hide the event')
      await waitFor('the link to be up again', () => app.state?.core?.state === 'linked', 30000)
      await waitFor('the host that was recorded during the gap, among those that wait for a system', waits, 20000)
      if (link.missed === missedBefore) throw new Error('the page was not told it missed events (core-events-missed)')
      if (!agentOf(guarded.session.id) || !agentOf(unguarded.session.id)) throw new Error('an agent launch is no longer listed after the link came back')
      if (cores.questions.length > 0) throw new Error(`the page keeps ${cores.questions.length} core question(s) nobody asked`)
      return `"${name}" waits; ${link.missed - missedBefore} reading(s) after the gap`
    })

    await step('a directory that does not exist is refused with a message in the tab', async () => {
      const tab = await startThroughForm('claude', `${workdir}/missing`)
      const el = await waitFor('the error in the tab', () => document.querySelector(`[data-testid=panel-${tab.key}] [data-testid=terminal-error]`))
      const expected = tr('errors.agent_directory_invalid', { detail: `${workdir}/missing` })
      if (el.textContent?.trim() !== expected) throw new Error(`the tab says "${el.textContent?.trim()}", expected "${expected}"`)
      await closeTab(tab.key)
      return `"${expected}"`
    })

    await step('closing the tab ends the launch and its process (exact pid)', async () => {
      const before = await agentState()
      await closeTab(guarded.key)
      const after = await agentState()
      if (after.alive.includes(pid1)) throw new Error(`the stand-in ${pid1} still runs`)
      if (!after.alive.includes(pid2)) throw new Error(`the other launch's stand-in ${pid2} was ended too`)
      if (after.launch_dirs !== before.launch_dirs - 1) throw new Error(`launch directories ${before.launch_dirs} -> ${after.launch_dirs}`)
      // The list comes by an event, not with the answer to the close.
      await waitFor('the closed launch to leave the list', () => !services.agents.some((a) => a.terminal === guarded.session.id), 3000)
      return `pid ${pid1} gone; launch directories ${before.launch_dirs} -> ${after.launch_dirs}`
    })

    await step('a launch follows the directory its CLI reports, measures a held command there, and ends when its program exits', async () => {
      // The stand-in plays the owner's two findings: Copilot CLI's `/cd` (job-gpf) and Claude Code's `/exit` (job-4ga).
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      const view = await agentRunning(tab)
      const pid = await waitFor('the stand-in pid', () => standInPid(tab))
      const before = await agentState()
      const start = view.directory
      const moved = start.replace(/\/guarded$/, '/moved')
      if (moved === start) throw new Error(`the start directory is "${start}"`)
      if (view.current_directory !== start) throw new Error(`the current directory is "${view.current_directory}" at the start, expected "${start}"`)
      const heard: AgentEnded[] = []
      let impact = ''
      let approval = '-'
      const unlisten = await listenCore<AgentEnded>('agent_ended', (ended) => { heard.push(ended) })
      try {
        type(tab.session, `/cd ${moved}\r`)
        const cd = await waitFor('the stand-in in the other directory', () => bufferLines(tab.session.term).find((l) => l.startsWith('PARTNERIT-CD: ')))
        if (cd.trim() !== `PARTNERIT-CD: ${moved}`) throw new Error(`the stand-in says "${cd.trim()}"`)
        type(tab.session, '/run rm -r victim\r')
        const hook = await waitFor('the pre-tool hook', () => bufferLines(tab.session.term).find((l) => l.startsWith('PARTNERIT-HOOK: PreToolUse')), 45000)
        approval = hook.trim().split('approval=')[1] ?? '-'
        if (!hook.includes('decision=deny') || approval === '-') throw new Error(`the hook says "${hook.trim()}"`)
        const followed = await waitForAsync('the current directory in Rust', async () => {
          const a = (await agentState()).agents.find((x) => x.terminal === tab.session.id)
          return a?.current_directory === moved ? a : null
        })
        if (followed.directory !== start) throw new Error(`the start directory became "${followed.directory}"`)
        await waitFor('the current directory in the page', () => agentOf(tab.session.id)?.current_directory === moved)
        // job-gpf, the interface: the bar above the terminal shows where the agent works now, and where it started.
        const shown = await waitFor('the current directory in the bar', () => {
          const el = document.querySelector<HTMLElement>(`[data-testid=panel-${tab.key}] [data-testid=agent-directory-shown]`)
          return el?.dataset.directory === moved ? el : null
        })
        if (!shown.textContent?.includes(moved)) throw new Error(`the bar shows "${shown.textContent?.trim()}", expected the directory ${moved}`)
        if (!shown.title.includes(tr('agent.startedIn', { directory: start }))) throw new Error(`the directory's tooltip reads "${shown.title}"`)
        const tip = byId(`tab-${tab.key}`)?.title
        // Where the agent works, then each state on a line of its own (job-5ur7): here the command that waits.
        const tipLines = tip?.split('\n') ?? []
        if (tipLines[0] !== tr('agent.tabTip', { cli: tr('agent.cli.claude'), directory: moved }) || !tipLines.includes(tr('tabNews.heldTip'))) throw new Error(`the tab's tooltip reads "${tip}"`)
        const hold = await waitForAsync('the measured hold', async () => {
          const h = (await api.approvalsPending()).find((x) => x.id === approval)
          return h && !h.measuring ? h : null
        }, 45000)
        if (hold.origin.kind !== 'local' || hold.origin.directory !== moved) throw new Error(`the hold's origin is ${JSON.stringify(hold.origin)}`)
        // `victim` holds two files in the new directory and does not exist in the start directory.
        if (!hold.summary.startsWith('delete 2 files')) throw new Error(`the hold's impact reads "${hold.summary}"`)
        impact = hold.summary
        await api.approvalDecide(approval, 'cancel')

        // job-wp5f: the person's own message that looks like it holds a secret is blocked; the panel asks, a refusal keeps it
        // blocked, an approval lets the same value pass when it is sent again, and another value is still blocked.
        const answers = () => bufferLines(tab.session.term).filter((l) => l.startsWith('PARTNERIT-HOOK: UserPromptSubmit')).map((l) => l.trim().split('decision=')[1])
        const send = async (n: number, text: string) => {
          type(tab.session, `/prompt ${text}\r`)
          return waitFor(`the answer to message ${n}`, () => answers()[n - 1], 45000)
        }
        const asksInPanel = async () => {
          const q = await waitFor('the message among the questions', () => services.messages[0], 10000)
          if (JSON.stringify(q).includes(one)) throw new Error('the question carries the value')
          if (!services.panelOpen) pressBeside('bar-approvals')
          return waitFor('the message in the approvals panel', () => document.querySelector<HTMLElement>('[data-testid=approvals-panel] [data-testid=hold-message]'))
        }
        const { fakeToken } = await import('./selftest-scope-kit')
        const one = fakeToken('wp5fOne')
        if ((await send(1, 'an ordinary message')) !== 'allow') throw new Error('an ordinary message was blocked')
        if ((await send(2, `use ${one}`)) !== 'block') throw new Error('the message with a token was not blocked')
        ;(await asksInPanel()).querySelector<HTMLButtonElement>('[data-testid=hold-message-cancel]')!.click()
        await waitFor('the refused message to leave the panel', () => !services.messages.length)
        if ((await send(3, `use ${one}`)) !== 'block') throw new Error('a refused message passed')
        await approve((await asksInPanel()).querySelector<HTMLElement>('[data-testid=hold-message-approve]'))
        await waitFor('the approved message to leave the panel', () => !services.messages.length)
        if ((await send(4, `use ${one}`)) !== 'allow') throw new Error('the approved message was blocked again')
        if ((await send(5, `use ${fakeToken('wp5fTwo')}`)) !== 'block') throw new Error('another value passed with the approval of the first')
        ;(await asksInPanel()).querySelector<HTMLButtonElement>('[data-testid=hold-message-cancel]')!.click()
        await waitFor('the panel to be empty', () => !services.messages.length && !services.panelOpen)

        type(tab.session, '/exit 3\r')
        const ended = await waitForAsync('the end in Rust', async () => (await agentState()).ended.find((e) => e.terminal === tab.session.id), 45000)
        if (ended.reason !== 'exited' || ended.exit_code !== 3 || ended.conversation !== view.conversation) throw new Error(`the end is ${JSON.stringify(ended)}`)
        await waitFor('the agent_ended event', () => heard.find((e) => e.terminal === tab.session.id))
        const after = await agentState()
        if (after.alive.includes(pid)) throw new Error(`the stand-in ${pid} still runs`)
        if (after.launch_dirs !== before.launch_dirs - 1) throw new Error(`launch directories ${before.launch_dirs} -> ${after.launch_dirs}`)
        if (after.agents.some((a) => a.terminal === tab.session.id)) throw new Error('Rust still lists the ended launch')
        await waitFor('the launch to leave the page', () => !services.agents.some((a) => a.terminal === tab.session.id))
      } finally {
        unlisten()
      }
      // job-4ga, the interface: an end with an error keeps the tab, which says how the agent ended, once, and offers to
      // close it.
      if (!workspace.tabs.includes(tab)) throw new Error('the tab of the launch that ended with code 3 was closed')
      const bar = await waitFor('the bar of the ended agent', () => document.querySelector<HTMLElement>(`[data-testid=panel-${tab.key}] [data-testid=agent-ended]`))
      const said = bar.querySelector('[data-testid=agent-ended-text]')?.textContent?.trim()
      const expected = tr('agent.ended.failed', { cli: tr('agent.cli.claude'), code: 3 })
      if (said !== expected) throw new Error(`the tab says "${said}", expected "${expected}"`)
      if (bar.dataset.reason !== 'exited' || bar.dataset.exitCode !== '3') throw new Error(`the bar carries ${JSON.stringify(bar.dataset)}`)
      if (!byId(`tab-ended-${tab.key}`)) throw new Error('the tab in the strip carries no "ended" mark')
      if (document.querySelector(`[data-testid=panel-${tab.key}] [data-testid=close-reason]`)) throw new Error('the end is said a second time under the terminal')
      if (!bufferLines(tab.session.term).some((l) => l.startsWith('PARTNERIT-STAND-IN: exit 3'))) throw new Error("the agent's last screen is gone")
      // Closing the tab of an ended launch is harmless.
      bar.querySelector<HTMLElement>('[data-testid=agent-ended-close]')!.click()
      await waitFor('the tab to close', () => !workspace.tabs.includes(tab) && !byId(`tab-${tab.key}`))
      return `moved to ${moved}; held ${approval} measured there ("${impact}"); exit 3: "${expected}"; pid ${pid} gone`
    })

    await step('an agent that exits with code 0 closes its tab by itself and the terminal shown next takes the keyboard', async () => {
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      const view = await agentRunning(tab)
      const pid = await waitFor('the stand-in pid', () => standInPid(tab))
      const before = await agentState()
      tab.session.focus()
      if (!document.activeElement?.closest(`[data-testid=panel-${tab.key}]`)) throw new Error("the keyboard is not in the agent's terminal")
      type(tab.session, '/exit\r')
      await waitFor('the tab to close by itself', () => !workspace.tabs.includes(tab) && !byId(`tab-${tab.key}`), 45000)
      const ended = (await agentState()).ended.find((e) => e.terminal === view.terminal)
      if (!ended || ended.reason !== 'exited' || ended.exit_code !== 0) throw new Error(`the end is ${JSON.stringify(ended)}`)
      const next = workspace.tabs.find((t) => t.key === workspace.activeKey)
      if (!next) throw new Error('no tab is shown after the close')
      await waitFor('the keyboard in the terminal shown next', () => Boolean(document.activeElement?.closest(`[data-testid=panel-${next.key}]`)), 3000)
      const expected = `${tr('agent.ended.clean', { cli: tr('agent.cli.claude') })} ${tr('agent.ended.tabClosed')}`
      await waitFor('the polite announcement', () => byId('live-polite')?.textContent === expected, 3000)
      if (byId('toast-agent-ended')) throw new Error('a notification is shown although the tab was on screen')
      const after = await agentState()
      if (after.alive.includes(pid)) throw new Error(`the stand-in ${pid} still runs`)
      if (after.launch_dirs !== before.launch_dirs - 1) throw new Error(`launch directories ${before.launch_dirs} -> ${after.launch_dirs}`)
      if (services.agents.some((a) => a.terminal === view.terminal)) throw new Error('the page still lists the ended launch')
      return `exit 0; the tab closed by itself; announced "${expected}"; tab ${next.key} has the keyboard; pid ${pid} gone`
    })

    await step("a tab's icon says what its agent does: works, asks, holds a command, and has finished an answer nobody has seen", async () => {
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      await agentRunning(tab)
      const strip = () => byId(`tab-${tab.key}`)!
      const mark = () => strip().querySelector<HTMLElement>('[data-mark]')?.dataset.mark ?? 'none'
      const seen: string[] = []
      const width = strip().getBoundingClientRect().width
      const shows = async (expected: string) => {
        await waitFor(`the mark "${expected}" (it is "${mark()}")`, () => mark() === expected, 45000)
        const flag = strip().querySelector<HTMLElement>('[data-mark]')
        const label = flag?.querySelector<HTMLElement>('.tab-flag-label')
        if (label && label.getBoundingClientRect().width > 2) throw new Error(`the state "${expected}" is a word on the tab`)
        const now = strip().getBoundingClientRect().width
        if (tab.key === workspace.activeKey && Math.abs(now - width) > 1) throw new Error(`the tab went from ${width} to ${now} px with "${expected}"`)
        seen.push(expected)
      }
      await shows('none')
      type(tab.session, '/prompt an ordinary message\r')
      await shows('working')
      type(tab.session, '/hook PermissionRequest {"tool_name":"Bash","tool_input":{"command":"true"}}\r')
      await shows('needs')
      // The agent goes on, so the person has answered; the command is not dangerous and runs.
      type(tab.session, '/run true\r')
      await shows('working')
      type(tab.session, '/hook PostToolUse {"tool_name":"Bash","tool_use_id":"toolu_stand_in_1","tool_input":{"command":"true"},"tool_response":{"stdout":""}}\r')
      type(tab.session, '/run rm -r victim\r')
      await shows('held')
      const conversation = agentOf(tab.session.id)?.conversation
      const hold = await waitForAsync('the held command', async () => (await api.approvalsPending()).find((h) => h.conversation === conversation) ?? null, 45000)
      await api.approvalDecide(hold.id, 'cancel')
      await shows('working')
      // Finished while another tab is shown: marked until the person looks.
      const other = workspace.tabs.find((t) => t.key !== tab.key)
      if (!other) throw new Error('there is no other tab')
      activate(other.key)
      await sleep(300)
      type(tab.session, '/hook Stop {}\r')
      await shows('finished')
      activate(tab.key)
      await shows('none')
      await closeTab(tab.key)
      return seen.join(', ')
    })

    // job-4t5: the other ends of an agent's program. `how` is what the stand-in is told to do, typed as its user would.
    // Returns what Rust kept and what the page heard, after the launch left both lists.
    async function endsBy(tab: Tab, how: string): Promise<AgentEnded> {
      const heard: AgentEnded[] = []
      const unlisten = await listenCore<AgentEnded>('agent_ended', (ended) => { heard.push(ended) })
      try {
        type(tab.session, `${how}\r`)
        const ended = await waitForAsync('the end in Rust', async () => (await agentState()).ended.find((e) => e.terminal === tab.session.id), 45000)
        const event = await waitFor('the agent_ended event', () => heard.find((e) => e.terminal === tab.session.id))
        if (sortedJson(event) !== sortedJson(ended)) throw new Error(`the event ${JSON.stringify(event)} differs from Rust's record ${JSON.stringify(ended)}`)
        if (heard.filter((e) => e.terminal === tab.session.id).length !== 1) throw new Error('agent_ended was sent more than once')
        await waitFor('the launch to leave the page', () => !services.agents.some((a) => a.terminal === tab.session.id))
        return ended
      } finally {
        unlisten()
      }
    }

    /** The tab of an agent that did not end cleanly: kept, with the ended bar. Returns the bar. */
    async function keptWithBar(tab: Tab, expected: string): Promise<HTMLElement> {
      if (!workspace.tabs.includes(tab)) throw new Error('the tab of the ended launch was closed')
      const bar = await waitFor('the bar of the ended agent', () => document.querySelector<HTMLElement>(`[data-testid=panel-${tab.key}] [data-testid=agent-ended]`))
      const said = bar.querySelector('[data-testid=agent-ended-text]')?.textContent?.trim()
      if (said !== expected) throw new Error(`the tab says "${said}", expected "${expected}"`)
      if (!byId(`tab-ended-${tab.key}`)) throw new Error('the tab in the strip carries no "ended" mark')
      if (document.querySelector(`[data-testid=panel-${tab.key}] [data-testid=close-reason]`)) throw new Error('the end is said a second time under the terminal')
      return bar
    }

    await step('an agent killed by a signal keeps its tab, and the ended bar names the signal', async () => {
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      const view = await agentRunning(tab)
      const pid = await waitFor('the stand-in pid', () => standInPid(tab))
      const before = await agentState()
      const ended = await endsBy(tab, '/signal KILL')
      if (ended.signal !== 9 || ended.exit_code !== null || ended.conversation !== view.conversation) throw new Error(`the end is ${JSON.stringify(ended)}`)
      // The core reports a program that died of a signal as `exited` with `signal` set (not `killed`, which is its word for a kill it did itself).
      if (ended.reason !== 'exited') throw new Error(`the end's reason is "${ended.reason}"`)
      const after = await agentState()
      if (after.alive.includes(pid)) throw new Error(`the stand-in ${pid} still runs`)
      if (after.launch_dirs !== before.launch_dirs - 1) throw new Error(`launch directories ${before.launch_dirs} -> ${after.launch_dirs}`)
      const expected = tr('agent.ended.signal', { cli: tr('agent.cli.claude'), signal: 9 })
      const bar = await keptWithBar(tab, expected)
      if (bar.dataset.reason !== ended.reason) throw new Error(`the bar carries ${JSON.stringify(bar.dataset)}`)
      bar.querySelector<HTMLElement>('[data-testid=agent-ended-close]')!.click()
      await waitFor('the tab to close', () => !workspace.tabs.includes(tab) && !byId(`tab-${tab.key}`))
      return `signal 9 (reason "${ended.reason}"): "${expected}"; pid ${pid} gone`
    })

    await step('an agent that ends cleanly in a tab that is not selected closes it and says so in a notification', async () => {
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      const view = await agentRunning(tab)
      await waitFor('the stand-in pid', () => standInPid(tab))
      const other = await startThroughForm('claude', `${workdir}/guarded`)
      await agentRunning(other)
      if (workspace.activeKey !== other.key) throw new Error(`the selected tab is ${workspace.activeKey}, expected the new one ${other.key}`)
      const before = await agentState()
      const ended = await endsBy(tab, '/exit')
      if (ended.reason !== 'exited' || ended.exit_code !== 0 || ended.signal !== null || ended.conversation !== view.conversation) throw new Error(`the end is ${JSON.stringify(ended)}`)
      await waitFor('the tab to close by itself', () => !workspace.tabs.includes(tab) && !byId(`tab-${tab.key}`), 45000)
      const toast = await waitFor('the notification of the clean end', () => byId('toast-agent-ended'), 3000)
      const cli = tr('agent.cli.claude')
      if (!toast.textContent?.includes(tr('agent.ended.toastClean', { cli }))) throw new Error(`the notification reads "${toast.textContent?.trim()}"`)
      if (byId('toast-agent-failed')) throw new Error('a failure notification is shown for a clean end')
      if (workspace.activeKey !== other.key) throw new Error('the selected tab changed')
      const after = await agentState()
      if (after.launch_dirs !== before.launch_dirs - 1) throw new Error(`launch directories ${before.launch_dirs} -> ${after.launch_dirs}`)
      await closeTab(other.key)
      return `exit 0 in a tab behind tab ${other.key}; notification "${toast.textContent?.trim()}"`
    })

    await step('logout with a running launch leaves no agent process and no launch directory', async () => {
      byId('logout-button')!.click()
      await loginScreenWith('logout')
      const st = await agentState()
      if (st.alive.length) throw new Error(`agent programs left: ${st.alive}`)
      if (st.launch_dirs !== 0 || st.mcp_socket) throw new Error(`left: ${JSON.stringify(st)}`)
      if (services.agents.length) throw new Error('the page still lists launches')
      await nothingLeftInTheCore()
      return `${st.started} programs started, none left`
    })

    await step('a second login offers the tools again, bd included', async () => {
      await startLogin()
      await workspaceOpens()
      const st = await waitForAsync('the services', async () => {
        const s = await agentState()
        return s.running ? s : null
      }, 45000)
      if (!st.tools.includes('bd') || !st.mcp_socket) throw new Error(`after the second login: ${JSON.stringify(st)}`)
      return `${st.tools.length} tools`
    })

    await step('a launch is left running for the window close (the cleanup checks its exact pid)', async () => {
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      await agentRunning(tab)
      const pid = await waitFor('the stand-in pid', () => standInPid(tab))
      const st = await agentState()
      if (!st.alive.includes(pid)) throw new Error(`the stand-in ${pid} is not running`)
      return `pid ${pid} runs while the window closes`
    })
  }

  async function agentPaidCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    let st!: AgentState
    let tab!: Tab
    let pid = 0
    const answered: string[] = []

    await step('the workspace opens and the services run', async () => {
      await workspaceOpens()
      st = await waitForAsync('the services', async () => {
        const s = await agentState()
        return s.running ? s : null
      }, 30000)
      if (!st.cli || !st.workdir) throw new Error('PARTNERIT_SELFTEST_AGENT_CLI and PARTNERIT_SELFTEST_AGENT_WORKDIR must be set')
      return `${st.cli} in ${st.workdir}`
    })

    await step('the real CLI starts from the window with a first prompt and is guarded', async () => {
      const cli = st.cli as 'claude' | 'copilot'
      const prompt = `This is an automated test of the PartnerIT application. Use the MCP tools of the server "partnerit", not your shell.
1. Connect over SSH with the tool tmux_ssh_connect: account tester, host ${targetHost(target)}, port ${target.port}. The user answers any password window in the application; never ask for a password.
2. With tmux_ssh_run, run the command uptime in that session.
3. Disconnect with tmux_ssh_disconnect.
Then report the exact output of step 2.`
      await closeTab((await firstTabRunning()).key)
      tab = openAgentTab(cli, st.workdir!, (cols, rows) =>
        invoke<AgentView>('selftest_agent_start', { request: { cli, directory: st.workdir, cols, rows }, prompt, model: st.model }),
      )
      await agentRunning(tab, 60000)
      const after = await agentState()
      if (after.alive.length !== 1) throw new Error(`agent programs running: ${after.alive}`)
      pid = after.alive[0]
      return `pid ${pid}`
    })

    await step('the agent connects and runs uptime: host key accepted with the button, password typed, folder trust accepted', async () => {
      let trusted = false
      let wentOn = false
      const end = performance.now() + 300000
      for (;;) {
        const view = agentOf(tab.session.id)
        if (view?.used.includes('tmux_ssh_run')) break
        if (view?.ended) throw new Error(`the agent ended early; used ${view.used}`)
        if (performance.now() > end) throw new Error(`timed out; used ${view?.used}; screen: ${bufferLines(tab.session.term).filter((l) => l.trim()).slice(-8).join(' | ')}`)
        const d = byId('prompt-dialog')
        if (d?.dataset.kind === 'host_key_unknown') {
          await approve(byId('prompt-accept'))
          answered.push('host key')
          await waitFor('the host key window to close', () => byId('prompt-dialog') !== d || !byId('prompt-dialog'))
        } else if (d?.dataset.kind === 'password') {
          await typePassword(target.password)
          answered.push('password')
        } else if (!trusted && bufferLines(tab.session.term).some((l) => /Do you trust the files in this folder|Yes, I trust this folder/.test(l))) {
          type(tab.session, '\r')
          trusted = true
          answered.push('folder trust')
        }
        // Antigravity CLI gives the model no MCP tool in the first turn (crates/agents/src/antigravity.rs, FIRST_TURN): the agent asks for
        // another message, and the person sends one.
        if (st.cli === 'antigravity' && !wentOn && view?.tools && !view.used.length && bufferLines(tab.session.term).some((l) => /go on/i.test(l)) && bufferLines(tab.session.term).some((l) => l.includes('? for shortcuts'))) {
          wentOn = true
          type(tab.session, 'go on')
          await sleep(1000)
          type(tab.session, '\r')
          answered.push('"go on" after the first turn')
        }
        await sleep(250)
      }
      const guard = guardShown(tab)?.dataset.guard
      if (guard !== 'guarded') throw new Error(`the launch is shown as ${guard}`)
      return `answered: ${answered.join(', ')}; used ${agentOf(tab.session.id)?.used.join(', ')}`
    })

    await step('the agent disconnects (or 90 s pass) and closing the tab ends the CLI process (exact pid)', async () => {
      await waitFor('tmux_ssh_disconnect', () => agentOf(tab.session.id)?.used.includes('tmux_ssh_disconnect'), 90000).catch(() => undefined)
      const used = agentOf(tab.session.id)?.used ?? []
      await closeTab(tab.key)
      const after = await agentState()
      if (after.alive.includes(pid)) throw new Error(`the CLI ${pid} still runs`)
      if (after.launch_dirs !== 0) throw new Error(`${after.launch_dirs} launch directories left`)
      return `used ${used.join(', ')}; pid ${pid} gone`
    })
    report.agent = { answered }
  }

  /** What the cases of workspaces, issues, machines and clusters borrow (selftest-scope-kit.ts). */
  const scopeKit = (): ScopeKit => ({
    step,
    call,
    waitFor,
    waitForAsync,
    report,
    workspaceOpens,
    workdir: () =>
      waitForAsync('the services and the directory of the agents', async () => {
        const st = await agentState()
        return st.running ? st.workdir : null
      }),
    agentRunning: (tab) => agentRunning(tab),
    type: (tab, text) => type(tab.session, text),
    wholeLines: (tab) => wholeLines(tab.session.term),
  })

  // ---- the work mode: the first-start choice, the standalone workspace, the settings

  const radio = (id: string) => byId(id) as HTMLInputElement | null
  const refusal = (fn: () => Promise<unknown>) => fn().then(() => 'accepted', (e) => (e as { code?: string }).code ?? String(e))
  const modeNow = async () => (await api.appState()).work_mode
  /** A key press as the window's shortcut handler sees it; true when the handler took it. */
  const shortcutTaken = (code: string) => !window.dispatchEvent(new KeyboardEvent('keydown', { code, key: code.slice(3), ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true }))

  async function modeChoiceCase(): Promise<void> {
    await step('the first start shows the choice of the work mode in the system language, and nothing else', async () => {
      await waitFor('the choice of the work mode', () => byId('mode-choice'))
      report.lang = document.documentElement.lang
      if (document.documentElement.lang !== lang) throw new Error(`page language ${document.documentElement.lang}, expected ${lang}`)
      const title = document.getElementById('mode-title')?.textContent?.trim()
      if (title !== tr('mode.choice.title')) throw new Error(`the heading reads "${title}", expected "${tr('mode.choice.title')}"`)
      for (const m of ['standalone', 'server']) {
        const tile = byId(`mode-tile-${m}`)
        if (!tile) throw new Error(`there is no ${m} tile`)
        const name = tile.querySelector('h2')?.textContent?.trim()
        if (name !== tr(`mode.choice.${m}.title`)) throw new Error(`the ${m} tile is titled "${name}"`)
        if (!tile.querySelector('svg')) throw new Error(`the ${m} tile has no drawing`)
        if (tile.querySelectorAll('li').length !== 3) throw new Error(`the ${m} tile lists ${tile.querySelectorAll('li').length} facts`)
      }
      if (byId('tabs') || byId('login-screen') || byId('settings-entry')) throw new Error('something besides the choice is offered')
      const mode = await modeNow()
      if (mode.value !== null || mode.source !== 'none' || !mode.editable) throw new Error(`the application reports ${JSON.stringify(mode)}`)
      return `${lang}: "${title}"`
    })
    await step('no work has started and no login is possible before the choice', async () => {
      const detail = await nothingLeftInTheCore()
      const login = await refusal(() => api.loginStart())
      if (login !== 'login_unavailable') throw new Error(`login_start answered ${login}`)
      if (workspace.tabs.length) throw new Error(`${workspace.tabs.length} terminal views exist`)
      return `${detail}; login_start: ${login}`
    })
    await step('the two tiles are one group of radio buttons in a form, each with its name, none chosen', async () => {
      const form = byId('mode-form') as HTMLFormElement | null
      const radios = [...document.querySelectorAll<HTMLInputElement>('[data-testid=mode-form] input[type=radio]')]
      if (!form || radios.length !== 2) throw new Error(`${radios.length} radio buttons in the form`)
      if (new Set(radios.map((r) => r.name)).size !== 1 || !radios[0].name) throw new Error('the radio buttons do not share one name')
      for (const r of radios) {
        if (r.disabled || r.tabIndex < 0) throw new Error(`the ${r.value} radio button cannot be reached with the keyboard`)
        if (r.checked) throw new Error(`${r.value} is chosen in advance`)
        if (r.closest('label') !== byId(`mode-tile-${r.value}`)) throw new Error(`the ${r.value} tile is not the label of its radio button`)
        const name = document.getElementById(r.getAttribute('aria-labelledby') ?? '')?.textContent?.trim()
        if (name !== tr(`mode.choice.${r.value}.title`)) throw new Error(`the ${r.value} radio button is named "${name}"`)
        if (!document.getElementById(r.getAttribute('aria-describedby') ?? '')) throw new Error(`the ${r.value} radio button has no description`)
        r.focus()
        if (document.activeElement !== r) throw new Error(`the ${r.value} radio button does not take the keyboard`)
      }
      const submit = byId('mode-continue') as HTMLButtonElement | null
      if (!submit || submit.type !== 'submit' || submit.form !== form || submit.disabled) throw new Error('the form has no usable submit button')
      return `${radios.map((r) => r.value).join(', ')}; submit "${submit.textContent?.trim()}"`
    })
    await step('"Continue" with nothing chosen asks for a choice and changes nothing', async () => {
      byId('mode-continue')!.click()
      const missing = await waitFor('the request to choose', () => byId('mode-missing'))
      if (missing.textContent?.trim() !== tr('mode.choice.missing')) throw new Error(`it reads "${missing.textContent?.trim()}"`)
      if (document.activeElement !== radio('mode-radio-standalone')) throw new Error('the keyboard is not on the first tile')
      if (byId('restarting')) throw new Error('the restarting state is shown')
      if ((await modeNow()).value !== null) throw new Error('a mode is set')
      return `"${missing.textContent?.trim()}"`
    })
    await step('choosing a tile marks it, and only it', async () => {
      const marks = () => ['standalone', 'server'].map((m) => `${byId(`mode-tile-${m}`)!.dataset.checked}/${radio(`mode-radio-${m}`)!.checked}`).join(' ')
      radio('mode-radio-server')!.click()
      await waitFor('the server tile to be marked', () => marks() === 'false/false true/true')
      if (byId('mode-missing')) throw new Error('the request to choose is still shown')
      radio('mode-radio-standalone')!.click()
      await waitFor('the standalone tile to be marked', () => marks() === 'true/true false/false')
      if (byId('restarting')) throw new Error('choosing a tile already sent the form')
      return marks()
    })
    await step('sending the form with standalone chosen calls the command and shows the restarting state', async () => {
      // What Enter in the group does: the form is sent through its submit button.
      ;(byId('mode-form') as HTMLFormElement).requestSubmit(byId('mode-continue'))
      const state = await waitFor('the restarting state', () => byId('restarting'))
      if (state.dataset.mode !== 'standalone') throw new Error(`it names the mode ${state.dataset.mode}`)
      const text = state.textContent ?? ''
      if (!text.includes(tr('mode.restarting.title')) || !text.includes(tr('mode.name.standalone'))) throw new Error(`it reads "${text.trim()}"`)
      // This build answers the command instead of restarting: the state stays, and no error takes its place.
      await sleep(1500)
      if (!byId('restarting') || byId('mode-problem') || byId('mode-form')) throw new Error('the restarting state did not stay')
      if (document.querySelector('[data-testid=mode-choice] button')) throw new Error('a button is offered while restarting')
      return `"${tr('mode.restarting.title')}"`
    })
  }

  /** The settings, from their entry in the top bar's Menu. */
  async function openSettings(): Promise<HTMLElement> {
    await waitFor('the menu of the top bar', () => byId('bar-menu'))
    pressTool('settings-entry')
    return waitFor('the settings dialog', () => byId('settings-dialog'))
  }

  async function standaloneCase(): Promise<void> {
    await step('the workspace opens without a login', async () => {
      await workspaceOpens()
      if (byId('login-screen') || byId('mode-choice')) throw new Error('another screen is shown')
      const s = await api.appState()
      if (s.account !== null || s.dev_no_login || s.work_mode.value !== 'standalone' || s.work_mode.source !== 'file') throw new Error(`the application reports ${JSON.stringify(s)}`)
      const login = await refusal(() => api.loginStart())
      if (login !== 'login_unavailable') throw new Error(`login_start answered ${login}`)
      return `no account; login_start: ${login}`
    })
    await step('a held audit log: the workspace says the tools did not start and why; Try again starts them once it is free', async () => {
      const band = await waitFor('the message that the tools did not start', () => byId('tools-failed'))
      const status = await api.toolsStatus()
      if (status.state !== 'failed' || status.reason?.code !== 'audit_locked') throw new Error(`the application reports ${JSON.stringify(status)}`)
      if (band.dataset.code !== 'audit_locked') throw new Error(`the message is for ${band.dataset.code}`)
      const reason = byId('tools-failed-reason')?.textContent ?? ''
      if (!reason.includes(tr('tools.reason.audit_locked'))) throw new Error(`the reason reads "${reason.trim()}"`)
      if (!byId('tools-failed-detail')?.textContent?.includes('audit')) throw new Error('the technical detail does not name the audit log')
      const launch = await api.agentStart({ cli: 'claude', directory: '', cols: 80, rows: 24 }).then(
        () => null,
        (e) => e as { code?: string; data?: { code?: string } },
      )
      if (launch?.code !== 'tools_failed' || launch.data?.code !== 'audit_locked') throw new Error(`an agent launch gave ${JSON.stringify(launch)}`)
      const retry = () => byId('tools-retry')!.click()
      retry()
      await waitFor('the retry to start', () => tools.retrying || tools.status?.state !== 'failed', 5000)
      await waitFor('the retry to end', () => !tools.retrying)
      if (!byId('tools-failed') || tools.status?.state !== 'failed') throw new Error(`with the log still held the state is ${tools.status?.state}`)
      await invoke('selftest_signal', { name: 'tools-release' })
      // The script lets the log go within a fraction of a second; Try again until it is free.
      await waitForAsync('the tools to start after Try again', async () => {
        if (!tools.retrying && byId('tools-failed')) retry()
        await sleep(500)
        return !byId('tools-failed') && (await api.toolsStatus()).state === 'ready'
      }, 20000)
      return 'audit_locked shown with its reason; agent launch refused (tools_failed); a retry while held kept the message; after the release the tools run'
    })
    await step('a terminal runs a command', () => terminalRuns('STANDALONE'))
    await step('the status bar says that the application works standalone; the menu has no account and no "Log out"', async () => {
      const mode = byId('work-mode-indicator')
      const label = byId('work-mode-name')?.textContent?.trim()
      if (mode?.dataset.mode !== 'standalone' || label !== tr('mode.indicator.standalone')) throw new Error(`the status bar reads "${label}" (${mode?.dataset.mode})`)
      if (byId('work-mode-account')) throw new Error('the status bar names an account')
      toolInMenu('settings-entry')
      if (byId('logout-button') || byId('account') || byId('account-roles')) throw new Error('the menu shows an account or "Log out"')
      byId('bar-menu')!.click()
      return `"${label}"`
    })
    await step('nothing of the synchronisation is in the page or reachable', async () => {
      const status = await api.syncStatus()
      if (status.state !== 'disabled') throw new Error(`the application reports the synchronisation as ${status.state}`)
      await waitFor('the page to know the state', () => services.sync?.state === 'disabled')
      for (const id of ['sync-entry', 'sync-state', 'sync-panel', 'sync-send-now']) if (byId(id)) throw new Error(`${id} is in the page`)
      // The shortcut: the sessions one is taken (so the key press reaches the handler), the synchronisation one is not.
      if (!shortcutTaken('KeyS')) throw new Error('Ctrl+Shift+S did not reach the shortcut handler')
      await waitFor('the sessions panel', () => byId('sessions-panel')?.getClientRects().length)
      toggleSide('sessions')
      if (shortcutTaken('KeyY')) throw new Error('Ctrl+Shift+Y was taken as a shortcut')
      toggleSide('sync')
      await sleep(300)
      if (services.panelOpen || byId('sync-panel')) throw new Error('the synchronisation panel opened')
      byId('shortcuts-entry')!.click()
      await waitFor('the list of shortcuts', () => byId('shortcuts-dialog'))
      const rows = [...document.querySelectorAll<HTMLElement>('[data-testid=shortcuts-dialog] [data-shortcut]')].map((r) => r.dataset.shortcut)
      if (!rows.includes('sessions') || rows.includes('sync')) throw new Error(`the list of shortcuts has ${rows.join(', ')}`)
      byId('shortcuts-close')!.click()
      await waitFor('the list of shortcuts to close', () => !byId('shortcuts-dialog'))
      for (const key of ['sync.title', 'sync.state.up_to_date', 'sync.state.stopped']) {
        if (document.body.textContent?.includes(tr(key))) throw new Error(`the page says "${tr(key)}"`)
      }
      return `state ${status.state}; ${rows.length} shortcuts listed, none for the synchronisation`
    })
    await step('the settings show the standalone mode as the one in use', async () => {
      await openSettings()
      const setting = byId('work-mode-setting')!
      if (setting.dataset.mode !== 'standalone' || setting.dataset.editable !== 'true') throw new Error(`mode ${setting.dataset.mode}, editable ${setting.dataset.editable}`)
      const [own, other] = [radio('work-mode-standalone')!, radio('work-mode-server')!]
      if (!own.checked || other.checked || own.disabled || other.disabled) throw new Error('the radio buttons do not show the mode in force')
      if (!own.closest('label')?.contains(byId('work-mode-in-use'))) throw new Error('the mode in force is not marked')
      if (byId('work-mode-change')?.getAttribute('aria-disabled') !== 'true') throw new Error('"Change the mode" is offered although nothing is changed')
      if (byId('work-mode-pinned')) throw new Error('the mode is shown as set by the environment')
      // Pressed while nothing is changed, the button does nothing.
      byId('work-mode-change')!.click()
      await sleep(200)
      if (byId('mode-confirm')) throw new Error('the confirmation opened with nothing changed')
      return `"${own.closest('label')?.textContent?.trim()}"`
    })
    await step('a change asks for confirmation with Cancel focused, and Cancel changes nothing', async () => {
      radio('work-mode-server')!.click()
      await waitFor('the change to be offered', () => byId('work-mode-change')?.getAttribute('aria-disabled') === 'false')
      if (byId('mode-confirm')) throw new Error('choosing the other mode already asked or changed')
      byId('work-mode-change')!.click()
      const confirm = await waitFor('the confirmation', () => byId('mode-confirm'))
      const title = byId('mode-confirm-title')?.textContent?.trim()
      const expected = tr('mode.confirm.title', { mode: tr('mode.name.server') })
      if (confirm.dataset.mode !== 'server' || title !== expected) throw new Error(`the confirmation reads "${title}", expected "${expected}"`)
      const text = confirm.textContent ?? ''
      for (const key of ['mode.confirm.ends', 'mode.confirm.data']) if (!text.includes(tr(key))) throw new Error(`the confirmation does not say "${tr(key)}"`)
      await waitFor('Cancel to have the keyboard', () => document.activeElement === byId('mode-confirm-cancel'), 3000)
      if ((await api.list()).length === 0) throw new Error('the terminals ended before the confirmation')
      byId('mode-confirm-cancel')!.click()
      await waitFor('the confirmation to close', () => !byId('mode-confirm'))
      if (!byId('settings-dialog')) throw new Error('the settings closed with the confirmation')
      if (!radio('work-mode-standalone')!.checked) throw new Error('the settings do not show the mode in force again')
      if ((await modeNow()).value !== 'standalone') throw new Error('the mode changed')
      if ((await api.list()).length === 0) throw new Error('Cancel ended the terminals')
      const tab = workspace.tabs[0]
      type(tab.session, 'echo KEPT_$((6*7))\r')
      await waitFor('KEPT_42', () => hasLine(tab.session.term, 'KEPT_42'))
      return `"${title}"; the terminal still runs`
    })
    await step('confirming ends every terminal and shows the restarting state', async () => {
      radio('work-mode-server')!.click()
      await waitFor('the change to be offered', () => byId('work-mode-change')?.getAttribute('aria-disabled') === 'false')
      byId('work-mode-change')!.click()
      await waitFor('the confirmation', () => byId('mode-confirm'))
      await approve(byId('mode-confirm-ok'))
      const state = await waitFor('the restarting state', () => byId('restarting'))
      if (state.dataset.mode !== 'server' || !byId('mode-confirm')?.contains(state)) throw new Error('the restarting state is not the one of the confirmation')
      if (byId('mode-confirm')!.querySelector('button')) throw new Error('a button is offered while restarting')
      // This build ends the work and answers instead of restarting.
      await waitForAsync('every terminal to end', async () => (await leftovers())[0] === 0, 30000)
      if (!byId('restarting') || byId('mode-confirm-problem')) throw new Error('the restarting state did not stay')
      return nothingLeftInTheCore()
    })
  }

  async function modePinnedCase(): Promise<void> {
    await step('the workspace opens in the mode that PARTNERIT_WORK_MODE sets', async () => {
      await workspaceOpens()
      const mode = await modeNow()
      if (mode.value !== 'standalone' || mode.source !== 'environment' || mode.editable) throw new Error(`the application reports ${JSON.stringify(mode)}`)
      return `${mode.value} from the ${mode.source}`
    })
    await step('the settings show the mode read-only and say who set it', async () => {
      await openSettings()
      const setting = byId('work-mode-setting')!
      if (setting.dataset.mode !== 'standalone' || setting.dataset.editable !== 'false') throw new Error(`mode ${setting.dataset.mode}, editable ${setting.dataset.editable}`)
      const [own, other] = [radio('work-mode-standalone')!, radio('work-mode-server')!]
      if (!own.checked || other.checked) throw new Error('the radio buttons do not show the mode in force')
      if (!own.matches(':disabled') || !other.matches(':disabled')) throw new Error('the radio buttons can be changed')
      other.click()
      await sleep(200)
      if (other.checked || !own.checked) throw new Error('a click changed the choice')
      const note = byId('work-mode-pinned')?.textContent?.trim()
      if (note !== tr('settings.mode.pinned') || !note.includes('PARTNERIT_WORK_MODE')) throw new Error(`the note reads "${note}"`)
      if (byId('work-mode-change') || byId('mode-confirm')) throw new Error('a change is offered')
      return `"${note}"`
    })
    await step('the application refuses a change of a mode set by the environment', async () => {
      const answer = await refusal(() => api.workModeSet('server'))
      if (answer !== 'work_mode_from_environment') throw new Error(`work_mode_set answered ${answer}`)
      if ((await modeNow()).value !== 'standalone') throw new Error('the mode changed')
      byId('settings-close')!.click()
      await waitFor('the settings to close', () => !byId('settings-dialog'))
      return `work_mode_set: ${answer}; ${await terminalRuns('PINNED')}`
    })
  }

  // ---- the kb case: the question about a new host and the Systems view (job-q45.6, job-q45.4), and a host in two
  // systems (job-1tm.5): a second system, its notes and switches, and taking it out of one

  async function kbCase(): Promise<void> {
    const target = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
    const NAME = 'Selftest shop'
    const PREFIX = 'stshop'
    const SECOND = 'Selftest billing'
    const SECOND_PREFIX = 'stbill'
    const COLLECTOR = 'linux.listening'
    const NOTE = 'Selftest note: nginx serves the shop on this host.'
    let hostId = ''
    let systemId = ''
    let secondId = ''
    const input = (testid: string, value: string) => {
      const el = byId(testid) as HTMLInputElement | null
      if (!el) throw new Error(`no field ${testid}`)
      el.value = value
      el.dispatchEvent(new Event('input', { bubbles: true }))
    }
    const item = (testid: string, id: string) => document.querySelector<HTMLElement>(`[data-testid=${testid}][data-id="${id}"]`)
    const collector = () => document.querySelector<HTMLInputElement>(`[data-testid=kb-collector][data-id="${COLLECTOR}"]`)
    interface Settings {
      editable: boolean
      switches: { disabled: string[] }
      effective: { disabled: string[] }
      by_system: { id: string; disabled: string[] }[]
    }
    const settingsOf = (kind: string, id: string) => invoke<Settings>('kb_settings_get', { kind, id })
    const systemsOfHost = async () => {
      const rows = await invoke<{ id: string; hosts: { host_id: string; system_ids: string[] }[] }[]>('registry_systems_list')
      const listedIn = rows.filter((s) => s.hosts.some((h) => h.host_id === hostId)).map((s) => s.id)
      const ids = rows.flatMap((s) => s.hosts).find((h) => h.host_id === hostId)?.system_ids ?? []
      return { listedIn, ids }
    }
    const notesOf = (system?: string) =>
      invoke<{ notes: { text: string; system_id: string | null }[] }>('kb_notes', { kind: 'host', id: hostId, ...(system ? { system } : {}) })
    const hostRows = () => [...document.querySelectorAll<HTMLElement>(`[data-testid=kb-host][data-id="${hostId}"]`)].map((e) => e.dataset.system)
    /** "Manage" on the page of the shown item, opened as a person opens it: the systems, the collection and the history. */
    const openManage = async () => {
      const manage = await waitFor('"Manage" on the page', () => byId('kb-manage') as HTMLDetailsElement | null)
      if (!manage.open) byId('kb-manage-summary')!.click()
      await waitFor('"Manage" to be open', () => (byId('kb-manage') as HTMLDetailsElement | null)?.open && byId('kb-collection')?.getClientRects().length, 3000)
    }

    await step('the workspace opens from the stored login and the tools start', async () => {
      await workspaceOpens()
      await waitForAsync('the services', async () => (await sshState()).running, 20000).catch(() => undefined)
      if (!(await sshState()).running) throw new Error('the services did not start after the login')
      const unassigned = await invoke<unknown[]>('registry_hosts_unassigned')
      if (unassigned.length) throw new Error(`the registry has ${unassigned.length} host(s) before the first connect`)
      return 'no host recorded yet'
    })

    // Whether the window announced the new host (a notification and a count). It is asserted in the last step, so the
    // rest of the case runs when it is missing and the failure still names it.
    let announced: string | null = null

    await step('a connect records a new host without opening a question', async () => {
      const pending = call('tmux_ssh_connect', { target: target.target, port: target.port })
      await dialog('host_key_unknown')
      await approve(byId('prompt-accept'))
      await typePassword(target.password)
      const r = await pending
      if (r.is_error) throw new Error(`connect failed: ${r.text.slice(0, 300)}`)
      const rows = await invoke<{ host_id: string; short_id: string; address: string | null }[]>('registry_hosts_unassigned')
      const host = rows.find((h) => (h.address ?? '').endsWith(`:${target.port}`))
      if (!host) throw new Error(`the host is not among the hosts without a system: ${JSON.stringify(rows)}`)
      hostId = host.host_id
      const toast = await waitFor('the notification of the new host', () => byId('toast-host'), 20000).catch(() => null)
      if (toast) announced = `"${toast.querySelector('.toast-title')?.textContent?.trim()}"; count ${byId('kb-count')?.textContent?.trim()}`
      if (byId('host-dialog')) throw new Error('the question opened by itself')
      return `host ${host.short_id}; announced: ${announced ?? 'no'}`
    })

    await step('with a terminal in front, the notification of the new host opens its question where it is seen; Escape closes it and the terminal works', async () => {
      const tab = await openShell()
      if (byId('kb-view')?.getClientRects().length) throw new Error('the Systems view is on screen: the question would be seen anyway')
      ;(await waitFor('the button of the notification', () => byId('toast-host-choose'), 5000)).click()
      const form = await waitFor('the question', () => byId('host-dialog'), 5000)
      if (form.dataset.host !== hostId) throw new Error(`the question is about ${form.dataset.host}`)
      const dialog = form.closest('dialog')!
      const lookup = await waitFor('the server to answer', () => (form.dataset.lookup === 'looking' ? null : form.dataset.lookup), 20000)
      // With nothing to choose from (no system yet, no candidate) the question has only the fields of a new system.
      await waitFor('the choices', () => form.querySelector('.host-choices'), 10000)
      const wrong = notSeen(dialog)
      if (wrong) throw new Error(`the question is open and is not seen: ${wrong}`)
      const choices = () => [...form.querySelectorAll<HTMLElement>('[name=host-choice]')]
      // A server's candidates can come above the choice that has the keyboard already.
      await waitFor('the keyboard on the first choice', () => {
        if (!choices().length) return document.activeElement === byId('host-system-name')
        const at = choices().indexOf(document.activeElement as HTMLElement)
        return at === 0 || (at > 0 && lookup === 'known')
      }, 3000)
      const on = (document.activeElement as HTMLElement).dataset.testid
      requestClose(dialog)
      await waitFor('the question to close', () => !byId('host-dialog') && !document.querySelector('dialog:modal'), 5000)
      const panel = document.getElementById(`panel-${tab.key}`)
      const covered = notSeen(panel)
      if (covered) throw new Error(`the terminal is not usable after the question: ${covered}`)
      tab.session.focus()
      await waitFor('the keyboard in the terminal', () => panel!.contains(document.activeElement), 3000)
      if (!(await invoke<{ host_id: string }[]>('registry_hosts_unassigned')).some((h) => h.host_id === hostId)) throw new Error('closing the question placed the host')
      await closeTab(tab.key)
      return `seen over the terminal, keyboard on ${on}`
    })

    await step('the Systems view lists the host without a system, and its question opens from there', async () => {
      pressTool('kb-entry')
      await waitFor('the view with the keyboard in the field that finds an item', () => document.activeElement?.id === 'kb-filter', 5000)
      const row = await waitFor('the host among the hosts without a system', () => item('kb-unassigned-host', hostId), 10000)
      row.click()
      ;(await waitFor('the button to choose a system', () => byId('kb-choose-system'))).click()
      const form = await waitFor('the question', () => byId('host-dialog'))
      if (form.dataset.host !== hostId) throw new Error(`the question is about ${form.dataset.host}`)
      const lookup = await waitFor('the server to answer', () => {
        const v = byId('host-dialog')?.dataset.lookup
        return v && v !== 'looking' ? v : null
      }, 20000)
      if (!['unknown', 'not_known_now', 'known'].includes(lookup)) throw new Error(`the lookup state is "${lookup}"`)
      await waitFor('the keyboard in the question', () => byId('host-dialog')?.contains(document.activeElement), 3000)
      report.kb_lookup = lookup
      return `lookup ${lookup}; keyboard on ${(document.activeElement as HTMLElement | null)?.dataset.testid}`
    })

    await step('naming a new system: a wrong prefix is refused at its field, then the system is stored with the host and its system groups', async () => {
      byId('host-choice-new')?.click()
      await sleep(50)
      input('host-system-name', NAME)
      input('host-system-prefix', 'X')
      // The system groups field (job-hzwk): a comma ends a group, "Retail" is written in lower case, the repeat is dropped,
      // and "web", still typed, is added when the form is sent.
      input('host-system-area', 'Retail, ops, retail, web')
      await sleep(50)
      const typed = [...document.querySelectorAll<HTMLElement>('[data-testid=host-system-area-item]')].map((e) => e.dataset.value).join()
      if (typed !== 'retail,ops') throw new Error(`the groups field holds "${typed}"`)
      byId('host-submit')!.click()
      await waitFor('the prefix to be refused', () => byId('host-prefix-error'), 3000)
      if ((await invoke<unknown[]>('registry_systems_list')).length) throw new Error('a system was stored with a wrong prefix')
      input('host-system-prefix', PREFIX)
      byId('host-submit')!.click()
      await waitFor('the question to close', () => !byId('host-dialog'), 10000)
      await waitFor('the notification of the placement', () => byId('toast-host-placed'), 5000)
      const systems = await invoke<{ id: string; name: string; prefix: string; areas: string[]; hosts: { host_id: string }[] }[]>('registry_systems_list')
      const sys = systems.find((s) => s.name === NAME)
      if (!sys || sys.prefix !== PREFIX || !sys.hosts.some((h) => h.host_id === hostId)) throw new Error(`the registry holds ${JSON.stringify(systems)}`)
      if (sys.areas.join() !== 'retail,ops,web') throw new Error(`the system is in the groups ${JSON.stringify(sys.areas)}`)
      systemId = sys.id
      if (byId('kb-count')) throw new Error('the Systems tool still counts a waiting host')
      return `system ${sys.id.slice(0, 8)} "${sys.name}" (${sys.prefix}, groups ${sys.areas.join(', ')}) with the host`
    })

    await step('the Systems view (still open) lists the system with its host, and no host without a system', async () => {
      if (!byId('kb-view')?.getClientRects().length) throw new Error('the view closed with the question')
      const sys = await waitFor('the system in the list', () => item('kb-system', systemId))
      if (sys.querySelector('[data-testid=kb-system-name]')?.textContent?.trim() !== NAME) throw new Error(`the list names it "${sys.textContent?.trim()}"`)
      const host = item('kb-host', hostId)
      if (!host || host.dataset.system !== systemId) throw new Error('the host is not listed under its system')
      if (item('kb-unassigned-host', hostId)) throw new Error('the host is still listed without a system')
      if (!byId('kb-unassigned-none')) throw new Error('the group of hosts without a system is not empty')
      return `"${sys.textContent?.trim().replace(/\s+/g, ' ')}" / "${host.textContent?.trim().replace(/\s+/g, ' ')}"`
    })

    await step('the file agents read about the system: its state, path and time as the application gives them', async () => {
      item('kb-system', systemId)!.click()
      await waitFor('the detail of the system', () => byId('kb-detail')?.dataset.id === systemId)
      const panel = await waitFor('the part with the file', () => {
        const p = byId('kb-document')
        return p && p.dataset.exists !== undefined ? p : null
      })
      if (byId('kb-document-toggle')!.getAttribute('aria-expanded') !== 'true') byId('kb-document-toggle')!.click()
      await waitFor('the opened file', () => panel.dataset.open === 'true' && (byId('kb-document-text') || byId('kb-document-none')))
      const doc = await invoke<{ exists: boolean; path: string; text: string | null; redacted: number }>('kb_document', { kind: 'system', id: systemId })
      if ((panel.dataset.exists === 'true') !== doc.exists) throw new Error(`the panel says exists=${panel.dataset.exists}, the application ${doc.exists}`)
      if (doc.exists) {
        if (byId('kb-document-path')?.textContent?.trim() !== doc.path) throw new Error(`the path reads "${byId('kb-document-path')?.textContent?.trim()}"`)
        if (!byId('kb-document-text')?.textContent?.includes(NAME)) throw new Error('the shown document does not name the system')
        if (!byId('kb-document-time')?.textContent?.trim()) throw new Error('no time is shown')
      } else if (!byId('kb-document-none') || !panel.textContent?.includes(doc.path)) throw new Error('the empty document does not say where it will be written')
      return `exists ${doc.exists}; ${doc.path}`
    })

    await step('a collection setting is changed only on Save; the host keeps its own switches and shows the system\'s in effect', async () => {
      await openManage()
      const form = await waitFor('the settings of the system', () => {
        const f = byId('kb-settings')
        return f && f.dataset.applies === `system:${systemId}` ? f : null
      })
      if (form.dataset.editable !== 'true') throw new Error('the settings of the system are read-only')
      const box = await waitFor('the collector', () => collector())
      if (!box.checked) throw new Error(`${COLLECTOR} is off from the start`)
      box.click()
      await waitFor('the draft', () => byId('kb-settings')?.dataset.dirty === 'true', 2000)
      if ((await settingsOf('system', systemId)).switches.disabled.includes(COLLECTOR)) throw new Error('the change was stored before Save')
      byId('kb-settings-save')!.click()
      await waitFor('the settings to be saved', () => byId('kb-settings-state')?.dataset.state === 'saved', 5000)
      const after = await settingsOf('system', systemId)
      if (!after.switches.disabled.includes(COLLECTOR)) throw new Error(`the application holds ${JSON.stringify(after.switches)}`)
      item('kb-host', hostId)!.click()
      const own = await waitFor('the settings shown on the host', () => {
        const f = byId('kb-settings')
        return f && byId('kb-detail')?.dataset.id === hostId && byId('kb-effective') ? f : null
      })
      // Owner's decision of 2026-12-10: the host's own switches stay editable; the system's apply together with them.
      if (own.dataset.editable !== 'true') throw new Error('the host\'s own settings are read-only')
      if (own.dataset.applies !== `host:${hostId} system:${systemId}`) throw new Error(`the host's settings come from "${own.dataset.applies}"`)
      const hostBox = collector()
      if (!hostBox || !hostBox.checked || hostBox.matches(':disabled')) throw new Error('the host\'s own switch is not shown on and editable')
      const offBy = hostBox.closest('.kb-collector')?.querySelector<HTMLElement>('[data-testid=kb-collector-off-by]')
      if (offBy?.dataset.by !== systemId) throw new Error('the collector does not say the system switched it off')
      const eff = document.querySelector<HTMLElement>(`[data-testid=kb-effective-item][data-id="${COLLECTOR}"]`)
      if (!eff || eff.dataset.by !== systemId) throw new Error(`the effective switches do not name the system: ${byId('kb-effective')?.textContent?.trim()}`)
      const view = await settingsOf('host', hostId)
      if (!view.effective.disabled.includes(COLLECTOR) || view.switches.disabled.length) throw new Error(`the application holds ${JSON.stringify(view)}`)
      report.kb = { system_id: systemId, host_id: hostId, name: NAME, prefix: PREFIX, disabled: after.switches.disabled }
      return `disabled ${JSON.stringify(after.switches.disabled)} on the system; in effect on the host: "${eff.textContent?.trim().replace(/\s+/g, ' ')}"`
    })

    await step('a note of the host in its system is shown under that system', async () => {
      const r = await call('kb_note', { host: hostId, kind: 'observation', text: NOTE, basis: 'Written by the window self-test.' })
      if (r.is_error) throw new Error(`kb_note failed: ${r.text.slice(0, 300)}`)
      const notes = (await notesOf()).notes
      if (!notes.some((n) => n.text === NOTE && n.system_id === systemId)) throw new Error(`the note is not in the system: ${JSON.stringify(notes)}`)
      const shown = await waitFor('the note on the host\'s page', () => document.querySelector<HTMLElement>(`[data-testid=kb-note][data-system="${systemId}"]`), 10000)
      if (!shown.textContent?.includes(NOTE)) throw new Error(`the note reads "${shown.textContent?.trim()}"`)
      if (!shown.getClientRects().length) throw new Error('the note is not in view on the page')
      if (shown.querySelector('[data-testid=kb-note-menu]')) throw new Error('an agent\'s note can be edited by the person')
      return 'the note belongs to the placement in the first system'
    })

    await step('a person writes, changes and deletes a note of their own on the host\'s page', async () => {
      const OWN = 'Selftest own note: written by the person.'
      const ownNote = () => document.querySelector<HTMLElement>('[data-testid=kb-note][data-own]')
      const write = (text: string) => {
        const field = byId('kb-note-text') as HTMLTextAreaElement
        field.value = text
        field.dispatchEvent(new Event('input', { bubbles: true }))
      }
      byId('kb-note-add')!.click()
      await waitFor('the field of the note with the keyboard', () => document.activeElement === byId('kb-note-text') && byId('kb-note-text'), 5000)
      write(OWN)
      await sleep(50)
      byId('kb-note-save')!.click()
      await waitFor('the person\'s note', () => ownNote()?.textContent?.includes(OWN) && !byId('kb-note-form'), 10000)
      if (!(await notesOf()).notes.some((n) => n.text === OWN && n.system_id === systemId)) throw new Error('the note is not stored in the host\'s system')
      pressInRowMenu(ownNote(), 'kb-note-edit')
      await waitFor('the note in the field', () => (byId('kb-note-text') as HTMLTextAreaElement | null)?.value === OWN, 5000)
      write(`${OWN} Changed.`)
      await sleep(50)
      byId('kb-note-save')!.click()
      await waitFor('the changed note', () => ownNote()?.textContent?.includes('Changed.') && !byId('kb-note-form'), 10000)
      pressInRowMenu(ownNote(), 'kb-note-delete')
      await waitFor('the question before the deletion, on the safe answer', () => document.activeElement === byId('kb-note-delete-cancel') && byId('kb-note-delete-cancel'), 5000)
      if (!(await notesOf()).notes.some((n) => n.text.startsWith(OWN))) throw new Error('the note was deleted before the answer')
      byId('kb-note-delete-ok')!.click()
      await waitFor('the note to go', () => !ownNote(), 10000)
      if ((await notesOf()).notes.some((n) => n.text.startsWith(OWN))) throw new Error('the note is still stored')
      return 'written, changed, deleted after the question'
    })

    await step('the host is added to a second system from its detail; it is listed under both', async () => {
      await openManage()
      ;(await waitFor('the button to add a system', () => byId('kb-add-system'))).click()
      const form = await waitFor('the question', () => byId('host-dialog'))
      if (form.dataset.host !== hostId) throw new Error(`the question is about ${form.dataset.host}`)
      await waitFor('the server to answer', () => {
        const v = byId('host-dialog')?.dataset.lookup
        return v && v !== 'looking' ? v : null
      }, 20000)
      if (byId('host-dialog-ident')?.dataset.systems !== '1' || !byId('host-dialog-systems')?.textContent?.includes(NAME)) throw new Error('the question does not name the system the host is in')
      byId('host-choice-new')?.click()
      await sleep(50)
      input('host-system-name', SECOND)
      input('host-system-prefix', SECOND_PREFIX)
      byId('host-submit')!.click()
      await waitFor('the question to close', () => !byId('host-dialog'), 10000)
      const systems = await invoke<{ id: string; name: string }[]>('registry_systems_list')
      secondId = systems.find((s) => s.name === SECOND)?.id ?? ''
      if (!secondId) throw new Error(`no second system: ${JSON.stringify(systems)}`)
      const { listedIn, ids } = await systemsOfHost()
      if (ids.join() !== [systemId, secondId].join() || listedIn.length !== 2) throw new Error(`the host's systems are ${JSON.stringify(ids)}, listed in ${JSON.stringify(listedIn)}`)
      await waitFor('the host under both systems in the list', () => {
        const rows = hostRows()
        return rows.includes(systemId) && rows.includes(secondId) ? rows : null
      }, 5000)
      const placements = await waitFor('both systems in the host\'s detail', () => {
        const p = byId('kb-placements')
        return p?.dataset.count === '2' ? p : null
      }, 5000)
      return `systems ${ids.map((x) => x.slice(0, 8)).join(', ')}; "${placements.textContent?.trim().replace(/\s+/g, ' ')}"`
    })

    await step('taking the host out of the first system hides its notes there and drops that system\'s switches', async () => {
      const out = await waitFor('the button to take it out of the first system', () => document.querySelector<HTMLElement>(`[data-testid=kb-unassign][data-system="${systemId}"]`))
      out.click()
      const status = await waitFor('the status of the take-out', () => byId('kb-status'), 10000)
      const { listedIn, ids } = await systemsOfHost()
      if (ids.join() !== secondId || listedIn.join() !== secondId) throw new Error(`the host's systems are ${JSON.stringify(ids)}, listed in ${JSON.stringify(listedIn)}`)
      await waitFor('the host only under the second system', () => {
        const rows = hostRows()
        return rows.length === 1 && rows[0] === secondId ? rows : null
      }, 5000)
      // The note stays stored in the first system, hidden while the host is out of it.
      const all = (await notesOf()).notes
      if (all.some((n) => n.text === NOTE)) throw new Error('the note of the system the host left is still shown')
      if ((await notesOf(systemId)).notes.length) throw new Error('kb_notes gives notes of a system the host is not in')
      await waitFor('the notes without the note', () => !byId('kb-notes')?.textContent?.includes(NOTE) && byId('kb-detail')?.dataset.id === hostId, 5000)
      const view = await settingsOf('host', hostId)
      if (view.effective.disabled.includes(COLLECTOR) || view.by_system.map((s) => s.id).join() !== secondId) throw new Error(`the application holds ${JSON.stringify(view)}`)
      await openManage()
      await waitFor('the effective switches without the first system\'s', () => {
        const e = byId('kb-effective')
        return e && !(e.dataset.disabled ?? '').split(' ').includes(COLLECTOR) ? e : null
      }, 5000)
      report.kb = { ...(report.kb as Record<string, unknown>), second_system_id: secondId, second_name: SECOND, systems_after: ids }
      return `"${status.textContent?.trim()}"`
    })

    await step('a person adds a host by its address without a connection, and deletes it by typing its name', async () => {
      const ADDRESS = 'selftest-added.example.test'
      const listed = async () => (await invoke<{ host_id: string; address: string | null; connected?: boolean }[]>('registry_hosts_unassigned')).find((h) => h.address === `${ADDRESS}:22`)
      byId('kb-host-add')!.click()
      await waitFor('the form with the keyboard on the address', () => byId('host-form') && document.activeElement?.id === 'host-form-address', 5000)
      input('host-form-address', ADDRESS)
      await sleep(50)
      byId('host-form-save')!.click()
      await waitFor('the added host to be shown', () => !byId('host-form') && byId('kb-not-connected') && byId('kb-detail-title')?.textContent?.includes(ADDRESS), 10000)
      const added = await listed()
      if (!added || added.connected !== false) throw new Error(`the registry holds ${JSON.stringify(added)}`)
      pressInRowMenu(document.querySelector<HTMLElement>('.kb-detail-head'), 'kb-host-delete')
      await waitFor('the question with what is removed', () => byId('host-delete-name') && byId('host-delete-list'), 10000)
      await approve(byId('host-delete-ok'), true)
      await waitFor('the missing name to be said', () => byId('host-delete-name-error'), 3000)
      if (!(await listed())) throw new Error('the host was deleted without its name')
      const { confirm_name } = await invoke<{ confirm_name: string }>('registry_host_delete_info', { hostId: added.host_id })
      input('host-delete-name', confirm_name)
      await sleep(50)
      await approve(byId('host-delete-ok'))
      await waitFor('the question to close', () => !byId('host-delete'), 10000)
      if (await listed()) throw new Error('the host is still in the registry')
      item('kb-host', hostId)!.click()
      await waitFor('the first host shown again', () => byId('kb-detail')?.dataset.id === hostId, 5000)
      return `"${ADDRESS}" added as not connected yet, deleted as "${confirm_name}"`
    })

    await step('Escape closes the view and its tab', async () => {
      byId('kb-detail-title')!.focus()
      byId('kb-detail-title')!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
      await waitFor('the view to close', () => !byId('kb-view')?.getClientRects().length && !document.querySelector('.tab[data-page=kb]'), 3000)
    })

    await step('the connect announced the new host: a notification and a count on the Systems tool', async () => {
      if (!announced) throw new Error('no notification of the new host came within 20 s of the connect (no registry_host_observed event reached the page)')
      return announced
    })
  }

  // ---- the login paths that need no real person (job-8vg.40): cancel, time-out, a refused device, the address, the end of the grace

  const loginError = async (code: string, ms = 20000): Promise<string> => {
    const el = await waitFor(`the login error "${code}"`, () => byId('login-error'), ms).catch(() => {
      const seen = ['tabs', 'login-waiting', 'login-error', 'login-problem', 'login-notice'].filter((id) => byId(id)).join(', ')
      throw new Error(`no login error "${code}" appeared; the page shows: ${seen || 'nothing of those'}`)
    })
    if (el.dataset.code !== code) throw new Error(`login error code ${el.dataset.code}, expected ${code}`)
    const expected = tr(`login.error.${code}`)
    if (el.textContent?.trim() !== expected) throw new Error(`login error "${el.textContent?.trim()}", expected "${expected}"`)
    if (byId('tabs') || byId('login-waiting')) throw new Error('the window still shows the waiting state or the workspace')
    return `"${expected}"`
  }
  const loginFormUsable = () => {
    if (!byId('login-button')) throw new Error('there is no Log in button after the end of the login')
    if ((byId('server-input') as HTMLInputElement).disabled) throw new Error('the address field stays disabled')
  }

  async function loginCancelCase(): Promise<void> {
    await step('login screen is shown in the system language', loginScreenInSystemLanguage)
    await step('starting the login shows the waiting state (nobody fills in the login view)', startLogin)
    await step('Cancel closes the login view with "the login was cancelled" and the form is usable again', async () => {
      byId('login-cancel')!.click()
      const detail = await loginError('cancelled')
      loginFormUsable()
      if (app.state?.login_waiting) throw new Error('the window still reports an open login view')
      return detail
    })
    await step('a second login can be started and cancelled the same way', async () => {
      await startLogin()
      byId('login-cancel')!.click()
      const detail = await loginError('cancelled')
      return detail
    })
  }

  async function loginTimeoutCase(): Promise<void> {
    await step('login screen is shown in the system language', loginScreenInSystemLanguage)
    await step('starting the login shows the waiting state', startLogin)
    await step('the login completed after the core\'s time limit is refused with "did not finish in time" and the form is usable again', async () => {
      const detail = await loginError('timeout', 60000)
      loginFormUsable()
      return detail
    })
  }

  async function loginRefusedCase(): Promise<void> {
    await step('login screen is shown in the system language', loginScreenInSystemLanguage)
    await step('a first login makes the device known to the server, and a logout keeps it', async () => {
      await startLogin()
      await workspaceOpens()
      byId('logout-button')!.click()
      return loginScreenWith('logout')
    })
    await step('the server refuses the device revoked during the next login, and the screen says so', async () => {
      byId('login-button')!.click()
      // The core reports the token exchange of a revoked device as `device_refused`, which the page shows as such.
      const detail = await loginError('device_refused', 60000)
      loginFormUsable()
      return detail
    })
    await step('the next login registers a new device and opens the workspace', async () => {
      await startLogin()
      return workspaceOpens()
    })
  }

  async function loginAddressCase(): Promise<void> {
    const field = () => byId('server-input') as HTMLInputElement
    const typeAddress = (value: string) => {
      field().value = value
      field().dispatchEvent(new Event('input', { bubbles: true }))
    }
    const fieldError = () => document.getElementById('server-url-error')?.textContent?.trim() ?? ''
    const submitRefused = async (value: string, expected: string) => {
      typeAddress(value)
      byId('login-button')!.click()
      await waitFor(`the text "${expected}"`, () => fieldError() === expected)
      if (byId('login-waiting') || byId('tabs')) throw new Error(`"${value}" started a login`)
    }
    await step('login screen is shown in the system language', loginScreenInSystemLanguage)
    await step('the address field is editable and empty, without the environment note', async () => {
      if (field().readOnly) throw new Error('the address field is read-only')
      if (field().value !== '') throw new Error(`the address field holds "${field().value}"`)
      if (byId('server-from-environment')) throw new Error('the page says the address comes from the environment')
      return 'editable, empty'
    })
    await step('an empty address is refused at the field and the keyboard is put on it', async () => {
      await submitRefused('', tr('errors.server_url_empty'))
      if (document.activeElement !== field()) throw new Error('the focus is not on the address field')
      return tr('errors.server_url_empty')
    })
    await step('text that is not an address is refused at the field', async () => {
      await submitRefused('not an address', tr('errors.server_url_invalid'))
      return tr('errors.server_url_invalid')
    })
    await step('typing clears the error, and plain http to a remote host is refused by the application', async () => {
      typeAddress('http://partnerit.example.invalid')
      await waitFor('the field error to clear', () => fieldError() === '')
      byId('login-button')!.click()
      const problem = await waitFor('the refusal', () => byId('login-problem'))
      if (problem.textContent?.trim() !== tr('errors.server_url_insecure')) throw new Error(`the refusal reads "${problem.textContent?.trim()}"`)
      if (byId('login-waiting')) throw new Error('a login was started')
      return `"${problem.textContent?.trim()}"`
    })
    await step("the server's address typed in starts the login and the workspace opens", async () => {
      const url = await invoke<string>('selftest_server_url')
      typeAddress(url)
      byId('login-button')!.click()
      await waitFor('the waiting state', () => byId('login-waiting'))
      const detail = await workspaceOpens()
      report.address = url
      return detail
    })
  }

  async function loginGraceCase(): Promise<void> {
    await step('the workspace opens offline with a valid ticket', workspaceOpens)
    await step('a terminal runs a command', () => terminalRuns('GRACE'))
    await step('when the ticket has run out, new work is paused and the status bar says so', async () => {
      const el = await waitFor('the paused status', () => (byId('status')?.textContent?.trim() === tr('login.status.paused') ? byId('status') : null), 150000)
      return `"${el!.textContent?.trim()}"`
    })
    await step("after the grace (4 s of the core's timers) the window shows the login screen, without an end notice", async () => {
      await waitFor('the login screen', () => byId('login-screen'), 30000)
      const notice = byId('login-notice')?.dataset.code ?? null
      if (notice === 'revoked' || notice === 'logout') throw new Error(`the screen says the login ended (${notice})`)
      return `login screen, notice ${notice}`
    })
  }

  // ---- agent cases that need neither a paid CLI nor a container (job-8vg.49)

  const pidsAlive = (pids: number[]) => invoke<number[]>('selftest_pids_alive', { pids })
  const childPid = (tab: Tab, name: string) => {
    const line = bufferLines(tab.session.term).find((l) => l.startsWith(`PARTNERIT-CHILD: ${name}=`))
    return line ? Number(line.trim().slice(`PARTNERIT-CHILD: ${name}=`.length)) : null
  }

  async function agentServicesUp(): Promise<AgentState> {
    return waitForAsync('the services', async () => {
      const st = await agentState()
      return st.running ? st : null
    }, 45000)
  }

  async function agentMissingCase(): Promise<void> {
    let workdir = ''
    await step('the workspace opens; the tools are offered without bd because the bundled bd fails its checksum', async () => {
      await workspaceOpens()
      const st = await agentServicesUp()
      workdir = st.workdir ?? ''
      if (!workdir) throw new Error('PARTNERIT_SELFTEST_AGENT_WORKDIR is not set')
      if (st.tools.includes('bd')) throw new Error(`the host offers bd although it could not be verified: ${st.tools.join(', ')}`)
      for (const tool of ['tmux_ssh_connect', 'approval_wait', 'partnerit_status']) {
        if (!st.tools.includes(tool)) throw new Error(`the host does not offer ${tool}: ${st.tools.join(', ')}`)
      }
      return `${st.tools.length} tools, none of them bd`
    })
    for (const [cli, name, command] of [['claude', 'Claude Code', 'claude'], ['copilot', 'GitHub Copilot CLI', 'copilot']] as const) {
      await step(`${name} is not installed: the tab says so and nothing is left`, async () => {
        if (cli === 'claude') await closeTab((await firstTabRunning()).key)
        const tab = await startThroughForm(cli, workdir)
        const el = await waitFor('the error in the tab', () => document.querySelector(`[data-testid=panel-${tab.key}] [data-testid=terminal-error]`))
        const expected = tr('errors.agent_cli_missing', { name, command })
        if (el.textContent?.trim() !== expected) throw new Error(`the tab says "${el.textContent?.trim()}", expected "${expected}"`)
        await closeTab(tab.key)
        const st = await agentState()
        if (st.alive.length || st.started || st.launch_dirs || st.agents.length) throw new Error(`left after the refused start: ${JSON.stringify({ alive: st.alive, started: st.started, dirs: st.launch_dirs, agents: st.agents.length })}`)
        return `"${expected}"`
      })
    }
  }

  async function agentChildrenCase(): Promise<void> {
    let workdir = ''
    await step('the workspace opens and the services run', async () => {
      await workspaceOpens()
      workdir = (await agentServicesUp()).workdir ?? ''
      if (!workdir) throw new Error('PARTNERIT_SELFTEST_AGENT_WORKDIR is not set')
      await closeTab((await firstTabRunning()).key)
    })
    await step('closing the tab of a launch ends the program and its child processes (its bridge and a process in its group)', async () => {
      const tab = await startThroughForm('claude', `${workdir}/guarded`)
      await agentRunning(tab)
      const pid = await waitFor('the stand-in pid', () => standInPid(tab))
      const bridge = await waitFor('the bridge pid', () => childPid(tab, 'bridge'))
      type(tab.session, '/spawn\r')
      const sleeper = await waitFor('the spawned process', () => childPid(tab, 'sleep'))
      const before = await pidsAlive([pid, bridge, sleeper])
      if (before.length !== 3) throw new Error(`before the close only ${before} of ${[pid, bridge, sleeper]} run`)
      await closeTab(tab.key)
      const left = await waitForAsync('the processes to end', async () => ((await pidsAlive([pid, bridge, sleeper])).length === 0 ? [] : null), 15000).catch(async () => pidsAlive([pid, bridge, sleeper]))
      if (left.length) throw new Error(`still running after the close: program ${pid}, bridge ${bridge}, spawned ${sleeper}; of them alive: ${left}`)
      return `program ${pid}, bridge ${bridge} and spawned ${sleeper} are gone`
    })
    await step('a launch in ~ is guarded and gets the tools', async () => {
      const tab = await startThroughForm('claude', '~')
      const view = await agentRunning(tab)
      const bar = await waitFor('the guarded state', () => {
        const el = guardShown(tab)
        return el?.dataset.guard === 'guarded' ? el : null
      }, 45000)
      await waitFor('the tool list in the terminal', () => bufferLines(tab.session.term).some((l) => l.startsWith('PARTNERIT-TOOLS:') && !l.includes('PARTNERIT-TOOLS: 0')), 45000)
      report.home_directory = view.directory
      await closeTab(tab.key)
      return `directory ${view.directory}; "${bar.textContent?.trim()}"`
    })
  }

  async function agentRevokeCase(): Promise<void> {
    let pid = 0
    await step('a launch runs with its process, launch directory and MCP socket', async () => {
      await workspaceOpens()
      const st = await agentServicesUp()
      if (!st.workdir) throw new Error('PARTNERIT_SELFTEST_AGENT_WORKDIR is not set')
      await closeTab((await firstTabRunning()).key)
      const tab = await startThroughForm('claude', `${st.workdir}/guarded`)
      await agentRunning(tab)
      pid = await waitFor('the stand-in pid', () => standInPid(tab))
      await waitFor('the guarded state', () => guardShown(tab)?.dataset.guard === 'guarded' || null, 45000)
      const now = await agentState()
      if (!now.alive.includes(pid) || now.launch_dirs !== 1 || !now.mcp_socket) throw new Error(`before the revocation: ${JSON.stringify({ alive: now.alive, dirs: now.launch_dirs, socket: now.mcp_socket })}`)
      return `pid ${pid}`
    })
    await step('the revocation on the server ends the launch through the end-all of the login, and the login screen says why', async () => {
      await invoke('selftest_signal', { name: 'ready' }) // the script revokes the user's tokens on the server now
      const detail = await loginScreenWith('revoked', 60000)
      const st = await agentState()
      if (st.alive.length || (await pidsAlive([pid])).length) throw new Error(`agent programs left: ${st.alive}`)
      if (st.launch_dirs !== 0 || st.mcp_socket) throw new Error(`left: ${JSON.stringify({ dirs: st.launch_dirs, socket: st.mcp_socket })}`)
      if (services.agents.length) throw new Error('the page still lists launches')
      await nothingLeftInTheCore()
      return `${detail}; pid ${pid} gone, no launch directory, no MCP socket`
    })
  }

  switch (testCase) {
    case 'mode-choice':
      await modeChoiceCase()
      break
    case 'standalone':
      await standaloneCase()
      break
    case 'mode-pinned':
      await modePinnedCase()
      break
    case 'agent-missing':
      await agentMissingCase()
      break
    case 'agent-children':
      await agentChildrenCase()
      break
    case 'agent-revoke':
      await agentRevokeCase()
      break
    case 'login-cancel':
      await loginCancelCase()
      break
    case 'login-timeout':
      await loginTimeoutCase()
      break
    case 'login-refused':
      await loginRefusedCase()
      break
    case 'login-address':
      await loginAddressCase()
      break
    case 'login-grace':
      await loginGraceCase()
      break
    case 'login': {
      await step('login screen is shown in the system language', loginScreenInSystemLanguage)
      await step('starting the login shows the waiting state', startLogin)
      await step('the scripted login completes and the terminal workspace opens', workspaceOpens)
      await step('the account and its role are shown', accountShown)
      await terminalSteps()
      await step('a terminal is live before the logout', async () => {
        tab1 = await openShell()
        const [processes] = await leftovers()
        if (processes === 0) throw new Error('the core has no process although a terminal is open')
        return `${processes} core processes`
      })
      await step('logout ends every terminal and shows the login screen', async () => {
        byId('logout-button')!.click()
        const detail = await loginScreenWith('logout')
        await nothingLeftInTheCore()
        return detail
      })
      break
    }
    case 'seed': {
      await step('login screen is shown in the system language', loginScreenInSystemLanguage)
      await step('starting the login shows the waiting state', startLogin)
      await step('the scripted login completes and the terminal workspace opens', workspaceOpens)
      await step('a terminal runs a command', () => terminalRuns('SEED'))
      break
    }
    case 'stored': {
      await step('the workspace opens from the stored login without the login view', async () => {
        await workspaceOpens()
        if (app.state?.login_waiting) throw new Error('a login view is open')
        return 'no login view'
      })
      await step('the new core holds the refresh token the window kept for it', async () => {
        const token = await waitForAsync('the core to hold a refresh token', async () => {
          const t = await invoke<{ place: string; held: boolean; rotation: number } | null>('selftest_core_token')
          return t?.held ? t : null
        }, 30000)
        if (token.place !== 'window') throw new Error(`the core keeps its token in ${token.place}`)
        return `held, rotation ${token.rotation}`
      })
      await step('the account and its role are shown', accountShown)
      await step('a terminal runs a command', () => terminalRuns('STORED'))
      break
    }
    case 'revoke': {
      await step('the workspace opens from the stored login without the login view', async () => {
        await workspaceOpens()
      })
      await step('a terminal runs a command', () => terminalRuns('REVOKE'))
      await step('the revocation ends every terminal and the login screen says why', async () => {
        const [processes] = await leftovers()
        if (processes === 0) throw new Error('the core has no process before the revocation')
        await invoke('selftest_signal', { name: 'ready' }) // the script revokes the user's tokens on the server now
        const detail = await loginScreenWith('revoked', 60000)
        await nothingLeftInTheCore()
        return detail
      })
      break
    }
    case 'leave': {
      await step('the workspace opens from the stored login', workspaceOpens)
      await step('a terminal runs', async () => (await firstTabRunning()).session.id ?? '')
      await step('logout from a stored login shows the login screen', async () => {
        byId('logout-button')!.click()
        const detail = await loginScreenWith('logout')
        await nothingLeftInTheCore()
        return detail
      })
      break
    }
    case 'offline': {
      await step('the workspace opens offline with a valid ticket', workspaceOpens)
      await step('a terminal runs a command', () => terminalRuns('OFFLINE'))
      await step('the failed renewal is shown quietly', async () => {
        const el = await waitFor('the status line', () => byId('status'), 30000)
        if (el.textContent?.trim() !== tr('login.status.network')) throw new Error(`status "${el.textContent?.trim()}"`)
        return `"${el.textContent?.trim()}"`
      })
      break
    }
    case 'expired': {
      // A start with a ticket past its term and no server: the core keeps the login and retries the renewal, the login
      // gate refuses new work and ends nothing (PLAN, "Ticket renewal and expiry"). The window shows the core's login
      // state: the workspace, with new work paused.
      await step('the workspace opens with new work paused, and the status bar says so', async () => {
        await workspaceOpens()
        const el = await waitFor('the paused status', () => (byId('status')?.textContent?.trim() === tr('login.status.paused') ? byId('status') : null), 30000)
        if (byId('login-screen')) throw new Error('the login screen is shown')
        return `"${el.textContent?.trim()}"`
      })
      await step('a new terminal is refused while the ticket has run out, and nothing runs', async () => {
        const refused = await refusal(() => api.open({ ...SHELL, cols: 80, rows: 24 }))
        if (refused !== 'ticket_expired') throw new Error(`terminal_open answered ${refused}`)
        const detail = await nothingLeftInTheCore()
        return `terminal_open: ${refused}; ${detail}`
      })
      break
    }
    case 'ssh':
      await sshCase()
      break
    case 'sessions':
      await sessionsCase()
      break
    case 'audit':
      await auditCase()
      break
    case 'incidents':
      await incidentsCase()
      break
    case 'incidents-after':
      await incidentsAfterCase()
      break
    case 'sync':
      await syncCase()
      break
    case 'sync-after':
      await syncAfterCase()
      break
    case 'agent':
      await agentCase()
      break
    case 'agent-paid':
      await agentPaidCase()
      break
    case 'kb':
      await kbCase()
      break
    case 'rdp':
      await rdpCase({ step, call, waitFor, waitForAsync, tr, report, workspaceOpens })
      break
    case 'vnc':
      await vncCase({ step, call, waitFor, waitForAsync, tr, report, workspaceOpens })
      break
    case 'web':
      await webCase({ step, call, waitFor, waitForAsync, tr, report, workspaceOpens })
      break
    case 'direct':
      await directCase({
        step,
        call,
        waitFor,
        waitForAsync,
        report,
        workspaceOpens,
        terminalText: (tab) => bufferLines(tab.session.term).join('\n'),
        type: (tab, text) => type(tab.session, text),
      })
      break
    case 'cluster':
      await clusterCase({
        step,
        waitFor,
        waitForAsync,
        tr,
        report,
        workspaceOpens,
        workdir: async () => {
          const st = await agentState()
          return st.running ? (st.workdir ?? '') || null : null
        },
        startAgent: (directory) => startThroughForm('claude', directory),
        agentRunning: (tab) => agentRunning(tab),
        type: (tab, text) => type(tab.session, text),
        lines: (tab) => bufferLines(tab.session.term),
        scope: scopeKit(),
      })
      break
    case 'machines':
    case 'workspaces':
    case 'workspace-protocols':
    case 'workspaces-shared':
    case 'workspaces-peer':
    case 'workspace-paid':
    case 'issues': {
      const kit = scopeKit()
      if (testCase === 'machines') {
        const [ssh, twin] = [await invoke<MachinesKit['ssh']>('selftest_ssh_target'), await invoke<MachinesKit['ssh']>('selftest_vnc_target')]
        await machinesCase({ ...kit, ssh, twinPort: twin.port })
      } else if (testCase === 'workspace-paid') await workspacePaidCase(kit, (await agentState()).model)
      else await { workspaces: workspacesCase, 'workspace-protocols': workspaceProtocolsCase, 'workspaces-shared': workspacesSharedCase, 'workspaces-peer': workspacesPeerCase, issues: issuesCase }[testCase](kit)
      break
    }
    case 'core-replaced':
    case 'update-terminal':
    case 'update-outside':
    case 'update-after': {
      const kit: UpdateKit = { step, waitFor, report, workspaceOpens, terminalRuns, furtherTerminalRuns }
      await { 'core-replaced': coreReplacedCase, 'update-terminal': updateTerminalCase, 'update-outside': updateOutsideCase, 'update-after': updateAfterCase }[testCase](kit)
      break
    }
    case 'display-window':
      await displayCase({ step, call, waitFor, waitForAsync, tr, report, workspaceOpens })
      break
    case 'entra':
      await entraCase({ step, waitFor, waitForAsync, report, workspaceOpens })
      break
    default:
      await step('the case is known', async () => {
        throw new Error(`unknown self-test case "${testCase}"`)
      })
  }

  report.ok = !failed
  try {
    await invoke('selftest_report', { report })
  } catch (e) {
    // Without a report Rust's watchdog ends the run with a failure after its limit.
    console.error('selftest_report failed', e)
  }
}
