// "Ask an agent to find it" (design `direct-connect.md` 3.6; owner's decision 2026-12-15): the prepared task is sent to
// an agent as if the person typed it and pressed Enter. The agent is one that runs in a tab of the window, on whichever
// core, or a new one started with the CLI and directory the Start agent dialog would offer, on the core in use, without
// that dialog. The text goes through the agent's terminal like the person's typing (a paste, bracketed when the program
// asked for it, then Enter), so the agent's guard sees it as the person's prompt; nothing reaches the agent another way.
//
// A new agent gets the task once its prompt is ready: the terminal runs, the program has asked for bracketed paste or
// the core reports it waiting for its first prompt or connected to the application's tools, and the screen has been
// quiet for a moment. A question of the CLI itself on its screen (a folder-trust question, a permission choice) holds
// the task back, because the Enter would answer it: the person answers it and the task follows. One that comes up between
// the paste and the Enter leaves the Enter to the person; a line that stood on the screen before the paste does not, since the
// patterns may take an old answer of the agent for a question and "Send the task" is the way past that. The Enter also needs
// the pasted text to show on the agent's screen: a question whose words no pattern knows takes no text. Whatever stops the task
// is said in a notification, with a way to send it anyway where that makes sense.
import type { IDisposable } from '@xterm/xterm'
import { AGENT_CLIS, agentChoice, agentClis, cliTone } from './agent-clis'
import type { AgentCli } from './api'
import { screenLines, showsQuestion, tookText } from './cli-question'
import { announce, notify, withdraw } from './notify'
import { showView } from './panels'
import { agentTabWords } from './agent-name'
import { agentsFor } from './services'
import { activate, openAgentTab, workspace, type Tab } from './workspace'
import { hasWorkspaces, lastStarted, reaches, rowById } from './workspace-scope'

/** The interface's translation function (the global one: the dialog that passes it may be gone by the time it is used). */
type T = (key: string, named?: Record<string, unknown>) => string

/** How long the screen stays quiet before a new agent's prompt counts as ready. */
const QUIET_MS = 1000
/** After this long running, a quiet screen is enough even without any other sign (a CLI that never asks for bracketed paste). */
const NO_SIGN_MS = 15_000
/** How long a new agent may take to become ready before the person is asked to send the task. */
const READY_WAIT_MS = 120_000
/** The pause between the pasted text and Enter, so a CLI that tells a paste from typing by timing takes Enter as Enter. */
const ENTER_DELAY_MS = 300
const POLL_MS = 250
/** How long the pasted text may take to show in the CLI's input line, and how often that is looked at. */
const SHOWN_WAIT_MS = 2000
const SHOWN_POLL_MS = 100

/** An agent that runs in a tab of the window and can be given the task. */
export interface AskTarget {
  tab: Tab
  cli: AgentCli
  /** The directory the CLI reported last. */
  directory: string
  /** The workspace the agent works in; null: everywhere. */
  workspace: { id: string; name: string } | null
}

/** The agents running in tabs of the window, on every core, in the order of the tabs. */
export function askTargets(): AskTarget[] {
  const out: AskTarget[] = []
  for (const tab of workspace.tabs) {
    if (!tab.agent || !tab.session.id || tab.session.state.status !== 'running') continue
    const view = agentsFor(tab.session.core).find((a) => a.terminal === tab.session.id && !a.ended)
    if (view) out.push({ tab, cli: view.cli, directory: view.current_directory, workspace: view.workspace ?? null })
  }
  return out
}

/** A CLI the core would refuse to start (not installed, not logged in). */
const refused = (cli: AgentCli) => {
  const state = agentClis.list?.find((s) => s.cli === cli)
  return state ? cliTone(state) === 'warning' : false
}

/**
 * The agent a new start would run: the CLI and directory last chosen in the Start agent dialog (Claude Code in the
 * core's shared PartnerIT folder, an empty directory, until one is chosen). When the core is known to refuse that CLI and another one is ready, that one.
 */
export function newAgentChoice(): { cli: AgentCli; directory: string } {
  const last = agentChoice.cli.value
  const cli = refused(last) ? (AGENT_CLIS.find((c) => agentClis.list?.some((s) => s.cli === c) && !refused(c)) ?? last) : last
  return { cli, directory: agentChoice.directory.value.trim() }
}

/**
 * The workspace of a new agent that is asked about an item in the workspaces `ids`: the one of the last start in the
 * Start agent dialog when the item is inside it, else the item's own, so that the agent can see what it is asked about.
 * '': everywhere.
 */
export function newAgentWorkspace(ids: string[]): string {
  if (!hasWorkspaces()) return ''
  const last = lastStarted()
  if (last && reaches(last, ids)) return last
  return ids.find((id) => rowById(id)) ?? ''
}

/** "Fix the login form · Claude Code": how the notifications name the agent, as its tab shows it (agent-name.ts). */
export const agentName = (t: T, cli: AgentCli, tab: Tab) => agentTabWords(t, tab) || t(`agent.cli.${cli}`)

/** A question of the CLI itself on its screen (cli-question.ts): Enter would answer it, so the task waits. */
const asksQuestion = (tab: Tab, typed?: string, before?: string[]) => showsQuestion(linesOf(tab), typed, before)
const linesOf = (tab: Tab) => screenLines(tab.session.term.buffer.active, tab.session.term.rows)
const open = (tab: Tab) => workspace.tabs.includes(tab)

/** One request: the words it says and whether its task has gone (a toast's button and the wait must not both send it). */
interface Ask {
  t: T
  text: string
  agent: string
  host: string
  sent: boolean
}

/**
 * Types the task into the tab's terminal and presses Enter: the same input path as the person's keys. `asked`: the person
 * has just pressed a button for it, so the agent's tab is shown and gets the keyboard. A task that was ready only later
 * goes to the agent where it is: the shown tab, and the keyboard, stay the person's.
 */
function type(tab: Tab, ask: Ask, asked: boolean): void {
  const { t, text, agent, host } = ask
  if (ask.sent) return
  if (!open(tab) || tab.session.state.status !== 'running') {
    notSent(t, host, t('connect.ask.failed.closed', { agent }))
    return
  }
  ask.sent = true
  if (asked) activate(tab.key)
  const before = linesOf(tab)
  tab.session.term.paste(text)
  const pasted = performance.now()
  const enter = () => {
    if (!open(tab) || tab.session.state.status !== 'running') {
      notSent(t, host, t('connect.ask.failed.closed', { agent }))
      return
    }
    // The CLI has asked something since the paste: Enter would answer it. The text stays where it was typed.
    if (asksQuestion(tab, text, before)) return offerEnter(tab, ask, asked, 'text')
    // Its input line does not show the text: something else may take the keys, so the Enter is the person's.
    if (!tookText(linesOf(tab), text, before)) {
      if (performance.now() - pasted < SHOWN_WAIT_MS) window.setTimeout(enter, SHOWN_POLL_MS)
      else offerEnter(tab, ask, asked, 'unseen')
      return
    }
    tab.session.term.input('\r', true)
    if (workspace.activeKey === tab.key) {
      withdraw(`ask-${host}`)
      announce(t('connect.ask.sent', { agent }))
      if (asked) tab.session.focus()
      return
    }
    notify({
      key: `ask-${host}`,
      tone: 'info',
      icon: 'check',
      title: t('connect.ask.sent', { agent }),
      text: t('connect.ask.sentAbout', { host }),
      testid: 'toast-ask-sent',
      action: { label: t('connect.ask.show'), testid: 'toast-ask-show', run: () => open(tab) && activate(tab.key) },
    })
  }
  window.setTimeout(enter, ENTER_DELAY_MS)
}

function notSent(t: T, host: string, why: string): void {
  notify({ key: `ask-${host}`, tone: 'warning', icon: 'alert', title: t('connect.ask.failed.title'), text: why, testid: 'toast-ask-failed' })
}

/** The task was typed, and the CLI shows a question (`text`) or does not show the task (`unseen`): the person looks and presses
 *  Enter themselves. */
function offerEnter(tab: Tab, ask: Ask, asked: boolean, why: 'text' | 'unseen'): void {
  const { t, agent, host } = ask
  if (asked && workspace.activeKey === tab.key) tab.session.focus()
  notify({
    key: `ask-${host}`,
    tone: 'warning',
    icon: 'question',
    title: t('connect.ask.typed.title', { agent }),
    text: t(`connect.ask.typed.${why}`, { host }),
    testid: 'toast-ask-typed',
    action: { label: t('connect.ask.show'), testid: 'toast-ask-show', run: () => open(tab) && activate(tab.key) },
  })
}

function offerSend(tab: Tab, ask: Ask, kind: 'question' | 'slow'): void {
  const { t, agent, host } = ask
  const told = linesOf(tab)
  /** A question that came up on a tab the person does not see is shown to them first; what is on the shown tab they see. */
  const send = () => {
    if (ask.sent || !open(tab) || workspace.activeKey === tab.key || !asksQuestion(tab, '', told)) return type(tab, ask, true)
    activate(tab.key)
    offerSend(tab, ask, 'question')
  }
  notify({
    key: `ask-${host}`,
    tone: kind === 'question' ? 'info' : 'warning',
    icon: kind === 'question' ? 'question' : 'clock',
    title: t(kind === 'question' ? 'connect.ask.question.title' : 'connect.ask.slow.title', { agent }),
    text: t(kind === 'question' ? 'connect.ask.question.text' : 'connect.ask.slow.text', { host }),
    testid: kind === 'question' ? 'toast-ask-question' : 'toast-ask-slow',
    action: { label: t('connect.ask.sendNow'), run: send, testid: 'toast-ask-send' },
  })
}

/**
 * Sends the task to an agent that runs: at once, unless the CLI shows a question of its own, in which case the person
 * is told and sends the task after answering it.
 */
export function sendToAgent(t: T, target: AskTarget, task: string, hostName: string): void {
  const ask: Ask = { t, text: oneLine(task), agent: agentName(t, target.cli, target.tab), host: hostName, sent: false }
  showView(null)
  if (!open(target.tab) || target.tab.session.state.status !== 'running') return notSent(t, hostName, t('connect.ask.failed.closed', { agent: ask.agent }))
  activate(target.tab.key)
  if (asksQuestion(target.tab)) return offerSend(target.tab, ask, 'question')
  type(target.tab, ask, true)
}

/** Starts a new agent as the Start agent dialog would, and sends it the task once its prompt is ready. */
export function startAndSend(t: T, task: string, hostName: string, inWorkspace = ''): Tab {
  const { cli, directory } = newAgentChoice()
  showView(null)
  const tab = openAgentTab(cli, directory, undefined, hasWorkspaces() ? { workspace: inWorkspace || null } : {})
  const agent = agentName(t, cli, tab)
  const ask: Ask = { t, text: oneLine(task), agent, host: hostName, sent: false }
  notify({
    key: `ask-${hostName}`,
    tone: 'info',
    icon: 'agent',
    title: t('connect.ask.starting.title', { agent }),
    text: t('connect.ask.starting.text', { host: hostName }),
    testid: 'toast-ask-starting',
  })
  const begun = performance.now()
  let runningSince = 0
  let lastWrite = performance.now()
  let toldQuestion = false
  let writes: IDisposable | null = tab.session.term.onWriteParsed(() => (lastWrite = performance.now()))
  const timer = window.setInterval(check, POLL_MS)
  const stop = () => {
    window.clearInterval(timer)
    writes?.dispose()
    writes = null
  }

  function check(): void {
    const status = tab.session.state.status
    if (ask.sent) return stop()
    if (!open(tab) || status === 'ended') {
      stop()
      return notSent(t, hostName, t('connect.ask.failed.closed', { agent }))
    }
    if (status === 'error') {
      stop()
      return notSent(t, hostName, t('connect.ask.failed.start', { agent }))
    }
    const now = performance.now()
    if (now - begun > READY_WAIT_MS) {
      stop()
      return offerSend(tab, ask, 'slow')
    }
    if (status !== 'running') return
    runningSince ||= now
    if (now - lastWrite < QUIET_MS) return
    if (asksQuestion(tab)) {
      if (!toldQuestion) offerSend(tab, ask, 'question')
      toldQuestion = true
      return
    }
    const view = agentsFor(tab.session.core).find((a) => a.terminal === tab.session.id)
    const sign = tab.session.term.modes.bracketedPasteMode || view?.waiting_for_prompt || view?.tools || now - runningSince > NO_SIGN_MS
    if (!sign) return
    stop()
    type(tab, ask, false)
  }
  return tab
}

/** The task as one line: a line break inside a paste the program did not ask to bracket would send it in pieces. */
const oneLine = (text: string) => text.replace(/\s*\n\s*/g, ' ').trim()
