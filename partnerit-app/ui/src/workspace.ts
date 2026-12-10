// The open terminals of the window and which one is shown.
import { markRaw, reactive } from 'vue'
import { api, type AgentCli, type OpenRequest } from './api'
import { forgetEnded, services, sessionOf } from './services'
import { TerminalSession } from './terminal-session'

export interface Tab {
  key: number
  number: number
  session: TerminalSession
  /** Set for the tab of an agent launch: its CLI. */
  agent?: AgentCli
  /** Set for the view of an SSH session: the session's name. */
  view?: string
}

// Tabs are `markRaw`, so the reactive array keeps their identity and types; only the list and the choice are tracked.
export const workspace = reactive({
  tabs: [] as Tab[],
  activeKey: null as number | null,
}) as { tabs: Tab[]; activeKey: number | null }

let nextKey = 1

export function openTab(request: Omit<OpenRequest, 'cols' | 'rows'> = {}): Tab {
  const key = nextKey++
  const tab: Tab = markRaw({ key, number: key, session: new TerminalSession(request) })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/**
 * A tab whose terminal runs an agent CLI, guarded by the application. `start` makes the launch (by default the page's
 * `agent_start`); closing the tab ends the launch in Rust.
 */
export function openAgentTab(
  cli: AgentCli,
  directory: string,
  start: (cols: number, rows: number) => Promise<{ terminal: string }> = (cols, rows) => api.agentStart({ cli, directory, cols, rows }),
): Tab {
  const key = nextKey++
  const opener = async (cols: number, rows: number) => ({ id: (await start(cols, rows)).terminal })
  const tab: Tab = markRaw({ key, number: key, session: new TerminalSession(opener), agent: cli })
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

/**
 * A tab that shows an SSH session's terminal (the sessions panel's "Watch"). What is typed in it reaches the session
 * only while the user has paused the session; closing the tab leaves the session as it is. One view per session: an
 * open one is shown again.
 */
export function openSessionTab(name: string): Tab {
  const existing = workspace.tabs.find((t) => t.view === name)
  if (existing) {
    workspace.activeKey = existing.key
    return existing
  }
  const key = nextKey++
  const opener = async () => {
    const v = await api.sessionView(name)
    return { id: v.terminal, size: { cols: v.cols, rows: v.rows } }
  }
  const session = new TerminalSession(opener)
  const tab: Tab = markRaw({ key, number: key, session, view: name })
  // Typed text is sent only while the session is paused by the user.
  session.inputAllowed = () => Boolean(sessionOf(name)?.paused)
  session.term.options.disableStdin = true
  workspace.tabs.push(tab)
  workspace.activeKey = key
  return tab
}

export async function closeTab(key: number): Promise<void> {
  const i = workspace.tabs.findIndex((t) => t.key === key)
  if (i < 0) return
  const [tab] = workspace.tabs.splice(i, 1)
  if (tab.session.id) forgetEnded(tab.session.id)
  if (workspace.activeKey === key) {
    workspace.activeKey = workspace.tabs[Math.min(i, workspace.tabs.length - 1)]?.key ?? null
  }
  await tab.session.dispose()
}

export function activate(key: number): void {
  workspace.activeKey = key
}

/** The tab whose terminal is `terminal`, if it is open. */
export function tabOfTerminal(terminal: string): Tab | undefined {
  return workspace.tabs.find((t) => t.session.id === terminal)
}

/** The tab that is shown, if any. */
export function activeTab(): Tab | undefined {
  return workspace.tabs.find((t) => t.key === workspace.activeKey)
}

/** Gives the keyboard to the terminal that is shown (the place focus goes back to when an overlay closes). */
export function focusActiveTerminal(): boolean {
  const tab = activeTab()
  if (!tab || tab.session.state.status === 'error') return false
  tab.session.focus()
  return true
}

/** Shows the next (or previous) tab, wrapping around. */
export function activateNeighbour(step: 1 | -1): Tab | undefined {
  const n = workspace.tabs.length
  if (!n) return undefined
  const i = workspace.tabs.findIndex((t) => t.key === workspace.activeKey)
  const tab = workspace.tabs[(Math.max(i, 0) + step + n) % n]
  workspace.activeKey = tab.key
  return tab
}

/** The login ended: the terminals are gone in Rust, so drop their views without waiting for answers. */
export async function resetWorkspace(): Promise<void> {
  const tabs = workspace.tabs.splice(0)
  workspace.activeKey = null
  services.ended.splice(0)
  await Promise.all(tabs.map((t) => t.session.dispose().catch(() => {})))
}
