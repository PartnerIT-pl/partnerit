// Which overlay of the workspace is open: one side panel at a time (approvals, sessions, synchronisation), docked next
// to the terminals; and which main view (audit, incidents, issues, knowledge base) is shown, each in a tab of its own
// (workspace.ts). The open state itself stays where it was (services, audit, inbox, issues, kb); these helpers keep the
// choices exclusive.
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import { APPROVALS_OPEN_EVENT } from './api'
import { audit, closeAudit, openAudit, type AuditPreset } from './audit'
import { closeInbox, inbox, openInbox } from './inbox'
import { closeIssues, issues, openIssues, showIssueIn, type IssueFilter, type IssueRefOf, type IssuesView } from './issues'
import type { IssueRow } from './issues-api'
import { closeKb, kb, openKb } from './kb'
import { services, syncShown } from './services'
import { inMain, type MainAsk } from './tab-moves'
import { isTabWindow } from './window-kind'
import { activate, activeView, shownViews, closeViewTab, openTab, openViewTab, stripTabs, viewTabOf, workspace, type ViewName } from './workspace'

export type Side = 'approvals' | 'sessions' | 'sync'
export type View = ViewName

/** Dialogs that the workspace opens (the shortcuts reach them too); the settings also open from the login screen. */
/** `settingsSection`: the setting the settings open at (the core indicator of the status bar opens them at the cores). */
export const ui = reactive({
  agentStartOpen: false,
  /** The issue the agent is started with ("Give to an agent"); null for an ordinary start. */
  agentIssue: null as AgentIssue | null,
  shortcutsOpen: false,
  /** The release notes of the window's version (WhatsNewDialog.vue). */
  whatsNewOpen: false,
  settingsOpen: false,
  settingsSection: null as 'cores' | null,
  /** The dialog that manages the workspaces. */
  workspacesOpen: false,
})
export type AgentIssue = Pick<IssueRow, 'target' | 'id' | 'title' | 'db'>

export function side(): Side | null {
  if (services.panelOpen) return 'approvals'
  if (services.sessionsOpen) return 'sessions'
  if (services.syncOpen) return 'sync'
  return null
}

export function openSide(s: Side): void {
  // A window of tabs has no panels and no views: the main window shows them (tab-moves.ts).
  if (isTabWindow()) return inMain({ side: s })
  // The standalone work mode has no synchronisation, so there is no panel to open.
  if (s === 'sync' && !syncShown()) return
  services.panelOpen = s === 'approvals'
  services.sessionsOpen = s === 'sessions'
  services.syncOpen = s === 'sync'
}

/** A click on the operating system's notification that a command waits for approval opens the panel that shows it. */
export async function initApprovalNotice(): Promise<void> {
  await listen(APPROVALS_OPEN_EVENT, () => openSide('approvals'))
}

export function closeSide(): void {
  services.panelOpen = false
  services.sessionsOpen = false
  services.syncOpen = false
}

export function toggleSide(s: Side): void {
  if (side() === s) closeSide()
  else openSide(s)
}

/** The view that is worked in, or null: of two panes, that of the selected tab. */
export function view(): View | null {
  return activeView()
}

// A view is open while it is on screen: alone, or in one of two panes, also when the other one is worked in (workspace.ts
// `shownViews`). The open state stays where it was (audit, inbox, issues, kb), and a list is read only while its view is open.
const OPEN: Record<View, { open: () => void; close: () => void }> = {
  audit: { open: () => (audit.open = true), close: closeAudit },
  incidents: { open: openInbox, close: closeInbox },
  issues: { open: () => (issues.open = true), close: closeIssues },
  kb: { open: openKb, close: closeKb },
}
watch(
  () => shownViews.value.join(),
  (now, before) => {
    const [on, was] = [now, before].map((names) => names.split(',').filter(Boolean) as View[])
    for (const v of was) if (!on.includes(v)) OPEN[v].close()
    for (const v of on) if (!was.includes(v)) OPEN[v].open()
  },
  { flush: 'sync' },
)

/** The terminal or desktop tab shown last: where "back to the terminals" goes. */
let lastPlain: number | null = null
watch(
  () => workspace.activeKey,
  (key) => {
    if (key !== null && !workspace.views.some((v) => v.key === key)) lastPlain = key
  },
  { flush: 'sync' },
)

/**
 * Shows a main view in its tab (opened when it is not), for the audit with what it is to be filtered to; or, with null,
 * the terminal or desktop shown last, when a view is shown now. A caller that opens a tab of its own next needs nothing
 * more.
 *
 * The change is made at once, not inside a same-document view transition. With `document.startViewTransition` the
 * change waits for the browser's callback. The application's window ran it (WebKitGTK 2.54.3), but the same engine in
 * its test browser on a virtual display without GPU compositing never showed the Audit or Incidents view
 * (2026-12-09). A cross-fade is not worth a view that may not open.
 */
export function showView(v: View | null, filter?: AuditPreset): void {
  if (!v) {
    if (!activeView()) return
    const plain = stripTabs()
    const back = plain.find((t) => t.key === lastPlain) ?? plain[plain.length - 1]
    if (back) activate(back.key)
    return
  }
  if (isTabWindow()) return inMain({ view: v, filter })
  // The audit and incidents tables are wide: a docked panel would narrow them, so it makes room.
  closeSide()
  openViewTab(v)
  if (v === 'audit') openAudit(filter)
}

/** The shortcut of a view: its tab, or, when it is shown already, back to the terminal shown before. */
export function toggleView(v: View): void {
  if (view() === v) showView(null)
  else showView(v)
}

/** Closes the tab of a view (its Escape; the tab's own X closes it like any tab). */
export function closeView(v: View): void {
  const tab = viewTabOf(v)
  if (tab) closeViewTab(tab.key)
}

/** Opens the issues narrowed to a system or a host, or as they were left. */
export function showIssues(filter: Partial<IssueFilter>, as: IssuesView = 'open'): void {
  showView('issues')
  openIssues(filter, as)
}

/** Opens one issue, with the list beside it. */
export function showIssue(issue: IssueRefOf): void {
  showView('issues')
  if (issues.view === 'overview') issues.view = 'open'
  showIssueIn(issue)
}

/** Opens the dialog that starts an agent, with the issue it gets as its first task. */
export function giveToAgent(issue: AgentIssue): void {
  ui.agentIssue = { target: issue.target, id: issue.id, title: issue.title, db: issue.db }
  ui.agentStartOpen = true
}
export function closeAgentStart(): void {
  ui.agentStartOpen = false
  ui.agentIssue = null
}

/** Opens the dialog that starts an agent; in a window of tabs, that of the main window. */
export function startAgent(): void {
  if (isTabWindow()) inMain({ open: 'agent' })
  else ui.agentStartOpen = true
}
/** Opens a terminal, in the main window. */
export function newTerminal(): void {
  if (isTabWindow()) inMain({ open: 'terminal' })
  else openTab()
}
/** What a window of tabs asked the main window to open (tab-moves.ts `inMain`); `connect` opens the list of hosts. */
export function openAsked(ask: MainAsk, connect: () => void): void {
  if ('side' in ask) return openSide(ask.side)
  if ('view' in ask) return showView(ask.view, ask.filter)
  if (ask.open === 'terminal') return newTerminal()
  if (ask.open === 'agent') return startAgent()
  connect()
}
