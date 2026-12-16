// Which overlay of the workspace is open: one side panel at a time (approvals, sessions, synchronisation), docked next
// to the terminals; and one main view at a time over the terminals (audit, incidents, issues, knowledge base). The open state
// itself stays where it was (services, audit, inbox, issues, kb); these helpers keep the choices exclusive.
import { reactive } from 'vue'
import { audit, closeAudit, openAudit, type AuditPreset } from './audit'
import { closeInbox, inbox, openInbox } from './inbox'
import { closeIssues, issues, openIssues, showIssueIn, type IssueFilter, type IssueRefOf, type IssuesView } from './issues'
import type { IssueRow } from './issues-api'
import { closeKb, kb, openKb } from './kb'
import { services, syncShown } from './services'

export type Side = 'approvals' | 'sessions' | 'sync'
export type View = 'audit' | 'incidents' | 'issues' | 'kb'

/** Dialogs that the workspace opens (the shortcuts reach them too); the settings also open from the login screen. */
/** `settingsSection`: the setting the settings open at (the core indicator of the status bar opens them at the cores). */
export const ui = reactive({
  agentStartOpen: false,
  /** The issue the agent is started with ("Give to an agent"); null for an ordinary start. */
  agentIssue: null as AgentIssue | null,
  shortcutsOpen: false,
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
  // The standalone work mode has no synchronisation, so there is no panel to open.
  if (s === 'sync' && !syncShown()) return
  services.panelOpen = s === 'approvals'
  services.sessionsOpen = s === 'sessions'
  services.syncOpen = s === 'sync'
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

export function view(): View | null {
  if (audit.open) return 'audit'
  if (inbox.open) return 'incidents'
  if (issues.open) return 'issues'
  if (kb.open) return 'kb'
  return null
}

/**
 * Shows a main view (or none: the terminals), for the audit with what it is to be filtered to.
 *
 * The change is made at once, not inside a same-document view transition. With `document.startViewTransition` the
 * change waits for the browser's callback. The application's window ran it (WebKitGTK 2.54.3), but the same engine in
 * its test browser on a virtual display without GPU compositing never showed the Audit or Incidents view
 * (2026-12-09). A cross-fade is not worth a view that may not open.
 */
export function showView(v: View | null, filter?: AuditPreset): void {
  // The audit and incidents tables are wide: a docked panel would narrow them, so it makes room.
  if (v) closeSide()
  if (v !== 'kb') closeKb()
  if (v !== 'issues') closeIssues()
  if (v === 'audit') {
    closeInbox()
    openAudit(filter)
  } else if (v === 'incidents') {
    closeAudit()
    openInbox()
  } else {
    closeAudit()
    closeInbox()
    if (v === 'kb') openKb()
    if (v === 'issues') openIssues()
  }
}

export function toggleView(v: View): void {
  showView(view() === v ? null : v)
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
