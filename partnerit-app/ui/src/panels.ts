// Which overlay of the workspace is open: one side panel at a time (approvals, sessions, synchronisation), docked next
// to the terminals; and one main view at a time over the terminals (audit, incidents, knowledge base). The open state
// itself stays where it was (services, audit, inbox, kb); these helpers keep the choices exclusive.
import { reactive } from 'vue'
import { audit, closeAudit, openAudit } from './audit'
import { closeInbox, inbox, openInbox } from './inbox'
import { closeKb, kb, openKb } from './kb'
import { services, syncShown } from './services'

export type Side = 'approvals' | 'sessions' | 'sync'
export type View = 'audit' | 'incidents' | 'kb'

/** Dialogs that the workspace opens (the shortcuts reach them too); the settings also open from the login screen. */
/** `settingsSection`: the setting the settings open at (the core indicator of the status bar opens them at the cores). */
export const ui = reactive({ agentStartOpen: false, shortcutsOpen: false, settingsOpen: false, settingsSection: null as 'cores' | null })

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
  if (kb.open) return 'kb'
  return null
}

/**
 * Shows a main view (or none: the terminals), filtered to one session or conversation for the audit.
 *
 * The change is made at once, not inside a same-document view transition. With `document.startViewTransition` the
 * change waits for the browser's callback. The application's window ran it (WebKitGTK 2.54.3), but the same engine in
 * its test browser on a virtual display without GPU compositing never showed the Audit or Incidents view
 * (2026-12-09). A cross-fade is not worth a view that may not open.
 */
export function showView(v: View | null, filter?: { session?: string; conversation?: string }): void {
  // The audit and incidents tables are wide: a docked panel would narrow them, so it makes room.
  if (v) closeSide()
  if (v !== 'kb') closeKb()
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
  }
}

export function toggleView(v: View): void {
  showView(view() === v ? null : v)
}
