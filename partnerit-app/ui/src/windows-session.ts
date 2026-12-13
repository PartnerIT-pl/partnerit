// The Windows session of a WSS core, opened over Remote Desktop by the window (src-tauri/src/windows_session.rs; the
// commands and the event are in api.ts). This module keeps, per core, what the display views show about it
// (WindowsSessionLine.vue): whether the connection is opening or open, and the last outcome worth saying — an error of
// the opening, or why the connection closed by itself. The main window and the separate window of a display session
// each keep their own copy, fed by the same event.
//
// Offered only for a core linked over WSS (its row on the list of cores says the transport): the window refuses the
// others (`windows_session_wss_only`), and an RDP link holds its session itself.
import { reactive } from 'vue'
import { asApiError, listenCore, windowsSessionApi, WINDOWS_SESSION_EVENT, type ApiError, type WindowsSessionState, type WindowsSessionStateName } from './api'
import { coreRow } from './cores'

/** The reasons a connection closes that are not an error of its opening. */
const CLOSE_REASONS = new Set(['closed_by_person', 'no_display_sessions', 'core_unreachable', 'core_removed', 'connection_ended'])

/** What is said after the last change: an error of the opening, or why an open connection closed by itself. */
export type WindowsSessionOutcome = { kind: 'error'; error: ApiError } | { kind: 'closed'; reason: string; detail: string | null }

export interface WindowsSessionView {
  state: WindowsSessionStateName
  outcome: WindowsSessionOutcome | null
}

const views = reactive<Record<string, WindowsSessionView>>({})
let listening: Promise<unknown> | null = null

function viewOf(core: string): WindowsSessionView {
  // Read back through the reactive record, so the caller gets its proxy, not the plain object assigned.
  if (!views[core]) views[core] = { state: 'closed', outcome: null }
  return views[core]
}

/** The default port of Remote Desktop, which the window uses (windows_session.rs `RDP_PORT`). */
const RDP_PORT = 3389

/** The outcome a closed state says, or undefined when it says nothing new (a read of the state, a cancelled sign-in,
 *  the person's own Close). */
function outcomeOf(core: string, s: WindowsSessionState): WindowsSessionOutcome | null | undefined {
  if (s.state !== 'closed' || !s.reason) return undefined
  if (s.reason === 'closed_by_person' || s.reason === 'rdp_cancelled') return null
  if (CLOSE_REASONS.has(s.reason)) return { kind: 'closed', reason: s.reason, detail: s.detail ?? null }
  // An error of the opening reaches every window through the event; the event names no host, the core's row does.
  return { kind: 'error', error: { code: s.reason, data: { detail: s.detail ?? '', host: coreRow(core)?.host ?? '', port: RDP_PORT } } }
}

function apply(core: string, s: WindowsSessionState): void {
  const v = viewOf(core)
  v.state = s.state
  if (s.state !== 'closed') v.outcome = null
  const outcome = outcomeOf(core, s)
  if (outcome !== undefined) v.outcome = outcome
}

function listenOnce(): void {
  listening ??= listenCore<WindowsSessionState>(WINDOWS_SESSION_EVENT, (s, core) => apply(core, s)).catch(() => (listening = null))
}

/** Whether the window can open the Windows session of `core`: a core linked over WSS. */
export function windowsSessionOffered(core: string | null | undefined): boolean {
  return coreRow(core)?.transport === 'wss'
}

const read = new Set<string>()

/** The state of `core`'s connection, read once from the window and followed by the event. */
export function windowsSession(core: string): WindowsSessionView {
  listenOnce()
  const v = viewOf(core)
  if (!read.has(core)) {
    read.add(core)
    void windowsSessionApi.state(core).then(
      (s) => {
        // An event that came first is newer than this answer.
        if (v.state === 'closed') v.state = s.state
      },
      () => read.delete(core),
    )
  }
  return v
}

/** Opens the Windows session of `core`; an error is kept as the outcome (a cancelled sign-in is not an error). */
export async function openWindowsSession(core: string): Promise<void> {
  listenOnce()
  const v = viewOf(core)
  v.outcome = null
  try {
    apply(core, await windowsSessionApi.open(core))
  } catch (e) {
    const error = asApiError(e)
    if (v.state === 'opening') v.state = 'closed'
    if (error.code === 'windows_session_opening') v.state = 'opening'
    v.outcome = error.code === 'rdp_cancelled' ? null : { kind: 'error', error }
  }
}

/** Closes the connection of `core`; the event says when it closed. */
export async function closeWindowsSession(core: string): Promise<void> {
  try {
    await windowsSessionApi.close(core)
  } catch (e) {
    viewOf(core).outcome = { kind: 'error', error: asApiError(e) }
  }
}

/** The person put away the outcome's line. */
export function dismissWindowsSessionOutcome(core: string): void {
  viewOf(core).outcome = null
}
