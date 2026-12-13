// The Windows session of a WSS core, opened over Remote Desktop by the window (src-tauri/src/windows_session.rs; the
// commands and the event are in api.ts). This module keeps, per core, what the display views show about it
// (WindowsSessionLine.vue): whether the connection is opening or open, the computer it goes to, and the last outcome
// worth saying — an error of the opening, or why the connection closed by itself. An opening can be stopped
// (`cancelWindowsSession`): it then ends as a cancelled sign-in, which is not an error. The main window and the
// separate window of a display session each keep their own copy, fed by the same event.
//
// Offered only for a core linked over WSS (its row on the list of cores says the transport): the window refuses the
// others (`windows_session_wss_only`), and an RDP link holds its session itself.
import { reactive } from 'vue'
import { asApiError, listenCore, windowsSessionApi, WINDOWS_SESSION_EVENT, type ApiError, type WindowsSessionHeld, type WindowsSessionState, type WindowsSessionStateName } from './api'
import { coreRow } from './cores'

/** The reasons a connection closes that are not an error of its opening. */
const CLOSE_REASONS = new Set(['closed_by_person', 'no_display_sessions', 'core_unreachable', 'core_removed', 'connection_ended'])

/** What is said after the last change: an error of the opening, or why an open connection closed by itself. */
export type WindowsSessionOutcome = { kind: 'error'; error: ApiError } | { kind: 'closed'; reason: string; detail: string | null }

export interface WindowsSessionView {
  state: WindowsSessionStateName
  outcome: WindowsSessionOutcome | null
  /** The computer the connection goes to and its Remote Desktop port, as the window last said them. */
  host: string | null
  port: number | null
  /** While opening: the dialog of Windows that holds the logon because another account is signed in at the computer
   *  (the connection shows no picture, so the dialog cannot be answered from here); null otherwise. */
  held: WindowsSessionHeld | null
}

const views = reactive<Record<string, WindowsSessionView>>({})
let listening: Promise<unknown> | null = null

function viewOf(core: string): WindowsSessionView {
  // Read back through the reactive record, so the caller gets its proxy, not the plain object assigned.
  if (!views[core]) views[core] = { state: 'closed', outcome: null, host: null, port: null, held: null }
  return views[core]
}

/** The outcome a closed state says, or undefined when it says nothing new (a read of the state, a cancelled sign-in,
 *  the person's own Close). */
function outcomeOf(core: string, s: WindowsSessionState): WindowsSessionOutcome | null | undefined {
  if (s.state !== 'closed' || !s.reason) return undefined
  if (s.reason === 'closed_by_person' || s.reason === 'rdp_cancelled') return null
  if (CLOSE_REASONS.has(s.reason)) return { kind: 'closed', reason: s.reason, detail: s.detail ?? null }
  // An error of the opening reaches every window through the event, which names the computer and its port.
  const v = viewOf(core)
  return { kind: 'error', error: { code: s.reason, data: { detail: s.detail ?? '', host: s.host ?? v.host ?? '', port: s.port ?? v.port ?? '' } } }
}

function apply(core: string, s: WindowsSessionState): void {
  const v = viewOf(core)
  v.state = s.state
  // Every event of the opening says the dialog that holds it now, if any; it is gone once the state moves on.
  v.held = s.state === 'opening' ? (s.held ?? null) : null
  if (s.host) v.host = s.host
  if (s.port) v.port = s.port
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
        if (v.state === 'closed') {
          v.state = s.state
          v.held = s.state === 'opening' ? (s.held ?? null) : null
        }
        v.host ??= s.host ?? null
        v.port ??= s.port ?? null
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
    // An opening already running keeps its state (and the dialog that holds it); any other error ends this one.
    if (error.code !== 'windows_session_opening') {
      v.state = v.state === 'opening' ? 'closed' : v.state
      v.held = null
    } else v.state = 'opening'
    v.outcome = error.code === 'rdp_cancelled' ? null : { kind: 'error', error }
  }
}

/**
 * Stops the opening of `core`'s connection: the pending opening then ends as a cancelled sign-in (no outcome). An error
 * of the cancel itself is kept as the outcome.
 */
export async function cancelWindowsSession(core: string): Promise<void> {
  try {
    await windowsSessionApi.cancel(core)
  } catch (e) {
    viewOf(core).outcome = { kind: 'error', error: asApiError(e) }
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
