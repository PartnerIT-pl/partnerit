// The state of the window's tools as the page sees it (src-tauri/src/tools_status.rs): `starting`, `ready`, `failed`
// with a reason, or `signed_out`. Read once, then replaced by every `tools-status` event. Without the tools the window
// runs without the guards and without the audit, so a failed start is shown in the workspace until it is resolved
// (ToolsFailed.vue) and the user can start them again. Tools that run can stop at their audit log (`ready` with `audit`): the
// same place says so until the log can be written again.
import { reactive, watch } from 'vue'
import { api, asApiError, listenShown, shownCore, type ApiError, type AuditFailure, type ToolsStatus } from './api'
import { app } from './state'

export const tools = reactive({
  status: null as ToolsStatus | null,
  /** The core whose tools these are: another core's log that works is no end of this one's failure. */
  core: null as string | null,
  /** A retry the user asked for is running. */
  retrying: false,
  /** The retry itself was refused (for example the login ended meanwhile). */
  retryError: null as ApiError | null,
  /** The reason of the last failure, kept while a retry runs (the state is `starting` then). */
  lastReason: null as ToolsStatus['reason'] | null,
})

function set(status: ToolsStatus): void {
  tools.status = status
  tools.core = shownCore()
  if (status.state === 'failed' && status.reason) tools.lastReason = status.reason
  if (status.state === 'ready' || status.state === 'signed_out') tools.lastReason = null
}

/** The failure to show: the current one, or the last one while a retry the user asked for runs. */
export function toolsFailure(): ToolsStatus['reason'] | null {
  if (tools.status?.state === 'failed') return tools.status.reason ?? tools.lastReason
  if (tools.retrying) return tools.lastReason
  return null
}

/** The audit log of the running tools cannot be written. */
export const auditFailure = (): AuditFailure | null => (tools.status?.state === 'ready' ? (tools.status.audit ?? null) : null)

/** Subscribes first, then reads, so a change between the two is not lost. An older window without the command
 *  leaves the state unknown, which shows nothing. */
export async function initTools(): Promise<void> {
  await listenShown<ToolsStatus>('tools-status', (status) => set(status))
  await readTools()
  // Another active core: its tools.
  watch(
    () => app.state?.active_core,
    (core, before) => {
      if (core !== before) void readTools()
    },
  )
}

export async function readTools(): Promise<void> {
  try {
    set(await api.toolsStatus())
  } catch {
    // The command is not there: nothing is claimed about the tools.
  }
}

/** Starts the tools again; the answer is the new state (the event brings the same). */
export async function retryTools(): Promise<void> {
  if (tools.retrying) return
  tools.retrying = true
  tools.retryError = null
  try {
    set(await api.toolsRetry())
  } catch (e) {
    tools.retryError = asApiError(e)
  } finally {
    tools.retrying = false
  }
}
