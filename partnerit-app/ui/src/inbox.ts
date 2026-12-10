// The incidents inbox's state (src-tauri/src/inbox.rs): the list of the incidents of this workstation, the filter, and
// the decisions. The list is read again whenever the window says the incidents changed (the `incidents` event), while
// the view is open.
import { reactive } from 'vue'
import { api, asApiError, type Incident } from './api'
import { services } from './services'

export type InboxFilter = 'open' | 'all'

export const inbox = reactive({
  open: false,
  filter: 'open' as InboxFilter,
  /** Newest first. */
  list: [] as Incident[],
  loading: false,
  problem: null as { code: string; data?: Record<string, unknown> | null } | null,
})

export function openInbox(): void {
  inbox.open = true
}

export function closeInbox(): void {
  inbox.open = false
}

export function resetInboxView(): void {
  inbox.open = false
  inbox.list = []
  inbox.problem = null
}

let generation = 0
let inflight = 0

/** Reads the list for the current filter. A slower answer to an older request is dropped. */
export async function reloadInbox(): Promise<void> {
  const mine = ++generation
  inflight += 1
  inbox.loading = true
  try {
    const list = await api.incidentsList(inbox.filter)
    if (mine !== generation) return
    inbox.list = list.incidents
    services.incidents = { open: list.open, total: list.total, revision: list.revision }
    inbox.problem = null
  } catch (e) {
    if (mine === generation) inbox.problem = asApiError(e)
  } finally {
    inflight -= 1
    inbox.loading = inflight > 0
  }
}

/** Confirms or dismisses one open incident; the list follows the `incidents` event that the window sends. */
export async function decide(id: string, decision: 'confirm' | 'dismiss'): Promise<void> {
  let failure: ReturnType<typeof asApiError> | null = null
  try {
    await (decision === 'confirm' ? api.incidentConfirm(id) : api.incidentDismiss(id))
  } catch (e) {
    failure = asApiError(e)
  }
  await reloadInbox()
  // The reload clears the problem of the list; a refused decision stays visible after it.
  if (failure) inbox.problem = failure
}
