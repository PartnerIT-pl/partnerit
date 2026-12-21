// The incidents inbox's state (src-tauri/src/inbox.rs): the list of the incidents of this workstation, the filter, and
// the decisions. The list is read again whenever the window says the incidents changed (the `incidents` event), while
// the view is open.
import { reactive } from 'vue'
import { api, asApiError, type Incident } from './api'
import { services } from './services'
import { chosen } from './workspace-scope'

export type InboxFilter = 'open' | 'all'

export const inbox = reactive({
  open: false,
  filter: 'open' as InboxFilter,
  /** Newest first. */
  list: [] as Incident[],
  loading: false,
  problem: null as { code: string; data?: Record<string, unknown> | null } | null,
  last: null as LastDecision | null,
  /** Open incidents outside the workspace of the view's filter; the button in the top bar counts them too. */
  outside: 0,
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
  inbox.last = null
}

let generation = 0
let inflight = 0

/** Reads the list for the current filter. A slower answer to an older request is dropped. */
export async function reloadInbox(): Promise<void> {
  const mine = ++generation
  inflight += 1
  inbox.loading = true
  try {
    const list = await api.incidentsList(inbox.filter, chosen.incidents.value?.id)
    if (mine !== generation) return
    inbox.list = list.incidents
    const all = list.all ?? { open: list.open, total: list.total }
    services.incidents = { ...all, revision: list.revision }
    inbox.outside = all.open - list.open
    inbox.problem = null
  } catch (e) {
    if (mine === generation) inbox.problem = asApiError(e)
  } finally {
    inflight -= 1
    inbox.loading = inflight > 0
  }
}

/** The decision last made in this window, for Undo: which incident, and the decision as the core stored it. Cleared when it
 *  is taken back or when it turns out to be gone. */
export interface LastDecision {
  id: string
  decision: 'confirm' | 'dismiss'
  at: string
}

/** Confirms or dismisses one open incident; the list follows the `incidents` event that the window sends. */
export async function decide(id: string, decision: 'confirm' | 'dismiss'): Promise<void> {
  let failure: ReturnType<typeof asApiError> | null = null
  try {
    const { state } = await (decision === 'confirm' ? api.incidentConfirm(id) : api.incidentDismiss(id))
    inbox.last = state.state === 'open' ? null : { id, decision, at: state.at }
  } catch (e) {
    failure = asApiError(e)
  }
  await reloadInbox()
  // The reload clears the problem of the list; a refused decision stays visible after it.
  if (failure) inbox.problem = failure
}

/** Takes back the decision made at `at` (Undo after a decision, or a decided row of the whole list): the incident is open
 *  again. Returns whether it was taken back; a refusal is in `inbox.problem`. */
export async function undoDecision(id: string, at: string): Promise<boolean> {
  let failure: ReturnType<typeof asApiError> | null = null
  try {
    await api.incidentReopen(id, at)
  } catch (e) {
    failure = asApiError(e)
  }
  // After another error (a lost link) the decision still stands, and Undo stays.
  if (inbox.last?.id === id && (!failure || failure.code === 'incident_decision_changed' || failure.code === 'incident_not_found')) inbox.last = null
  await reloadInbox()
  if (failure) inbox.problem = failure
  return !failure
}
