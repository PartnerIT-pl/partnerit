// New hosts and the question "which system is this?" (src-tauri/src/registry.rs). A connect that records a host the
// registry did not know sends `registry_host_observed`, usually while an agent is working. Nothing opens by itself:
// the host is put on a short list of hosts that wait for a decision (a notification and a count on the knowledge-base
// tool say so), and the question is asked in a dialog only when the user opens it. Closing the dialog without a choice
// is "decide later": the host leaves the waiting list and stays in the knowledge-base view under "Without a
// system", from where the same dialog opens at any time. The same dialog adds a host that already has systems to
// one more (a host may be in several systems); a placement is taken back one system at a time.
//
// An agent can also add a system or a host by itself, without a connection (kb_add_system, kb_add_host). Nothing is asked
// then: the notification says who added what, and the count on the tool holds it until the Systems view is opened. A host
// added without a system waits for a decision like any other new host.
//
// In the standalone work mode there is no server: the lookup is `not_known_now`, no question is sent, and the dialog
// offers only the local choices.
import { reactive, watch } from 'vue'
import { asApiError, listenShown, type ApiError } from './api'
import { merges } from './host-merge'
import type { MergedView } from './host-merge-rules'
import { kb, reloadKb, selectTarget, systemRow } from './kb'
import { kbApi, OBSERVED_EVENT, SYSTEM_ADDED_EVENT, type AttachReport, type DuplicateRow, type HostAdded, type HostChange, type HostDeleted, type HostRow, type HostUpdated, type Lookup, type LookupView, type NewHost, type Placement, type SystemAdded, type SystemChange, type SystemDeleted, type SystemHead, SystemUpdated, type SystemRow, type Target } from './kb-api'
import { showView } from './panels'
import { app, isStandalone } from './state'

/** What identifies a host to the user: the name a person gave it, its machine name, the address it was reached at, and its identifier. */
export interface HostIdent {
  host_id: string
  given_name?: string | null
  machine_name: string | null
  address: string | null
}

export interface HostDialog {
  /** A new number for every opening: the dialog is keyed by it. */
  key: number
  host: HostIdent
  /** What the server knows; null before the first answer and in the standalone work mode. */
  lookup: Lookup | null
  /** The server is being asked now. */
  looking: boolean
  /** The systems of this workstation, for "assign to an existing system"; null until read. */
  systems: SystemRow[] | null
  /** Hosts that share a key with this one under another machine name (clones, job-20x); empty for none or not known. */
  duplicates: DuplicateRow[]
}

/** The registry's row of a host among the lists at hand: the hosts without a system, then the hosts of each system. */
const rowOf = (id: string, unassigned: HostRow[], systems: SystemRow[]): HostRow | undefined =>
  unassigned.find((h) => h.host_id === id) ?? systems.flatMap((s) => s.hosts).find((h) => h.host_id === id)

export const registry = reactive({
  /** Hosts observed in this login that still wait for a decision, oldest first. */
  waiting: [] as LookupView[],
  /** What agents added and the user has not looked at yet (the Systems view was not open since), oldest first. */
  added: [] as { target: Target; name: string; agent: string; /** A cluster or an account, which an agent linked. */ other?: 'cluster' | 'cloud_account' }[],
  /** What agents merged in this login, oldest first (host-merge-follow.ts); `seen`: the Systems view was open since. */
  merged: [] as { view: MergedView; seen: boolean }[],
  /** The merge after which the page of the absorbed host shows the kept one: the view says so. */
  followed: null as MergedView | null,
  /** Every host observed in this login, decided or not (the "New" mark in the lists). */
  recent: [] as string[],
  dialog: null as HostDialog | null,
  /** What a finished placement says to the user (a notification): filled by the dialog, shown by the workspace. */
  placed: null as { key: number; host: HostIdent; placement: Placement } | null,
})

let nextKey = 0

/** The server exists in this work mode, so asking it makes sense. */
export const serverMode = () => !isStandalone()

/** The name a host is shown with: the one a person gave it, else its machine name, else its address, else the start of its identifier. */
export const hostName = (h: HostIdent) => h.given_name ?? h.machine_name ?? h.address ?? h.host_id.slice(0, 8)

/** The address, when it says more than the name: a host called by its address on the port of SSH repeats it. */
export const hostAddress = (h: HostIdent): string => (h.address && ![hostName(h), `${hostName(h)}:22`].includes(h.address) ? h.address : '')

/** The hosts in which every typed word is found: in a name, an address or the name of a system. */
export function findHosts(hosts: HostRow[], query: string): HostRow[] {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return hosts
  return hosts.filter((h) => {
    const hay = [hostName(h), h.address ?? '', ...h.addresses, ...h.system_ids.map((id) => systemRow(id)?.name ?? '')].join(' ').toLowerCase()
    return words.every((w) => hay.includes(w))
  })
}

/** The count on the Systems tool: hosts that wait for a decision, and what agents added or merged since the view was last open. */
export const systemsCount = () => registry.waiting.length + registry.merged.filter((m) => !m.seen).length + registry.added.filter((a) => !registry.waiting.some((w) => w.host_id === a.target.id)).length

/** The Systems view is open: what agents added and merged is in front of the user. */
export function seenAdded(): void {
  registry.added = []
  for (const m of registry.merged) m.seen = true
}

function drop(hostId: string): void {
  const i = registry.waiting.findIndex((w) => w.host_id === hostId)
  if (i >= 0) registry.waiting.splice(i, 1)
}

/** Hosts that got a system by another way (an agent's work, another window) no longer wait. */
export function pruneWaiting(): void {
  if (!kb.loaded || kb.problem) return
  for (const w of [...registry.waiting]) if (!kb.unassigned.some((h) => h.host_id === w.host_id)) drop(w.host_id)
}

/** Opens the question for a host. With no lookup at hand (or one that failed) the server is asked in the background. */
export function openHostDialog(host: HostIdent, lookup?: Lookup | null): void {
  const known = lookup ?? registry.waiting.find((w) => w.host_id === host.host_id)?.lookup ?? null
  const dialog: HostDialog = {
    key: ++nextKey,
    host: { host_id: host.host_id, given_name: host.given_name, machine_name: host.machine_name, address: host.address },
    lookup: serverMode() ? known : null,
    looking: false,
    systems: null,
    // The knowledge-base view's lists, when they were read, give the clone mark at once; the registry's answer below
    // brings it for a host observed since.
    duplicates: rowOf(host.host_id, kb.unassigned, kb.systems)?.duplicate_of ?? [],
  }
  registry.dialog = dialog
  void kbApi
    .systemsList()
    .then((rows) => {
      if (registry.dialog?.key === dialog.key) registry.dialog.systems = rows
      return kbApi.hostsUnassigned().then((unassigned) => {
        const row = rowOf(host.host_id, unassigned, rows)
        if (row && registry.dialog?.key === dialog.key) registry.dialog.duplicates = row.duplicate_of ?? []
      })
    })
    .catch(() => {
      if (registry.dialog?.key === dialog.key) registry.dialog.systems ??= []
    })
  if (serverMode() && (!known || known.state === 'not_known_now')) void askServer()
}

/** Asks the server about the host of the open dialog (again). The local choices stay usable meanwhile. */
export async function askServer(): Promise<void> {
  const dialog = registry.dialog
  if (!dialog || dialog.looking || !serverMode()) return
  dialog.looking = true
  let lookup: Lookup
  try {
    lookup = (await kbApi.lookupHost(dialog.host.host_id)).lookup
  } catch (e) {
    const error = asApiError(e)
    lookup = { state: 'not_known_now', reason: typeof error.data?.detail === 'string' ? error.data.detail : error.code }
  }
  if (registry.dialog?.key !== dialog.key) return
  registry.dialog.lookup = lookup
  registry.dialog.looking = false
}

/** Closes the question. The host no longer waits: it was decided, or the user decides later. */
export function closeHostDialog(): void {
  const dialog = registry.dialog
  if (!dialog) return
  drop(dialog.host.host_id)
  registry.dialog = null
}

async function finish(): Promise<void> {
  const dialog = registry.dialog
  if (dialog) drop(dialog.host.host_id)
  if (kb.open) await reloadKb()
}

/** Names a new system for the host of the open dialog. Throws the application's error. */
export async function createSystem(name: string, prefix: string, areas: string[]): Promise<Placement> {
  const placement = await kbApi.systemCreate(registry.dialog!.host.host_id, name, prefix, areas)
  await finish()
  return placement
}

/** Assigns the host of the open dialog to a system of this workstation. */
export async function assignHost(systemId: string): Promise<Placement> {
  const placement = await kbApi.hostAssign(registry.dialog!.host.host_id, systemId)
  await finish()
  return placement
}

/** Attaches the host of the open dialog to a system of the organisation and imports its description. */
export async function attachHost(systemId: string): Promise<AttachReport> {
  const report = await kbApi.attachHost(registry.dialog!.host.host_id, systemId)
  await finish()
  return report
}

/** Tells the user what a placement did, once the dialog has closed. */
export function announcePlacement(host: HostIdent, placement: Placement): void {
  registry.placed = { key: ++nextKey, host, placement }
}

/** Takes a host out of one of its systems; its other placements stay. Its notes in that system stay stored, hidden
 *  while it is out. The answer says whether the documents could be regenerated. */
export async function unassignHost(hostId: string, systemId: string): Promise<{ placement: Placement | null; problem: ApiError | null }> {
  try {
    const placement = await kbApi.hostUnassign(hostId, systemId)
    await reloadKb()
    return { placement, problem: null }
  } catch (e) {
    await reloadKb()
    return { placement: null, problem: asApiError(e) }
  }
}

/** Deletes a system for good, with its knowledge base and its issue database (job-8nok). Throws the application's
 *  error; on success the lists are read again, so the view no longer shows it. */
export async function deleteSystem(systemId: string, confirmName: string): Promise<SystemDeleted> {
  const done = await kbApi.systemDelete(systemId, confirmName)
  delete kb.drafts[`system:${systemId}`]
  await reloadKb()
  return done
}

/** Keeps the copy of a system that was deleted on the server as a local one; the lists are read again either way, because a
 *  refusal means that the mark is gone or the system is. */
export async function keepSystemLocal(systemId: string): Promise<void> {
  try {
    await kbApi.systemKeepLocal(systemId)
  } finally {
    await reloadKb()
  }
}

// What a person adds, edits and deletes by hand (job-7qhx.27). Each throws the application's error; after a change the
// lists are read again. An answer `similar` changed nothing.

/** Adds a system without a host. */
export async function addSystem(name: string, prefix: string, areas: string[], another = false): Promise<SystemAdded> {
  const answer = await kbApi.systemAdd(name, prefix, areas, another)
  if (answer.state === 'added') await reloadKb()
  return answer
}

/** The rule of one system group (partnerit-systems `validate_area`). */
export const AREA_RULE = /^[a-z0-9][a-z0-9_-]{0,62}$/
/** The most system groups a system may be in (partnerit-systems `MAX_AREAS`). */
export const MAX_AREAS = 16

/** How a typed system group is written: the rule has lower-case letters only, so "Retail" is taken as "retail". */
export const writeArea = (area: string): string => area.trim().toLowerCase()

export const areasValid = (areas: string[]): boolean => areas.length <= MAX_AREAS && areas.every((a) => AREA_RULE.test(a))

/** What is wrong with a list of system groups, as the key of its error text; null when nothing is. */
export const areasProblem = (areas: string[]): 'area' | 'areasMany' | null =>
  !areas.every((a) => AREA_RULE.test(a)) ? 'area' : areas.length > MAX_AREAS ? 'areasMany' : null

/** The system groups the window knows, for suggestions, sorted. */
export const knownAreas = (): string[] => [...new Set(kb.systems.flatMap((s) => s.areas))].sort()

export async function updateSystem(change: SystemChange): Promise<SystemUpdated> {
  const answer = await kbApi.systemUpdate(change)
  await reloadKb()
  return answer
}

/** Adds a host by its address; nobody connects. */
export async function addHost(host: NewHost): Promise<HostAdded> {
  const answer = await kbApi.hostAdd(host)
  if (answer.state === 'added') await reloadKb()
  return answer
}

export async function updateHost(change: HostChange): Promise<HostUpdated> {
  const answer = await kbApi.hostUpdate(change)
  if (answer.state === 'changed') {
    // A host the person put in a system no longer waits for that decision.
    if (answer.host.system_ids.length) drop(change.hostId)
    await reloadKb()
  }
  return answer
}

/** The record is gone (deleted, or merged into another one): nothing of the page asks about it or tells of it again. */
export function forgetHost(hostId: string): void {
  heard.add(hostId)
  drop(hostId)
  registry.added = registry.added.filter((a) => a.target.id !== hostId)
  registry.recent = registry.recent.filter((id) => id !== hostId)
  if (registry.dialog?.host.host_id === hostId) registry.dialog = null
}

/** Deletes a host for good. Nothing of the page keeps asking about it. */
export async function deleteHost(hostId: string, confirmName: string): Promise<HostDeleted> {
  const done = await kbApi.hostDelete(hostId, confirmName)
  delete kb.drafts[`host:${hostId}`]
  forgetHost(hostId)
  await reloadKb()
  return done
}

/** Opens the knowledge-base view on a system or a host (or on the lists). */
export function showInKb(target?: Target): void {
  showView('kb')
  if (target) selectTarget(target)
  else kb.pane = 'list'
}

/** The login ended. */
export function resetRegistry(): void {
  heard.clear()
  merges.reset()
  registry.waiting = []
  registry.added = []
  registry.merged = []
  registry.followed = null
  registry.recent = []
  registry.dialog = null
  registry.placed = null
}

/** The hosts the page has taken in (observed, by an event or a reading), so a reading after a gap adds each once. */
const heard = new Set<string>()

function takeIn(view: LookupView): void {
  heard.add(view.host_id)
  drop(view.host_id)
  // A cluster or an account an agent linked: it is told of, and nothing waits. It goes into a system with a scope, on its
  // page, which the question for a host does not ask for.
  if (view.kind === 'cluster' || view.kind === 'cloud_account') return noteAdded({ kind: 'host', id: view.host_id }, hostName(view), view.added_by_agent?.agent, view.kind)
  if (view.connected === false) noteAdded({ kind: 'host', id: view.host_id }, hostName(view), view.added_by_agent?.agent)
  // A host an agent put in a system, when it was added or before its first connection: there is nothing to decide.
  if (view.system_ids?.length) return
  registry.waiting.push(view)
  if (!registry.recent.includes(view.host_id)) registry.recent.push(view.host_id)
}

function noteAdded(target: Target, name: string, agent: string | undefined, other?: 'cluster' | 'cloud_account'): void {
  if (!kb.open && !registry.added.some((a) => a.target.id === target.id)) registry.added.push({ target, name, agent: agent ?? '', other })
}

function takeInSystem(system: SystemHead): void {
  heard.add(system.id)
  noteAdded({ kind: 'system', id: system.id }, system.name, system.added_by_agent?.agent)
}

/**
 * The page missed events of the active core (`core-events-missed`): the hosts a connect recorded meanwhile are read
 * back, because `registry_host_observed` is sent once. A host the page has taken in already (and perhaps decided about)
 * is not added again; one that has a system by now does not wait.
 */
export async function reloadObserved(): Promise<void> {
  try {
    const seen = await kbApi.hostsObserved()
    const fresh = seen.filter((v) => !heard.has(v.host_id))
    for (const view of fresh) takeIn(view)
    if (fresh.length > 0 && kb.open) void reloadKb()
    if (fresh.length > 0) {
      // Hosts that got a system by another way during the gap do not wait.
      const rows = await kbApi.hostsUnassigned()
      for (const view of fresh) if (!rows.some((h) => h.host_id === view.host_id)) drop(view.host_id)
    }
  } catch {
    // Not logged in, or the services are not up: the events bring them.
  }
  try {
    const fresh = (await kbApi.systemsObserved()).filter((s) => !heard.has(s.id))
    for (const s of fresh) takeInSystem(s)
    if (fresh.length > 0 && kb.open) void reloadKb()
  } catch {
    // As above, or an older core without the command.
  }
}

/** Subscribes to the hosts a connect records on the active core. */
export async function initRegistry(): Promise<void> {
  await listenShown<LookupView>(OBSERVED_EVENT, (view) => {
    takeIn(view)
    if (kb.open) void reloadKb()
  })
  await listenShown<SystemHead>(SYSTEM_ADDED_EVENT, (system) => {
    takeInSystem(system)
    if (kb.open) void reloadKb()
  })
  // The hosts that wait for a system were recorded by the active core: another active core has its own.
  watch(
    () => app.state?.active_core,
    (core, before) => {
      if (before !== undefined && core !== before) resetRegistry()
    },
  )
}
