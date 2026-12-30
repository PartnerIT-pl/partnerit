// The state of the knowledge-base view (src-tauri/src/kb_view.rs and the lists of src-tauri/src/registry.rs): the
// systems of this workstation with their hosts, the hosts without a system, and for the one that is shown its
// generated document, its facts as data, its notes and the settings of the collection. A host may be in several systems: it is listed
// under each of them (the same host, one target). The registry lists everything it knows; the
// knowledge base adds what is described (facts, notes, a document). While the view is open it follows the `kb_changed`
// event, which carries no text: the page asks again for what it shows.
import { reactive, watch } from 'vue'
import { asApiError, listenShown, type ApiError } from './api'
import { merges } from './host-merge'
import { app } from './state'
import { hostInScope, systemInScope, WORKSPACES_EVENT } from './workspace-scope'

/** The view's own filter of workspaces (workspace-scope.ts). */
const systemShown = systemInScope('kb')
const hostShown = hostInScope('kb')
import {
  KB_CHANGED_EVENT,
  kbApi,
  type DocumentView,
  type FactsView,
  type HostEntry,
  type HostRow,
  type Note,
  type NotesView,
  type Overview,
  type SettingsView,
  type SystemEntry,
  type SystemRow,
  type Target,
} from './kb-api'

/** The two long descriptions of an item. Its notes stand above them, the settings of its collection in "Manage". */
export type KbTab = 'document' | 'facts'
export const KB_TABS: readonly KbTab[] = ['document', 'facts']

/** Collection settings the user changed and has not saved: the whole list of switched-off collectors. */
export interface Draft {
  disabled: string[]
  collectionDisabled: boolean
}

/** A note of the person that is being written: a new one (`noteId` null) or a change of their own. */
export interface NoteDraft {
  target: Target
  noteId: string | null
  /** The version the change is of. */
  revision: number
  text: string
  kind: Note['kind']
  basis: string
  refs: string[]
  /** The system a host's note belongs to; null while the person has not chosen one of `systems`, or the host has none. */
  system: string | null
  /** The systems to choose from; empty when there is nothing to choose. */
  systems: string[]
  saving: boolean
  problem: ApiError | null
}

export const kb = reactive({
  open: false,
  /** The lists were read at least once since the login. */
  loaded: false,
  loading: false,
  /** The registry's lists could not be read: nothing can be shown. */
  problem: null as ApiError | null,
  /** The knowledge base could not be read; the registry's lists are still shown. */
  overviewProblem: null as ApiError | null,
  systems: [] as SystemRow[],
  unassigned: [] as HostRow[],
  overview: null as Overview | null,
  selected: null as Target | null,
  /** For a host shown from the list, the system it was listed under (the row that is marked); null otherwise. */
  via: null as string | null,
  tab: 'document' as KbTab,
  /** What the person typed to find an item of the list. */
  filter: '',
  /** The part "Manage" of the detail is open; it stays so from one item to the next. */
  manage: false,
  /** What the last action on the shown item did, or why it failed (under the detail's heading). */
  status: null as { tone: 'info' | 'danger'; text: string } | null,
  /** Which of the two panes a narrow window shows; a wide one shows both. */
  pane: 'list' as 'list' | 'detail',
  detailLoading: false,
  doc: null as DocumentView | null,
  docProblem: null as ApiError | null,
  facts: null as FactsView | null,
  factsProblem: null as ApiError | null,
  notes: null as NotesView | null,
  notesProblem: null as ApiError | null,
  /** The person's note that is being written (see `startNote`); null when none is. */
  noteDraft: null as NoteDraft | null,
  /** Why the last deletion of a note was refused; null after the next one or another target. */
  noteProblem: null as ApiError | null,
  settings: null as SettingsView | null,
  settingsProblem: null as ApiError | null,
  /** By document id (`system:<uuid>`, `host:<uuid>`). */
  drafts: {} as Record<string, Draft>,
  saving: false,
  saveProblem: null as ApiError | null,
  /** The document id whose settings were saved last (the status line under the form). */
  saved: null as string | null,
})

export const docId = (t: Target) => `${t.kind}:${t.id}`
export const sameTarget = (a: Target | null, b: Target | null) => Boolean(a && b && a.kind === b.kind && a.id === b.id)

export function systemRow(id: string | null): SystemRow | undefined {
  return id ? kb.systems.find((s) => s.id === id) : undefined
}

/** A record that was merged into another one is found as the kept host. */
export function hostRow(id: string): HostRow | undefined {
  for (const s of kb.systems) {
    const h = s.hosts.find((x) => x.host_id === id)
    if (h) return h
  }
  const alone = kb.unassigned.find((x) => x.host_id === id)
  return alone || !merges.absorbed(id) ? alone : hostRow(merges.follow(id))
}

/** What the knowledge base holds about a system; undefined while it has no description. */
export function systemEntry(id: string): SystemEntry | undefined {
  return kb.overview?.systems.find((s) => s.id === id)
}

/** The entry of a host under one system (its notes count there), or among the hosts without a system for null. */
export function hostEntryIn(id: string, systemId: string | null): HostEntry | undefined {
  if (!kb.overview) return undefined
  const hosts = systemId ? kb.overview.systems.find((s) => s.id === systemId)?.hosts : kb.overview.unassigned_hosts
  return hosts?.find((x) => x.host_id === id)
}

export function hostEntry(id: string): HostEntry | undefined {
  if (!kb.overview) return undefined
  for (const s of kb.overview.systems) {
    const h = s.hosts.find((x) => x.host_id === id)
    if (h) return h
  }
  return kb.overview.unassigned_hosts.find((x) => x.host_id === id)
}

const exists = (t: Target) => (t.kind === 'system' ? Boolean(systemRow(t.id)) : Boolean(hostRow(t.id)))

export function openKb(): void {
  kb.open = true
}

export function closeKb(): void {
  kb.open = false
}

/** The login ended: nothing of the registry or the knowledge base stays in the page. */
export function resetKb(): void {
  listGeneration++
  detailGeneration++
  Object.assign(kb, {
    open: false,
    loaded: false,
    loading: false,
    problem: null,
    overviewProblem: null,
    systems: [],
    unassigned: [],
    overview: null,
    selected: null,
    via: null,
    tab: 'document',
    filter: '',
    manage: false,
    status: null,
    pane: 'list',
    detailLoading: false,
    doc: null,
    docProblem: null,
    facts: null,
    factsProblem: null,
    notes: null,
    notesProblem: null,
    noteDraft: null,
    noteProblem: null,
    settings: null,
    settingsProblem: null,
    drafts: {},
    saving: false,
    saveProblem: null,
    saved: null,
  })
}

let listGeneration = 0
let detailGeneration = 0

function clearDetail(): void {
  detailGeneration++
  kb.detailLoading = false
  kb.doc = null
  kb.facts = null
  kb.notes = null
  kb.settings = null
  kb.docProblem = null
  kb.factsProblem = null
  kb.notesProblem = null
  kb.noteProblem = null
  kb.settingsProblem = null
}

/** Reads the lists again, then what is shown of the selected system or host. A slower older answer is dropped. */
export async function reloadKb(): Promise<void> {
  const mine = ++listGeneration
  kb.loading = true
  const [systems, unassigned, overview] = await Promise.allSettled([kbApi.systemsList(), kbApi.hostsUnassigned(), kbApi.overview()])
  if (mine !== listGeneration) return
  kb.loading = false
  kb.loaded = true
  if (systems.status === 'fulfilled' && unassigned.status === 'fulfilled') {
    kb.systems = systems.value
    kb.unassigned = unassigned.value
    kb.problem = null
  } else {
    kb.problem = asApiError(systems.status === 'rejected' ? systems.reason : (unassigned as PromiseRejectedResult).reason)
  }
  if (overview.status === 'fulfilled') {
    kb.overview = overview.value
    kb.overviewProblem = null
  } else {
    kb.overview = null
    kb.overviewProblem = asApiError(overview.reason)
  }
  if (kb.selected && !exists(kb.selected)) {
    kb.selected = null
    kb.pane = 'list'
    clearDetail()
  }
  // Something is shown from the start: the first system, else the first host without one.
  if (!kb.selected) {
    const first = firstInScope()
    if (first) kb.selected = first
  }
  if (kb.selected) await loadDetail()
}

/** The first item that the view's workspace filter shows. */
function firstInScope(): Target | null {
  const system = kb.systems.find(systemShown)
  const host = kb.unassigned.find(hostShown)
  return system ? { kind: 'system', id: system.id } : host ? { kind: 'host', id: host.host_id } : null
}

/** Whether the list shows the item now: the workspace filter may leave it out. */
export const targetInScope = (target: Target): boolean => {
  if (target.kind === 'system') return systemShown(systemRow(target.id) ?? {})
  return hostShown(hostRow(target.id) ?? {})
}

/** The workspace filter moved while the view is shown: the page of an item the list no longer has gives way to the first one. */
export function followScope(): void {
  if (!kb.loaded || (kb.selected && targetInScope(kb.selected))) return
  const first = firstInScope()
  if (first) selectTarget(first)
  kb.pane = 'list'
}

/** Reads only the lists of systems and hosts, for a view that names them (the issues); nothing is selected. */
export async function readRegistryLists(): Promise<void> {
  const mine = listGeneration
  const [systems, unassigned] = await Promise.allSettled([kbApi.systemsList(), kbApi.hostsUnassigned()])
  // The Systems view read them meanwhile.
  if (mine !== listGeneration) return
  if (systems.status === 'fulfilled') kb.systems = systems.value
  if (unassigned.status === 'fulfilled') kb.unassigned = unassigned.value
}

/** Reads the document, the facts, the notes and the settings of the selected target; each may fail by itself. */
export async function loadDetail(): Promise<void> {
  const target = kb.selected
  if (!target) return
  const mine = ++detailGeneration
  kb.detailLoading = true
  const [doc, facts, notes, settings] = await Promise.allSettled([kbApi.document(target), kbApi.facts(target), kbApi.notes(target), kbApi.settingsGet(target)])
  if (mine !== detailGeneration) return
  kb.detailLoading = false
  kb.doc = doc.status === 'fulfilled' ? doc.value : null
  kb.docProblem = doc.status === 'rejected' ? asApiError(doc.reason) : null
  kb.facts = facts.status === 'fulfilled' ? facts.value : null
  kb.factsProblem = facts.status === 'rejected' ? asApiError(facts.reason) : null
  kb.notes = notes.status === 'fulfilled' ? notes.value : null
  kb.notesProblem = notes.status === 'rejected' ? asApiError(notes.reason) : null
  kb.settings = settings.status === 'fulfilled' ? settings.value : null
  kb.settingsProblem = settings.status === 'rejected' ? asApiError(settings.reason) : null
}

/** Shows a system or a host; `tab` chooses what of it, `via` the system row of the list a host was chosen in. */
export function selectTarget(to: Target, tab?: KbTab, via: string | null = null): void {
  // A link made before a merge leads to the kept host.
  const target = to.kind === 'host' ? { ...to, id: merges.follow(to.id) } : to
  const changed = !sameTarget(kb.selected, target)
  kb.selected = { ...target }
  kb.via = target.kind === 'host' ? via : null
  kb.pane = 'detail'
  if (tab) kb.tab = tab
  if (!changed) return
  kb.saveProblem = null
  kb.saved = null
  kb.status = null
  clearDetail()
  void loadDetail()
}

/** Every host of the registry once, also one that is in several systems. */
export function everyHost(): HostRow[] {
  const all = new Map<string, HostRow>()
  for (const s of kb.systems) for (const h of s.hosts) all.set(h.host_id, h)
  for (const h of kb.unassigned) all.set(h.host_id, h)
  return [...all.values()]
}

/** The registry keeps clusters and cloud accounts in the same lists as hosts; they have no ways in and no keys. */
export const isHost = (h: HostRow) => !h.kind || h.kind === 'host'

// ---- the person's own notes

/** A note with text that is being written about another item than the one shown: it is not lost by a new one. */
export function otherDraft(): NoteDraft | null {
  const d = kb.noteDraft
  return d && d.text.trim() && !sameTarget(d.target, kb.selected) ? d : null
}

/** Opens the form of a new note of the selected target, or of `note` (only one of the person's own, `note.own`). */
export function startNote(note: Note | null = null): void {
  if (!kb.selected || (note && !note.own)) return
  // The system is chosen only when the host is in several; the list it was opened from is the likely one.
  const systems = kb.selected.kind === 'host' ? (hostRow(kb.selected.id)?.system_ids ?? []) : []
  kb.noteDraft = {
    target: { ...kb.selected },
    noteId: note?.id ?? null,
    revision: note?.revision ?? 0,
    text: note?.text ?? '',
    kind: note?.kind ?? 'observation',
    basis: note?.basis ?? '',
    refs: [...(note?.refs ?? [])],
    system: note ? note.system_id : systems.length > 1 ? (systems.includes(kb.via ?? '') ? kb.via : null) : (systems[0] ?? null),
    systems: note ? [] : systems.length > 1 ? systems : [],
    saving: false,
    problem: null,
  }
}

export function discardNote(): void {
  kb.noteDraft = null
}

/** Stores the note being written. False when it was refused: the draft stays with its `problem`. */
export async function saveNote(): Promise<boolean> {
  const draft = kb.noteDraft
  if (!draft || draft.saving) return false
  draft.saving = true
  draft.problem = null
  const fields = { text: draft.text, noteKind: draft.kind, basis: draft.basis, refs: draft.refs }
  try {
    if (draft.noteId) await kbApi.noteEdit(draft.noteId, draft.revision, fields)
    else await kbApi.noteAdd(draft.target, fields, draft.system)
    if (kb.noteDraft === draft) kb.noteDraft = null
  } catch (e) {
    draft.problem = asApiError(e)
    return false
  } finally {
    draft.saving = false
  }
  if (sameTarget(kb.selected, draft.target)) await loadDetail()
  return true
}

/** After `kb_note_changed`: the person keeps their text and saves it over the version stored now. The current version is in `kb.notes`
 *  after the reload, for the form to show beside it. */
export async function rebaseNote(): Promise<void> {
  const draft = kb.noteDraft
  if (!draft?.noteId) return
  await loadDetail()
  const stored = kb.notes?.notes.find((n) => n.id === draft.noteId)
  if (stored) {
    draft.revision = stored.revision
    draft.problem = null
  }
}

/** Deletes a note of the person, on every device; the view asks first. False when it was refused (`kb.noteProblem`). */
export async function deleteNote(note: Note): Promise<boolean> {
  kb.noteProblem = null
  try {
    await kbApi.noteDelete(note.id, note.revision)
  } catch (e) {
    await loadDetail()
    kb.noteProblem = asApiError(e)
    return false
  }
  if (kb.noteDraft?.noteId === note.id) kb.noteDraft = null
  await loadDetail()
  return true
}

// ---- the settings of the collection

export function draftOf(target: Target): Draft | undefined {
  return kb.drafts[docId(target)]
}

/** The switches as the form shows them: the draft when there is one, else what the application holds. */
export function switchesShown(): Draft | null {
  if (!kb.selected || !kb.settings) return null
  return draftOf(kb.selected) ?? { disabled: [...kb.settings.switches.disabled], collectionDisabled: kb.settings.switches.collection_disabled }
}

const sameSet = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n')

/** Keeps a changed form as a draft; a draft equal to what is stored is no draft. */
export function setDraft(draft: Draft): void {
  if (!kb.selected || !kb.settings) return
  const stored = kb.settings.switches
  const id = docId(kb.selected)
  kb.saved = null
  if (draft.collectionDisabled === stored.collection_disabled && sameSet(draft.disabled, stored.disabled)) delete kb.drafts[id]
  else kb.drafts[id] = { disabled: [...draft.disabled], collectionDisabled: draft.collectionDisabled }
}

export function discardDraft(): void {
  if (kb.selected) delete kb.drafts[docId(kb.selected)]
  kb.saveProblem = null
}

/** Stores the draft of the selected target. True when it was stored. */
export async function saveSettings(): Promise<boolean> {
  const target = kb.selected
  const draft = target && draftOf(target)
  if (!target || !draft || kb.saving) return false
  kb.saving = true
  kb.saveProblem = null
  try {
    const view = await kbApi.settingsSet(target, draft.disabled, draft.collectionDisabled)
    delete kb.drafts[docId(target)]
    if (sameTarget(kb.selected, target)) {
      kb.settings = view
      kb.saved = docId(target)
    }
    return true
  } catch (e) {
    kb.saveProblem = asApiError(e)
    return false
  } finally {
    kb.saving = false
  }
}

/** Subscribes to the changes of the active core's knowledge base. While the view is closed nothing is read: opening it reads. */
export async function initKb(): Promise<void> {
  await listenShown(KB_CHANGED_EVENT, () => {
    if (kb.open) void reloadKb()
  })
  // The rows carry their workspaces. A system moved in another window comes with the tree alone: the knowledge base is as it was.
  let moved: number | undefined
  await listenShown(WORKSPACES_EVENT, () => {
    clearTimeout(moved)
    moved = window.setTimeout(() => kb.open && void reloadKb(), 100)
  })
  // The view shows the active core's systems and knowledge base: another active core empties it, and an open view
  // reads that core's at once.
  watch(
    () => app.state?.active_core,
    (core, before) => {
      if (before === undefined || core === before) return
      const open = kb.open
      resetKb()
      kb.open = open
      if (open) void reloadKb()
    },
  )
}
