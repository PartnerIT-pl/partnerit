// Workspaces ("obszary robocze"): the groups of systems and hosts the person works in (docs/design/workspaces.md,
// section 7). Not the tabs: those are in workspace.ts.
//
// The module holds the typed commands, the tree as the core gives it, and two kinds of choice the window keeps for itself,
// one per core, for as long as the window lives:
// - the filter of each view that lists systems and what belongs to them (Systems, Issues, Audit, Incidents): one
//   workspace with the workspaces inside it, or "All". Each view has its own (job-lmk7, owner 2026-12-21: the switch in the
//   top bar looked as if it changed the whole window), so a filter narrows only the list it stands over, and a view the
//   person did not narrow shows everything. Nothing that runs or waits is ever narrowed: sessions, agents, held commands and
//   questions are always all there, with the name of their workspace.
// - the workspace of the last agent started in the Start agent dialog, which the dialog proposes next time. That dialog is
//   the only place where an agent's workspace is chosen.
//
// A core that does not know `workspaces_list` is older than workspaces: the window then shows nothing of them, so nobody
// starts an agent in a workspace that the core would ignore.
import { invoke } from '@tauri-apps/api/core'
import { computed, reactive, watch, type ComputedRef } from 'vue'
import { asApiError, listenShown, type AgentView, type ApiError } from './api'
import type { HostRow, SystemHead } from './kb-api'
import { coreSupports } from './cores'
import { app } from './state'

// ---- the commands

/** A workspace by its name: on an agent, a session, a question. */
export interface WorkspaceName {
  id: string
  name: string
}

export interface WorkspaceRow extends WorkspaceName {
  parent: string | null
  /** The names from the top down to this one. */
  path: string[]
  /** What is in the workspace itself, without the workspaces inside it. */
  systems: number
  hosts: number
  children: number
  created_by: string
  created_at: string
}

export interface WorkspacesList {
  workspaces: WorkspaceRow[]
  /** What is in no workspace. */
  none: { systems: number; hosts: number }
  /** The organisation's server keeps the workspaces: a change is seen by everyone. */
  shared: boolean
}

/** What deleting a workspace would move one level up, and the agents that run in it. */
export interface WorkspaceDeleteInfo {
  workspace: WorkspaceRow
  /** Where the content goes; null: to no workspace. */
  target: WorkspaceRow | null
  systems: WorkspaceName[]
  hosts: WorkspaceName[]
  children: WorkspaceName[]
  agents: AgentView[]
}

export const WORKSPACES_EVENT = 'workspaces-changed'
export const WORKSPACE_NAME_MAX = 100
export const WORKSPACE_DEPTH_MAX = 8

export const workspacesApi = {
  list: () => invoke<WorkspacesList>('workspaces_list'),
  create: (name: string, parent: string | null) => invoke<WorkspaceRow>('workspace_create', { name, parent }),
  rename: (id: string, name: string) => invoke<WorkspaceRow>('workspace_rename', { id, name }),
  move: (id: string, parent: string | null) => invoke<WorkspaceRow>('workspace_move', { id, parent }),
  deleteInfo: (id: string) => invoke<WorkspaceDeleteInfo>('workspace_delete_info', { id }),
  /** `expected`: the ids of the content the person was shown; refused with `workspace_changed` when it is another now. */
  delete: (id: string, expected: { systems: string[]; hosts: string[]; children: string[] }) => invoke<{ target: WorkspaceRow | null }>('workspace_delete', { id, expected }),
  setSystem: (system: string, workspace: string | null) => invoke<SystemHead>('registry_system_workspace_set', { system, workspace }),
  /** Only a host without a system; one with systems follows them (`host_follows_systems`). */
  setHost: (host: string, workspace: string | null) => invoke<HostRow>('registry_host_workspace_set', { host, workspace }),
}

// ---- the state

/** The views whose lists a workspace narrows; each keeps its own filter. */
export type ScopedView = 'kb' | 'issues' | 'audit' | 'incidents'
export const SCOPED_VIEWS: readonly ScopedView[] = ['kb', 'issues', 'audit', 'incidents']

export const scope = reactive({
  /** The core in use knows workspaces. */
  available: false,
  loaded: false,
  problem: null as ApiError | null,
  rows: [] as WorkspaceRow[],
  none: { systems: 0, hosts: 0 },
  shared: false,
  /** The filter of each view: the chosen workspace of each core; absent or null is "All". */
  chosen: { kb: {}, issues: {}, audit: {}, incidents: {} } as Record<ScopedView, Record<string, string | null>>,
  /** The workspace of the last start in the Start agent dialog, of each core; absent or null: none. */
  started: {} as Record<string, string | null>,
  /** A chosen workspace was deleted elsewhere: its name, for the notification. A new object each time. */
  gone: null as { name: string } | null,
})

/** There is at least one workspace: only then the window shows the filters, the choices and the names. */
export const hasWorkspaces = () => scope.available && scope.rows.length > 0

const coreKey = () => app.state?.active_core ?? ''
export const rowById = (id: string | null | undefined): WorkspaceRow | undefined => (id ? scope.rows.find((r) => r.id === id) : undefined)

const chosenIn = (view: ScopedView) => computed<WorkspaceRow | null>(() => (scope.available ? (rowById(scope.chosen[view][coreKey()]) ?? null) : null))
/** The workspace the filter of each view stands at, or null for "All". */
export const chosen: Record<ScopedView, ComputedRef<WorkspaceRow | null>> = { kb: chosenIn('kb'), issues: chosenIn('issues'), audit: chosenIn('audit'), incidents: chosenIn('incidents') }

export function choose(view: ScopedView, id: string | null): void {
  scope.chosen[view][coreKey()] = id
}

/** What the Start agent dialog proposes when nothing else decides: the workspace of the last start there, or '' (none). */
export const lastStarted = (): string => (scope.available ? (rowById(scope.started[coreKey()])?.id ?? '') : '')
/** Kept when a start leaves the dialog; '' is none. */
export function rememberStarted(id: string): void {
  scope.started[coreKey()] = id || null
}

/** A workspace with everything inside it. */
export function within(id: string): Set<string> {
  const out = new Set([id])
  // The list comes parents first in no promised order: repeated until nothing is added.
  for (let grew = true; grew; ) {
    grew = false
    for (const r of scope.rows) if (r.parent && out.has(r.parent) && !out.has(r.id)) (out.add(r.id), (grew = true))
  }
  return out
}

const coveredIn = (view: ScopedView) => computed<Set<string> | null>(() => (chosen[view].value ? within(chosen[view].value!.id) : null))
const covered: Record<ScopedView, ComputedRef<Set<string> | null>> = { kb: coveredIn('kb'), issues: coveredIn('issues'), audit: coveredIn('audit'), incidents: coveredIn('incidents') }

/** Whether something in the workspace `id` (null: in none) is inside what the filter of `view` shows. */
export const inScope = (view: ScopedView, id: string | null | undefined): boolean => !covered[view].value || (!!id && covered[view].value!.has(id))
/** The test of a system for the list of `view`. */
export const systemInScope =
  (view: ScopedView) =>
  (s: { workspace?: string | null }): boolean =>
    inScope(view, s.workspace)
/** The test of a host for the list of `view`: a host is seen in every workspace of its systems. */
export const hostInScope =
  (view: ScopedView) =>
  (h: { workspaces?: string[] }): boolean => {
    const set = covered[view].value
    return !set || (h.workspaces ?? []).some((id) => set.has(id))
  }

/** Whether an agent of the workspace `agent` (null: no limit) reaches what is in the workspaces `ids`. */
export const reaches = (agent: string | null, ids: (string | null | undefined)[]): boolean => {
  if (!agent) return true
  const set = within(agent)
  return ids.some((id) => id && set.has(id))
}

export interface TreeRow extends WorkspaceRow {
  depth: number
}

const byName = (a: WorkspaceRow, b: WorkspaceRow) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true })

/** The workspaces as a tree, read from top to bottom: each under its parent, by name. */
export const tree = computed<TreeRow[]>(() => {
  const ids = new Set(scope.rows.map((r) => r.id))
  const out: TreeRow[] = []
  const add = (parent: string | null, depth: number) => {
    // A parent that is not in the list (it has not arrived yet) leaves its child at the top.
    for (const r of scope.rows.filter((x) => (parent ? x.parent === parent : !x.parent || !ids.has(x.parent))).sort(byName)) {
      if (out.some((x) => x.id === r.id)) continue
      out.push({ ...r, depth })
      add(r.id, depth + 1)
    }
  }
  add(null, 0)
  return out
})

/** "Client A / Production": the whole path, where one name alone could mean two workspaces. */
export const pathText = (r: { name: string; path?: string[] }): string => (r.path?.length ? r.path.join(' / ') : r.name)
/** The name of a workspace by its id, with its path; its short id when the list does not have it. */
export const workspacePath = (id: string): string => {
  const r = rowById(id)
  return r ? pathText(r) : id.slice(0, 8)
}

// ---- reading

let generation = 0
let pending: number | undefined

export async function reloadWorkspaces(): Promise<void> {
  const mine = ++generation
  // A core that reports the commands it knows and lacks this one has no workspaces: nothing to ask. A core that
  // reports none is asked, and its `unknown_command` below says the same (window and core may differ in version).
  if (!coreSupports(app.state?.active_core, 'workspaces_list')) {
    scope.available = false
    scope.loaded = true
    return
  }
  try {
    const list = await workspacesApi.list()
    if (mine !== generation) return
    const before = SCOPED_VIEWS.map((v) => chosen[v].value)
    Object.assign(scope, { available: true, problem: null, rows: list.workspaces, none: list.none, shared: list.shared })
    // A filter at a workspace that is gone shows everything again, and the person is told once, whichever views it was in.
    const gone = new Set<string>()
    SCOPED_VIEWS.forEach((v, i) => {
      const id = scope.chosen[v][coreKey()]
      if (!id || rowById(id)) return
      scope.chosen[v][coreKey()] = null
      if (before[i]) gone.add(pathText(before[i]!))
    })
    if (gone.size) scope.gone = { name: [...gone].join(', ') }
  } catch (e) {
    if (mine !== generation) return
    const error = asApiError(e)
    scope.problem = error
    // A failed reading of a core that has workspaces keeps what was read; anything else is a core without them.
    if (!scope.loaded || error.code === 'unknown_command') scope.available = false
  } finally {
    if (mine === generation) scope.loaded = true
  }
}

/** The login ended, or another core is in use: the tree is not kept; the choices of the cores stay. */
export function resetWorkspaces(): void {
  generation++
  Object.assign(scope, { available: false, loaded: false, problem: null, rows: [], none: { systems: 0, hosts: 0 }, shared: false, gone: null })
}

/** What the core sends after a change of the tree or of a membership; several may come together. */
export async function initWorkspaces(): Promise<void> {
  await listenShown(WORKSPACES_EVENT, () => {
    clearTimeout(pending)
    pending = window.setTimeout(() => void reloadWorkspaces(), 100)
  })
  watch(
    () => [app.state?.screen === 'workspace', app.state?.active_core] as const,
    ([inWorkspace, core], before) => {
      if (before && before[1] !== core) resetWorkspaces()
      if (inWorkspace) void reloadWorkspaces()
      else if (before) resetWorkspaces()
    },
    { immediate: true },
  )
}
