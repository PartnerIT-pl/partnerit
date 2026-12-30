// The Issues view's state (IssuesView.vue): the issues of every database of the core in use, the view chosen over them,
// the filters, the issue that is shown, and the two dialogs that write (a form and the reason for closing).
//
// The page reads one list and filters it itself, so a filter answers at once. Only when the core had more than it may
// send (`cut`), the filters go to the core. Reading all databases can take a while, and the change event comes in
// bursts: the list is read again half a second after the last one, never twice at a time.
import { computed, reactive, ref, watch } from 'vue'
import { asApiError, listenShown, type ApiError } from './api'
import { ISSUES_EVENT, ISSUES_LIMIT, issuesApi, type Counts, type DatabaseCounts, type DbInfo, type FailedDatabase, type IssueDetail, type IssueQuery, type IssueRow, type TargetRef } from './issues-api'
import { kb, readRegistryLists } from './kb'
import { app } from './state'
import { choose, chosen as chosenIn, systemInScope, WORKSPACES_EVENT } from './workspace-scope'

/** The view's own filter of workspaces (workspace-scope.ts). */
const chosen = chosenIn.issues
const systemShown = systemInScope('issues')

export const ISSUE_VIEWS = ['overview', 'tree', 'ready', 'open', 'all'] as const
export type IssuesView = (typeof ISSUE_VIEWS)[number]

export interface IssueRefOf {
  target: TargetRef
  id: string
}

/** A database as one word: `system:<id>`, `group:<name>`, `general`. */
export const targetKey = (t: TargetRef) => (t.kind === 'general' ? 'general' : `${t.kind}:${t.id}`)
export function targetOf(key: string): TargetRef | null {
  if (key === 'general') return { kind: 'general', id: null }
  const at = key.indexOf(':')
  const kind = key.slice(0, at)
  return at > 0 && (kind === 'system' || kind === 'group') ? { kind, id: key.slice(at + 1) } : null
}
export const sameIssue = (a: IssueRefOf | null, b: IssueRefOf | null) => Boolean(a && b && a.id === b.id && targetKey(a.target) === targetKey(b.target))

/** What the list is narrowed to; '' is "any". `host: 'none'`: the issues that name no host. */
export const NO_FILTER = { text: '', target: '', host: '', state: '', type: '', priority: '' }
export type IssueFilter = typeof NO_FILTER

export interface IssueDraft {
  target: string
  host: string
  title: string
  description: string
  type: string
  priority: number
  parent: string
}

export type IssueDialog = { kind: 'form'; issue: IssueDetail | null; prefill: Partial<IssueDraft> } | { kind: 'close'; issue: IssueRefOf & { title: string } }

const empty = () => ({
  open: false,
  loaded: false,
  loading: false,
  problem: null as ApiError | null,
  view: 'overview' as IssuesView,
  filter: { ...NO_FILTER },
  /** What was read: the open issues, or all of them. */
  read: 'open' as 'open' | 'all',
  list: [] as IssueRow[],
  total: 0,
  /** The core had more than it may send: what is listed is a part. */
  cut: false,
  /** It had too much without the filters, so they go to the core. */
  byCore: false,
  databases: [] as DatabaseCounts[],
  failed: [] as FailedDatabase[],
  revision: null as number | null,
  selected: null as IssueRefOf | null,
  detail: null as IssueDetail | null,
  detailLoading: false,
  detailProblem: null as ApiError | null,
  /** A comment being written, by its issue: it outlives a look at another issue. */
  comments: {} as Record<string, string>,
  /** The text of a new issue that was not saved. */
  draft: null as IssueDraft | null,
  dialog: null as IssueDialog | null,
  dialogKey: 0,
})
export const issues = reactive(empty())

/** Counts up after a change of any issue: what shows issues outside this view (a system's page) reads again. */
export const issuesChanged = ref(0)

export const issueKey = (r: IssueRefOf) => `${targetKey(r.target)}|${r.id}`

export function openIssues(filter?: Partial<IssueFilter>, view?: IssuesView): void {
  if (filter) {
    issues.filter = { ...NO_FILTER, ...filter }
    // What another view asks to see replaces every filter, the workspace too.
    choose('issues', null)
    closeIssue()
  }
  if (view) issues.view = view
  issues.open = true
}
export function closeIssues(): void {
  issues.open = false
}
export function resetIssues(): void {
  listGeneration++
  detailGeneration++
  clearTimeout(timer)
  again = false
  Object.assign(issues, empty())
}

// ---- the list

let listGeneration = 0
let detailGeneration = 0
let timer: number | undefined
/** Something changed while the list was being read. */
let again = false

/** The question for the core: everything, unless it had too much, then with the filters. */
function query(): IssueQuery {
  const q: IssueQuery = { status: issues.view === 'all' ? 'all' : 'open', limit: ISSUES_LIMIT }
  if (!issues.byCore) return q
  const f = issues.filter
  const target = targetOf(f.target)
  if (target) q.target = target
  if (f.host && f.host !== 'none') q.host = f.host
  if (f.type) q.issueType = f.type
  if (f.priority) q.priority = Number(f.priority)
  if (f.text.trim()) q.text = f.text.trim()
  if (chosen.value) q.workspace = chosen.value.id
  return q
}

export async function reloadIssues(): Promise<void> {
  if (issues.loading) {
    again = true
    return
  }
  const mine = ++listGeneration
  issues.loading = true
  again = false
  const q = query()
  try {
    const [answer] = await Promise.all([issuesApi.list(q), readRegistryLists()])
    if (mine !== listGeneration) return
    Object.assign(issues, {
      list: answer.issues,
      total: answer.total,
      cut: answer.cut,
      // Narrowed by the core, an answer that fits is still a part of the whole: the filters stay with the core.
      byCore: answer.cut || narrowed(q),
      // An answer for one workspace leaves out the databases outside it: their last numbers stay, for the line that counts them.
      databases: q.workspace ? [...answer.databases, ...issues.databases.filter((d) => !answer.databases.some((x) => targetKey(x.db.target) === targetKey(d.db.target)))] : answer.databases,
      failed: answer.failed,
      revision: answer.revision,
      read: q.status === 'all' ? 'all' : 'open',
      loaded: true,
      problem: null,
    })
  } catch (e) {
    if (mine !== listGeneration) return
    issues.problem = asApiError(e)
  } finally {
    if (mine === listGeneration) {
      issues.loading = false
      if (again && issues.open) void reloadIssues()
    }
  }
  if (issues.selected && issues.open) void loadIssue()
}
const narrowed = (q: IssueQuery) => Boolean(q.target || q.host || q.issueType || q.priority !== undefined || q.text || q.workspace)

function soon(ms: number): void {
  clearTimeout(timer)
  timer = window.setTimeout(() => void reloadIssues(), ms)
}

/** The host record `from` was merged into `to` (host-merge-follow.ts). The core reads the old label as the kept host's. */
export function followIssues(from: string, to: string): void {
  if (issues.filter.host === from) issues.filter.host = to
  if (issues.draft?.host === from) issues.draft.host = to
  if (issues.open) soon(0)
  issuesChanged.value++
}

// ---- what is listed

const words = computed(() => issues.filter.text.trim().toLowerCase().split(/\s+/).filter(Boolean))
export const dbName = (db: DbInfo, general: string): string => db.system?.name || db.group || (db.target.kind === 'general' ? general : db.prefix)

/** The workspace filter shows the issues of its systems. Those of a group of systems and of none belong to no
 *  workspace: they are listed under "All" (as on the server). */
export const dbInScope = (db: DbInfo): boolean => !chosen.value || (db.target.kind === 'system' && systemShown({ workspace: kb.systems.find((s) => s.id === db.target.id)?.workspace }))

export type IssueState = 'ready' | 'in_progress' | 'blocked' | 'deferred' | 'closed' | 'open'
/** The one state a row shows: its status, and for an open issue whether it can be started or waits for another. */
export function stateOf(r: Pick<IssueRow, 'status'> & Partial<IssueRow>): IssueState | string {
  if (r.status !== 'open') return r.status
  return r.blocked ? 'blocked' : r.ready ? 'ready' : 'open'
}
const isBlocked = (r: IssueRow) => r.status !== 'closed' && (r.blocked || r.status === 'blocked')

function matches(r: IssueRow): boolean {
  const f = issues.filter
  if (f.target && targetKey(r.target) !== f.target) return false
  if (f.host === 'none' ? r.host : f.host && r.host?.host_id !== f.host && r.host?.short_id !== f.host) return false
  if (f.state && !(f.state === 'blocked' ? isBlocked(r) : f.state === 'ready' ? r.ready : r.status === f.state)) return false
  if (f.type && r.issue_type !== f.type) return false
  if (f.priority && r.priority !== Number(f.priority)) return false
  if (!words.value.length) return true
  const text = [r.id, r.title, r.db.system?.name ?? '', r.db.group ?? '', r.host?.name ?? '', r.host?.short_id ?? '', r.assignee?.name ?? '', ...r.labels].join(' ').toLowerCase()
  return words.value.every((w) => text.includes(w))
}

const inWorkspace = computed(() => issues.list.filter((r) => dbInScope(r.db)))
/** Every issue read that passes the workspace filter and the other filters, in the order of the core (priority, then the last change). */
export const matching = computed(() => inWorkspace.value.filter(matches))
export const openOnes = computed(() => matching.value.filter((r) => r.status !== 'closed'))
export const readyOnes = computed(() => openOnes.value.filter((r) => r.ready))
export const blockedOnes = computed(() => openOnes.value.filter(isBlocked))
export const startedOnes = computed(() => openOnes.value.filter((r) => r.status === 'in_progress'))
export const listed = computed(() => (issues.view === 'all' ? matching.value : issues.view === 'ready' ? readyOnes.value : openOnes.value))

/** A filter that looks into the issues; the database alone is counted by the core. */
export const filtersOn = computed(() => Boolean(chosen.value) || Object.entries(issues.filter).some(([, v]) => v.trim()))
/** Clears every filter of the view, its workspace filter too. */
export function clearIssueFilters(): void {
  issues.filter = { ...NO_FILTER }
  choose('issues', null)
}
const looksInside = computed(() => Object.entries(issues.filter).some(([k, v]) => k !== 'target' && v.trim()))

/** The databases inside the workspace filter and the filter of a system. */
export const databases = computed(() => issues.databases.filter((d) => dbInScope(d.db) && (!issues.filter.target || targetKey(d.db.target) === issues.filter.target)))
/** The numbers of the overview. They come from the core, which counts every issue; with a filter that looks into the
 *  issues they are of what was read, and the closed ones are not known (null). */
export const numbers = computed(() => {
  if (looksInside.value) return { ready: readyOnes.value.length, in_progress: startedOnes.value.length, blocked: blockedOnes.value.length, open: openOnes.value.length, closed: null }
  const sum = (of: (c: Counts) => number) => databases.value.reduce((n, d) => n + of(d.counts), 0)
  return { ready: sum((c) => c.ready), in_progress: sum((c) => c.by_status.in_progress ?? 0), blocked: sum((c) => c.blocked), open: sum((c) => c.open), closed: sum((c) => c.closed) as number | null }
})
/** The open issues the workspace filter leaves out. */
export const outside = computed(() => (chosen.value ? issues.databases.filter((d) => !dbInScope(d.db)).reduce((n, d) => n + d.counts.open, 0) : 0))
export const failedShown = computed(() => issues.failed.filter((f) => dbInScope(f.db)))

// ---- the tree

export interface IssueNode {
  row: IssueRow
  depth: number
  /** Under an issue it waits for, not under its parent. */
  waits: boolean
  children: number
  key: string
}

/**
 * The issues as a tree: each under its parent; one without a parent in the list under the first open issue it waits
 * for. A circle of dependencies is cut where it closes, so every issue stands in the tree once.
 */
export function issueTree(rows: IssueRow[], closed: Set<string>): IssueNode[] {
  const at = new Map(rows.map((r) => [issueKey(r), r]))
  const keyIn = (r: IssueRow, id: string) => issueKey({ target: r.target, id })
  const above = new Map<string, { key: string; waits: boolean }>()
  for (const r of rows) {
    const key = issueKey(r)
    const parent = r.parent && at.has(keyIn(r, r.parent)) ? keyIn(r, r.parent) : null
    const blocker = parent ? null : (r.blocked_by.map((id) => keyIn(r, id)).find((k) => at.has(k)) ?? null)
    const up = parent ?? blocker
    if (!up || up === key) continue
    let loops = false
    for (let k: string | undefined = up; k; k = above.get(k)?.key) if (k === key) loops = true
    if (!loops) above.set(key, { key: up, waits: !parent })
  }
  const below = new Map<string, IssueRow[]>()
  for (const r of rows) {
    const up = above.get(issueKey(r))?.key ?? ''
    below.set(up, [...(below.get(up) ?? []), r])
  }
  const out: IssueNode[] = []
  const add = (up: string, depth: number) => {
    for (const row of below.get(up) ?? []) {
      const key = issueKey(row)
      out.push({ row, depth, waits: above.get(key)?.waits ?? false, children: below.get(key)?.length ?? 0, key })
      if (!closed.has(key)) add(key, depth + 1)
    }
  }
  add('', 0)
  return out
}

// ---- one issue

export function selectIssue(issue: IssueRefOf): void {
  const same = sameIssue(issues.selected, issue)
  issues.selected = { target: { ...issue.target }, id: issue.id }
  if (same && issues.detail) return
  issues.detail = null
  issues.detailProblem = null
  void loadIssue()
}
export function closeIssue(): void {
  detailGeneration++
  Object.assign(issues, { selected: null, detail: null, detailProblem: null, detailLoading: false })
}

export async function loadIssue(): Promise<void> {
  const of = issues.selected
  if (!of) return
  const mine = ++detailGeneration
  issues.detailLoading = true
  try {
    const detail = await issuesApi.show(of.target, of.id)
    if (mine !== detailGeneration) return
    issues.detail = detail
    issues.detailProblem = null
  } catch (e) {
    if (mine === detailGeneration) issues.detailProblem = asApiError(e)
  } finally {
    if (mine === detailGeneration) issues.detailLoading = false
  }
}

/** What a change answered: the issue as it is now. The change event reads the list again after it. */
export function tookChange(detail: IssueDetail): void {
  if (sameIssue(issues.selected, detail)) {
    detailGeneration++
    issues.detail = detail
    issues.detailLoading = false
    issues.detailProblem = null
  }
  const i = issues.list.findIndex((r) => sameIssue(r, detail))
  if (i >= 0) issues.list[i] = detail
}

/** Shows an issue in the Issues view, from wherever it was named. The view itself is opened by the caller (panels.ts). */
export function showIssueIn(issue: IssueRefOf): void {
  clearIssueFilters()
  selectIssue(issue)
}

// ---- the dialogs

export function openIssueDialog(dialog: IssueDialog): void {
  issues.dialogKey++
  issues.dialog = dialog
}
export const newIssue = (prefill: Partial<IssueDraft> = {}): void => openIssueDialog({ kind: 'form', issue: null, prefill })
export function closeIssueDialog(): void {
  issues.dialog = null
}

export async function initIssues(): Promise<void> {
  let revision: number | null = null
  let outsideTimer: number | undefined
  await listenShown<{ revision: number }>(ISSUES_EVENT, (p) => {
    revision = p.revision
    if (issues.open) soon(500)
    clearTimeout(outsideTimer)
    outsideTimer = window.setTimeout(() => issuesChanged.value++, 500)
  })
  // The core answers the filter by workspace, and a system may have been moved in another window.
  await listenShown(WORKSPACES_EVENT, () => {
    if (issues.open) soon(500)
  })
  watch(
    () => issues.open,
    (open) => {
      // Opened again: what was read is shown at once and read again only when something changed since.
      if (open && (!issues.loaded || issues.problem || (revision !== null && revision !== issues.revision))) void reloadIssues()
      else if (open) void readRegistryLists()
    },
    // The view can be opened before this runs, near the end of the window's start: it would wait for its list for good.
    { immediate: true },
  )
  // "All" needs the closed issues too.
  watch(
    () => issues.view,
    (view) => {
      if (issues.open && ((view === 'all' && issues.read !== 'all') || (view !== 'all' && issues.read === 'all' && issues.byCore))) void reloadIssues()
    },
  )
  watch(
    () => ({ ...issues.filter, workspace: chosen.value?.id }),
    () => {
      if (issues.open && issues.byCore) soon(400)
    },
  )
  watch(
    () => app.state?.active_core,
    (core, before) => {
      if (before === undefined || core === before) return
      const open = issues.open
      resetIssues()
      issues.open = open
      if (open) void reloadIssues()
    },
  )
}
