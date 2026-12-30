// The audit view's state and logic (src-tauri/src/audit_view.rs): the records of this workstation's audit log, newest
// first, in pages, with filters; the live update; the integrity check. The page shows the records exactly as the log
// holds them (the writer redacted their free text); nothing else is added and nothing is looked up elsewhere.
import { reactive } from 'vue'
import {
  api,
  asApiError,
  type AuditFacets,
  type AuditFilter,
  type AuditRecord,
  type AuditVerify,
} from './api'
import { dayBounds } from './audit-period'
import { keptOf, mergesOf, sameHost, type Merges } from './host-merge-rules'
import { kbApi, type HostRow } from './kb-api'
import { choose, chosen as chosenIn } from './workspace-scope'

/** The view's own filter of workspaces (workspace-scope.ts). */
const chosen = chosenIn.audit

/** Records asked for in one page. */
export const PAGE = 100
/** How often the view asks for new records while it is open; the window answers from memory when nothing is new. */
export const POLL_MS = 1500
/** A page cut short by the window's scan limit is asked again, at most this many times in a row. */
const CONTINUE_LIMIT = 6

/** The stretch of time that is shown: everything, up to now from a moment ago, or an exact range (`from`, `to`). */
export type Period = '' | 'hour' | 'today' | 'yesterday' | 'week' | 'range'

/** The filters in effect. */
export interface Selection {
  conversation: string
  /** A session's name (as `facets.sessions` lists it), or its key. */
  session: string
  /** A server's address (as `facets.servers` lists it), or the registry's id of a cluster or an account. */
  server: string
  kinds: string[]
  outcome: '' | 'ok' | 'failed' | 'refused' | 'held'
  text: string
  period: Period
  /** `datetime-local` values (local time), for the period `range`. */
  from: string
  to: string
}

export const emptySelection = (): Selection => ({ conversation: '', session: '', server: '', kinds: [], outcome: '', text: '', period: '', from: '', to: '' })

export const audit = reactive({
  open: false,
  sel: emptySelection(),
  /** The records shown, newest first. */
  rows: [] as AuditRecord[],
  /** New records that arrived while the user had scrolled down; they join the list when the view is at the top. */
  waiting: [] as AuditRecord[],
  nextBefore: null as number | null,
  /** The last page was cut short: older records may match. */
  partial: false,
  /** The newest record of the log when the view last looked, whatever the filter: the live update asks beyond it. */
  headSeq: 0,
  loading: false,
  problem: null as string | null,
  facets: null as AuditFacets | null,
  /** The view is at the top of the list: new records are put in at once. */
  following: true,
  verify: { running: false, result: null as AuditVerify | null, problem: null as string | null, at: null as number | null },
  /** The registry's records by id: what a record names by an id only (a cluster, an account) is shown by its name. */
  places: {} as Record<string, Place>,
  /** Which host record was merged into which, as the log tells it: records about the absorbed one stay as they were written. */
  merges: {} as Merges,
  /** The names of the registry's systems by id. */
  systems: {} as Record<string, string>,
})

/** A cluster and an account stand in the registry beside the hosts; a host has no `kind` there. */
export interface Place {
  name: string
  kind: 'host' | 'cluster' | 'cloud_account'
}

/** Reads the names of the registry's records. Without them (the registry is not open) a record shows what it holds. */
export async function loadPlaces(): Promise<void> {
  try {
    const [systems, unassigned] = await Promise.all([kbApi.systemsList(), kbApi.hostsUnassigned()])
    const places: Record<string, Place> = {}
    for (const h of [...unassigned, ...systems.flatMap((s) => s.hosts)] as (HostRow & { kind?: Place['kind'] })[]) places[h.host_id] = { name: h.given_name ?? h.machine_name ?? h.address ?? h.short_id, kind: h.kind ?? 'host' }
    audit.places = places
    audit.systems = Object.fromEntries(systems.map((s) => [s.id, s.name]))
  } catch {
    // The names stay as they were.
  }
}

/** What the view is opened with: a session, a conversation, or a stretch of time (`datetime-local` values). */
export type AuditPreset = Partial<Pick<Selection, 'session' | 'conversation' | 'from' | 'to'>>

/** Opens the view; with a preset, filtered to it and to nothing else (the Audit actions of the sessions and the incidents). */
export function openAudit(preset: AuditPreset = {}): void {
  if (Object.keys(preset).length) {
    audit.sel = { ...emptySelection(), ...preset, session: preset.session ?? '', conversation: preset.conversation ?? '', period: preset.from || preset.to ? 'range' : '' }
    // What another view asks to see replaces every filter, the workspace too, so that it is not hidden by an old one.
    choose('audit', null)
  }
  audit.open = true
}

export function closeAudit(): void {
  audit.open = false
}

const HOUR_MS = 3_600_000

/** The moments between which a selection's period lies, at this moment. */
function bounds(sel: Selection): { from: string | null; to: string | null } {
  const iso = (local: string, plus = 0) => {
    const t = local ? new Date(local).getTime() : NaN
    return Number.isNaN(t) ? null : new Date(t + plus).toISOString()
  }
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString()
  switch (sel.period) {
    case 'hour':
      return { from: ago(HOUR_MS), to: null }
    case 'today':
    case 'yesterday':
      return dayBounds(sel.period)
    case 'week':
      return { from: ago(7 * 24 * HOUR_MS), to: null }
    case 'range':
      // The end of the minute that was typed.
      return { from: iso(sel.from), to: iso(sel.to, 59_999) }
    default:
      return { from: null, to: null }
  }
}

/** The filter of the window's command, built from the filters in effect. */
export function buildFilter(sel: Selection, facets: AuditFacets | null): AuditFilter {
  const entry = sel.session ? facets?.sessions.find((s) => s.name === sel.session) : undefined
  const server = sel.server ? facets?.servers.find((s) => s.server === sel.server) : undefined
  return {
    conversation: sel.conversation || null,
    // A session the facets do not list by this name is given by its key: the records match by it as well.
    sessions: entry ? (entry.named ? [entry.name] : []) : sel.session ? [sel.session] : [],
    session_keys: entry?.keys ?? [],
    // The address, and the registry's host ids that go with it (records of the registry's own, such as notes, have only the id),
    // also those of the records that were merged with this host.
    servers: server ? [server.server, ...sameHost(audit.merges, server.host_ids)] : sel.server ? [sel.server] : [],
    kinds: sel.kinds,
    outcomes: sel.outcome ? [sel.outcome] : [],
    text: sel.text.trim() || null,
    ...bounds(sel),
    // The view's workspace filter (WorkspaceFilter.vue): kept per core apart from the rest, cleared with it.
    ...(chosen.value ? { workspace: chosen.value.id } : {}),
  }
}

/** The kind of the records that tell of a merge. */
const MERGED = 'kb_host_merged'
let mergesRead = ''
let login = 0

/** Reads the merges from the log when it has others than before. True when they changed. */
async function loadMerges(): Promise<boolean> {
  const count = audit.facets?.kinds.find((k) => k.kind === MERGED)?.count ?? 0
  const now = `${chosen.value?.id ?? ''}:${count}`
  if (!count || now === mergesRead) return false
  const mine = login
  const records: AuditRecord[] = []
  // Of every workspace: a host may have come from another one.
  const filter: AuditFilter = { ...buildFilter(emptySelection(), null), kinds: [MERGED], workspace: undefined }
  let cursor: number | null = null
  for (let i = 0; i <= CONTINUE_LIMIT; i++) {
    const page = await api.auditPage(filter, cursor, 500, null)
    records.push(...page.records)
    cursor = page.next_before
    if (cursor === null) break
  }
  if (mine !== login) return false
  mergesRead = now
  const merges = mergesOf(records)
  if (JSON.stringify(merges) === JSON.stringify(audit.merges)) return false
  audit.merges = merges
  void loadPlaces()
  return true
}

/** Reads what the filters offer. True when the log tells of a merge of two hosts that was not known here. */
export async function loadFacets(): Promise<boolean> {
  try {
    audit.facets = await api.auditFacets(chosen.value?.id)
    return await loadMerges()
  } catch (e) {
    audit.problem = String((e as { code?: string }).code ?? e)
    return false
  }
}

let generation = 0

/** Asks for pages until `want` records are in, the log ends or the continue limit is reached. */
async function fill(into: AuditRecord[], before: number | null, filter: AuditFilter, mine: number): Promise<void> {
  let cursor = before
  for (let i = 0; i <= CONTINUE_LIMIT; i++) {
    const page = await api.auditPage(filter, cursor, PAGE, null)
    if (mine !== generation) return
    into.push(...page.records)
    if (cursor === null && i === 0) audit.headSeq = page.head_seq
    cursor = page.next_before
    audit.nextBefore = page.next_before
    audit.partial = page.partial
    if (!page.partial || cursor === null || page.records.length >= PAGE) return
  }
}

/** Reads the first page again (the filter changed, or the user asked). */
export async function reload(): Promise<void> {
  const mine = ++generation
  audit.loading = true
  audit.problem = null
  try {
    // The session filter needs the keys that go with the session's name; the facets read only what was appended.
    await loadFacets()
    const rows: AuditRecord[] = []
    await fill(rows, null, buildFilter(audit.sel, audit.facets), mine)
    if (mine !== generation) return
    audit.rows = rows
    audit.waiting = []
  } catch (e) {
    if (mine === generation) audit.problem = asApiError(e).code
  } finally {
    if (mine === generation) audit.loading = false
  }
}

/** Reads the next older page and adds it at the bottom. */
export async function loadOlder(): Promise<void> {
  if (audit.loading || audit.nextBefore === null) return
  const mine = generation
  audit.loading = true
  audit.problem = null
  try {
    const more: AuditRecord[] = []
    await fill(more, audit.nextBefore, buildFilter(audit.sel, audit.facets), mine)
    if (mine === generation) audit.rows.push(...more)
  } catch (e) {
    if (mine === generation) audit.problem = asApiError(e).code
  } finally {
    if (mine === generation) audit.loading = false
  }
}

/** The live update: asks only for records newer than the newest one seen. */
export async function poll(): Promise<void> {
  if (audit.loading || !audit.open) return
  const mine = generation
  try {
    const page = await api.auditPage(buildFilter(audit.sel, audit.facets), null, PAGE, audit.headSeq)
    if (mine !== generation) return
    if (page.partial) {
      // More new records matched than a page holds: start again.
      void reload()
      return
    }
    const moved = page.head_seq > audit.headSeq
    audit.headSeq = Math.max(audit.headSeq, page.head_seq)
    if (page.records.length) audit.waiting = [...page.records, ...audit.waiting]
    if (audit.following && audit.waiting.length) flushWaiting()
    // A merge brings the records about the other one of the two into a filter by server.
    if (moved && (await loadFacets()) && audit.sel.server) void reload()
  } catch (e) {
    audit.problem = asApiError(e).code
  }
}

/** Puts the records that arrived while the user was scrolled down at the top of the list. */
export function flushWaiting(): void {
  audit.rows = [...audit.waiting, ...audit.rows]
  audit.waiting = []
}

export async function runVerify(): Promise<void> {
  if (audit.verify.running) return
  audit.verify.running = true
  audit.verify.problem = null
  try {
    audit.verify.result = await api.auditVerify()
    audit.verify.at = Date.now()
  } catch (e) {
    audit.verify.result = null
    audit.verify.problem = asApiError(e).code
  } finally {
    audit.verify.running = false
  }
}

/** The log is gone from the page (the login ended): nothing of it is kept. */
export function resetAudit(): void {
  generation++
  audit.open = false
  audit.sel = emptySelection()
  audit.rows = []
  audit.waiting = []
  audit.nextBefore = null
  audit.partial = false
  audit.headSeq = 0
  audit.facets = null
  audit.places = {}
  audit.merges = {}
  mergesRead = ''
  login++
  audit.systems = {}
  audit.problem = null
  audit.verify.result = null
  audit.verify.at = null
  audit.verify.problem = null
}

// ---- how a record reads (the sentences are in AuditView.vue, the outcome and the summary are in `audit-rules.ts`)

/** Characters of a conversation's identifier the page shows. */
export const SHORT_ID = 8
export const shortId = (id: string) => id.slice(0, SHORT_ID)

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

export { outcomeOf, summaryOf } from './audit-rules'

export type Who = { kind: 'user' } | { kind: 'application' } | { kind: 'agent'; cli: string | null; id: string }

/** `by` values that name an actor other than the user. The SSH, RDP and VNC records put the user's name in `by`; the web
 *  records put an actor there (`user`, `agent`, `page`, `application`, `known_certificates`, `remembered`: an earlier
 *  refusal), and so do those about
 *  clusters and accounts (`person`, `agent`, `core`: the core by itself, when it starts or starts an agent). */
const NOT_USER_BY = new Set(['agent', 'page'])
const APPLICATION_BY = new Set(['application', 'known_certificates', 'remembered', 'core'])

/** Who did it: the user (a record with `by` naming the user), an agent's conversation, or the application itself. */
export function whoOf(r: AuditRecord, facets: AuditFacets | null): Who {
  const by = str(r.data?.by)
  if (by && APPLICATION_BY.has(by)) return { kind: 'application' }
  if (by && !NOT_USER_BY.has(by)) return { kind: 'user' }
  if (r.conversation) {
    const cli = facets?.conversations.find((c) => c.id === r.conversation)?.cli ?? null
    return { kind: 'agent', cli, id: shortId(r.conversation) }
  }
  return { kind: 'application' }
}

/** The session column: the name when the record has one, else the key. */
export const sessionOf = (r: AuditRecord): string => str(r.data?.session) || r.session || ''

/** What a record is about: a server, a cluster or an account, by its name or address; a cluster or an account of which the
 *  record does not say which of the two (`target`); a host that only its registry id names (`id`); nothing for a record that does not say (those written before 2026-12-16, or about no server). */
export interface About {
  kind: 'host' | 'cluster' | 'cloud_account' | 'target' | 'id'
  name: string
  /** The host that the record's own one was merged into since, by its name now. */
  into?: string
}

const CLUSTER_KINDS = new Set(['kb_cluster_linked', 'kb_cluster_placed', 'kb_scope_extended'])
/** A scope may be added to a cluster or to an account: the record names the one it is about. */
const ACCOUNT_KINDS = new Set(['kb_account_placed', 'kb_scope_extended'])
/** A person's changes of a cluster or an account (crates/kb-tools/src/person.rs), never of a host. */
const TARGET_KINDS = new Set(['target_placed', 'target_scope_set', 'target_unplaced', 'target_production_set', 'target_deleted'])
const REGISTRY_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function aboutOf(r: AuditRecord): About | null {
  const about = writtenAbout(r)
  const kept = r.host ? keptOf(audit.merges, r.host) : null
  return about && kept && kept !== r.host ? { ...about, into: audit.places[kept]?.name ?? shortId(kept) } : about
}

/** By the name the record holds, or that its own host has: never by the name of a host it was merged into later. */
function writtenAbout(r: AuditRecord): About | null {
  const d = r.data ?? {}
  // The records of a collection from a cluster hold the kubectl context's name in `context`; only an object names a server.
  const context = d.context && typeof d.context === 'object' ? (d.context as { server?: unknown }) : null
  if (str(context?.server)) return { kind: 'host', name: str(context?.server) }
  // The name the registry has now, else the one written in the record.
  const place = r.host && !audit.merges[r.host] ? audit.places[r.host] : undefined
  if (place) return { kind: place.kind, name: place.name }
  if (ACCOUNT_KINDS.has(r.kind) && str(d.account)) return { kind: 'cloud_account', name: str(d.account) }
  if (CLUSTER_KINDS.has(r.kind) && str(d.name || d.cluster)) return { kind: 'cluster', name: str(d.name || d.cluster) }
  if (r.kind === 'kb_account_linked' && str(d.name)) return { kind: 'cloud_account', name: str(d.name) }
  if (r.kind === 'kb_collected' && d.protocol === 'k8s' && str(d.context)) return { kind: 'cluster', name: str(d.context) }
  if (r.kind === 'kb_collected' && d.protocol === 'cloud' && str(d.profile)) return { kind: 'cloud_account', name: str(d.profile) }
  if (!r.host) return null
  // Most of them hold the name, and only the deletion holds the kind.
  if (TARGET_KINDS.has(r.kind)) return { kind: d.kind === 'cluster' || d.kind === 'cloud_account' ? d.kind : 'target', name: str(d.name) || shortId(r.host) }
  const known = audit.facets?.servers.find((s) => s.host_ids.includes(r.host!))
  if (known) return { kind: 'host', name: known.server }
  // The decisions on incidents hold the host's address there, not an id.
  return REGISTRY_ID.test(r.host) ? { kind: 'id', name: shortId(r.host) } : { kind: 'host', name: r.host }
}
