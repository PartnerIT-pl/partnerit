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

/** Records asked for in one page. */
export const PAGE = 100
/** How often the view asks for new records while it is open; the window answers from memory when nothing is new. */
export const POLL_MS = 1500
/** A page cut short by the window's scan limit is asked again, at most this many times in a row. */
const CONTINUE_LIMIT = 6

/** What the filter controls hold, as typed. */
export interface Selection {
  conversation: string
  /** A session's name (as `facets.sessions` lists it). */
  session: string
  kinds: string[]
  outcome: '' | 'ok' | 'failed' | 'refused' | 'held'
  text: string
  /** `datetime-local` values (local time). */
  from: string
  to: string
}

export const emptySelection = (): Selection => ({ conversation: '', session: '', kinds: [], outcome: '', text: '', from: '', to: '' })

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
  verify: { running: false, result: null as AuditVerify | null, problem: null as string | null },
})

/** Opens the view, filtered to one session or one conversation when given (the sessions panel's Audit actions). */
export function openAudit(filter: { session?: string; conversation?: string } = {}): void {
  const touched = filter.session !== undefined || filter.conversation !== undefined
  if (touched) audit.sel = { ...emptySelection(), session: filter.session ?? '', conversation: filter.conversation ?? '' }
  audit.open = true
}

export function closeAudit(): void {
  audit.open = false
}

/** The filter of the window's command, built from what the controls hold. */
export function buildFilter(sel: Selection, facets: AuditFacets | null): AuditFilter {
  const entry = sel.session ? facets?.sessions.find((s) => s.name === sel.session) : undefined
  const iso = (local: string) => {
    const t = local ? new Date(local) : null
    return t && !Number.isNaN(t.getTime()) ? t.toISOString() : null
  }
  return {
    conversation: sel.conversation || null,
    sessions: entry?.named ? [entry.name] : [],
    key_ranges: entry?.ranges ?? [],
    kinds: sel.kinds,
    outcomes: sel.outcome ? [sel.outcome] : [],
    text: sel.text.trim() || null,
    from: iso(sel.from),
    // The end of the minute that was typed.
    to: sel.to ? (iso(sel.to) ? new Date(new Date(sel.to).getTime() + 59_999).toISOString() : null) : null,
  }
}

export async function loadFacets(): Promise<void> {
  try {
    audit.facets = await api.auditFacets()
  } catch (e) {
    audit.problem = String((e as { code?: string }).code ?? e)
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
    if (moved) void loadFacets()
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
  audit.problem = null
  audit.verify.result = null
  audit.verify.problem = null
}

// ---- how a record reads

/** Characters of a conversation's identifier the page shows. */
export const SHORT_ID = 8
export const shortId = (id: string) => id.slice(0, SHORT_ID)

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

/**
 * The outcome of a record, for the kinds that have one. The window derives the same value for its filter
 * (`outcome_of` in `src-tauri/src/audit_view.rs`); keep the two in step, or the badge and the filter disagree.
 *
 * Without an outcome on purpose: records of something that began or merely happened (`tool_call_started`,
 * `ssh_connect`, `ssh_command_sent`, sessions, leases, agents, login and logout, pauses, renames, `work_mode_changed`,
 * incident decisions), the details of a held command whose outcome is on its `approval_*` record (`approval_hold`,
 * `approval_decision`, `approval_used`), `askpass_prompt` (how a question was answered; the outcome of the connection
 * or of `su` is on its own record), `secret_detected` (it has its own mark) and `ssh_job_result` (the exit code is
 * inside a text meant for reading).
 */
export function outcomeOf(r: AuditRecord): 'ok' | 'failed' | 'refused' | 'held' | null {
  const d = r.data ?? {}
  switch (r.kind) {
    case 'tool_call_finished': {
      const o = d.outcome as { status?: string; code?: string } | undefined
      if (o?.status === 'ok') return 'ok'
      if (o?.status === 'refused') return 'refused'
      if (o?.status === 'error') return o.code === 'held_for_approval' ? 'held' : 'failed'
      return null
    }
    case 'ssh_command_result':
      return typeof d.exit_code === 'number' ? (d.exit_code === 0 ? 'ok' : 'failed') : null
    case 'ssh_connect_failed':
    case 'ticket_renewal_failed':
      return 'failed'
    case 'ssh_su': {
      // One call writes two records: `started`, which has no outcome yet, and then how it ended. Everything that is
      // not `ok` means the account was not switched (no password question, no answer in time, cancelled, wrong
      // password, no login shell), as a cancelled or timed-out question does for `ssh_connect_failed`.
      const o = str(d.outcome)
      if (!o || o === 'started') return null
      return o === 'ok' ? 'ok' : 'failed'
    }
    case 'ssh_command_blocked':
    case 'ssh_paused_refused':
    case 'ssh_lease_refused':
    case 'ssh_refused':
    case 'approval_cancelled':
    case 'approval_timed_out':
      return 'refused'
    case 'approval_requested':
      return 'held'
    case 'approval_approved':
      return 'ok'
    default:
      return null
  }
}

/** The first of these data fields that holds a text (the window's `summary_of` in the same order). */
const SUMMARY_FIELDS = ['arguments_summary', 'command', 'text', 'impact_summary', 'reason', 'purpose', 'rule', 'tool', 'cli']

export function summaryOf(r: AuditRecord): string {
  const d = r.data ?? {}
  for (const f of SUMMARY_FIELDS) {
    const v = str(d[f])
    if (v) return v
  }
  return ''
}

export type Who = { kind: 'user' } | { kind: 'application' } | { kind: 'agent'; cli: string | null; id: string }

/** `by` values of the web records that name an actor other than the user. The SSH, RDP and VNC records put the user's
 *  name in `by`; the web records put an actor there (`user`, `agent`, `page`, `application`, `known_certificates`). */
const NOT_USER_BY = new Set(['agent', 'page'])
const APPLICATION_BY = new Set(['application', 'known_certificates'])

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
