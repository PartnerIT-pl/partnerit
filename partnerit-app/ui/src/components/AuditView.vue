<script setup lang="ts">
// The audit view: what the agents, the person and the application did on this workstation, read from the application's
// audit log (src-tauri/src/audit_view.rs). It covers the terminals at full width. A row says when, who and on which
// server, then what happened and how it ended; it opens to every field of its record. A detected secret appears as its
// rule, route and what it reached; the record never holds the text, and the page never looks for it.
//
// The filters (job-7qhx.21): agent, server and time stand first, the rest is behind "More filters". Each takes effect at
// once: a choice when it is made, the text while it is typed, an exact time when its field holds one. There is no draft
// and no button to apply it; reading is cheap, and an answer that a newer choice has overtaken is dropped (audit.ts).
// What is in effect is always in sight: the three first filters show it themselves, a folded one leaves a button in the
// bar that takes it away, and "Clear filters" is there as long as there is something to clear.
//
// The live update never moves what the person is reading: scrolled down, new records wait behind a button. The check of
// the log's chain runs when the view opens. Passed, it is one quiet word with the details behind it; failed, it is a
// message over the list.
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { shortCommand } from '../held-ends'
import { menuLine, menuOf } from '../held-menu'
import { logTime, timeOfDay } from '../datetime'
import type { AuditRecord } from '../api'
import {
  aboutOf,
  audit,
  emptySelection,
  flushWaiting,
  loadFacets,
  loadOlder,
  loadPlaces,
  outcomeOf,
  poll,
  POLL_MS,
  reload,
  runVerify,
  sessionOf,
  summaryOf,
  whoOf,
  type About,
  type Period,
} from '../audit'
import { partsText } from '../code-parts.ts'
import { warningParts } from '../launch-texts.ts'
import { announce } from '../notify'
import { agentName, agentWords, personWords, tabName } from '../who-text'
import { kindOfRule } from '../secret-rules'
import { closeView } from '../panels'
import { useViewFlow } from '../view-flow'
import { focusActiveTerminal } from '../workspace'
import EmptyState from './ui/EmptyState.vue'
import FormField from './ui/FormField.vue'
import { placedText } from '../scope-parts'
import { scopeAuditText } from '../workspace-text'
import Icon, { type IconName } from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import { uncheckedWhy } from '../incident-text'
import PlainText from './ui/PlainText.vue'
import PopoverPanel from './ui/PopoverPanel.vue'
import StatusBadge from './ui/StatusBadge.vue'
import { choose, chosen as chosenIn } from '../workspace-scope'
import { useViewKeyboard } from '../view-keyboard'
import WorkspaceFilter from './WorkspaceFilter.vue'
import WorkspaceFilterNote from './WorkspaceFilterNote.vue'

/** The view's own filter of workspaces (workspace-scope.ts). */
const chosen = chosenIn.audit

const { t, te } = useI18n()
const scroller = ref<HTMLElement | null>(null)
const heading = ref<HTMLElement | null>(null)
const viewEl = ref<HTMLElement | null>(null)
// A small window at a large text size: the whole view scrolls, and the list does not scroll in itself (view-flow.ts).
const flow = useViewFlow(viewEl, scroller)
const expanded = ref(new Set<number>())
const copied = ref<number | null>(null)
let pollTimer: number | undefined
let copyTimer: number | undefined

const moreOpen = ref(false)
let announceResult = false

const OUTCOMES = ['ok', 'failed', 'refused', 'held'] as const
const OUTCOME: Record<string, { tone: 'success' | 'warning' | 'danger' | 'neutral'; icon: IconName }> = {
  ok: { tone: 'success', icon: 'check' },
  failed: { tone: 'danger', icon: 'x' },
  refused: { tone: 'danger', icon: 'ban' },
  held: { tone: 'warning', icon: 'shield' },
}

const kindText = (kind: string) => (te(`audit.kind.${kind}`) ? t(`audit.kind.${kind}`) : kind)
const outcomeText = (o: string | null) => (o ? t(`audit.outcome.${o}`) : '')

/** Why a tool call failed, in a few words: the kind of refusal the tool gave (`outcome.code`), next to its "Failed".
 *  A code the catalogue does not know is shown as it is, as text of the record, breakable after its underscores in a
 *  narrow column. Held calls have their own badge. */
function toolReason(r: AuditRecord): { text: string; code: boolean } | null {
  if (r.kind !== 'tool_call_finished' || outcomeOf(r) !== 'failed') return null
  const code = (r.data?.outcome as { code?: unknown } | undefined)?.code
  if (typeof code !== 'string' || !code) return null
  return te(`audit.toolCode.${code}`) ? { text: t(`audit.toolCode.${code}`), code: false } : { text: code, code: true }
}

const when = (ts: string) => logTime(ts)

function who(r: AuditRecord): string {
  const w = whoOf(r, audit.facets)
  if (w.kind === 'user') return personWords(t, r.user)
  if (w.kind === 'application') return t('audit.who.application')
  return agentName(t, te, w.cli, r.conversation ?? w.id)
}

/** The same text in parts, with an agent's conversation id apart: the cell sets the id as one unbreakable word, so a
 *  narrow column breaks between the words of the name, never inside the id (job-fsz). The catalogue keeps the order. */
function whoParts(r: AuditRecord): { before: string; id: string; after: string } {
  const w = whoOf(r, audit.facets)
  if (w.kind !== 'agent') return { before: who(r), id: '', after: '' }
  const named = tabName(t, te, r.conversation ?? '')
  if (named) {
    // "tab 2" is one word here, or its number would stand alone on the second line.
    const last = named.lastIndexOf(', ') + 2
    return last < 2 ? { before: named, id: '', after: '' } : { before: named.slice(0, last), id: named.slice(last), after: '' }
  }
  const mark = '\u0000'
  const text = agentWords(t, te, w.cli, mark)
  const at = text.indexOf(mark)
  return at < 0 ? { before: who(r), id: '', after: '' } : { before: text.slice(0, at), id: w.id, after: text.slice(at + mark.length) }
}

/** Up to this many characters the name of a server stays on one line: a break after a hyphen reads as another name. */
const PLACE_WHOLE = 24

/** What stands in the server's column. A record that names no server says which session it belongs to, when it does, and
 *  otherwise nothing: the column never guesses. `word` tells what the name is when it is not a server's. */
function place(r: AuditRecord): { name: string; word: string; into?: string } | null {
  const a: About | null = aboutOf(r)
  if (a) return { name: a.name, word: a.kind === 'host' ? '' : t(`audit.about.${a.kind}`), into: a.into && t('audit.about.merged', { host: a.into }) }
  const session = sessionOf(r)
  return session ? { name: session, word: t('audit.about.session') } : null
}

const isSecret = (r: AuditRecord) => r.kind === 'secret_detected'

/** A word of a known group (route, reach, reason, su outcome); an unknown value stays as it is. */
const word = (group: string, v: unknown) => (typeof v === 'string' && te(`audit.${group}.${v}`) ? t(`audit.${group}.${v}`) : String(v ?? ''))

/** Not a detection: an output that was too large to check (rule `hook.unchecked.…`). */
const isUnchecked = (r: AuditRecord) => isSecret(r) && String(r.data?.rule ?? '').startsWith('hook.unchecked.')

/** A sentence of the interface, or text of the record itself (a command, a tool's arguments), which is set as code. */
function summary(r: AuditRecord): { text: string; code: boolean; note?: string } {
  // A command that the core ran itself: the command, and in words when it gave no answer.
  if (r.kind === 'kb_local_command') return { text: summaryOf(r), code: true, note: localNote(r) }
  const s = sentence(r)
  return s === null ? { text: summaryOf(r), code: true } : { text: s, code: false }
}

function localNote(r: AuditRecord): string | undefined {
  const d = r.data ?? {}
  if (d.timed_out === true) return t('audit.local.timeout')
  if (typeof d.outcome !== 'string' || d.outcome === 'ok') return undefined
  return te(`audit.local.${d.outcome}`) ? t(`audit.local.${d.outcome}`) : t('audit.local.failed')
}

/** A text of a record cut at a word to about one line of the summary column, with an ellipsis when it was cut. */
function clip(text: string, max = 100): string {
  if (text.length <= max) return text
  const cut = text.slice(0, max)
  const space = cut.lastIndexOf(' ')
  return `${(space > max / 2 ? cut.slice(0, space) : cut).replace(/[\s,;:]+$/, '')}…`
}

/** The kind of secret a rule finds, in the incidents' words; "Secret" for a rule without a kind of its own. */
function secretKind(rule: string): string {
  const key = `registry.report.secrets.kinds.${kindOfRule(rule)}`
  return te(key) ? t(key) : t('incidents.what.secret')
}

function sentence(r: AuditRecord): string | null {
  const d = r.data ?? {}
  // A held answer to a menu: the entry it chooses, not the key alone.
  const menu = menuOf(d.menu)
  if (menu && typeof d.command === 'string') return menuLine(t, menu, shortCommand(d.command))
  if (isSecret(r)) {
    const reached = (d.reached ?? {}) as Record<string, unknown>
    return t(isUnchecked(r) ? `audit.secret.uncheckedSummary${uncheckedWhy(d.rule)}` : 'audit.secret.summary', {
      rule: String(d.rule ?? ''),
      route: word('route', d.route),
      model: word('reach', reached.model),
      host: word('reach', reached.host),
      disk: word('reach', reached.disk),
    })
  }
  if ((r.kind === 'ssh_command_result' || r.kind === 'ssh_job_result' || r.kind === 'rdp_exec_result') && typeof d.exit_code === 'number') return t('audit.summary.exitCode', { code: d.exit_code })
  if (r.kind === 'ssh_connect_failed' && typeof d.reason === 'string') {
    const target = [d.target, d.port].filter((x) => x !== undefined && x !== null && x !== '').join(':')
    const reason = t('audit.summary.connectFailed', { target, reason: word('reason', d.reason) })
    return typeof d.questions === 'number' ? `${reason} · ${t('audit.summary.questions', { n: d.questions })}` : reason
  }
  // Why the hook decided as it did, where the record's fields alone do not tell a person.
  if (r.kind === 'agent_hook' && typeof d.basis === 'string' && te(`audit.basis.${d.basis}`)) return t(`audit.basis.${d.basis}`)
  // Other records whose reason is a code the window has words for; an unknown code stays as it is recorded.
  if ((r.kind === 'approval_redeem_refused' || r.kind === 'ssh_forward_failed') && typeof d.reason === 'string' && te(`audit.reason.${d.reason}`)) {
    const reason = word('reason', d.reason)
    return reason.charAt(0).toLocaleUpperCase() + reason.slice(1)
  }
  // A secret stopped on its way: which kind it was, as its incident says. The record holds the rule only.
  if (d.category === 'secret' && /_blocked$/.test(r.kind)) return secretKind(String(d.rule ?? ''))
  if (r.kind === 'work_mode_changed') {
    const mode = (v: unknown) => (typeof v === 'string' && te(`mode.name.${v}`) ? t(`mode.name.${v}`) : String(v ?? ''))
    return t('audit.summary.workMode', { from: mode(d.from), to: mode(d.to) })
  }
  // An update of the window (job-q59c): the versions and how; a failure adds its code in words (`detail` is "code: …").
  if ((r.kind === 'app_update_started' || r.kind === 'app_update_failed') && typeof d.to === 'string') {
    const method = typeof d.method === 'string' && te(`updates.methodShort.${d.method}`) ? t(`updates.methodShort.${d.method}`) : String(d.method ?? '')
    const n = { from: String(d.from ?? ''), to: d.to, method }
    if (r.kind === 'app_update_started') return t('audit.summary.appUpdate', n)
    const code = typeof d.detail === 'string' ? d.detail.split(':')[0].trim() : ''
    return t('audit.summary.appUpdateFailed', { ...n, reason: te(`updates.failureShort.${code}`) ? t(`updates.failureShort.${code}`) : code })
  }
  const scoped = scopeAuditText(t, r.kind, d)
  if (scoped) return scoped
  if (r.kind === 'system_deleted' && typeof d.name === 'string') return t('audit.summary.systemDeleted', { name: d.name, n: typeof d.hosts === 'number' ? d.hosts : 0 })
  // `agent_stop_reason` is the separate record older versions wrote; it carries the same fields (job-abp).
  if ((r.kind === 'agent_stopped' || r.kind === 'agent_stop_reason') && typeof d.ended_by === 'string') {
    // Who it was (the CLI and the conversation) is in the record's own column.
    if (d.ended_by !== 'program_ended') return te(`audit.summary.agentStop.${d.ended_by}`) ? t(`audit.summary.agentStop.${d.ended_by}`) : null
    if (typeof d.signal === 'number') return t('audit.summary.agentStop.signal', { signal: d.signal })
    if (d.reason === 'exited' && typeof d.exit_code === 'number') return t('audit.summary.agentStop.exited', { code: d.exit_code })
    return t('audit.summary.agentStop.program', { reason: String(d.reason ?? '') })
  }
  if (r.kind === 'agent_directory_changed' && typeof d.directory === 'string') {
    return t('audit.summary.agentDirectory', { previous: String(d.previous ?? ''), directory: d.directory })
  }
  if (r.kind === 'agent_launch_warnings' && Array.isArray(d.warnings) && d.warnings.length) {
    // The count and the first warning, cut to a line; every warning is in the record's details.
    const first = clip(partsText(warningParts(t, String(d.warnings[0]))))
    return d.warnings.length === 1 ? t('audit.summary.launchWarning', { first }) : t('audit.summary.launchWarnings', { n: d.warnings.length, first })
  }
  if (r.kind === 'kb_cluster_linked' && typeof d.context === 'string') return t('audit.summary.clusterLinked', { context: d.context, config: String(d.config ?? '') })
  const placed = placedText(t, r.kind, d, aboutOf(r)?.kind, r.system ? audit.systems[r.system] : undefined)
  if (placed) return placed
  if (r.kind === 'kb_account_linked' && typeof d.profile === 'string') return t('audit.summary.accountLinked', { profile: d.profile, region: String(d.region ?? '') })
  if (r.kind === 'kb_collected' && typeof d.run === 'number') {
    const n = (v: unknown) => (typeof v === 'number' ? v : 0)
    return t('audit.summary.collected', { run: d.run, added: n(d.added), failed: n(d.failed) })
  }
  if (r.kind === 'ssh_su' && typeof d.outcome === 'string') {
    return t('audit.summary.su', { account: String(d.account ?? ''), host: String(d.host ?? ''), outcome: word('suOutcome', d.outcome) })
  }
  return null
}

/** Every field of a record for the definition list: the record's own fields, then those of its data. */
function fields(r: AuditRecord): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = []
  const text = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v))
  for (const k of ['seq', 'ts', 'kind', 'user', 'conversation', 'system', 'host', 'session', 'device'] as const) {
    const v = r[k]
    if (v !== null && v !== undefined) out.push({ key: k, value: text(v) })
  }
  for (const [k, v] of Object.entries(r.data ?? {})) {
    // The entry of a menu field by field; the whole record is under its JSON.
    if (k === 'menu' && menuOf(v)) for (const [name, part] of Object.entries(v as object)) part !== null && name !== 'says' && out.push({ key: `data.menu.${name}`, value: text(part) })
    else out.push({ key: `data.${k}`, value: text(v) })
  }
  out.push({ key: 'prev', value: r.prev }, { key: 'hash', value: r.hash })
  return out
}

const rawJson = (r: AuditRecord) => JSON.stringify(r, null, 2)

/** A click anywhere in a row opens it, unless the click ended a text selection. */
function onRowClick(seq: number): void {
  if (window.getSelection()?.toString()) return
  toggle(seq)
}

function toggle(seq: number): void {
  const s = new Set(expanded.value)
  if (!s.delete(seq)) s.add(seq)
  expanded.value = s
}

async function copy(r: AuditRecord): Promise<void> {
  try {
    await navigator.clipboard.writeText(rawJson(r))
    copied.value = r.seq
  } catch {
    copied.value = null
  }
  window.clearTimeout(copyTimer)
  copyTimer = window.setTimeout(() => (copied.value = null), 2000)
}

// "Following" means the start of the list is in sight, in whichever area scrolls (the list, or the whole view).
function onScroll(): void {
  audit.following = flow.listStartShown()
  if (audit.following && audit.waiting.length) flushWaiting()
}

function toTop(): void {
  flushWaiting()
  flow.toListStart()
  audit.following = true
  scroller.value?.focus({ preventScroll: true })
}

// ---- the filters

const applied = computed(() => JSON.stringify(audit.sel))

const conversationLabel = (id: string): string => {
  const w = whoOf({ conversation: id, data: {} } as unknown as AuditRecord, audit.facets)
  return w.kind === 'agent' ? agentName(t, te, w.cli, id) : id
}
/** The conversations of agents, the latest first: an agent at work by its tab, an earlier one by when it was last heard. */
const conversations = computed(() => {
  const list = (audit.facets?.conversations ?? []).map((c) => {
    return { id: c.id, label: tabName(t, te, c.id) ?? t('audit.filter.agentLast', { agent: conversationLabel(c.id), at: logTime(c.last) }) }
  })
  const chosen = audit.sel.conversation
  if (chosen && !list.some((c) => c.id === chosen)) list.unshift({ id: chosen, label: conversationLabel(chosen) })
  return list
})
const servers = computed(() => {
  const list = (audit.facets?.servers ?? []).map((s) => s.server)
  const chosen = audit.sel.server
  if (chosen && !list.includes(chosen) && !audit.places[chosen]) list.unshift(chosen)
  return list
})
/** Clusters and accounts: their records name them by the registry's id. */
const otherPlaces = computed(() =>
  Object.entries(audit.places)
    .filter(([, p]) => p.kind !== 'host')
    .map(([id, p]) => ({ id, label: t('audit.filter.placeNamed', { name: p.name, kind: t(`audit.about.${p.kind}`) }) }))
    .sort((a, b) => a.label.localeCompare(b.label)),
)
const sessionLabel = (session: string) => audit.facets?.sessions.find((s) => s.name === session || s.keys.includes(session))?.name ?? session
const sessions = computed(() => {
  const list = (audit.facets?.sessions ?? []).map((s) => ({ value: s.name, label: s.name }))
  const chosen = audit.sel.session
  if (chosen && !list.some((s) => s.value === chosen)) list.unshift({ value: chosen, label: sessionLabel(chosen) })
  return list
})
const PERIODS: Period[] = ['', 'hour', 'today', 'yesterday', 'week', 'range']

/** The filters behind "More filters" that are in effect, in words, each with what takes it away. */
const more = computed(() => {
  const s = audit.sel
  const out: { key: string; text: string; clear: () => void }[] = []
  const add = (key: string, value: string, clear: () => void) => out.push({ key, text: t('audit.filter.named', { filter: t(`audit.filter.${key}`), value }), clear })
  if (s.text.trim()) add('text', s.text.trim(), () => (s.text = ''))
  if (s.session) add('session', sessionLabel(s.session), () => (s.session = ''))
  if (s.kinds.length) add('kind', s.kinds.length === 1 ? kindText(s.kinds[0]) : String(s.kinds.length), () => (s.kinds = []))
  if (s.outcome) add('outcome', outcomeText(s.outcome), () => (s.outcome = ''))
  return out
})
/** How many filters are in effect. */
const appliedCount = computed(() => {
  const s = audit.sel
  return [chosen.value, s.conversation, s.server, s.period === 'range' ? s.from || s.to : s.period].filter(Boolean).length + more.value.length
})

const agentSelect = ref<HTMLSelectElement | null>(null)
const moreButton = ref<HTMLButtonElement | null>(null)

/** Both buttons leave the page with the press: the keyboard goes on from a control next to them. */
function resetFilters(): void {
  audit.sel = emptySelection()
  choose('audit', null)
  agentSelect.value?.focus()
}
function clearOne(clear: () => void): void {
  clear()
  moreButton.value?.focus()
}

function toggleKind(kind: string, on: boolean): void {
  const kinds = audit.sel.kinds.filter((k) => k !== kind)
  if (on) kinds.push(kind)
  audit.sel.kinds = kinds
}

// The text takes effect when the typing pauses, or at once with Enter and on leaving the field.
const TYPING_MS = 300
const text = ref(audit.sel.text)
let typingTimer: number | undefined
function applyText(): void {
  window.clearTimeout(typingTimer)
  if (text.value.trim() !== audit.sel.text.trim()) audit.sel.text = text.value
}
function onTextInput(): void {
  window.clearTimeout(typingTimer)
  typingTimer = window.setTimeout(applyText, TYPING_MS)
}

// The exact range. A field holds a time only when all of it is filled in; what cannot be read as one is said under the
// field and changes nothing, and neither does a range that ends before it begins.
type Edge = 'from' | 'to'
const range = ref<Record<Edge, string>>({ from: audit.sel.from, to: audit.sel.to })
const rangeError = ref<Record<Edge, string | null>>({ from: null, to: null })
function onRange(edge: Edge, e: Event): void {
  const field = e.target as HTMLInputElement
  range.value[edge] = field.value
  const unreadable = field.validity.badInput || (field.value !== '' && Number.isNaN(new Date(field.value).getTime()))
  rangeError.value = { ...rangeError.value, [edge]: unreadable ? t('audit.filter.unreadable') : null }
  if (unreadable) return
  const { from, to } = range.value
  const other: Edge = edge === 'from' ? 'to' : 'from'
  if (from && to && new Date(from) > new Date(to)) {
    rangeError.value = { ...rangeError.value, [edge]: t('audit.filter.backwards') }
    return
  }
  if (rangeError.value[other] === t('audit.filter.backwards')) rangeError.value = { ...rangeError.value, [other]: null }
  Object.assign(audit.sel, { from, to })
}

// ---- the check of the log's chain

const integrity = computed(() => {
  const v = audit.verify
  if (v.running) return { state: 'running', text: t('audit.integrity.running') }
  if (v.problem) return { state: 'error', text: t('audit.integrity.failed', { detail: v.problem }) }
  const r = v.result
  if (!r) return { state: 'idle', text: '' }
  if (r.error) return { state: 'error', text: t('audit.integrity.failed', { detail: r.error }) }
  if (!r.ok) {
    const kind = r.kind ?? ''
    return { state: 'problem', text: t('audit.integrity.problem', { record: r.record ?? 0, kind: te(`audit.problem.${kind}`) ? t(`audit.problem.${kind}`) : kind }) }
  }
  return { state: 'ok', text: t('audit.integrity.ok', { count: r.count, head: r.last_hash || '-' }) }
})
const broken = computed(() => integrity.value.state === 'problem' || integrity.value.state === 'error')
/** Records written after the check: it says nothing about them. */
const grown = computed(() => integrity.value.state === 'ok' && audit.headSeq > (audit.verify.result?.last_seq ?? 0))
const integrityWord = computed(() => {
  if (broken.value) return t('audit.integrity.word.failed')
  if (integrity.value.state !== 'ok') return t('audit.integrity.word.running')
  return t('audit.integrity.word.ok', { at: timeOfDay(audit.verify.at ?? Date.now()) })
})

function close(): void {
  // A tab like any other: the keyboard goes to the tab shown next (workspace.ts `focusActiveTerminal`).
  closeView('audit')
  requestAnimationFrame(() => requestAnimationFrame(() => focusActiveTerminal()))
}

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  if ((e.target as HTMLElement).closest('dialog, [popover], .popover-panel')) return
  // An open panel goes first, also while the keyboard is on the button that opened it.
  if (viewEl.value?.querySelector('.popover-anchor > [aria-expanded="true"]')) return
  e.preventDefault()
  close()
}

// While the view is on screen it asks for new records, also when the pane beside it is worked in; closed, it does nothing. The
// keyboard starts at its heading, so a screen reader names the view and Tab continues into the filters.
watch(
  () => audit.open,
  (open) => {
    window.clearInterval(pollTimer)
    if (!open) return
    expanded.value = new Set()
    void loadPlaces()
    void loadFacets()
    void reload()
    void runVerify()
    pollTimer = window.setInterval(() => void poll(), POLL_MS)
  },
  { immediate: true },
)
useViewKeyboard('audit', () => heading.value?.focus())

// A filter changed, here or by an Audit action of another view: the first page is read again, and the fields that keep
// what is typed show what is in effect.
// The workspace filter narrows the lists of agents, servers and sessions as well.
watch(
  () => chosen.value?.id,
  () => {
    if (!audit.open) return
    announceResult = true
    void loadFacets()
    void reload()
  },
)
watch(applied, () => {
  const s = audit.sel
  if (s.text.trim() !== text.value.trim()) text.value = s.text
  if (s.from !== range.value.from || s.to !== range.value.to) {
    range.value = { from: s.from, to: s.to }
    rangeError.value = { from: null, to: null }
  }
  announceResult = true
  if (audit.open) void reload()
})

// After a filter changed, the number of records found is announced once.
watch(
  () => audit.loading,
  (loading) => {
    if (loading || !announceResult) return
    announceResult = false
    announce(t('audit.count', { n: audit.rows.length }), 'polite')
  },
)

onBeforeUnmount(() => {
  window.clearInterval(pollTimer)
  window.clearTimeout(copyTimer)
  window.clearTimeout(typingTimer)
})
</script>

<template>
  <section
    v-show="audit.open"
    id="audit-view"
    ref="viewEl"
    class="main-view"
    :data-flow="flow.whole.value ? 'whole' : 'list'"
    data-testid="audit-view"
    aria-labelledby="audit-title"
    @keydown="onKey"
    @scroll="onScroll"
  >
    <header class="view-head">
      <h2 id="audit-title" ref="heading" tabindex="-1"><Icon name="list" />{{ t('audit.title') }}</h2>
      <div class="actions">
        <PopoverPanel id="audit-integrity-panel" class="audit-integrity" button-class="btn btn-sm btn-quiet" button-testid="audit-integrity-toggle">
          <template #button><Icon :name="broken ? 'alert' : integrity.state === 'ok' ? 'shieldCheck' : 'clock'" />{{ integrityWord }}</template>
          <p class="integrity-text" data-testid="audit-integrity" :data-state="integrity.state">{{ integrity.text }}</p>
          <p v-if="grown" class="integrity-text">{{ t('audit.integrity.grown') }}</p>
          <p class="field-hint">{{ t('audit.integrity.hint') }}</p>
          <button type="button" class="btn btn-sm" data-testid="audit-verify" :aria-disabled="audit.verify.running" @click="audit.verify.running || runVerify()">
            <Icon name="refresh" />{{ t('audit.verifyAgain') }}
          </button>
        </PopoverPanel>
      </div>
    </header>

    <p v-if="broken" class="message" data-tone="danger" role="alert" data-testid="audit-broken">
      <Icon name="alert" /><span>{{ integrity.text }}</span>
    </p>

    <form class="audit-filters" role="search" :aria-label="t('audit.filter.title')" data-testid="audit-filters" novalidate @submit.prevent="applyText()">
      <div class="audit-first">
        <WorkspaceFilter view="audit" :outside="t('workspaces.filter.audit')" apart />
        <FormField id="audit-filter-conversation" :label="t('audit.filter.agent')">
          <span class="select-wrap">
            <select id="audit-filter-conversation" ref="agentSelect" v-model="audit.sel.conversation" name="audit-agent" class="input" :data-set="Boolean(audit.sel.conversation)" data-testid="audit-filter-conversation">
              <option value="">{{ t('audit.filter.anyAgent') }}</option>
              <option v-for="c in conversations" :key="c.id" :value="c.id">{{ c.label }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="audit-filter-server" :label="t('audit.filter.server')">
          <span class="select-wrap">
            <select id="audit-filter-server" v-model="audit.sel.server" name="audit-server" class="input" :data-set="Boolean(audit.sel.server)" data-testid="audit-filter-server">
              <option value="">{{ t('audit.filter.anyServer') }}</option>
              <option v-for="s in servers" :key="s" :value="s">{{ s }}</option>
              <optgroup v-if="otherPlaces.length" :label="t('audit.filter.otherPlaces')">
                <option v-for="p in otherPlaces" :key="p.id" :value="p.id">{{ p.label }}</option>
              </optgroup>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="audit-filter-period" :label="t('audit.filter.time')">
          <span class="select-wrap">
            <select id="audit-filter-period" v-model="audit.sel.period" name="audit-period" class="input" :data-set="Boolean(audit.sel.period)" data-testid="audit-filter-period">
              <option v-for="p in PERIODS" :key="p" :value="p">{{ t(`audit.period.${p || 'any'}`) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <button
          ref="moreButton"
          type="button"
          class="btn audit-more"
          :aria-expanded="moreOpen"
          aria-controls="audit-filter-fields"
          data-testid="audit-filters-toggle"
          @click="moreOpen = !moreOpen"
        >
          <Icon name="filter" />{{ t('audit.filter.more') }}<Icon :name="moreOpen ? 'chevronDown' : 'chevronRight'" />
        </button>
      </div>
      <WorkspaceFilterNote view="audit" :outside="t('workspaces.filter.audit')" />
      <div v-if="audit.sel.period === 'range'" class="audit-range" data-testid="audit-range">
        <FormField v-for="edge in ['from', 'to'] as const" :id="`audit-filter-${edge}`" :key="edge" v-slot="{ invalid }" :label="t(`audit.filter.${edge}`)" :error="rangeError[edge]" :error-testid="`audit-filter-${edge}-error`">
          <input
            :id="`audit-filter-${edge}`"
            :value="range[edge]"
            :name="`audit-${edge}`"
            type="datetime-local"
            class="input"
            :aria-invalid="invalid"
            :aria-describedby="`${rangeError[edge] ? `audit-filter-${edge}-error ` : ''}audit-filter-dates-hint`"
            :data-testid="`audit-filter-${edge}`"
            @change="onRange(edge, $event)"
          />
        </FormField>
        <!-- The date fields are the system's own controls: their empty pattern ("mm/dd/yyyy", "dd.mm.rrrr") comes from
             the system's regional settings and the page cannot translate it. A persistent hint says so, instead of a
             placeholder of our own (forms/forms: format instructions in helper text tied with aria-describedby). -->
        <p id="audit-filter-dates-hint" class="field-hint" data-testid="audit-filter-dates-hint">{{ t('audit.filter.datesHint') }}</p>
      </div>
      <div v-show="moreOpen" id="audit-filter-fields" class="filters">
        <FormField id="audit-filter-text" class="field-wide" :label="t('audit.filter.text')">
          <input id="audit-filter-text" v-model="text" name="audit-text" type="search" class="input" data-testid="audit-filter-text" autocomplete="off" spellcheck="false" @input="onTextInput()" @change="applyText()" />
        </FormField>
        <FormField id="audit-filter-session" :label="t('audit.filter.session')">
          <span class="select-wrap">
            <select id="audit-filter-session" v-model="audit.sel.session" name="audit-session" class="input" data-testid="audit-filter-session">
              <option value="">{{ t('audit.filter.all') }}</option>
              <option v-for="s in sessions" :key="s.value" :value="s.value">{{ s.label }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <div class="field" data-testid="audit-filter-kinds">
          <span id="audit-kinds-label" class="field-label">{{ t('audit.filter.kind') }}</span>
          <PopoverPanel id="audit-kinds" button-class="input select-like" labelledby="audit-kinds-label">
            <template #button>
              <span>{{ audit.sel.kinds.length ? t('audit.filter.kindsChosen', { n: audit.sel.kinds.length }) : t('audit.filter.all') }}</span>
              <Icon name="chevronDown" />
            </template>
            <fieldset class="kind-list">
              <legend class="visually-hidden">{{ t('audit.filter.kind') }}</legend>
              <label v-for="k in audit.facets?.kinds ?? []" :key="k.kind" class="choice">
                <input
                  type="checkbox"
                  :checked="audit.sel.kinds.includes(k.kind)"
                  :data-testid="`audit-kind-${k.kind}`"
                  @change="toggleKind(k.kind, ($event.target as HTMLInputElement).checked)"
                />
                <span>{{ kindText(k.kind) }}</span>
                <span class="muted">{{ k.count }}</span>
              </label>
            </fieldset>
          </PopoverPanel>
        </div>
        <FormField id="audit-filter-outcome" :label="t('audit.filter.outcome')">
          <span class="select-wrap">
            <select id="audit-filter-outcome" v-model="audit.sel.outcome" name="audit-outcome" class="input" data-testid="audit-filter-outcome">
              <option value="">{{ t('audit.filter.all') }}</option>
              <option v-for="o in OUTCOMES" :key="o" :value="o">{{ t(`audit.outcome.${o}`) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
      </div>
      <div v-show="appliedCount" class="filter-bar" data-testid="audit-filter-state" :data-applied="appliedCount">
        <span class="muted">{{ t('audit.filter.active', { n: appliedCount }) }}</span>
        <template v-if="!moreOpen">
          <button v-for="f in more" :key="f.key" type="button" class="btn btn-sm audit-chip" :aria-label="t('audit.filter.remove', { filter: f.text })" :data-testid="`audit-chip-${f.key}`" @click="clearOne(f.clear)">
            <span>{{ f.text }}</span><Icon name="x" />
          </button>
        </template>
        <button type="button" class="btn btn-quiet btn-sm" data-testid="audit-filter-reset" @click="resetFilters()">{{ t('audit.filter.reset') }}</button>
      </div>
    </form>

    <p v-if="audit.problem" class="message" data-tone="danger" role="alert" data-testid="audit-problem">
      <Icon name="alert" /><span>{{ te(`errors.${audit.problem}`) ? t(`errors.${audit.problem}`, { detail: '' }) : audit.problem }}</span>
    </p>

    <div
      ref="scroller"
      class="table-region table-region-roomy"
      tabindex="0"
      role="region"
      :aria-label="t('audit.tableLabel')"
      data-testid="audit-scroll"
      @scroll="onScroll"
    >
      <button v-if="audit.waiting.length" type="button" class="btn btn-primary btn-sm waiting" data-testid="audit-waiting" @click="toTop()">
        <Icon name="arrowUp" />{{ t('audit.waiting', { n: audit.waiting.length }) }}
      </button>
      <table class="data-table audit-table" data-testid="audit-table">
        <caption class="visually-hidden">{{ t('audit.title') }}</caption>
        <thead>
          <tr>
            <th scope="col">{{ t('audit.col.time') }}</th>
            <th scope="col">{{ t('audit.col.who') }}</th>
            <th scope="col">{{ t('audit.col.server') }}</th>
            <th scope="col">{{ t('audit.col.kind') }}</th>
            <th scope="col">{{ t('audit.col.summary') }}</th>
            <th scope="col">{{ t('audit.col.outcome') }}</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="r in audit.rows" :key="r.seq">
            <tr
              class="audit-row"
              :data-flag="isSecret(r) ? 'danger' : undefined"
              :data-open="expanded.has(r.seq)"
              data-testid="audit-row"
              :data-seq="r.seq"
              :data-kind="r.kind"
              :data-outcome="outcomeOf(r) ?? ''"
              :data-session="sessionOf(r)"
              @click="onRowClick(r.seq)"
            >
              <td :data-label="t('audit.col.time')" class="cell-fixed" data-testid="audit-time" :title="r.ts">{{ when(r.ts) }}</td>
              <td :data-label="t('audit.col.who')" data-testid="audit-who"><template v-for="p in [whoParts(r)]" :key="r.seq"><PlainText :text="p.before" /><span v-if="p.id" class="who-id">{{ p.id }}</span>{{ p.after }}</template></td>
              <td :data-label="t('audit.col.server')" class="audit-place" data-testid="audit-server" :data-empty="!place(r)">
                <template v-for="p in [place(r)]" :key="r.seq"><template v-if="p"><span v-if="p.word" class="muted">{{ `${p.word} ` }}</span><span :class="{ 'place-whole': p.name.length <= PLACE_WHOLE }"><PlainText :text="p.name" /></span><span v-if="p.into" class="muted" data-testid="audit-server-merged">, <PlainText :text="p.into" /></span></template></template>
              </td>
              <td :data-label="t('audit.col.kind')">
                <span class="kind-cell">
                  <button
                    type="button"
                    class="row-toggle"
                    :aria-expanded="expanded.has(r.seq)"
                    :aria-controls="`audit-detail-${r.seq}`"
                    data-testid="audit-toggle"
                    @click.stop="toggle(r.seq)"
                  ><Icon name="chevronRight" />{{ kindText(r.kind) }}</button>
                  <StatusBadge v-if="isSecret(r)" tone="danger" :icon="isUnchecked(r) ? 'alert' : 'key'" data-testid="audit-secret-badge">{{ isUnchecked(r) ? t('audit.secret.unchecked') : t('audit.secret.badge') }}</StatusBadge>
                </span>
              </td>
              <td :data-label="t('audit.col.summary')" class="summary-cell" data-testid="audit-summary" :data-empty="!summary(r).text">
                <template v-for="s in [summary(r)]" :key="r.seq"><code v-if="s.code"><PlainText :text="s.text" lines /></code><PlainText v-else :text="s.text" lines /><span v-if="s.note" class="muted">{{ ` ${s.note}` }}</span></template>
              </td>
              <td :data-label="t('audit.col.outcome')" data-testid="audit-outcome" :data-outcome="outcomeOf(r) ?? ''" :data-empty="!outcomeOf(r)">
                <StatusBadge v-if="outcomeOf(r)" :tone="OUTCOME[outcomeOf(r)!]?.tone ?? 'neutral'" :icon="OUTCOME[outcomeOf(r)!]?.icon">{{ outcomeText(outcomeOf(r)) }}</StatusBadge>
                <template v-for="why in [toolReason(r)]" :key="r.seq"><span v-if="why" class="outcome-reason muted" data-testid="audit-outcome-reason"><code v-if="why.code"><template v-for="(part, i) in why.text.split('_')" :key="i"><template v-if="i">_<wbr /></template>{{ part }}</template></code><template v-else>{{ why.text }}</template></span></template>
              </td>
            </tr>
            <tr v-if="expanded.has(r.seq)" :id="`audit-detail-${r.seq}`" class="detail-row" data-testid="audit-detail" :data-seq="r.seq">
              <td colspan="6" class="detail-cell">
                <dl class="record-fields" data-testid="audit-fields">
                  <template v-for="f in fields(r)" :key="f.key">
                    <dt>{{ f.key }}</dt>
                    <dd :data-field="f.key"><code><PlainText :text="f.value" lines /></code></dd>
                  </template>
                </dl>
                <div class="record-raw">
                  <div class="copy-line">
                    <button type="button" class="btn btn-sm" data-testid="audit-copy" @click.stop="copy(r)">
                      <Icon :name="copied === r.seq ? 'check' : 'copy'" />{{ t('audit.copy') }}
                    </button>
                    <span class="muted" role="status">{{ copied === r.seq ? t('audit.copied') : '' }}</span>
                  </div>
                  <!-- The same record once more, for those who want it as the log holds it. -->
                  <details><summary>{{ t('audit.json') }}</summary><pre data-testid="audit-json"><PlainText :text="rawJson(r)" lines /></pre></details>
                </div>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
      <LoadingState v-if="audit.loading && !audit.rows.length" :label="t('common.loading')" :text="t('common.loading')" />
      <EmptyState v-else-if="!audit.rows.length && !audit.loading" icon="list" testid="audit-none">{{ t(appliedCount ? 'audit.none' : 'audit.noneYet') }}</EmptyState>
      <footer class="table-foot">
        <span class="muted" data-testid="audit-count" :data-count="audit.rows.length">{{ t('audit.count', { n: audit.rows.length }) }}</span>
        <button v-if="audit.nextBefore !== null" type="button" class="btn btn-sm" :aria-disabled="audit.loading" data-testid="audit-older" @click="audit.loading || loadOlder()">{{ t('audit.older') }}</button>
        <span v-if="audit.partial && audit.nextBefore !== null" class="muted" data-testid="audit-partial">{{ t('audit.partial') }}</span>
        <span v-if="audit.sel.server && audit.nextBefore === null" class="muted" data-testid="audit-server-note">{{ t('audit.serverNote') }}</span>
        <span v-if="audit.nextBefore === null && audit.rows.length" class="muted" data-testid="audit-end">{{ t('audit.end') }}</span>
      </footer>
    </div>
  </section>
</template>
