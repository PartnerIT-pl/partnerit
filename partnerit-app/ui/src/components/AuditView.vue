<script setup lang="ts">
// The audit view: what the agents and the application did on this workstation, read from the application's audit log
// (src-tauri/src/audit_view.rs). It covers the terminals at full width: the integrity line, the filters, a table
// (newest first) whose rows open to every field of their record, paging towards older records, and the live update,
// which never moves what the user is reading: scrolled down, new records wait behind a button. A detected secret
// appears as its rule, route and what it reached; the record never holds the text, and the page never looks for it.
//
// The filters are a form in a search landmark (forms/forms): the controls hold a draft, and "Apply filters" (or Enter
// in a field) reads the list again. Nothing is applied by merely changing a control, so walking through a list of
// options with the arrow keys does not reload the table under the user. "Clear filters" clears and applies. The
// fields can be folded away; they start folded in a compact window, where the table needs the room.
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { logTime } from '../datetime'
import type { AuditRecord } from '../api'
import {
  audit,
  emptySelection,
  flushWaiting,
  loadFacets,
  loadOlder,
  outcomeOf,
  poll,
  POLL_MS,
  reload,
  runVerify,
  sessionOf,
  summaryOf,
  whoOf,
  type Selection,
} from '../audit'
import { withKeys } from '../keyboard'
import { partsText } from '../code-parts.ts'
import { warningParts } from '../launch-texts.ts'
import { announce } from '../notify'
import { showView } from '../panels'
import { useViewFlow } from '../view-flow'
import { focusActiveTerminal } from '../workspace'
import EmptyState from './ui/EmptyState.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import PopoverPanel from './ui/PopoverPanel.vue'
import StatusBadge from './ui/StatusBadge.vue'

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
let opener: HTMLElement | null = null

// What the filter controls hold; `audit.sel` is what is applied.
const clone = (sel: Selection): Selection => ({ ...sel, kinds: [...sel.kinds] })
const draft = reactive<Selection>(clone(audit.sel))
const filtersOpen = ref(true)
let filtersTouched = false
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

const when = (ts: string) => logTime(ts)

const cliText = (cli: string) => (te(`agent.cli.${cli}`) ? t(`agent.cli.${cli}`) : cli)

function who(r: AuditRecord): string {
  const w = whoOf(r, audit.facets)
  if (w.kind === 'user') return t('audit.who.user')
  if (w.kind === 'application') return t('audit.who.application')
  return w.cli ? t('audit.who.agent', { cli: cliText(w.cli), id: w.id }) : t('audit.who.agentUnknown', { id: w.id })
}

/** The same text in parts, with an agent's conversation id apart: the cell sets the id as one unbreakable word, so a
 *  narrow column breaks between the words of the name, never inside the id (job-fsz). The catalogue keeps the order. */
function whoParts(r: AuditRecord): { before: string; id: string; after: string } {
  const w = whoOf(r, audit.facets)
  if (w.kind !== 'agent') return { before: who(r), id: '', after: '' }
  const mark = '\u0000'
  const text = w.cli ? t('audit.who.agent', { cli: cliText(w.cli), id: mark }) : t('audit.who.agentUnknown', { id: mark })
  const at = text.indexOf(mark)
  return at < 0 ? { before: who(r), id: '', after: '' } : { before: text.slice(0, at), id: w.id, after: text.slice(at + mark.length) }
}

const isSecret = (r: AuditRecord) => r.kind === 'secret_detected'

/** A word of a known group (route, reach, reason, su outcome); an unknown value stays as it is. */
const word = (group: string, v: unknown) => (typeof v === 'string' && te(`audit.${group}.${v}`) ? t(`audit.${group}.${v}`) : String(v ?? ''))

/** Not a detection: an output that was too large to check (rule `hook.unchecked.…`). */
const isUnchecked = (r: AuditRecord) => isSecret(r) && String(r.data?.rule ?? '').startsWith('hook.unchecked.')

/** A sentence of the interface, or text of the record itself (a command, a tool's arguments), which is set as code. */
function summary(r: AuditRecord): { text: string; code: boolean } {
  const s = sentence(r)
  return s === null ? { text: summaryOf(r), code: true } : { text: s, code: false }
}

/** A text of a record cut at a word to about one line of the summary column, with an ellipsis when it was cut. */
function clip(text: string, max = 100): string {
  if (text.length <= max) return text
  const cut = text.slice(0, max)
  const space = cut.lastIndexOf(' ')
  return `${(space > max / 2 ? cut.slice(0, space) : cut).replace(/[\s,;:]+$/, '')}…`
}

function sentence(r: AuditRecord): string | null {
  const d = r.data ?? {}
  if (isSecret(r)) {
    const reached = (d.reached ?? {}) as Record<string, unknown>
    return t(isUnchecked(r) ? 'audit.secret.uncheckedSummary' : 'audit.secret.summary', {
      rule: String(d.rule ?? ''),
      route: word('route', d.route),
      model: word('reach', reached.model),
      host: word('reach', reached.host),
      disk: word('reach', reached.disk),
    })
  }
  if ((r.kind === 'ssh_command_result' || r.kind === 'rdp_exec_result') && typeof d.exit_code === 'number') return t('audit.summary.exitCode', { code: d.exit_code })
  if (r.kind === 'ssh_connect_failed' && typeof d.reason === 'string') {
    const target = [d.target, d.port].filter((x) => x !== undefined && x !== null && x !== '').join(':')
    const reason = t('audit.summary.connectFailed', { target, reason: word('reason', d.reason) })
    return typeof d.questions === 'number' ? `${reason} · ${t('audit.summary.questions', { n: d.questions })}` : reason
  }
  if (r.kind === 'work_mode_changed') {
    const mode = (v: unknown) => (typeof v === 'string' && te(`mode.name.${v}`) ? t(`mode.name.${v}`) : String(v ?? ''))
    return t('audit.summary.workMode', { from: mode(d.from), to: mode(d.to) })
  }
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
  for (const [k, v] of Object.entries(r.data ?? {})) out.push({ key: `data.${k}`, value: text(v) })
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

const applied = computed(() => JSON.stringify(audit.sel))
/** How many filters are applied. */
const appliedCount = computed(() => {
  const s = audit.sel
  return [s.conversation, s.session, s.outcome, s.text.trim(), s.from, s.to].filter(Boolean).length + (s.kinds.length ? 1 : 0)
})
const dirty = computed(() => JSON.stringify(draft) !== applied.value)

function apply(): void {
  announceResult = true
  if (dirty.value) audit.sel = clone(draft)
  else void reload()
}

function resetFilters(): void {
  announceResult = appliedCount.value > 0
  Object.assign(draft, emptySelection())
  audit.sel = emptySelection()
}

function toggleKind(kind: string, on: boolean): void {
  const kinds = draft.kinds.filter((k) => k !== kind)
  if (on) kinds.push(kind)
  draft.kinds = kinds
}

function toggleFilters(): void {
  filtersTouched = true
  filtersOpen.value = !filtersOpen.value
}

const conversations = computed(() => audit.facets?.conversations ?? [])
const conversationLabel = (c: { id: string; cli: string | null }) => {
  const w = whoOf({ conversation: c.id, data: {} } as unknown as AuditRecord, audit.facets)
  return w.kind === 'agent' ? (w.cli ? t('audit.who.agent', { cli: cliText(w.cli), id: w.id }) : t('audit.who.agentUnknown', { id: w.id })) : c.id
}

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
  const stale = audit.headSeq > r.last_seq ? t('audit.integrity.grown') : ''
  return { state: 'ok', text: t('audit.integrity.ok', { count: r.count, head: r.last_hash || '-' }) + stale }
})
const INTEGRITY: Record<string, { tone: 'success' | 'danger' | 'neutral'; icon: IconName }> = {
  ok: { tone: 'success', icon: 'shieldCheck' },
  running: { tone: 'neutral', icon: 'clock' },
  problem: { tone: 'danger', icon: 'alert' },
  error: { tone: 'danger', icon: 'alert' },
  idle: { tone: 'neutral', icon: 'shield' },
}

function close(): void {
  const back = opener
  showView(null)
  requestAnimationFrame(() => {
    if (back?.isConnected && back.offsetParent !== null) back.focus()
    else focusActiveTerminal()
  })
}

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  if ((e.target as HTMLElement).closest('dialog, [popover], .popover-panel')) return
  e.preventDefault()
  close()
}

// While the view is open it asks for new records; closed, it does nothing. Opening it gives the keyboard to its
// heading, so a screen reader names the view and Tab continues into the filters.
watch(
  () => audit.open,
  (open) => {
    window.clearInterval(pollTimer)
    if (!open) return
    opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null
    expanded.value = new Set()
    // The fields start folded in a compact window (the number is the shell's, views.css); the user's choice stays.
    if (!filtersTouched) filtersOpen.value = window.matchMedia('(min-width: 70.01em)').matches
    void loadFacets()
    void reload()
    void runVerify()
    pollTimer = window.setInterval(() => void poll(), POLL_MS)
    void nextTick(() => requestAnimationFrame(() => heading.value?.focus()))
  },
  { immediate: true },
)

// The applied filter changed (Apply, Clear, or an Audit action of the sessions panel): the controls show it and the
// first page is read again.
watch(applied, () => {
  Object.assign(draft, clone(audit.sel))
  if (audit.open) void reload()
})

// After the user applied or cleared the filters, the number of records found is announced once.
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
      <p class="integrity" :data-tone="INTEGRITY[integrity.state].tone" role="status">
        <Icon :name="INTEGRITY[integrity.state].icon" />
        <span data-testid="audit-integrity" :data-state="integrity.state">{{ integrity.text }}</span>
      </p>
      <div class="actions">
        <button type="button" class="btn btn-sm" data-testid="audit-verify" :aria-disabled="audit.verify.running" @click="audit.verify.running || runVerify()">
          <Icon name="refresh" />{{ t('audit.verifyAgain') }}
        </button>
        <button v-tip="withKeys(t('audit.close'), 'audit')" type="button" class="btn btn-sm btn-quiet" data-testid="audit-close" @click="close()">
          <Icon name="x" />{{ t('audit.close') }}
        </button>
      </div>
    </header>

    <form role="search" :aria-label="t('audit.filter.title')" data-testid="audit-filters" novalidate @submit.prevent="apply()">
      <div class="filter-bar">
        <button
          type="button"
          class="btn btn-sm"
          :aria-expanded="filtersOpen"
          aria-controls="audit-filter-fields"
          data-testid="audit-filters-toggle"
          @click="toggleFilters()"
        >
          <Icon name="filter" />{{ t('audit.filter.title') }}<Icon :name="filtersOpen ? 'chevronDown' : 'chevronRight'" />
        </button>
        <span class="muted" data-testid="audit-filter-state" :data-applied="appliedCount" :data-dirty="dirty">
          {{ dirty ? t('audit.filter.changed') : appliedCount ? t('audit.filter.active', { n: appliedCount }) : t('audit.filter.none') }}
        </span>
        <button type="button" class="btn btn-quiet btn-sm" data-testid="audit-filter-reset" @click="resetFilters()">{{ t('audit.filter.reset') }}</button>
      </div>
      <div v-show="filtersOpen" id="audit-filter-fields" class="filters">
        <FormField id="audit-filter-text" class="field-wide" :label="t('audit.filter.text')">
          <input id="audit-filter-text" v-model="draft.text" name="audit-text" type="search" class="input" data-testid="audit-filter-text" autocomplete="off" spellcheck="false" />
        </FormField>
        <FormField id="audit-filter-conversation" :label="t('audit.filter.agent')">
          <span class="select-wrap">
            <select id="audit-filter-conversation" v-model="draft.conversation" name="audit-agent" class="input" data-testid="audit-filter-conversation">
              <option value="">{{ t('audit.filter.all') }}</option>
              <option v-for="c in conversations" :key="c.id" :value="c.id">{{ conversationLabel(c) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="audit-filter-session" :label="t('audit.filter.session')">
          <span class="select-wrap">
            <select id="audit-filter-session" v-model="draft.session" name="audit-session" class="input" data-testid="audit-filter-session">
              <option value="">{{ t('audit.filter.all') }}</option>
              <option v-for="s in audit.facets?.sessions ?? []" :key="s.name" :value="s.name">{{ s.name }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <div class="field" data-testid="audit-filter-kinds">
          <span id="audit-kinds-label" class="field-label">{{ t('audit.filter.kind') }}</span>
          <PopoverPanel id="audit-kinds" button-class="input select-like" labelledby="audit-kinds-label">
            <template #button>
              <span>{{ draft.kinds.length ? t('audit.filter.kindsChosen', { n: draft.kinds.length }) : t('audit.filter.all') }}</span>
              <span v-if="draft.kinds.length" class="visually-hidden" data-testid="audit-kinds-count">{{ draft.kinds.length }}</span>
              <Icon name="chevronDown" />
            </template>
            <fieldset class="kind-list">
              <legend class="visually-hidden">{{ t('audit.filter.kind') }}</legend>
              <label v-for="k in audit.facets?.kinds ?? []" :key="k.kind" class="choice">
                <input
                  type="checkbox"
                  :checked="draft.kinds.includes(k.kind)"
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
            <select id="audit-filter-outcome" v-model="draft.outcome" name="audit-outcome" class="input" data-testid="audit-filter-outcome">
              <option value="">{{ t('audit.filter.all') }}</option>
              <option v-for="o in OUTCOMES" :key="o" :value="o">{{ t(`audit.outcome.${o}`) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="audit-filter-from" :label="t('audit.filter.from')">
          <input id="audit-filter-from" v-model="draft.from" name="audit-from" type="datetime-local" class="input" aria-describedby="audit-filter-dates-hint" data-testid="audit-filter-from" />
        </FormField>
        <FormField id="audit-filter-to" :label="t('audit.filter.to')">
          <input id="audit-filter-to" v-model="draft.to" name="audit-to" type="datetime-local" class="input" aria-describedby="audit-filter-dates-hint" data-testid="audit-filter-to" />
        </FormField>
        <div class="filters-end">
          <button type="submit" class="btn btn-primary" data-testid="audit-filter-apply"><Icon name="filter" />{{ t('audit.filter.apply') }}</button>
        </div>
        <!-- The date fields are the system's own controls: their empty pattern ("mm/dd/yyyy", "dd.mm.rrrr") comes from
             the system's regional settings and the page cannot translate it. A persistent hint says so, instead of a
             placeholder of our own (forms/forms: format instructions in helper text tied with aria-describedby). -->
        <p id="audit-filter-dates-hint" class="field-hint filters-note" data-testid="audit-filter-dates-hint">{{ t('audit.filter.datesHint') }}</p>
      </div>
    </form>

    <p v-if="audit.problem" class="message" data-tone="danger" role="alert" data-testid="audit-problem">
      <Icon name="alert" /><span>{{ te(`errors.${audit.problem}`) ? t(`errors.${audit.problem}`, { detail: '' }) : audit.problem }}</span>
    </p>

    <div
      ref="scroller"
      class="table-region"
      tabindex="0"
      role="region"
      :aria-label="t('audit.tableLabel')"
      data-testid="audit-scroll"
      @scroll="onScroll"
    >
      <button v-if="audit.waiting.length" type="button" class="btn btn-primary btn-sm waiting" data-testid="audit-waiting" @click="toTop()">
        <Icon name="arrowUp" />{{ t('audit.waiting', { n: audit.waiting.length }) }}
      </button>
      <table class="data-table" data-testid="audit-table">
        <caption class="visually-hidden">{{ t('audit.title') }}</caption>
        <thead>
          <tr>
            <th scope="col">{{ t('audit.col.time') }}</th>
            <th scope="col">{{ t('audit.col.who') }}</th>
            <th scope="col">{{ t('audit.col.session') }}</th>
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
              @click="onRowClick(r.seq)"
            >
              <td :data-label="t('audit.col.time')" class="cell-fixed" data-testid="audit-time" :title="r.ts">{{ when(r.ts) }}</td>
              <td :data-label="t('audit.col.who')" data-testid="audit-who"><template v-for="p in [whoParts(r)]" :key="r.seq">{{ p.before }}<span v-if="p.id" class="who-id">{{ p.id }}</span>{{ p.after }}</template></td>
              <td :data-label="t('audit.col.session')" class="cell-fixed" data-testid="audit-session" :data-empty="!sessionOf(r)"><code v-if="sessionOf(r)">{{ sessionOf(r) }}</code></td>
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
                <code v-if="summary(r).code">{{ summary(r).text }}</code>
                <template v-else>{{ summary(r).text }}</template>
              </td>
              <td :data-label="t('audit.col.outcome')" data-testid="audit-outcome" :data-outcome="outcomeOf(r) ?? ''" :data-empty="!outcomeOf(r)">
                <StatusBadge v-if="outcomeOf(r)" :tone="OUTCOME[outcomeOf(r)!]?.tone ?? 'neutral'" :icon="OUTCOME[outcomeOf(r)!]?.icon">{{ outcomeText(outcomeOf(r)) }}</StatusBadge>
              </td>
            </tr>
            <tr v-if="expanded.has(r.seq)" :id="`audit-detail-${r.seq}`" class="detail-row" data-testid="audit-detail" :data-seq="r.seq">
              <td colspan="6" class="detail-cell">
                <dl class="record-fields" data-testid="audit-fields">
                  <template v-for="f in fields(r)" :key="f.key">
                    <dt>{{ f.key }}</dt>
                    <dd :data-field="f.key"><code>{{ f.value }}</code></dd>
                  </template>
                </dl>
                <div class="record-raw">
                  <div class="copy-line">
                    <button type="button" class="btn btn-sm" data-testid="audit-copy" @click.stop="copy(r)">
                      <Icon :name="copied === r.seq ? 'check' : 'copy'" />{{ t('audit.copy') }}
                    </button>
                    <span class="muted" role="status">{{ copied === r.seq ? t('audit.copied') : '' }}</span>
                  </div>
                  <pre data-testid="audit-json">{{ rawJson(r) }}</pre>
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
        <span v-if="audit.nextBefore === null && audit.rows.length" class="muted" data-testid="audit-end">{{ t('audit.end') }}</span>
      </footer>
    </div>
  </section>
</template>
