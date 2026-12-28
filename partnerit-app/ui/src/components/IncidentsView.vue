<script setup lang="ts">
// The incidents inbox: the secrets that were detected on this workstation (src-tauri/src/inbox.rs), newest first, with
// the person's decision on each open one. The records never hold the secret; the original lines of an open one come apart
// from them and live in IncidentEvidence.vue alone. Like the audit view it has a tab of its own (workspace.ts); its X, or Escape, closes it.
//
// An incident is read as a sentence (incident-text.ts): what was found and where, then the
// lines it stood in with the value marked (IncidentEvidence.vue), then who saw it. Right under that stand
// the two decisions, each with what follows from it; neither is stressed, because the window does not know the answer. The
// rule, the tool and the rest of the record are behind Details (job-7qhx.22).
//
// A decision asks nothing first, because it can be taken back. The incident leaves the open list, and in its place stays
// a notice with the next step and Undo, until the next decision or until the view closes. Under "All" the row stays and
// carries both itself.
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { dateTime } from '../datetime'
import { asApiError, type Incident } from '../api'
import { app } from '../state'
import { loadPlaces } from '../audit'
import { closeInbox, decide, inbox, reloadInbox, undoDecision, type InboxFilter } from '../inbox'
import { agentOf, inIssuesView, isUnchecked, moreWords, needsAttention, reachWords, wasBlockedPrompt, whatWords } from '../incident-text'
import { focusActiveTerminal } from '../workspace'
import { closeView, showView } from '../panels'
import { services } from '../services'
import { errorText } from '../text'
import { useViewFlow } from '../view-flow'
import IncidentEvidence from './IncidentEvidence.vue'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import { chosen } from '../workspace-scope'
import WorkspaceFilter from './WorkspaceFilter.vue'

const { t, te } = useI18n()
const heading = ref<HTMLElement | null>(null)

// A conversation's id is a long generated word: its start is enough to tell it apart. A user's label (the account's
// name, an e-mail address) is read whole, so it is never cut (job-22h).
const short = (id: string | null) => (id ?? '').slice(0, 8)
/** A user as the incidents name them: records keep the user's id. The signed-in user is shown by the account's name
 *  (or its short id); another user's long generated id by its start, a short label (a test fixture's name) whole. */
function person(id: string | null): string {
  const v = id ?? ''
  const a = app.state?.account
  if (v && a && a.id && v.startsWith(a.id)) return a.name || a.id
  return v.length > 16 ? short(v) : v
}
const word = (group: string, v: unknown) => (typeof v === 'string' && te(`audit.${group}.${v}`) ? t(`audit.${group}.${v}`) : String(v ?? ''))

const when = (ts: string) => dateTime(ts)

function who(i: Incident): string {
  if (i.route === 'user_prompt') return t('incidents.who.user', { id: person(i.who.user) })
  return agentOf(t, te, i) ?? (i.who.user ? t('incidents.who.user', { id: person(i.who.user) }) : t('incidents.who.application'))
}

/** Where it happened: the tool, hook or stream, the route, and the session, host and system when known. */
function where(i: Incident): string {
  const o = i.location.origin
  const parts: string[] = []
  if (inIssuesView(i)) parts.push(t('incidents.where.issues'))
  else if (o.kind === 'tool_call') parts.push(t('incidents.where.tool', { tool: o.tool }))
  else if (o.kind === 'hook') parts.push(t('incidents.where.hook', { event: o.event, cli: o.cli }))
  else parts.push(t('incidents.where.stream', { stream: o.stream }))
  parts.push(t('incidents.where.route', { route: word('route', i.route) }))
  if (i.where.session) parts.push(t('incidents.where.session', { session: i.where.session }))
  if (i.where.host) parts.push(t('incidents.where.host', { host: i.where.host }))
  // While a host belongs to no system, the record repeats the host there.
  if (i.where.system && i.where.system !== i.where.host) parts.push(t('incidents.where.system', { system: i.where.system }))
  if (i.location.line) parts.push(t('incidents.position', { line: i.location.line }))
  return parts.join(' · ')
}

const FILTERS: InboxFilter[] = ['open', 'all']

/** What the format of the secret alone says, when it says anything. It describes what was found, not what was decided, so
 *  it stands with the sentence and not with the state. Most incidents have nothing to say here and show nothing. */
const formatHint = (i: Incident) => (i.format === 'valid' || i.format === 'invalid' || i.format === 'expired' ? i.format : null)

const reached = (i: Incident) => t('incidents.reached', { model: word('reach', i.reached.model), host: word('reach', i.reached.host), disk: word('reach', i.reached.disk) })

function state(i: Incident): string {
  const s = i.state
  if (s.state === 'open') return t('incidents.state.open')
  return t(`incidents.${isUnchecked(i) ? 'uncheckedState' : 'state'}.${s.state}`, { by: person(s.by), at: when(s.at) })
}

const what = (i: Incident) => whatWords(t, te, i)

// ---- the details

const unfolded = ref<Record<string, boolean>>({})

/** The audit around the moment the secret was found, of the same session or conversation. */
const AROUND_MS = 5 * 60_000
function showInAudit(i: Incident): void {
  const at = new Date(i.detected_at).getTime()
  const field = (ms: number) => {
    const d = new Date(ms)
    return new Date(ms - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
  }
  const of = i.where.session ? { session: i.where.session } : i.who.conversation ? { conversation: i.who.conversation } : {}
  showView('audit', { ...of, from: field(at - AROUND_MS), to: field(at + AROUND_MS) })
}

// ---- the decisions

type Decision = 'confirm' | 'dismiss'
/** The words of a decision: an output that was not checked is not "a real secret", so its two answers read differently. */
const choice = (i: Incident, d: Decision, part: 'name' | 'then') =>
  d === 'dismiss' && part === 'then' && wasBlockedPrompt(i) ? t('incidents.choice.dismiss.thenPrompt') : t(`incidents.${isUnchecked(i) ? 'uncheckedChoice' : 'choice'}.${d}.${part}`)

/** The incident decided last in this view and the one that followed it in the list: there its notice stands. */
const decided = ref<{ incident: Incident; before: string | null } | null>(null)
const busy = new Set<string>()

type Item = { key: string; incident: Incident; notice: boolean }
const items = computed<Item[]>(() => {
  const out: Item[] = inbox.list.map((incident) => ({ key: incident.id, incident, notice: false }))
  const d = decided.value
  if (d && inbox.filter === 'open' && inbox.last?.id === d.incident.id && !inbox.list.some((i) => i.id === d.incident.id)) {
    const at = d.before ? out.findIndex((x) => x.incident.id === d.before) : -1
    out.splice(at < 0 ? out.length : at, 0, { key: `decided:${d.incident.id}`, incident: d.incident, notice: true })
  }
  return out
})

/** The pressed button goes away with the press: the keyboard goes on from what came in its place. */
async function focusItem(id: string, selector: string): Promise<void> {
  await nextTick()
  listEl.value?.querySelector<HTMLElement>(`[data-item="${CSS.escape(id)}"] ${selector}`)?.focus()
}

async function onDecide(i: Incident, d: Decision): Promise<void> {
  if (busy.has(i.id)) return
  busy.add(i.id)
  try {
    const at = inbox.list.findIndex((x) => x.id === i.id)
    const before = inbox.list[at + 1]?.id ?? null
    await decide(i.id, d)
    // Refused: the list says why, above it.
    if (inbox.last?.id !== i.id) return
    decided.value = { incident: i, before }
    await focusItem(i.id, '[data-focus]')
  } finally {
    busy.delete(i.id)
  }
}

async function onUndo(i: Incident, at: string | undefined): Promise<void> {
  if (!at || busy.has(i.id)) return
  busy.add(i.id)
  try {
    if (await undoDecision(i.id, at)) await focusItem(i.id, '[data-focus]')
  } finally {
    busy.delete(i.id)
  }
}
const decidedAt = (i: Incident) => (i.state.state === 'open' ? undefined : i.state.at)

function close(): void {
  // A tab like any other: the keyboard goes to the tab shown next (workspace.ts `focusActiveTerminal`).
  closeView('incidents')
  requestAnimationFrame(() => requestAnimationFrame(() => focusActiveTerminal()))
}

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || e.defaultPrevented) return
  if ((e.target as HTMLElement).closest('dialog, [popover]')) return
  e.preventDefault()
  close()
}

// While the view is open it follows the window's `incidents` event, so a new incident appears without reopening.
watch(
  // Separate sources: a getter that returned a new array would fire again on every reload (it sets the counts).
  [() => inbox.open, () => inbox.filter, () => chosen.incidents.value?.id, () => services.incidents.revision],
  ([open]) => {
    if (open) void reloadInbox()
  },
  { immediate: true },
)
watch(
  () => inbox.open,
  (open) => {
    if (!open) {
      decided.value = null
      return
    }
    void loadPlaces()
    // Not while the keyboard chooses tabs in the strip: the view is shown, the keyboard stays there.
    if (!document.activeElement?.closest('[role=tablist]')) void nextTick(() => requestAnimationFrame(() => heading.value?.focus()))
  },
)
const viewEl = ref<HTMLElement | null>(null)
const listEl = ref<HTMLElement | null>(null)
const { whole } = useViewFlow(viewEl, listEl)
onBeforeUnmount(() => closeInbox())
</script>

<template>
  <section
    v-show="inbox.open"
    id="incidents-view"
    ref="viewEl"
    class="main-view"
    :data-flow="whole ? 'whole' : 'list'"
    data-testid="incidents-view"
    aria-labelledby="incidents-title"
    @keydown="onKey"
  >
    <header class="view-head">
      <h2 id="incidents-title" ref="heading" tabindex="-1"><Icon name="key" />{{ t('incidents.title') }}</h2>
    </header>
    <p class="muted view-intro">{{ t('incidents.intro') }}</p>
    <!-- Two exclusive choices: buttons in a group, the chosen one pressed. Each is an explicit action; nothing is
         applied by merely moving through a list of options. -->
    <div class="filter-bar">
      <div class="segmented" role="group" :aria-label="t('incidents.filter.label')" data-testid="incidents-filter" :data-value="inbox.filter">
        <span class="muted" aria-hidden="true">{{ t('incidents.filter.label') }}</span>
        <span class="segmented-buttons">
          <button
            v-for="f in FILTERS"
            :key="f"
            type="button"
            class="btn btn-sm"
            :aria-pressed="inbox.filter === f"
            :data-testid="`incidents-filter-${f}`"
            @click="inbox.filter = f"
          ><Icon name="check" />{{ t(`incidents.filter.${f}`) }}</button>
        </span>
      </div>
      <WorkspaceFilter view="incidents" inline :outside="inbox.outside ? t('workspaces.filter.incidents', { n: inbox.outside }) : undefined" />
      <span class="muted" role="status" data-testid="incidents-count-shown" :data-count="inbox.list.length">{{ t('incidents.count', { n: inbox.list.length }) }}</span>
    </div>
    <p v-if="inbox.problem" class="message" data-tone="danger" role="alert" data-testid="incidents-problem">
      <Icon name="alert" /><span>{{ errorText(t, te, asApiError(inbox.problem)) }}</span>
    </p>
    <div ref="listEl" class="table-region incident-region" tabindex="0" role="region" :aria-label="t('incidents.tableLabel')" data-testid="incidents-scroll">
      <ul v-if="items.length" class="incident-list" role="list" data-testid="incidents-table">
        <template v-for="{ key, incident: i, notice } in items" :key="key">
          <li v-if="notice" class="incident-notice" :data-item="i.id" data-testid="incident-decided" :data-decision="inbox.last?.decision">
            <Icon name="check" />
            <div data-focus tabindex="-1">
              <p>{{ t(`incidents.${isUnchecked(i) ? 'uncheckedDecided' : 'decided'}.${inbox.last?.decision}`, { what: what(i) }) }}</p>
              <p v-if="inbox.last?.decision === 'confirm'" data-testid="incident-next">{{ t('incidents.next') }}</p>
            </div>
            <button type="button" class="btn btn-sm" data-testid="incident-undo" @click="onUndo(i, inbox.last?.at)">{{ t('incidents.undo') }}</button>
          </li>
          <li v-else class="incident-row" :data-item="i.id" data-testid="incident-row" :data-id="i.id" :data-state="i.state.state" :data-rule="i.rule" :data-attention="needsAttention(i)">
            <div class="incident-main">
              <h3 :id="`incident-${i.id}`" data-focus tabindex="-1" data-testid="incident-what">
                <template v-if="needsAttention(i)"><Icon name="alert" /><span class="visually-hidden">{{ `${t('incidents.attention')} ` }}</span></template>{{ what(i) }}
              </h3>
              <p v-if="moreWords(t, i)" data-testid="incident-more-secrets" :data-count="i.more_secrets">{{ moreWords(t, i) }}</p>
              <IncidentEvidence :incident="i" :shown="inbox.open" />
              <p data-testid="incident-saw">{{ reachWords(t, te, i) }}</p>
              <p v-if="i.sent_with_consent" data-testid="incident-consent">{{ t('incidents.consent', { by: person(i.sent_with_consent.by), at: when(i.sent_with_consent.at) }) }}</p>
              <p class="incident-when">
                <time :datetime="i.detected_at" data-testid="incident-time">{{ when(i.detected_at) }}</time><template v-if="i.occurrences > 1 && !moreWords(t, i)">{{ ` · ${t('incidents.times', { n: i.occurrences })}` }}</template>
              </p>
              <p v-if="formatHint(i)" class="format-hint" data-testid="incident-format" :data-format="i.format">
                <Icon name="info" />
                <span>{{ t(`incidents.format.${formatHint(i)}`) }} <span class="format-note">{{ t(`incidents.formatNote.${formatHint(i)}`) }}</span></span>
              </p>
              <div v-if="i.state.state === 'open'" class="incident-decide" role="group" :aria-label="t('incidents.decide')">
                <div v-for="d in ['confirm', 'dismiss'] as const" :key="d" class="incident-choice">
                  <button type="button" class="btn" :aria-describedby="`incident-${i.id} incident-${i.id}-${d}`" :data-testid="`incident-${d}`" @click="onDecide(i, d)">{{ choice(i, d, 'name') }}</button>
                  <p :id="`incident-${i.id}-${d}`">{{ choice(i, d, 'then') }}</p>
                </div>
              </div>
              <div v-else class="incident-decide">
                <p class="incident-state" data-testid="incident-state"><Icon name="check" /><span>{{ state(i) }}</span></p>
                <p v-if="inbox.last?.id === i.id && i.state.state === 'confirmed'" data-testid="incident-next">{{ t('incidents.next') }}</p>
                <button type="button" class="btn btn-sm" :aria-describedby="`incident-${i.id}`" data-testid="incident-undo" @click="onUndo(i, decidedAt(i))">{{ t('incidents.undo') }}</button>
              </div>
              <div class="actions incident-more">
                <button type="button" class="btn btn-sm btn-quiet" :aria-expanded="Boolean(unfolded[i.id])" :aria-controls="`incident-${i.id}-details`" :aria-describedby="`incident-${i.id}`" data-testid="incident-details-toggle" @click="unfolded[i.id] = !unfolded[i.id]">
                  <Icon :name="unfolded[i.id] ? 'chevronDown' : 'chevronRight'" />{{ t('incidents.details') }}
                </button>
                <button type="button" class="btn btn-sm btn-quiet" :aria-describedby="`incident-${i.id}`" data-testid="incident-audit" @click="showInAudit(i)"><Icon name="list" />{{ t('incidents.showInAudit') }}</button>
              </div>
              <dl v-show="unfolded[i.id]" :id="`incident-${i.id}-details`" class="incident-details" data-testid="incident-details">
                <dt>{{ t('incidents.col.rule') }}</dt><dd><code data-testid="incident-rule">{{ i.rule }}</code></dd>
                <dt>{{ t('incidents.col.where') }}</dt><dd data-testid="incident-where">{{ where(i) }}</dd>
                <dt>{{ t('incidents.col.who') }}</dt><dd data-testid="incident-who">{{ who(i) }}</dd>
                <dt>{{ t('incidents.col.reached') }}</dt><dd data-testid="incident-reached">{{ reached(i) }}</dd>
                <dt>{{ t('incidents.col.times') }}</dt><dd data-testid="incident-times">{{ i.occurrences }}</dd>
                <template v-if="i.who.conversation"><dt>{{ t('incidents.col.conversation') }}</dt><dd><code>{{ i.who.conversation }}</code></dd></template>
                <dt>{{ t('incidents.col.id') }}</dt><dd><code>{{ i.id }}</code></dd>
              </dl>
            </div>
          </li>
        </template>
      </ul>
      <LoadingState v-if="inbox.loading && !inbox.list.length" :label="t('common.loading')" :text="t('common.loading')" />
      <EmptyState v-else-if="!inbox.list.length && !inbox.loading" icon="shieldCheck" testid="incidents-none">{{ t(`incidents.none.${inbox.filter}`) }}</EmptyState>
    </div>
  </section>
</template>
