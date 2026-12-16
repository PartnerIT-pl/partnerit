<script setup lang="ts">
// The incidents inbox: the secrets that were detected on this workstation (src-tauri/src/inbox.rs), newest first, with
// the person's decision on each open one. The data never holds the secret, so the page shows what the record holds:
// when, who, where, the rule, what the secret reached, how often, and the state with who decided and when. Like the
// audit view it covers the terminals at full width; Escape or Close goes back.
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { stamp } from '../datetime'
import { asApiError, type Incident } from '../api'
import { app } from '../state'
import { closeInbox, decide, inbox, reloadInbox, type InboxFilter } from '../inbox'
import { withKeys } from '../keyboard'
import { showView } from '../panels'
import { services } from '../services'
import { errorText } from '../text'
import { useViewFlow } from '../view-flow'
import { focusActiveTerminal } from '../workspace'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'

const { t, te } = useI18n()
const heading = ref<HTMLElement | null>(null)
let opener: HTMLElement | null = null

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

const when = (ts: string) => stamp(ts)

function who(i: Incident): string {
  if (i.route === 'user_prompt') return t('incidents.who.user', { id: person(i.who.user) })
  if (i.who.conversation) {
    const id = short(i.who.conversation)
    return i.cli ? t('incidents.who.agent', { cli: te(`agent.cli.${i.cli}`) ? t(`agent.cli.${i.cli}`) : i.cli, id }) : t('incidents.who.agentUnknown', { id })
  }
  return i.who.user ? t('incidents.who.user', { id: person(i.who.user) }) : t('incidents.who.application')
}

/** Where it happened: the tool, hook or stream, the route, and the session, host and system when known. */
function where(i: Incident): string {
  const o = i.location.origin
  const parts: string[] = []
  if (o.kind === 'tool_call') parts.push(t('incidents.where.tool', { tool: o.tool }))
  else if (o.kind === 'hook') parts.push(t('incidents.where.hook', { event: o.event, cli: o.cli }))
  else parts.push(t('incidents.where.stream', { stream: o.stream }))
  parts.push(t('incidents.where.route', { route: word('route', i.route) }))
  if (i.where.session) parts.push(t('incidents.where.session', { session: i.where.session }))
  if (i.where.host) parts.push(t('incidents.where.host', { host: i.where.host }))
  if (i.where.system) parts.push(t('incidents.where.system', { system: i.where.system }))
  if (i.location.line) parts.push(t('incidents.position', { line: i.location.line }))
  return parts.join(' · ')
}

const FILTERS: InboxFilter[] = ['open', 'all']

/** An incident that is not a detection has a readable name: an output that was too large to check (the rule's id stays
 *  next to it as the technical name). */
function ruleName(i: Incident): string | null {
  if (i.rule === 'hook.unchecked.too-large') return t('incidents.ruleName.unchecked_too_large')
  return i.secret_type === 'unchecked' ? t('incidents.ruleName.unchecked') : null
}

/** A rule's name in the pieces a narrow cell may break it between: after a dot or an underscore, not inside a word.
 *  Each piece is set unbreakable, so a hyphen inside it (`too-large`) is no break either (job-on9). */
const ruleParts = (rule: string) => rule.match(/[^._]+[._]*|[._]+/g) ?? [rule]

/** What the format of the secret alone says, when it says anything. It describes what was found, not what was decided, so
 *  it stands with the rule and not with the state. Most incidents have nothing to say here and show nothing. */
const formatHint = (i: Incident) => (i.format === 'valid' || i.format === 'invalid' || i.format === 'expired' ? i.format : null)

const reached = (i: Incident) => t('incidents.reached', { model: word('reach', i.reached.model), host: word('reach', i.reached.host), disk: word('reach', i.reached.disk) })

function state(i: Incident): string {
  const s = i.state
  if (s.state === 'open') return t('incidents.state.open')
  return t(`incidents.state.${s.state}`, { by: person(s.by), at: when(s.at) })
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
  if ((e.target as HTMLElement).closest('dialog, [popover]')) return
  e.preventDefault()
  close()
}

// While the view is open it follows the window's `incidents` event, so a new incident appears without reopening.
watch(
  // Separate sources: a getter that returned a new array would fire again on every reload (it sets the counts).
  [() => inbox.open, () => inbox.filter, () => services.incidents.revision],
  ([open]) => {
    if (open) void reloadInbox()
  },
  { immediate: true },
)
watch(
  () => inbox.open,
  (open) => {
    if (!open) return
    opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null
    void nextTick(() => requestAnimationFrame(() => heading.value?.focus()))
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
      <div class="actions">
        <button v-tip="withKeys(t('incidents.close'), 'incidents')" type="button" class="btn btn-sm btn-quiet" data-testid="incidents-close" @click="close()">
          <Icon name="x" />{{ t('incidents.close') }}
        </button>
      </div>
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
      <span class="muted" role="status" data-testid="incidents-count-shown" :data-count="inbox.list.length">{{ t('incidents.count', { n: inbox.list.length }) }}</span>
    </div>
    <p v-if="inbox.problem" class="message" data-tone="danger" role="alert" data-testid="incidents-problem">
      <Icon name="alert" /><span>{{ errorText(t, te, asApiError(inbox.problem)) }}</span>
    </p>
    <div ref="listEl" class="table-region table-region-roomy" tabindex="0" role="region" :aria-label="t('incidents.tableLabel')" data-testid="incidents-scroll">
      <table class="data-table" data-testid="incidents-table">
        <caption class="visually-hidden">{{ t('incidents.title') }}</caption>
        <thead>
          <tr>
            <th scope="col">{{ t('incidents.col.time') }}</th>
            <th scope="col">{{ t('incidents.col.who') }}</th>
            <th scope="col">{{ t('incidents.col.where') }}</th>
            <th scope="col">{{ t('incidents.col.rule') }}</th>
            <th scope="col">{{ t('incidents.col.reached') }}</th>
            <th scope="col">{{ t('incidents.col.times') }}</th>
            <th scope="col">{{ t('incidents.col.state') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="i in inbox.list"
            :key="i.id"
            class="incident-row"
            :data-flag="i.state.state === 'open' ? 'danger' : undefined"
            data-testid="incident-row"
            :data-id="i.id"
            :data-state="i.state.state"
            :data-rule="i.rule"
          >
            <td :data-label="t('incidents.col.time')" class="cell-fixed" data-testid="incident-time" :title="i.detected_at">{{ when(i.detected_at) }}</td>
            <td :data-label="t('incidents.col.who')" data-testid="incident-who">{{ who(i) }}</td>
            <td :data-label="t('incidents.col.where')" data-testid="incident-where">{{ where(i) }}</td>
            <td :data-label="t('incidents.col.rule')">
              <span class="rule-cell">
                <span v-if="ruleName(i)" data-testid="incident-rule-name">{{ ruleName(i) }}</span>
                <code data-testid="incident-rule"><template v-for="(part, n) in ruleParts(i.rule)" :key="n"><wbr v-if="n" /><span class="rule-part">{{ part }}</span></template></code>
                <span v-if="formatHint(i)" class="format-hint" data-testid="incident-format" :data-format="i.format">
                  <Icon name="info" />
                  <span>{{ t(`incidents.format.${formatHint(i)}`) }} <span class="format-note">{{ t(`incidents.formatNote.${formatHint(i)}`) }}</span></span>
                </span>
              </span>
            </td>
            <td :data-label="t('incidents.col.reached')" data-testid="incident-reached">{{ reached(i) }}</td>
            <td :data-label="t('incidents.col.times')" class="cell-number" data-testid="incident-times">{{ i.occurrences }}</td>
            <!-- The cell's text is the state followed by the button labels, with nothing between (the self-test reads it). -->
            <td :data-label="t('incidents.col.state')" data-testid="incident-state">
              <span class="incident-state" :data-tone="i.state.state === 'open' ? 'danger' : 'neutral'"><Icon :name="i.state.state === 'open' ? 'alert' : 'check'" />{{ state(i) }}</span>
              <span v-if="i.state.state === 'open'" class="actions incident-actions">
                <button v-tip="t('incidents.confirmHint')" type="button" class="btn btn-sm" data-testid="incident-confirm" @click="decide(i.id, 'confirm')">{{ t('incidents.confirm') }}</button>
                <button v-tip="t('incidents.dismissHint')" type="button" class="btn btn-sm" data-testid="incident-dismiss" @click="decide(i.id, 'dismiss')">{{ t('incidents.dismiss') }}</button>
              </span>
            </td>
          </tr>
        </tbody>
      </table>
      <LoadingState v-if="inbox.loading && !inbox.list.length" :label="t('common.loading')" :text="t('common.loading')" />
      <EmptyState v-else-if="!inbox.list.length && !inbox.loading" icon="shieldCheck" testid="incidents-none">{{ t(`incidents.none.${inbox.filter}`) }}</EmptyState>
    </div>
  </section>
</template>
