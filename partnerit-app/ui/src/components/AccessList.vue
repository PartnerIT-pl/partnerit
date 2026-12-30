<script setup lang="ts">
// The ways into a host, in its detail of the Systems view (design `direct-connect.md` 3.6 and 15): one row per access
// entry of the knowledge base (SSH, RDP, VNC, web panels on any port), in the order the core sends them (by protocol,
// current before outdated). A row says where the entry leads (the label or product, the address and port or the URL,
// the account name), where it comes from and when (yours, the host's configuration, a connection, an agent's
// suggestion), and its marks in words with an icon, never by colour alone: to be confirmed, a value that differs in
// another source, no longer in the configuration, and the last check from a core. Its own button is Connect (the
// connection dialog, ConnectDialog.vue), and Confirm while an entry waits for it; Check, Edit and Retire, which are
// rarer, are in the row's menu (ui/RowMenu.vue, job-7qhx.23). A retired entry, shown on request, has Delete instead of Connect: it
// is what the person shows the retired ones for, it is not next to a button pressed often, and it asks first (access-delete.ts).
// In the heading: Add a way in, and a menu with Check the default ports (22, 3389, 5900; the core also does it once by
// itself when a host is first shown, owner's decision 9), Ask an agent to find them, and the retired entries. What the
// probe finds waits as a suggestion ("answers on the default port: add it?") until the person adds it or puts it aside.
// It is a plain list between two rules (content-first-noise-reduction): no cards.
// With more than one core linked, a select under the list chooses the core Check and the probe run through
// (job-w646.18; forms/forms: a select for one choice among a list that varies). The default is the core that lists the
// host; a check through another core is shown with its entry, marked "Not stored", and is gone with the next reading.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  accessApi,
  addSuggestion,
  checkCores,
  checkEntry,
  dropSuggestion,
  isChecking,
  isUnstored,
  loadWays,
  missingProbed,
  openAskAgent,
  openConnect,
  openEntryDialog,
  probeDefaults,
  targetText,
  waysOf,
  hostPart,
  type AccessEntry,
  type ProbeOutcome,
  type ProbeSuggestion,
} from '../access'
import { confirmKey, toConfirm } from '../access-confirm'
import { wayDeletion } from '../access-delete'
import { checkText, coreOfInstance, coreWords, day, entrySource, kindWord, protocolName, valueText } from '../access-text'
import { asApiError, shownCore } from '../api'
import { activeCore, coreLabel } from '../cores'
import { kbErrorText } from '../kb-text'
import type { HostRow } from '../kb-api'
import { announce } from '../notify'
import { hostName } from '../registry'
import { entryTunnel } from '../web-ways'
import AccessDeleteAsk from './AccessDeleteAsk.vue'
import ConfirmValues from './ConfirmValues.vue'
import ApproveButton from './ui/ApproveButton.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ host: HostRow }>()
const { t, te } = useI18n()
const core = shownCore()
const ways = computed(() => waysOf(props.host.host_id, core))
const entries = computed(() => ways.value.data?.entries ?? [])
const fallback = computed(() => hostPart(props.host.address))
const { asking, failed, ask: askDelete, remove: removeEntry } = wayDeletion(() => props.host.host_id, core, () => loadWays(props.host.host_id, core))
/** The retired ones are asked for and there is none (any more). */
const noRetired = computed(() => ways.value.includeRetired && Boolean(ways.value.data) && !entries.value.some((e) => e.retired))
const status = ref<{ tone: 'info' | 'danger'; text: string } | null>(null)
const busy = ref<string | null>(null)
/** The cores a check can run through; the default is the one whose registry lists the host. */
const viaChoices = computed(() => checkCores(core).map((row) => ({ id: row.id, label: coreLabel(t, row) })))
const chosenVia = ref<string | null>(core)
/** The chosen core while it is still linked, else the default again. */
const via = computed({ get: () => (viaChoices.value.some((c) => c.id === chosenVia.value) ? chosenVia.value : core), set: (v) => (chosenVia.value = v) })
const viaOther = computed(() => Boolean(via.value && via.value !== core))
/** The core the checks and the probe run from, by its name. */
const fromCore = computed(() => viaChoices.value.find((c) => c.id === via.value)?.label ?? coreLabel(t, activeCore()))

watch(
  () => props.host.host_id,
  () => {
    status.value = null
    askDelete(null)
    void loadWays(props.host.host_id, core)
  },
  { immediate: true },
)

const ICON: Record<string, IconName> = { ssh: 'terminal', rdp: 'monitor', vnc: 'monitor', web: 'globe', telnet: 'terminal', serial: 'terminal' }
const key = (e: AccessEntry) => `${e.protocol}:${e.id}`
const suggestionKey = (s: ProbeSuggestion) => `${s.protocol}:${s.id}`
const wayText = (e: AccessEntry) => `${protocolName(t, e.protocol)} ${targetText(e, fallback.value)}`
const rowId = (e: AccessEntry) => `access-${e.protocol}-${e.id}`
/** The core that a check of the entry runs through: a serial port is seen only by the core whose computer has it. Undefined while
 *  this window is not linked to that one. */
const checksVia = (e: AccessEntry) => (e.protocol !== 'serial' ? via.value : !e.core ? core : viaChoices.value.find((c) => c.id === coreOfInstance(e.core!)?.id)?.id)
/** The entry's own name: the person's label, else the product, else nothing (the protocol and target say it). */
const nameOf = (e: AccessEntry) => e.label ?? e.product ?? null

const section = ref<HTMLElement | null>(null)
/**
 * What was pressed may be gone with its row or its mark, and the focus with it: the keyboard goes on from the same row, else
 * from the next one, else from the one before, else from Add a way in. `order`: the rows before the change. Focus that the
 * person moved meanwhile stays where it is.
 */
async function keepKeyboard(rows: string, order: string[], from: string, control: string): Promise<void> {
  await nextTick()
  if (document.activeElement && document.activeElement !== document.body) return
  const at = order.indexOf(from)
  const left = new Map([...(section.value?.querySelectorAll<HTMLElement>(rows) ?? [])].map((el) => [el.dataset.key, el]))
  const row = [...order.slice(at), ...order.slice(0, at).reverse()].map((k) => left.get(k)).find(Boolean)
  const next = row?.querySelector<HTMLElement>(control) ?? row?.querySelector<HTMLElement>('button') ?? section.value?.querySelector<HTMLElement>('[data-testid=access-add]')
  next?.focus()
}
const onEntry = async (e: AccessEntry, done: () => Promise<void>) => {
  const order = entries.value.map(key)
  await done()
  await keepKeyboard('[data-testid=access-entry]', order, key(e), '[data-testid=access-connect]')
}
const onSuggestion = async (s: ProbeSuggestion, done: () => void | Promise<void>) => {
  const order = ways.value.suggestions.map(suggestionKey)
  await done()
  await keepKeyboard('[data-testid=access-suggestion]', order, suggestionKey(s), '[data-testid=access-suggestion-add]')
}

async function act(id: string, fn: () => Promise<string | null>): Promise<void> {
  if (busy.value) return
  busy.value = id
  status.value = null
  try {
    const done = await fn()
    if (done) {
      status.value = { tone: 'info', text: done }
      announce(done)
    }
  } catch (e) {
    status.value = { tone: 'danger', text: kbErrorText(t, te, asApiError(e)) }
  } finally {
    busy.value = null
  }
}

const check = (e: AccessEntry) =>
  act(`check:${key(e)}`, async () => {
    const r = await checkEntry(props.host.host_id, e, core, checksVia(e))
    if (!r.checked || !r.last_check) return t(e.protocol === 'serial' ? 'console.serial.notFromHere' : 'connect.check.notFromHere')
    return isUnstored(ways.value, e) ? `${checkText(t, r.last_check)}. ${t('connect.via.notStoredShort')}` : checkText(t, r.last_check)
  })

const confirm = (e: AccessEntry) =>
  onEntry(e, () => act(`confirm:${key(e)}`, async () => {
    await accessApi.confirm(props.host.host_id, e.protocol, e.id, toConfirm(e), core)
    await loadWays(props.host.host_id, core)
    return t('connect.list.confirmed', { target: targetText(e, fallback.value) })
  }))

const retire = (e: AccessEntry) =>
  onEntry(e, () => act(`retire:${key(e)}`, async () => {
    await accessApi.retire(props.host.host_id, e.protocol, e.id, core)
    await loadWays(props.host.host_id, core)
    return t('connect.list.retired', { target: targetText(e, fallback.value) })
  }))

const remove = (e: AccessEntry) =>
  onEntry(e, () => act(`delete:${key(e)}`, async () => ((await removeEntry(e)) ? t('connect.delete.done', { way: wayText(e) }) : null)))
async function keep(e: AccessEntry): Promise<void> {
  askDelete(null)
  await nextTick()
  document.getElementById(rowId(e))?.querySelector<HTMLElement>('[data-testid=access-delete]')?.focus()
}

const add = (s: ProbeSuggestion) =>
  onSuggestion(s, () => act(`add:${suggestionKey(s)}`, async () => {
    await addSuggestion(props.host.host_id, s, core)
    return t('connect.suggest.added', { protocol: protocolName(t, s.protocol), target: `${s.address}:${s.port}` })
  }))
const drop = (s: ProbeSuggestion) => onSuggestion(s, () => dropSuggestion(props.host.host_id, s, core))

/** Why the probe found nothing to add, in the core's words (`Probed.outcome`, job-w646.19): the host answered, but only
 *  with what is listed; its name does not resolve from the core; it has no address; or nothing answered. */
function nothingText(outcome: ProbeOutcome | null): string {
  if (outcome === 'known_only') return t('connect.suggest.knownOnly', { core: fromCore.value })
  if (outcome === 'unresolved') return t('connect.suggest.unresolved', { core: fromCore.value })
  if (outcome === 'no_address') return t('connect.suggest.noAddress')
  return t('connect.suggest.nothingFrom', { core: fromCore.value })
}

async function probe(): Promise<void> {
  if (ways.value.probing) return
  const missing = missingProbed(ways.value)
  const r = await probeDefaults(props.host.host_id, missing.length ? missing : null, false, core, via.value)
  if (r) announce(r.suggestions.length ? t('connect.suggest.found', { n: r.suggestions.length }) : nothingText(r.outcome))
}

async function toggleRetired(): Promise<void> {
  ways.value.includeRetired = !ways.value.includeRetired
  askDelete(null)
  await loadWays(props.host.host_id, core)
  if (noRetired.value) announce(t('connect.list.noRetired'))
}

// ---- the menus

/** What a row does less often than Connect. What is behind a tunnel cannot be checked from outside, nor a serial port by another core. */
const actionsOf = (e: AccessEntry): RowAction[] => [
  ...(((e.protocol === 'vnc' || e.protocol === 'web') && entryTunnel(e)) || checksVia(e) === undefined ? [] : [{ label: t('connect.action.check'), icon: 'refresh' as const, testid: 'access-check-button', run: () => void check(e) }]),
  { label: t('connect.action.edit'), icon: 'sliders', testid: 'access-edit', dialog: true, run: () => openEntryDialog(props.host.host_id, null, e) },
  ...(e.retired ? [] : [{ label: t('connect.action.retire'), icon: 'power' as const, testid: 'access-retire', apart: true, run: () => void retire(e) }]),
]
const listActions = computed<RowAction[]>(() => [
  { label: t('connect.action.probe'), icon: 'refresh', testid: 'access-probe', run: () => void probe() },
  { label: t('connect.action.ask'), icon: 'agent', testid: 'access-ask', dialog: true, run: () => openAskAgent(props.host.host_id) },
  { label: t(ways.value.includeRetired ? 'connect.action.hideRetired' : 'connect.action.showRetired'), icon: 'clock', testid: 'access-retired-toggle', run: () => void toggleRetired() },
])
</script>

<template>
  <section ref="section" class="kb-part access" aria-labelledby="access-title" data-testid="access" :data-count="entries.filter((e) => !e.retired).length" :data-probe="ways.data?.probe">
    <div class="kb-part-head">
      <h4 id="access-title" class="kb-section-title">{{ t('connect.list.title') }} <span class="muted">{{ entries.filter((e) => !e.retired).length }}</span></h4>
      <span class="actions">
        <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-add" @click="openEntryDialog(host.host_id, null)"><Icon name="plus" />{{ t('connect.action.add') }}</button>
        <RowMenu :of="t('connect.list.title')" :actions="listActions" testid="access-menu" />
      </span>
    </div>
    <p v-if="ways.problem" class="message" data-tone="danger" data-testid="access-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, ways.problem) }}</span></p>
    <p v-else-if="ways.data && !entries.length" class="field-hint" data-testid="access-none">{{ t('connect.list.none') }}</p>
    <p v-else-if="noRetired" class="field-hint" data-testid="access-no-retired">{{ t('connect.list.noRetired') }}</p>
    <ul v-if="entries.length" class="kb-placement-list access-list">
      <li
        v-for="e in entries"
        :id="rowId(e)"
        :key="key(e)"
        :data-key="key(e)"
        class="access-entry"
        data-testid="access-entry"
        :data-protocol="e.protocol"
        :data-id="e.id"
        :data-source="e.winner ?? ''"
        :data-confirm="e.needs_confirmation || undefined"
        :data-conflict="e.conflict || undefined"
        :data-outdated="e.outdated ? 'gone' : undefined"
        :data-check="e.last_check?.status"
        :data-retired="e.retired || undefined"
      >
        <div class="access-main">
          <p class="access-line">
            <Icon :name="ICON[e.protocol] ?? 'server'" />
            <span class="access-protocol">{{ protocolName(t, e.protocol) }}</span>
            <span v-if="nameOf(e)" class="access-name"><PlainText :text="nameOf(e)" /></span>
            <code class="access-target" data-testid="access-target"><PlainText :text="targetText(e, fallback)" /></code>
            <span v-if="e.account" class="access-account" data-testid="access-account"><PlainText :text="t('connect.list.account', { account: e.account })" /></span>
          </p>
          <p class="access-meta">
            <span data-testid="access-source"><PlainText :text="entrySource(t, te, e)" /></span>
            <span v-if="e.protocol === 'serial' && e.core" data-testid="access-core"><PlainText :text="t('console.serial.onCore', { core: coreWords(t, e.core) })" /></span>
            <span v-if="e.via"><PlainText :text="t('connect.list.via', { via: e.via })" /></span>
            <span v-if="e.domain">{{ t('connect.list.domain', { domain: e.domain }) }}</span>
          </p>
          <p v-if="e.needs_confirmation || e.conflict || e.outdated || e.retired || e.last_check?.status === 'no_answer'" class="access-marks">
            <StatusBadge v-if="e.retired" icon="power" data-testid="access-mark-retired">{{ t('connect.mark.retired') }}</StatusBadge>
            <StatusBadge v-if="e.needs_confirmation" tone="warning" icon="question" data-testid="access-mark-confirm">{{ t('connect.mark.confirm') }}</StatusBadge>
            <StatusBadge v-if="e.conflict" tone="warning" icon="alert" data-testid="access-mark-conflict">{{ t('connect.mark.conflict') }}</StatusBadge>
            <StatusBadge v-if="e.outdated" icon="clock" data-testid="access-mark-outdated">{{ t('connect.mark.gone', { date: day(e.outdated.since) }) }}</StatusBadge>
            <StatusBadge v-if="e.last_check?.status === 'no_answer'" tone="warning" icon="ban" data-testid="access-mark-silent">{{ t('connect.mark.silent') }}</StatusBadge>
          </p>
          <ul v-if="e.differs.length" class="access-differs" data-testid="access-differs">
            <li v-for="(d, i) in e.differs" :key="i">{{ t('connect.list.differs', { field: t(`connect.field.${d.field}`), value: valueText(d.value), source: kindWord(t, d.kind), date: day(d.date) }) }}</li>
          </ul>
          <!-- What Confirm takes, each value: also one the lines above do not show (a port, a route, a name). -->
          <div v-if="e.needs_confirmation && !e.retired && toConfirm(e).length" :id="`${rowId(e)}-values`" class="access-values" data-testid="access-values">
            <p>{{ t('connect.list.confirmLead') }}</p>
            <ConfirmValues :entry="e" />
          </div>
          <p v-if="isChecking(ways, e)" class="access-check" data-testid="access-checking"><Icon name="clock" /><span>{{ t('connect.action.checking') }}</span></p>
          <p v-else-if="e.last_check" class="access-check" :data-status="e.last_check.status" data-testid="access-check">
            <Icon :name="e.last_check.status === 'answers' ? 'check' : 'alert'" /><span>{{ checkText(t, e.last_check) }}</span>
            <StatusBadge v-if="isUnstored(ways, e)" icon="clock" data-testid="access-check-unstored">{{ t('connect.via.notStored') }}</StatusBadge>
          </p>
        </div>
        <div class="actions access-actions" role="group" :aria-labelledby="`${rowId(e)}-label`">
          <span :id="`${rowId(e)}-label`" class="visually-hidden">{{ protocolName(t, e.protocol) }} <PlainText :text="targetText(e, fallback)" /></span>
          <button v-if="!e.retired" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-connect" @click="openConnect(host.host_id, key(e))">
            <Icon name="plug" />{{ t('connect.action.connect') }}
          </button>
          <ApproveButton v-if="e.needs_confirmation && !e.retired" class="btn btn-sm" :busy="busy !== null" :after="confirmKey(e)" :aria-describedby="`${rowId(e)}-values`" data-testid="access-confirm" @approve="confirm(e)">
            <Icon name="check" />{{ t('connect.action.confirm') }}
          </ApproveButton>
          <button v-if="e.retired && asking !== key(e)" type="button" class="btn btn-sm" data-testid="access-delete" @click="askDelete(key(e))"><Icon name="trash" />{{ t('connect.action.delete') }}</button>
          <RowMenu :of="wayText(e)" :actions="actionsOf(e)" testid="access-row-menu" />
        </div>
        <AccessDeleteAsk v-if="e.retired && asking === key(e)" :row="rowId(e)" :way="wayText(e)" :name="hostName(host)" :busy="busy !== null" :problem="failed" @keep="keep(e)" @remove="remove(e)" />
      </li>
    </ul>

    <!-- The probe of the default ports: running (by itself the first time), what it found, or that nothing answered. -->
    <p v-if="ways.probing" class="access-probing muted" role="status" data-testid="access-probing">
      <Icon name="clock" /><span>{{ t('connect.suggest.probing', { core: fromCore }) }}</span>
    </p>
    <p v-else-if="ways.probeProblem" class="message" data-tone="danger" data-testid="access-probe-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, ways.probeProblem) }}</span></p>
    <section v-if="ways.suggestions.length" class="access-suggestions" aria-labelledby="access-suggest-title" data-testid="access-suggestions">
      <h5 id="access-suggest-title" class="access-suggest-title"><Icon name="bulb" />{{ t('connect.suggest.title') }}</h5>
      <ul class="kb-placement-list">
        <li v-for="s in ways.suggestions" :key="suggestionKey(s)" :data-key="suggestionKey(s)" class="kb-placement access-suggestion" data-testid="access-suggestion" :data-protocol="s.protocol">
          <span class="kb-placement-name">
            <Icon :name="ICON[s.protocol] ?? 'server'" />
            <span>{{ t('connect.suggest.line', { protocol: protocolName(t, s.protocol), target: `${s.address}:${s.port}`, detail: s.detail }) }}</span>
          </span>
          <span class="actions">
            <button type="button" class="btn btn-sm" :aria-disabled="busy !== null" data-testid="access-suggestion-add" @click="add(s)"><Icon name="plus" />{{ t('connect.suggest.add') }}</button>
            <button type="button" class="btn btn-sm btn-quiet" data-testid="access-suggestion-drop" @click="drop(s)">{{ t('connect.suggest.drop') }}</button>
          </span>
        </li>
      </ul>
      <p class="field-hint">{{ t('connect.suggest.hint', { core: fromCore }) }}</p>
    </section>
    <p v-else-if="ways.probedNothing && !ways.probing" class="field-hint" data-testid="access-probed-nothing" :data-outcome="ways.probeOutcome ?? ''">{{ nothingText(ways.probeOutcome) }}</p>

    <p v-if="status" class="message" :data-tone="status.tone" role="status" data-testid="access-status"><Icon :name="status.tone === 'danger' ? 'alert' : 'check'" /><span><PlainText :text="status.text" /></span></p>
    <div v-if="viaChoices.length > 1" class="access-via" data-testid="access-via-field">
      <label for="access-via">{{ t('connect.via.label') }}</label>
      <span class="select-wrap">
        <select id="access-via" v-model="via" name="access-via" class="input" aria-describedby="access-via-hint" data-testid="access-via">
          <option v-for="c in viaChoices" :key="c.id" :value="c.id">{{ c.id === core ? t('connect.via.listing', { core: c.label }) : c.label }}</option>
        </select>
        <Icon name="chevronDown" />
      </span>
      <p id="access-via-hint" class="field-hint" data-testid="access-via-hint" :data-other="viaOther || undefined">
        {{ viaOther ? t('connect.via.otherHint', { core: fromCore }) : t('connect.via.listingHint') }}
      </p>
    </div>
  </section>
</template>
