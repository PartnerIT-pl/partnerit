<script setup lang="ts">
// The ways into a host, in its detail of the Systems view (design `direct-connect.md` 3.6 and 15): one row per access
// entry of the knowledge base (SSH, RDP, VNC, web panels on any port), in the order the core sends them (by protocol,
// current before outdated). A row says where the entry leads (the label or product, the address and port or the URL,
// the account name), where it comes from and when (yours, the host's configuration, a connection, an agent's
// suggestion), and its marks in words with an icon, never by colour alone: to be confirmed, a value that differs in
// another source, no longer in the configuration, and the last check from a core. Its actions: Connect (the
// connection dialog, ConnectDialog.vue), Confirm for an agent's or a to-be-confirmed entry, Check, Edit, Retire.
// Under the list: Add a way in, Check the default ports (22, 3389, 5900; the core also does it once by itself when a
// host is first shown, owner's decision 9), Ask an agent to find them, and the retired entries on request. What the
// probe finds waits as a suggestion ("answers on the default port: add it?") until the person adds it or puts it aside.
// Like the host's systems above it, it is a plain list between two rules (content-first-noise-reduction): no cards.
// With more than one core linked, a select under the heading chooses the core Check and the probe run through
// (job-w646.18; forms/forms: a select for one choice among a list that varies). The default is the core that lists the
// host; a check through another core is shown with its entry, marked "Not stored", and is gone with the next reading.
import { computed, ref, watch } from 'vue'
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
  toConfirm,
  waysOf,
  hostPart,
  type AccessEntry,
  type ProbeOutcome,
  type ProbeSuggestion,
} from '../access'
import { checkText, day, entrySource, kindWord, protocolName, valueText } from '../access-text'
import { asApiError, shownCore } from '../api'
import { activeCore, coreLabel } from '../cores'
import { kbErrorText } from '../kb-text'
import type { HostRow } from '../kb-api'
import { announce } from '../notify'
import Icon, { type IconName } from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ host: HostRow }>()
const { t, te } = useI18n()
const core = shownCore()
const ways = computed(() => waysOf(props.host.host_id, core))
const entries = computed(() => ways.value.data?.entries ?? [])
const fallback = computed(() => hostPart(props.host.address))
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
    void loadWays(props.host.host_id, core)
  },
  { immediate: true },
)

const ICON: Record<string, IconName> = { ssh: 'terminal', rdp: 'monitor', vnc: 'monitor', web: 'globe' }
const key = (e: AccessEntry) => `${e.protocol}:${e.id}`
const rowId = (e: AccessEntry) => `access-${e.protocol}-${e.id}`
/** The entry's own name: the person's label, else the product, else nothing (the protocol and target say it). */
const nameOf = (e: AccessEntry) => e.label ?? e.product ?? null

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
    const r = await checkEntry(props.host.host_id, e, core, via.value)
    if (!r.checked || !r.last_check) return t('connect.check.notFromHere')
    return viaOther.value ? `${checkText(t, r.last_check)}. ${t('connect.via.notStoredShort')}` : checkText(t, r.last_check)
  })

const confirm = (e: AccessEntry) =>
  act(`confirm:${key(e)}`, async () => {
    await accessApi.confirm(props.host.host_id, e.protocol, e.id, toConfirm(e), core)
    await loadWays(props.host.host_id, core)
    return t('connect.list.confirmed', { target: targetText(e, fallback.value) })
  })

const retire = (e: AccessEntry) =>
  act(`retire:${key(e)}`, async () => {
    await accessApi.retire(props.host.host_id, e.protocol, e.id, core)
    await loadWays(props.host.host_id, core)
    return t('connect.list.retired', { target: targetText(e, fallback.value) })
  })

const add = (s: ProbeSuggestion) =>
  act(`add:${s.protocol}:${s.id}`, async () => {
    await addSuggestion(props.host.host_id, s, core)
    return t('connect.suggest.added', { protocol: protocolName(t, s.protocol), target: `${s.address}:${s.port}` })
  })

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
  await loadWays(props.host.host_id, core)
}
</script>

<template>
  <section class="kb-placements access" aria-labelledby="access-title" data-testid="access" :data-count="entries.filter((e) => !e.retired).length" :data-probe="ways.data?.probe">
    <div class="access-head">
      <h4 id="access-title" class="kb-placements-title">{{ t('connect.list.title') }} <span class="muted">{{ entries.filter((e) => !e.retired).length }}</span></h4>
    </div>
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
    <p v-if="ways.problem" class="message" data-tone="danger" data-testid="access-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, ways.problem) }}</span></p>
    <p v-else-if="ways.data && !entries.length" class="field-hint" data-testid="access-none">{{ t('connect.list.none') }}</p>
    <ul v-if="entries.length" class="kb-placement-list access-list">
      <li
        v-for="e in entries"
        :id="rowId(e)"
        :key="key(e)"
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
            <span v-if="nameOf(e)" class="access-name">{{ nameOf(e) }}</span>
            <code class="access-target" data-testid="access-target">{{ targetText(e, fallback) }}</code>
            <span v-if="e.account" class="access-account" data-testid="access-account">{{ t('connect.list.account', { account: e.account }) }}</span>
          </p>
          <p class="access-meta">
            <span data-testid="access-source">{{ entrySource(t, te, e) }}</span>
            <span v-if="e.via">{{ t('connect.list.via', { via: e.via }) }}</span>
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
          <p v-if="e.last_check" class="access-check" :data-status="e.last_check.status" data-testid="access-check">
            <Icon :name="e.last_check.status === 'answers' ? 'check' : 'alert'" /><span>{{ checkText(t, e.last_check) }}</span>
            <StatusBadge v-if="isUnstored(ways, e)" icon="clock" data-testid="access-check-unstored">{{ t('connect.via.notStored') }}</StatusBadge>
          </p>
        </div>
        <div class="actions access-actions" role="group" :aria-labelledby="`${rowId(e)}-label`">
          <span :id="`${rowId(e)}-label`" class="visually-hidden">{{ protocolName(t, e.protocol) }} {{ targetText(e, fallback) }}</span>
          <button v-if="!e.retired" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-connect" @click="openConnect(host.host_id, key(e))">
            <Icon name="plug" />{{ t('connect.action.connect') }}
          </button>
          <button v-if="e.needs_confirmation && !e.retired" type="button" class="btn btn-sm" :aria-disabled="busy !== null" data-testid="access-confirm" @click="confirm(e)">
            <Icon name="check" />{{ t('connect.action.confirm') }}
          </button>
          <button
            v-if="!(e.protocol === 'vnc' && e.via)"
            type="button"
            class="btn btn-sm"
            :aria-disabled="busy !== null || isChecking(ways, e)"
            data-testid="access-check-button"
            @click="check(e)"
          >
            <Icon :name="isChecking(ways, e) ? 'clock' : 'refresh'" />{{ isChecking(ways, e) ? t('connect.action.checking') : t('connect.action.check') }}
          </button>
          <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-edit" @click="openEntryDialog(host.host_id, null, e)"><Icon name="sliders" />{{ t('connect.action.edit') }}</button>
          <button v-if="!e.retired" type="button" class="btn btn-sm" :aria-disabled="busy !== null" data-testid="access-retire" @click="retire(e)"><Icon name="power" />{{ t('connect.action.retire') }}</button>
        </div>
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
        <li v-for="s in ways.suggestions" :key="`${s.protocol}:${s.id}`" class="kb-placement access-suggestion" data-testid="access-suggestion" :data-protocol="s.protocol">
          <span class="kb-placement-name">
            <Icon :name="ICON[s.protocol] ?? 'server'" />
            <span>{{ t('connect.suggest.line', { protocol: protocolName(t, s.protocol), target: `${s.address}:${s.port}`, detail: s.detail }) }}</span>
          </span>
          <span class="actions">
            <button type="button" class="btn btn-sm btn-primary" :aria-disabled="busy !== null" data-testid="access-suggestion-add" @click="add(s)"><Icon name="plus" />{{ t('connect.suggest.add') }}</button>
            <button type="button" class="btn btn-sm btn-quiet" data-testid="access-suggestion-drop" @click="dropSuggestion(host.host_id, s, core)">{{ t('connect.suggest.drop') }}</button>
          </span>
        </li>
      </ul>
      <p class="field-hint">{{ t('connect.suggest.hint', { core: fromCore }) }}</p>
    </section>
    <p v-else-if="ways.probedNothing && !ways.probing" class="field-hint" data-testid="access-probed-nothing" :data-outcome="ways.probeOutcome ?? ''">{{ nothingText(ways.probeOutcome) }}</p>

    <p v-if="status" class="message" :data-tone="status.tone" role="status" data-testid="access-status"><Icon :name="status.tone === 'danger' ? 'alert' : 'check'" /><span>{{ status.text }}</span></p>
    <div class="actions access-tools">
      <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-add" @click="openEntryDialog(host.host_id, null)"><Icon name="plus" />{{ t('connect.action.add') }}</button>
      <button type="button" class="btn btn-sm" :aria-disabled="ways.probing" data-testid="access-probe" @click="probe()"><Icon name="refresh" />{{ t('connect.action.probe') }}</button>
      <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-ask" @click="openAskAgent(host.host_id)"><Icon name="agent" />{{ t('connect.action.ask') }}</button>
      <button type="button" class="btn btn-sm btn-quiet" :aria-pressed="ways.includeRetired" data-testid="access-retired-toggle" @click="toggleRetired()"><Icon name="check" />{{ t('connect.action.showRetired') }}</button>
    </div>
    <p class="field-hint">{{ t('connect.list.hint') }}</p>
  </section>
</template>
