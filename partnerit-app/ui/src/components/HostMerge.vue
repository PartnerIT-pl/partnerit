<script setup lang="ts">
// "Merge with another host": two records of one machine become one, and it cannot be undone (crates/services/src/
// host_merge.rs). A form in a modal dialog (forms/forms, ui-components/dialog), in two steps: the other record, found as in
// HostPicker.vue, with the likely ones first; then what the core says the merge would do.
//
// Which record stays is said, not asked: the dialog starts with the usual way round (the core suggests it when nobody has
// connected to the record that would stay) and gives the reason; one button turns it. What speaks for two machines stands
// in the strongest box and has to be answered with a tick, unless the core has proof that it is one. The keyboard starts on
// Cancel, which stays in its place through both steps; while another way round is read the preview stays too, so
// nothing the keyboard is on disappears.
//
// The merge itself is quick; its issues can take twenty seconds more. The event `registry_hosts_merged` comes in between,
// and the line that says what is running changes with it.
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { addressWords } from '../waiting-addresses'
import { asApiError } from '../api'
import { mergeApi, mergeCount, merges, type HostMerged } from '../host-merge'
import { candidates, directionNote, doubtsOf, mustConfirm, seriousDoubts, swapped, twoNames, usualWay, workspaceStays, type HostMergeInfo, type MergePair } from '../host-merge-rules'
import { allHosts } from '../access'
import { systemRow } from '../kb'
import type { HostRow } from '../kb-api'
import { kbErrorText, shortId, when } from '../kb-text'
import { findHosts, hostAddress, hostName } from '../registry'
import { useRoving } from '../roving'
import { showRefusal, vMore } from '../scroll-ends'
import { systemWords } from '../system-place'
import { rowById, workspacePath } from '../workspace-scope'
import ApproveButton from './ui/ApproveButton.vue'
import EmptyState from './ui/EmptyState.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ host: HostRow }>()
const emit = defineEmits<{ cancel: []; merged: [done: HostMerged, absorbed: string] }>()
const { t, te } = useI18n()
const own = hostName(props.host)

// ---- the other record

const query = ref('')
const field = ref<HTMLInputElement | null>(null)
const list = ref<HTMLElement | null>(null)
const cancelButton = ref<HTMLButtonElement | null>(null)
const others = computed(() => candidates(props.host, allHosts()))
const rows = computed(() => {
  const found = new Set(findHosts(others.value.map((o) => o.host), query.value).map((h) => h.host_id))
  return others.value.filter((o) => found.has(o.host.host_id))
})
const systemsOf = (h: HostRow) => h.system_ids.flatMap((id) => systemRow(id) ?? []).map((s) => systemWords(t, s)).join(', ') || t('kb.list.unassigned')
useRoving(list, { items: '[data-merge-host]', orientation: 'vertical' })

function onFieldKey(e: KeyboardEvent): void {
  if (e.isComposing) return
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    list.value?.querySelector<HTMLElement>('[data-merge-host]')?.focus()
  } else if (e.key === 'Enter') {
    e.preventDefault()
    if (rows.value[0]) choose(rows.value[0].host)
  }
}
function onListKey(e: KeyboardEvent): void {
  if (e.key === 'ArrowUp' && document.activeElement === list.value?.querySelector('[data-merge-host]')) {
    e.preventDefault()
    e.stopPropagation()
    field.value?.focus()
  } else if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey && e.key !== ' ') field.value?.focus()
}

// ---- the preview

const pair = ref<MergePair | null>(null)
const info = ref<HostMergeInfo | null>(null)
const reading = ref(false)
const busy = ref(false)
/** The direction was turned by the core's suggestion. */
const turned = ref(false)
const changed = ref(false)
const same = ref(false)
const missing = ref(false)
const problem = ref<string | null>(null)
const tick = ref<HTMLInputElement | null>(null)

let generation = 0
onBeforeUnmount(() => generation++)

async function read(justChosen = false): Promise<void> {
  if (!pair.value) return
  const mine = ++generation
  reading.value = true
  problem.value = null
  try {
    let answer = await mergeApi.info(pair.value)
    if (mine !== generation) return
    const usual = usualWay(pair.value, answer, justChosen)
    if (usual) {
      pair.value = usual
      turned.value = true
      answer = await mergeApi.info(usual)
      if (mine !== generation) return
    }
    info.value = answer
  } catch (e) {
    if (mine !== generation) return
    info.value = null
    problem.value = kbErrorText(t, te, asApiError(e))
  } finally {
    if (mine === generation) reading.value = false
  }
}

function choose(other: HostRow): void {
  pair.value = { keep: props.host.host_id, absorb: other.host_id }
  void nextTick(() => cancelButton.value?.focus())
  void read(true)
}
function chooseAgain(): void {
  generation++
  pair.value = null
  info.value = null
  problem.value = null
  for (const flag of [reading, turned, changed, same, missing]) flag.value = false
  void nextTick(() => field.value?.focus())
}
function swap(): void {
  if (!pair.value || busy.value || reading.value) return
  pair.value = swapped(pair.value)
  turned.value = false
  changed.value = false
  void read()
}

const names = computed(() => {
  const i = info.value
  return i ? twoNames({ name: hostName(i.keep), short: i.keep.short_id }, { name: hostName(i.absorb), short: i.absorb.short_id }) : { keep: '', absorb: '' }
})
const records = computed(() => (info.value ? ([['keep', info.value.keep], ['absorb', info.value.absorb]] as const) : []))
const doubts = computed(() => doubtsOf(info.value?.differences ?? []))
const serious = computed(() => seriousDoubts(doubts.value))
const note = computed(() => info.value && directionNote(info.value, turned.value))
const givenName = computed(() => (info.value && !info.value.keep.given_name ? info.value.absorb.given_name : null))
const places = (ids: string[]) => ids.map((id) => (rowById(id) ? workspacePath(id) : shortId(id))).join(', ')
const newPlaces = (d: { keep: string[]; absorb: string[] }) => places(d.absorb.filter((id) => !d.keep.includes(id)))
/** The merge stands, and its issues are being moved. */
const joined = computed(() => mergeCount.value > 0 && busy.value && Boolean(pair.value && merges.absorbed(pair.value.absorb)))
const title = computed(() => (info.value ? t('hostMerge.title', names.value) : t('hostMerge.chooseTitle', { host: own })))

async function merge(): Promise<void> {
  const [asked, shown] = [pair.value, info.value]
  if (busy.value || reading.value || !asked || !shown) return
  missing.value = mustConfirm(shown) && !same.value
  if (missing.value) return tick.value?.focus()
  busy.value = true
  changed.value = false
  problem.value = null
  try {
    emit('merged', await mergeApi.merge(asked, shown.state), names.value.absorb)
  } catch (e) {
    const err = asApiError(e)
    if (err.code === 'host_merge_changed') {
      // The new preview is another question: nothing said about the old one counts.
      same.value = false
      await read()
      changed.value = !problem.value
    } else problem.value = kbErrorText(t, te, err)
    busy.value = false
    await nextTick()
    cancelButton.value?.focus()
  }
}
const leave = () => !busy.value && emit('cancel')
</script>

<template>
  <ModalDialog labelledby="host-merge-title" @cancel="leave()" @dismissed="leave()">
    <form class="modal-body host-merge" novalidate data-testid="host-merge" :data-step="pair ? 'preview' : 'choose'" :data-ready="(info && !reading) || undefined" @submit.prevent="merge()">
      <div class="modal-head">
        <Icon name="merge" />
        <h2 id="host-merge-title"><PlainText :text="title" /></h2>
      </div>

      <template v-if="!pair">
        <search>
          <FormField id="host-merge-query" v-slot="{ describedby }" :label="t('hostMerge.field')" :hint="t('hostMerge.fieldHint')">
            <input
              id="host-merge-query"
              ref="field"
              v-model="query"
              class="input"
              type="search"
              name="host"
              autocomplete="off"
              autocapitalize="none"
              spellcheck="false"
              autofocus
              :aria-describedby="`host-merge-count ${describedby}`"
              aria-controls="host-merge-list"
              data-testid="host-merge-query"
              @keydown="onFieldKey"
            />
          </FormField>
        </search>
        <p id="host-merge-count" class="muted picker-count" role="status">{{ rows.length || !query.trim() ? t('connect.picker.count', { n: rows.length }) : t('connect.picker.noMatch') }}</p>
        <EmptyState v-if="!others.length" icon="server" testid="host-merge-none">{{ t('hostMerge.none') }}</EmptyState>
        <ul v-else-if="rows.length" id="host-merge-list" ref="list" v-more class="picker-list" :aria-label="t('connect.picker.list')" @keydown="onListKey">
          <li v-for="{ host: h, why } in rows" :key="h.host_id">
            <button type="button" class="picker-host" data-merge-host data-testid="host-merge-host" :data-id="h.host_id" :data-why="why ?? undefined" @click="choose(h)">
              <Icon name="server" />
              <span class="picker-host-text">
                <span class="picker-host-name">{{ hostName(h) }}</span>
                <span class="picker-host-line">
                  <code v-if="hostAddress(h)">{{ hostAddress(h) }}</code>
                  <span>{{ systemsOf(h) }}</span>
                  <span v-if="h.connected === false">{{ t('registry.added.notConnected') }}</span>
                  <span v-if="why" class="merge-why">{{ t(`hostMerge.why.${why}`) }}</span>
                </span>
              </span>
            </button>
          </li>
        </ul>
      </template>

      <ScrollArea v-else :label="title">
        <p v-if="changed" class="message" data-tone="warning" role="alert" data-testid="host-merge-changed" @vue:mounted="showRefusal"><Icon name="alert" /><span>{{ t('registry.errors.host_merge_changed') }}</span></p>
        <LoadingState v-if="reading && !info" :label="t('hostMerge.reading')" :text="t('hostMerge.reading')" />
        <div v-if="info" class="stack" :aria-busy="reading">
          <dl class="merge-records">
            <div v-for="[role, h] in records" :key="role" :data-record="role" :data-testid="`host-merge-${role}`" :data-id="h.host_id">
              <dt>{{ t(`hostMerge.${role}`) }}</dt>
              <dd>
                <strong><PlainText :text="hostName(h)" /></strong>
                <span class="merge-record-line">
                  <code v-if="hostAddress(h)">{{ hostAddress(h) }}</code>
                  <span>{{ systemsOf(h) }}</span>
                  <span v-if="h.connected === false">{{ t('registry.added.notConnected') }}</span>
                  <span v-else-if="h.last_seen">{{ t('hostMerge.seen', { time: when(h.last_seen) }) }}</span>
                  <span>{{ t('hostMerge.id') }} <code>{{ h.short_id }}</code></span>
                </span>
              </dd>
            </div>
          </dl>
          <p v-if="note" class="field-hint" data-testid="host-merge-direction" :data-note="note">{{ t(`hostMerge.${note}`, names) }}</p>
          <div class="merge-turn">
            <button type="button" class="btn btn-sm" :aria-disabled="busy || reading" data-testid="host-merge-swap" @click="swap()"><Icon name="swap" />{{ t('hostMerge.swap') }}</button>
            <button type="button" class="btn btn-sm" :disabled="busy" data-testid="host-merge-again" @click="chooseAgain()">{{ t('hostMerge.again') }}</button>
          </div>
          <p class="visually-hidden" role="status">{{ t('hostMerge.said', names) }}</p>

          <p v-if="info.proven" class="message" data-tone="info" data-testid="host-merge-proven"><Icon name="check" /><span>{{ t('hostMerge.proven') }}</span></p>
          <div v-if="serious" class="message merge-doubts" :data-tone="info.proven ? 'warning' : 'danger'" data-testid="host-merge-doubts">
            <Icon name="alert" />
            <div class="stack">
              <h3>{{ t(info.proven ? 'hostMerge.doubt.provenTitle' : 'hostMerge.doubt.title') }}</h3>
              <ul>
                <li v-if="doubts.names" data-code="machine_names"><PlainText :text="t(info.proven ? 'hostMerge.doubt.namesOne' : 'hostMerge.doubt.names', { keep: doubts.names.keep, absorb: doubts.names.absorb })" /></li>
                <li v-for="k in doubts.keys" :key="k.kind" data-code="keys" :data-kind="k.kind">
                  {{ t(k.kind === 'ssh-host-key' ? (info.proven ? 'hostMerge.doubt.sshOne' : 'hostMerge.doubt.ssh') : info.proven ? 'hostMerge.doubt.rdpOne' : 'hostMerge.doubt.rdp') }}
                  <details class="merge-keys">
                    <summary>{{ t(k.kind === 'ssh-host-key' ? 'hostMerge.doubt.compareSsh' : 'hostMerge.doubt.compareRdp') }}</summary>
                    <dl>
                      <template v-for="d in k.rows" :key="d.algorithm">
                        <div v-for="role in (['keep', 'absorb'] as const)" :key="role">
                          <dt>{{ t(`hostMerge.${role}`) }} ({{ d.algorithm }})</dt>
                          <dd><code v-for="v in d[role]" :key="v">{{ v }}</code></dd>
                        </div>
                      </template>
                    </dl>
                  </details>
                </li>
              </ul>
              <template v-if="mustConfirm(info)">
                <p>{{ t('hostMerge.doubt.effect') }}</p>
                <label class="choice merge-same"><input ref="tick" v-model="same" type="checkbox" name="same-machine" :disabled="busy" :aria-invalid="missing" :aria-describedby="missing ? 'host-merge-missing' : undefined" data-testid="host-merge-same" @change="missing = false" /><span>{{ t('hostMerge.doubt.same') }}</span></label>
                <p v-if="missing" id="host-merge-missing" class="field-error" role="alert" data-testid="host-merge-missing"><Icon name="alert" />{{ t('hostMerge.doubt.missing') }}</p>
              </template>
            </div>
          </div>
          <p class="message" data-tone="warning" data-testid="host-merge-final"><Icon name="alert" /><span>{{ t('hostMerge.final') }}</span></p>

          <h3><PlainText :text="t('hostMerge.moves', names)" /></h3>
          <ul class="system-delete-list" data-testid="host-merge-moves">
            <li><Icon name="book" /><span>{{ t('hostMerge.knowledge', { facts: info.moves.facts, notes: info.moves.notes, ways: info.moves.ways_in }) }}</span></li>
            <li data-testid="host-merge-issues" :data-count="info.moves.issues ?? 'unknown'"><Icon name="list" /><span>{{ info.moves.issues === null ? t('hostMerge.issuesUnknown') : info.moves.issues ? t('hostMerge.issues', { n: info.moves.issues }) : t('hostMerge.issuesNone') }}</span></li>
            <li v-if="info.moves.systems.length"><Icon name="layers" /><span>{{ t('hostMerge.systems', { systems: info.moves.systems.map((s) => systemWords(t, s)).join(', ') }) }}</span></li>
            <li v-if="info.moves.addresses.length"><Icon name="globe" /><span>{{ t('hostMerge.addresses', { addresses: info.moves.addresses.map((a) => addressWords(t, info!.absorb, a)).join(', ') }) }}</span></li>
            <li v-if="info.moves.keys"><Icon name="key" /><span>{{ t('hostMerge.keys', { n: info.moves.keys }) }}</span></li>
            <li v-if="givenName"><Icon name="server" /><span><PlainText :text="t('hostMerge.name', { name: givenName })" /></span></li>
          </ul>

          <template v-if="doubts.minor.length || info.sessions.length">
            <h3>{{ t('hostMerge.also') }}</h3>
            <ul class="system-delete-list" data-testid="host-merge-also">
              <li v-for="d in doubts.minor" :key="d.code" :data-code="d.code">
                <Icon :name="d.code === 'workspaces' ? 'workspace' : 'server'" />
                <span v-if="d.code === 'given_names'"><PlainText :text="t('hostMerge.names', { keep: d.keep, absorb: d.absorb })" /></span>
                <span v-else><PlainText :text="t(workspaceStays(info) ? 'hostMerge.workspaceSees' : 'hostMerge.workspaceLeft', { workspace: newPlaces(d), ...names })" /></span>
              </li>
              <li v-if="info.sessions.length" data-testid="host-merge-sessions" :data-count="info.sessions.length">
                <Icon name="terminal" />
                <span>{{ t('hostMerge.sessions') }} <template v-for="(s, i) in info.sessions" :key="`${s.kind}:${s.name}`"><template v-if="i">, </template><code>{{ s.name }}</code></template></span>
              </li>
            </ul>
          </template>
        </div>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="host-merge-problem" @vue:mounted="showRefusal"><Icon name="alert" /><span>{{ problem }}</span></p>
        <button v-if="!info && !reading" type="button" class="btn btn-sm merge-back" data-testid="host-merge-again" @click="chooseAgain()">{{ t('hostMerge.again') }}</button>
      </ScrollArea>

      <div v-if="busy" class="core-register-busy" role="status"><LoadingState :label="t(joined ? 'hostMerge.busyIssues' : 'hostMerge.busy')" /><span>{{ t(joined ? 'hostMerge.busyIssues' : 'hostMerge.busy') }}</span></div>
      <div class="actions">
        <button ref="cancelButton" type="button" class="btn" :disabled="busy" data-testid="host-merge-cancel" @click="leave()">{{ t('kb.delete.cancel') }}</button>
        <ApproveButton v-if="info" own :after="info.state" type="submit" :class="['btn', mustConfirm(info) ? 'btn-danger' : 'btn-primary']" :aria-disabled="busy || reading" data-testid="host-merge-ok">{{ t('hostMerge.ok') }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
