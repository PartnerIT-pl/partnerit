<script setup lang="ts">
// The web panels inside a Kubernetes cluster or a cloud account, on its page (KbView.vue): the entries of the knowledge base
// that are reached through a tunnel into the record (`TargetRow.web_entries`). A row says the panel, the way to it in words
// (web-ways.ts `tunnelLine`), where the entry comes from, and what waits for the person; it is a row of the ways into a host
// (AccessList.vue) with the same actions and test ids. There is no Check: nothing outside the tunnel can reach the panel.
// The list shows the entries in use; the retired ones are read on request: editing one brings it back, and Delete removes it for
// good after a question (access-delete.ts).
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { accessApi, openConnect, openEntryDialog, type AccessEntry } from '../access'
import { confirmKey, toConfirm } from '../access-confirm'
import { wayDeletion } from '../access-delete'
import { day, entrySource, kindWord, valueText } from '../access-text'
import { asApiError, shownCore } from '../api'
import { kbErrorText } from '../kb-text'
import { announce } from '../notify'
import { loadTargets, textOf } from '../targets'
import type { TargetRow } from '../targets-api'
import { entryTunnel, tunnelLine } from '../web-ways'
import AccessDeleteAsk from './AccessDeleteAsk.vue'
import ConfirmValues from './ConfirmValues.vue'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ target: TargetRow }>()
const { t, te } = useI18n()
const core = shownCore()
const current = computed(() => props.target.web_entries ?? [])
const retired = ref<AccessEntry[] | null>(null)
const entries = computed(() => [...current.value, ...(retired.value ?? []).filter((r) => !current.value.some((e) => e.id === r.id))])
const status = ref<{ tone: 'info' | 'danger'; text: string } | null>(null)
const busy = ref(false)

const urlOf = (e: AccessEntry) => e.url ?? e.id
const nameOf = (e: AccessEntry) => e.label ?? e.product ?? null
const wayText = (e: AccessEntry) => {
  const r = entryTunnel(e)
  return r ? tunnelLine(t, r) : ''
}
const rowId = (e: AccessEntry) => `target-web-${e.id}`

const section = ref<HTMLElement | null>(null)
/**
 * What was pressed may be gone with its row or its mark, and the focus with it: the keyboard goes on from the same row, else
 * from the next one, else from the one before, else from Add, as in the ways into a host (AccessList.vue). `order`: the rows
 * before the change. Focus that the person moved meanwhile stays where it is.
 */
async function keepKeyboard(order: string[], from: string): Promise<void> {
  await nextTick()
  if (document.activeElement && document.activeElement !== document.body) return
  const at = Math.max(order.indexOf(from), 0)
  const row = [...order.slice(at), ...order.slice(0, at).reverse()].map((id) => document.getElementById(id)).find(Boolean)
  const next = row?.querySelector<HTMLElement>('[data-testid=access-connect]') ?? row?.querySelector<HTMLElement>('button') ?? section.value?.querySelector<HTMLElement>('[data-testid=target-web-add]')
  next?.focus()
}
async function act(fn: () => Promise<string | null>, id = ''): Promise<void> {
  if (busy.value) return
  const order = entries.value.map(rowId)
  busy.value = true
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
    busy.value = false
  }
  await keepKeyboard(order, id)
}
const readRetired = async () => (retired.value = (await accessApi.hostAccess(props.target.record_id, true, core)).entries.filter((e) => e.protocol === 'web' && e.retired))
async function reread(): Promise<void> {
  await loadTargets()
  if (retired.value) await readRetired()
}
const confirm = (e: AccessEntry) =>
  act(async () => {
    await accessApi.confirm(props.target.record_id, e.protocol, e.id, toConfirm(e), core)
    await reread()
    return t('connect.list.confirmed', { target: urlOf(e) })
  }, rowId(e))
const retire = (e: AccessEntry) =>
  act(async () => {
    await accessApi.retire(props.target.record_id, e.protocol, e.id, core)
    await reread()
    return t('connect.list.retired', { target: urlOf(e) })
  }, rowId(e))
const { asking, failed, ask: askDelete, remove: removeEntry } = wayDeletion(() => props.target.record_id, core, reread)
const remove = (e: AccessEntry) => act(async () => ((await removeEntry(e)) ? t('connect.delete.done', { way: urlOf(e) }) : null), rowId(e))
async function keep(e: AccessEntry): Promise<void> {
  askDelete(null)
  await nextTick()
  document.getElementById(rowId(e))?.querySelector<HTMLElement>('[data-testid=access-delete]')?.focus()
}
const toggleRetired = () =>
  act(async () => {
    askDelete(null)
    if (retired.value) retired.value = null
    else if (!(await readRetired()).length) announce(t('targets.web.noRetired'))
    return null
  })

const actionsOf = (e: AccessEntry): RowAction[] => [
  { label: t('connect.action.edit'), icon: 'sliders', testid: 'access-edit', dialog: true, run: () => openEntryDialog(props.target.record_id, null, e) },
  ...(e.retired ? [] : [{ label: t('connect.action.retire'), icon: 'power' as const, testid: 'access-retire', apart: true, run: () => void retire(e) }]),
]
const listActions = computed<RowAction[]>(() => [
  { label: t(retired.value ? 'connect.action.hideRetired' : 'connect.action.showRetired'), icon: 'clock', testid: 'access-retired-toggle', run: () => void toggleRetired() },
])
</script>

<template>
  <section ref="section" class="kb-part access" aria-labelledby="target-web-title" data-testid="target-web" :data-count="current.length">
    <div class="kb-part-head">
      <h4 id="target-web-title" class="kb-section-title">{{ t('targets.web.title') }} <span class="muted">{{ current.length }}</span></h4>
      <span class="actions">
        <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="target-web-add" @click="openEntryDialog(target.record_id, 'web')"><Icon name="plus" />{{ t('targets.web.add') }}</button>
        <RowMenu :of="t('targets.web.title')" :actions="listActions" testid="access-menu" />
      </span>
    </div>
    <p v-if="!entries.length" class="field-hint" data-testid="target-web-none">{{ t(`targets.web.none.${textOf(target)}`) }}</p>
    <p v-else-if="retired && !entries.some((e) => e.retired)" class="field-hint" data-testid="target-web-no-retired">{{ t('targets.web.noRetired') }}</p>
    <ul v-if="entries.length" class="kb-placement-list access-list">
      <li v-for="e in entries" :id="rowId(e)" :key="e.id" class="access-entry" data-testid="access-entry" data-protocol="web" :data-id="e.id" :data-confirm="e.needs_confirmation || undefined" :data-retired="e.retired || undefined">
        <div class="access-main">
          <p class="access-line">
            <Icon name="globe" />
            <span v-if="nameOf(e)" class="access-name"><PlainText :text="nameOf(e)" /></span>
            <code class="access-target" data-testid="access-target"><PlainText :text="urlOf(e)" /></code>
          </p>
          <p class="access-meta">
            <span data-testid="access-way"><PlainText :text="wayText(e)" /></span>
            <span data-testid="access-source"><PlainText :text="entrySource(t, te, e)" /></span>
          </p>
          <p v-if="e.needs_confirmation || e.conflict || e.retired" class="access-marks">
            <StatusBadge v-if="e.retired" icon="power" data-testid="access-mark-retired">{{ t('connect.mark.retired') }}</StatusBadge>
            <StatusBadge v-if="e.needs_confirmation" tone="warning" icon="question" data-testid="access-mark-confirm">{{ t('connect.mark.confirm') }}</StatusBadge>
            <StatusBadge v-if="e.conflict" tone="warning" icon="alert" data-testid="access-mark-conflict">{{ t('connect.mark.conflict') }}</StatusBadge>
          </p>
          <ul v-if="e.differs.length" class="access-differs" data-testid="access-differs">
            <li v-for="(d, i) in e.differs" :key="i">{{ t('connect.list.differs', { field: t(`connect.field.${d.field}`), value: valueText(d.value), source: kindWord(t, d.kind), date: day(d.date) }) }}</li>
          </ul>
          <div v-if="e.needs_confirmation && !e.retired && toConfirm(e).length" :id="`${rowId(e)}-values`" class="access-values" data-testid="access-values">
            <p>{{ t('connect.list.confirmLead') }}</p>
            <ConfirmValues :entry="e" />
          </div>
        </div>
        <div class="actions access-actions" role="group" :aria-labelledby="`${rowId(e)}-label`">
          <span :id="`${rowId(e)}-label`" class="visually-hidden"><PlainText :text="urlOf(e)" /></span>
          <button v-if="!e.retired" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="access-connect" @click="openConnect(target.record_id, `web:${e.id}`)"><Icon name="plug" />{{ t('connect.action.connect') }}</button>
          <ApproveButton v-if="e.needs_confirmation && !e.retired" class="btn btn-sm" :busy="busy" :after="confirmKey(e)" :aria-describedby="`${rowId(e)}-values`" data-testid="access-confirm" @approve="confirm(e)">
            <Icon name="check" />{{ t('connect.action.confirm') }}
          </ApproveButton>
          <button v-if="e.retired && asking !== e.id" type="button" class="btn btn-sm" data-testid="access-delete" @click="askDelete(e.id)"><Icon name="trash" />{{ t('connect.action.delete') }}</button>
          <RowMenu :of="urlOf(e)" :actions="actionsOf(e)" testid="access-row-menu" />
        </div>
        <AccessDeleteAsk v-if="e.retired && asking === e.id" :row="rowId(e)" :way="urlOf(e)" :name="target.label" :busy="busy" :problem="failed" @keep="keep(e)" @remove="remove(e)" />
      </li>
    </ul>
    <p v-if="status" class="message" :data-tone="status.tone" role="status" data-testid="target-web-status"><Icon :name="status.tone === 'danger' ? 'alert' : 'check'" /><span><PlainText :text="status.text" /></span></p>
  </section>
</template>
