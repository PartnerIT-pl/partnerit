<script setup lang="ts">
// "Connect to a host" (Ctrl+Shift+O; design `direct-connect.md` 15): the keyboard's way to a connection from anywhere
// in the window. A native modal dialog (ui-components/dialog) with one search field (forms/forms: `<search>` around a
// filter) and the hosts of the shown core's registry under it, filtered by name, address and system as the person
// types. The catalogue of guides has no combobox, so this is the plainest form of it: the field keeps the keyboard,
// ArrowDown goes into the list (one tab stop, the arrow keys, Home and End: roving.ts), Enter in the field takes the
// first host, Enter on a host takes it. The count of matches is said in a polite status line. Taking a host opens its
// connection dialog (ConnectDialog.vue).
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { connectUi, openConnect } from '../access'
import { kb, reloadKb, systemRow } from '../kb'
import type { HostRow } from '../kb-api'
import { hostName } from '../registry'
import { useRoving } from '../roving'
import EmptyState from './ui/EmptyState.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'

const { t } = useI18n()
const query = ref('')
const list = ref<HTMLElement | null>(null)
const field = ref<HTMLInputElement | null>(null)

onMounted(() => {
  if (!kb.loaded) void reloadKb()
})

/** Every host once (a host in several systems is listed once, with all its systems). */
const hosts = computed<HostRow[]>(() => {
  const seen = new Map<string, HostRow>()
  for (const s of kb.systems) for (const h of s.hosts) seen.set(h.host_id, h)
  for (const h of kb.unassigned) seen.set(h.host_id, h)
  return [...seen.values()].sort((a, b) => hostName(a).localeCompare(hostName(b)))
})
const systemsOf = (h: HostRow) => h.system_ids.map((id) => systemRow(id)?.name).filter((n): n is string => Boolean(n))
const matches = computed(() => {
  const words = query.value.trim().toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return hosts.value
  return hosts.value.filter((h) => {
    const hay = [hostName(h), h.address ?? '', ...h.addresses, ...systemsOf(h)].join(' ').toLowerCase()
    return words.every((w) => hay.includes(w))
  })
})

useRoving(list, { items: '[data-picker-host]', orientation: 'vertical' })

function take(h: HostRow): void {
  connectUi.picker = false
  // The connection dialog opens once the picker has left, so the keyboard returns to where it was before both.
  void nextTick(() => openConnect(h.host_id))
}

function onFieldKey(e: KeyboardEvent): void {
  if (e.isComposing) return
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    list.value?.querySelector<HTMLElement>('[data-picker-host]')?.focus()
  } else if (e.key === 'Enter') {
    e.preventDefault()
    const first = matches.value[0]
    if (first) take(first)
  }
}

function onListKey(e: KeyboardEvent): void {
  // ArrowUp on the first host goes back to the field; a printable key goes on in the field.
  const items = [...(list.value?.querySelectorAll<HTMLElement>('[data-picker-host]') ?? [])]
  if (e.key === 'ArrowUp' && document.activeElement === items[0]) {
    e.preventDefault()
    e.stopPropagation()
    field.value?.focus()
  } else if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey && e.key !== ' ') {
    field.value?.focus()
  }
}

const close = () => (connectUi.picker = false)
</script>

<template>
  <ModalDialog labelledby="picker-title" describedby="picker-count" closedby="any" @cancel="close()" @dismissed="close()">
    <div class="modal-body host-picker" data-testid="host-picker">
      <div class="modal-head">
        <Icon name="plug" />
        <h2 id="picker-title">{{ t('connect.picker.title') }}</h2>
      </div>
      <search>
        <FormField id="picker-query" v-slot="{ describedby }" :label="t('connect.picker.label')" :hint="t('connect.picker.hint')">
        <input class="input"
          id="picker-query"
          ref="field"
          v-model="query"
          type="search"
          name="host"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          enterkeyhint="go"
          autofocus
          :aria-describedby="`picker-count ${describedby}`"
          :aria-controls="'picker-list'"
          data-testid="picker-query"
          @keydown="onFieldKey"
        />
        </FormField>
      </search>
      <p id="picker-count" class="muted picker-count" role="status" data-testid="picker-count">{{ kb.loaded ? t('connect.picker.count', { n: matches.length }) : '' }}</p>
      <LoadingState v-if="!kb.loaded" :label="t('common.loading')" :text="t('common.loading')" />
      <EmptyState v-else-if="!hosts.length" icon="server" testid="picker-none">{{ t('connect.picker.none') }}</EmptyState>
      <ul v-else id="picker-list" ref="list" class="picker-list" :aria-label="t('connect.picker.list')" @keydown="onListKey">
        <li v-for="h in matches" :key="h.host_id">
          <button type="button" class="picker-host" data-picker-host data-testid="picker-host" :data-id="h.host_id" @click="take(h)">
            <Icon name="server" />
            <span class="picker-host-text">
              <span class="picker-host-name">{{ hostName(h) }}</span>
              <span class="picker-host-line">
                <code v-if="h.address">{{ h.address }}</code>
                <span v-if="systemsOf(h).length">{{ systemsOf(h).join(', ') }}</span>
                <span v-else>{{ t('kb.list.unassigned') }}</span>
              </span>
            </span>
          </button>
        </li>
      </ul>
    </div>
  </ModalDialog>
</template>
