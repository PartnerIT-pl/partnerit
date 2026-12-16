<script setup lang="ts">
// One host in the list of the Systems view: its name, and under it the address it is reached at, because that is what a
// person looks for it by. What tells hosts apart at a glance stays in words or with a word for it: not connected yet,
// new, a clone (its hint names the hosts with the same keys), and how many notes there are to read.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { cloneGroups, listNames } from '../clones'
import { hostEntryIn } from '../kb'
import type { HostRow } from '../kb-api'
import { hostName, registry } from '../registry'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ host: HostRow; /** The system it is listed under; null: it has none. */ systemId: string | null; current: boolean }>()
defineEmits<{ show: [] }>()
const { t, locale } = useI18n()

const notes = computed(() => hostEntryIn(props.host.host_id, props.systemId)?.notes ?? 0)
/** The address, when it says more than the name: a host called by its address on the port of SSH repeats it. */
const address = computed(() => (props.host.address && ![hostName(props.host), `${hostName(props.host)}:22`].includes(props.host.address) ? props.host.address : ''))
const isNew = computed(() => !props.systemId && registry.waiting.some((w) => w.host_id === props.host.host_id))
/** The hint of a clone: the duplicate keys and the hosts that have them too. */
const tip = computed(() => {
  const groups = cloneGroups(props.host.duplicate_of)
  if (!groups.length) return ''
  return t('kb.clones.tip', { details: groups.map((g) => t(`kb.clones.${g.clause}`, { hosts: listNames(locale.value, g.hosts.map((x) => x.name)) })).join(' ') })
})
</script>

<template>
  <button
    v-tip="tip"
    type="button"
    class="kb-item kb-item-host"
    data-kb-item
    :data-testid="systemId ? 'kb-host' : 'kb-unassigned-host'"
    aria-keyshortcuts="Control+Shift+O"
    :data-id="host.host_id"
    :data-system="systemId ?? undefined"
    :data-systems="systemId ? host.system_ids.length : undefined"
    :data-clones="host.duplicate_of?.length || undefined"
    :aria-current="current ? 'true' : undefined"
    @click="$emit('show')"
  >
    <Icon name="server" />
    <span class="kb-item-text">
      <span class="kb-item-name">{{ hostName(host) }}<Icon v-if="host.duplicate_of?.length" name="copy" class="kb-clone-mark" data-testid="kb-host-clone" /></span>
      <span v-if="address || host.connected === false" class="kb-item-line">
        <span v-if="address" data-testid="kb-item-address">{{ address }}</span>
        <span v-if="host.connected === false">{{ t('kb.list.notConnected') }}</span>
      </span>
    </span>
    <StatusBadge v-if="isNew" tone="info" data-testid="kb-host-new">{{ t('kb.list.new') }}</StatusBadge>
    <span v-if="notes" class="kb-item-tag kb-item-notes"><Icon name="message" /><span aria-hidden="true">{{ notes }}</span><span class="visually-hidden">{{ t('kb.list.notes', { n: notes }) }}</span></span>
  </button>
</template>
