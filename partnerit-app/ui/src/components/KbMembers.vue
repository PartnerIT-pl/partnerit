<script setup lang="ts">
// The hosts of the shown system, in its page (KbView.vue): the way to each, the address it is reached at and Connect, so
// that a system's page answers "what is in it and how do I get there" before any document. A long list shows its first
// part; the rest comes on request, so the notes under it stay near.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { openConnect } from '../access'
import { selectTarget } from '../kb'
import type { HostRow, SystemRow } from '../kb-api'
import { openKbDialog } from '../kb-dialogs'
import { hostName } from '../registry'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ system: SystemRow; hosts: HostRow[] }>()
const emit = defineEmits<{ /** An item is shown in place of this one. */ shown: [] }>()
const { t } = useI18n()
const FIRST = 12
const all = ref(false)
watch(
  () => props.system.id,
  () => (all.value = false),
)
const listed = computed(() => (all.value ? props.hosts : props.hosts.slice(0, FIRST)))

function show(h: HostRow): void {
  selectTarget({ kind: 'host', id: h.host_id }, undefined, props.system.id)
  emit('shown')
}
</script>

<template>
  <section class="kb-part" aria-labelledby="kb-members-title" data-testid="kb-members" :data-count="hosts.length">
    <div class="kb-part-head">
      <h4 id="kb-members-title" class="kb-section-title">{{ t('kb.members.title') }} <span class="muted">{{ hosts.length }}</span></h4>
      <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="kb-member-add" @click="openKbDialog({ kind: 'host-form', host: null, systemId: system.id })"><Icon name="plus" />{{ t('kb.add.host') }}</button>
    </div>
    <p v-if="!hosts.length" class="field-hint" data-testid="kb-members-none">{{ t('kb.members.none') }}</p>
    <ul v-else class="kb-placement-list">
      <li v-for="h in listed" :key="h.host_id" class="kb-placement" data-testid="kb-member" :data-id="h.host_id">
        <span class="kb-placement-name">
          <Icon name="server" />
          <button type="button" class="btn-link" data-testid="kb-member-link" @click="show(h)">{{ hostName(h) }}</button>
          <code v-if="h.address" class="kb-item-tag">{{ h.address }}</code>
          <StatusBadge v-if="h.connected === false" tone="warning">{{ t('registry.added.notConnected') }}</StatusBadge>
        </span>
        <button type="button" class="btn btn-sm" aria-haspopup="dialog" :aria-label="t('kb.members.connect', { host: hostName(h) })" data-testid="kb-member-connect" @click="openConnect(h.host_id)"><Icon name="plug" />{{ t('connect.action.connectHost') }}</button>
      </li>
    </ul>
    <button v-if="hosts.length > FIRST" type="button" class="btn btn-sm btn-quiet kb-more" :aria-expanded="all" data-testid="kb-members-all" @click="all = !all">
      {{ all ? t('kb.members.fewer') : t('kb.members.all', { n: hosts.length }) }}
    </button>
  </section>
</template>
