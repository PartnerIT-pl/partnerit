<script setup lang="ts">
// What a reader has to know before relying on a value in the tables of a cluster or an account, under the value itself: that an
// agent or a person wrote it, who sent it when that was not the first reporter, that the collector was not sure, and, when an
// agent's value differs (`differs`), the mark and that value, which the slot writes the way the column does. `facts` are
// the facts the value was made of; a note is said once for all of them.
import type { Fact } from '~/utils/api-types'

const props = defineProps<{ facts: Array<Fact | undefined>; differs?: boolean }>()
const { t } = useI18n()
const behind = computed(() => props.facts.filter((fact) => fact !== undefined))
const writers = computed(() => [...new Set(behind.value.filter((fact) => fact.source === 'agent').map((fact) => authorOf(fact.agent?.author ?? '').kind))])
</script>

<template>
  <span v-for="kind in writers" :key="kind" class="cell-sub">{{ t(`knowledge.recordedBy.${kind}`) }}</span>
  <FactSender :facts="behind" />
  <span v-if="behind.some((fact) => fact.confidence === 'to_confirm')" class="cell-sub">{{ t('knowledge.access.toConfirm') }}</span>
  <template v-if="differs">
    <span class="badge badge-warning"><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
    <span class="cell-sub">{{ t('knowledge.contents.agentValue') }} <slot /></span>
    <FactSender :facts="behind.map((fact) => (fact.conflict && fact.agent) || undefined)" />
  </template>
</template>
