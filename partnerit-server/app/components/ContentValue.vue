<script setup lang="ts">
// One value in the tables of a cluster or an account, with what a reader has to know before relying on it: that an agent or a person
// wrote it, that the collector was not sure, or that the agent's value differs.
import type { Fact } from '~/utils/api-types'

const props = defineProps<{ fact: Fact; as?: 'manager' | 'driver' }>()
const { t } = useI18n()
const manager = computed(() => (props.as === 'manager' ? managerOf(String(props.fact.value ?? '')) : null))
</script>

<template>
  <span class="cell-lines">
    <span v-if="manager?.tool">{{ manager.tool }}: <code class="fact-value">{{ manager.name }}</code></span>
    <code v-else-if="as === 'driver'" class="fact-value">{{ storageClassOf(String(fact.value ?? '')).driver }}</code>
    <FactValue v-else :value="fact.value" />
    <span v-if="fact.source === 'agent'" class="cell-sub">{{ fact.agent?.author.startsWith('user:') ? t('knowledge.personRecorded') : t('knowledge.agentRecorded') }}</span>
    <span v-if="fact.confidence === 'to_confirm'" class="cell-sub">{{ t('knowledge.access.toConfirm') }}</span>
    <span v-if="fact.conflict" class="badge badge-warning"><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
    <span v-if="fact.conflict && fact.agent" class="cell-sub">{{ t('knowledge.contents.agentValue') }} <FactValue :value="fact.agent.value" /></span>
  </span>
</template>
