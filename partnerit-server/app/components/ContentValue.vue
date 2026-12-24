<script setup lang="ts">
// One value in the tables of a cluster or an account, with what a reader has to know before relying on it: that an agent or a person
// wrote it, who sent it when that was not the first reporter, that the collector was not sure, or that the agent's value differs. What manages a workload and the driver of a storage
// class are read out of a text; a value of another shape is shown whole by FactValue.
import type { Fact } from '~/utils/api-types'

const props = defineProps<{ fact: Fact; as?: 'manager' | 'driver' }>()
const { t } = useI18n()
const manager = computed(() => (props.as === 'manager' && typeof props.fact.value === 'string' ? managerOf(props.fact.value) : null))
const driver = computed(() => (props.as === 'driver' && typeof props.fact.value === 'string' ? storageClassOf(props.fact.value).driver : ''))
</script>

<template>
  <span class="cell-lines">
    <span v-if="manager?.tool">{{ manager.tool }}: <code class="fact-value"><PlainText :text="manager.name" /></code></span>
    <code v-else-if="driver" class="fact-value"><PlainText :text="driver" /></code>
    <FactValue v-else :value="fact.value" />
    <span v-if="fact.source === 'agent'" class="cell-sub">{{ fact.agent?.author.startsWith('user:') ? t('knowledge.personRecorded') : t('knowledge.agentRecorded') }}</span>
    <FactSender :facts="[fact]" />
    <span v-if="fact.confidence === 'to_confirm'" class="cell-sub">{{ t('knowledge.access.toConfirm') }}</span>
    <span v-if="fact.conflict" class="badge badge-warning"><AppIcon name="conflict" /><span>{{ t('knowledge.conflict') }}</span></span>
    <span v-if="fact.conflict && fact.agent" class="cell-sub">{{ t('knowledge.contents.agentValue') }} <FactValue :value="fact.agent.value" /></span>
    <FactSender v-if="fact.conflict && fact.agent" :facts="[fact.agent]" />
  </span>
</template>
