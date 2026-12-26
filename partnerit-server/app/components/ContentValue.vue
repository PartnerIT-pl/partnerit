<script setup lang="ts">
// One value in the tables of a cluster or an account, with what a reader has to know before relying on it (FactNotes.vue). What manages a workload and the driver of a storage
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
    <FactNotes :facts="[fact]" :differs="Boolean(fact.conflict)"><FactValue v-if="fact.agent" :value="fact.agent.value" /></FactNotes>
  </span>
</template>
