<script setup lang="ts">
// Above a list of values: what "the first reporter" means where a value has the note of FactSender, or, when one other person sent
// every value of the list, that sentence once in place of a note at each.
import type { Fact } from '~/utils/api-types'

const props = defineProps<{ facts: Fact[] }>()
const { t } = useI18n()
const one = computed(() => oneSender(props.facts))
/** An agent's value stands beside the collector's only where the two differ. */
const marked = computed(() => props.facts.some((fact) => fact.other_reporter || (fact.conflict && fact.agent?.other_reporter)))
</script>

<template>
  <p v-if="marked" class="muted" data-sender-hint>
    <template v-if="one"><i18n-t :keypath="'knowledge.sentByAll'" tag="span" scope="global"><template #who><bdi><NamedRef :value="one" :what="t('common.userId')" /></bdi></template></i18n-t>{{ ' ' }}</template>{{ t('knowledge.sentByHint') }}
  </p>
</template>
