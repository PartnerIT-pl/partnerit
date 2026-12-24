<script setup lang="ts">
// Who sent a value, when that person reported neither the host (or the cluster, or the account) nor the system first: their word
// about somebody else's record. A quiet note in words beside the value, not a warning; nothing for a value of the first reporter.
// A cell made of several facts names each sender once. A list whose values all have one sender says it above (SenderHint.vue) and
// gives `sender-said`.
import type { Ref } from 'vue'
import type { Fact } from '~/utils/api-types'

const props = defineProps<{ facts: (Fact | undefined)[] }>()
const { t } = useI18n()
const said = inject<Ref<boolean>>('sender-said', ref(false))
const senders = computed(() => said.value ? [] : [...new Map(props.facts.flatMap((fact) => (fact?.other_reporter && fact.uploaded_by ? [[fact.uploaded_by.id, fact.uploaded_by] as const] : []))).values()])
</script>

<template>
  <i18n-t v-for="who in senders" :key="who.id" :keypath="'knowledge.sentBy'" tag="span" scope="global" class="cell-sub" data-sender>
    <template #who><bdi><NamedRef :value="who" :what="t('common.userId')" /></bdi></template>
  </i18n-t>
</template>
