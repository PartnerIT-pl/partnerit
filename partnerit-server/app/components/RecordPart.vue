<script setup lang="ts">
// The part of a cluster or an account that a system has: the namespaces, the regions, the resource groups and the tags, or the whole record.
import type { RecordScope } from '~/utils/api-types'

const props = defineProps<{ scope: RecordScope | null | undefined; kind: string }>()
const { t } = useI18n()
const parts = computed(() =>
  isWhole(props.scope)
    ? []
    : [
        { what: t('knowledge.records.namespaces'), values: props.scope!.namespaces },
        { what: t('knowledge.records.regions'), values: props.scope!.regions },
        { what: t('knowledge.records.resourceGroups'), values: props.scope!.resource_groups ?? [] },
        { what: t('knowledge.records.tags'), values: Object.entries(props.scope!.tags).map(([key, value]) => `${key}=${value}`) },
      ].filter((part) => part.values.length),
)
</script>

<template>
  <span v-if="!parts.length" data-part="whole">{{ kind === 'cloud_account' ? t('knowledge.records.wholeAccount') : t('knowledge.records.wholeCluster') }}</span>
  <span v-else class="cell-lines" data-part="scope">
    <span v-for="part in parts" :key="part.what" class="record-part"><span class="muted">{{ part.what }}</span> <code v-for="value in part.values" :key="value">{{ value }}</code></span>
  </span>
</template>
