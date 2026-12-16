<script setup lang="ts">
// The mark "production". Only a mark that a person confirmed counts, for the whole record or for its part in one system; a
// suggestion is said in words without a badge, because it has no effect.
import type { Mark } from '~/utils/api-types'

const props = defineProps<{ record: Mark; placement?: Mark }>()
const { t } = useI18n()
const confirmed = computed(() => props.record === 'confirmed' || props.placement === 'confirmed')
const suggested = computed(() => props.record === 'suggested' || props.placement === 'suggested')
</script>

<template>
  <!-- The outer element takes the width a cell gives its content; the badge stays as wide as its word. -->
  <span v-if="confirmed" data-production="confirmed"><span class="badge badge-info"><AppIcon name="shield" /><span>{{ t('knowledge.records.production') }}</span></span></span>
  <span v-else-if="suggested" class="muted" data-production="suggested">{{ t('knowledge.records.suggested') }}</span>
  <NoValue v-else :text="t('knowledge.records.notMarked')" />
</template>
