<script setup lang="ts">
// A list without rows says why: nothing was uploaded yet, or the filters match nothing (then it offers to clear them).
// `scope` says which part of the records the list holds for this visitor; it explains a search without a result too.
import type { ListQuery } from '~/composables/useListQuery'

defineProps<{ list?: ListQuery; empty: string; hint?: string; scope?: string; noMatch?: string }>()
const { t } = useI18n()
</script>

<template>
  <section class="view-state" data-state="empty">
    <template v-if="list && list.active.value.length">
      <h2>{{ noMatch ?? t('filters.noMatch') }}</h2>
      <p>{{ t('filters.noMatchHint') }}</p>
      <p v-if="scope">{{ scope }}</p>
      <p><NuxtLink class="button" :aria-current="undefined" :to="list.cleared.value">{{ t('filters.clear') }}</NuxtLink></p>
    </template>
    <template v-else>
      <h2>{{ empty }}</h2>
      <p v-if="hint">{{ hint }}</p>
      <p v-if="scope">{{ scope }}</p>
    </template>
  </section>
</template>
