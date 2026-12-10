<script setup lang="ts">
// Paging of a list by the server's own numbers (page, limit, total): which rows are shown, links to the neighbouring
// pages, and the page sizes. Everything is a link, so a page of a list can be opened in a new tab or sent to somebody.
import { PAGE_SIZES, type ListQuery } from '~/composables/useListQuery'

const props = defineProps<{ list: ListQuery; total: number; page: number; limit: number; shown: number }>()
const { t, n } = useI18n()
const pages = computed(() => Math.max(1, Math.ceil(props.total / props.limit)))
const from = computed(() => (props.shown === 0 ? 0 : (props.page - 1) * props.limit + 1))
const to = computed(() => (props.shown === 0 ? 0 : from.value + props.shown - 1))
</script>

<template>
  <!-- A list without rows has nothing to page; its empty state says why it is empty. -->
  <nav v-if="total > 0" class="pagination" :aria-label="t('paging.label')">
    <span class="summary">{{ shown ? t('paging.range', { from: n(from), to: n(to), total: n(total) }) : t('paging.beyond', { total: n(total) }) }}</span>
    <ul>
      <li>
        <NuxtLink v-if="page > 1" class="page-link" rel="prev" :to="list.pageTo(Math.min(page - 1, pages))"><AppIcon name="chevron-left" />{{ t('paging.previous') }}</NuxtLink>
        <span v-else class="page-link" aria-disabled="true"><AppIcon name="chevron-left" />{{ t('paging.previous') }}</span>
      </li>
      <li><span class="page-link" aria-current="page">{{ t('paging.page', { page: n(page), pages: n(pages) }) }}</span></li>
      <li>
        <NuxtLink v-if="page < pages" class="page-link" rel="next" :to="list.pageTo(page + 1)">{{ t('paging.next') }}<AppIcon name="chevron-right" /></NuxtLink>
        <span v-else class="page-link" aria-disabled="true">{{ t('paging.next') }}<AppIcon name="chevron-right" /></span>
      </li>
    </ul>
    <ul class="sizes">
      <li><span>{{ t('paging.size') }}</span></li>
      <li v-for="size in PAGE_SIZES" :key="size">
        <NuxtLink class="page-link" :to="list.limitTo(size)" :aria-current="size === limit ? 'true' : undefined">{{ size }}</NuxtLink>
      </li>
    </ul>
  </nav>
</template>
