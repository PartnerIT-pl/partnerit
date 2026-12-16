<script setup lang="ts">
// A column header that sorts. The server sorts (the order is part of the address), so the control is a link to the
// same view in the new order, named by the column alone; `aria-sort` on the header cell says which column is sorted
// and which way, and only the sorted column carries it. `note` names the second value of the column's cells (the
// device under the user), which does not sort.
import type { ListQuery } from '~/composables/useListQuery'

const props = defineProps<{ list: ListQuery; column: string; label: string; note?: string; numeric?: boolean }>()
const active = computed(() => props.list.sort.value === props.column)
const ascending = computed(() => props.list.order.value === 'asc')
</script>

<template>
  <th scope="col" :class="{ num: numeric }" :aria-sort="active ? (ascending ? 'ascending' : 'descending') : undefined">
    <!-- Sorting leads to this same page, which vue-router would mark as `aria-current="page"`: the header is an action. -->
    <NuxtLink class="sort-link" :to="list.sortTo(column)" :aria-current="undefined">
      <span>{{ label }}</span>
      <AppIcon :name="active ? (ascending ? 'sort-asc' : 'sort-desc') : 'sort'" />
    </NuxtLink>
    <span v-if="note" class="cell-sub">{{ note }}</span>
  </th>
</template>
