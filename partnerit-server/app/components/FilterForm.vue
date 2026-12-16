<script setup lang="ts">
// The filters of a list: a real form in a search landmark. It is submitted with the button or Enter (never on a
// change of one field), and its values become the query of the address, so a filtered view can be linked and Back
// undoes a filter. Without scripts the same form works as an ordinary GET form.
import type { ListQuery } from '~/composables/useListQuery'

const props = defineProps<{
  list: ListQuery
  label: string
  /** Names of the filters in the "more" slot: the block opens by itself while one of them is set. */
  more?: readonly string[]
}>()
const { t } = useI18n()
const route = useRoute()

const form = reactive<Record<string, string>>({ ...props.list.values.value })
watch(
  () => props.list.values.value,
  (values) => Object.assign(form, values),
)

const moreSet = computed(() => (props.more ?? []).some((name) => props.list.values.value[name] !== ''))
const moreOpen = ref(moreSet.value)
watch(moreSet, (set) => {
  if (set) moreOpen.value = true
})
const count = computed(() => props.list.active.value.length)
</script>

<template>
  <!-- The search landmark by its role: this version of Vue takes the <search> element for an unknown component. -->
  <div class="filters" role="search" :aria-label="label">
    <form class="form" method="get" :action="route.path" @submit.prevent="list.apply(form)">
      <div class="filter-grid"><slot :form="form" /></div>
      <details v-if="$slots.more" class="filter-more" :open="moreOpen" @toggle="moreOpen = ($event.target as HTMLDetailsElement).open">
        <summary>{{ t('filters.more') }}</summary>
        <div class="filter-grid"><slot name="more" :form="form" /></div>
      </details>
      <!-- Without scripts the form is sent by the browser: the sort and the page size travel with it. -->
      <template v-if="list.spec.sorts.length">
        <input v-if="list.sort.value !== list.spec.defaultSort || list.order.value !== list.spec.defaultOrder" type="hidden" name="sort" :value="list.sort.value" />
        <input v-if="list.sort.value !== list.spec.defaultSort || list.order.value !== list.spec.defaultOrder" type="hidden" name="order" :value="list.order.value" />
        <input v-if="list.limit.value !== 50" type="hidden" name="limit" :value="list.limit.value" />
      </template>
      <div class="filter-actions">
        <button class="button button-primary" type="submit">{{ t('filters.apply') }}</button>
        <NuxtLink v-if="count" class="button" :aria-current="undefined" :to="list.cleared.value">{{ t('filters.clear') }}</NuxtLink>
        <span class="status">{{ count ? t('filters.active', { count }) : t('filters.none') }}</span>
      </div>
    </form>
  </div>
</template>
