<script setup lang="ts">
// One icon of app/utils/icons.ts. Decoration by default (hidden from a screen reader); with `label` it is an image
// with that name, for the rare icon that stands without words next to it.
import { ICONS, type IconName } from '~/utils/icons'

const props = defineProps<{ name: IconName; label?: string }>()
const shapes = computed(() => ICONS[props.name])
</script>

<template>
  <svg class="icon" viewBox="0 0 16 16" focusable="false" :role="label ? 'img' : undefined" :aria-label="label" :aria-hidden="label ? undefined : 'true'">
    <component :is="shape[0]" v-for="(shape, index) in shapes" :key="index" v-bind="shape[1]" />
  </svg>
</template>
