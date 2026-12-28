<script setup lang="ts">
// The icon of a tab's state, on the tab and beside its words in the lists of tabs. An agent at work has three bars, a sign of its own:
// the ring that turns means loading or connecting in this window, and three dots would stand beside the "…" of a title
// that is cut. The bars rise and fall one after another, slowly, and only by `transform`, so the compositor draws them and many
// agents cost no more than one. With reduced motion they stand still, each at a height of its own.
import { ref, watch } from 'vue'
import Icon, { type IconName } from './Icon.vue'

defineProps<{ name: IconName | 'working' }>()
const bars = ref<HTMLElement | null>(null)
// All agents in step, whenever each began: every animation counts from the start of the page.
watch(bars, (el) => {
  for (const a of el?.getAnimations?.({ subtree: true }) ?? []) a.startTime = 0
})
</script>

<template>
  <span v-if="name === 'working'" ref="bars" class="working-bars" aria-hidden="true"><i /><i /><i /></span>
  <Icon v-else :name="name" />
</template>
