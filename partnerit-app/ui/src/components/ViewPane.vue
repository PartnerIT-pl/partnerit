<script setup lang="ts">
// The place of one view (Audit, Incidents, Issues, Systems) in the work area: all of it while the view is shown alone, or one
// of two panes, with the same head over it as over a terminal. The view is the same component in both; its layout follows the
// pane's width (`@container pane`, kb.css and issues.css).
import type { ViewName } from '../workspace'

defineProps<{ page: ViewName; shown: boolean }>()
</script>

<template>
  <div v-show="shown" class="view-pane" :data-testid="`view-pane-${page}`">
    <slot name="head" />
    <slot />
  </div>
</template>
