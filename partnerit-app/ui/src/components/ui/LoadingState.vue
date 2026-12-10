<script setup lang="ts">
// Something is being read: an indeterminate <progress> drawn as a ring (ui-components/spinner), named for assistive
// technology, and an optional visible line. It is not announced as "loading" through a live region.
defineProps<{ label: string; text?: string }>()
</script>

<template>
  <div class="loading">
    <progress class="spinner" :aria-label="label"></progress>
    <span v-if="text">{{ text }}</span>
  </div>
</template>
