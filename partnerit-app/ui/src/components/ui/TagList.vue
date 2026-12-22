<script setup lang="ts">
// Several short values shown side by side as small tags (system groups of a system; later the resource groups of a
// cloud scope). Display only; TokenField.vue edits such a list with the same tags.
defineProps<{ values: readonly string[]; label?: string; testid?: string }>()
</script>

<template>
  <ul class="tag-list" :aria-label="label" :data-testid="testid">
    <li v-for="v in values" :key="v" class="tag">{{ v }}</li>
  </ul>
</template>
