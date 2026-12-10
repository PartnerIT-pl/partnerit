<script setup lang="ts">
// A state told by an icon and a word, with colour as the third cue (visual-design/color: never colour alone).
import Icon, { type IconName } from './Icon.vue'

defineProps<{ tone?: 'neutral' | 'info' | 'success' | 'warning' | 'danger'; icon?: IconName }>()
</script>

<template>
  <span class="badge" :data-tone="tone ?? 'neutral'">
    <Icon v-if="icon" :name="icon" />
    <slot />
  </span>
</template>
