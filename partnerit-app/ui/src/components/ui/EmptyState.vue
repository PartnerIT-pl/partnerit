<script setup lang="ts">
// Nothing to show yet: an icon, one sentence and, when there is one, the way forward. The sentence carries the test
// hook, so its text is exactly the catalogue's.
import Icon, { type IconName } from './Icon.vue'

defineProps<{ icon: IconName; testid?: string }>()
</script>

<template>
  <div class="empty-state">
    <Icon :name="icon" />
    <p class="empty-state-title" :data-testid="testid"><slot /></p>
    <p v-if="$slots.hint" class="field-hint"><slot name="hint" /></p>
    <div v-if="$slots.action" class="actions"><slot name="action" /></div>
  </div>
</template>
