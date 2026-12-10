<script setup lang="ts">
// A state as a small label: an icon and the words of the state, on a tint. `group` and `value` pick the look
// (app/utils/states.ts) and the words (catalogue entry `<group>.<value>`); the slot replaces the words when a view
// needs more than the bare state ("Broken at record 4").
const props = defineProps<{ group: string; value: string | null | undefined; plain?: boolean }>()
const label = useLabel()
const look = computed(() => lookOf(props.group, props.value))
</script>

<template>
  <span :class="plain ? ['state-text', `tone-${look.tone}`] : ['badge', look.tone === 'neutral' ? '' : `badge-${look.tone}`]">
    <AppIcon :name="look.icon" />
    <span><slot>{{ label(group, value) }}</slot></span>
  </span>
</template>
