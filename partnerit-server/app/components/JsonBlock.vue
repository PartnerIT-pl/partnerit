<script setup lang="ts">
// A record as the station wrote it, shown as indented JSON. Long lines scroll inside the block, so the block can take
// the keyboard focus and is named for a screen reader.
const props = defineProps<{ value: unknown; label: string }>()
const text = computed(() => JSON.stringify(props.value, null, 2))
</script>

<template>
  <pre class="code-block" tabindex="0" role="region" :aria-label="label"><code>{{ text }}</code></pre>
</template>
