<script setup lang="ts">
// A dotted technical name (the key of a fact, such as `svc.postgresql.version`): written as it is, in the type of
// identifiers, and allowed to break after a dot, never inside one of its words.
const props = defineProps<{ value: string }>()
const parts = computed(() => props.value.split('.'))
</script>

<template>
  <code class="dotted"><template v-for="(part, index) in parts" :key="index">{{ part }}<template v-if="index < parts.length - 1">.<wbr /></template></template></code>
</template>
