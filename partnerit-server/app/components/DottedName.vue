<script setup lang="ts">
// A dotted technical name (the key of a fact, such as `svc.postgresql.version`): written as it is, in the type of
// identifiers, and allowed to break after a dot; one of its words breaks only when it is longer than a column.
const props = defineProps<{ value: string }>()
const parts = computed(() => props.value.split('.'))
</script>

<template>
  <code class="dotted"><template v-for="(part, index) in parts" :key="index"><span :class="{ nowrap: part.length <= 22 }"><PlainText :text="index < parts.length - 1 ? `${part}.` : part" /></span><wbr v-if="index < parts.length - 1" /></template></code>
</template>
