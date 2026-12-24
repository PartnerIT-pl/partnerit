<script setup lang="ts">
// A sentence whose literals (commands, paths, names of variables) are code: the parts of code-parts.ts, inline. A short
// name goes to the next line whole; only what is longer than a line breaks.
import type { CodePart } from '../../code-parts.ts'

defineProps<{ parts: CodePart[] }>()
</script>

<template>
  <template v-for="(p, i) in parts" :key="i"><code v-if="p.code" class="core-literal" :data-word="p.text.length <= 32 && !p.text.includes('/') ? '' : undefined">{{ p.text }}</code><template v-else>{{ p.text }}</template></template>
</template>
