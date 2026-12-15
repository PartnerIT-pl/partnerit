<script setup lang="ts">
// A sentence whose literals (commands, paths, names of variables) are code: the parts of code-parts.ts, inline.
import type { CodePart } from '../../code-parts.ts'

defineProps<{ parts: CodePart[] }>()
</script>

<template>
  <template v-for="(p, i) in parts" :key="i"><code v-if="p.code" class="core-literal">{{ p.text }}</code><template v-else>{{ p.text }}</template></template>
</template>
