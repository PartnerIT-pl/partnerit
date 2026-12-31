<script setup lang="ts">
// A fact's key as code. A line breaks after its dots, underscores and slashes, inside a word only when one word is wider than
// the line.
import { keyParts } from '../kb-fact-text'

defineProps<{ name: string }>()
</script>

<template>
  <code class="fact-key"><template v-for="(p, i) in keyParts(name)" :key="i">{{ p }}<wbr /></template></code>
</template>
