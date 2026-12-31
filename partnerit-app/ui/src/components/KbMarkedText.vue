<script setup lang="ts">
// A text of the knowledge base (a fact's value, a note) as text only, with the markers of detected secrets set apart, so a
// marker is not read as a part of what was written.
import { markedParts } from '../kb-fact-text'

defineProps<{ text: string }>()
</script>

<template>
  <template v-for="(p, i) in markedParts(text)" :key="i"><span v-if="p.marker" class="redacted">{{ p.text }}</span><template v-else>{{ p.text }}</template></template>
</template>
