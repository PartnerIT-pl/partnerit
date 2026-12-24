<script setup lang="ts">
// A text that comes from an agent, a host, a page or another window, where a decision is made about it: a character that
// is not seen or that turns the direction of the text is drawn as its code ("U+202E"), so the text reads as what it is
// (excerpt-lines.ts). Line breaks stay in a text of several lines (`lines`); elsewhere they are codes too.
import { computed } from 'vue'
import { pieces, type Piece } from '../../excerpt-lines'

const props = withDefaults(defineProps<{ text: string | null | undefined; lines?: boolean }>(), { lines: false })
const parts = computed<Piece[]>(() => {
  const text = props.text ?? ''
  if (!props.lines) return pieces(text)
  return text.split(/\r?\n/).flatMap((line, i) => [...(i ? [{ text: '\n' }] : []), ...pieces(line)])
})
</script>

<template><template v-for="(p, i) in parts" :key="i"><span v-if="p.code" class="unseen">{{ p.text }}</span><template v-else>{{ p.text }}</template></template></template>
