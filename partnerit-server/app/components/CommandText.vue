<script setup lang="ts">
// The command a fact was read with, as it was written, line breaks included: its short words stay whole (wordsOf), and a character
// that is not seen stands as its code.
import { blockPieces } from '~/utils/excerpt-lines'

const props = defineProps<{ text: string }>()
const words = computed(() => wordsOf(props.text, true))
</script>

<template>
  <code class="command" dir="ltr"><template v-for="(word, i) in words" :key="i"><span v-if="word.short" class="word"><PlainText :text="word.text" /></span><PlainText v-else :pieces="blockPieces(word.text)" /></template></code>
</template>
