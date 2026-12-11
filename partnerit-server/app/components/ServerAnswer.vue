<script setup lang="ts">
// The server's short message for a request it did not accept, set off from the page's own sentence. A refusal the
// catalogue knows (by its code) is shown in the visitor's language; any other is shown as the server wrote it, marked
// as English.
import type { ServerRefusal } from '~/utils/server-answer'

const props = defineProps<{ refusal: ServerRefusal | string | null | undefined }>()
const { t, n } = useI18n()
const answer = computed(() => serverAnswer(props.refusal))
/** Numbers in the visitor's way of writing them; names of parameters and lists of values as they are. */
const params = computed(() => Object.fromEntries(Object.entries(answer.value?.params ?? {}).map(([name, value]) => [name, /^-?\d+$/.test(value) ? n(Number(value)) : value])))
</script>

<template>
  <p v-if="answer?.key" class="server-answer" data-answer="known">{{ t(answer.key, params) }}</p>
  <p v-else-if="answer" class="server-answer" lang="en" data-answer="server">{{ answer.text }}</p>
</template>
