<script setup lang="ts">
// A text that comes from an agent, a host, a page or another window, where a decision is made about it: a character that
// is not seen or that turns the direction of the text is drawn as its code ("U+202E"), so the text reads as what it is
// (excerpt-lines.ts). Line breaks stay in a text of several lines (`lines`); elsewhere they are codes too. A short name with
// a hyphen in it (an agent's id, a host, an option of a command) is marked, so a question keeps it on one line (`.whole`).
import { computed } from 'vue'
import { pieces, type Piece } from '../../excerpt-lines'

const props = withDefaults(defineProps<{ text: string | null | undefined; lines?: boolean }>(), { lines: false })
const parts = computed<(Piece & { whole?: true })[]>(() => {
  const text = props.text ?? ''
  const found = props.lines ? text.split(/\r?\n/).flatMap((line, i) => [...(i ? [{ text: '\n' }] : []), ...pieces(line)]) : pieces(text)
  return found.flatMap((p) => (p.code || !p.text.includes('-') ? [p] : names(p.text)))
})
/** The longest name that is kept whole: a longer one, or a path, breaks where it must. */
const SHORT = 36
function names(text: string): (Piece & { whole?: true })[] {
  const out: (Piece & { whole?: true })[] = []
  for (const word of text.split(/(\s+)/)) {
    const whole = word.length <= SHORT && /[^\s-]-+[^\s-]|^-+[^\s-]/.test(word) && !/[/\\]/.test(word)
    const last = out[out.length - 1]
    if (whole) out.push({ text: word, whole })
    else if (last && !last.whole) last.text += word
    else if (word) out.push({ text: word })
  }
  return out
}
</script>

<template><template v-for="(p, i) in parts" :key="i"><span v-if="p.code" class="unseen">{{ p.text }}</span><span v-else-if="p.whole" class="whole">{{ p.text }}</span><template v-else>{{ p.text }}</template></template></template>
