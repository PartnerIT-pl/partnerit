<script setup lang="ts">
// A button that approves something an agent, a page or another machine asked for. It waits for a moment before it takes a
// click or a key (settle.ts), and a key held down never presses it. `after` names what it approves: when that changes, it
// waits again. The rest (class, test id, `disabled`) is the button's own; it emits `approve`, never a bare click.
import { ref, watch } from 'vue'
import { useSettled } from '../../settle'

const props = withDefaults(defineProps<{ after?: string; /** The answer is on its way. */ busy?: boolean }>(), { after: '', busy: false })
const emit = defineEmits<{ approve: [] }>()
const el = ref<HTMLButtonElement | null>(null)
const { ready, settled, restart } = useSettled(el)
watch(() => props.after, restart, { flush: 'sync' })

function press(): void {
  if (settled() && !props.busy) emit('approve')
}
function onKey(e: KeyboardEvent): void {
  if (e.repeat && (e.key === 'Enter' || e.key === ' ')) e.preventDefault()
}
</script>

<template>
  <button ref="el" type="button" :aria-disabled="!ready || busy" :data-settling="!ready || undefined" @click="press()" @keydown="onKey"><slot /></button>
</template>
