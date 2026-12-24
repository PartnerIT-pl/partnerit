<script setup lang="ts">
// A text of any length that an agent wrote, quoted where the person decides about its request: drawn as plain text
// (PlainText.vue) in a box of its own height, so it never moves what the window itself says about the decision out of view.
// The box scrolls, and is a tab stop only while there is more in it (ScrollArea.vue does the same for a dialog's part).
import { onBeforeUnmount, onMounted, ref } from 'vue'
import PlainText from './PlainText.vue'

defineProps<{ text: string; label: string }>()
const el = ref<HTMLElement | null>(null)
const overflows = ref(false)
let sizes: ResizeObserver | null = null
const measure = () => {
  const e = el.value
  overflows.value = Boolean(e && e.scrollHeight > e.clientHeight + 1)
}
onMounted(() => {
  measure()
  if (typeof ResizeObserver !== 'function' || !el.value) return
  sizes = new ResizeObserver(measure)
  sizes.observe(el.value)
})
onBeforeUnmount(() => sizes?.disconnect())
</script>

<template>
  <div ref="el" class="agent-text" :tabindex="overflows ? 0 : undefined" :role="overflows ? 'group' : undefined" :aria-label="overflows ? label : undefined"><PlainText :text="text" lines /></div>
</template>
