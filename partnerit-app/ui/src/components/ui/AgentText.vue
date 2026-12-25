<script setup lang="ts">
// A text of any length that an agent wrote, quoted where the person decides about its request: drawn as plain text
// (PlainText.vue) in a box of its own height, so it never moves what the window itself says about the decision out of view.
// Empty lines in a row are shown as one: a gap as high as the box would look like the end of the text and hide what follows it.
// The box scrolls, and is a tab stop only while there is more in it (ScrollArea.vue does the same for a dialog's part);
// then it also says that there is more.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { vMore } from '../../scroll-ends'
import PlainText from './PlainText.vue'

const props = defineProps<{ text: string; label: string }>()
const shown = computed(() => props.text.replace(/\r\n?/g, '\n').replace(/\n(?:[ \t\u00a0]*\n){2,}/g, '\n\n'))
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
  <div ref="el" v-more class="agent-text" :tabindex="overflows ? 0 : undefined" :role="overflows ? 'group' : undefined" :aria-label="overflows ? label : undefined"><PlainText :text="shown" lines /></div>
</template>
