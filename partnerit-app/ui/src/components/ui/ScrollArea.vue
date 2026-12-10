<script setup lang="ts">
// A part of a dialog or panel that scrolls by itself while what is around it stays in view. It can take the keyboard
// (so the arrow keys scroll it in every WebView) only while it really overflows; otherwise it is not a tab stop.
import { onBeforeUnmount, onMounted, ref } from 'vue'

defineProps<{ label: string }>()
const el = ref<HTMLElement | null>(null)
const overflows = ref(false)
let observer: ResizeObserver | null = null

const measure = () => {
  const e = el.value
  overflows.value = Boolean(e && e.scrollHeight > e.clientHeight + 1)
}

onMounted(() => {
  measure()
  if (typeof ResizeObserver === 'function' && el.value) {
    observer = new ResizeObserver(measure)
    observer.observe(el.value)
    for (const child of el.value.children) observer.observe(child)
  }
})
onBeforeUnmount(() => observer?.disconnect())
</script>

<template>
  <div ref="el" class="modal-scroll" :tabindex="overflows ? 0 : undefined" :role="overflows ? 'group' : undefined" :aria-label="overflows ? label : undefined">
    <slot />
  </div>
</template>
