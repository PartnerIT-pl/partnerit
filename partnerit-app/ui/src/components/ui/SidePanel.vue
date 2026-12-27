<script setup lang="ts">
// A panel docked at the end of the main area, next to the terminals (approvals, sessions, synchronisation). It is a
// complementary landmark named by its heading. Opening it moves the keyboard into it (to the element marked
// `data-autofocus`, else its heading) unless `focusOnOpen` is false; Escape or the close button closes it, and the
// keyboard goes back to where it came from, or to the terminal. It stays in the DOM while closed (v-show). A panel longer
// than its room says that there is more below (`v-more`).
import { nextTick, ref, watch } from 'vue'
import Icon from './Icon.vue'
import { returnFocus } from '../../focus-return'
import { vMore } from '../../scroll-ends'

const props = withDefaults(
  defineProps<{
    id: string
    open: boolean
    title: string
    testid: string
    closeTestid: string
    closeLabel: string
    closeTip?: string
    focusOnOpen?: boolean
  }>(),
  { focusOnOpen: true, closeTip: undefined },
)
const emit = defineEmits<{ close: [] }>()
const root = ref<HTMLElement | null>(null)
let opener: HTMLElement | null = null

watch(
  () => props.open,
  async (open) => {
    if (open) {
      const active = document.activeElement as HTMLElement | null
      opener = active && !root.value?.contains(active) && active !== document.body ? active : null
      if (!props.focusOnOpen) return
      await nextTick()
      const target = root.value?.querySelector<HTMLElement>('[data-autofocus]') ?? root.value?.querySelector<HTMLElement>('h2')
      target?.focus()
      return
    }
    // Closed while it had the keyboard: give it back.
    const active = document.activeElement
    if (!active || active === document.body || root.value?.contains(active)) {
      const back = opener
      opener = null
      await nextTick()
      returnFocus(back)
    }
  },
)

function onEscape(e: KeyboardEvent): void {
  // Escape inside a dialog of the panel belongs to that dialog.
  if ((e.target as HTMLElement).closest('dialog')) return
  e.stopPropagation()
  emit('close')
}
</script>

<template>
  <aside
    v-show="open"
    :id="id"
    ref="root"
    v-more
    class="side-panel"
    data-region="side"
    :data-testid="testid"
    :aria-labelledby="`${id}-title`"
    @keydown.esc="onEscape"
  >
    <header class="panel-head">
      <h2 :id="`${id}-title`" tabindex="-1">{{ title }}</h2>
      <slot name="head" />
      <button
        v-tip="closeTip ?? closeLabel"
        type="button"
        class="btn btn-quiet btn-sm"
        :data-testid="closeTestid"
        @click="emit('close')"
      >
        <Icon name="x" />
        <span>{{ closeLabel }}</span>
      </button>
    </header>
    <div class="panel-body">
      <slot />
    </div>
  </aside>
</template>
