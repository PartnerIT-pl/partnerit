<script setup lang="ts">
// A menu that opens at a point (ui-components/context-menu): where the pointer is, or under what has the keyboard. It has
// no button to be anchored to, so this script keeps it inside the window; its keyboard is the one of the other menus
// (MenuButton.vue). The keyboard goes back to where it was when it closes. Under an open modal dialog the rest of the
// page is inert, so the menu is put into that dialog. The popover is a manual one: Linux and macOS open the menu as the
// button goes down, and an automatic popover would be closed by the same button coming up beside it.
import { nextTick, onBeforeUnmount, ref } from 'vue'
import { has } from '../../features'
import { toLetter, useRoving } from '../../roving'

defineProps<{ label: string; testid: string }>()
const emit = defineEmits<{ closed: [] }>()
const menu = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const open = ref(false)
const home = ref<Element>(document.body)
const native = has('popover')
let from: HTMLElement | null = null
const { items } = useRoving(list, { items: '[data-menu-item]', orientation: 'vertical' })

const outside = (e: Event) => !menu.value?.contains(e.target as Node) && close(false)
async function show(x: number, y: number): Promise<void> {
  from = document.activeElement as HTMLElement | null
  home.value = [...document.querySelectorAll('dialog[open]')].filter((d) => d.matches(':modal')).pop() ?? document.body
  open.value = true
  await nextTick()
  const m = menu.value
  if (!m) return
  if (native) m.showPopover()
  document.addEventListener('pointerdown', outside, true)
  const { clientWidth, clientHeight } = document.documentElement
  m.style.left = `${Math.round(Math.max(4, Math.min(x, clientWidth - m.offsetWidth - 4)))}px`
  m.style.top = `${Math.round(Math.max(4, y + m.offsetHeight > clientHeight - 4 ? Math.min(y, clientHeight) - m.offsetHeight : y))}px`
  items()[0]?.focus()
}
function close(restore = true): void {
  if (!open.value) return
  if (restore && from?.isConnected) from.focus()
  document.removeEventListener('pointerdown', outside, true)
  open.value = false
  emit('closed')
}
function onKey(e: KeyboardEvent): void {
  if (e.key === 'Escape') {
    e.preventDefault()
    e.stopPropagation()
    close()
  } else if (e.key === 'Tab') close()
  else toLetter(e, items())
}
onBeforeUnmount(() => document.removeEventListener('pointerdown', outside, true))
defineExpose({ show, close, isOpen: () => open.value })
</script>

<template>
  <Teleport :to="home">
    <div v-if="open" ref="menu" class="menu menu-point" :popover="native ? 'manual' : undefined" :data-testid="testid" @keydown="onKey" @contextmenu.prevent>
      <div ref="list" role="menu" :aria-label="label"><slot /></div>
    </div>
  </Teleport>
</template>
