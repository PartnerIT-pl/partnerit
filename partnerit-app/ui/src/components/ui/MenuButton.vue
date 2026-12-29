<script setup lang="ts">
// A button that opens a menu (ui-components/menu): the shared part of the row menus (RowMenu.vue), the list of tabs, the
// Menu and the "+" of the top bar, and the menu of cores. The items are the slot's `[data-menu-item]` elements; they stay in the DOM while
// the menu is closed. What stands over the items and is none of them (who is signed in) goes into the slot `head`.
// Keyboard: Enter, Space and Arrow Down open it on the checked item or the first one, Arrow Up on the last; in it the
// arrows go round, Home and End go to the ends, a letter goes to the next item that starts with it, Escape closes it
// and gives the keyboard back to the button, Tab closes it and goes on from the button.
// It is a `popover="auto"` at its button with anchor positioning, flipping at the window's edges. Without popover
// support this script opens, places and closes it: on Escape, Tab, a press outside, and when what is under it scrolls.
import { onBeforeUnmount, ref, useId } from 'vue'
import { has } from '../../features'
import { toLetter, useRoving } from '../../roving'

const props = withDefaults(
  defineProps<{
    /** The button's tooltip. */
    tip: string
    /** The button's accessible name, when its content is not one. */
    label?: string
    buttonClass?: string
    buttonTestid?: string
    menuTestid?: string
    /** Ids of their own, where other code finds the button or the menu by them. */
    buttonId?: string
    menuId?: string
    menuClass?: string
    /** Further attributes of the button (`data-*`). */
    buttonAttrs?: Record<string, unknown>
    /** The menu opens over its button (the status bar); with a `menuClass` whose style says so too. */
    above?: boolean
    /** The menu starts at the button's start edge and not at its end: for a button at the window's start. */
    fromStart?: boolean
    /** Nothing to choose now: the button stays, takes the keyboard, and its tooltip says why. */
    disabled?: boolean
  }>(),
  { label: undefined, buttonClass: 'btn', buttonTestid: undefined, menuTestid: undefined, buttonId: undefined, menuId: undefined, menuClass: undefined, buttonAttrs: undefined, above: false, fromStart: false, disabled: false },
)
const emit = defineEmits<{ open: [] }>()
// Also the menu's anchor name, so every menu hangs under its own button.
const id = `menu-${useId()}`
const button = ref<HTMLButtonElement | null>(null)
const menu = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const open = ref(false)
const native = has('popover')
const anchored = native && has('anchorPositioning')

const { items } = useRoving(list, { items: '[data-menu-item]', orientation: 'vertical' })

function place(): void {
  const b = button.value?.getBoundingClientRect()
  const m = menu.value
  if (anchored || !b || !m) return
  const { clientWidth, clientHeight } = document.documentElement
  const below = b.bottom + 4
  const over = b.top - m.offsetHeight - 4
  const fits = below + m.offsetHeight <= clientHeight - 4
  const top = props.above ? (over >= 4 || !fits ? Math.max(4, over) : below) : fits ? below : Math.max(4, over)
  m.style.insetBlockStart = `${Math.round(top)}px`
  m.style.insetBlockEnd = 'auto'
  if (props.fromStart) {
    m.style.insetInlineStart = `${Math.round(Math.max(4, Math.min(b.left, clientWidth - m.offsetWidth - 4)))}px`
    m.style.insetInlineEnd = 'auto'
    return
  }
  m.style.insetInlineEnd = `${Math.round(Math.max(4, Math.min(clientWidth - b.right, clientWidth - m.offsetWidth - 4)))}px`
  m.style.insetInlineStart = 'auto'
}

const outside = (e: Event) => {
  const target = e.target as Node
  if (!menu.value?.contains(target) && !button.value?.contains(target)) close(false)
}
const scrolled = (e: Event) => {
  if (!menu.value?.contains(e.target as Node)) close(false)
}
function listen(on: boolean): void {
  if (native && anchored) return
  const set = on ? document.addEventListener : document.removeEventListener
  if (!native) set.call(document, 'pointerdown', outside, true)
  set.call(document, 'scroll', scrolled, true)
}

function show(at: 'first' | 'last' = 'first'): void {
  if (open.value || props.disabled) return
  if (native) menu.value?.showPopover()
  else menu.value?.removeAttribute('hidden')
  open.value = true
  emit('open')
  place()
  listen(true)
  const all = items()
  const checked = all.find((el) => el.getAttribute('aria-checked') === 'true')
  ;(at === 'last' ? all[all.length - 1] : (checked ?? all[0]))?.focus()
}

/** `restore`: the keyboard goes back to the button. */
function close(restore = true): void {
  if (!open.value) return
  // First, so that closing never leaves the keyboard on an item that is gone.
  if (restore) button.value?.focus()
  open.value = false
  listen(false)
  if (native && menu.value?.matches(':popover-open')) menu.value.hidePopover()
  // By hand as it was shown: opened and closed within one tick, the binding below sees no change.
  if (!native) menu.value?.setAttribute('hidden', '')
}

/** The browser closed it (a press outside). */
function onToggle(e: Event): void {
  if ((e as ToggleEvent).newState === 'closed') close(false)
}

function onButtonKey(e: KeyboardEvent): void {
  if (open.value || e.ctrlKey || e.altKey || e.metaKey || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return
  // The button may stand in a toolbar, whose arrow keys are Left and Right.
  e.preventDefault()
  show(e.key === 'ArrowUp' ? 'last' : 'first')
}

function onMenuKey(e: KeyboardEvent): void {
  if (e.key === 'Escape') {
    // Not the Escape of the panel or the view the menu stands in.
    e.preventDefault()
    e.stopPropagation()
    close()
  } else if (e.key === 'Tab') {
    close()
  } else toLetter(e, items())
}

onBeforeUnmount(() => listen(false))
defineExpose({ close })
</script>

<template>
  <span class="menu-anchor" :style="{ anchorName: `--${id}` }">
    <button
      :id="buttonId ?? `${id}-button`"
      ref="button"
      v-tip="tip"
      type="button"
      :class="buttonClass"
      aria-haspopup="menu"
      :aria-expanded="open"
      :aria-controls="menuId ?? id"
      :aria-label="label"
      :aria-disabled="disabled || undefined"
      :data-testid="buttonTestid"
      v-bind="buttonAttrs"
      @click="open ? close() : show()"
      @keydown="onButtonKey"
    >
      <slot name="button" />
    </button>
    <div
      :id="menuId ?? id"
      ref="menu"
      class="menu"
      :class="[menuClass, { 'menu-from-start': fromStart }]"
      :style="{ positionAnchor: `--${id}` }"
      :popover="native ? 'auto' : undefined"
      :hidden="native ? undefined : !open"
      :data-testid="menuTestid"
      @toggle="onToggle"
      @keydown="onMenuKey"
    >
      <slot name="head" />
      <div ref="list" role="menu" :aria-labelledby="buttonId ?? `${id}-button`"><slot /></div>
    </div>
  </span>
</template>
