<script setup lang="ts">
// A small panel under a button (ui-atoms/viewport-aware-dropdowns): `popover="auto"` (light dismiss, Escape) placed
// with anchor positioning, flipping when there is no room. Without popover support it is a hidden element that this
// script shows, places under the button and closes on Escape or a click outside. Its content stays in the DOM while
// closed. Not a menu: no menu roles, Tab moves through its controls.
import { nextTick, onBeforeUnmount, ref } from 'vue'
import { has } from '../../features'

/** `labelledby`: the id of a visible label; the button is then named by that label followed by its own text. */
const props = defineProps<{ id: string; buttonClass?: string; buttonTestid?: string; labelledby?: string }>()
const button = ref<HTMLButtonElement | null>(null)
const panel = ref<HTMLElement | null>(null)
const open = ref(false)
const native = has('popover')
const anchored = native && has('anchorPositioning')

function place(): void {
  if (anchored) return
  const b = button.value?.getBoundingClientRect()
  const p = panel.value
  if (!b || !p) return
  const width = p.offsetWidth
  const left = Math.max(4, Math.min(b.left, document.documentElement.clientWidth - width - 4))
  const below = b.bottom + 4
  const fits = below + p.offsetHeight < document.documentElement.clientHeight
  p.style.insetInlineStart = `${Math.round(left)}px`
  p.style.insetBlockStart = `${Math.round(fits ? below : Math.max(4, b.top - p.offsetHeight - 4))}px`
  p.style.insetInlineEnd = 'auto'
  p.style.insetBlockEnd = 'auto'
}

function outside(e: PointerEvent): void {
  const target = e.target as Node
  if (!panel.value?.contains(target) && !button.value?.contains(target)) hide()
}

function show(): void {
  if (native) {
    panel.value?.showPopover()
    return
  }
  open.value = true
  void nextTick(place)
  document.addEventListener('pointerdown', outside, true)
}

function hide(): void {
  if (native) {
    if (panel.value?.matches(':popover-open')) panel.value.hidePopover()
    return
  }
  open.value = false
  document.removeEventListener('pointerdown', outside, true)
}

function onToggle(e: Event): void {
  open.value = (e as ToggleEvent).newState === 'open'
  if (open.value) place()
}

function onKey(e: KeyboardEvent): void {
  if (e.key !== 'Escape' || native || !open.value) return
  e.preventDefault()
  e.stopPropagation()
  hide()
  button.value?.focus()
}

onBeforeUnmount(() => document.removeEventListener('pointerdown', outside, true))
defineExpose({ hide })
void props
</script>

<template>
  <span class="popover-anchor" :style="{ anchorName: `--${id}` }" @keydown="onKey">
    <button
      :id="`${id}-button`"
      ref="button"
      type="button"
      :aria-labelledby="labelledby ? `${labelledby} ${id}-button` : undefined"
      :class="buttonClass ?? 'btn'"
      :data-testid="buttonTestid"
      :aria-expanded="open"
      :aria-controls="id"
      @click="open ? hide() : show()"
    >
      <slot name="button" />
    </button>
    <div
      :id="id"
      ref="panel"
      class="popover-panel"
      :style="{ positionAnchor: `--${id}` }"
      :popover="native ? 'auto' : undefined"
      :hidden="native ? undefined : !open"
      @toggle="onToggle"
    >
      <slot />
    </div>
  </span>
</template>
