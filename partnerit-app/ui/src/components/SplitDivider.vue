<script setup lang="ts">
// The divider between two tabs shown together: a focusable separator (ARIA window splitter). The mouse, a finger or a pen
// drags it; the arrow keys move it, Home and End to its limits, Enter and a double click to the middle; Escape gives the
// keyboard back to the pane that is worked in. Its value is the first pane's share in per cent, and the words name both
// panes. Neither pane gets smaller than it can be used (split.ts).
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { clampShare, shareAt, shareLimits } from '../split'
import { tabTitle } from '../tab-name'
import { allTabs, focusActiveTerminal, shownKeys, split, splitLayout, widthsOf } from '../workspace'

/** The keyboard's step, as a share. */
const STEP = 0.02
const { t } = useI18n()
const el = ref<HTMLElement | null>(null)
const dragging = ref(false)

const direction = computed(() => (splitLayout.value === 'rows' ? 'rows' : 'columns'))
const widths = computed(() => widthsOf(split.pair))
const share = computed(() => clampShare(split.share, direction.value, split.room, widths.value))
const limits = computed(() => (split.room ? shareLimits(direction.value, split.room, widths.value) : { min: 0, max: 1 }))
const percent = (n: number) => Math.round(n * 100)
const words = computed(() => {
  const [first, second] = shownKeys.value.map((key) => allTabs().find((x) => x.key === key)).map((tab) => (tab ? tabTitle(t, tab) : ''))
  return t('split.dividerValue', { first, a: percent(share.value), second, b: 100 - percent(share.value) })
})
const rtl = () => getComputedStyle(el.value!).direction === 'rtl'

function move(e: PointerEvent): void {
  if (!dragging.value || !split.room || !el.value?.parentElement) return
  const box = el.value.parentElement.getBoundingClientRect()
  const at = direction.value === 'rows' ? e.clientY - box.top : rtl() ? box.right - e.clientX : e.clientX - box.left
  split.share = shareAt(at, direction.value, split.room, widths.value)
}
function press(e: PointerEvent): void {
  if (e.button !== 0) return
  // The keyboard stays where the person types; the pointer is followed also over a remote picture.
  e.preventDefault()
  el.value?.setPointerCapture(e.pointerId)
  dragging.value = true
}
function release(): void {
  dragging.value = false
}

function onKey(e: KeyboardEvent): void {
  if (e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return
  const [less, more] = direction.value === 'rows' ? ['ArrowUp', 'ArrowDown'] : rtl() ? ['ArrowRight', 'ArrowLeft'] : ['ArrowLeft', 'ArrowRight']
  if (e.key === less) split.share = clampShare(share.value - STEP, direction.value, split.room, widths.value)
  else if (e.key === more) split.share = clampShare(share.value + STEP, direction.value, split.room, widths.value)
  else if (e.key === 'Home') split.share = limits.value.min
  else if (e.key === 'End') split.share = limits.value.max
  else if (e.key === 'Enter') split.share = 0.5
  else if (e.key === 'Escape') focusActiveTerminal()
  else return
  e.preventDefault()
}
</script>

<template>
  <div
    id="split-divider"
    ref="el"
    v-tip="t('split.dividerTip')"
    class="split-divider"
    role="separator"
    tabindex="0"
    :aria-label="t('split.dividerLabel')"
    :aria-orientation="direction === 'rows' ? 'horizontal' : 'vertical'"
    :aria-valuenow="percent(share)"
    :aria-valuemin="percent(limits.min)"
    :aria-valuemax="percent(limits.max)"
    :aria-valuetext="words"
    :aria-controls="shownKeys.map((key) => `panel-${key}`).join(' ')"
    :data-dragging="dragging || undefined"
    data-testid="split-divider"
    @pointerdown="press"
    @pointermove="move"
    @pointerup="release"
    @pointercancel="release"
    @lostpointercapture="release"
    @dblclick="split.share = 0.5"
    @keydown="onKey"
  />
</template>
