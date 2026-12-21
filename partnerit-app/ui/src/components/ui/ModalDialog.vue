<script setup lang="ts">
// A blocking question as a native modal <dialog> (ui-components/dialog). The parent mounts it only while the question
// is open (so "the element exists" means "the question is shown") and keys it by the question, so a new question is a
// new dialog. On mount: `showModal()`, which makes the rest of the page inert and focuses the element marked
// `autofocus`. Escape (or another close request) fires `cancel`, which is prevented and passed on: the parent decides.
// On unmount the dialog is closed first, so the browser returns focus; if focus is still lost (the element it came
// from is gone), it goes to the terminal that is shown. No role, no aria-modal, no focus trap, no Escape handler of
// our own: the platform does all of that.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { has } from '../../features'
import { modalClosed } from '../../notify'
import { watchScrollEnds } from '../../scroll-ends'
import { focusActiveTerminal } from '../../workspace'

const props = withDefaults(
  defineProps<{
    labelledby: string
    describedby?: string
    /** `any` also closes on a click outside (for harmless dialogs); `closerequest`: Escape only. */
    closedby?: 'any' | 'closerequest'
    /** A wider box, for content in columns. */
    wide?: boolean
    /** Another dialog stands in this one's place: it stays open, so the keyboard comes back to it, but it is not painted
     *  and no close request reaches it. Chromium gives one Escape to every dialog opened since the last key or click, so
     *  without that the Escape meant for the upper one closed this one too. */
    under?: boolean
  }>(),
  { closedby: 'closerequest', describedby: undefined, wide: false, under: false },
)
const emit = defineEmits<{
  /** The user asked to close (Escape, a click outside with `any`). */
  cancel: []
  /** The browser closed the dialog by itself without a cancel the page could stop. */
  dismissed: []
}>()

const el = ref<HTMLDialogElement | null>(null)
let opener: Element | null = null
let leaving = false
let pressedOutside = false
let stopWatching: (() => void) | null = null

onMounted(() => {
  const d = el.value!
  opener = document.activeElement
  if (typeof d.showModal === 'function') {
    // showModal refuses (InvalidStateError) a dialog in a state it cannot open from; a dialog that is mounted but not
    // shown would leave its question set and invisible (job-4sh4). Tried once more after the next frame, then shown
    // without the modal layer rather than not at all.
    try {
      d.showModal()
    } catch {
      requestAnimationFrame(() => {
        if (!d.isConnected || d.open) return
        try {
          d.showModal()
        } catch {
          d.setAttribute('open', '')
        }
      })
    }
  } else d.setAttribute('open', '')
  stopWatching = watchScrollEnds(d)
})

function onCancel(e: Event): void {
  e.preventDefault()
  emit('cancel')
}

function onClose(): void {
  if (!leaving) emit('dismissed')
}

// Light dismiss where `closedby` is missing: press and release both outside the dialog's box.
const outside = (e: PointerEvent) => {
  const r = el.value!.getBoundingClientRect()
  return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom
}
function onPointerDown(e: PointerEvent): void {
  pressedOutside = props.closedby === 'any' && !has('closedBy') && outside(e)
}
function onPointerUp(e: PointerEvent): void {
  if (pressedOutside && outside(e)) emit('cancel')
  pressedOutside = false
}

onBeforeUnmount(() => {
  leaving = true
  stopWatching?.()
  const d = el.value
  if (d?.open) d.close()
  modalClosed()
  const back = opener
  requestAnimationFrame(() => {
    const now = document.activeElement
    if (now && now !== document.body) return
    // The page's body is not a place to come back to: the dialog was opened while nothing had the keyboard.
    const usable = back instanceof HTMLElement && back !== document.body && back.isConnected && !back.closest('[inert], [hidden]') && back.getClientRects().length > 0
    if (usable) back.focus()
    else focusActiveTerminal()
  })
})
</script>

<template>
  <dialog
    ref="el"
    class="modal"
    :class="{ 'modal-wide': wide, 'modal-under': under }"
    :aria-labelledby="labelledby"
    :aria-describedby="describedby"
    :closedby="under ? 'none' : closedby"
    @cancel="onCancel"
    @close="onClose"
    @pointerdown="onPointerDown"
    @pointerup="onPointerUp"
  >
    <slot />
  </dialog>
</template>
