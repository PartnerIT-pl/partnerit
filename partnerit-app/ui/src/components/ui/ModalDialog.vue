<script setup lang="ts">
// A blocking question as a native modal <dialog> (ui-components/dialog). The parent mounts it only while the question
// is open (so "the element exists" means "the question is shown") and keys it by the question, so a new question is a
// new dialog. On mount: `showModal()`, which makes the rest of the page inert and focuses the element marked
// `autofocus`. Escape (or another close request) fires `cancel`, which is prevented and passed on: the parent decides.
// On unmount the dialog is closed first, so the browser returns focus; if focus is still lost (the element it came
// from is gone), it goes to the terminal that is shown. No role, no aria-modal, no focus trap, no Escape handler of
// our own: the platform does all of that.
//
// A dialog that goes away by itself while the person types in it does not hand their keys to what is under it: the
// keyboard rests first (keyboard-hold.ts; a question's own turn does the same in question-turn.ts). And a question that
// waits for the person to stop typing in this dialog is offered at its top, since a notification under it is not seen.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { has } from '../../features'
import { giveBack, hold, startHold } from '../../keyboard-hold'
import { withKeys } from '../../keyboard'
import { modalClosed } from '../../notify'
import { calmInDialog, calmWords, openers, openQuestion, waitsCalmly } from '../../question-turn'
import { watchScrollEnds } from '../../scroll-ends'
import { actOn, isTextField, sinceKey } from '../../typing'
import Icon from './Icon.vue'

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
    /** A question of the window: its key in the turn of the questions (question-turn.ts). */
    question?: string
  }>(),
  { closedby: 'closerequest', describedby: undefined, wide: false, under: false, question: undefined },
)
const emit = defineEmits<{
  /** The user asked to close (Escape, a click outside with `any`). */
  cancel: []
  /** The browser closed the dialog by itself without a cancel the page could stop. */
  dismissed: []
}>()

const { t, te } = useI18n()
const el = ref<HTMLDialogElement | null>(null)
const calm = computed(() => (waitsCalmly.value && !props.question && !props.under ? calmWords(t, te) : null))
let opener: Element | null = null
let leaving = false
let pressedOutside = false
let stopWatching: (() => void) | null = null

onMounted(() => {
  if (!props.question) calmInDialog.value++
  const d = el.value!
  opener = document.activeElement
  openers.set(d, opener)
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
  if (!props.question) calmInDialog.value--
  stopWatching?.()
  const d = el.value
  const now = document.activeElement
  const act = actOn(d)
  if (d && !props.question && !hold.active && d.contains(now) && isTextField(now) && !act.acted && act.typed && sinceKey() < 1500) {
    startHold({ typed: true, what: 'form', back: opener })
  }
  if (d?.open) d.close()
  modalClosed()
  const back = opener
  requestAnimationFrame(() => {
    const now = document.activeElement
    if (now && now !== document.body) return
    giveBack(back)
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
    :data-question="question"
    @cancel="onCancel"
    @close="onClose"
    @pointerdown="onPointerDown"
    @pointerup="onPointerUp"
  >
    <div v-if="calm" class="modal-notice" role="alert" data-testid="question-notice">
      <Icon name="question" />
      <p><strong>{{ t('prompt.calm.title', { kind: calm.title }) }}</strong><span v-if="calm.about">{{ ` ${calm.about}` }}</span></p>
      <button v-tip="withKeys(t('prompt.calm.open'), 'nextRegion')" type="button" class="btn btn-sm" data-testid="question-notice-open" aria-keyshortcuts="Control+F6" @click="openQuestion()">{{ t('prompt.calm.open') }}</button>
    </div>
    <slot />
  </dialog>
</template>
