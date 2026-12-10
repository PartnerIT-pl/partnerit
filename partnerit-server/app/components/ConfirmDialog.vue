<script setup lang="ts">
// The question before an action that cannot be taken back (revoking a device, deleting a user, a new invitation that
// resets an account). A native modal dialog: the browser keeps the focus inside, Escape cancels, and the focus returns
// to the button that opened it. It opens on the safe answer.
import type { ConfirmQuestion } from '~/utils/confirm'

const { t } = useI18n()
const id = useId()
const element = ref<HTMLDialogElement | null>(null)
const question = ref<ConfirmQuestion>({ title: '', text: '', confirm: '' })
let answer: ((confirmed: boolean) => void) | null = null

/** Asks; resolves true only when the visitor chose the action. */
function ask(next: ConfirmQuestion): Promise<boolean> {
  question.value = next
  const dialog = element.value
  if (!dialog || typeof dialog.showModal !== 'function') return Promise.resolve(window.confirm(`${next.title}\n\n${next.text}`))
  dialog.returnValue = ''
  return new Promise((resolve) => {
    answer = resolve
    void nextTick(() => dialog.showModal())
  })
}

function closed() {
  answer?.(element.value?.returnValue === 'confirm')
  answer = null
}

defineExpose({ ask })
</script>

<template>
  <dialog ref="element" class="dialog" :aria-labelledby="id" @close="closed">
    <form method="dialog" class="dialog-body">
      <h2 :id="id">{{ question.title }}</h2>
      <p>{{ question.text }}</p>
      <div class="dialog-actions">
        <button class="button" value="cancel" autofocus>{{ t('common.cancel') }}</button>
        <button class="button" :class="question.danger ? 'button-danger' : 'button-primary'" value="confirm">{{ question.confirm }}</button>
      </div>
    </form>
  </dialog>
</template>
