<script setup lang="ts">
// Where the keyboard goes when a question closes by itself while the person may be typing (keyboard-hold.ts): a small modal
// dialog that says so. It is on the page from the start, so it can take the keyboard before the question leaves. Its
// heading has the keyboard, not its button: Enter, as every other key, does nothing here. Escape and the button give the
// keyboard back.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { endHold, heldKey, hold, registerHold } from '../keyboard-hold'
import { waitingQuestions } from '../question-turn'
import Icon from './ui/Icon.vue'

const { t } = useI18n()
const el = ref<HTMLDialogElement | null>(null)
onMounted(() => registerHold(el.value))
onBeforeUnmount(() => registerHold(null))

function onKey(e: KeyboardEvent): void {
  if (['Tab', 'Escape', 'Shift', 'Control', 'Alt', 'Meta', 'AltGraph', 'CapsLock'].includes(e.key)) return
  const press = e.key === 'Enter' || e.key === ' '
  if (press && !e.repeat && (e.target as Element).closest('button')) return
  e.preventDefault()
  heldKey()
}
</script>

<template>
  <dialog
    ref="el"
    class="modal keyboard-hold"
    aria-labelledby="keyboard-hold-title"
    aria-describedby="keyboard-hold-text"
    data-hold
    data-testid="keyboard-hold"
    @cancel.prevent="endHold()"
    @close="endHold()"
    @keydown="onKey"
  >
    <div class="modal-body">
      <div class="modal-head">
        <Icon name="info" />
        <h2 id="keyboard-hold-title" tabindex="-1">{{ t(`keyboardHold.${hold.what}`) }}</h2>
      </div>
      <p id="keyboard-hold-text">{{ t(hold.typed ? 'keyboardHold.typed' : 'keyboardHold.text') }}</p>
      <p v-if="hold.active && waitingQuestions" class="field-hint" data-testid="keyboard-hold-waiting">{{ t('prompt.waiting', { n: waitingQuestions }) }}</p>
      <div class="actions">
        <button type="button" class="btn" data-testid="keyboard-hold-end" @click="endHold()">{{ t('keyboardHold.end') }}</button>
      </div>
    </div>
  </dialog>
</template>
