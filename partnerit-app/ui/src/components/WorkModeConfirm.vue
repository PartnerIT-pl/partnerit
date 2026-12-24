<script setup lang="ts">
// The question before the work mode changes (ui-components/dialog, the confirmation of a disruptive action): it names
// the new mode, says that every terminal, session and agent ends and that the application restarts, and says what
// happens to data. Cancel is the safe action: it has the keyboard when the dialog opens, and Escape cancels too. The
// two buttons are plain buttons outside any form, so Enter on anything else never confirms. After the confirmation
// the dialog shows the "restarting" state and has nothing to press: the window is about to close. If the application
// refuses the change, the question comes back with the reason.
import { nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WorkMode } from '../api'
import { changeWorkMode } from '../mode'
import { errorText } from '../text'
import RestartingState from './RestartingState.vue'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ mode: WorkMode }>()
const emit = defineEmits<{ cancel: [] }>()
const { t, te } = useI18n()
const restarting = ref(false)
const problem = ref<string | null>(null)
const cancelButton = ref<HTMLButtonElement | null>(null)

function cancel(): void {
  // Nothing can be taken back once the application is ending the work.
  if (!restarting.value) emit('cancel')
}

async function confirm(): Promise<void> {
  if (restarting.value) return
  problem.value = null
  restarting.value = true
  const refused = await changeWorkMode(props.mode)
  if (!refused) return
  restarting.value = false
  problem.value = errorText(t, te, refused)
  await nextTick()
  cancelButton.value?.focus()
}
</script>

<template>
  <ModalDialog labelledby="mode-confirm-title" describedby="mode-confirm-text" @cancel="cancel" @dismissed="cancel">
    <div class="modal-body" data-testid="mode-confirm" :data-mode="mode">
      <RestartingState v-if="restarting" :mode="mode" title-id="mode-confirm-title" text-id="mode-confirm-text" />
      <template v-else>
        <div class="modal-head">
          <Icon name="power" />
          <h2 id="mode-confirm-title" data-testid="mode-confirm-title">{{ t('mode.confirm.title', { mode: t(`mode.name.${mode}`) }) }}</h2>
        </div>
        <div id="mode-confirm-text" class="stack">
          <p>{{ t('mode.confirm.ends') }}</p>
          <p>{{ t('mode.confirm.data') }}</p>
          <p class="muted">{{ t(`mode.confirm.next.${mode}`) }}</p>
        </div>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="mode-confirm-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <div class="actions">
          <button ref="cancelButton" type="button" class="btn" autofocus data-testid="mode-confirm-cancel" @click="cancel">{{ t('mode.confirm.cancel') }}</button>
          <ApproveButton own class="btn btn-danger" data-testid="mode-confirm-ok" @approve="confirm()">{{ t('mode.confirm.ok') }}</ApproveButton>
        </div>
      </template>
    </div>
  </ModalDialog>
</template>
