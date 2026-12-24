<script setup lang="ts">
// The short question before the window opens the Windows session of a WSS core over Remote Desktop
// (WindowsSessionLine.vue). It says what the person cannot see from here: while the window holds the session, the
// computer's own screen shows the lock screen and nobody can work at that computer; someone who signs in there takes
// the session back and the connection closes. The password is asked in the next step (the RDP question).
//
// A confirmation that affects another person (ui-components/dialog): Cancel is the safe action and has the keyboard;
// Escape cancels; the buttons are outside any form, so Enter elsewhere never confirms.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreLabel, coreRow } from '../cores'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ core: string }>()
const emit = defineEmits<{ cancel: []; confirm: [] }>()
const { t } = useI18n()
const row = computed(() => coreRow(props.core))
const computer = computed(() => row.value?.host ?? props.core)
const account = computed(() => row.value?.account ?? '')
</script>

<template>
  <ModalDialog labelledby="windows-session-confirm-title" describedby="windows-session-confirm-text" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <div class="modal-body" data-testid="windows-session-confirm" :data-core="core">
      <div class="modal-head">
        <Icon name="monitor" />
        <h2 id="windows-session-confirm-title">{{ t('windowsSession.confirm.title') }}</h2>
      </div>
      <ScrollArea :label="t('windowsSession.confirm.scroll')">
        <div id="windows-session-confirm-text" class="stack">
          <p>{{ t('windowsSession.confirm.signIn', { computer, account, core: coreLabel(t, row) }) }}</p>
          <p class="message" data-tone="warning"><Icon name="lock" /><span>{{ t('windowsSession.confirm.lockScreen') }}</span></p>
          <p class="field-hint">{{ t('windowsSession.confirm.closes') }}</p>
        </div>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" autofocus data-testid="windows-session-confirm-cancel" @click="emit('cancel')">{{ t('windowsSession.confirm.cancel') }}</button>
        <ApproveButton own class="btn btn-primary" data-testid="windows-session-confirm-ok" @approve="emit('confirm')">{{ t('windowsSession.confirm.ok') }}</ApproveButton>
      </div>
    </div>
  </ModalDialog>
</template>
