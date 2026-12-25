<script setup lang="ts">
// The question before PowerShell is started in an RDP session (PowerShellPanel.vue, the sessions panel). It is asked every time,
// because the start types into the desktop, which is not in view here; and for one that runs or hangs it says first what is
// lost. Without control the start takes it, as the button of the bar does, and says so. Cancel has the keyboard.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { PowerShellView } from '../api'
import { stateWords } from '../powershell-text'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ host: string; view: PowerShellView; core: string | null; takesControl: boolean }>()
const emit = defineEmits<{ cancel: []; confirm: [] }>()
const { t } = useI18n()
/** There is one already, and something in it to lose. */
const replaces = computed(() => ['idle', 'busy', 'not_answering'].includes(props.view.state))
</script>

<template>
  <ModalDialog labelledby="powershell-start-title" describedby="powershell-start-text" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <div class="modal-body" data-testid="powershell-start" :data-replaces="replaces || undefined">
      <div class="modal-head">
        <Icon name="terminal" />
        <h2 id="powershell-start-title">{{ t(replaces ? 'powershell.start.titleNew' : 'powershell.start.title', { host }) }}</h2>
      </div>
      <ScrollArea :label="t('powershell.start.scroll')">
        <div id="powershell-start-text" class="stack">
          <template v-if="replaces">
            <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('powershell.start.lost') }}</span></p>
            <p v-if="view.state === 'busy'"><PlainText :text="t('powershell.start.busy', { state: stateWords(t, view, core) })" /></p>
          </template>
          <p>{{ t('powershell.start.types') }}</p>
          <p v-if="takesControl" data-testid="powershell-start-control">{{ t('powershell.start.control') }}</p>
        </div>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" autofocus data-testid="powershell-start-cancel" @click="emit('cancel')">{{ t('sessions.confirm.cancel') }}</button>
        <ApproveButton own class="btn" :class="replaces ? 'btn-danger' : 'btn-primary'" data-testid="powershell-start-ok" @approve="emit('confirm')">{{
          t(takesControl ? 'powershell.start.okControl' : replaces ? 'powershell.start.okNew' : 'powershell.start.ok')
        }}</ApproveButton>
      </div>
    </div>
  </ModalDialog>
</template>
