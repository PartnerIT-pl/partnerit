<script setup lang="ts">
// Changes what a registered SSH core's link forwards to the jumphost (`core_set_forwarding`), from its row in the
// settings (CoresSetting.vue). A native modal dialog (ui-components/dialog) holding a form: the same fields as the
// registration (CoreForwardingFields.vue), filled with the core's settings, with the keyboard on the X11 choice in
// force; Save sends only what changed, Cancel and Escape change nothing. The change applies at the core's next link,
// which the dialog says before Save; the row then offers to link again at once when the window holds a link now.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow, type SetForwardingResult } from '../api'
import { coreErrorText, coreLabel } from '../cores'
import CoreForwardingFields, { type X11Choice } from './CoreForwardingFields.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{ core: CoreRow }>()
const emit = defineEmits<{ cancel: []; saved: [result: SetForwardingResult] }>()
const { t, te } = useI18n()

const before = {
  x11: (!props.core.forward_x11 ? 'off' : props.core.x11_trusted ? 'trusted' : 'untrusted') as X11Choice,
  agent: Boolean(props.core.forward_agent),
}
const x11 = ref<X11Choice>(before.x11)
const agent = ref(before.agent)
const busy = ref(false)
const problem = ref<string | null>(null)
const name = computed(() => coreLabel(t, props.core))

function cancel(): void {
  if (!busy.value) emit('cancel')
}

async function save(): Promise<void> {
  if (busy.value) return
  // Nothing changed: the dialog closes as Cancel would.
  if (x11.value === before.x11 && agent.value === before.agent) return emit('cancel')
  busy.value = true
  problem.value = null
  try {
    const change: { forwardAgent?: boolean; forwardX11?: boolean; x11Trusted?: boolean } = {}
    if (agent.value !== before.agent) change.forwardAgent = agent.value
    if (x11.value !== before.x11) {
      change.forwardX11 = x11.value !== 'off'
      if (x11.value !== 'off') change.x11Trusted = x11.value === 'trusted'
    }
    emit('saved', await coresApi.setForwarding(props.core.id, change))
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
    busy.value = false
  }
}
</script>

<template>
  <ModalDialog labelledby="core-forwarding-title" describedby="core-forwarding-text" @cancel="cancel" @dismissed="cancel">
    <form class="modal-body" data-testid="core-forwarding" :data-core="core.id" @submit.prevent="save()">
      <div class="modal-head">
        <Icon name="terminal" />
        <h2 id="core-forwarding-title"><PlainText :text="t('cores.forwarding.title', { name })" /></h2>
      </div>
      <!-- The fields scroll by themselves in a small window at a large text size; the buttons stay in view. -->
      <ScrollArea :label="t('cores.forwarding.title', { name })">
        <div class="stack">
          <p id="core-forwarding-text">{{ t('cores.forwarding.text') }}</p>
          <CoreForwardingFields v-model:x11="x11" v-model:agent="agent" id-base="core-forwarding" :legend="false" focus />
          <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="core-forwarding-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        </div>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" :disabled="busy" data-testid="core-forwarding-cancel" @click="cancel">{{ t('cores.remove.cancel') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy" data-testid="core-forwarding-save">{{ t('cores.forwarding.save') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
