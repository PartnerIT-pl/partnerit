<script setup lang="ts">
// The question before "End all and stop" (`core_end_all_and_stop`), opened from a linked core's row in the settings
// (CoresSetting.vue). A confirmation of a destructive action (ui-components/dialog): it names the core, lists what
// ends (agents, terminals and SSH sessions, RDP, VNC and web sessions, display sessions, commands waiting for
// approval) and says that the core then stops and is not linked again until the person tries again. Cancel is the safe
// action and has the keyboard; Escape cancels; the buttons are outside any form, so Enter elsewhere never confirms.
// While the core works nothing can be pressed and Escape waits.
//
// Only the window the core is linked to now may stop it: the core refuses another (`not_current_window`), and the
// dialog then says so and stays open, with the keyboard on Cancel.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow, type EndAllAndStopResult } from '../api'
import { coreAddress, coreErrorText, namedText } from '../cores'
import { runningNames } from '../agent-programs'
import { displaysOf } from '../services'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ core: CoreRow }>()
const emit = defineEmits<{ cancel: []; stopped: [result: EndAllAndStopResult] }>()
const { t, te } = useI18n()

/** What ends, in the order the list says it. */
const ENDS = ['agents', 'terminals', 'desktops', 'display', 'holds'] as const

const busy = ref(false)
const problem = ref<string | null>(null)
const cancelButton = ref<HTMLButtonElement | null>(null)
/** The programs on its displays: an agent's, left or kept ones, the person's. */
const running = computed(() => displaysOf(props.core.id).flatMap((v) => v.running ?? []))
const address = computed(() => coreAddress(props.core))

function cancel(): void {
  if (!busy.value) emit('cancel')
}

async function stop(): Promise<void> {
  if (busy.value) return
  problem.value = null
  busy.value = true
  try {
    emit('stopped', await coresApi.endAllAndStop(props.core.id))
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
    busy.value = false
    await nextTick()
    cancelButton.value?.focus()
  }
}
</script>

<template>
  <ModalDialog labelledby="core-stop-title" describedby="core-stop-text" @cancel="cancel" @dismissed="cancel">
    <div class="modal-body" data-testid="core-stop" :data-core="core.id">
      <div class="modal-head" data-tone="danger">
        <Icon name="power" />
        <h2 id="core-stop-title" data-testid="core-stop-title">{{ namedText(t, 'cores.stop.title', core, 'name') }}</h2>
      </div>
      <!-- The explanation scrolls by itself in a small window at a large text size; the buttons stay in view. -->
      <ScrollArea :label="t('cores.stop.scroll')">
        <div id="core-stop-text" class="stack">
          <p v-if="address" class="core-remove-address"><span class="muted">{{ t('cores.remove.address') }}</span> <span class="core-literal">{{ address }}</span></p>
          <p>{{ t('cores.stop.ends') }}</p>
          <ul class="core-stop-list" data-testid="core-stop-list">
            <li v-for="k in ENDS" :key="k">{{ t(`cores.stop.what.${k}`) }}<span v-if="k === 'display' && running.length" data-testid="core-stop-programs">{{ ' ' + t('programs.among', { programs: runningNames(t, running) }) }}</span></li>
          </ul>
          <p>{{ t('cores.stop.then') }}</p>
          <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('cores.stop.lost') }}</span></p>
        </div>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="core-stop-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      </ScrollArea>
      <div v-if="busy" class="core-register-busy" role="status" data-testid="core-stop-busy">
        <LoadingState :label="t('cores.stop.busy')" />
        <span>{{ t('cores.stop.busy') }}</span>
      </div>
      <div class="actions">
        <button ref="cancelButton" type="button" class="btn" autofocus :disabled="busy" data-testid="core-stop-cancel" @click="cancel">{{ t('cores.remove.cancel') }}</button>
        <ApproveButton own class="btn btn-danger" :disabled="busy" data-testid="core-stop-ok" @approve="stop()">{{ t('cores.stop.ok') }}</ApproveButton>
      </div>
    </div>
  </ModalDialog>
</template>
