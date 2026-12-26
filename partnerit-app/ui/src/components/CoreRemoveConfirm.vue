<script setup lang="ts">
// The question before a core leaves the list (ui-components/dialog, the confirmation of a destructive action). It
// names the core and says what removing does: the window first revokes its own key on that core, what linking it again
// then takes (a pairing code over the web, only adding it again over SSH and RDP, which pair over their own login), and
// that the work on that core goes on there. Cancel is the safe action and has the keyboard;
// Escape cancels; the two buttons are outside any form, so Enter elsewhere never confirms.
//
// When the core cannot be reached the window refuses (`core_not_unpaired`, with the reason): the same dialog then asks
// a second, separate question, "Remove anyway", which says that the key stays accepted on that core until someone
// revokes it there. A core that does not run is not started for this (`core_not_running`), and one that was never linked
// has no key to revoke, so the question does not say that it has. Cancel again has the keyboard. While the window works, nothing can be pressed and Escape waits.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow } from '../api'
import { coreAddress, coreErrorText, coreLabel } from '../cores'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

/** `twins`: the other entries that lead to the same core, this computer's own core included. The core keeps one key of this
 *  window, so each of them loses its link too. */
const props = defineProps<{ core: CoreRow; twins?: CoreRow[] }>()
const emit = defineEmits<{ cancel: []; removed: [revoked: boolean] }>()
const { t, te } = useI18n()

const phase = ref<'ask' | 'force'>('ask')
const busy = ref(false)
const problem = ref<string | null>(null)
/** Why the core could not be reached, in words (the second question). */
const unreachable = ref('')
const cancelButton = ref<HTMLButtonElement | null>(null)

/** "Remove anyway" only takes the core off the list: no link is made and no key revoked. */
const busyText = computed(() => t(phase.value === 'force' ? 'cores.remove.forceBusy' : 'cores.remove.busy'))
const name = computed(() => coreLabel(t, props.core))
const address = computed(() => coreAddress(props.core))

function cancel(): void {
  if (!busy.value) emit('cancel')
}

// In a small window the line that says what runs would be under the docked buttons.
const busyEl = ref<HTMLElement | null>(null)
watch(busy, (now) => now && busyEl.value?.scrollIntoView({ block: 'center' }), { flush: 'post' })

async function remove(): Promise<void> {
  if (busy.value) return
  problem.value = null
  busy.value = true
  const force = phase.value === 'force'
  try {
    const { revoked } = await coresApi.unregister(props.core.id, force)
    emit('removed', revoked)
  } catch (e) {
    const err = asApiError(e)
    busy.value = false
    if (err.code === 'core_not_unpaired' && !force) {
      const reason = (err.data as Record<string, unknown> | null)?.reason
      unreachable.value = coreErrorText(t, te, { code: String(reason ?? 'unknown') })
      phase.value = 'force'
    } else {
      problem.value = coreErrorText(t, te, err)
    }
    await nextTick()
    cancelButton.value?.focus()
  }
}
</script>

<template>
  <ModalDialog labelledby="core-remove-title" describedby="core-remove-text" @cancel="cancel" @dismissed="cancel">
    <div class="modal-body" data-testid="core-remove" :data-phase="phase" :data-core="core.id">
      <div class="modal-head">
        <Icon :name="phase === 'force' ? 'alert' : 'server'" />
        <h2 id="core-remove-title" data-testid="core-remove-title">
          {{ phase === 'force' ? t('cores.remove.forceTitle') : t('cores.remove.title', { name }) }}
        </h2>
      </div>
      <!-- The explanation scrolls by itself in a small window at a large text size; the buttons stay in view. -->
      <ScrollArea :label="t('cores.remove.scroll')">
        <div v-if="phase === 'ask'" id="core-remove-text" class="stack">
          <p v-if="address" class="core-remove-address"><span class="muted">{{ t('cores.remove.address') }}</span> <span class="core-literal">{{ address }}</span></p>
          <p data-testid="core-remove-again">{{ t('cores.remove.revokes') }} {{ t(`cores.remove.again.${core.transport}`) }}</p>
          <p v-for="twin in twins" :key="twin.id" class="message" data-tone="warning" data-testid="core-remove-twin" :data-core="twin.id"><Icon name="alert" /><span>{{ t(`cores.remove.twin.${twin.transport}`, { name: coreLabel(t, twin) }) }}</span></p>
          <p>{{ t('cores.remove.workStays') }}</p>
          <p v-if="core.active" class="muted" data-testid="core-remove-active">{{ t('cores.remove.active') }}</p>
        </div>
        <div v-else id="core-remove-text" class="stack" data-testid="core-remove-force">
          <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('cores.remove.unreachable', { name, reason: unreachable }) }}</span></p>
          <p>
            {{ t('cores.remove.forceBefore') }} <code class="core-command">partnerit-core windows revoke</code> {{ t('cores.remove.forceAfter') }}
          </p>
        </div>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="core-remove-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      </ScrollArea>
      <div v-if="busy" ref="busyEl" class="core-register-busy" role="status" data-testid="core-remove-busy">
        <LoadingState :label="busyText" />
        <span>{{ busyText }}</span>
      </div>
      <div class="actions">
        <button ref="cancelButton" type="button" class="btn" autofocus :disabled="busy" data-testid="core-remove-cancel" @click="cancel">{{ t('cores.remove.cancel') }}</button>
        <ApproveButton own :after="phase" class="btn btn-danger" :disabled="busy" :data-testid="phase === 'force' ? 'core-remove-force-ok' : 'core-remove-ok'" @approve="remove()">
          {{ phase === 'force' ? t('cores.remove.forceOk') : t('cores.remove.ok') }}
        </ApproveButton>
      </div>
    </div>
  </ModalDialog>
</template>
