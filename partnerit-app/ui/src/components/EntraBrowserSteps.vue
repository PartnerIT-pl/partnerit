<script setup lang="ts">
// The Microsoft sign-in of an RDP question in the person's own browser (job-jbtm, job-i8ep), while it waits. It has two ways
// back (src-tauri/src/entra_view.rs). `itself`: the browser hands its last address over, and the person only allows that; for a
// browser that does not ask, the way out is a button that goes on with the other one. `paste`: what to do there, and the
// field for the address at which the browser ended. Microsoft's last page warns of phishing and replaces its address after
// three seconds, so the steps say both before it happens.
// The button that sends it is in the dialog's row (RdpPromptDialog.vue,
// `form`). That address holds a one-time code, so the field is treated as a password: read when it is sent, cleared at once,
// given to Rust only (`rdp_entra_paste`), no v-model, no store, no event, no log. Why it was refused stands at the field, and the
// person can paste again.
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type RdpQuestion } from '../api'
import { addressKeys } from '../entra-rules'
import type { EntraReturns } from '../entra-sign-in'
import { writeClipboard } from '../terminal-clipboard'
import { errorText } from '../text'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{ q: RdpQuestion; returns: EntraReturns; busy: boolean }>()
/** `paste`: a new sign-in whose address the person copies. */
const emit = defineEmits<{ browser: []; paste: []; window: [] }>()
const { t, te } = useI18n()
const field = ref<HTMLInputElement | null>(null)
const keys = addressKeys(navigator.platform)
const error = ref<string | null>(null)
const pasting = ref(false)

// The person comes back from the browser to paste: the keyboard is in the field by then. It does not leave another part of the page for
// it, and the steps stay in view above the field in a low window: typing or pasting brings the field up. Without a field the
// keyboard is on the button of the dialog's row, which is always in view (RdpPromptDialog.vue).
const root = ref<HTMLElement | null>(null)
function settle(): void {
  const active = document.activeElement
  if (!active || active === document.body || root.value?.closest('dialog')?.contains(active)) field.value?.focus({ preventScroll: true })
  root.value?.closest('.modal-body')?.scrollTo({ top: 0 })
}
onMounted(settle)
watch(() => props.returns, settle, { flush: 'post' })

async function paste(): Promise<void> {
  if (pasting.value || props.busy || !field.value) return
  let address = field.value.value
  field.value.value = ''
  error.value = null
  if (!address.trim()) return refuse(t('rdp.entra.browser.empty'))
  pasting.value = true
  try {
    await api.rdpEntraPaste(props.q.id, address, props.q.core)
  } catch (e) {
    refuse(errorText(t, te, asApiError(e)))
  } finally {
    address = ''
    pasting.value = false
  }
}
function refuse(why: string): void {
  error.value = why
  void nextTick(() => {
    field.value?.focus()
    document.getElementById('rdp-entra-address-error')?.scrollIntoView({ block: 'nearest' })
  })
}

const copied = ref<'copied' | 'failed' | null>(null)
let timer = 0
/** Through the window process: the address comes after a round trip, when the page itself may no longer write the clipboard. */
async function copy(): Promise<void> {
  window.clearTimeout(timer)
  try {
    await writeClipboard(await api.rdpEntraAddress(props.q.id, props.q.core))
    copied.value = 'copied'
  } catch {
    copied.value = 'failed'
  }
  timer = window.setTimeout(() => (copied.value = null), 2000)
}
onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <div ref="root" class="entra-browser" data-testid="rdp-entra-browser" :data-returns="returns">
    <ol class="entra-steps">
      <template v-if="returns === 'itself'">
        <li>{{ t('rdp.entra.browser.step.signIn') }}</li>
        <!-- The name the browser shows, on one line: it is compared with what stands there. -->
        <i18n-t keypath="rdp.entra.browser.step.allow" tag="li" scope="global"><template #program><span class="entra-program">xdg-open</span></template></i18n-t>
        <li>{{ t('rdp.entra.browser.step.close') }}</li>
      </template>
      <template v-else>
        <li>{{ t('rdp.entra.browser.step.signIn') }}</li>
        <li>{{ t('rdp.entra.browser.step.warning') }}</li>
        <li>{{ t('rdp.entra.browser.step.copy', keys) }}</li>
        <li>{{ t('rdp.entra.browser.step.paste') }}</li>
      </template>
    </ol>
    <form v-if="returns === 'paste'" id="rdp-entra-form" @submit.prevent="paste()">
      <FormField id="rdp-entra-address" v-slot="{ describedby, invalid }" :label="t('rdp.entra.browser.field')" :hint="t('rdp.entra.browser.secret')" :error="error" error-testid="rdp-entra-address-error" error-alert>
        <input
          id="rdp-entra-address"
          ref="field"
          name="entra-address"
          type="password"
          class="input"
          data-testid="rdp-entra-address"
          autocomplete="off"
          autocapitalize="none"
          autocorrect="off"
          spellcheck="false"
          autofocus
          :aria-describedby="describedby"
          :aria-invalid="invalid"
          :readonly="pasting"
        />
      </FormField>
    </form>
    <p v-if="returns === 'paste'" class="field-hint" data-testid="rdp-entra-late">{{ t('rdp.entra.browser.late') }}</p>
    <div class="entra-browser-ways">
      <button type="button" class="btn btn-sm" data-testid="rdp-entra-again" :aria-disabled="busy" @click="emit('browser')"><Icon name="globe" />{{ t('rdp.entra.browser.again') }}</button>
      <button type="button" class="btn btn-sm" data-testid="rdp-entra-copy" :data-state="copied ?? undefined" @click="copy()"><Icon :name="copied === 'copied' ? 'check' : copied === 'failed' ? 'alert' : 'copy'" />{{ t(copied === 'copied' ? 'common.copied' : copied === 'failed' ? 'common.copyFailed' : 'rdp.entra.browser.copy') }}</button>
      <button type="button" class="btn btn-sm btn-quiet" data-testid="rdp-entra-window" :aria-disabled="busy" @click="emit('window')"><Icon name="appWindow" />{{ t('rdp.entra.browser.window') }}</button>
      <span class="visually-hidden" role="status">{{ copied ? t(copied === 'copied' ? 'common.copied' : 'common.copyFailed') : '' }}</span>
    </div>
    <div v-if="returns === 'itself'" class="entra-browser-offer">
      <p id="rdp-entra-silent" class="field-hint">{{ t('rdp.entra.browser.silent') }}</p>
      <button type="button" class="btn btn-sm" data-testid="rdp-entra-by-hand" aria-describedby="rdp-entra-silent" :aria-disabled="busy" @click="emit('paste')"><Icon name="pencil" />{{ t('rdp.entra.browser.byHand') }}</button>
    </div>
  </div>
</template>
