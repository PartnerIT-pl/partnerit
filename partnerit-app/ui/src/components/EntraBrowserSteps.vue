<script setup lang="ts">
// The Microsoft sign-in of an RDP question in the person's own browser (job-jbtm), while it waits: what to do there, and the
// field for the address at which the browser ended. The button that sends it is in the dialog's row (RdpPromptDialog.vue,
// `form`). That address holds a one-time code, so the field is treated as a password: read when it is sent, cleared at once,
// given to Rust only (`rdp_entra_paste`), no v-model, no store, no event, no log. Why it was refused stands at the field, and the
// person can paste again.
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type RdpQuestion } from '../api'
import { writeClipboard } from '../terminal-clipboard'
import { errorText } from '../text'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'

const props = defineProps<{ q: RdpQuestion; busy: boolean }>()
const emit = defineEmits<{ browser: []; window: [] }>()
const { t, te } = useI18n()
const field = ref<HTMLInputElement | null>(null)
const error = ref<string | null>(null)
const pasting = ref(false)

// The person comes back from the browser to paste: the keyboard is in the field by then. It does not leave another part of the page for
// it, and the steps stay in view above the field in a low window: typing or pasting brings the field up.
onMounted(() => {
  const active = document.activeElement
  if (!active || active === document.body || field.value?.closest('dialog')?.contains(active)) field.value?.focus({ preventScroll: true })
  field.value?.closest('.modal-body')?.scrollTo({ top: 0 })
})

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
  <form id="rdp-entra-form" class="entra-browser" data-testid="rdp-entra-browser" @submit.prevent="paste()">
    <ol class="entra-steps">
      <li v-for="n in 3" :key="n">{{ t(`rdp.entra.browser.step${n}`) }}</li>
    </ol>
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
    <div class="entra-browser-ways">
      <button type="button" class="btn btn-sm" data-testid="rdp-entra-again" :aria-disabled="busy" @click="emit('browser')"><Icon name="globe" />{{ t('rdp.entra.browser.again') }}</button>
      <button type="button" class="btn btn-sm" data-testid="rdp-entra-copy" :data-state="copied ?? undefined" @click="copy()"><Icon :name="copied === 'copied' ? 'check' : copied === 'failed' ? 'alert' : 'copy'" />{{ t(copied === 'copied' ? 'common.copied' : copied === 'failed' ? 'common.copyFailed' : 'rdp.entra.browser.copy') }}</button>
      <button type="button" class="btn btn-sm btn-quiet" data-testid="rdp-entra-window" :aria-disabled="busy" @click="emit('window')"><Icon name="appWindow" />{{ t('rdp.entra.browser.window') }}</button>
      <span class="visually-hidden" role="status">{{ copied ? t(copied === 'copied' ? 'common.copied' : 'common.copyFailed') : '' }}</span>
    </div>
  </form>
</template>
