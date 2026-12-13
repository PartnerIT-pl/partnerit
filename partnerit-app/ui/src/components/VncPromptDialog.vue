<script setup lang="ts">
// The password question of a VNC connection (src-tauri/src/vnc_prompts.rs): one at a time, as a native modal dialog
// keyed by the question, with the parts and styles of the RDP question (RdpPromptDialog.vue). It waits while an SSH or
// an RDP question is open, so two blocking questions never stack; the SSH questions of a tunnel come first anyway.
//
//   - password: classic VNC authentication. Only the first 8 characters of the password count, which the field's
//     help says before anything is typed (forms/forms: rules as visible text linked with aria-describedby).
//   - apple_account: an Apple Remote Desktop server. The macOS account the agent named is shown as a fact, not as a
//     field; the user types only the password. The server may fall back to a VNC password, so the 8-character rule is
//     said there too.
// A tunnelled connection names the SSH end it runs through; a direct one says that VNC itself encrypts nothing.
// Closing the dialog (Escape) cancels the connection attempt.
//
// The typed password is read from the field when it is sent, the field is cleared at once, and the value goes to Rust
// only (`vnc_prompt_answer`): no v-model, no store, no event, no log. Autocomplete is off, so that no WebView offers to
// keep it (a deliberate difference from forms/forms, which wants autofill for the sign-in of a site).
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type VncChoice } from '../api'
import { services } from '../services'
import { linkAsking } from '../ssh-link'
import { errorText } from '../text'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const { t, te } = useI18n()
// A question of ssh for the core's link, an SSH or an RDP question goes first; the VNC question waits until none is open.
const current = computed(() =>
  linkAsking() || services.prompts.questions.length || services.rdpPrompts.length ? null : (services.vncPrompts[0] ?? null),
)
const waiting = computed(() => Math.max(0, services.vncPrompts.length - 1))
const field = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
/** The question whose answer is on its way (per question, as in PasswordDialog.vue). */
const sending = ref<number | null>(null)
const busy = computed(() => current.value !== null && sending.value === current.value.id)

const apple = computed(() => current.value?.kind === 'apple_account')
const fieldLabel = computed(() => {
  const q = current.value
  if (!q) return ''
  if (q.kind === 'password') return t('vnc.prompt.fieldVnc')
  return q.account ? t('vnc.prompt.fieldAccount', { account: q.account }) : t('vnc.prompt.fieldPlain')
})

watch(
  () => current.value?.id,
  () => (problem.value = null),
)

/** Answers question `id`; nothing happens when another question is shown by now. */
async function send(id: number, choice: VncChoice): Promise<void> {
  const q = current.value
  if (!q || q.id !== id || sending.value === id) return
  let value: string | undefined
  if (choice === 'text') value = field.value?.value ?? ''
  if (field.value) field.value.value = ''
  sending.value = id
  problem.value = null
  try {
    await api.vncPromptAnswer(q.id, choice, value, q.core)
  } catch (e) {
    if (current.value?.id === id) problem.value = errorText(t, te, asApiError(e))
  } finally {
    value = undefined
    if (sending.value === id) sending.value = null
  }
}
</script>

<template>
  <ModalDialog
    v-if="current"
    :key="current.id"
    labelledby="vnc-prompt-title"
    describedby="vnc-prompt-text"
    @cancel="send(current.id, 'cancel')"
    @dismissed="send(current.id, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="vnc-prompt" :data-kind="current.kind" :data-via="current.via ? 'tunnel' : 'direct'">
      <div class="modal-head">
        <Icon name="lock" />
        <h2 id="vnc-prompt-title" data-testid="vnc-prompt-title">{{ t(`vnc.prompt.kind.${current.kind}`) }}</h2>
      </div>
      <p id="vnc-prompt-text" class="field-hint">
        {{
          apple
            ? t('vnc.prompt.appleText', { target: current.target })
            : current.via
              ? t('vnc.prompt.tunnelText', { target: current.target })
              : t('vnc.prompt.passwordText', { target: current.target })
        }}
      </p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. -->
      <ScrollArea :label="t('prompt.details')">
        <p v-if="!current.via" class="message" data-tone="warning" data-testid="vnc-prompt-direct">
          <Icon name="alert" /><span>{{ t('vnc.prompt.direct') }}</span>
        </p>
        <dl class="facts">
          <dt>{{ t('vnc.prompt.label.server') }}</dt>
          <dd data-testid="vnc-prompt-target">{{ current.target }}</dd>
          <template v-if="current.via">
            <dt>{{ t('vnc.prompt.label.via') }}</dt>
            <dd data-testid="vnc-prompt-via">{{ current.via }}</dd>
          </template>
          <template v-if="apple && current.account">
            <dt>{{ t('vnc.prompt.label.account') }}</dt>
            <dd data-testid="vnc-prompt-account"><strong>{{ current.account }}</strong></dd>
          </template>
          <dt>{{ t('prompt.label.session') }}</dt>
          <dd data-testid="vnc-prompt-session">{{ current.session }}</dd>
          <dt>{{ t('prompt.label.purpose') }}</dt>
          <dd data-testid="vnc-prompt-purpose">{{ current.purpose }}</dd>
        </dl>
      </ScrollArea>
      <form class="prompt-form" @submit.prevent="send(current.id, 'text')">
        <div class="field">
          <label for="vnc-prompt-field" data-testid="vnc-prompt-label">{{ fieldLabel }}</label>
          <input
            id="vnc-prompt-field"
            ref="field"
            name="vnc-password"
            type="password"
            class="input"
            data-testid="vnc-prompt-field"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            autofocus
            aria-describedby="vnc-prompt-limit vnc-prompt-never-stored"
            :disabled="busy"
          />
          <p id="vnc-prompt-limit" class="field-hint" data-testid="vnc-prompt-limit">
            {{ apple ? t('vnc.prompt.limitFallback') : t('vnc.prompt.limit') }}
          </p>
          <p id="vnc-prompt-never-stored" class="field-hint">{{ t('vnc.prompt.neverStored') }}</p>
        </div>
        <div class="actions">
          <button type="button" class="btn" data-testid="vnc-prompt-cancel" :disabled="busy" @click="send(current.id, 'cancel')">{{ t('prompt.cancel') }}</button>
          <button type="submit" class="btn btn-primary" data-testid="vnc-prompt-submit" :disabled="busy">{{ t('vnc.prompt.submit') }}</button>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="vnc-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="vnc-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
