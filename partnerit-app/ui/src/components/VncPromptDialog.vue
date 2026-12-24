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
import { deadlineOf } from '../question-deadlines'
import ApproveButton from './ui/ApproveButton.vue'
import TimeLeft from './ui/TimeLeft.vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type VncChoice, type VncQuestion } from '../api'
import { declined } from '../connect-attempt'
import { services } from '../services'
import { justShown, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import { errorText } from '../text'
import FieldRisk from './ui/FieldRisk.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import { coreTag, itemKey } from '../cores'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

const { t, te } = useI18n()
// The window's questions take turns (question-turn.ts): the shown one stays, whatever arrives meanwhile.
const current = computed(() => shownDialog('vnc', services.vncPrompts))
/** When the core ends this question by itself (question-deadlines.ts); null without a limit. */
const until = computed(() => (current.value ? deadlineOf('vnc', current.value?.core, current.value?.id ?? '') : null))
const field = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
/** The question whose answer is on its way (per question, as in PasswordDialog.vue). */
const sending = ref<string | null>(null)
/** The shown question's key: question ids are each core's own. */
const currentKey = computed(() => (current.value ? itemKey(current.value.core, current.value.id) : null))
const busy = computed(() => currentKey.value !== null && sending.value === currentKey.value)

const apple = computed(() => current.value?.kind === 'apple_account')
/** The suffix of the text that says who connects: the person, an agent, or (a core that does not say) neither. The
 *  person's text for an Apple server names the account, so without one it falls back to the neutral text. */
const who = (q: VncQuestion, needsAccount = false) => (q.opened_by === 'user' && (!needsAccount || q.account) ? 'User' : q.opened_by === 'agent' ? 'Agent' : 'Neutral')
const fieldLabel = computed(() => {
  const q = current.value
  if (!q) return ''
  if (q.kind === 'password') return t('vnc.prompt.fieldVnc')
  return q.account ? t('vnc.prompt.fieldAccount', { account: q.account }) : t('vnc.prompt.fieldPlain')
})

watch(
  () => currentKey.value,
  () => (problem.value = null),
)

/** Answers the question of `key` (its core and id); nothing happens when another question is shown by now. */
async function send(key: string, choice: VncChoice): Promise<void> {
  const q = current.value
  if (!q || itemKey(q.core, q.id) !== key || sending.value === key) return
  let value: string | undefined
  if (choice === 'text') value = field.value?.value ?? ''
  // A key meant for what stood here until now sends no empty answer.
  if (value === '' && justShown()) return
  if (field.value) field.value.value = ''
  sending.value = key
  problem.value = null
  try {
    if (choice === 'cancel') declined(q)
    await api.vncPromptAnswer(q.id, choice, value, q.core)
  } catch (e) {
    if (currentKey.value === key) problem.value = errorText(t, te, asApiError(e))
  } finally {
    value = undefined
    if (sending.value === key) sending.value = null
  }
}
</script>

<template>
  <ModalDialog
    v-if="current"
    :key="currentKey!"
    :question="turnKey('vnc', current)"
    labelledby="vnc-prompt-title"
    describedby="vnc-prompt-text"
    @cancel="send(currentKey!, 'cancel')"
    @dismissed="send(currentKey!, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="vnc-prompt" :data-kind="current.kind" :data-via="current.via ? 'tunnel' : 'direct'">
      <div class="modal-head">
        <Icon name="lock" />
        <h2 id="vnc-prompt-title" data-testid="vnc-prompt-title">{{ t(`vnc.prompt.kind.${current.kind}`) }}</h2>
      </div>
      <p id="vnc-prompt-text" class="field-hint">
        {{
          apple
            ? t(`vnc.prompt.appleText${who(current, true)}`, { target: current.target, account: current.account ?? '' })
            : current.via
              ? t(`vnc.prompt.tunnelText${who(current)}`, { target: current.target })
              : t(`vnc.prompt.passwordText${who(current)}`, { target: current.target })
        }}
      </p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. -->
      <ScrollArea :label="t('prompt.details')">
        <p v-if="!current.via" class="message" data-tone="warning" data-testid="vnc-prompt-direct">
          <Icon name="alert" /><span>{{ t('vnc.prompt.direct') }}</span>
        </p>
        <dl class="facts">
          <template v-if="coreTag(t, current.core)">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
          </template>
          <dt>{{ t('vnc.prompt.label.server') }}</dt>
          <dd data-testid="vnc-prompt-target"><PlainText :text="current.target" /></dd>
          <template v-if="current.via">
            <dt>{{ t('vnc.prompt.label.via') }}</dt>
            <dd data-testid="vnc-prompt-via"><PlainText :text="current.via" /></dd>
          </template>
          <template v-if="apple && current.account">
            <dt>{{ t('vnc.prompt.label.account') }}</dt>
            <dd data-testid="vnc-prompt-account"><strong><PlainText :text="current.account" /></strong></dd>
          </template>
          <dt>{{ t('prompt.label.session') }}</dt>
          <dd data-testid="vnc-prompt-session"><PlainText :text="current.session" /></dd>
          <dt>{{ t('prompt.label.purpose') }}</dt>
          <dd data-testid="vnc-prompt-purpose"><PlainText :text="current.purpose" /></dd>
        </dl>
      </ScrollArea>
      <form class="prompt-form" @submit.prevent="send(currentKey!, 'text')">
        <FormField id="vnc-prompt-field" :label="fieldLabel" label-testid="vnc-prompt-label" :note="t('vnc.prompt.neverStored')">
          <!-- How much of the password the server reads: said before it is typed. -->
          <template #hint><span data-testid="vnc-prompt-limit">{{ apple ? t('vnc.prompt.limitFallback') : t('vnc.prompt.limit') }}</span></template>
          <template #default="{ describedby }">
          <FieldRisk v-if="!current.via" :text="t('vnc.prompt.riskOpen')" />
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
            :aria-describedby="describedby"
            :disabled="busy"
          />
          </template>
        </FormField>
        <div class="actions">
          <TimeLeft :until="until" testid="vnc-prompt-time" />
          <button type="button" class="btn" data-testid="vnc-prompt-cancel" :disabled="busy" @click="send(currentKey!, 'cancel')">{{ t('prompt.cancel') }}</button>
          <ApproveButton own type="submit" class="btn btn-primary" data-testid="vnc-prompt-submit" :disabled="busy">{{ t('vnc.prompt.submit') }}</ApproveButton>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="vnc-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="vnc-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
