<script setup lang="ts">
// The password window: one question of `ssh` or `su` at a time, as a native modal dialog, one dialog per question (it
// is keyed by the question, so a question asked again after a wrong answer is a new dialog, and a question the
// application withdraws closes it; focus then goes back, or to the terminal).
//
// The kinds are told apart by the heading, the icon and the field's label:
//   - the account's password ("Account password", the field names the account when the session is known);
//   - the passphrase of a key ("Key passphrase": never labelled as the account's password);
//   - the server's own keyboard-interactive question ("Question from the server", or "One-time code" when its words
//     name a code); the server's words are quoted above the field;
//   - the password for `su` ("Password for su"), with the session's account and host and the purpose;
//   - the yes/no questions (an unknown host key with its fingerprint, another confirmation): exactly two buttons, no
//     text field, and the refusing button has the keyboard.
// Closing the dialog (Escape) is Cancel. The security-key notices do not block; they are shown in the notifications
// region (ToastRegion.vue).
//
// A typed answer is read from the field when it is sent, the field is cleared at once, and the value goes to Rust
// only: no v-model, no store, no event. The field is masked for every kind, also for a one-time code (deliberately
// unlike forms/forms, which shows codes as text: a keyboard-interactive question may be a password, and nothing typed
// here is shown). Autocomplete: `one-time-code` for the server's questions, `off` for passwords and passphrases so
// that no WebView offers to store an SSH credential. Paste is not blocked.
//
// A question of the same kind for the same session that arrives right after an answer was sent is what `ssh` does
// after a wrong password. It is a new dialog with an empty field, and it says so; only the fact that an answer was
// sent is remembered for that, never the answer.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type PromptChoice, type Question } from '../api'
import { sessionOf, services } from '../services'
import { linkAsking } from '../ssh-link'
import { errorText } from '../text'
import Icon, { type IconName } from './ui/Icon.vue'
import { coreTag, itemKey } from '../cores'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

/** A question that follows an answer this soon is `ssh` asking again. */
const AGAIN_MS = 20_000

const { t, te } = useI18n()
// A question of ssh for the core's link goes first (SshLinkPromptDialog.vue): the terminals' question waits meanwhile.
const current = computed(() => (linkAsking() ? null : (services.prompts.questions[0] ?? null)))
const waiting = computed(() => Math.max(0, services.prompts.questions.length - 1))
const field = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
/** The question whose answer is on its way. It is per question: the next question, which `ssh` may ask before the
 *  answer to this one is confirmed, opens with its field ready and focused. */
const sending = ref<string | null>(null)
/** The shown question's key: question ids are each core's own. */
const currentKey = computed(() => (current.value ? itemKey(current.value.core, current.value.id) : null))
const busy = computed(() => currentKey.value !== null && sending.value === currentKey.value)
const again = ref(false)
let answered: { key: string; core: string | null; session: string; kind: string; at: number } | null = null

const KIND_ICON: Record<string, IconName> = {
  host_key_unknown: 'fingerprint',
  host_key_retry: 'fingerprint',
  password: 'lock',
  passphrase: 'key',
  keyboard_interactive: 'question',
  code: 'hash',
  su_password: 'user',
  confirm: 'question',
}

/** A keyboard-interactive question that names a code (the server's words, in English or Polish). */
const asksCode = (q: Question) => q.kind === 'keyboard_interactive' && /(code|token|otp|verification|kod)/i.test(q.text)
const kindOf = (q: Question) => (asksCode(q) ? 'code' : te(`prompt.kind.${q.kind}`) ? q.kind : 'other')
const title = (q: Question) => t(`prompt.kind.${kindOf(q)}`)
const icon = (q: Question): IconName => KIND_ICON[kindOf(q)] ?? 'question'
const where = computed(() => (current.value ? sessionOf(current.value.session, 'ssh', current.value.core ?? null) : undefined))
const account = computed(() => (where.value ? `${where.value.account}@${where.value.host}` : ''))
const fieldLabel = (q: Question) => {
  if (asksCode(q)) return t('prompt.field.code')
  if (q.kind === 'password') return account.value ? t('prompt.field.passwordFor', { account: account.value }) : t('prompt.field.password')
  return te(`prompt.field.${q.kind}`) ? t(`prompt.field.${q.kind}`) : t('prompt.answer')
}
/** Whose words are quoted: the server's for its own questions, su's for su, ssh's for the rest. */
const asks = (q: Question) => t(`prompt.asks.${q.kind === 'keyboard_interactive' ? 'server' : q.kind === 'su_password' ? 'su' : 'ssh'}`)
const autocomplete = (q: Question) => (q.kind === 'keyboard_interactive' ? 'one-time-code' : 'off')

watch(
  () => currentKey.value,
  () => {
    problem.value = null
    const q = current.value
    again.value = Boolean(
      q && !q.yes_no && answered && answered.key !== itemKey(q.core, q.id) && answered.core === (q.core ?? null) && answered.session === q.session && answered.kind === q.kind && performance.now() - answered.at < AGAIN_MS,
    )
  },
)

function clearField(): void {
  if (field.value) field.value.value = ''
}

/** Answers the question of `key` (its core and id); nothing happens when another question is shown by now. */
async function send(key: string, choice: PromptChoice): Promise<void> {
  const q = current.value
  if (!q || itemKey(q.core, q.id) !== key || sending.value === key) return
  let value: string | undefined
  if (choice === 'text') {
    value = field.value?.value ?? ''
  }
  clearField()
  sending.value = key
  problem.value = null
  answered = choice === 'text' ? { key, core: q.core ?? null, session: q.session, kind: q.kind, at: performance.now() } : null
  try {
    await api.promptAnswer(q.id, choice, value, q.core)
  } catch (e) {
    // The error belongs to the question that was answered; a newer question starts clean.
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
    labelledby="prompt-title"
    describedby="prompt-text"
    @cancel="send(currentKey!, 'cancel')"
    @dismissed="send(currentKey!, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="prompt-dialog" :data-kind="current.kind">
      <div class="modal-head">
        <Icon :name="icon(current)" />
        <h2 id="prompt-title" data-testid="prompt-title">{{ title(current) }}</h2>
      </div>
      <p v-if="again" class="message" data-tone="warning" data-testid="prompt-again"><Icon name="refresh" /><span>{{ t('prompt.again') }}</span></p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. -->
      <ScrollArea :label="t('prompt.details')">
      <dl class="facts">
        <template v-if="coreTag(t, current.core)">
          <dt>{{ t('cores.tag.label') }}</dt>
          <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
        </template>
        <dt>{{ t('prompt.label.session') }}</dt>
        <dd data-testid="prompt-session">{{ current.session }}</dd>
        <template v-if="where">
          <dt>{{ t('prompt.label.account') }}</dt>
          <dd data-testid="prompt-target">{{ account }}</dd>
        </template>
        <dt>{{ t('prompt.label.purpose') }}</dt>
        <dd data-testid="prompt-purpose">{{ current.purpose }}</dd>
      </dl>
      <div class="quoted">
        <p class="quoted-label">{{ asks(current) }}</p>
        <p id="prompt-text" class="prompt-text" data-testid="prompt-text">{{ current.text }}</p>
      </div>
      <p v-if="current.fingerprint" class="prompt-fingerprint" data-testid="prompt-fingerprint">
        <span class="quoted-label">{{ t('prompt.fingerprint') }}</span>
        <code class="fingerprint">{{ current.fingerprint }}</code>
      </p>
      <p v-if="current.host_key" class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('prompt.hostKeyHelp') }}</span></p>
      <p v-if="current.kind === 'su_password'" class="field-hint" data-testid="prompt-su-help">{{ t('prompt.suHelp') }}</p>
      </ScrollArea>
      <!-- Yes or no: exactly two buttons. The refusing one has the keyboard; neither looks like the primary action. -->
      <div v-if="current.yes_no" class="actions">
        <button type="button" class="btn" data-testid="prompt-refuse" autofocus :disabled="busy" @click="send(currentKey!, 'no')">
          {{ current.host_key ? t('prompt.refuse') : t('prompt.deny') }}
        </button>
        <button type="button" class="btn" data-testid="prompt-accept" :disabled="busy" @click="send(currentKey!, 'yes')">
          {{ current.host_key ? t('prompt.accept') : t('prompt.allow') }}
        </button>
      </div>
      <form v-else class="prompt-form" @submit.prevent="send(currentKey!, 'text')">
        <div class="field">
          <label for="prompt-field" data-testid="prompt-label">{{ fieldLabel(current) }}</label>
          <input
            id="prompt-field"
            ref="field"
            name="prompt-answer"
            type="password"
            class="input"
            data-testid="prompt-field"
            :autocomplete="autocomplete(current)"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            autofocus
            aria-describedby="prompt-never-stored"
            :disabled="busy"
          />
          <p id="prompt-never-stored" class="field-hint">{{ t('prompt.neverStored') }}</p>
        </div>
        <div class="actions">
          <button type="button" class="btn" data-testid="prompt-cancel" :disabled="busy" @click="send(currentKey!, 'cancel')">{{ t('prompt.cancel') }}</button>
          <button type="submit" class="btn btn-primary" data-testid="prompt-submit" :disabled="busy">{{ t('prompt.submit') }}</button>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
