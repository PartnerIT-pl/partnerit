<script setup lang="ts">
// One question of `ssh` or `su`: what it is, what it is about, and the field or the two buttons that answer it. It is
// shown in one of two places (ssh-questions.ts): on the tab of the session that caused it (TabQuestion.vue), or, when no
// open tab belongs to that session, in the workspace's dialog (PasswordDialog.vue). The parent keys it by the question,
// so a question asked again after a wrong answer is a new one, and a question the application withdraws goes away.
//
// The kinds are told apart by the heading, the icon and the field's label:
//   - the account's password ("Account password", the field names the account when the session is known);
//   - the passphrase of a key ("Key passphrase": never labelled as the account's password);
//   - the server's own keyboard-interactive question ("Question from the server", or "One-time code" when its words
//     name a code); the server's words are quoted above the field;
//   - the password for `su` ("Password for su"), with the session's account and host and the purpose;
//   - the yes/no questions (an unknown host key with its fingerprint, another confirmation): exactly two buttons, no
//     text field, and the refusing button has the keyboard.
//
// A typed answer is read from the field when it is sent, the field is cleared at once, and the value goes to Rust
// only: no v-model, no store, no event. The field is masked for every kind, also for a one-time code (a
// keyboard-interactive question may be a password, and nothing typed here is shown). Autocomplete: `one-time-code` for
// the server's questions, `off` for passwords and passphrases so that no WebView offers to store an SSH credential.
// Paste is not blocked.
//
// The installation of a core (CoreInstall.vue) shows sudo's and su's password question of its run here too, in its own
// view: it passes `answer` (the answer goes to `core_install_sudo_answer` instead of a core's ssh question), its own
// `facts` and `fieldLabel`, and an `idBase` so its ids never meet the workspace dialog's.
//
// A question of the same kind for the same session that arrives right after an answer was sent is what `ssh` does
// after a wrong password. It is a new question with an empty field, and it says so; only the fact that an answer was
// sent is remembered for that, never the answer.
import { computed, onBeforeUnmount, ref } from 'vue'
import { deadlineOf } from '../question-deadlines'
import TimeLeft from './ui/TimeLeft.vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type PromptChoice, type Question } from '../api'
import { plain } from '../excerpt-lines'
import { sessionOf } from '../services'
import { errorText } from '../text'
import { declined } from '../connect-attempt'
import { suText } from '../core-sentences'
import { coreTag, itemKey } from '../cores'
import { SETTLE_MS } from '../question-rules'
import { justShown, waitingQuestions } from '../question-turn'
import { lastAnswer, shortConversation } from '../ssh-questions'
import { startHold } from '../keyboard-hold'
import { anotherAsker, askerOf } from '../ssh-asker'
import { actOn } from '../typing'
import ApproveButton from './ui/ApproveButton.vue'
import FieldRisk from './ui/FieldRisk.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

/** A question that follows an answer this soon is `ssh` asking again. */
const AGAIN_MS = 20_000

const props = withDefaults(
  defineProps<{
    question: Question
    /** On the session's tab: the line under the heading says whose ssh asks there (`asker`). */
    asker?: string
    /** Where the answer goes instead of the core's ssh question (`prompt_answer`). */
    answer?: (choice: PromptChoice, value?: string) => Promise<void>
    /** The facts shown instead of the session's. */
    facts?: { label: string; value: string; testid?: string }[]
    /** The field's label instead of the one of the question's kind. */
    fieldLabel?: string
    /** The base of the element ids. */
    idBase?: string
    /** When the question ends by itself, for a question that is not a core's ssh question (with `answer`). */
    until?: number | null
    /** On the session's tab: the keyboard is still in the terminal (question-turn.ts). */
    calm?: boolean
  }>(),
  { calm: false, asker: undefined, answer: undefined, facts: undefined, fieldLabel: undefined, idBase: 'prompt', until: undefined },
)
const { t, te } = useI18n()
const since = performance.now()
const q = computed(() => props.question)
const key = computed(() => itemKey(q.value.core, q.value.id))
/** The time left to answer (question-deadlines.ts): the core's ssh question's, or the one the parent gives. */
const until = computed(() => (props.until !== undefined ? props.until : props.answer ? null : deadlineOf('ssh', q.value.core, q.value.id)))
const field = ref<HTMLInputElement | null>(null)
const refuse = ref<HTMLButtonElement | null>(null)
const problem = ref<string | null>(null)
/** The answer is on its way: the controls wait. */
const busy = ref(false)

// Decided once, when the question is shown (the component lives as long as the question).
const again = (() => {
  const a = lastAnswer.value
  const p = props.question
  return Boolean(
    !p.yes_no && a && a.key !== itemKey(p.core, p.id) && a.core === (p.core ?? null) && a.session === p.session && a.kind === p.kind && performance.now() - a.at < AGAIN_MS,
  )
})()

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
const asksCode = computed(() => q.value.kind === 'keyboard_interactive' && /(code|token|otp|verification|kod)/i.test(q.value.text))
const kind = computed(() => (asksCode.value ? 'code' : te(`prompt.kind.${q.value.kind}`) ? q.value.kind : 'other'))
const title = computed(() => t(`prompt.kind.${kind.value}`))
const icon = computed<IconName>(() => KIND_ICON[kind.value] ?? 'question')
const where = computed(() => sessionOf(q.value.session, 'ssh', q.value.core ?? null))
const account = computed(() => (where.value ? `${where.value.account}@${where.value.host}` : ''))
/** The server ssh names in its question when it is not the session's: one on the way to it, or its other name (ssh-asker.ts). */
const other = computed(() => {
  if (props.answer || !where.value) return null
  const asked = askerOf(q.value.kind, q.value.text)
  return asked && anotherAsker(asked, where.value) ? plain(`${asked.account}@${asked.host}`) : null
})
const fieldLabel = computed(() => {
  if (props.fieldLabel) return props.fieldLabel
  if (asksCode.value) return t('prompt.field.code')
  if (q.value.kind === 'password') return other.value || account.value ? t('prompt.field.passwordFor', { account: other.value ?? plain(account.value) }) : t('prompt.field.password')
  return te(`prompt.field.${q.value.kind}`) ? t(`prompt.field.${q.value.kind}`) : t('prompt.answer')
})
/** Whose words are quoted: the server's for its own questions, su's for su, ssh's for the rest. */
const asks = computed(() => t(`prompt.asks.${q.value.kind === 'keyboard_interactive' ? 'server' : q.value.kind === 'su_password' ? 'su' : 'ssh'}`))
/** What is quoted: su's question without the core's own sentence about commands that already ran, which is a warning here. */
const quoted = computed(() => (q.value.kind === 'su_password' ? suText(q.value.text) : { text: q.value.text, used: false }))
const autocomplete = computed(() => (q.value.kind === 'keyboard_interactive' ? 'one-time-code' : 'off'))

function clearField(): void {
  if (field.value) field.value.value = ''
}

/** Answers this question; a second press while the answer is on its way does nothing. */
async function send(choice: PromptChoice): Promise<void> {
  if (busy.value) return
  const p = q.value
  let value: string | undefined
  if (choice === 'text') value = field.value?.value ?? ''
  // A key meant for what stood here until now sends no empty answer.
  if (value === '' && (props.answer ? performance.now() - since < SETTLE_MS : justShown())) return
  clearField()
  busy.value = true
  problem.value = null
  lastAnswer.value = choice === 'text' ? { key: key.value, core: p.core ?? null, session: p.session, kind: p.kind, at: performance.now() } : null
  try {
    if (props.answer) await props.answer(choice, value)
    else {
      if (choice === 'cancel' || choice === 'no') declined(p)
      await api.promptAnswer(p.id, choice, value, p.core)
    }
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
  } finally {
    value = undefined
    busy.value = false
  }
}

/** The control that has the keyboard first: the refusing button of a yes/no question, else the field. */
function first(): HTMLElement | null {
  return field.value ?? refuse.value
}

// A question of a view (an installation's) that goes away by itself while the person types in it: no question of the
// window's turn, so its keyboard is kept here.
const root = ref<HTMLElement | null>(null)
onBeforeUnmount(() => {
  const act = actOn(root.value)
  if (props.answer && !act.acted && root.value?.contains(document.activeElement)) startHold({ typed: act.typed, what: 'question', back: null })
})

defineExpose({ cancel: () => send('cancel'), first })
</script>

<template>
  <div ref="root" class="prompt-question" data-keys data-testid="prompt-dialog" :data-kind="question.kind" :data-place="asker ? 'tab' : 'workspace'">
    <!-- The heading stays in view; what is under it scrolls when the room is small (views.css). -->
    <div class="modal-head prompt-head">
      <Icon :name="icon" />
      <div class="prompt-heading">
        <h2 :id="`${idBase}-title`" data-testid="prompt-title">{{ title }}</h2>
        <!-- On the session's tab: whose ssh asks, in the tab's own words. -->
        <p v-if="asker" class="prompt-asker" data-testid="prompt-asker"><PlainText :text="asker" /></p>
        <p v-if="calm" class="prompt-calm" data-testid="prompt-calm"><Icon name="keyboard" />{{ t('prompt.calm.tab') }}</p>
      </div>
    </div>
    <div class="modal-body prompt">
    <p v-if="again" class="message" data-tone="warning" data-testid="prompt-again"><Icon name="refresh" /><span>{{ t('prompt.again') }}</span></p>
    <!-- What the question is about scrolls when the room is small; the field and the buttons stay in view. -->
    <ScrollArea :label="t('prompt.details')">
      <dl v-if="facts" class="facts">
        <template v-for="f in facts" :key="f.label">
          <dt>{{ f.label }}</dt>
          <dd :data-testid="f.testid"><PlainText :text="f.value" /></dd>
        </template>
      </dl>
      <dl v-else class="facts">
        <template v-if="coreTag(t, question.core)">
          <dt>{{ t('cores.tag.label') }}</dt>
          <dd data-testid="question-core" :data-core="question.core">{{ coreTag(t, question.core) }}</dd>
        </template>
        <dt>{{ t('prompt.label.session') }}</dt>
        <dd data-testid="prompt-session"><PlainText :text="question.session" /></dd>
        <!-- In the workspace dialog: the agent conversation that caused it, when its tab is not open. -->
        <template v-if="!asker && question.conversation">
          <dt>{{ t('prompt.label.conversation') }}</dt>
          <dd data-testid="prompt-conversation" :data-conversation="question.conversation" :title="question.conversation">{{ shortConversation(question.conversation) }}</dd>
        </template>
        <template v-if="where">
          <dt>{{ t('prompt.label.account') }}</dt>
          <dd data-testid="prompt-target"><PlainText :text="account" /></dd>
        </template>
        <dt>{{ t('prompt.label.purpose') }}</dt>
        <dd data-testid="prompt-purpose"><PlainText :text="question.purpose" /></dd>
      </dl>
      <div v-if="quoted.text" class="quoted">
        <p class="quoted-label">{{ asks }}</p>
        <p :id="`${idBase}-text`" class="prompt-text" data-testid="prompt-text"><PlainText :text="quoted.text" lines /></p>
      </div>
      <p v-if="question.fingerprint" class="prompt-fingerprint" data-testid="prompt-fingerprint">
        <span class="quoted-label">{{ t('prompt.fingerprint') }}</span>
        <code class="fingerprint">{{ question.fingerprint }}</code>
      </p>
      <p v-if="question.host_key" class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('prompt.hostKeyHelp') }}</span></p>
      <p v-if="question.kind === 'su_password'" class="field-hint" data-testid="prompt-su-help">{{ t('prompt.suHelp') }}</p>
    </ScrollArea>
    <!-- Yes or no: exactly two buttons. The refusing one has the keyboard; neither looks like the primary action. -->
    <div v-if="question.yes_no" class="actions">
      <TimeLeft :until="until" testid="prompt-time" />
      <button ref="refuse" type="button" class="btn" data-testid="prompt-refuse" autofocus :disabled="busy" @click="send('no')">
        {{ question.host_key ? t('prompt.refuse') : t('prompt.deny') }}
      </button>
      <ApproveButton class="btn" data-testid="prompt-accept" :disabled="busy" @approve="send('yes')">
        {{ question.host_key ? t('prompt.accept') : t('prompt.allow') }}
      </ApproveButton>
    </div>
    <!-- Right above the field and outside the part that scrolls: it is read before anything is typed. -->
    <p v-if="quoted.used" :id="`${idBase}-used`" class="message" data-tone="warning" data-testid="prompt-su-used"><Icon name="alert" /><span>{{ t('prompt.suUsed') }}</span></p>
    <p v-if="other" :id="`${idBase}-other`" class="message" data-tone="warning" data-testid="prompt-other-server"><Icon name="alert" /><span>{{ t('prompt.otherServer', { asked: other, expected: plain(account) }) }}</span></p>
    <form v-if="!question.yes_no" class="prompt-form" @submit.prevent="send('text')">
      <FormField :id="`${idBase}-field`" v-slot="{ describedby }" :label="fieldLabel" label-testid="prompt-label" :note="answer ? t('cores.install.sudo.neverStored') : t('prompt.neverStored')">
        <FieldRisk v-if="quoted.used" :text="t('prompt.riskUsed')" />
        <FieldRisk v-else-if="other" :text="t('prompt.riskOther')" />
        <input
          :id="`${idBase}-field`"
          ref="field"
          name="prompt-answer"
          type="password"
          class="input"
          data-testid="prompt-field"
          :autocomplete="autocomplete"
          autocapitalize="none"
          autocorrect="off"
          spellcheck="false"
          autofocus
          :aria-describedby="quoted.used ? `${idBase}-used ${describedby}` : other ? `${idBase}-other ${describedby}` : describedby"
          :disabled="busy"
        />
      </FormField>
      <div class="actions">
        <TimeLeft :until="until" testid="prompt-time" />
        <button type="button" class="btn" data-testid="prompt-cancel" :disabled="busy" @click="send('cancel')">{{ t('prompt.cancel') }}</button>
        <ApproveButton own type="submit" class="btn btn-primary" data-testid="prompt-submit" :disabled="busy">{{ t('prompt.submit') }}</ApproveButton>
      </div>
    </form>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
    <p v-if="waitingQuestions && !answer" class="field-hint" data-testid="prompt-waiting">{{ t('prompt.waiting', { n: waitingQuestions }) }}</p>
    </div>
  </div>
</template>
