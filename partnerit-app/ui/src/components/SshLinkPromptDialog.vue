<script setup lang="ts">
// The questions of `ssh` while the window links a PartnerIT core over SSH (ssh-link.ts, src-tauri/src/ssh_link.rs):
// one at a time, as a native modal dialog keyed by the question (ui-components/dialog), on every screen: the starting
// screen, the registration of a core (over its dialog) and the workspace while a broken link is linked again. It has
// the parts and the styles of the terminals' password window (PasswordDialog.vue), so the same question looks the same
// wherever ssh asks it; what differs is what it is for: the link to the core, named with its jumphost (and the core's
// name, when the window's list has it).
//
//   - the jumphost's host key (`host_key_unknown`, `host_key_retry`): the fingerprint on a line of its own, in the
//     monospace font and selectable, so it can be compared with the one the jumphost's administrator gave; exactly two
//     buttons, Refuse has the keyboard and neither looks like the primary action;
//   - another yes/no question (`confirm`): Refuse (with the keyboard) and Allow;
//   - the jumphost's password, a key's passphrase, the server's own question (or "One-time code" when its words name a
//     code), the password for su, any other question: one masked field, Send and Cancel.
// The question is quoted as ssh gave it (English, untranslated) under "ssh asks:" or "The server asks:".
// Closing the dialog (Escape) is Cancel: ssh's login then fails and the link says why. A question ssh withdraws closes
// the dialog. While a question of the link is open, the window's other questions (a terminal's password, an RDP
// certificate, …) wait, and one that was open already is answered first (question-turn.ts).
//
// The login of the installation of a core (CoreInstall.vue, src-tauri/src/core_install) asks through the same endpoint,
// under `install:<host>` with the purpose `PartnerIT core installation ssh <destination>`: its questions say that the
// window logs in to install or check partnerit-core there, not that it links a core.
//
// A typed answer is read from the field when it is sent, the field is emptied at once, and the value goes to Rust only
// (`ssh_link_prompt_answer`): no v-model, no store, no event, no log. Autocomplete is off (one-time-code for the
// server's questions), so no WebView offers to keep an SSH credential.
import { computed, ref, watch } from 'vue'
import { deadlineOf } from '../question-deadlines'
import TimeLeft from './ui/TimeLeft.vue'
import { useI18n } from 'vue-i18n'
import { asApiError, linkApi, type SshLinkChoice, type SshLinkQuestion } from '../api'
import { coreLabel, cores } from '../cores'
import { justShown, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import { plain } from '../excerpt-lines'
import { anotherAsker, askerOf, destinationParts } from '../ssh-asker'
import { answered, sshLink } from '../ssh-link'
import { errorText } from '../text'
import ApproveButton from './ui/ApproveButton.vue'
import FieldRisk from './ui/FieldRisk.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

/** A question that follows an answer this soon is ssh asking again (a wrong password). */
const AGAIN_MS = 20_000

const { t, te } = useI18n()
const current = computed(() => shownDialog('link', sshLink.questions))
/** When the core ends this question by itself (question-deadlines.ts); null without a limit. */
const until = computed(() => (current.value ? deadlineOf('sshlink', '', current.value?.id ?? '') : null))
const field = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
/** The question whose answer is on its way (per question, as in PasswordDialog.vue). */
const sending = ref<number | null>(null)
const busy = computed(() => current.value !== null && sending.value === current.value.id)
const again = ref(false)
let last: { id: number; purpose: string; kind: string; at: number } | null = null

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

const hostKey = (q: SshLinkQuestion) => q.kind === 'host_key_unknown' || q.kind === 'host_key_retry'
/** A keyboard-interactive question that names a code (the server's words, in English or Polish). */
const asksCode = (q: SshLinkQuestion) => q.kind === 'keyboard_interactive' && /(code|token|otp|verification|kod)/i.test(q.text)
const kindOf = (q: SshLinkQuestion) => (asksCode(q) ? 'code' : te(`sshLink.kind.${q.kind}`) ? q.kind : 'other')
/** The server ssh names in its question when it is not the one the window logs in to: one on the way to it (ProxyJump), or
 *  another name of the same computer (ssh-asker.ts). */
const other = (q: SshLinkQuestion): string | null => {
  const asked = askerOf(q.kind, q.text)
  return asked && anotherAsker(asked, destinationParts(destination(q))) ? plain(`${asked.account}@${asked.host}`) : null
}
/** The title: a check or an installation logs in to the computer itself, which is not (yet) a jumphost. */
const titleOf = (q: SshLinkQuestion) =>
  other(q) ? t(`prompt.kind.${kindOf(q)}`) : installing(q) && te(`sshLink.installKind.${kindOf(q)}`) ? t(`sshLink.installKind.${kindOf(q)}`) : t(`sshLink.kind.${kindOf(q)}`)
const icon = (q: SshLinkQuestion): IconName => KIND_ICON[kindOf(q)] ?? 'question'
/** A question of the installation's login, not of a link. */
const INSTALL_PURPOSE = 'PartnerIT core installation ssh '
const installing = (q: SshLinkQuestion) => q.core?.startsWith('install:') || q.purpose.startsWith(INSTALL_PURPOSE)
/** The jumphost as ssh is given it: the purpose is `ssh <destination>` (`PartnerIT core installation ssh <destination>`). */
const destination = (q: SshLinkQuestion) =>
  q.purpose.startsWith(INSTALL_PURPOSE) ? q.purpose.slice(INSTALL_PURPOSE.length) : q.purpose.startsWith('ssh ') ? q.purpose.slice(4) : q.purpose
/** The core on the window's list that is reached at this destination, when there is one. */
const core = computed(() => {
  const q = current.value
  const row = q ? cores.view?.cores.find((c) => c.transport === 'ssh' && c.destination === destination(q)) : undefined
  return row ? coreLabel(t, row) : null
})
const fieldLabel = (q: SshLinkQuestion) => {
  if (asksCode(q)) return t('prompt.field.code')
  if (q.kind === 'password') return t('sshLink.field.password', { destination: other(q) ?? destination(q) })
  return te(`prompt.field.${q.kind}`) ? t(`prompt.field.${q.kind}`) : t('prompt.answer')
}
const asks = (q: SshLinkQuestion) => t(`prompt.asks.${q.kind === 'keyboard_interactive' ? 'server' : q.kind === 'su_password' ? 'su' : 'ssh'}`)
const autocomplete = (q: SshLinkQuestion) => (q.kind === 'keyboard_interactive' ? 'one-time-code' : 'off')

watch(
  () => current.value?.id,
  () => {
    problem.value = null
    const q = current.value
    again.value = Boolean(q && !q.yes_no && last && last.id !== q.id && last.purpose === q.purpose && last.kind === q.kind && performance.now() - last.at < AGAIN_MS)
  },
)

/** Answers question `id`; nothing happens when another question is shown by now. */
async function send(id: number, choice: SshLinkChoice): Promise<void> {
  const q = current.value
  if (!q || q.id !== id || sending.value === id) return
  let value: string | undefined
  if (choice === 'text') value = field.value?.value ?? ''
  // A key meant for what stood here until now sends no empty answer.
  if (value === '' && justShown()) return
  if (field.value) field.value.value = ''
  sending.value = id
  problem.value = null
  last = choice === 'text' ? { id: q.id, purpose: q.purpose, kind: q.kind, at: performance.now() } : null
  try {
    await linkApi.sshPromptAnswer(q.id, choice, value)
    answered(id)
  } catch (e) {
    const err = asApiError(e)
    // ssh stopped asking meanwhile: the question is gone, there is nothing to say.
    if (err.code === 'question_not_found') answered(id)
    else if (current.value?.id === id) problem.value = errorText(t, te, err)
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
    :question="turnKey('link', current)"
    labelledby="ssh-link-prompt-title"
    describedby="ssh-link-prompt-intro"
    @cancel="send(current.id, 'cancel')"
    @dismissed="send(current.id, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="ssh-link-prompt" :data-kind="current.kind" :data-install="installing(current) || undefined">
      <div class="modal-head">
        <Icon :name="icon(current)" />
        <h2 id="ssh-link-prompt-title" data-testid="ssh-link-prompt-title">{{ titleOf(current) }}</h2>
      </div>
      <p id="ssh-link-prompt-intro" class="field-hint" data-testid="ssh-link-prompt-intro"><PlainText :text="t(installing(current) ? 'sshLink.introInstall' : 'sshLink.intro', { destination: destination(current) })" /></p>
      <p v-if="again" class="message" data-tone="warning" data-testid="ssh-link-prompt-again"><Icon name="refresh" /><span>{{ t('prompt.again') }}</span></p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. For the
           host key, what the decision rests on comes first: the fingerprint and the advice. -->
      <ScrollArea :label="t('prompt.details')">
        <template v-if="hostKey(current)">
          <p class="prompt-fingerprint" data-testid="ssh-link-prompt-fingerprint">
            <span class="quoted-label">{{ t('prompt.fingerprint') }}</span>
            <code class="fingerprint">{{ current.fingerprint ?? t('sshLink.noFingerprint') }}</code>
          </p>
          <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t(installing(current) ? 'sshLink.hostKeyHelpInstall' : 'sshLink.hostKeyHelp') }}</span></p>
        </template>
        <dl class="facts">
          <dt>{{ t(installing(current) ? 'sshLink.label.computer' : 'sshLink.label.jumphost') }}</dt>
          <dd data-testid="ssh-link-prompt-destination"><span class="core-literal">{{ destination(current) }}</span></dd>
          <template v-if="core">
            <dt>{{ t('sshLink.label.core') }}</dt>
            <dd data-testid="ssh-link-prompt-core">{{ core }}</dd>
          </template>
        </dl>
        <div class="quoted">
          <p class="quoted-label">{{ asks(current) }}</p>
          <p class="prompt-text" data-testid="ssh-link-prompt-text"><PlainText :text="current.text" lines /></p>
        </div>
      </ScrollArea>
      <!-- Yes or no: exactly two buttons. The refusing one has the keyboard; neither looks like the primary action. -->
      <div v-if="current.yes_no" class="actions">
        <TimeLeft :until="until" testid="ssh-link-time" />
        <button type="button" class="btn" data-testid="ssh-link-prompt-refuse" autofocus :disabled="busy" @click="send(current.id, 'no')">
          {{ hostKey(current) ? t('prompt.refuse') : t('prompt.deny') }}
        </button>
        <ApproveButton class="btn" data-testid="ssh-link-prompt-accept" :disabled="busy" @approve="send(current.id, 'yes')">
          {{ hostKey(current) ? t('prompt.accept') : t('prompt.allow') }}
        </ApproveButton>
      </div>
      <p v-if="other(current)" id="ssh-link-prompt-other" class="message" data-tone="warning" data-testid="ssh-link-prompt-other"><Icon name="alert" /><span>{{ t('prompt.otherServer', { asked: other(current), expected: destination(current) }) }}</span></p>
      <form v-if="!current.yes_no" class="prompt-form" @submit.prevent="send(current.id, 'text')">
        <FormField id="ssh-link-prompt-field" v-slot="{ describedby }" :label="fieldLabel(current)" label-testid="ssh-link-prompt-label" :note="t('prompt.neverStored')">
          <FieldRisk v-if="other(current)" :text="t('prompt.riskOther')" />
          <input
            id="ssh-link-prompt-field"
            ref="field"
            name="ssh-link-answer"
            type="password"
            class="input"
            data-testid="ssh-link-prompt-field"
            :autocomplete="autocomplete(current)"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            autofocus
            :aria-describedby="other(current) ? `ssh-link-prompt-other ${describedby}` : describedby"
            :disabled="busy"
          />
        </FormField>
        <div class="actions">
          <TimeLeft :until="until" testid="ssh-link-time" />
          <button type="button" class="btn" data-testid="ssh-link-prompt-cancel" :disabled="busy" @click="send(current.id, 'cancel')">{{ t('prompt.cancel') }}</button>
          <ApproveButton own type="submit" class="btn btn-primary" data-testid="ssh-link-prompt-submit" :disabled="busy">{{ t('prompt.submit') }}</ApproveButton>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="ssh-link-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="ssh-link-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
