<script setup lang="ts">
// The questions of an RDP connection (src-tauri/src/rdp_prompts.rs): one at a time, as a native modal dialog keyed by
// the question, like the SSH password window (PasswordDialog.vue), whose parts and styles it shares. It waits while an
// SSH question is open, so two blocking questions never stack.
//
//   - certificate_unknown: the server's certificate is not known yet. Its fingerprint, and two buttons; "Refuse" has the
//     keyboard and neither looks like the primary action (as the unknown host key of ssh).
//   - certificate_changed: the server is known with another certificate. Said plainly with both fingerprints, the one
//     trusted before and the one presented now; "Refuse" is the default (it has the keyboard and is the primary
//     button), trusting the new one is marked as the dangerous choice (ui-components/dialog: in a destructive
//     confirmation the safe action has the focus).
//   - password: the Windows account's password. The account (and its domain) is shown as a fact, not as a field: the
//     agent named it and the user types only the password, as in the original `rdp.sh connect`.
// Closing the dialog (Escape) cancels the connection attempt.
//
// The window's own RDP link to a core on a Windows computer asks the same questions (rdp_link.rs), under the core's id
// and with the core's id as their session: such a question names the core it links instead of a session. So does the
// window's RDP connection that opens the Windows session of a core linked over WSS (windows_session.rs); its password
// question says that instead of a link.
//
// The installation of a core on a Windows computer (CoreInstall.vue, src-tauri/src/core_install) signs in through the same
// logon, under `install:rdp:<host>`: its questions say that the window signs in to check or install partnerit-core.
//
// The typed password is read from the field when it is sent, the field is cleared at once, and the value goes to Rust
// only (`rdp_prompt_answer`): no v-model, no store, no event, no log. Autocomplete is off, so that no WebView offers to
// keep it.
import { computed, ref, watch } from 'vue'
import { deadlineOf } from '../question-deadlines'
import TimeLeft from './ui/TimeLeft.vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type RdpChoice, type RdpQuestion } from '../api'
import { declined } from '../connect-attempt'
import { services } from '../services'
import { justShown, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import { errorText } from '../text'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import { coreLabel, coreRow, coreTag, itemKey } from '../cores'
import ModalDialog from './ui/ModalDialog.vue'
import { windowsSession, windowsSessionOffered } from '../windows-session'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

const { t, te } = useI18n()
// The window's questions take turns (question-turn.ts): the shown one stays, whatever arrives meanwhile.
const current = computed(() => shownDialog('rdp', services.rdpPrompts))
/** When the core ends this question by itself (question-deadlines.ts); null without a limit. */
const until = computed(() => (current.value ? deadlineOf('rdp', current.value?.core, current.value?.id ?? '') : null))
const field = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
/** The question whose answer is on its way (per question, as in PasswordDialog.vue). */
const sending = ref<string | null>(null)
/** The shown question's key: question ids are each core's own. */
const currentKey = computed(() => (current.value ? itemKey(current.value.core, current.value.id) : null))
const busy = computed(() => currentKey.value !== null && sending.value === currentKey.value)

const ICON: Record<RdpQuestion['kind'], IconName> = { certificate_unknown: 'fingerprint', certificate_changed: 'alert', password: 'lock' }
/** The core a question of the window's RDP link links (its session is the core's id); null for a session's question. */
const linkCore = computed(() => Boolean(current.value?.core && current.value.session === current.value.core))
/** The name of the core a link question links: its name on the list, or its address while the core is being
 *  registered and not on the page's list yet (`rdp:` taken off its id). */
const linkName = computed(() => {
  const id = current.value?.core ?? ''
  const row = coreRow(id)
  return row ? coreLabel(t, row) : id.replace(/^rdp:/, '')
})
/** A question of the sign-in of a core's installation, not of a link. */
const installAsk = computed(() => Boolean(current.value?.core?.startsWith('install:rdp:')))
/** A question of opening a WSS core's Windows session over Remote Desktop (windows-session.ts), not of a link. */
const windowsSessionAsk = computed(() => {
  const core = current.value?.core
  return Boolean(linkCore.value && core && windowsSessionOffered(core) && windowsSession(core).state === 'opening')
})
/** The suffix of the text that says who connects: the person, an agent, or (a core that does not say) neither. */
const who = (q: RdpQuestion) => (q.opened_by === 'user' ? 'User' : q.opened_by === 'agent' ? 'Agent' : 'Neutral')
const account = (q: RdpQuestion) => (q.domain ? `${q.domain}\\${q.account ?? ''}` : (q.account ?? ''))

watch(
  () => currentKey.value,
  () => (problem.value = null),
)

/** Answers the question of `key` (its core and id); nothing happens when another question is shown by now. */
async function send(key: string, choice: RdpChoice): Promise<void> {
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
    if (choice === 'cancel' || choice === 'reject') declined(q)
    await api.rdpPromptAnswer(q.id, choice, value, q.core)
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
    :question="turnKey('rdp', current)"
    labelledby="rdp-prompt-title"
    :describedby="current.kind === 'certificate_changed' ? 'rdp-prompt-changed' : 'rdp-prompt-text'"
    @cancel="send(currentKey!, 'cancel')"
    @dismissed="send(currentKey!, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="rdp-prompt" :data-kind="current.kind" :data-install="installAsk || undefined">
      <div class="modal-head" :data-tone="current.kind === 'certificate_changed' ? 'danger' : undefined">
        <Icon :name="ICON[current.kind]" />
        <h2 id="rdp-prompt-title" data-testid="rdp-prompt-title">{{ t(`rdp.prompt.kind.${current.kind}`) }}</h2>
      </div>
      <!-- A changed certificate is said first and plainly, before anything else. -->
      <p v-if="current.kind === 'certificate_changed'" id="rdp-prompt-changed" class="message" data-tone="danger" data-testid="rdp-prompt-changed">
        <Icon name="alert" /><span><PlainText :text="t('rdp.prompt.changed', { target: current.target })" /></span>
      </p>
      <!-- A fact about the certificate, not advice: the help and the main button stay as they are. It is read with the
           sentence above it, so it stays in view with it and does not scroll away with the fingerprints (job-2lid). -->
      <p v-if="current.kind === 'certificate_changed' && current.chain_valid" data-testid="rdp-prompt-vouched">{{ t('rdp.prompt.changedVouched') }}</p>
      <p v-else id="rdp-prompt-text" class="field-hint">
        {{
          current.kind === 'password'
            ? installAsk
              ? t('rdp.prompt.installPasswordText', { target: current.target })
              : linkCore
              ? t(windowsSessionAsk ? 'rdp.prompt.windowsSessionPasswordText' : 'rdp.prompt.linkPasswordText', { target: current.target, core: linkName })
              : t(`rdp.prompt.passwordText${who(current)}`, { target: current.target, account: account(current) })
            : t('rdp.prompt.unknownText', { target: current.target })
        }}
      </p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. -->
      <ScrollArea :label="t('prompt.details')">
        <!-- For a certificate, what the decision rests on comes first: the fingerprints and the advice. The facts follow
             (at a large text size they are the part that scrolls). -->
        <template v-if="current.kind === 'certificate_changed'">
          <p class="prompt-fingerprint" data-testid="rdp-prompt-known">
            <span class="quoted-label">{{ t('rdp.prompt.knownFingerprint') }}</span>
            <code class="fingerprint">{{ current.known_fingerprint }}</code>
          </p>
          <p class="prompt-fingerprint" data-testid="rdp-prompt-presented">
            <span class="quoted-label">{{ t('rdp.prompt.presentedFingerprint') }}</span>
            <code class="fingerprint" data-tone="danger" data-testid="rdp-prompt-fingerprint">{{ current.fingerprint }}</code>
          </p>
          <p class="field-hint">{{ t('rdp.prompt.changedHelp') }}</p>
        </template>
        <template v-else-if="current.kind === 'certificate_unknown'">
          <p class="prompt-fingerprint">
            <span class="quoted-label">{{ t('rdp.prompt.fingerprint') }}</span>
            <code class="fingerprint" data-testid="rdp-prompt-fingerprint">{{ current.fingerprint }}</code>
          </p>
          <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('rdp.prompt.unknownHelp') }}</span></p>
        </template>
        <dl class="facts">
          <template v-if="linkCore && !installAsk">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ linkName }}</dd>
          </template>
          <template v-else-if="!installAsk && coreTag(t, current.core)">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
          </template>
          <dt>{{ t('rdp.prompt.label.server') }}</dt>
          <dd data-testid="rdp-prompt-target"><PlainText :text="current.target" /></dd>
          <template v-if="current.server_name">
            <dt>{{ t('rdp.prompt.label.computer') }}</dt>
            <dd data-testid="rdp-prompt-computer"><PlainText :text="current.server_name" /></dd>
          </template>
          <template v-if="current.kind === 'password'">
            <dt>{{ t('rdp.prompt.label.account') }}</dt>
            <dd data-testid="rdp-prompt-account"><strong>{{ account(current) }}</strong></dd>
          </template>
          <template v-if="!linkCore">
            <dt>{{ t('prompt.label.session') }}</dt>
            <dd data-testid="rdp-prompt-session"><PlainText :text="current.session" /></dd>
          </template>
          <dt>{{ t('prompt.label.purpose') }}</dt>
          <dd data-testid="rdp-prompt-purpose"><PlainText :text="installAsk ? t('rdp.prompt.installPurpose') : current.purpose" /></dd>
          <template v-if="current.kind === 'password'">
            <dt>{{ t('rdp.prompt.label.certificate') }}</dt>
            <dd><code class="fingerprint-inline" data-testid="rdp-prompt-fingerprint">{{ current.fingerprint }}</code></dd>
          </template>
        </dl>
      </ScrollArea>
      <!-- A certificate: exactly two buttons, the refusal first, and it has the keyboard. -->
      <div v-if="current.kind === 'certificate_unknown'" class="actions">
        <TimeLeft :until="until" testid="rdp-prompt-time" />
        <button type="button" class="btn" data-testid="rdp-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
        <ApproveButton class="btn" data-testid="rdp-prompt-accept" :disabled="busy" @approve="send(currentKey!, 'accept')">{{ t('rdp.prompt.accept') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'certificate_changed'" class="actions">
        <TimeLeft :until="until" testid="rdp-prompt-time" />
        <button type="button" class="btn btn-primary" data-testid="rdp-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
        <ApproveButton class="btn btn-danger" data-testid="rdp-prompt-accept" :disabled="busy" @approve="send(currentKey!, 'accept')">{{ t('rdp.prompt.acceptChanged') }}</ApproveButton>
      </div>
      <form v-else class="prompt-form" @submit.prevent="send(currentKey!, 'text')">
        <FormField id="rdp-prompt-field" v-slot="{ describedby }" :label="t('rdp.prompt.field', { account: account(current) })" label-testid="rdp-prompt-label" :note="t('rdp.prompt.neverStored')">
          <input
            id="rdp-prompt-field"
            ref="field"
            name="rdp-password"
            type="password"
            class="input"
            data-testid="rdp-prompt-field"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            autofocus
            :aria-describedby="describedby"
            :disabled="busy"
          />
        </FormField>
        <div class="actions">
          <TimeLeft :until="until" testid="rdp-prompt-time" />
          <button type="button" class="btn" data-testid="rdp-prompt-cancel" :disabled="busy" @click="send(currentKey!, 'cancel')">{{ t('prompt.cancel') }}</button>
          <ApproveButton own type="submit" class="btn btn-primary" data-testid="rdp-prompt-submit" :disabled="busy">{{ t('rdp.prompt.submit') }}</ApproveButton>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="rdp-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="rdp-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
