<script setup lang="ts">
// The questions of web sessions (src-tauri/src/web_prompts.rs): one at a time, as a native modal dialog keyed by the
// question, with the parts and styles of the RDP and VNC questions (RdpPromptDialog.vue). It waits while an SSH, RDP or
// VNC question is open, so two blocking questions never stack. Closing the dialog (Escape) gives the safe answer.
//
//   - origin: a site new to the session (the owner's rule: every new origin is asked, once per session, whoever caused
//     it). The site is the largest text; the sentence above it says who leads there (the agent's tool, a link, a
//     redirect, a script, a frame inside the page). Refuse has the keyboard; neither button is the primary one, as for
//     an unknown certificate.
//   - certificate: an untrusted certificate, or one that changed for a site trusted before. As RDP's: the fingerprints
//     first; a changed certificate is said plainly, Reject is the primary button and trusting the new one is marked as
//     the dangerous choice.
//   - secret: a password or one-time code for a field of the page. That the value goes into the page and not to the
//     agent is the first thing under the title, before the field (forms/sms-otp-form: the hint above the field). A
//     one-time code is a plain text field (`inputmode=numeric`, `autocomplete=one-time-code`), a password a masked one.
//   - auth: HTTP authentication. The account and the password are both typed here: the server's challenge names no
//     account. Basic authentication over plain HTTP is warned about.
//   - ask_user: the agent's request. Its words are quoted as the agent's, not as the window's. "Do it in the page" takes
//     control and opens the page's tab; the request then waits in the tab (WebPanel.vue), and giving control back answers
//     it. "Decline" tells the agent the user will not.
//
// The typed values are read from the fields when they are sent, the fields are cleared at once, and the values go to
// Rust only (`web_prompt_answer`): no v-model, no store, no event, no log. Autocomplete is off for the password, so that
// no WebView offers to keep it.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type WebChoice, type WebQuestion } from '../api'
import { services } from '../services'
import { linkAsking } from '../ssh-link'
import { errorText } from '../text'
import { openDesktopTab } from '../workspace'
import Icon, { type IconName } from './ui/Icon.vue'
import { coreTag, itemKey } from '../cores'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const { t, te } = useI18n()
// A question of ssh for the core's link, then an SSH, RDP or VNC question goes first. An agent's request the user is
// doing in the page waits in the page's tab.
const queue = computed(() => services.webPrompts.filter((q) => !services.askInPage.includes(itemKey(q.core, q.id))))
const current = computed(() =>
  linkAsking() || services.prompts.questions.length || services.rdpPrompts.length || services.vncPrompts.length ? null : (queue.value[0] ?? null),
)
const waiting = computed(() => Math.max(0, queue.value.length - 1))
const field = ref<HTMLInputElement | null>(null)
const account = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
const sending = ref<string | null>(null)
/** The shown question's key: question ids are each core's own. */
const currentKey = computed(() => (current.value ? itemKey(current.value.core, current.value.id) : null))
const busy = computed(() => currentKey.value !== null && sending.value === currentKey.value)

const changed = computed(() => current.value?.kind === 'certificate' && Boolean(current.value.known_fingerprint))
const otp = computed(() => current.value?.secret_kind === 'one-time-code')
/** The kind as the page names it: a changed certificate and a one-time code have titles of their own. */
const variant = computed(() => {
  const q = current.value
  if (!q) return ''
  if (q.kind === 'certificate') return changed.value ? 'certificateChanged' : 'certificate'
  if (q.kind === 'secret') return otp.value ? 'code' : 'password'
  return q.kind
})
const ICON: Record<string, IconName> = { origin: 'globe', certificate: 'fingerprint', certificateChanged: 'alert', password: 'lock', code: 'hash', auth: 'user', ask_user: 'message' }

/** Who leads to the new site, in words. */
function causeText(q: WebQuestion): string {
  const where = { origin: q.origin }
  if (q.top_level === false) return t('web.prompt.origin.frame', where)
  if (q.cause === 'api') return t('web.prompt.origin.agent', where)
  if (q.redirect || q.cause === 'redirect') return t('web.prompt.origin.redirect', where)
  if (q.cause && /anchorClick|formSubmission/.test(q.cause)) return t('web.prompt.origin.link', where)
  return t('web.prompt.origin.script', where)
}

/** The field's name as the page gives it, else its role, else a word for it. */
const fieldName = (q: WebQuestion) => q.field_name || q.field_role || t('web.prompt.secret.unnamed')
/** Basic authentication over plain HTTP: the password would travel in clear text. */
const plainBasic = (q: WebQuestion) => q.scheme?.toLowerCase() === 'basic' && (q.url ?? q.origin).startsWith('http:')

watch(
  () => currentKey.value,
  () => (problem.value = null),
)

/** Answers the question of `key` (its core and id); nothing happens when another question is shown by now. */
async function send(key: string, choice: WebChoice): Promise<void> {
  const q = current.value
  if (!q || itemKey(q.core, q.id) !== key || sending.value === key) return
  let value: string | undefined
  let who: string | undefined
  if (choice === 'text') {
    value = field.value?.value ?? ''
    if (q.kind === 'auth') who = account.value?.value ?? ''
  }
  if (field.value) field.value.value = ''
  sending.value = key
  problem.value = null
  try {
    await api.webPromptAnswer(q.id, choice, value, who, q.core)
  } catch (e) {
    if (currentKey.value === key) problem.value = errorText(t, te, asApiError(e))
  } finally {
    value = undefined
    if (sending.value === key) sending.value = null
  }
}

/** The agent's request is done in the page: control is taken, the page's tab opens, the request waits there. */
async function doInPage(q: WebQuestion): Promise<void> {
  const key = itemKey(q.core, q.id)
  if (sending.value === key) return
  sending.value = key
  problem.value = null
  try {
    await api.webSessionPause(q.session, q.core)
    services.askInPage = [...services.askInPage, key]
    const tab = openDesktopTab(q.session, 'web', q.core ?? null)
    requestAnimationFrame(() => tab.desktop.focus())
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
  } finally {
    if (sending.value === key) sending.value = null
  }
}
</script>

<template>
  <ModalDialog
    v-if="current"
    :key="currentKey!"
    labelledby="web-prompt-title"
    :describedby="changed ? 'web-prompt-changed' : 'web-prompt-text'"
    @cancel="send(currentKey!, 'cancel')"
    @dismissed="send(currentKey!, 'cancel')"
  >
    <div class="modal-body prompt" data-testid="web-prompt" :data-kind="current.kind" :data-variant="variant">
      <div class="modal-head" :data-tone="changed ? 'danger' : undefined">
        <Icon :name="ICON[variant] ?? 'globe'" />
        <h2 id="web-prompt-title" data-testid="web-prompt-title">{{ t(`web.prompt.kind.${variant}`) }}</h2>
      </div>

      <!-- What the question is about, in one sentence; a changed certificate is said first and plainly. -->
      <p v-if="changed" id="web-prompt-changed" class="message" data-tone="danger" data-testid="web-prompt-changed">
        <Icon name="alert" /><span>{{ t('web.prompt.certificate.changed', { origin: current.origin }) }}</span>
      </p>
      <p v-else-if="current.kind === 'origin'" id="web-prompt-text" class="field-hint" data-testid="web-prompt-cause" :data-cause="current.cause ?? ''">{{ causeText(current) }}</p>
      <p v-else-if="current.kind === 'certificate'" id="web-prompt-text" class="field-hint">{{ t('web.prompt.certificate.text', { origin: current.origin }) }}</p>
      <p v-else-if="current.kind === 'secret'" id="web-prompt-text" class="field-hint">
        {{ t(otp ? 'web.prompt.secret.textCode' : 'web.prompt.secret.text', { field: fieldName(current), origin: current.origin }) }}
      </p>
      <p v-else-if="current.kind === 'auth'" id="web-prompt-text" class="field-hint">
        {{ current.proxy ? t('web.prompt.auth.proxyText', { origin: current.origin }) : t('web.prompt.auth.text', { origin: current.origin }) }}
      </p>
      <p v-else id="web-prompt-text" class="field-hint">{{ t('web.prompt.ask.text', { session: current.session, origin: current.origin }) }}</p>

      <!-- The site of a new-origin question: the largest text of the dialog, since the decision is about it. -->
      <p v-if="current.kind === 'origin'" class="web-prompt-origin" data-testid="web-prompt-origin">{{ current.origin }}</p>
      <!-- The agent's words, quoted as the agent's. -->
      <blockquote v-if="current.kind === 'ask_user'" class="quoted web-prompt-message" data-testid="web-prompt-message">
        <p class="quoted-label">{{ t('web.prompt.ask.label') }}</p>
        <p>{{ current.message }}</p>
      </blockquote>
      <!-- Where a typed value goes: said before the field. -->
      <p v-if="current.kind === 'secret' || current.kind === 'auth'" class="message" data-tone="info" data-testid="web-prompt-destination">
        <Icon name="lock" /><span>{{ current.kind === 'auth' ? t('web.prompt.auth.destination', { origin: current.origin }) : t('web.prompt.secret.destination') }}</span>
      </p>
      <p v-if="current.kind === 'auth' && plainBasic(current)" class="message" data-tone="warning" data-testid="web-prompt-plain">
        <Icon name="alert" /><span>{{ t('web.prompt.auth.plain') }}</span>
      </p>

      <ScrollArea :label="t('prompt.details')">
        <template v-if="current.kind === 'certificate' && changed">
          <p class="prompt-fingerprint" data-testid="web-prompt-known">
            <span class="quoted-label">{{ t('rdp.prompt.knownFingerprint') }}</span>
            <code class="fingerprint">{{ current.known_fingerprint }}</code>
          </p>
          <p class="prompt-fingerprint" data-testid="web-prompt-presented">
            <span class="quoted-label">{{ t('rdp.prompt.presentedFingerprint') }}</span>
            <code class="fingerprint" data-tone="danger" data-testid="web-prompt-fingerprint">{{ current.fingerprint }}</code>
          </p>
          <p class="field-hint">{{ t('web.prompt.certificate.changedHelp') }}</p>
        </template>
        <template v-else-if="current.kind === 'certificate'">
          <p class="prompt-fingerprint">
            <span class="quoted-label">{{ t('rdp.prompt.fingerprint') }}</span>
            <code class="fingerprint" data-testid="web-prompt-fingerprint">{{ current.fingerprint }}</code>
          </p>
          <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('web.prompt.certificate.help') }}</span></p>
        </template>
        <p v-else-if="current.kind === 'origin'" class="field-hint">{{ t('web.prompt.origin.help') }}</p>
        <dl class="facts">
          <template v-if="coreTag(t, current.core)">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
          </template>
          <template v-if="current.kind !== 'origin'">
            <dt>{{ t('web.prompt.label.site') }}</dt>
            <dd data-testid="web-prompt-site">{{ current.origin }}</dd>
          </template>
          <template v-if="current.url && current.kind !== 'certificate'">
            <dt>{{ t('web.prompt.label.address') }}</dt>
            <dd class="web-prompt-url" data-testid="web-prompt-url">{{ current.url }}</dd>
          </template>
          <template v-if="current.kind === 'certificate' && current.error">
            <dt>{{ t('web.prompt.label.error') }}</dt>
            <dd data-testid="web-prompt-error"><code>{{ current.error }}</code></dd>
          </template>
          <template v-if="current.kind === 'secret'">
            <dt>{{ t('web.prompt.label.field') }}</dt>
            <dd data-testid="web-prompt-field-name">{{ fieldName(current) }}</dd>
          </template>
          <template v-if="current.kind === 'auth'">
            <template v-if="current.realm">
              <dt>{{ t('web.prompt.label.realm') }}</dt>
              <dd data-testid="web-prompt-realm">{{ current.realm }}</dd>
            </template>
            <dt>{{ t('web.prompt.label.scheme') }}</dt>
            <dd data-testid="web-prompt-scheme">{{ current.scheme }}</dd>
          </template>
          <dt>{{ t('prompt.label.session') }}</dt>
          <dd data-testid="web-prompt-session">{{ current.session }}</dd>
          <template v-if="current.purpose">
            <dt>{{ t('prompt.label.purpose') }}</dt>
            <dd data-testid="web-prompt-purpose">{{ current.purpose }}</dd>
          </template>
        </dl>
      </ScrollArea>

      <!-- A new site and an unknown certificate: two plain buttons, and the refusal has the keyboard. -->
      <div v-if="current.kind === 'origin'" class="actions">
        <button type="button" class="btn" data-testid="web-prompt-refuse" autofocus :disabled="busy" @click="send(currentKey!, 'refuse')">{{ t('web.prompt.origin.refuse') }}</button>
        <button type="button" class="btn" data-testid="web-prompt-allow" :disabled="busy" @click="send(currentKey!, 'allow')">{{ t('web.prompt.origin.allow') }}</button>
      </div>
      <div v-else-if="current.kind === 'certificate' && !changed" class="actions">
        <button type="button" class="btn" data-testid="web-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
        <button type="button" class="btn" data-testid="web-prompt-accept" :disabled="busy" @click="send(currentKey!, 'accept')">{{ t('rdp.prompt.accept') }}</button>
      </div>
      <div v-else-if="current.kind === 'certificate'" class="actions">
        <button type="button" class="btn btn-danger" data-testid="web-prompt-accept" :disabled="busy" @click="send(currentKey!, 'accept')">{{ t('rdp.prompt.acceptChanged') }}</button>
        <button type="button" class="btn btn-primary" data-testid="web-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
      </div>
      <div v-else-if="current.kind === 'ask_user'" class="actions">
        <button type="button" class="btn" data-testid="web-prompt-decline" :disabled="busy" @click="send(currentKey!, 'declined')">{{ t('web.ask.decline') }}</button>
        <button type="button" class="btn btn-primary" data-testid="web-prompt-in-page" autofocus :disabled="busy" @click="doInPage(current)">
          <Icon name="keyboard" />{{ t('web.ask.inPageButton') }}
        </button>
      </div>
      <form v-else class="prompt-form" @submit.prevent="send(currentKey!, 'text')">
        <div v-if="current.kind === 'auth'" class="field">
          <label for="web-prompt-account" data-testid="web-prompt-account-label">{{ t('web.prompt.auth.account') }}</label>
          <input
            id="web-prompt-account"
            ref="account"
            name="web-account"
            type="text"
            class="input"
            data-testid="web-prompt-account"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            autofocus
            :disabled="busy"
          />
        </div>
        <div class="field">
          <label for="web-prompt-field" data-testid="web-prompt-label">{{
            current.kind === 'auth' ? t('web.prompt.auth.password') : t(otp ? 'web.prompt.secret.fieldCode' : 'web.prompt.secret.field', { field: fieldName(current) })
          }}</label>
          <input
            id="web-prompt-field"
            ref="field"
            name="web-secret"
            :type="otp ? 'text' : 'password'"
            :inputmode="otp ? 'numeric' : undefined"
            class="input"
            :class="{ 'web-prompt-code': otp }"
            data-testid="web-prompt-field"
            :autocomplete="otp ? 'one-time-code' : 'off'"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            :autofocus="current.kind !== 'auth'"
            aria-describedby="web-prompt-never-stored"
            :disabled="busy"
          />
          <p id="web-prompt-never-stored" class="field-hint">{{ otp ? t('web.prompt.secret.neverStoredCode') : t('web.prompt.secret.neverStored') }}</p>
        </div>
        <div class="actions">
          <button type="button" class="btn" data-testid="web-prompt-cancel" :disabled="busy" @click="send(currentKey!, 'cancel')">{{ t('prompt.cancel') }}</button>
          <button type="submit" class="btn btn-primary" data-testid="web-prompt-submit" :disabled="busy">{{ current.kind === 'auth' ? t('web.prompt.auth.submit') : t('web.prompt.secret.submit') }}</button>
        </div>
      </form>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="web-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="web-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
