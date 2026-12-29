<script setup lang="ts">
// The questions of an RDP connection (src-tauri/src/rdp_prompts.rs): one at a time, as a native modal dialog keyed by
// the question, like the SSH password window (PasswordDialog.vue), whose parts and styles it shares. It waits while an
// SSH question is open, so two blocking questions never stack.
//
//   - certificate_unknown: the server's certificate is not known yet. Its fingerprint, and two buttons; "Refuse" has the
//     keyboard and neither looks like the primary action (as the unknown host key of ssh). The certificate of a Microsoft Entra
//     device (`entra_device`) is a new one every day: the question says so, and that nobody has checked who issued it.
//   - certificate_changed: the server is known with another certificate. Said plainly with both fingerprints, the one
//     trusted before and the one presented now; "Refuse" is the default (it has the keyboard and is the primary
//     button), trusting the new one is marked as the dangerous choice (ui-components/dialog: in a destructive
//     confirmation the safe action has the focus).
//     With the certificate of a Microsoft Entra device (`entra_device`) it is one of two other questions: such a certificate for
//     the first time from a server trusted by its own one (usual, but not checked: a warning), or another device than the one
//     trusted (`known_entra`; as grave as a changed certificate).
//   - password: the Windows account's password. The account (and its domain) is shown as a fact, not as a field: the
//     agent named it and the user types only the password, as in the original `rdp.sh connect`.
//   - entra: the sign-in with a Microsoft Entra account (job-eblc), instead of the password. It names the computer the sign-in
//     opens and who connects. Microsoft's page opens in a window of its own, and only when the person presses the button: an
//     agent can cause this question, so for an agent's connection the keyboard is on Cancel and the button waits as every
//     approving one does. While that window is open the same two buttons bring it back and close it (then the question is
//     as before); once Microsoft has answered, the question says that the connection is being finished. The second, quieter way is
//     the person's own browser, for what Microsoft's window cannot do (passkeys and security keys on Linux); its last address
//     comes back by itself or is pasted here (EntraBrowserSteps.vue). The sign-in goes from the window process to the core; this page has none of it but
//     that address, for as long as it takes to hand it over.
// Closing the dialog (Escape) cancels the connection attempt; with Microsoft's window open it closes that window first, as the
// button in the place of Cancel does.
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
import { computed, nextTick, ref, shallowRef, watch } from 'vue'
import { deadlineOf } from '../question-deadlines'
import TimeLeft from './ui/TimeLeft.vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type RdpChoice, type RdpQuestion } from '../api'
import { declined } from '../connect-attempt'
import { notify } from '../notify'
import { entraPage } from '../entra-page'
import { entraReturns, entraState, followEntra } from '../entra-sign-in'
import { services } from '../services'
import { SETTLE_MS } from '../question-rules'
import { justShown, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import { showWhole } from '../scroll-ends'
import { errorText } from '../text'
import ApproveButton from './ui/ApproveButton.vue'
import EntraBrowserSteps from './EntraBrowserSteps.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import { coreLabel, coreRow, coreTag, itemKey } from '../cores'
import ModalDialog from './ui/ModalDialog.vue'
import { windowsSession, windowsSessionOffered } from '../windows-session'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

const { t, te, locale } = useI18n()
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

const ICON: Record<RdpQuestion['kind'], IconName> = { certificate_unknown: 'fingerprint', certificate_changed: 'alert', password: 'lock', entra: 'user' }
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
/** A changed certificate that is an Entra device's: the `first` one from this server, or that of an `other` device; null for any other question. */
const entraChange = computed(() => (current.value?.kind === 'certificate_changed' && current.value.entra_device ? (current.value.known_entra ? 'Other' : 'First') : null))
/** What signing in with Microsoft stands for: the facts the window process compares (entra_view.rs). The core can change them in the same question. */
const signsIn = (q: RdpQuestion) => JSON.stringify([q.device_name, q.target, account(q), q.session, q.opened_by, q.server_name, q.fingerprint, q.req_cnf])

watch(
  () => currentKey.value,
  () => (problem.value = null),
)
// Why an answer was refused comes into view whole, also in a low window or with large text.
const problemEl = ref<HTMLElement | null>(null)
watch(problem, (now) => now && void showWhole(() => problemEl.value))

// ---- the sign-in with a Microsoft Entra account
followEntra()
/** Microsoft's window of the shown question. */
const signing = computed(() => (current.value?.kind === 'entra' ? entraState(current.value) : 'closed'))
/** How the sign-in in the browser comes back; null while there is none. */
const returns = computed(() => (current.value && signing.value === 'browser' ? entraReturns(current.value) : null))
/** The core runs on another computer: Microsoft's page still opens on this one. */
const remote = computed(() => (coreRow(current.value?.core ?? null)?.transport ?? 'local') !== 'local')
const cancelButton = ref<HTMLButtonElement | null>(null)
/** The question as it is on the page, not as the core has changed it since: what the person read (`rdpEntraSignIn`). */
const shown = shallowRef<RdpQuestion | null>(null)
watch(current, (q) => (shown.value = q ? { ...q } : null), { flush: 'post', immediate: true })
/** How often the facts of this question changed. From the first time on the buttons that sign in wait also in the person's own question. */
const changes = ref(0)
const changedText = ref(false)
watch(
  () => [currentKey.value, current.value ? signsIn(current.value) : ''] as const,
  ([key], [before]) => {
    changedText.value = false
    if (key !== before) return void (changes.value = 0)
    changes.value++
    // The window process ends a sign-in that was started for other facts; its word of that can come before this or after it.
    if (current.value?.kind !== 'entra') return
    if (signing.value !== 'closed') changedText.value = true
    else if (ended && performance.now() - changedAt < SETTLE_MS) problem.value = t('rdp.entra.changed')
  },
  { flush: 'sync' },
)
const after = computed(() => (current.value ? `${signsIn(current.value)} ${changes.value}` : ''))
/** The words that the sign-in opens this computer. */
const opens = ref<HTMLElement | null>(null)
const own = computed(() => current.value?.opened_by === 'user' && !changes.value)
/** The last change of `signing` was the end of a sign-in. */
let ended = false
/** When the two buttons last changed what they do: a second press meant for what they did before does nothing. */
let changedAt = -Infinity
watch(
  signing,
  (now, before) => {
    changedAt = performance.now()
    ended = now === 'closed'
    // (That no browser could be started is said by the answer to the command, which can come before this.)
    if (now !== 'browser') problem.value = null
    if (ended && changedText.value) problem.value = t('rdp.entra.changed')
    changedText.value = false
    // What had the keyboard goes with the way it belonged to; the keyboard stays in the question.
    const waits = now === 'finishing' || returns.value === 'itself'
    if (waits || before === 'browser') void nextTick(() => (waits || !document.activeElement || document.activeElement === document.body) && cancelButton.value?.focus())
    // PartnerIT's page in the browser stays, and so can Microsoft's, on its waiting state (entra_page.html, job-jlix).
    // This dialog is soon gone, so a notice says it, whose time starts after the dialog. It does not say that the connection worked.
    if (before === 'browser' && now === 'finishing' && current.value && entraReturns(current.value) === 'itself')
      notify({ key: 'entra-browser-page', tone: 'info', icon: 'globe', title: t('rdp.entra.browser.done.title'), text: t('rdp.entra.browser.done.text'), timeout: 15000, testid: 'toast-entra-browser' })
    // The same question again after Microsoft had answered (entra-sign-in.ts): the answer did not get through.
    if (before === 'finishing' && now === 'closed' && current.value?.kind === 'entra') problem.value = t('rdp.entra.notSent')
  },
  { flush: 'sync' },
)

/** Opens Microsoft's window or brings it back, opens the page in the browser, or ends either way; the question stays. */
async function microsoft(key: string, what: 'window' | 'browser' | 'paste' | 'end'): Promise<void> {
  const q = shown.value
  if (!q || itemKey(q.core, q.id) !== key || sending.value === key || justShown()) return
  sending.value = key
  problem.value = null
  try {
    await (what === 'window' ? api.rdpEntraSignIn(q) : what !== 'end' ? api.rdpEntraBrowser(q, entraPage(t, locale.value), what === 'paste') : api.rdpEntraCancel(q.id, q.core))
  } catch (e) {
    if (currentKey.value !== key) return
    const error = asApiError(e)
    if (error.code === 'entra_question_changed') changes.value++
    problem.value = errorText(t, te, error)
  } finally {
    if (sending.value === key) sending.value = null
  }
}
/** Escape and the first button: they end a sign-in that is under way in Microsoft's window or in the browser, else they cancel the connection. */
function back(key: string): void {
  if (current.value?.kind === 'entra' && performance.now() - changedAt < SETTLE_MS) return
  if (under.value) void microsoft(key, 'end')
  else void send(key, 'cancel')
}
/** A sign-in the person can end without ending the connection. */
const under = computed(() => signing.value === 'open' || signing.value === 'browser')
/** Counts the times the question was put back. */
const again = ref(0)
/** The browser closed the dialog by itself (Chromium on a second Escape in a row). When a sign-in is under way or has just
 *  been ended, that Escape was not meant for the connection: the question is put back. */
function dismissed(key: string): void {
  if (current.value?.kind !== 'entra' || (!under.value && performance.now() - changedAt >= SETTLE_MS)) return void send(key, 'cancel')
  back(key)
  again.value++
}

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
    :key="`${currentKey}#${again}`"
    :question="turnKey('rdp', current)"
    labelledby="rdp-prompt-title"
    :describedby="current.kind === 'certificate_changed' ? 'rdp-prompt-changed' : 'rdp-prompt-text'"
    @cancel="back(currentKey!)"
    @dismissed="dismissed(currentKey!)"
  >
    <div class="modal-body prompt" data-testid="rdp-prompt" :data-kind="current.kind" :data-install="installAsk || undefined">
      <div class="modal-head" :data-tone="current.kind === 'certificate_changed' ? (entraChange === 'First' ? 'warning' : 'danger') : undefined">
        <Icon :name="ICON[current.kind]" />
        <h2 id="rdp-prompt-title" data-testid="rdp-prompt-title">{{ t(entraChange ? `rdp.prompt.changedEntra${entraChange}.title` : `rdp.prompt.kind.${current.kind}`) }}</h2>
      </div>
      <EntraBrowserSteps v-if="returns" :q="current" :returns="returns" :busy="busy" @browser="microsoft(currentKey!, 'browser')" @paste="microsoft(currentKey!, 'paste')" @window="microsoft(currentKey!, 'window')" />
      <!-- A changed certificate is said first and plainly, before anything else. -->
      <p v-if="current.kind === 'certificate_changed'" id="rdp-prompt-changed" class="message" :data-tone="entraChange === 'First' ? 'warning' : 'danger'" data-testid="rdp-prompt-changed" :data-entra="entraChange ?? undefined">
        <Icon name="alert" /><span><PlainText :text="t(entraChange ? `rdp.prompt.changedEntra${entraChange}.text` : 'rdp.prompt.changed', { target: current.target })" /></span>
      </p>
      <!-- A fact about the certificate, not advice: the help and the main button stay as they are. It is read with the
           sentence above it, so it stays in view with it and does not scroll away with the fingerprints (job-2lid). -->
      <p v-if="current.kind === 'certificate_changed' && current.chain_valid" data-testid="rdp-prompt-vouched">{{ t('rdp.prompt.changedVouched') }}</p>
      <p v-else-if="current.kind !== 'certificate_changed'" id="rdp-prompt-text" class="field-hint" :hidden="signing === 'browser'">
        {{
          current.kind === 'password'
            ? installAsk
              ? t('rdp.prompt.installPasswordText', { target: current.target })
              : linkCore
              ? t(windowsSessionAsk ? 'rdp.prompt.windowsSessionPasswordText' : 'rdp.prompt.linkPasswordText', { target: current.target, core: linkName })
              : t(`rdp.prompt.passwordText${who(current)}`, { target: current.target, account: account(current) })
            : current.kind === 'entra'
              ? t(`rdp.entra.text${who(current)}`, { target: current.target })
              : t(current.entra_device ? 'rdp.prompt.unknownEntra' : 'rdp.prompt.unknownText', { target: current.target })
        }}
      </p>
      <!-- The one thing to check: the sign-in opens this computer. An agent chose the name, so it stands out then. -->
      <p v-if="current.kind === 'entra'" ref="opens" :data-decided="returns === 'paste' || undefined" :class="{ message: current.opened_by !== 'user' }" :data-tone="current.opened_by !== 'user' ? 'warning' : undefined" data-testid="rdp-prompt-opens">
        <Icon v-if="current.opened_by !== 'user'" name="alert" /><span><PlainText :text="t(current.opened_by === 'agent' ? 'rdp.entra.opensAgent' : 'rdp.entra.opens', { device: current.device_name ?? '' })" /></span>
      </p>
      <!-- What the question is about scrolls when the window is small; the field and the buttons stay in view. -->
      <ScrollArea :label="t('prompt.details')">
        <!-- For a certificate, what the decision rests on comes first: the fingerprints and the advice. The facts follow
             (at a large text size they are the part that scrolls). -->
        <template v-if="current.kind === 'certificate_changed'">
          <p class="prompt-fingerprint" data-testid="rdp-prompt-known">
            <span class="quoted-label">{{ t(entraChange === 'First' ? 'rdp.prompt.changedEntraFirst.known' : 'rdp.prompt.knownFingerprint') }}</span>
            <code class="fingerprint">{{ current.known_fingerprint }}</code>
          </p>
          <p class="prompt-fingerprint" data-testid="rdp-prompt-presented">
            <span class="quoted-label">{{ t('rdp.prompt.presentedFingerprint') }}</span>
            <code class="fingerprint" :data-tone="entraChange === 'First' ? undefined : 'danger'" data-testid="rdp-prompt-fingerprint">{{ current.fingerprint }}</code>
          </p>
          <p v-if="entraChange" class="prompt-fingerprint">
            <span class="quoted-label">{{ t('rdp.prompt.entraDevice') }}</span>
            <code class="fingerprint" data-testid="rdp-prompt-entra-device">{{ current.entra_device }}</code>
          </p>
          <p class="field-hint" data-testid="rdp-prompt-changed-help">{{ t(entraChange ? `rdp.prompt.changedEntra${entraChange}.help` : 'rdp.prompt.changedHelp') }}</p>
        </template>
        <template v-else-if="current.kind === 'certificate_unknown'">
          <p class="prompt-fingerprint">
            <span class="quoted-label">{{ t('rdp.prompt.fingerprint') }}</span>
            <code class="fingerprint" data-testid="rdp-prompt-fingerprint">{{ current.fingerprint }}</code>
          </p>
          <p v-if="current.entra_device" class="prompt-fingerprint">
            <span class="quoted-label">{{ t('rdp.prompt.entraDevice') }}</span>
            <code class="fingerprint" data-testid="rdp-prompt-entra-device">{{ current.entra_device }}</code>
          </p>
          <p class="message" data-tone="warning"><Icon name="alert" /><span>{{ t(current.entra_device ? 'rdp.prompt.unknownEntraHelp' : 'rdp.prompt.unknownHelp') }}</span></p>
        </template>
        <dl v-if="current.kind === 'entra'" class="facts">
          <template v-if="coreTag(t, current.core)">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
          </template>
          <dt>{{ t('rdp.signIn.device') }}</dt>
          <dd data-testid="rdp-prompt-device"><strong><PlainText :text="current.device_name ?? ''" /></strong></dd>
          <dt>{{ t('connect.field.address') }}</dt>
          <dd data-testid="rdp-prompt-target"><PlainText :text="current.target" /></dd>
          <dt>{{ t('rdp.prompt.label.account') }}</dt>
          <dd data-testid="rdp-prompt-account"><PlainText :text="account(current)" /></dd>
          <dt>{{ t('rdp.entra.openedBy') }}</dt>
          <dd data-testid="rdp-prompt-opened-by" :data-by="current.opened_by"><PlainText :text="t(`rdp.entra.by${who(current)}`, { session: current.session })" /></dd>
          <template v-if="current.server_name">
            <dt>{{ t('rdp.entra.certificateName') }}</dt>
            <dd data-testid="rdp-prompt-computer"><PlainText :text="current.server_name" /></dd>
          </template>
          <dt>{{ t('rdp.prompt.label.certificate') }}</dt>
          <dd><code class="fingerprint-inline" data-testid="rdp-prompt-fingerprint">{{ current.fingerprint }}</code></dd>
        </dl>
        <template v-if="current.kind === 'entra'">
          <template v-if="signing !== 'browser'">
            <p class="field-hint" data-testid="rdp-prompt-page">{{ t(remote ? 'rdp.entra.pageRemote' : 'rdp.entra.page') }}</p>
            <!-- The second way, beside the words that say when it helps: the row below keeps one main button. -->
            <div v-if="signing !== 'finishing'" class="entra-browser-offer">
              <p class="field-hint" data-testid="rdp-prompt-browser-help">{{ t('rdp.entra.browser.help') }}</p>
              <ApproveButton follows :own="own" :when="signing === 'closed'" :after="after" class="btn btn-sm" data-testid="rdp-prompt-browser" :busy="busy" @approve="microsoft(currentKey!, 'browser')"><Icon name="globe" />{{ t('rdp.entra.browser.use') }}</ApproveButton>
            </div>
          </template>
        </template>
        <dl v-else class="facts">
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
        <ApproveButton class="btn" data-testid="rdp-prompt-accept" :after="after" :disabled="busy" @approve="send(currentKey!, 'accept')">{{ t('rdp.prompt.accept') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'certificate_changed'" class="actions">
        <TimeLeft :until="until" testid="rdp-prompt-time" />
        <button type="button" class="btn btn-primary" data-testid="rdp-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
        <ApproveButton class="btn" :class="{ 'btn-danger': entraChange !== 'First' }" data-testid="rdp-prompt-accept" :after="after" :disabled="busy" @approve="send(currentKey!, 'accept')">{{ t(entraChange ? `rdp.prompt.changedEntra${entraChange}.accept` : 'rdp.prompt.acceptChanged') }}</ApproveButton>
      </div>
      <template v-else-if="current.kind === 'entra'">
        <div class="actions">
          <!-- In the row that stays in view; always there, so that what it says is read out. -->
          <div role="status" class="actions-state" :class="{ 'visually-hidden': signing === 'closed' || returns === 'paste' }" data-testid="rdp-prompt-signing" :data-state="signing">
            <p v-if="signing !== 'closed'" class="connect-running"><progress v-if="signing === 'finishing'" class="spinner" aria-hidden="true"></progress><Icon v-else :name="signing === 'browser' ? 'globe' : 'appWindow'" /><span>{{ t(`rdp.entra.state.${returns === 'itself' ? 'browserItself' : signing}`) }}</span></p>
          </div>
          <TimeLeft :until="until" testid="rdp-prompt-time" />
          <button ref="cancelButton" type="button" class="btn" data-testid="rdp-prompt-cancel" :autofocus="current.opened_by !== 'user'" :aria-disabled="busy" @click="back(currentKey!)">{{ t(signing === 'open' ? 'rdp.entra.close' : signing === 'browser' ? 'rdp.entra.browser.stop' : 'prompt.cancel') }}</button>
          <!-- The address signs the person in to a computer that an agent asked for: the warning about it has been seen first. -->
          <ApproveButton v-if="returns === 'paste'" type="submit" form="rdp-entra-form" class="btn btn-primary" data-testid="rdp-entra-paste" :own="own" :when="current.opened_by !== 'user'" :region="() => opens" :after="after">{{ t('rdp.entra.browser.send') }}</ApproveButton>
          <ApproveButton v-else-if="signing !== 'finishing' && !returns" :own="own" :when="signing === 'closed'" :after="after" class="btn btn-primary" data-testid="rdp-prompt-entra" :autofocus="current.opened_by === 'user'" :busy="busy" @approve="microsoft(currentKey!, 'window')"><Icon name="appWindow" />{{ t(signing === 'open' ? 'rdp.entra.show' : 'rdp.entra.signIn') }}</ApproveButton>
        </div>
      </template>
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
      <p v-if="problem" ref="problemEl" class="message" data-tone="danger" role="alert" data-testid="rdp-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="rdp-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
