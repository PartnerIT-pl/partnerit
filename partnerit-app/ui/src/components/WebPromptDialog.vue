<script setup lang="ts">
// The questions of web sessions (src-tauri/src/web_prompts.rs): one at a time, as a native modal dialog keyed by the
// question, with the parts and styles of the RDP and VNC questions (RdpPromptDialog.vue). It waits while an SSH, RDP or
// VNC question is open, so two blocking questions never stack. Closing the dialog (Escape) gives the safe answer.
//
//   - origin: a site new to the session (the owner's rule: every new origin is asked, once per session, whoever caused
//     it). The site is the largest text; the sentence above it says who leads there (the agent's tool, a link, a
//     redirect, a script, a frame inside the page). Refuse has the keyboard; neither button is the primary one, as for
//     an unknown certificate. The end of an agent's tunnel is asked the same way before the session opens; that answer
//     does not belong to a session, so the hint under it says how long it counts.
//   - host: a session whose browser runs on this computer (the opt-in local-browser mode) wants a connection to a host
//     outside the sites allowed in it; the core holds the connection until the answer (once per host and session). It
//     has the keyboard model of a new site: the host and port are the largest text, the sentence above names the allowed
//     page that asked, Refuse has the keyboard, neither button is primary, and Escape refuses.
//   - certificate: an untrusted certificate, or one that changed for a site trusted before. As RDP's: the fingerprints
//     first; a changed certificate is said plainly, Refuse is the primary button and trusting the new one is marked as
//     the dangerous choice.
//   - secret: a password or one-time code for a field of the page. That the value goes into the page and not to the
//     agent is the first thing under the title, before the field (forms/sms-otp-form: the hint above the field). A
//     one-time code is a plain text field (`inputmode=numeric`, `autocomplete=one-time-code`), a password a masked one.
//     A field in a frame of another site: the sentence names the frame's site and the page around it, and says which of
//     the two gets the value. A sandboxed frame has no site that could be trusted: it is called an isolated frame, and a
//     warning says what is known of its document. A page that its server sandboxed is called an isolated page, with a
//     warning of its own. The same for a file chooser.
//   - auth: HTTP authentication. The account and the password are both typed here: the server's challenge names no
//     account. Basic authentication over plain HTTP is warned about. Another site than the page's may ask, for something
//     the page loads from it: both are named, and where the values go is then a warning.
//   - ask_user: the agent's request. Its words are quoted as the agent's, not as the window's. "Do it in the page" takes
//     control and opens the page's tab; the request then waits in the tab (WebPanel.vue), and giving control back answers
//     it. "Refuse" tells the agent the user will not.
//   - file_chooser: the page opened its file chooser. "Choose files…" (it has the keyboard) opens the system's own
//     dialog for opening files (dialogs.ts), where the person can also type a path; files dropped from the file manager
//     onto the window are taken too (the window's drop event carries their paths). The page gets paths only. Each file
//     is listed with its name first and its path under it; once files are chosen the keyboard goes to Upload. Upload
//     sends them one after another over the link (`files_put`), each with its progress, and answers the question with the uploads; a file that is refused (too large, not a file)
//     stops there and says why, the rest stay, and Upload goes on from it. Refuse, or Escape, answers with no file; while
//     files are being sent, Escape stops the sending first.
//   - download: the page started a download. Its file name is the largest text; Keep has it kept on the core, where the
//     page's tab lists it with "Save to this computer" (WebDownloads.vue). Neither button is the primary one; Don't keep
//     has the keyboard, and Escape answers it.
//
// The typed values are read from the fields when they are sent, the fields are cleared at once, and the values go to
// Rust only (`web_prompt_answer`): no v-model, no store, no event, no log. Autocomplete is off for the password, so that
// no WebView offers to keep it.
import { getCurrentWebview } from '@tauri-apps/api/webview'
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { deadlineOf } from '../question-deadlines'
import TimeLeft from './ui/TimeLeft.vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApiError, type WebChoice, type WebQuestion } from '../api'
import { pickFiles } from '../dialogs'
import { cancelTransfer, doneShare, newTransfer, putFile, transferOf } from '../files'
import { declined } from '../connect-attempt'
import { tunnelLine } from '../web-ways'
import { services } from '../services'
import { SETTLE_MS } from '../question-rules'
import { justShown, shownDialog, turnKey, waitingQuestions as waiting } from '../question-turn'
import { plain } from '../excerpt-lines'
import { errorText, formatSize } from '../text'
import { openDesktopTab } from '../workspace'
import ApproveButton from './ui/ApproveButton.vue'
import AgentText from './ui/AgentText.vue'
import FieldRisk from './ui/FieldRisk.vue'
import FormField from './ui/FormField.vue'
import OutsideHosts from './OutsideHosts.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import { coreTag, itemKey } from '../cores'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import ScrollArea from './ui/ScrollArea.vue'

const { t, te } = useI18n()
// The window's questions take turns (question-turn.ts): the shown one stays, whatever arrives meanwhile.
const current = computed(() => shownDialog('web', services.webPrompts))
/** When the core ends this question by itself (question-deadlines.ts); null without a limit. */
const until = computed(() => (current.value ? deadlineOf('web', current.value?.core, current.value?.id ?? '') : null))
const field = ref<HTMLInputElement | null>(null)
const account = ref<HTMLInputElement | null>(null)
const problem = ref<string | null>(null)
const sending = ref<string | null>(null)
/** The shown question's key: question ids are each core's own. */
const currentKey = computed(() => (current.value ? itemKey(current.value.core, current.value.id) : null))
const busy = computed(() => currentKey.value !== null && sending.value === currentKey.value)

const changed = computed(() => current.value?.kind === 'certificate' && Boolean(current.value.known_fingerprint))
/** The browser's own certificate was another than the one checked for the site (`CERT_DIFFERS_FROM_CHECK` of
 *  crates/web/src/session.rs): the tab was emptied and the site is blocked in the session until the person trusts it.
 *  Said plainly, as a changed certificate is, with Refuse as the primary button. */
/** The certificate's error by its name, and whether the core could not read what was accepted before. */
const certificate = computed(() => {
  const q = current.value?.kind === 'certificate' ? current.value : null
  return { name: q?.error ?? '', unread: Boolean(q?.known_unread) }
})
/** The tunnel the site is reached through, in one line: it says which machine answers under the site's name. */
const tunnel = computed(() => (current.value?.tunnel ? tunnelLine(t, current.value.tunnel) : null))
/** Said as a warning where the answer goes to that machine; the other questions with a tunnel have it among the facts. */
const tunnelWarning = computed(() => {
  const q = current.value
  if (!q || !tunnel.value) return null
  if (q.kind === 'origin') return t('web.prompt.tunnel.origin', { tunnel: tunnel.value })
  return q.kind === 'secret' || q.kind === 'auth' || q.kind === 'file_chooser' ? t('web.prompt.tunnel.value', { tunnel: tunnel.value }) : null
})
const differs = computed(() => current.value?.kind === 'certificate' && !changed.value && certificate.value.name === 'ERR_CERT_DIFFERS_FROM_CHECK')
/** A certificate question whose safe answer is the only one: a changed certificate, or one that differs from the check. */
const alarming = computed(() => changed.value || differs.value)
const otp = computed(() => current.value?.secret_kind === 'one-time-code')
/** The kind as the page names it: a changed certificate and a one-time code have titles of their own. */
const variant = computed(() => {
  const q = current.value
  if (!q) return ''
  if (q.kind === 'certificate') return changed.value ? 'certificateChanged' : differs.value ? 'certificateDiffers' : 'certificate'
  if (q.kind === 'secret') return otp.value ? 'code' : 'password'
  if (q.kind === 'file_chooser') return q.multiple ? 'files' : 'file'
  return q.kind
})
const ICON: Record<string, IconName> = { origin: 'globe', host: 'server', certificate: 'fingerprint', certificateChanged: 'alert', certificateDiffers: 'alert', password: 'lock', code: 'hash', auth: 'user', ask_user: 'message', file: 'upload', files: 'upload', download: 'download' }

/** Who leads to the new site, in words. */
function causeText(q: WebQuestion): string {
  const where = { origin: q.origin }
  if (q.top_level === false) return t('web.prompt.origin.frame', where)
  if (q.cause === 'api') return t('web.prompt.origin.agent', where)
  if (q.redirect || q.cause === 'redirect') return t('web.prompt.origin.redirect', where)
  if (q.cause && /anchorClick|formSubmission/.test(q.cause)) return t('web.prompt.origin.link', where)
  return t('web.prompt.origin.script', where)
}

/** The host a page of a local browser wants, with its port (an IPv6 literal in brackets). */
const hostPort = (q: WebQuestion) => {
  const host = q.host ?? ''
  const shown = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
  return q.port ? `${shown}:${q.port}` : shown
}

/** The field's name as the page gives it (as plain text), else its role, else a word for it. */
const fieldName = (q: WebQuestion) => plain(q.field_name || q.field_role || '') || t('web.prompt.secret.unnamed')
/**
 * Where the field, or the file chooser, is: in the page itself (null), in a frame of another site (`frame`), or in a
 * sandboxed frame (`isolated`), whose `origin` only says where its document came from. Then the page around it is named
 * as well, since the tab shows the page's address and not the frame's. A page can be sandboxed itself, by its server
 * (`isolatedPage`): then there is no frame and no page around it to speak of.
 */
const place = computed((): 'frame' | 'isolated' | 'isolatedPage' | null => {
  const q = current.value
  if (!q || (q.kind !== 'secret' && q.kind !== 'file_chooser')) return null
  return q.sandboxed ? (q.page_origin ? 'isolated' : 'isolatedPage') : q.page_origin ? 'frame' : null
})
/** The ending of the texts' keys for that place. */
const placeKey = computed(() => (place.value ? place.value[0].toUpperCase() + place.value.slice(1) : ''))
/** HTTP authentication asked for by another site than the page's, for something the page loads from it. */
const foreign = computed(() => current.value?.kind === 'auth' && Boolean(current.value.page_origin))
/** The document is sandboxed, a frame or the page: a warning goes with the question. */
const isolated = computed(() => place.value === 'isolated' || place.value === 'isolatedPage')
/** The two addresses for the texts. */
const sites = (q: WebQuestion) => ({ origin: q.origin, page: q.page_origin ?? q.origin })
/** What is known of a sandboxed document: the site it was loaded from, or that no site stands behind it. */
const isolatedFrom = (q: WebQuestion) =>
  /^https?:/i.test(q.origin) ? 'loaded' : /^about:srcdoc/i.test(q.origin) ? 'inline' : /^data:/i.test(q.origin) ? 'data' : 'other'
/** The warning about a sandboxed document. A page's own is loaded from a site or not; a frame's has more cases. */
const isolatedText = (q: WebQuestion) =>
  place.value === 'isolatedPage' ? t(`web.prompt.isolatedPage.${isolatedFrom(q) === 'loaded' ? 'loaded' : 'other'}`, sites(q)) : t(`web.prompt.frame.${isolatedFrom(q)}`, sites(q))
/** Basic authentication over plain HTTP: the password would travel in clear text. */
const plainBasic = (q: WebQuestion) => q.scheme?.toLowerCase() === 'basic' && (q.url ?? q.origin).startsWith('http:')

/** When the dialog said that the password is empty: sending it again after that sends it so. */
const emptyMeant = ref(0)
watch(
  () => currentKey.value,
  () => {
    problem.value = null
    emptyMeant.value = 0
  },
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
    // A key meant for what stood here until now sends no empty answer.
    if (value === '' && justShown()) return
    // The site gets an account without a password only when the person means it.
    if (value === '' && q.kind === 'auth' && !(emptyMeant.value && performance.now() - emptyMeant.value > SETTLE_MS)) {
      emptyMeant.value ||= performance.now()
      field.value?.focus()
      return
    }
  }
  if (field.value) field.value.value = ''
  sending.value = key
  problem.value = null
  try {
    // Without its certificate the page does not load, so the attempt ends; other refusals leave a page to look at.
    if (q.kind === 'certificate' && (choice === 'cancel' || choice === 'reject')) declined(q)
    await api.webPromptAnswer(q.id, choice, value, who, q.core)
  } catch (e) {
    if (currentKey.value === key) problem.value = errorText(t, te, asApiError(e))
  } finally {
    value = undefined
    if (sending.value === key) sending.value = null
  }
}

/** The safe answer of the shown question: what Escape and closing the dialog give. */
function dismiss(): void {
  const q = current.value
  const key = currentKey.value
  if (!q || !key) return
  if (q.kind === 'file_chooser') void refuseFiles(key)
  else if (q.kind === 'download') void keepDownload(key, false)
  else if (q.kind === 'host') void send(key, 'refuse')
  else void send(key, 'cancel')
}

/** Runs an answer of the question of `key` once, showing its refusal in the dialog. */
async function answer(key: string, fn: (q: WebQuestion) => Promise<unknown>): Promise<void> {
  const q = current.value
  if (!q || itemKey(q.core, q.id) !== key || sending.value === key) return
  sending.value = key
  problem.value = null
  try {
    await fn(q)
  } catch (e) {
    if (currentKey.value === key) problem.value = errorText(t, te, asApiError(e))
  } finally {
    if (sending.value === key) sending.value = null
  }
}

// ---- a download of the page: kept on the core, or not

const keepDownload = (key: string, keep: boolean) => answer(key, (q) => api.webDownloadAnswer(q.id, keep, q.core))

// ---- the page's file chooser: files of this computer, sent to the core, then the answer

interface Chosen {
  path: string
  /** The transfer that sends it, once Upload started it. */
  transfer: string | null
  /** The upload's id once the core has the file. */
  upload: string | null
  error: ApiError | null
}
const chosen = ref<Chosen[]>([])
const chooseButton = ref<HTMLButtonElement | null>(null)
const uploadButton = ref<InstanceType<typeof ApproveButton> | null>(null)
/** The system's dialog is open. */
const picking = ref(false)
const uploading = ref(false)
/** Files are being dragged over the window (its drop event says so). */
const dragging = ref(false)

watch(currentKey, () => {
  chosen.value = []
  picking.value = false
  uploading.value = false
  dragging.value = false
})

const baseName = (path: string) => path.split(/[\\/]/).filter(Boolean).pop() ?? path

function addPaths(paths: string[]): void {
  const q = current.value
  if (q?.kind !== 'file_chooser' || uploading.value) return
  const fresh = paths.map((p) => p.trim()).filter((p) => p && !chosen.value.some((c) => c.path === p))
  if (!fresh.length) return
  const items = fresh.map((path) => ({ path, transfer: null, upload: null, error: null }))
  // A page that takes one file: the file named last replaces the one before.
  chosen.value = q.multiple ? [...chosen.value, ...items] : [items[items.length - 1]]
}

/** Opens the system's dialog for the question of `key`; the files chosen there join the list, and Upload gets the keyboard. */
async function choose(key: string): Promise<void> {
  if (picking.value || uploading.value) return
  problem.value = null
  picking.value = true
  try {
    const q = current.value
    const title = q && isolated.value ? t(`web.prompt.files.dialogTitle${placeKey.value}`, sites(q)) : t('web.prompt.files.dialogTitle', { origin: q?.origin ?? '' })
    const paths = await pickFiles(title, q?.multiple !== false)
    if (currentKey.value !== key) return
    addPaths(paths)
    await nextTick()
    ;(paths.length ? uploadButton.value : chooseButton.value)?.focus()
  } catch (e) {
    if (currentKey.value === key) problem.value = errorText(t, te, asApiError(e))
  } finally {
    picking.value = false
  }
}

function removeChosen(i: number): void {
  chosen.value.splice(i, 1)
  chooseButton.value?.focus()
}

const chosenTransfer = (c: Chosen) => (c.transfer ? transferOf(current.value?.core ?? null, c.transfer) : undefined)
function chosenProgress(c: Chosen): string {
  const x = chosenTransfer(c)
  if (!x) return ''
  return x.size > 0 ? t('files.progress', { sent: formatSize(x.sent), size: formatSize(x.size) }) : t('files.progressUnknown', { sent: formatSize(x.sent) })
}

/** Sends the chosen files one after another, then answers the question with their uploads. */
async function upload(key: string): Promise<void> {
  const q = current.value
  if (!q || q.kind !== 'file_chooser' || itemKey(q.core, q.id) !== key || uploading.value || !chosen.value.length) return
  uploading.value = true
  problem.value = null
  try {
    for (const c of chosen.value) {
      if (c.upload) continue
      c.error = null
      c.transfer = newTransfer('put')
      try {
        c.upload = await putFile(q.core ?? null, q.session, c.path, c.transfer)
      } catch (e) {
        c.error = e as ApiError
        return
      }
      if (currentKey.value !== key) return
    }
    await answer(key, (x) => api.webFilesAnswer(x.id, chosen.value.map((c) => c.upload!), x.core))
  } finally {
    uploading.value = false
  }
}

/** Stops the file that is being sent; the ones already sent stay for the next Upload. */
async function stopUpload(): Promise<void> {
  const core = current.value?.core ?? null
  for (const c of chosen.value) if (c.transfer && !c.upload) await cancelTransfer(core, c.transfer)
}

/** Refuses the chooser (no file); while files are being sent, stops the sending instead. */
async function refuseFiles(key: string): Promise<void> {
  if (uploading.value) return stopUpload()
  await answer(key, (q) => api.webFilesAnswer(q.id, [], q.core))
}

// Files dropped on the window while the chooser is shown: the window's own drop event carries their paths.
let offDrop: (() => void) | null = null
watch(
  () => current.value?.kind === 'file_chooser',
  async (on) => {
    offDrop?.()
    offDrop = null
    if (!on || !('__TAURI_INTERNALS__' in window)) return
    try {
      const off = await getCurrentWebview().onDragDropEvent((e) => {
        const p = e.payload
        dragging.value = p.type === 'enter' || p.type === 'over'
        if (p.type === 'drop') addPaths(p.paths)
      })
      if (current.value?.kind === 'file_chooser') offDrop = off
      else off()
    } catch {
      // No drop events here: the system's dialog is the way.
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => offDrop?.())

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
    :question="turnKey('web', current)"
    labelledby="web-prompt-title"
    :describedby="`${changed ? 'web-prompt-changed' : differs ? 'web-prompt-differs' : isolated ? 'web-prompt-text web-prompt-isolated' : 'web-prompt-text'}${certificate.unread ? ' web-prompt-unread' : ''}${foreign ? ' web-prompt-destination' : ''}${tunnelWarning ? ' web-prompt-tunnel' : ''}`"
    @cancel="dismiss()"
    @dismissed="dismiss()"
  >
    <div class="modal-body prompt" data-testid="web-prompt" :data-kind="current.kind" :data-variant="variant">
      <div class="modal-head" :data-tone="alarming ? 'danger' : undefined">
        <Icon :name="ICON[variant] ?? 'globe'" />
        <h2 id="web-prompt-title" data-testid="web-prompt-title">{{ t(`web.prompt.kind.${variant}`) }}</h2>
      </div>

      <!-- What the question is about, in one sentence; a changed certificate is said first and plainly. -->
      <p v-if="changed" id="web-prompt-changed" class="message" data-tone="danger" data-testid="web-prompt-changed">
        <Icon name="alert" /><span><PlainText :text="t('web.prompt.certificate.changed', { origin: current.origin })" /></span>
      </p>
      <p v-else-if="differs" id="web-prompt-differs" class="message" data-tone="danger" data-testid="web-prompt-differs">
        <Icon name="alert" /><span><PlainText :text="t('web.prompt.certificate.differs', { origin: current.origin })" /></span>
      </p>
      <p v-else-if="current.kind === 'origin'" id="web-prompt-text" class="field-hint" data-testid="web-prompt-cause" :data-cause="current.cause ?? ''"><PlainText :text="causeText(current)" /></p>
      <p v-else-if="current.kind === 'host'" id="web-prompt-text" class="field-hint" data-testid="web-prompt-asked-by" :data-origin="current.origin">{{ t('web.prompt.host.text', { origin: current.origin }) }}</p>
      <p v-else-if="current.kind === 'certificate'" id="web-prompt-text" class="field-hint">{{ t('web.prompt.certificate.text', { origin: current.origin }) }}</p>
      <p v-else-if="current.kind === 'secret'" id="web-prompt-text" class="field-hint">
        {{ t(`web.prompt.secret.${otp ? 'textCode' : 'text'}${placeKey}`, { field: fieldName(current), ...sites(current) }) }}
      </p>
      <p v-else-if="current.kind === 'auth'" id="web-prompt-text" class="field-hint">
        <PlainText :text="t(`web.prompt.auth.${current.proxy ? 'proxyText' : foreign ? 'textOther' : 'text'}`, sites(current))" />
      </p>
      <p v-else-if="current.kind === 'file_chooser'" id="web-prompt-text" class="field-hint">
        {{ t(`web.prompt.${current.multiple ? 'files' : 'file'}.text${placeKey}`, sites(current)) }}
      </p>
      <p v-else-if="current.kind === 'download'" id="web-prompt-text" class="field-hint">{{ t('web.prompt.download.text', { origin: current.origin }) }}</p>
      <p v-else id="web-prompt-text" class="field-hint">{{ t('web.prompt.ask.text', { session: current.session, origin: current.origin }) }}</p>

      <!-- The core could not read the certificates accepted before: it cannot say that this one changed. -->
      <p v-if="certificate.unread" id="web-prompt-unread" class="message" data-tone="warning" data-testid="web-prompt-unread">
        <Icon name="alert" /><span>{{ t('web.prompt.certificate.unread') }}</span>
      </p>

      <!-- A sandboxed frame or page: nothing proves whose content it is. Said before the files are chosen, and with the question itself to
           assistive technology. -->
      <p v-if="current.kind === 'file_chooser' && isolated" id="web-prompt-isolated" class="message" data-tone="warning" data-testid="web-prompt-isolated" :data-from="isolatedFrom(current)">
        <Icon name="alert" /><span>{{ isolatedText(current) }}</span>
      </p>
      <!-- Files for a frame: which of the two sites gets them. -->
      <p v-if="current.kind === 'file_chooser' && place === 'frame'" class="message" data-tone="info" data-testid="web-prompt-destination">
        <Icon name="info" /><span>{{ t(`web.prompt.${current.multiple ? 'files' : 'file'}.destinationFrame`, sites(current)) }}</span>
      </p>

      <!-- The site of a new-origin question: the largest text of the dialog, since the decision is about it. -->
      <p v-if="current.kind === 'origin'" class="web-prompt-origin" data-testid="web-prompt-origin"><PlainText :text="current.origin" /></p>
      <!-- The host of a local browser's connection: the largest text, since the decision is about it. -->
      <p v-if="current.kind === 'host'" class="web-prompt-origin" data-testid="web-prompt-host" :data-host="current.host" :data-port="current.port"><PlainText :text="hostPort(current)" /></p>
      <!-- The file of a download: the largest text, since the decision is about it. -->
      <template v-if="current.kind === 'download'">
        <p class="web-prompt-origin" data-testid="web-prompt-download-name"><PlainText :text="current.suggested_name || t('web.prompt.download.unnamed')" /></p>
        <p class="field-hint">{{ t('web.prompt.download.help') }}</p>
      </template>
      <!-- The page's file chooser: the files named so far, then the field that names one more. -->
      <template v-if="current.kind === 'file_chooser'">
        <ul v-if="chosen.length" class="web-chosen" data-testid="web-files-chosen" :aria-label="t('web.prompt.files.chosen')">
          <li v-for="(c, i) in chosen" :key="c.path" class="web-chosen-file" data-testid="web-file-chosen" :data-state="c.upload ? 'sent' : c.error ? 'failed' : c.transfer ? 'sending' : 'waiting'">
            <Icon name="file" />
            <span class="web-chosen-text">
              <span class="web-chosen-name">{{ baseName(c.path) }}</span>
              <span class="muted web-file-path">{{ c.path }}</span>
              <span v-if="c.upload" class="web-file-note" role="status"><Icon name="check" class="web-file-ok" />{{ t('web.prompt.files.sent') }}</span>
              <span v-else-if="c.error" class="web-file-note" data-tone="danger" role="alert" data-testid="web-file-failed" :data-code="c.error.code"><Icon name="alert" /><span>{{ errorText(t, te, c.error) }}</span></span>
              <span v-else-if="c.transfer && chosenTransfer(c)" class="web-file-progress">
                <progress class="transfer-bar" max="1" :value="doneShare(chosenTransfer(c)!) ?? undefined" :aria-label="t('web.prompt.files.sending', { name: baseName(c.path) })" data-testid="web-file-progress"></progress>
                <span class="muted" aria-hidden="true">{{ chosenProgress(c) }}</span>
              </span>
            </span>
            <button
              v-if="!uploading && !c.upload"
              type="button"
              class="btn btn-sm btn-icon btn-quiet"
              :aria-label="t('web.prompt.files.remove', { name: baseName(c.path) })"
              v-tip="t('web.prompt.files.remove', { name: baseName(c.path) })"
              data-testid="web-file-remove"
              @click="removeChosen(i)"
            ><Icon name="x" /></button>
          </li>
        </ul>
        <div class="web-chooser-field" :data-dragging="dragging">
          <button
            ref="chooseButton"
            type="button"
            class="btn"
            autofocus
            aria-describedby="web-prompt-drop"
            data-testid="web-file-choose"
            :aria-disabled="picking || uploading"
            @click="choose(currentKey!)"
          >
            <Icon name="folder" />{{ chosen.length && current.multiple ? t('web.prompt.files.chooseMore') : current.multiple ? t('web.prompt.files.choose') : t('web.prompt.file.choose') }}
          </button>
          <p id="web-prompt-drop" class="field-hint">{{ t(current.multiple ? 'web.prompt.files.drop' : 'web.prompt.file.drop') }}</p>
        </div>
      </template>
      <!-- The agent's words, quoted as the agent's. -->
      <blockquote v-if="current.kind === 'ask_user'" class="quoted web-prompt-message" data-testid="web-prompt-message">
        <p class="quoted-label">{{ t('web.prompt.ask.label') }}</p>
        <AgentText :text="current.message ?? ''" :label="t('web.prompt.ask.label')" />
      </blockquote>
      <!-- Where a typed value goes: said before the field. -->
      <p v-if="current.kind === 'secret' || current.kind === 'auth'" id="web-prompt-destination" class="message" :data-tone="foreign ? 'warning' : 'info'" data-testid="web-prompt-destination">
        <Icon :name="foreign ? 'alert' : 'lock'" /><span>{{ current.kind === 'auth' ? t(`web.prompt.auth.destination${foreign ? 'Other' : ''}`, sites(current)) : t(`web.prompt.secret.destination${place === 'isolatedPage' ? '' : placeKey}`, sites(current)) }}</span>
      </p>
      <!-- The address does not say which machine answers behind a tunnel, so the machine is named. -->
      <p v-if="tunnelWarning" id="web-prompt-tunnel" class="message" data-tone="warning" data-testid="web-prompt-tunnel">
        <Icon name="alert" /><span><PlainText :text="tunnelWarning" /></span>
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
          <p v-if="differs" class="field-hint">{{ t('web.prompt.certificate.differsHelp') }}</p>
          <p v-else class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('web.prompt.certificate.help') }}</span></p>
        </template>
        <template v-else-if="current.kind === 'origin'">
          <!-- The site is on a host outside the agent's workspace. Unlike a hand-over, the answer covers the site alone. -->
          <template v-if="current.outside">
            <OutsideHosts :of="current.outside" />
            <p class="message" data-tone="warning" data-testid="web-prompt-outside"><Icon name="workspace" /><span>{{ t('workspaces.ask.web') }}</span></p>
          </template>
          <p class="field-hint" data-testid="web-prompt-counts">{{ t(current.before_opening ? 'web.prompt.origin.helpTunnel' : 'web.prompt.origin.help') }}</p>
        </template>
        <p v-else-if="current.kind === 'host'" class="field-hint">{{ t('web.prompt.host.help') }}</p>
        <dl class="facts">
          <template v-if="coreTag(t, current.core)">
            <dt>{{ t('cores.tag.label') }}</dt>
            <dd data-testid="question-core" :data-core="current.core">{{ coreTag(t, current.core) }}</dd>
          </template>
          <template v-if="current.kind !== 'origin'">
            <dt>{{ t(`web.prompt.label.${current.kind === 'host' ? 'askedBy' : place === 'isolatedPage' ? 'pageLoadedFrom' : place === 'isolated' ? 'loadedFrom' : place ? 'frame' : 'site'}`) }}</dt>
            <dd data-testid="web-prompt-site"><PlainText :text="current.origin" /></dd>
          </template>
          <template v-if="place && place !== 'isolatedPage'">
            <dt>{{ t('web.prompt.label.page') }}</dt>
            <dd data-testid="web-prompt-page"><PlainText :text="sites(current).page" /></dd>
          </template>
          <template v-if="foreign">
            <dt>{{ t('web.prompt.label.loadedBy') }}</dt>
            <dd data-testid="web-prompt-page"><PlainText :text="sites(current).page" /></dd>
          </template>
          <template v-if="current.url && current.kind !== 'certificate'">
            <dt>{{ t('web.prompt.label.address') }}</dt>
            <dd class="web-prompt-url" data-testid="web-prompt-url"><PlainText :text="current.url" /></dd>
          </template>
          <template v-if="tunnel">
            <dt>{{ t('web.tunnel.title') }}</dt>
            <dd data-testid="web-prompt-through"><PlainText :text="tunnel" /></dd>
          </template>
          <template v-if="current.kind === 'certificate' && certificate.name">
            <dt>{{ t('web.prompt.label.error') }}</dt>
            <dd data-testid="web-prompt-error"><code><PlainText :text="certificate.name" /></code></dd>
          </template>
          <template v-if="current.kind === 'secret'">
            <dt>{{ t('web.prompt.label.field') }}</dt>
            <dd data-testid="web-prompt-field-name"><PlainText :text="fieldName(current)" /></dd>
          </template>
          <template v-if="current.kind === 'auth'">
            <template v-if="current.realm">
              <dt>{{ t('web.prompt.label.realm') }}</dt>
              <dd data-testid="web-prompt-realm"><PlainText :text="current.realm" /></dd>
            </template>
            <dt>{{ t('web.prompt.label.scheme') }}</dt>
            <dd data-testid="web-prompt-scheme"><PlainText :text="current.scheme" /></dd>
          </template>
          <dt>{{ t('prompt.label.session') }}</dt>
          <dd data-testid="web-prompt-session"><PlainText :text="current.session" /></dd>
          <template v-if="current.purpose">
            <dt>{{ t('prompt.label.purpose') }}</dt>
            <dd data-testid="web-prompt-purpose"><PlainText :text="current.purpose" /></dd>
          </template>
        </dl>
      </ScrollArea>

      <!-- The same for a typed value, right above its field: a small window scrolls to the field, which has the keyboard, and
           the warning has to be in view with it. -->
      <p v-if="current.kind === 'secret' && isolated" id="web-prompt-isolated" class="message" data-tone="warning" data-testid="web-prompt-isolated" :data-from="isolatedFrom(current)">
        <Icon name="alert" /><span>{{ isolatedText(current) }}</span>
      </p>

      <!-- A new site and an unknown certificate: two plain buttons, and the refusal has the keyboard. -->
      <div v-if="current.kind === 'origin'" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button type="button" class="btn" data-testid="web-prompt-refuse" autofocus :disabled="busy" @click="send(currentKey!, 'refuse')">{{ t('web.prompt.origin.refuse') }}</button>
        <ApproveButton class="btn" data-testid="web-prompt-allow" :disabled="busy" @approve="send(currentKey!, 'allow')">{{ t('web.prompt.origin.allow') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'host'" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button type="button" class="btn" data-testid="web-prompt-refuse" autofocus :disabled="busy" @click="send(currentKey!, 'refuse')">{{ t('web.prompt.origin.refuse') }}</button>
        <ApproveButton class="btn" data-testid="web-prompt-allow" :disabled="busy" @approve="send(currentKey!, 'allow')">{{ t('web.prompt.host.allow') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'certificate' && !alarming" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button type="button" class="btn" data-testid="web-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
        <ApproveButton class="btn" data-testid="web-prompt-accept" :disabled="busy" @approve="send(currentKey!, 'accept')">{{ t('rdp.prompt.accept') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'certificate'" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button type="button" class="btn btn-primary" data-testid="web-prompt-reject" autofocus :disabled="busy" @click="send(currentKey!, 'reject')">{{ t('rdp.prompt.reject') }}</button>
        <ApproveButton class="btn btn-danger" data-testid="web-prompt-accept" :disabled="busy" @approve="send(currentKey!, 'accept')">{{ t('rdp.prompt.acceptChanged') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'download'" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button type="button" class="btn" data-testid="web-prompt-download-refuse" autofocus :disabled="busy" @click="keepDownload(currentKey!, false)">{{ t('web.prompt.download.refuse') }}</button>
        <ApproveButton class="btn" data-testid="web-prompt-download-keep" :disabled="busy" @approve="keepDownload(currentKey!, true)"><Icon name="download" />{{ t('web.prompt.download.keep') }}</ApproveButton>
      </div>
      <div v-else-if="current.kind === 'file_chooser'" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button v-if="uploading" type="button" class="btn" data-testid="web-prompt-files-stop" @click="stopUpload()">{{ t('web.prompt.files.stop') }}</button>
        <button v-else type="button" class="btn" data-testid="web-prompt-files-refuse" :disabled="busy" @click="refuseFiles(currentKey!)">{{ t('web.prompt.files.refuse') }}</button>
        <ApproveButton ref="uploadButton" own class="btn btn-primary" data-testid="web-prompt-files-upload" :disabled="busy || uploading || !chosen.length" @approve="upload(currentKey!)">
          <Icon name="upload" />{{ current.multiple && chosen.length > 1 ? t('web.prompt.files.uploadMany', { n: chosen.length }) : t('web.prompt.files.upload') }}
        </ApproveButton>
      </div>
      <div v-else-if="current.kind === 'ask_user'" class="actions">
        <TimeLeft :until="until" testid="web-prompt-time" />
        <button type="button" class="btn" data-testid="web-prompt-decline" :disabled="busy" @click="send(currentKey!, 'declined')">{{ t('web.ask.decline') }}</button>
        <button type="button" class="btn btn-primary" data-testid="web-prompt-in-page" autofocus :disabled="busy" @click="doInPage(current)">
          <Icon name="keyboard" />{{ t('web.ask.inPageButton') }}
        </button>
      </div>
      <form v-else class="prompt-form" @submit.prevent="send(currentKey!, 'text')">
        <FormField v-if="current.kind === 'auth'" id="web-prompt-account" :label="t('web.prompt.auth.account')" label-testid="web-prompt-account-label">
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
        </FormField>
        <FormField
          id="web-prompt-field"
          v-slot="{ describedby }"
          :label="current.kind === 'auth' ? t('web.prompt.auth.password') : t(otp ? 'web.prompt.secret.fieldCode' : 'web.prompt.secret.field', { field: fieldName(current) })"
          label-testid="web-prompt-label"
          :note="otp ? t('web.prompt.secret.neverStoredCode') : t('web.prompt.secret.neverStored')"
        >
          <FieldRisk v-if="current.kind === 'secret' && isolated" :text="t('web.prompt.riskPage')" />
          <FieldRisk v-else-if="current.kind === 'auth' && plainBasic(current)" :text="t('web.prompt.riskOpen')" />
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
            :aria-describedby="describedby"
            :disabled="busy"
          />
        </FormField>
        <div class="actions">
          <TimeLeft :until="until" testid="web-prompt-time" />
          <button type="button" class="btn" data-testid="web-prompt-cancel" :disabled="busy" @click="send(currentKey!, 'cancel')">{{ t('prompt.cancel') }}</button>
          <ApproveButton own type="submit" class="btn btn-primary" data-testid="web-prompt-submit" :disabled="busy">{{ current.kind === 'auth' ? t('web.prompt.auth.submit') : t('web.prompt.secret.submit') }}</ApproveButton>
        </div>
      </form>
      <p v-if="emptyMeant && !busy" class="message" data-tone="warning" role="alert" data-testid="web-prompt-empty"><Icon name="alert" /><span>{{ t('web.prompt.auth.empty') }}</span></p>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="web-prompt-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <p v-if="waiting" class="field-hint" data-testid="web-prompt-waiting">{{ t('prompt.waiting', { n: waiting }) }}</p>
    </div>
  </ModalDialog>
</template>
