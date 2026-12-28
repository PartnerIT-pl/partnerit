<script setup lang="ts">
// "Connect to <host>" (design `direct-connect.md` 3.6, 4.2, 5, 6.2 and 15): a blocking form in a native modal dialog
// (ui-components/dialog, Rule 1; forms/forms: one radio group for a choice among few, a select for the core). The
// person picks a way in (one radio per current access entry: the arrow keys move, Enter connects), adjusts the fields
// prefilled from it for this connection only (the account name, the port or display, the RDP domain), picks the core
// the connection goes through, and connects. Nothing here asks for a password: the window asks when the client needs
// one, as for every connection. An entry an agent suggested, or one to be confirmed, says so and is confirmed (it
// becomes the person's fact) by Connect itself. VNC without an SSH tunnel carries the warning that VNC is not
// encrypted (owner's decision 5). A web panel opens in a tab of the window through the chosen core; "Open in your
// browser" is offered only when that core is the local one (owner's decision 4).
// The core (design 5): the cores of the window's list that reached the host, newest first, then the others ("has not
// connected to this host yet"); the default is the one chosen last for the host, else the core whose registry is
// shown when it reached the host, else the newest that did. Host ids are each core's own: through another core the
// window sends the address, port and account and the host's expected fingerprints, never the host id.
// Connect runs the attempt (connect-run.ts): SSH goes on in its tab; RDP, VNC and web show the attempt here, in the place
// of the form, with Cancel (ConnectProgress.vue), and a failed or cancelled one comes back to the form as it was.
// A host with no way in recorded offers what the ways-in list offers: Add, Check the default ports, Ask an agent; with
// more than one core linked, also the core the probe runs through (job-w646.18; default: the core that lists the host).
// A web panel says how it is reached (WebWayFields.vue, job-2ona): the entry's own way is chosen first (directly, through an
// SSH host, or, on a cluster's or a cloud account's record, through the core's forward); the person may choose another for
// this connection. An unchanged way sends only the entry, so the core applies the record's binding itself. A cluster's or an
// account's own ways (its contexts and profiles, protocols k8s and cloud) are not ways to connect and are not listed.
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  accessApi,
  addressText,
  addSuggestion,
  checkCores,
  connectUi,
  DEFAULT_PORT,
  hostPart,
  isConsole,
  loadWays,
  missingProbed,
  openAskAgent,
  openConnect,
  openEntryDialog,
  probeDefaults,
  rememberCore,
  rememberedCore,
  targetText,
  waysOf,
  type AccessEntry,
  type ConnectDraft,
  PROTOCOLS,
  type Protocol,
} from '../access'
import { confirmKey, isStaleEntry, shownEntry, toConfirm } from '../access-confirm'
import { coreOfInstance, coreWords, day, entrySource, protocolName } from '../access-text'
import { asApiError, shownCore, type CoreRow } from '../api'
import { connectPressed } from '../connect-attempt'
import { focusWithProblem, useConnectRun } from '../connect-run'
import { isTarget, targetRow } from '../targets'
import { argsTunnel, BINDING, emptyWay, entryTunnel, readWay, sameWay, tunnelLine, wayOfEntry, type WayDraft, type WayField } from '../web-ways'
import WebWayFields from './WebWayFields.vue'
import CopyCommand from './ui/CopyCommand.vue'
import { coreLabel, cores } from '../cores'
import { hostRow } from '../kb'
import { kbErrorText } from '../kb-text'
import { announce } from '../notify'
import { personApi } from '../person-sessions'
import { hostName } from '../registry'
import { app } from '../state'
import { questionCovers } from '../question-turn'
import { useRdpSignIn } from '../rdp-sign-in'
import { useReached } from '../reached'
import { useSettled } from '../settle'
import { errorText } from '../text'
import { lineArgs, lineText, serialDraft, validBaud, type SerialDraft } from '../serial-line'
import RdpSignInFields from './RdpSignInFields.vue'
import SerialFields from './SerialFields.vue'
import ConfirmValues from './ConfirmValues.vue'
import ConnectProgress from './ConnectProgress.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ hostId: string; entry: string | null; draft?: ConnectDraft }>()
const { t, te } = useI18n()
const shown = shownCore()
const host = computed(() => hostRow(props.hostId))
const name = computed(() => (host.value ? hostName(host.value) : props.hostId.slice(0, 8)))
const ways = computed(() => waysOf(props.hostId, shown))
/** The ways to connect: not the retired ones, and not a cluster's or an account's own contexts and profiles. */
const entries = computed(() => (ways.value.data?.entries ?? []).filter((e) => !e.retired && PROTOCOLS.includes(e.protocol as Protocol)))
const fallback = computed(() => hostPart(host.value?.address))
const keyOf = (e: AccessEntry) => `${e.protocol}:${e.id}`
const ICON: Record<string, IconName> = { ssh: 'terminal', rdp: 'monitor', vnc: 'monitor', web: 'globe', telnet: 'terminal', serial: 'terminal' }

const chosen = ref<string>(props.entry ?? '')
const entry = computed(() => entries.value.find((e) => keyOf(e) === chosen.value))
const account = ref('')
const port = ref('')
const domain = ref('')
const { way: signIn, device, check: checkSignIn, args: signInArgs, change: changeSignIn } = useRdpSignIn(t, props.draft)
const { problem, problemCommand, needsEdit, offer, request, attempt, stuck, spoken, say, run, stop, dismiss, dismissed } = useConnectRun({ close, back, returned, recorded: true, reread })
/** How the web panel is reached, for this connection; `wayErrors` what is wrong with its fields. */
const way = ref<WayDraft>(emptyWay())
const wayErrors = ref<Partial<Record<WayField, string>>>({})
/** The way the chosen entry records, with the binding of the record when this window knows it (targets.ts). */
function entryDraft(e: AccessEntry | undefined): WayDraft {
  if (!e || e.protocol !== 'web') return emptyWay()
  const d = wayOfEntry(e)
  const b = d.way === 'direct' || d.way === 'ssh' ? null : BINDING[d.way]
  const linked = b && targetRow(props.hostId)?.ways.find((w) => (b.field === 'context' ? w.context : w.profile))
  return b && linked ? { ...d, [b.field]: (b.field === 'context' ? linked.context : linked.profile) ?? '' } : d
}
/** The line of the chosen serial port, for this connection. */
const serial = ref<SerialDraft>(serialDraft(null, null))
const serialErrors = ref<{ baud?: string }>({})
const busy = ref(false)
/** What is wrong with a field, said under it once the person presses Connect; gone as they type. */
const errors = ref<{ account?: string; device?: string; port?: string }>({})

onMounted(async () => {
  await loadWays(props.hostId, shown)
  if (!entry.value) chosen.value = entries.value[0] ? keyOf(entries.value[0]) : ''
  // The dialog opened while the ways in were still being read, so the keyboard went to the first button there was
  // (Cancel). Once they are here it goes to the way chosen, or to Add when there is none, unless the person moved it.
  await nextTick()
  const box = document.querySelector<HTMLElement>('[data-testid=connect-dialog]')
  const now = document.activeElement
  if (box && (!box.contains(now) || now === box || (now as HTMLElement | null)?.dataset.testid === 'connect-cancel'))
    box.querySelector<HTMLElement>('input[name=connect-way]:checked, [data-testid=connect-add]')?.focus()
})

let draft = props.draft
// The fields follow the entry chosen; what the person changes counts for this connection only.
watch(
  entry,
  (e) => {
    // The way back from an attempt: the fields as the person left them, the first time their way in is here.
    if (draft && e && keyOf(e) === props.entry) {
      ;({ account: account.value, port: port.value, domain: domain.value } = draft)
      way.value = draft.web ?? entryDraft(e)
      serial.value = draft.serial ?? serialDraft(e.serial_port, e.line, e.ready_lines)
      draft = undefined
      return
    }
    way.value = entryDraft(e)
    wayErrors.value = {}
    serial.value = serialDraft(e?.serial_port, e?.line, e?.ready_lines)
    serialErrors.value = {}
    account.value = e?.account ?? ''
    port.value = e ? String(e.port ?? (e.display !== null ? e.display : '')) : ''
    domain.value = e?.domain ?? ''
    signIn.value = 'password'
    device.value = ''
    errors.value = {}
    problem.value = null
  },
  { immediate: true },
)

watch(signIn, () => {
  delete errors.value.account
  delete errors.value.device
})
const signInAddress = computed(() => entry.value?.address ?? fallback.value ?? '')
/** The server takes only the other way to sign in: the form goes on with it. */
function useOffer(): void {
  if (!offer.value) return
  problem.value = null
  changeSignIn(offer.value, account.value, signInAddress.value)
}

// ---- the cores

interface CoreChoice {
  row: CoreRow
  label: string
  /** The newest connection of this core to the host, when it has one. */
  used: string | null
}
const linked = computed(() => (cores.view?.cores ?? []).filter((c) => c.link?.state === 'linked' || c.id === shown))
const reach = computed(() => host.value?.reachable_from ?? [])
function usedBy(row: CoreRow): string | null {
  const active = app.state?.core?.state === 'linked' ? app.state.core.instance : null
  const r = reach.value.find((x) => row.core?.instance === x.instance || (row.id === shown && active === x.instance))
  return r?.last_connected ?? null
}
const choices = computed<CoreChoice[]>(() => linked.value.map((row) => ({ row, label: coreLabel(t, row), used: usedBy(row) })))
const reached = computed(() => choices.value.filter((c) => c.used).sort((a, b) => (b.used ?? '').localeCompare(a.used ?? '')))
const others = computed(() => choices.value.filter((c) => !c.used))
// The core chosen last for this host is a window setting (job-w646.14): read once, as the dialog opens; no default is
// chosen before it arrives (a local call, so the choice appears at once).
const remembered = ref<string | null>(null)
const rememberedRead = ref(false)
void rememberedCore(props.hostId).then((id) => {
  remembered.value = id
  rememberedRead.value = true
})
const defaultCore = computed(() => {
  if (!rememberedRead.value) return null
  if (remembered.value && choices.value.some((c) => c.row.id === remembered.value)) return remembered.value
  if (reached.value.some((c) => c.row.id === shown)) return shown
  return reached.value[0]?.row.id ?? shown ?? choices.value[0]?.row.id ?? null
})
const core = ref<string | null>(props.draft?.core ?? null)
watch(defaultCore, (d) => (core.value ??= d), { immediate: true })
const coreRowOf = (id: string | null) => choices.value.find((c) => c.row.id === id)?.row
/** The core of a serial way in is the one whose computer has the port: there is nothing to choose. Null while this window is not
 *  linked to it. */
const portCore = computed(() => {
  const e = entry.value
  if (e?.protocol !== 'serial') return null
  const row = e.core ? coreOfInstance(e.core) : coreRowOf(shown)
  return row && choices.value.some((c) => c.row.id === row.id) ? row : null
})
const through = computed(() => (entry.value?.protocol === 'serial' ? (portCore.value?.id ?? null) : core.value))
const isLocal = computed(() => coreRowOf(core.value)?.transport === 'local')
/** The record the core takes an empty binding from: this host, when it is a cluster or an account and the core lists it. */
const bound = computed(() => (core.value === shown && isTarget(host.value) ? name.value : null))

// ---- what the chosen entry needs

const needsConfirm = computed(() => Boolean(entry.value?.needs_confirmation))
/** The values the button confirms are named in a note, and a connection that is not encrypted has its warning. Both have been
 *  in view before the button connects (reached.ts). It then waits for a moment (settle.ts): always when it confirms, because
 *  its words have changed, and otherwise only after it has shown something. */
const confirming = computed(() => Boolean(entry.value && toConfirm(entry.value).length))
const unencrypted = computed(() => (entry.value?.protocol === 'vnc' && !entry.value.via) || entry.value?.protocol === 'telnet')
/** Something has to be seen before the button works. */
const must = computed(() => confirming.value || unencrypted.value)
const note = ref<HTMLElement | null>(null)
const { reached: noteSeen, look, bring } = useReached(() => note.value, () => confirmKey(entry.value))
const okButton = ref<HTMLElement | null>(null)
const { ready, settled, restart } = useSettled(okButton)
watch([noteSeen, () => confirmKey(entry.value)], restart, { flush: 'sync' })
/** The button has shown a part: a double click on it then connects nothing, also where there is nothing to confirm. */
const held = ref(false)
const show = computed(() => must.value && !noteSeen.value)
const waits = computed(() => must.value && noteSeen.value && !ready.value && (confirming.value || held.value))
const okText = computed(() => t(show.value ? (unencrypted.value ? 'common.showRest' : 'connect.dialog.confirmShow') : needsConfirm.value ? 'connect.dialog.confirmConnect' : 'connect.dialog.connect'))
/** Whether a press may connect now; when the note has not been seen, it brings it into view instead. */
function mayConfirm(): boolean {
  if (!must.value) return true
  if (look()) return !(confirming.value || held.value) || settled()
  held.value = true
  bring()
  if (!unencrypted.value) say(t('connect.dialog.confirmShown'))
  else if (noteSeen.value) say(t('common.allShown'))
  return false
}
const portLabel = computed(() => (entry.value?.protocol === 'vnc' && entry.value.display !== null && entry.value.port === null ? t('connect.field.display') : t('connect.field.port')))

function readPort(): number | null {
  const v = port.value.trim()
  if (!v) return null
  const n = Number(v)
  const max = portLabel.value === t('connect.field.display') ? 99 : 65535
  return Number.isInteger(n) && n >= (max === 99 ? 0 : 1) && n <= max ? n : NaN
}
/** What an empty port or display means: the display the entry names, else the protocol's own port. */
const portHint = computed(() => {
  const e = entry.value
  if (!e) return null
  return e.protocol === 'vnc' && e.display !== null && e.port === null ? t('connect.field.displayEmpty', { n: e.display }) : t('connect.field.portEmpty', { port: DEFAULT_PORT[e.protocol as keyof typeof DEFAULT_PORT] })
})

async function connect(external = false): Promise<void> {
  const e = entry.value
  // The core is chosen once the one remembered for the host is read. Without one the window would take the core in use,
  // not the one this dialog shows a moment later: Enter pressed that early does nothing (job-7g4n).
  if (!e || busy.value || attempt.value) return
  if (e.protocol === 'serial' && !portCore.value) return void (problem.value = t('console.serial.notLinked', { core: coreWords(t, e.core ?? '') }))
  if (!through.value) return
  if (!mayConfirm()) return
  problem.value = null
  needsEdit.value = false
  const p = readPort()
  // SSH and RDP need an account (the core refuses them without one): said here, before anything is tried.
  errors.value = {
    account: e.protocol === 'ssh' && !account.value.trim() ? t('connect.dialog.accountNeeded') : undefined,
    ...(e.protocol === 'rdp' ? checkSignIn(account.value, signInAddress.value) : {}),
    port: e.protocol !== 'web' && e.protocol !== 'serial' && Number.isNaN(p) ? t('connect.dialog.portInvalid') : undefined,
  }
  wayErrors.value = e.protocol === 'web' && e.url ? readWay(t, way.value, e.url, Boolean(bound.value)).errors : {}
  serialErrors.value = e.protocol === 'serial' && !validBaud(serial.value.baud) ? { baud: t('console.serial.speedInvalid') } : {}
  if (errors.value.account || errors.value.device || errors.value.port || serialErrors.value.baud || Object.keys(wayErrors.value).length) {
    requestAnimationFrame(() => document.querySelector<HTMLElement>('.connect-dialog [aria-invalid=true]')?.focus())
    return
  }
  const via = through.value
  const sameCore = via === shown
  const address = e.address ?? fallback.value ?? ''
  const fingerprints = sameCore ? undefined : (ways.value.data?.fingerprints ?? []).map((f) => f.value)
  const hostId = sameCore ? props.hostId : undefined
  // What this dialog shows goes with the entry's id: the core refuses an entry that is another one by then (job-wkbx).
  const binding = way.value.way === 'direct' || way.value.way === 'ssh' ? null : way.value[BINDING[way.value.way].field]
  // The way is taken here, once: the ways in may be read again while the confirmation is on its way, and the fields then
  // follow what was read. What the person did not see is not opened. The entry's own way through the core that lists it goes as
  // the entry alone, and the core applies the record's binding; another way, or another core: the address and the way as the
  // fields say.
  const same = hostId && sameWay(way.value, entryDraft(e))
  const args = e.protocol === 'web' && e.url ? (readWay(t, way.value, e.url, Boolean(bound.value)).args ?? {}) : {}
  const acc = account.value.trim() || null
  const how = signInArgs(domain.value)
  const line = serial.value
  const byDisplay = e.protocol === 'vnc' && e.display !== null && e.port === null
  const to = { host: name.value, core: via }
  const seen = JSON.stringify(shownEntry(e))
  const named = hostId ? { hostId, entry: e.id, shown: shownEntry(e, binding), label: e.label ?? undefined } : { label: e.label ?? undefined }
  busy.value = true
  connectPressed()
  try {
    if (needsConfirm.value) {
      await accessApi.confirm(props.hostId, e.protocol, e.id, toConfirm(e), shown)
      const now = entry.value
      if (!now || keyOf(now) !== keyOf(e) || JSON.stringify(shownEntry(now)) !== seen) {
        problem.value = t('connect.dialog.changed')
        return
      }
    }
    if (via && e.protocol !== 'serial') void rememberCore(props.hostId, via)
    if (external) {
      // The core checks that it is this computer's and records it; the window then hands the address to the person's own
      // browser, outside the application (no gate, no audit of what happens there).
      const r = await personApi.webOpenExternal(hostId ? { hostId, entry: e.id, shown: shownEntry(e) } : { url: e.url ?? '' }, via)
      await personApi.openInSystemBrowser(r.url)
      announce(t('connect.dialog.openedExternally', { url: r.url }))
      close()
      return
    }
  } catch (err) {
    const why = asApiError(err)
    // The confirmation or the address was for values the entry no longer has: the dialog shows it as it is now.
    if (why.code === 'kb_access_unknown_fact' || isStaleEntry((why.data as { kind?: string } | undefined)?.kind)) await reread()
    problem.value = kbErrorText(t, te, why)
    return
  } finally {
    busy.value = false
  }
  if (e.protocol === 'web') {
    if (!e.url) return
    await run({ ...to, kind: 'web', target: e.url, tunnel: same ? entryTunnel(e) : argsTunnel(args), open: same ? named : { ...(hostId ? { hostId } : {}), url: e.url, label: named.label, ...args } })
    return
  }
  if (e.protocol === 'serial') {
    const port = e.serial_port ?? ''
    // As recorded, the entry alone says it all; through another core, or with another line, the fields do.
    const asRecorded = hostId && line.readyLines === (e.ready_lines ?? true) && lineText(line) === lineText(serialDraft(port, e.line))
    await run({ ...to, kind: 'console', target: port, open: { interface: 'serial', ...named, ...(hostId ? {} : { serialPort: port }), ...(asRecorded ? {} : { line: lineArgs(line) }), ...(acc ? { account: acc } : {}) } })
    return
  }
  const number = p ?? (byDisplay ? e.display! : DEFAULT_PORT[e.protocol as keyof typeof DEFAULT_PORT])
  const target = addressText(address, byDisplay ? 5900 + number : number)
  if (e.protocol === 'ssh') await run({ ...to, kind: 'ssh', target, open: { ...named, address, port: number, account: acc, expectFingerprints: fingerprints } })
  else if (e.protocol === 'rdp') await run({ ...to, kind: 'rdp', target, open: { ...named, address, port: number, account: acc, ...how, expectFingerprints: fingerprints } })
  else if (e.protocol === 'vnc') await run({ ...to, kind: 'vnc', target, open: { ...named, address, ...(byDisplay ? { display: number } : { port: number }), via: e.via, account: acc } })
  else if (e.protocol === 'telnet') await run({ ...to, kind: 'console', target, open: { interface: 'telnet', ...named, address, port: number, ...(acc ? { account: acc } : {}) } })
}

/** Reads the ways in again and lets the fields follow the chosen one. */
async function reread(): Promise<void> {
  await loadWays(props.hostId, shown)
  await nextTick()
}

/** The form is back after an attempt: the keyboard goes to the chosen way, where Enter connects again, or, when only a
 *  corrected way in can connect, to the button that opens it, which keeps the message above it in view. */
function returned(): void {
  void nextTick(() => focusWithProblem(offer.value ? '[data-testid=connect-other-way]' : needsEdit.value ? '[data-testid=connect-edit-way]' : '[data-testid=connect-dialog] input[name=connect-way]:checked'))
}

/** Opens this dialog again as it is now. */
function back(): () => void {
  const { hostId } = props
  const key = chosen.value
  const draft = { account: account.value, port: port.value, domain: domain.value, core: core.value, web: way.value, serial: serial.value, signIn: signIn.value, device: device.value }
  return () => openConnect(hostId, key, draft)
}

function close(): void {
  connectUi.connect = null
}

// ---- no way in yet

/** The core the probe of the default ports runs through; the default is the core that lists the host. */
const probeChoices = computed(() => checkCores(shown).map((row) => ({ id: row.id, label: coreLabel(t, row) })))
const chosenProbeVia = ref<string | null>(shown)
/** The chosen core while it is still linked, else the default again. */
const probeVia = computed({ get: () => (probeChoices.value.some((c) => c.id === chosenProbeVia.value) ? chosenProbeVia.value : shown), set: (v) => (chosenProbeVia.value = v) })
const probeOther = computed(() => Boolean(probeVia.value && probeVia.value !== shown))

async function probe(): Promise<void> {
  if (ways.value.probing) return
  const missing = missingProbed(ways.value)
  await probeDefaults(props.hostId, missing.length ? missing : null, false, shown, probeVia.value)
}
async function addFound(i: number): Promise<void> {
  const s = ways.value.suggestions[i]
  if (!s) return
  try {
    const added = await addSuggestion(props.hostId, s, shown)
    chosen.value = keyOf(added)
    await nextTick()
  } catch (err) {
    problem.value = kbErrorText(t, te, asApiError(err))
  }
}
function add(): void {
  close()
  openEntryDialog(props.hostId, null, null, true)
}
/** The chosen way in, to correct it; the entry dialog comes back here with it chosen. */
function editWay(): void {
  const e = entry.value
  if (!e) return
  close()
  openEntryDialog(props.hostId, null, e, true)
}
function ask(): void {
  close()
  openAskAgent(props.hostId)
}
</script>

<template>
  <ModalDialog labelledby="connect-title" describedby="connect-hint" :under="questionCovers" @cancel="dismiss()" @dismissed="dismissed()">
    <form class="modal-body connect-dialog" data-testid="connect-dialog" :data-host="hostId" :data-core="core ?? ''" :data-state="attempt ? 'connecting' : 'form'" novalidate @submit.prevent="connect()">
      <ConnectProgress v-if="attempt && request" :attempt="attempt" :request="request" :stuck="stuck" @stop="stop()" />
      <template v-else>
      <div class="modal-head">
        <Icon name="plug" />
        <h2 id="connect-title">{{ t('connect.dialog.title', { host: name }) }}</h2>
      </div>
      <!-- Above what the keyboard returns to, so both are in view in a small window. -->
      <div v-if="problem" class="message" data-tone="danger" role="alert" data-testid="connect-problem">
        <Icon name="alert" />
        <div class="stack"><p>{{ problem }}</p><template v-if="problemCommand"><CopyCommand :command="problemCommand" testid="connect-problem-command" /><p>{{ t('web.way.problem.runYourself') }}</p></template><div v-if="needsEdit && entry"><button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="connect-edit-way" @click="editWay()"><Icon name="sliders" />{{ t('connect.dialog.editWay') }}</button></div><div v-if="offer"><button type="button" class="btn btn-sm" data-testid="connect-other-way" @click="useOffer()">{{ t(`rdp.signIn.use.${offer}`) }}</button></div></div>
      </div>
      <LoadingState v-if="ways.loading && !ways.data" :label="t('common.loading')" :text="t('common.loading')" />
      <p v-else-if="ways.problem" class="message" data-tone="danger" data-testid="connect-load-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, ways.problem) }}</span></p>

      <!-- The ways in: one radio group (the arrow keys choose, Enter connects). -->
      <fieldset v-if="entries.length" class="choice-list connect-ways">
        <legend>{{ t('connect.dialog.way') }}</legend>
        <label
          v-for="(e, i) in entries"
          :key="keyOf(e)"
          class="choice connect-way"
          data-testid="connect-way"
          :data-protocol="e.protocol"
          :data-id="e.id"
          :data-confirm="e.needs_confirmation || undefined"
        >
          <input v-model="chosen" type="radio" name="connect-way" :value="keyOf(e)" :autofocus="entry ? keyOf(e) === chosen : i === 0" />
          <span class="choice-text">
            <span class="connect-way-line">
              <Icon :name="ICON[e.protocol] ?? 'server'" />
              <span class="access-protocol">{{ protocolName(t, e.protocol) }}</span>
              <span v-if="e.label ?? e.product"><PlainText :text="e.label ?? e.product" /></span>
              <code class="access-target"><PlainText :text="targetText(e, fallback)" /></code>
            </span>
            <span class="muted choice-detail">
              <PlainText :text="entrySource(t, te, e)" /><template v-if="e.account"> · <PlainText :text="t('connect.list.account', { account: e.account })" /></template>
            </span>
            <span v-if="entryTunnel(e)" class="muted choice-detail" data-testid="connect-way-tunnel"><PlainText :text="tunnelLine(t, entryTunnel(e)!)" /></span>
            <span v-if="e.needs_confirmation || e.conflict || e.outdated || e.last_check?.status === 'no_answer'" class="access-marks">
              <StatusBadge v-if="e.needs_confirmation" tone="warning" icon="question">{{ t('connect.mark.confirm') }}</StatusBadge>
              <StatusBadge v-if="e.conflict" tone="warning" icon="alert">{{ t('connect.mark.conflict') }}</StatusBadge>
              <StatusBadge v-if="e.outdated" icon="clock">{{ t('connect.mark.gone', { date: day(e.outdated.since) }) }}</StatusBadge>
              <StatusBadge v-if="e.last_check?.status === 'no_answer'" tone="warning" icon="ban">{{ t('connect.mark.silent') }}</StatusBadge>
            </span>
          </span>
        </label>
      </fieldset>

      <!-- No way in recorded: add one, check the default ports, or ask an agent. -->
      <template v-else-if="ways.data">
        <p class="message" data-tone="info" data-testid="connect-none"><Icon name="info" /><span>{{ t('connect.dialog.none') }}</span></p>
        <p v-if="ways.probing" class="access-probing muted" role="status"><Icon name="clock" /><span>{{ t('connect.suggest.probingShort') }}</span></p>
        <ul v-if="ways.suggestions.length" class="kb-placement-list" data-testid="connect-suggestions">
          <li v-for="(s, i) in ways.suggestions" :key="`${s.protocol}:${s.id}`" class="kb-placement">
            <span class="kb-placement-name"><Icon :name="ICON[s.protocol] ?? 'server'" /><span><PlainText :text="t('connect.suggest.line', { protocol: protocolName(t, s.protocol), target: `${s.address}:${s.port}`, detail: s.detail })" /></span></span>
            <button type="button" class="btn btn-sm" data-testid="connect-suggestion-add" @click="addFound(i)"><Icon name="plus" />{{ t('connect.suggest.add') }}</button>
          </li>
        </ul>
        <div v-if="probeChoices.length > 1" class="access-via" data-testid="connect-probe-via-field">
          <label for="connect-probe-via">{{ t('connect.via.probeLabel') }}</label>
          <span class="select-wrap">
            <select id="connect-probe-via" v-model="probeVia" name="probe-via" class="input" :aria-describedby="probeOther ? 'connect-probe-via-hint' : undefined" data-testid="connect-probe-via">
              <option v-for="c in probeChoices" :key="c.id" :value="c.id">{{ c.id === shown ? t('connect.via.listing', { core: c.label }) : c.label }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
          <p v-if="probeOther" id="connect-probe-via-hint" class="field-hint">{{ t('connect.via.probeOtherHint') }}</p>
        </div>
        <div class="actions connect-empty-actions">
          <button type="button" class="btn btn-sm" data-testid="connect-add" @click="add()"><Icon name="plus" />{{ t('connect.action.add') }}</button>
          <button type="button" class="btn btn-sm" :aria-disabled="ways.probing" data-testid="connect-probe" @click="probe()"><Icon name="refresh" />{{ t('connect.action.probe') }}</button>
          <button type="button" class="btn btn-sm" data-testid="connect-ask" @click="ask()"><Icon name="agent" />{{ t('connect.action.ask') }}</button>
        </div>
      </template>

      <!-- The chosen entry's fields, for this connection. -->
      <div v-if="entry" class="connect-fields" data-testid="connect-fields" :data-protocol="entry.protocol">
        <div v-if="must" ref="note" class="connect-first" data-decided>
          <div v-if="confirming" class="message" data-tone="warning" data-testid="connect-confirm-note">
            <Icon name="question" />
            <div class="connect-confirm">
              <p>{{ t('connect.dialog.confirmLead') }}</p>
              <ConfirmValues :entry="entry" />
            </div>
          </div>
          <p v-if="unencrypted" class="message" data-tone="warning" :data-testid="`connect-${entry.protocol}-warning`"><Icon name="alert" /><span>{{ t(entry.protocol === 'telnet' ? 'console.unencrypted.connect' : 'connect.dialog.vncUnencrypted') }}</span></p>
        </div>
        <p v-if="entry.protocol === 'vnc' && entry.via" class="session-note"><Icon name="lock" /><span>{{ t('connect.dialog.vncVia', { via: entry.via }) }}</span></p>
        <template v-if="entry.protocol === 'web'">
          <p class="connect-url"><span class="muted">{{ t('connect.field.url') }}</span> <code data-testid="connect-url"><PlainText :text="entry.url" /></code></p>
          <p class="field-hint">{{ isLocal ? t('connect.dialog.webLocal') : t('connect.dialog.webCore') }}</p>
          <WebWayFields v-model="way" :url="entry.url ?? ''" :errors="wayErrors" :bound="bound" :core="core" @edited="(f) => f !== 'way' && delete wayErrors[f]" />
        </template>
        <template v-else-if="entry.protocol === 'serial'">
          <p class="session-note" data-testid="connect-serial-where" :data-linked="Boolean(portCore)"><Icon :name="portCore ? 'server' : 'alert'" /><span>{{ portCore ? (portCore.transport === 'local' ? t('console.serial.hereLocal') : t('console.serial.hereOn', { core: coreLabel(t, portCore) })) : t('console.serial.notLinked', { core: coreWords(t, entry.core ?? '') }) }}</span></p>
          <SerialFields :key="keyOf(entry)" v-model="serial" :core="portCore?.id" :errors="serialErrors" :pick="false" ready :refused="Boolean(problem)" @edited="delete serialErrors.baud" />
        </template>
        <RdpSignInFields v-else-if="entry.protocol === 'rdp'" v-model:way="signIn" v-model:account="account" v-model:domain="domain" v-model:device="device" :address="signInAddress" :account-hint="t('connect.dialog.accountHint')" :errors="errors" @edited="(f) => delete errors[f]">
          <FormField id="connect-port" :label="portLabel" optional :hint="portHint" :error="errors.port">
            <template #default="{ describedby, invalid }">
              <input id="connect-port" v-model="port" type="text" inputmode="numeric" name="port" autocomplete="off" class="input connect-port" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-port" @input="delete errors.port" />
            </template>
          </FormField>
        </RdpSignInFields>
        <div v-else class="field-row">
          <FormField v-if="entry.protocol !== 'vnc'" id="connect-account" :label="t('connect.field.account')" :optional="entry.protocol === 'telnet'" :hint="t(entry.protocol === 'telnet' ? 'console.accountHint' : 'connect.dialog.accountHint')" :error="errors.account" error-testid="connect-account-error">
            <template #default="{ describedby, invalid }">
              <input class="input" id="connect-account" v-model="account" type="text" name="account" :required="entry.protocol !== 'telnet'" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-account" @input="delete errors.account" />
            </template>
          </FormField>
          <FormField id="connect-port" :label="portLabel" optional :hint="portHint" :error="errors.port">
            <template #default="{ describedby, invalid }">
              <input id="connect-port" v-model="port" type="text" inputmode="numeric" name="port" autocomplete="off" class="input connect-port" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-port" @input="delete errors.port" />
            </template>
          </FormField>
        </div>
      </div>

      <!-- The core the connection goes through. -->
      <FormField v-if="entry && entry.protocol !== 'serial' && choices.length > 1" id="connect-core" v-slot="{ describedby }" :label="t('connect.dialog.core')" :hint="core === shown ? t('connect.dialog.coreHint') : t('connect.dialog.coreOtherHint')">
        <span class="select-wrap">
        <select id="connect-core" v-model="core" name="core" class="input" data-testid="connect-core" :aria-describedby="describedby">
          <optgroup v-if="reached.length" :label="t('connect.dialog.coresReached')">
            <option v-for="c in reached" :key="c.row.id" :value="c.row.id">{{ t('connect.dialog.coreUsed', { core: c.label, date: day(c.used) }) }}</option>
          </optgroup>
          <optgroup v-if="others.length" :label="t('connect.dialog.coresOther')">
            <option v-for="c in others" :key="c.row.id" :value="c.row.id">{{ t('connect.dialog.coreNever', { core: c.label }) }}</option>
          </optgroup>
        </select>
          <Icon name="chevronDown" />
        </span>
      </FormField>
      <p v-else-if="entry && entry.protocol !== 'serial' && choices.length === 1" class="connect-core-line muted" data-testid="connect-core-line"><Icon name="server" /><span>{{ t('connect.dialog.coreOnly', { core: choices[0].label }) }}</span></p>

      <p id="connect-hint" class="field-hint">{{ t(entry && isConsole(entry.protocol) ? 'console.noPassword' : entry?.protocol === 'rdp' && signIn === 'entra' ? 'rdp.signIn.hint' : 'connect.dialog.hint') }}</p>
      <div class="actions">
        <button type="button" class="btn" data-testid="connect-cancel" @click="close()">{{ t('connect.dialog.cancel') }}</button>
        <button v-if="entry?.protocol === 'web' && isLocal" type="button" class="btn" :aria-disabled="busy || !core" data-testid="connect-external" @click="connect(true)">
          <Icon name="appWindow" />{{ t('connect.dialog.external') }}
        </button>
        <button v-if="entry" ref="okButton" type="submit" class="btn btn-primary" :aria-disabled="busy || (!through && entry.protocol !== 'serial') || waits" :data-settling="waits || undefined" :data-step="show ? 'show' : undefined" :data-decides-part="must || undefined" data-testid="connect-ok">
          <Icon :name="show ? 'chevronDown' : 'plug'" />{{ okText }}
        </button>
      </div>
      </template>
      <!-- Outside the form and the progress, which take turns: a region has to be there before its text. -->
      <span class="visually-hidden" role="status" data-testid="connect-spoken">{{ spoken }}</span>
    </form>
  </ModalDialog>
</template>
