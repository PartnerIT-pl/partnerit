<script setup lang="ts">
// The registration of a PartnerIT core, in two steps: where the core runs (this computer, a jumphost over the web
// (WSS), a jumphost over SSH, a Windows computer over RDP), then what that way needs. It is the screen shown when the window has no core at all
// (CoreSetup.vue) and the dialog "Add a core" of the settings and of the screen of a failed link (CoreAddDialog.vue).
//
// Forms (forms/forms): every field has a visible label above it and its hint tied to it; a field is checked when the
// person leaves it after typing and again on submit, typing only clears its error, and a failed submit puts the
// keyboard on the first field in error. The submit button is never disabled to block the checks; it is disabled while
// the pairing runs, so the code is not sent twice. The checks repeat the window's (src-tauri/src/cores.rs), which
// decides. Multi-step: the steps known so far stand above the heading (ui/StepTrail.vue), Back goes one step and keeps
// what was typed (except the pairing code, below), and a new step puts the keyboard on its heading.
//
// A step asks first for what it cannot do without and whether the core is linked at every start. The rest has a default
// and is under a disclosure named after its content, open when a value in it is not the default.
//
// The pairing code (forms/sms-otp-form): one text field, not one box per character, in the monospace font and grouped
// as the core shows it (`ABCD-EFGH-JKMN-PQRS`); paste works; the hint is above the field. The code is read from the
// field when the form is sent and the field is emptied at once: it is not bound to any state of the page, not kept
// after the pairing, and never logged. A code that fails is typed again.
//
// A Windows computer over RDP: the computer, the Windows account (`user` or `DOMAIN\user`) and the port under
// the disclosure. The window signs in to the account's session and links the core there; it asks for the
// computer's certificate and the account's password in its RDP question dialog (RdpPromptDialog.vue), which opens over
// this form. Linking takes over the account's Windows session, so the step says that before it is sent: someone
// signed in to that account at the computer itself loses the screen to the link.
//
// Installing the core: when the SSH or RDP step is sent, the window first checks the computer quietly
// (`core_install_probe`: whether its ports answer, and an SSH login that asks nothing). When the right core is there the
// core is added at once, as before; otherwise CoreInstall.vue takes the step's place and leads to installing
// partnerit-core there (owner's request, 2026-12-14). Back from its first stage comes back to the step with what was
// typed, and with a note of what an installation already did on that computer, which Back does not undo; its "add"
// goes on with the adding as before. The check can be stopped (install-check.ts): Cancel, Escape and Back work while it
// runs, and nothing is added after a check that was stopped. A destination the check cannot take (probe.rs `valid_host`) is added unchecked.
// Over RDP the window kept the check's connection (job-ds8r): the core is registered with exactly the computer, port and
// account of the check, so its first link takes that connection and Windows does not ask for the password again; the
// kept connection is closed (`core_install_close`) only when the registration fails, never before it.
//
// "On this computer" asks the window to look for the local core again (`cores_detect`); when it is found the window
// links it and this screen goes by itself.
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, installApi, type ApiError, type CoresView, type InstallCoreState, type InstallProbe } from '../api'
import { sshTarget } from '../core-install'
import { dialogVoice } from '../dialog-voice'
import { showRunning, useInstallCheck } from '../install-check'
import CoreInstall from './CoreInstall.vue'
import { codeChars, codeComplete, codeGroups, coreErrorText, cores, localListed, rdpAdvice } from '../cores'
import { clearSshLinkNotice, sshLink } from '../ssh-link'
import CoreForwardingFields, { type X11Choice } from './CoreForwardingFields.vue'
import SshLinkNotice from './SshLinkNotice.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import StepTrail from './ui/StepTrail.vue'
import LoadingState from './ui/LoadingState.vue'
import PlainText from './ui/PlainText.vue'
import WaitTime from './ui/WaitTime.vue'

type Kind = 'local' | 'wss' | 'ssh' | 'rdp'
type Step = 'choose' | 'wss' | 'ssh' | 'rdp'
type FieldName = 'name' | 'host' | 'port' | 'account' | 'code' | 'sshName' | 'destination' | 'options' | 'rdpHost' | 'rdpPort' | 'rdpAccount' | 'rdpName'

const props = withDefaults(
  defineProps<{
    /** Inside a dialog: the step's heading is an h2 and Cancel closes the dialog. */
    inDialog?: boolean
    /** Make the new core the active one. */
    activate?: boolean
    /** Start on this step, with these values typed (pairing a known WSS core again). */
    start?: Step
    preset?: { name?: string; host?: string; port?: number; account?: string; behindProxy?: boolean; connectAtStart?: boolean }
    /** The id of the step's heading, which names the dialog. */
    titleId?: string
  }>(),
  { inDialog: false, activate: false, start: 'choose', preset: undefined, titleId: 'core-register-title' },
)
/** `first`: whether the first step, where the core runs, is shown. */
const emit = defineEmits<{ done: [view: CoresView]; cancel: []; first: [shown: boolean] }>()
const { t, te } = useI18n()

const KINDS: { kind: Kind; icon: IconName }[] = [
  { kind: 'local', icon: 'monitor' },
  { kind: 'wss', icon: 'globe' },
  { kind: 'ssh', icon: 'terminal' },
  { kind: 'rdp', icon: 'appWindow' },
]
const kinds = computed(() => KINDS.filter((k) => k.kind !== 'local' || !localListed()))

const step = ref<Step>(props.start)
const kind = ref<Kind | null>(props.start === 'choose' ? null : props.start)
const missing = ref(false)
/** `link`: an SSH core added and linked at once, while ssh may ask (SshLinkPromptDialog.vue opens over this form);
 *  `rdpLink`: an RDP core added and linked at once, while the RDP connection asks (RdpPromptDialog.vue). */
const busy = ref<null | 'detect' | 'pair' | 'add' | 'link' | 'rdpLink' | 'probe'>(null)
/** The installation view in the step's place, after a check that found no core of the window's version. */
const installing = ref<{ transport: 'ssh' | 'rdp'; target: { host: string; user?: string; port?: number; rdpPort?: number; options?: string[] }; probe: InstallProbe; account?: string } | null>(null)
/** The administrator's account typed in an installation one came back from, for the same computer. */
const adminTyped = ref<{ host: string; account: string } | null>(null)
/** What an installation one came back from already did, and on which computer: going back undoes nothing. */
const alreadyDone = ref<{ host: string; steps: string[] } | null>(null)
/** The link of a core added after the check takes the check's RDP sign-in, so Windows asks for nothing again. */
const signedIn = ref(false)
/** The computer being checked, for the busy line. */
const probing = ref('')
/**
 * The core the check found on the computer when it is another version than the window's and can link with it anyway
 * (its link protocol is compatible; job-q38c): it is used as it is, and the line under the busy one says so while it is
 * linked, so that a person who expected the window's version is not surprised by the status bar later.
 */
const compatibleFound = ref<{ host: string; version: string; window: string } | null>(null)
function noteFound(host: string, found: InstallCoreState | undefined): void {
  compatibleFound.value =
    found?.matches && found.installed && found.same_version === false && found.compatible === true ? { host, version: found.installed, window: found.wanted } : null
}
const notFound = ref(false)
const problem = ref<string | null>(null)

const wss = reactive({
  name: props.preset?.name ?? '',
  host: props.preset?.host ?? '',
  port: String(props.preset?.port ?? 7443),
  account: props.preset?.account ?? '',
  behindProxy: props.preset?.behindProxy ?? false,
  connectAtStart: props.preset?.connectAtStart ?? false,
})
const ssh = reactive({ name: '', destination: '', options: '', x11: 'off' as X11Choice, agent: false, connectAtStart: false })
const rdp = reactive({ name: '', host: '', port: '3389', account: '', connectAtStart: false })
const errors = reactive<Partial<Record<FieldName, string>>>({})
/** The fields the person has typed in: a field is checked on leaving only after that. */
const edited = new Set<FieldName>()

const heading = ref<HTMLElement | null>(null)
const choices = ref<HTMLElement | null>(null)
const codeField = ref<HTMLInputElement | null>(null)
/** The step's disclosure is open: set when the step is shown, then the person's. */
const moreOpen = ref(false)
const problemEl = ref<HTMLElement | null>(null)

const headingTag = computed(() => (props.inDialog ? 'h2' : 'h1'))

/** This window's own key; empty while the window cannot say it. */
const ownKey = ref('')
onMounted(() => {
  void coresApi.windowKey().then(
    (key) => (ownKey.value = typeof key === 'string' ? key : ''),
    () => {},
  )
  // A screen that has just opened has the keyboard on its heading; a dialog gives it to the element marked autofocus.
  if (!props.inDialog) heading.value?.focus()
})

// ---- checks of what was typed (the window checks again)

const HOST_LABEL = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/
const validHost = (h: string) => h.length > 0 && h.length <= 253 && h.split('.').every((l) => HOST_LABEL.test(l))
const validAccount = (a: string) => /^[a-z_][a-z0-9_-]{0,31}$/.test(a)
const validPort = (p: string) => /^\d{1,5}$/.test(p) && Number(p) >= 1 && Number(p) <= 65535
/** A Windows account as the window takes it (cores.rs `valid_windows_account`): `user` or `DOMAIN\user`. */
const validWindowsAccount = (a: string) => {
  const cut = a.indexOf('\\')
  const [domain, user] = cut >= 0 ? [a.slice(0, cut), a.slice(cut + 1)] : ['', a]
  const ok = (part: string) => !/[\p{Cc}"/\\[\]:;|=,+*?<>]/u.test(part)
  return user.length > 0 && [...a].length <= 104 && ok(domain) && ok(user) && user.trim() === user
}
const validName = (n: string) => [...n].length <= 64 && !/\p{Cc}/u.test(n)
const validDestination = (d: string) => d.length > 0 && d.length <= 255 && !d.startsWith('-') && !/[\s\p{Cc}]/u.test(d)
const optionLines = () => ssh.options.split('\n').map((o) => o.trim()).filter(Boolean)
const validOption = (o: string) => /^[A-Za-z0-9]+=\S.*$/.test(o) && !/\p{Cc}/u.test(o)

function check(field: FieldName, submitting: boolean): string | null {
  switch (field) {
    case 'name':
      return validName(wss.name.trim()) ? null : t('errors.core_name_invalid')
    case 'sshName':
      return validName(ssh.name.trim()) ? null : t('errors.core_name_invalid')
    case 'host': {
      const h = wss.host.trim().replace(/\.$/, '')
      if (!h) return submitting ? t('cores.register.wss.hostMissing') : null
      return validHost(h) ? null : t('errors.core_host_invalid')
    }
    case 'port':
      return validPort(wss.port.trim()) ? null : t('errors.core_port_invalid')
    case 'account': {
      const a = wss.account.trim()
      if (!a) return submitting ? t('cores.register.wss.accountMissing') : null
      return validAccount(a) ? null : t('errors.core_account_invalid')
    }
    case 'code': {
      const v = codeField.value?.value ?? ''
      if (!v.trim()) return submitting ? t('cores.register.code.missing') : null
      if (codeChars(v) === null) return t('cores.register.code.characters')
      return codeComplete(v) ? null : t('errors.pairing_code_invalid')
    }
    case 'destination': {
      const d = ssh.destination.trim()
      if (!d) return submitting ? t('cores.register.ssh.destinationMissing') : null
      return validDestination(d) ? null : t('errors.core_destination_invalid')
    }
    case 'options':
      return optionLines().every(validOption) ? null : t('errors.core_option_invalid')
    case 'rdpName':
      return validName(rdp.name.trim()) ? null : t('errors.core_name_invalid')
    case 'rdpHost': {
      const h = rdp.host.trim().replace(/\.$/, '')
      if (!h) return submitting ? t('cores.register.rdp.hostMissing') : null
      return validHost(h) ? null : t('errors.core_host_invalid')
    }
    case 'rdpPort':
      return validPort(rdp.port.trim()) ? null : t('errors.core_port_invalid')
    case 'rdpAccount': {
      const a = rdp.account.trim()
      if (!a) return submitting ? t('cores.register.rdp.accountMissing') : null
      return validWindowsAccount(a) ? null : t('cores.register.rdp.accountInvalid')
    }
  }
}

const onMore = (e: Event) => (moreOpen.value = (e.target as HTMLDetailsElement).open)

function onInput(field: FieldName): void {
  edited.add(field)
  delete errors[field]
}

function onBlur(field: FieldName): void {
  if (!edited.has(field)) return
  const e = check(field, false)
  if (e) errors[field] = e
  else delete errors[field]
}

/** The code is grouped as it is typed, while the caret is at its end (an edit in the middle is left as it is). */
function onCodeInput(e: Event): void {
  onInput('code')
  const f = e.target as HTMLInputElement
  if (f.selectionStart !== f.value.length) return
  const grouped = codeGroups(f.value)
  if (grouped !== f.value) f.value = grouped
}

function onCodeBlur(): void {
  const f = codeField.value
  if (f && f.value) f.value = codeGroups(f.value)
  onBlur('code')
}

/** Checks the fields of a step; the keyboard goes to the first one in error. */
async function checkAll(fields: FieldName[]): Promise<boolean> {
  for (const f of fields) {
    const e = check(f, true)
    if (e) errors[f] = e
    else delete errors[f]
  }
  const first = fields.find((f) => errors[f])
  if (!first) return true
  await focusField(first)
  return false
}

/** The fields under the step's disclosure. */
const IN_MORE: FieldName[] = ['name', 'port', 'options', 'sshName', 'rdpPort', 'rdpName']
/** Whether something under the step's disclosure is not the default. */
function moreUsed(s: Step): boolean {
  if (s === 'wss') return Boolean(wss.name.trim()) || wss.port !== '7443' || wss.behindProxy
  if (s === 'ssh') return Boolean(ssh.name.trim() || ssh.options.trim()) || ssh.x11 !== 'off' || ssh.agent
  if (s === 'rdp') return Boolean(rdp.name.trim()) || rdp.port !== '3389'
  return false
}
moreOpen.value = moreUsed(step.value)

async function focusField(f: FieldName): Promise<void> {
  if (IN_MORE.includes(f)) moreOpen.value = true
  await nextTick()
  document.getElementById(`core-${f}`)?.focus()
}

async function showProblem(text: string): Promise<void> {
  problem.value = text
  await nextTick()
  problemEl.value?.focus()
}

// ---- the steps

async function goTo(next: Step): Promise<void> {
  step.value = next
  problem.value = null
  moreOpen.value = moreUsed(next)
  await nextTick()
  heading.value?.focus()
}

async function choose(): Promise<void> {
  problem.value = null
  notFound.value = false
  if (!kind.value) {
    missing.value = true
    choices.value?.querySelector<HTMLInputElement>('input[type=radio]')?.focus()
    return
  }
  if (kind.value === 'local') {
    busy.value = 'detect'
    try {
      const view = await coresApi.detect()
      // Found: the window links it and leaves this screen by itself; in a dialog the list shows it.
      if (view.cores.some((c) => c.transport === 'local')) emit('done', view)
      else notFound.value = true
    } catch (e) {
      await showProblem(coreErrorText(t, te, asApiError(e)))
    } finally {
      busy.value = null
    }
    return
  }
  await goTo(kind.value)
}

/** Where an error of the window belongs: on its field, or under the form. */
const FIELD_OF: Record<string, FieldName> = {
  core_name_invalid: 'name',
  core_host_invalid: 'host',
  core_account_invalid: 'account',
  core_port_invalid: 'port',
  pairing_code_invalid: 'code',
  wrong_pairing_code: 'code',
  no_pairing_code: 'code',
  bad_pairing_proof: 'code',
  core_destination_invalid: 'destination',
  core_option_invalid: 'options',
}

/** The fields of the RDP step, by the field of the WSS step an error names. */
const RDP_FIELD: Partial<Record<FieldName, FieldName>> = { name: 'rdpName', host: 'rdpHost', port: 'rdpPort', account: 'rdpAccount' }

async function refused(e: ApiError, form: 'wss' | 'ssh' | 'rdp'): Promise<void> {
  let field: FieldName | undefined = FIELD_OF[e.code]
  if (form === 'ssh' && field === 'name') field = 'sshName'
  if (form === 'rdp') field = field ? RDP_FIELD[field] : undefined
  if (field) {
    // A Windows account is not checked as a Unix one: its own words.
    errors[field] = field === 'rdpAccount' ? t('cores.register.rdp.accountInvalid') : coreErrorText(t, te, e)
    await focusField(field)
  } else {
    const next = form === 'rdp' ? rdpAdvice(t, e.code) : null
    await showProblem(next ? `${coreErrorText(t, te, e)} ${next}` : coreErrorText(t, te, e))
  }
}

async function pair(): Promise<void> {
  problem.value = null
  if (busy.value || !(await checkAll(['name', 'host', 'port', 'account', 'code']))) return
  const field = codeField.value!
  // Read once and emptied at once: the code goes to the window and nowhere else.
  let code: string | null = field.value
  field.value = ''
  busy.value = 'pair'
  try {
    const view = await coresApi.registerWss(
      {
        name: wss.name.trim() || undefined,
        host: wss.host.trim(),
        port: Number(wss.port.trim()),
        account: wss.account.trim(),
        behindProxy: wss.behindProxy,
        activate: props.activate,
        connectAtStart: wss.connectAtStart,
      },
      code,
    )
    code = null
    emit('done', view)
  } catch (e) {
    code = null
    await refused(asApiError(e), 'wss')
  } finally {
    busy.value = null
  }
}

const stopper = useInstallCheck()
const checking = stopper.running
const installEl = ref<InstanceType<typeof CoreInstall> | null>(null)
/** Stops the check that runs in this step or in the installation view; false when none does. */
const stopCheck = (): boolean => (installEl.value ? installEl.value.stopCheck() : stopper.stop())
defineExpose({ stopCheck })
/** Said by a region of this view: the page's own regions wait while a modal dialog is open. */
const spoken = ref('')
const say = dialogVoice((text) => (spoken.value = text))

/**
 * The quiet check of the computer; null when it could not be made (the core is then added as before), 'stopped' when the
 * person stopped it: the form is theirs again, with the keyboard on `field`, where the address can be corrected.
 */
async function quietProbe(target: { host: string; user?: string; port?: number; rdpPort?: number; options?: string[] }, field: FieldName): Promise<InstallProbe | null | 'stopped'> {
  const at = step.value
  busy.value = 'probe'
  probing.value = target.host
  let probe: InstallProbe | null
  try {
    probe = await stopper.make(
      target.host,
      (attempt) => installApi.probe(target.host, { ...target, interactive: false, attempt }),
      (late) => void installApi.close(late.id).catch(() => undefined),
    )
  } catch {
    return null
  } finally {
    busy.value = null
  }
  if (probe) return probe
  if (step.value === at) await focusField(field)
  say(t('cores.install.stopped', { host: target.host }))
  return 'stopped'
}
/** Back: the step before, at once also while a computer is being checked. */
function back(): void {
  stopper.stop()
  void goTo('choose')
}
/** Cancel stops the check that runs; without one it closes the dialog. */
function cancel(): void {
  if (!stopper.stop()) emit('cancel')
}

async function sendSsh(): Promise<void> {
  problem.value = null
  if (busy.value || !(await checkAll(['sshName', 'destination', 'options']))) return
  const found = sshTarget(ssh.destination.trim(), optionLines())
  // The options of the SSH step go to the check and the install as they are (a jumphost, a key).
  const target = found ? { ...found, options: optionLines() } : null
  const probe = target ? await quietProbe(target, 'destination') : null
  if (probe === 'stopped') return
  if (target && probe && !probe.core.matches) {
    installing.value = { transport: 'ssh', target, probe }
    return
  }
  noteFound(target?.host ?? '', probe?.core)
  await addSsh()
}

/** Adds the SSH core; answers whether it was added. */
async function addSsh(): Promise<boolean> {
  problem.value = null
  // The window links the new core at once when it becomes the active one (app_state.rs `register_ssh`).
  busy.value = props.activate || !cores.view?.active ? 'link' : 'add'
  try {
    const view = await coresApi.registerSsh({
      name: ssh.name.trim() || undefined,
      destination: ssh.destination.trim(),
      options: optionLines(),
      forwardX11: ssh.x11 !== 'off',
      x11Trusted: ssh.x11 === 'trusted',
      forwardAgent: ssh.agent,
      activate: props.activate,
      connectAtStart: ssh.connectAtStart,
    })
    emit('done', view)
    return true
  } catch (e) {
    await refused(asApiError(e), 'ssh')
    return false
  } finally {
    busy.value = null
    clearSshLinkNotice()
  }
}

async function sendRdp(): Promise<void> {
  problem.value = null
  if (busy.value || !(await checkAll(['rdpHost', 'rdpAccount', 'rdpPort', 'rdpName']))) return
  const target = { host: rdp.host.trim(), rdpPort: Number(rdp.port.trim()) }
  const probe = await quietProbe(target, 'rdpHost')
  if (probe === 'stopped') return
  // Nothing tells over RDP whether the core is there without a sign-in: the installation view offers it.
  if (probe) {
    installing.value = { transport: 'rdp', target, probe, account: rdp.account.trim() }
    return
  }
  await addRdp()
}

/**
 * Adds the RDP core; answers whether it was added. `checked`: the computer, port and account the installation view
 * checked, given as they were, so that the link finds the connection the check kept (job-ds8r).
 */
async function addRdp(checked?: { host: string; port: number; account: string }): Promise<boolean> {
  problem.value = null
  // The window links the new core at once when it becomes the active one (app_state.rs `register_rdp`).
  busy.value = props.activate || !cores.view?.active ? 'rdpLink' : 'add'
  try {
    const view = await coresApi.registerRdp({
      name: rdp.name.trim() || undefined,
      host: checked?.host ?? rdp.host.trim(),
      port: checked?.port ?? Number(rdp.port.trim()),
      account: checked?.account ?? rdp.account.trim(),
      activate: props.activate,
      connectAtStart: rdp.connectAtStart,
    })
    emit('done', view)
    return true
  } catch (e) {
    await refused(asApiError(e), 'rdp')
    return false
  } finally {
    busy.value = null
  }
}

const busyText = computed(() => (busy.value ? t(`cores.register.busy.${busy.value === 'rdpLink' && signedIn.value ? 'rdpLinkSignedIn' : busy.value}`, { host: probing.value }) : ''))

// The keyboard was on the submit button, which is disabled while the core is linked: when a question of ssh closes,
// it comes back to the line that says the link is being made, not to the page's body.
const busyEl = ref<HTMLElement | null>(null)
watch(
  () => sshLink.questions.length,
  (n, before) => {
    if (n || !before || busy.value !== 'link') return
    requestAnimationFrame(() => {
      const now = document.activeElement
      if (!now || now === document.body) busyEl.value?.focus()
    })
  },
  { flush: 'post' },
)
// The line that says what the step is doing (the quiet check, the link) is under a long form: once it appears it is
// brought into view, so a small window or a long translation does not hide that something runs. It takes the keyboard when
// the button that had it is disabled meanwhile, so that Escape and Tab go on from there.
watch(
  busy,
  (now, before) => {
    if (now && !before) showRunning(busyEl.value)
  },
  { flush: 'post' },
)

function submit(): void {
  if (step.value === 'choose') void choose()
  else if (step.value === 'wss') void pair()
  else if (step.value === 'rdp') void sendRdp()
  else void sendSsh()
}

/**
 * The installation view's "add": back to the step, which adds the core as before. `probe`: the check whose kept RDP
 * connection the new core's link takes; it is closed only when the core was not added (job-ds8r).
 */
async function installedAdd(probe: string | null, found?: InstallCoreState): Promise<void> {
  const was = installing.value
  installing.value = null
  noteFound(was?.target.host ?? '', found)
  moreOpen.value = moreUsed(step.value)
  signedIn.value = probe !== null && was?.transport === 'rdp'
  await nextTick()
  const added =
    was?.transport === 'rdp' && was.account
      ? await addRdp({ host: was.target.host, port: was.target.rdpPort ?? Number(rdp.port.trim()), account: was.account })
      : await addSsh()
  signedIn.value = false
  if (!added && probe) void installApi.close(probe).catch(() => undefined)
}

/** Back from the installation view: the step again, with what was typed and the keyboard on its heading. */
async function installBack(left: { admin: string; done: string[] }): Promise<void> {
  const host = installing.value?.target.host ?? ''
  adminTyped.value = left.admin ? { host, account: left.admin } : null
  if (left.done.length) alreadyDone.value = { host, steps: left.done }
  installing.value = null
  moreOpen.value = moreUsed(step.value)
  await nextTick()
  heading.value?.focus()
}

// The first-start screen says why there is no core only on the first step.
watch([step, installing], () => emit('first', step.value === 'choose' && !installing.value))

// Pairing a known core again (a preset address on the WSS step) says so, with the core's name.
const repairing = computed(() => Boolean(props.preset) && step.value === 'wss')
const title = computed(() =>
  repairing.value
    ? t('cores.register.repair.title', { name: props.preset?.name || props.preset?.host || '' })
    : t(`cores.register.${step.value}.title`),
)
/** The steps known now: what the check of the computer leads to is known only after it. */
const trail = computed(() => (props.start !== 'choose' || step.value === 'choose' ? null : [t('cores.steps.where'), t(step.value === 'wss' ? 'cores.steps.pair' : 'cores.steps.computer')]))
</script>

<template>
  <div class="visually-hidden" aria-live="polite" data-testid="core-register-said">{{ spoken }}</div>
  <CoreInstall
    v-if="installing"
    ref="installEl"
    :transport="installing.transport"
    :target="installing.target"
    :probe="installing.probe"
    :account="installing.account"
    :heading-tag="headingTag"
    :title-id="titleId"
    :in-dialog="inDialog"
    :admin="adminTyped?.host === installing.target.host ? adminTyped.account : undefined"
    :done="alreadyDone?.host === installing.target.host ? alreadyDone.steps : undefined"
    @cancel="emit('cancel')"
    @add="installedAdd"
    @back="installBack"
    @said="say"
  />
  <form v-else class="core-register" novalidate :data-step="step" data-testid="core-register" :aria-busy="busy ? 'true' : undefined" @submit.prevent="submit" @keydown.escape="!inDialog && stopper.stop()">
    <header class="core-register-head">
      <StepTrail v-if="trail" :steps="trail" :current="1" />
      <!-- In a dialog the choice step opens with the keyboard on its heading too: a ring on the first way would read as
           a choice already made (as on the first-start screen). -->
      <component :is="headingTag" :id="titleId" ref="heading" tabindex="-1" :autofocus="inDialog && step === 'choose'" data-testid="core-register-title">{{ title }}</component>
      <p v-if="step !== 'choose'" class="muted">{{ repairing ? t('cores.register.repair.intro') : t(`cores.register.${step}.intro`) }}</p>
    </header>

    <p v-if="alreadyDone && step !== 'choose'" class="message" data-tone="info" data-testid="core-register-already">
      <Icon name="info" /><span>{{ t('cores.install.already', { host: alreadyDone.host, steps: alreadyDone.steps.join(', ') }) }}</span>
    </p>

    <!-- 1. Where the core runs: a radio group (forms/forms: 2 to 5 options as visible radio buttons). -->
    <template v-if="step === 'choose'">
      <fieldset class="setting-set" :aria-describedby="missing ? 'core-kind-missing' : undefined">
        <legend class="visually-hidden">{{ t('cores.register.choose.legend') }}</legend>
        <div ref="choices" class="core-kinds">
          <label v-for="k in kinds" :key="k.kind" class="core-kind" :data-checked="kind === k.kind" :data-testid="`core-kind-${k.kind}`">
            <input
              v-model="kind"
              type="radio"
              name="core-kind"
              :value="k.kind"
              :aria-describedby="`core-kind-${k.kind}-hint`"
              :data-testid="`core-kind-radio-${k.kind}`"
              @change="missing = false; notFound = false"
            />
            <Icon :name="k.icon" />
            <span class="core-kind-title">{{ t(`cores.register.kind.${k.kind}.title`) }}</span>
            <span :id="`core-kind-${k.kind}-hint`" class="core-kind-hint">{{ t(`cores.register.kind.${k.kind}.hint`) }}</span>
          </label>
        </div>
      </fieldset>
      <p v-if="missing" id="core-kind-missing" class="field-error" role="alert" data-testid="core-kind-missing">
        <Icon name="alert" /><span>{{ t('cores.register.choose.missing') }}</span>
      </p>
      <p v-if="notFound" class="message" data-tone="warning" role="alert" data-testid="core-local-not-found">
        <Icon name="alert" /><span>{{ t('cores.register.local.notFound') }}</span>
      </p>
    </template>

    <!-- 2a. A core on a jumphost over the web: its address, the account and the pairing code. -->
    <template v-else-if="step === 'wss'">
      <div class="field-row">
        <FormField id="core-host" :label="t('cores.register.wss.host')" :hint="t('cores.register.wss.hostHint')" :error="errors.host" error-testid="core-host-error">
          <template #default="{ describedby, invalid }">
            <input
              id="core-host"
              v-model="wss.host"
              class="input"
              type="text"
              name="core-host"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              :autofocus="inDialog"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              data-testid="core-host"
              @input="onInput('host')"
              @blur="onBlur('host')"
            />
          </template>
        </FormField>
        <FormField id="core-account" :label="t('cores.register.wss.account')" :hint="t('cores.register.wss.accountHint')" :error="errors.account" error-testid="core-account-error">
          <template #default="{ describedby, invalid }">
            <input
              id="core-account"
              v-model="wss.account"
              class="input"
              type="text"
              name="core-account"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              data-testid="core-account"
              @input="onInput('account')"
              @blur="onBlur('account')"
            />
          </template>
        </FormField>
      </div>
      <FormField id="core-code" :label="t('cores.register.code.label')" :error="errors.code" error-testid="core-code-error">
        <template #hint>{{ t('cores.register.code.hintBefore') }} <code class="core-command">partnerit-core pair</code> {{ t('cores.register.code.hintAfter') }}</template>
        <template #default="{ describedby, invalid }">
        <input
          id="core-code"
          ref="codeField"
          class="input mono pairing-code"
          type="text"
          name="core-code"
          autocomplete="one-time-code"
          autocapitalize="characters"
          autocorrect="off"
          spellcheck="false"
          placeholder="ABCD-EFGH-JKMN-PQRS"
          :aria-describedby="describedby"
          :aria-invalid="invalid"
          data-testid="core-code"
          @input="onCodeInput"
          @blur="onCodeBlur"
        />
        </template>
      </FormField>
      <div class="setting-choice">
        <label class="choice">
          <input v-model="wss.connectAtStart" type="checkbox" aria-describedby="core-at-start-hint" data-testid="core-connect-at-start" />
          <span>{{ t('cores.register.atStart') }}</span>
        </label>
        <p id="core-at-start-hint" class="field-hint">{{ t('cores.register.atStartHint') }}</p>
      </div>
      <details class="core-more" :open="moreOpen" data-testid="core-more" @toggle="onMore">
        <summary>{{ t('cores.register.wss.more') }}</summary>
        <div class="core-more-body">
          <FormField id="core-name" :label="t('cores.register.name')" optional :hint="t('cores.register.wss.nameHint')" :error="errors.name" error-testid="core-name-error">
            <template #default="{ describedby, invalid }">
              <input
                id="core-name"
                v-model="wss.name"
                class="input"
                type="text"
                name="core-name"
                autocomplete="off"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-name"
                @input="onInput('name')"
                @blur="onBlur('name')"
              />
            </template>
          </FormField>
          <FormField id="core-port" :label="t('cores.register.wss.port')" :hint="t('cores.register.wss.portHint')" :error="errors.port" error-testid="core-port-error">
            <template #default="{ describedby, invalid }">
              <input
                id="core-port"
                v-model="wss.port"
                class="input input-short"
                type="text"
                inputmode="numeric"
                name="core-port"
                autocomplete="off"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-port"
                @input="onInput('port')"
                @blur="onBlur('port')"
              />
            </template>
          </FormField>
          <div class="setting-choice">
            <label class="choice">
              <input v-model="wss.behindProxy" type="checkbox" aria-describedby="core-proxy-hint" data-testid="core-behind-proxy" />
              <span>{{ t('cores.register.wss.proxy') }}</span>
            </label>
            <p id="core-proxy-hint" class="field-hint">{{ t('cores.register.wss.proxyHint') }}</p>
          </div>
        </div>
      </details>
      <!-- The window that is asked to confirm this pairing shows the key of the one that asks: here it is, to compare. -->
      <div v-if="ownKey" class="core-own-key" data-testid="core-own-key">
        <dl class="facts">
          <dt>{{ t('cores.register.wss.key') }}</dt>
          <dd class="core-literal" data-testid="core-own-key-text">{{ ownKey }}</dd>
        </dl>
        <p class="field-hint">{{ t('cores.register.wss.keyHint') }}</p>
      </div>
    </template>

    <!-- 2c. A core on a Windows computer over RDP: the computer, the Windows account, the port; what linking does to the
         account's session is said before the form is sent. -->
    <template v-else-if="step === 'rdp'">
      <div class="field-row">
        <FormField id="core-rdpHost" :label="t('cores.register.rdp.host')" :hint="t('cores.register.rdp.hostHint')" :error="errors.rdpHost" error-testid="core-rdp-host-error">
          <template #default="{ describedby, invalid }">
            <input
              id="core-rdpHost"
              v-model="rdp.host"
              class="input"
              type="text"
              name="core-rdp-host"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              :autofocus="inDialog"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              data-testid="core-rdp-host"
              @input="onInput('rdpHost')"
              @blur="onBlur('rdpHost')"
            />
          </template>
        </FormField>
        <FormField id="core-rdpAccount" :label="t('cores.register.rdp.account')" :hint="t('cores.register.rdp.accountHint')" :error="errors.rdpAccount" error-testid="core-rdp-account-error">
          <template #default="{ describedby, invalid }">
            <input
              id="core-rdpAccount"
              v-model="rdp.account"
              class="input"
              type="text"
              name="core-rdp-account"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              data-testid="core-rdp-account"
              @input="onInput('rdpAccount')"
              @blur="onBlur('rdpAccount')"
            />
          </template>
        </FormField>
      </div>
      <p class="message" data-tone="warning" data-testid="core-rdp-takeover"><Icon name="alert" /><span>{{ t('cores.register.rdp.takeover') }}</span></p>
      <div class="setting-choice">
        <label class="choice">
          <input v-model="rdp.connectAtStart" type="checkbox" aria-describedby="core-rdp-at-start-hint" data-testid="core-connect-at-start" />
          <span>{{ t('cores.register.atStart') }}</span>
        </label>
        <p id="core-rdp-at-start-hint" class="field-hint">{{ t('cores.register.atStartHint') }}</p>
      </div>
      <details class="core-more" :open="moreOpen" data-testid="core-more" @toggle="onMore">
        <summary>{{ t('cores.register.rdp.more') }}</summary>
        <div class="core-more-body">
          <FormField id="core-rdpName" :label="t('cores.register.name')" optional :hint="t('cores.register.rdp.nameHint')" :error="errors.rdpName" error-testid="core-rdp-name-error">
            <template #default="{ describedby, invalid }">
              <input
                id="core-rdpName"
                v-model="rdp.name"
                class="input"
                type="text"
                name="core-rdp-name"
                autocomplete="off"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-rdp-name"
                @input="onInput('rdpName')"
                @blur="onBlur('rdpName')"
              />
            </template>
          </FormField>
          <FormField id="core-rdpPort" :label="t('cores.register.wss.port')" :hint="t('cores.register.rdp.portHint')" :error="errors.rdpPort" error-testid="core-rdp-port-error">
            <template #default="{ describedby, invalid }">
              <input
                id="core-rdpPort"
                v-model="rdp.port"
                class="input input-short"
                type="text"
                inputmode="numeric"
                name="core-rdp-port"
                autocomplete="off"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-rdp-port"
                @input="onInput('rdpPort')"
                @blur="onBlur('rdpPort')"
              />
            </template>
          </FormField>
        </div>
      </details>
    </template>

    <!-- 2b. A core on a jumphost over SSH: the destination as ssh takes it, its options and the forwardings. -->
    <template v-else>
      <FormField id="core-destination" :label="t('cores.register.ssh.destination')" :hint="t('cores.register.ssh.destinationHint')" :error="errors.destination" error-testid="core-destination-error">
        <template #default="{ describedby, invalid }">
          <input
            id="core-destination"
            v-model="ssh.destination"
            class="input"
            type="text"
            name="core-destination"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            :autofocus="inDialog"
            :aria-describedby="describedby"
            :aria-invalid="invalid"
            data-testid="core-destination"
            @input="onInput('destination')"
            @blur="onBlur('destination')"
          />
        </template>
      </FormField>
      <div class="setting-choice">
        <label class="choice">
          <input v-model="ssh.connectAtStart" type="checkbox" aria-describedby="core-ssh-at-start-hint" data-testid="core-connect-at-start" />
          <span>{{ t('cores.register.atStart') }}</span>
        </label>
        <p id="core-ssh-at-start-hint" class="field-hint">{{ t('cores.register.atStartHint') }}</p>
      </div>
      <details class="core-more" :open="moreOpen" data-testid="core-more" @toggle="onMore">
        <summary>{{ t('cores.register.ssh.more') }}</summary>
        <div class="core-more-body">
          <FormField id="core-options" :label="t('cores.register.ssh.options')" optional :hint="t('cores.register.ssh.optionsHint')" :error="errors.options" error-testid="core-options-error">
            <template #default="{ describedby, invalid }">
              <textarea
                id="core-options"
                v-model="ssh.options"
                class="input mono"
                rows="2"
                name="core-options"
                autocomplete="off"
                autocapitalize="none"
                autocorrect="off"
                spellcheck="false"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-options"
                @input="onInput('options')"
                @blur="onBlur('options')"
              ></textarea>
            </template>
          </FormField>
          <FormField id="core-sshName" :label="t('cores.register.name')" optional :hint="t('cores.register.ssh.nameHint')" :error="errors.sshName" error-testid="core-ssh-name-error">
            <template #default="{ describedby, invalid }">
              <input
                id="core-sshName"
                v-model="ssh.name"
                class="input"
                type="text"
                name="core-ssh-name"
                autocomplete="off"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-ssh-name"
                @input="onInput('sshName')"
                @blur="onBlur('sshName')"
              />
            </template>
          </FormField>
          <CoreForwardingFields v-model:x11="ssh.x11" v-model:agent="ssh.agent" id-base="core-register" />
        </div>
      </details>
      <!-- Folded, the disclosure does not hide what gives the jumphost something of this computer. -->
      <p v-if="!moreOpen && (ssh.agent || ssh.x11 === 'trusted')" class="field-hint" data-tone="warning" data-testid="core-forwarding-folded">
        <Icon name="alert" /><span>{{ t(`cores.list.forwards.${ssh.agent && ssh.x11 !== 'off' ? 'both' : ssh.agent ? 'agent' : 'x11'}${ssh.x11 === 'trusted' ? 'Trusted' : ''}`) }}</span>
      </p>
    </template>

    <p v-if="problem" ref="problemEl" class="message" data-tone="danger" role="alert" tabindex="-1" data-testid="core-register-problem">
      <Icon name="alert" /><span><PlainText :text="problem" /></span>
    </p>
    <div v-if="busy" ref="busyEl" class="core-register-busy" tabindex="-1" data-testid="core-register-busy" :data-busy="busy">
      <LoadingState :label="busyText" />
      <span role="status"><PlainText :text="busyText" /></span>
      <WaitTime v-if="checking" data-testid="core-register-seconds" />
    </div>
    <p v-if="busy && compatibleFound" class="field-hint core-register-found" data-testid="core-register-compatible">
      <Icon name="info" /><span>{{ t('cores.register.compatible', compatibleFound) }}</span>
    </p>
    <SshLinkNotice v-if="busy === 'link'" />

    <div class="actions core-register-actions">
      <button v-if="step !== 'choose' && start === 'choose'" type="button" class="btn" :disabled="Boolean(busy) && !checking" data-testid="core-register-back" @click="back">
        <Icon name="arrowLeft" />{{ t('cores.register.back') }}
      </button>
      <button v-if="inDialog || checking" type="button" class="btn" :disabled="Boolean(busy) && !checking" data-testid="core-register-cancel" @click="cancel">{{ t('cores.register.cancel') }}</button>
      <button type="submit" class="btn btn-primary" :disabled="Boolean(busy)" data-testid="core-register-submit">
        {{ repairing ? t('cores.register.repair.submit') : t(`cores.register.submit.${step === 'choose' && kind === 'local' ? 'local' : step}`) }}
      </button>
    </div>
  </form>
</template>
