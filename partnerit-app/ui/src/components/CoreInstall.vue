<script setup lang="ts">
// Installing partnerit-core on the computer of a core being added over SSH or RDP (src-tauri/src/core_install, job-uxx7).
// CoreRegister.vue checks the computer quietly when its SSH or RDP step is sent (`core_install_probe`: the ports, an SSH
// login that asks nothing). When the right core is there it adds the core at once; otherwise it shows this view in the
// step's place, with what the check found, and this view leads to the installation:
//
//   probe        what stopped the quiet check, and what can be done: log in with a password and check (the login's
//                questions open in SshLinkPromptDialog.vue), sign in to the Windows account once (RdpPromptDialog.vue),
//                check again, or add the core without checking;
//   question     the account has no administrator's rights (or none the window can see): for this account only, or for
//                all users with elevated rights, and which way (sudo, a second login as an administrator's account the
//                person names, su with root's password). Nothing is chosen in advance: the window never picks an
//                elevated installation by itself (owner's requirement, 2026-12-14);
//   plan         the steps with their exact commands, where each runs, where the file comes from (a radio group when
//                there is a choice), the person's own file picked in the system's file dialog with the exact name
//                suggested, and the explicit acceptance of a file no checksum file confirms;
//   instructions nothing can run: why, and the release file for an installation by hand;
//   running      the steps' states and their output as it comes, Cancel; a password sudo or su asks for is asked here,
//                in the view of the run that caused it (PasswordQuestion.vue), never stored; on Windows through the
//                UAC prompt (`elevated_uac`), the run's own session while the prompt waits, with the keyboard in it and
//                the time left (CoreInstallSession.vue), hidden again once the installation started; where Windows
//                elevates without asking (`silent`) the session comes only when the installation does not start;
//   outcome      installed (then the core is added), failed with what to do next, or cancelled.
//
// The steps known so far stand above the heading (ui/StepTrail.vue): what follows the check is named once the check has
// found it. Back goes one step: from the question or the plan to the stage before it, with its answers, and out of this
// view only from its first stage. A check that found its answer is shown as made, with that answer, so going on from it
// asks nothing again. An outcome has no Back, because nothing on the other computer is undone: "Show the plan" leads to
// the plan, and an installed core offers the form of its address. After a run every earlier stage says which steps are
// already done there.
//
// A check that runs (the logins, the sign-in, "Check again") can be stopped at any time (install-check.ts, job-37qq): Cancel
// and Escape come back to the stage it was started from, Back goes on to the step before it.
//
// One RDP sign-in per wizard (job-ds8r): the window keeps the RDP connection of the check for the run, and after a run
// for the new core's first link, so the password is asked once. "add" hands the probe to CoreRegister.vue, whose
// registration (same computer, port and account as the check) takes the kept connection; this view then closes
// nothing. Every other end of the wizard — Back to the form, "Add without installing", its dialog or the page closed — closes what
// the probe kept (`core_install_close`) once, before the core is added without the check.
//
// Forms (forms/forms): radio groups in a fieldset with a legend; changing a choice submits nothing (the route's choice
// only shows the steps of that route); the primary action is the form's submit button, so Enter works from any field;
// a failed submit puts the keyboard on what needs the person. A new stage puts the keyboard on its heading. Steps are an
// ordered list (accessibility: <ol> where order matters; `role=list` because its markers are restyled). The run's
// progress is a <progress> with the count of finished steps (ui-components/progress); each step that starts is said in a
// polite region inside this view (the page's own regions wait while a modal dialog is open).
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { deadlineOf } from '../question-deadlines'
import { useI18n } from 'vue-i18n'
import {
  asApiError,
  installApi,
  type ApiError,
  type InstallAdmin,
  type InstallChosenFile,
  type InstallCoreState,
  type InstallKind,
  type InstallOutcome,
  type InstallPlan,
  type InstallProbe,
  type InstallRdpProbe,
  type InstallRoute,
  type InstallStep,
  type PromptChoice,
  type Question,
} from '../api'
import { coreErrorText, RDP_START_CODES, rdpAdvice } from '../cores'
import { showRunning, useInstallCheck } from '../install-check'
import { forgetRun, installRun, listenInstall, watchRun, type StepState } from '../core-install'
import { SILENT_WAIT_MS, uacPromptKind, uacText, uacWords } from '../uac-prompt'
import { pickOneFile } from '../dialogs'
import { showWhole } from '../scroll-ends'
import { useShortWindow } from '../short-window'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import LoadingState from './ui/LoadingState.vue'
import DetailText from './ui/DetailText.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import StepTrail from './ui/StepTrail.vue'
import WaitTime from './ui/WaitTime.vue'
import PlainText from './ui/PlainText.vue'
import PasswordQuestion from './PasswordQuestion.vue'
import CoreInstallSession from './CoreInstallSession.vue'

type Stage = 'probe' | 'question' | 'plan' | 'instructions' | 'running' | 'outcome'
/** Why the check stopped, or that it was made (shown only when one comes back to it). */
type Reason = 'checked' | 'auth' | 'hostkey' | 'unreachable' | 'shell' | 'other' | 'rdp_check' | 'rdp_unreachable' | 'rdp_failed'

const props = withDefaults(
  defineProps<{
    transport: 'ssh' | 'rdp'
    /** The computer as the person named it (what the check was made with). */
    target: { host: string; user?: string; port?: number; rdpPort?: number; options?: string[] }
    /** The quiet check of the computer. */
    probe: InstallProbe
    /** The Windows account of an RDP core. */
    account?: string
    headingTag?: 'h1' | 'h2'
    titleId?: string
    /** Inside a dialog: Cancel closes it. */
    inDialog?: boolean
    /** The administrator's account typed before, for this computer. */
    admin?: string
    /** The steps an earlier installation here already finished on this computer. */
    done?: string[]
  }>(),
  { inDialog: false, done: () => [], admin: undefined, account: undefined, headingTag: 'h1', titleId: 'core-install-title' },
)
/** `add`: the probe whose kept RDP connection the registration may take (null: nothing is kept for it any more). */
/** `back`: out of the first stage, with the administrator's account typed here and the steps a run has finished.
 *  `said`: a text for a screen reader, in the region of CoreRegister.vue, which stays when this view goes. */
const emit = defineEmits<{ add: [probe: string | null, found?: InstallCoreState]; back: [left: { admin: string; done: string[] }]; cancel: []; said: [text: string] }>()
const { t, te } = useI18n()

const probed = ref<InstallProbe>(props.probe)
const rdpProbed = ref<InstallRdpProbe | null>(null)
const plan = ref<InstallPlan | null>(null)
const stage = ref<Stage>('probe')
/** A short window (as in the styles, 40em) shows only a part of the plan: there Install works once the steps have been in view.
 *  In an ordinary window the plan is a page of the wizard with its button under it, as before. */
const short = useShortWindow()
const reason = ref<Reason>(props.transport === 'ssh' && props.probe.ssh.login === 'ok' && props.probe.ssh.system ? 'checked' : 'other')
/** The error of the step before (a failed login, a refused sign-in), said in the probe stage. */
const reasonError = ref<ApiError | null>(null)
const busy = ref<null | 'login' | 'rdp' | 'check' | 'plan' | 'file' | 'run'>(null)
const problem = ref<string | null>(null)
/** The window's English detail of the problem, for the technical details only. */
const problemDetail = ref<string | null>(null)

// The person's choices, kept while the plan is made again.
const install = ref<InstallKind | null>(null)
const adminAccount = ref('')
/** The account in the question's field: the plan keeps its own until the question is sent. */
const adminTyped = ref(props.admin ?? '')
const route = ref<InstallRoute | null>(null)
const chosen = ref<InstallChosenFile | null>(null)
/** The path of the person's file: sent again with a checksum file picked later. */
let chosenPath: string | null = null
const acceptUnverified = ref(false)
/** The choice in the question form (separate from `install` until it is sent). */
const choice = ref<InstallKind | null>(null)
const choiceErrors = ref<{ choice?: string; admin?: string; accept?: string }>({})
const outcome = ref<InstallOutcome | null>(null)
/** The check stopped and was shown: it is a stage to come back to. */
const checkShown = ref(false)
/** The question of who installs was answered: it is a stage to come back to. */
const asked = ref(false)
/** The question was opened with "Change…": its Back is the plan. */
const changing = ref(false)
/** The choice of the file's source is open in the plan. */
const choosingRoute = ref(false)
/** The steps that runs of this wizard have finished on the computer, by title. */
const doneSteps = ref<string[]>([...props.done])
/** What the outcome's run was: the steps' states and output stay in view under the outcome. */
const said = ref('')

const heading = ref<HTMLElement | null>(null)
const problemEl = ref<HTMLElement | null>(null)
const choicesEl = ref<HTMLElement | null>(null)
const adminField = ref<HTMLInputElement | null>(null)
const pickButton = ref<HTMLButtonElement | null>(null)
const acceptBox = ref<HTMLInputElement | null>(null)
const sudoBody = ref<InstanceType<typeof PasswordQuestion> | null>(null)
const progressLine = ref<HTMLElement | null>(null)

const host = computed(() => probed.value.host)
const sshUser = computed(() => probed.value.user ?? probed.value.ssh.resolved.user ?? null)
/** Who logs in: `account@host` over SSH, the Windows account over RDP. */
const who = computed(() => (props.transport === 'rdp' ? `${props.account}@${host.value}` : sshUser.value ? `${sshUser.value}@${host.value}` : host.value))
/** The account whose rights the question is about. */
const accountName = computed(() => (props.transport === 'rdp' ? (props.account ?? '') : (sshUser.value ?? '')))
const core = computed(() => rdpProbed.value?.core ?? probed.value.core)
const version = computed(() => plan.value?.version ?? core.value.wanted)
const admin = computed<InstallAdmin | null>(() => plan.value?.question?.admin ?? rdpProbed.value?.admin ?? probed.value.admin)
const system = computed(() => probed.value.ssh.system)

// ---- what the probe kept (job-ds8r)

/** Probes already closed, or handed to the registration: each is closed at most once. */
const ended = new Set<string>()
/** The wizard of `id` ends without adding the core: its kept RDP connection (and a run still going) is closed. */
function closeProbe(id: string): Promise<void> {
  if (ended.has(id)) return Promise.resolve()
  ended.add(id)
  return installApi.close(id).then(
    () => undefined,
    () => undefined,
  )
}
/** The core is added after the check: the registration takes the connection the probe kept, so nothing is closed. */
function addChecked(): void {
  ended.add(probed.value.id)
  // The core the check found, when it can link as it is: the registration says so if it is another version (job-q38c).
  emit('add', probed.value.id, core.value.matches ? core.value : undefined)
}
/** The core is added without the check: what the probe kept is closed first. */
async function addUnchecked(): Promise<void> {
  await closeProbe(probed.value.id)
  emit('add', null)
}
// The window's page goes (reloaded, the window closed): the wizard ends with it.
const onPageHide = () => void closeProbe(probed.value.id)

let unlisten: (() => void) | null = null
onMounted(async () => {
  window.addEventListener('pagehide', onPageHide)
  unlisten = await listenInstall()
  decide()
})
onBeforeUnmount(() => {
  window.removeEventListener('pagehide', onPageHide)
  // Back, the dialog closed, the step left: unless the core was handed to the registration.
  void closeProbe(probed.value.id)
  unlisten?.()
  forgetRun()
})

// ---- what the check found

/** Goes on from a probe: adds the core when the right one is there, plans when the login worked, else says why. */
function decide(): void {
  const p = probed.value
  if (props.transport === 'rdp') {
    reasonError.value = null
    void toStage('probe', p.rdp.port_open ? 'rdp_check' : 'rdp_unreachable')
    return
  }
  if (p.core.matches) {
    addChecked()
    return
  }
  const code = p.ssh.code
  if (p.ssh.login === 'ok' && p.ssh.system) {
    void makePlan({})
    return
  }
  const why: Reason =
    code === 'ssh_auth_failed' ? 'auth' : code === 'ssh_host_key_failed' ? 'hostkey' : code === 'remote_shell_unsupported' ? 'shell' : code === 'ssh_unreachable' || p.ssh.port_open === false ? 'unreachable' : 'other'
  void toStage('probe', why)
}

const checkErrorEl = ref<HTMLElement | null>(null)
async function toStage(next: Stage, why?: Reason): Promise<void> {
  if (why) reason.value = why
  if (next === 'probe') checkShown.value = true
  problem.value = null
  stage.value = next
  await nextTick()
  // A step is read from its top: the one before may have been scrolled to its end, and its heading can have the keyboard already.
  heading.value?.closest('.core-setup, .modal-body')?.scrollTo({ top: 0 })
  heading.value?.focus()
  // What stopped the check is read whole, also where the heading and the intro fill a small window.
  await showWhole(() => checkErrorEl.value)
}

/** Back: the stage before this one, with its answers; out of this view from the first. */
function back(): void {
  stopper.stop()
  if (stage.value === 'question' && changing.value) {
    changing.value = false
    void toStage('plan')
  } else if ((stage.value === 'plan' || stage.value === 'instructions') && asked.value) {
    openQuestion()
  } else if (stage.value !== 'probe' && checkShown.value) {
    void toStage('probe', 'checked')
  } else leave()
}
/** Out of this view, to the form of the computer's address. */
const leave = () => emit('back', { admin: adminTyped.value.trim(), done: doneSteps.value })

/** On from a check that was already made. */
function afterCheck(): void {
  const p = plan.value
  if (!p) void makePlan({})
  else if (p.state === 'question') void toStage('question')
  else if (asked.value) openQuestion()
  else void toStage(p.state === 'instructions' ? 'instructions' : 'plan')
}

async function showProblem(text: string, detail: string | null = null): Promise<void> {
  problem.value = text
  problemDetail.value = detail
  await nextTick()
  problemEl.value?.focus()
}

const errorText = (e: ApiError) => coreErrorText(t, te, e)
/** Why the signature of a checksum file does not verify: worth a look, not a sentence to show. */
function signatureDetail(e: ApiError): string | null {
  const detail = (e.data as { detail?: unknown } | null | undefined)?.detail
  return e.code === 'install_signature_invalid' && typeof detail === 'string' ? detail : null
}

const stopper = useInstallCheck()
const checking = stopper.running
defineExpose({ stopCheck: stopper.stop })
/** The person stopped the check: the stage it was started from again, with the keyboard on its heading. */
async function checkStopped(): Promise<void> {
  busy.value = null
  emit('said', t('cores.install.stopped', { host: host.value }))
  await nextTick()
  heading.value?.focus()
}
/** Cancel stops the check that runs; without one it closes the dialog. */
function close(): void {
  if (!stopper.stop()) emit('cancel')
}

/** The SSH login again, now allowed to ask (a password, the host key), or the quiet one again. */
async function check(interactive: boolean): Promise<void> {
  if (busy.value) return
  problem.value = null
  busy.value = interactive ? 'login' : 'check'
  try {
    const { host: h, ...rest } = props.target
    const before = probed.value.id
    const again = await stopper.make(
      h,
      (attempt) => installApi.probe(h, { ...rest, interactive, attempt }),
      (late) => void closeProbe(late.id),
    )
    if (!again) return await checkStopped()
    probed.value = again
    // The check made again is a new probe: what the one before kept is not used any more.
    if (probed.value.id !== before) void closeProbe(before)
    rdpProbed.value = null
    plan.value = null
    busy.value = null
    decide()
  } catch (e) {
    busy.value = null
    await showProblem(errorText(asApiError(e)))
  }
}

/** One logon to the Windows account: whether it is an administrator and which cores are there. */
async function checkRdp(): Promise<void> {
  if (busy.value || !props.account) return
  problem.value = null
  busy.value = 'rdp'
  try {
    const { id } = probed.value
    const account = props.account
    const found = await stopper.make(
      host.value,
      (attempt) => installApi.probeRdp(id, account, attempt),
      // Signed in after all: its connection is closed, unless a check after it has one of its own by now.
      () => void (checking.value || rdpProbed.value || installApi.close(id).catch(() => undefined)),
    )
    if (!found) return await checkStopped()
    rdpProbed.value = found
    plan.value = null
    busy.value = null
    if (rdpProbed.value.core.matches) {
      addChecked()
      return
    }
    await makePlan({})
  } catch (e) {
    busy.value = null
    reasonError.value = asApiError(e)
    await toStage('probe', 'rdp_failed')
  }
}

// ---- the plan

/** Plans with the person's choices; `change` replaces some of them. */
async function makePlan(change: { install?: InstallKind | null; admin?: string; route?: InstallRoute | null }): Promise<boolean> {
  problem.value = null
  busy.value = 'plan'
  const next = { install: install.value, admin: adminAccount.value.trim(), route: route.value, ...change }
  try {
    const p = await installApi.plan(probed.value.id, {
      transport: props.transport,
      ...(props.transport === 'rdp' ? { account: props.account } : {}),
      ...(next.install ? { install: next.install } : {}),
      ...(next.install === 'elevated_login' && next.admin ? { admin: next.admin } : {}),
      ...(next.route ? { route: next.route } : {}),
    })
    plan.value = p
    install.value = p.install
    if (p.admin) adminAccount.value = adminTyped.value = p.admin
    route.value = p.state === 'ready' ? p.route : next.route
    // A new plan has no file of the person's: it is chosen for this plan.
    if (p.route !== 'window_file' || !p.chosen) {
      chosen.value = null
      chosenPath = null
      acceptUnverified.value = false
    }
    busy.value = null
    if (p.state === 'question') {
      choice.value = null
      choiceErrors.value = {}
      changing.value = false
      await toStage('question')
    } else if (p.state === 'instructions') await toStage('instructions')
    else if (stage.value !== 'plan') await toStage('plan')
    return true
  } catch (e) {
    busy.value = null
    const err = asApiError(e)
    if (stage.value === 'question' && (err.code === 'install_admin_invalid' || err.code === 'install_admin_needed')) {
      choiceErrors.value = { admin: errorText(err) }
      await nextTick()
      adminField.value?.focus()
    } else await showProblem(errorText(err), signatureDetail(err))
    return false
  }
}

/** The question again, with the way in force chosen. */
function openQuestion(): void {
  choice.value = install.value
  choiceErrors.value = {}
  void toStage('question')
}
/** "Change…" on the plan. */
function changeInstall(): void {
  changing.value = true
  openQuestion()
}

/** The installs offered in the question. */
const offered = computed<InstallKind[]>(() => plan.value?.question?.installs ?? plan.value?.installs ?? [])

async function sendChoice(): Promise<void> {
  choiceErrors.value = {}
  if (!choice.value) {
    choiceErrors.value = { choice: t('cores.install.question.missing') }
    await nextTick()
    choicesEl.value?.querySelector<HTMLInputElement>('input[type=radio]')?.focus()
    return
  }
  const a = adminTyped.value.trim()
  if (choice.value === 'elevated_login' && (!a || /[\s@'"]/.test(a) || a.startsWith('-'))) {
    choiceErrors.value = { admin: t(a ? 'cores.install.question.adminInvalid' : 'cores.install.question.adminMissing') }
    await nextTick()
    adminField.value?.focus()
    return
  }
  const ready = plan.value?.state === 'ready'
  // The way in force again: the plan stays as it is, with the file chosen for it.
  if (ready && choice.value === install.value && (choice.value !== 'elevated_login' || a === adminAccount.value.trim())) {
    asked.value = true
    changing.value = false
    await toStage('plan')
    return
  }
  if (!(await makePlan({ install: choice.value, admin: a })) || plan.value?.state === 'question') return
  asked.value = true
  changing.value = false
}

async function chooseRoute(r: InstallRoute): Promise<void> {
  if (busy.value || r === plan.value?.route) return
  await makePlan({ route: r })
}

// ---- the person's file (route `window_file`)

async function pickFile(): Promise<void> {
  const f = plan.value?.file
  if (!f || busy.value) return
  problem.value = null
  choiceErrors.value = {}
  let path: string | null
  try {
    path = await pickOneFile(t('cores.install.file.dialogTitle', { name: f.name }), f.dialog.default_path, f.dialog.filters)
  } catch (e) {
    await showProblem(errorText(asApiError(e)))
    return
  }
  if (!path) return
  await sendFile(path)
}

async function pickSums(): Promise<void> {
  const f = plan.value?.file
  if (!f || !chosenPath || busy.value) return
  problem.value = null
  let sums: string | null
  try {
    sums = await pickOneFile(t('cores.install.file.sumsDialogTitle', { name: f.sums_name }), f.sums_dialog.default_path, f.sums_dialog.filters)
  } catch (e) {
    await showProblem(errorText(asApiError(e)))
    return
  }
  if (sums) await sendFile(chosenPath, sums)
}

async function sendFile(path: string, sums?: string): Promise<void> {
  busy.value = 'file'
  try {
    const r = await installApi.file(plan.value!.id, path, sums)
    chosen.value = r.file
    chosenPath = path
    plan.value = r.plan
    acceptUnverified.value = false
  } catch (e) {
    const err = asApiError(e)
    await showProblem(errorText(err), signatureDetail(err))
  } finally {
    busy.value = null
  }
}

// ---- the run

async function startRun(): Promise<void> {
  const p = plan.value
  if (!p || busy.value) return
  problem.value = null
  choiceErrors.value = {}
  if (p.route === 'window_file' && !chosen.value) {
    await showProblem(t('cores.install.file.needed', { name: p.file?.name ?? '' }))
    pickButton.value?.focus()
    return
  }
  if (p.route === 'window_file' && chosen.value && !chosen.value.verified && !acceptUnverified.value) {
    choiceErrors.value = { accept: t('cores.install.file.acceptNeeded') }
    await nextTick()
    acceptBox.value?.focus()
    return
  }
  watchRun(p.id, p.steps.map((s) => s.id))
  outcome.value = null
  busy.value = 'run'
  said.value = ''
  await toStage('running')
  try {
    const o = await installApi.run(p.id, acceptUnverified.value)
    outcome.value = o
    for (const s of p.steps) {
      const title = stepTitle(s)
      if (installRun.steps[s.id]?.state === 'done' && !doneSteps.value.includes(title)) doneSteps.value.push(title)
    }
  } catch (e) {
    busy.value = null
    // Refused before anything ran (a choice still needed, the file not accepted): back to the plan, saying why.
    forgetRun()
    await toStage('plan')
    await showProblem(errorText(asApiError(e)))
    return
  }
  busy.value = null
  await toStage('outcome')
}

async function cancelRun(): Promise<void> {
  const p = plan.value
  if (!p) return
  try {
    await installApi.cancel(p.id)
  } catch (e) {
    const err = asApiError(e)
    if (err.code !== 'install_not_running') await showProblem(errorText(err))
  }
}

/** The steps of the plan with their state in the run being watched. */
/** A step's state; one still running when the run ended (cancelled, or the link lost) was stopped there. */
const stepState = (s: InstallStep): ShownState => {
  const st = installRun.plan === plan.value?.id ? (installRun.steps[s.id]?.state ?? 'pending') : 'pending'
  return st === 'running' && stage.value === 'outcome' ? 'stopped' : st
}
const stepRc = (s: InstallStep) => installRun.steps[s.id]?.rc ?? null
const steps = computed(() => plan.value?.steps ?? [])
const finished = computed(() => steps.value.filter((s) => ['done', 'skipped', 'failed'].includes(stepState(s))).length)
const runningStep = computed(() => steps.value.find((s) => stepState(s) === 'running') ?? null)
type ShownState = StepState | 'stopped'
const STEP_ICON: Record<ShownState, IconName> = { pending: 'dot', running: 'clock', done: 'check', failed: 'alert', skipped: 'ban', stopped: 'ban' }

// Each step that starts is said politely in this view's own region.
watch(runningStep, (s) => {
  if (!s || stage.value !== 'running') return
  said.value = t('cores.install.run.stepNow', { n: steps.value.indexOf(s) + 1, total: steps.value.length, step: stepTitle(s) })
})

/** The output as one text: a line of a step after another, `ssh`'s own lines as they are. */
const outputText = computed(() => installRun.output.map((o) => o.line).join('\n'))
const outputEl = ref<HTMLElement | null>(null)
// The output follows its end while the person has not scrolled up.
watch(
  () => installRun.output,
  async () => {
    const el = outputEl.value
    if (!el) return
    const atEnd = el.scrollHeight - el.scrollTop - el.clientHeight < 24
    await nextTick()
    if (atEnd) el.scrollTop = el.scrollHeight
  },
)

// ---- the password sudo or su asks for during the run

const sudoQuestion = computed<Question | null>(() => {
  const s = installRun.sudo
  if (!s) return null
  return { id: s.id, kind: s.kind === 'su' ? 'su_password' : 'sudo_password', text: '', session: `install:${s.host}`, purpose: '', fingerprint: null, yes_no: false, host_key: false }
})
const sudoFacts = computed(() => {
  const s = installRun.sudo
  if (!s) return []
  return [
    { label: t('cores.install.sudo.computer'), value: s.host, testid: 'core-install-sudo-host' },
    { label: t('cores.install.sudo.account'), value: s.kind === 'su' ? 'root' : (s.account ?? accountName.value), testid: 'core-install-sudo-account' },
    { label: t('prompt.label.purpose'), value: t('cores.install.sudo.purpose', { version: version.value }) },
  ]
})
const sudoLabel = computed(() => {
  const s = installRun.sudo
  if (!s) return ''
  return s.kind === 'su' ? t('cores.install.sudo.fieldSu') : t('cores.install.sudo.fieldSudo', { account: s.account ?? accountName.value })
})
async function answerSudo(c: PromptChoice, value?: string): Promise<void> {
  const s = installRun.sudo
  if (!s) return
  await installApi.sudoAnswer(s.id, c === 'text' ? 'text' : 'cancel', value)
  if (installRun.sudo?.id === s.id) installRun.sudo = null
}
// The question takes the keyboard when it comes; when it goes, the keyboard comes back to the run's progress line.
watch(
  () => installRun.sudo?.id,
  async (now, before) => {
    await nextTick()
    if (now) sudoBody.value?.first()?.focus()
    else if (before && stage.value === 'running') progressLine.value?.focus()
  },
)

// ---- the UAC prompt of a Windows run (`elevated_uac`)

const uacPrompt = computed(() => uacPromptKind(installRun.uac?.prompt ?? plan.value?.uac_prompt))
const uacWaiting = computed(() => stage.value === 'running' && installRun.uac?.state === 'waiting')
/** Windows was to elevate without asking, and the installation still has not started. */
const silentLate = ref(false)
let silentTimer = 0
watch(
  () => (uacWaiting.value && uacPrompt.value === 'silent' ? (installRun.uac?.since ?? null) : null),
  (since) => {
    window.clearTimeout(silentTimer)
    silentLate.value = false
    if (since === null) return
    // Said with the step that has just started: the region holds one text.
    said.value = [said.value, t('cores.install.uac.silentWait', { host: host.value })].filter(Boolean).join('. ')
    silentTimer = window.setTimeout(
      () => {
        silentLate.value = true
        // The session does not take the keyboard here, so its appearance is said.
        said.value = `${t('cores.install.uac.title_silent', { host: host.value })}. ${t('cores.install.uac.how.silent', { host: host.value })}`
      },
      Math.max(0, since + SILENT_WAIT_MS - Date.now()),
    )
  },
)
onBeforeUnmount(() => window.clearTimeout(silentTimer))
/** The run's session is shown while its UAC prompt waits for the person's answer; without an expected prompt only when
 *  the installation is late. */
const uacShown = computed(() => uacWaiting.value && (uacPrompt.value !== 'silent' || silentLate.value))
/** In the session's place while the elevated step runs and needs nobody: Windows elevates by itself, or it has started. */
const uacNote = computed(() => {
  if (stage.value !== 'running' || runningStep.value?.kind !== 'uac_install') return null
  if (installRun.uac?.state === 'accepted') return `${t('cores.install.uac.accepted')} ${t('cores.install.uac.acceptedWait')}`
  return uacWaiting.value && !uacShown.value ? t('cores.install.uac.silentWait', { host: host.value }) : null
})
// When the installation started the session goes; the keyboard, if it was there, comes back to the run's progress line.
watch(
  () => installRun.uac?.state,
  async (now, before) => {
    if (before !== 'waiting' || now === 'waiting') return
    const hadKeyboard = Boolean(document.activeElement?.closest('[data-testid=core-install-uac]'))
    if (now === 'accepted' && stage.value === 'running') said.value = t('cores.install.uac.accepted')
    await nextTick()
    if (hadKeyboard && stage.value === 'running') progressLine.value?.focus()
  },
)
const leaveSession = () => progressLine.value?.focus()

// ---- words

const installLabel = (k: InstallKind) => t(k === 'elevated_uac' ? uacWords('kind.windows.elevated_uac.title', uacPrompt.value) : `cores.install.kind.${props.transport === 'rdp' ? 'windows' : 'ssh'}.${k}.title`, { account: accountName.value, admin: (stage.value === 'question' ? adminTyped : adminAccount).value.trim() || '…' })
const installHint = (k: InstallKind) => {
  const n = { account: accountName.value, host: host.value }
  // The UAC prompt's way says which prompt Windows shows this account, when the sign-in told.
  if (k === 'elevated_uac') return t(uacText('kind.windows.elevated_uac.hint_', uacPrompt.value), n)
  return t(`cores.install.kind.${props.transport === 'rdp' ? 'windows' : 'ssh'}.${k}.hint`, n)
}
/** The UAC prompt's way is offered first when Windows has it: the recommended one, still not chosen in advance. */
const recommendedInstall = computed<InstallKind | null>(() => (offered.value[0] === 'elevated_uac' ? 'elevated_uac' : null))
const routeLabel = (r: InstallRoute) => t(`cores.install.route.${r}.title`, { host: host.value })
const routeHint = (r: InstallRoute) =>
  t(`cores.install.route.${r}.hint`, { host: host.value, name: plan.value?.file?.name ?? '', sums: plan.value?.file?.sums_name ?? '', manager: system.value?.package_manager ?? '' })
function stepTitle(s: InstallStep): string {
  // No answer is awaited where Windows elevates without asking, nor once the installation started.
  if (s.kind === 'uac_install' && (uacPrompt.value === 'silent' || installRun.uac?.state === 'accepted')) return t('cores.install.step.uac_install_now')
  const key = s.kind === 'release_file' && s.place === 'remote_root' ? 'release_file_install' : s.kind === 'install_file' && s.place === 'remote_windows' ? 'install_file_windows' : s.kind
  return te(`cores.install.step.${key}`) ? t(`cores.install.step.${key}`) : s.kind
}
const placeLabel = (s: InstallStep) => t(`cores.install.place.${s.place}`, { host: host.value, account: plan.value?.install === 'elevated_login' && plan.value.admin ? plan.value.admin : accountName.value })

const systemText = computed(() => {
  const s = system.value
  if (props.transport === 'rdp') return rdpProbed.value ? t('cores.install.facts.windows', { arch: rdpProbed.value.windows.arch }) : ''
  if (!s) return ''
  return [s.os_name ?? s.kernel, s.arch].filter(Boolean).join(', ')
})
const installedText = computed(() => {
  const c = core.value
  if (!c.installed) return c.path ? t('cores.install.facts.unknownVersion', { path: c.path }) : t('cores.install.facts.none')
  return c.path ? t('cores.install.facts.installedAt', { version: c.installed, path: c.path }) : t('cores.install.facts.installed', { version: c.installed })
})
const rightsText = computed(() => {
  if (props.transport === 'rdp') {
    const w = rdpProbed.value?.windows
    if (!w) return null
    return t(w.admin ? (w.elevated ? 'cores.install.facts.windowsAdminElevated' : 'cores.install.facts.windowsAdmin') : 'cores.install.facts.windowsNoAdmin')
  }
  const a = admin.value
  return a ? t(`cores.install.facts.admin.${a}`) : null
})

const rootNote = computed(() => {
  const p = plan.value
  if (!p || p.state !== 'ready') return null
  if (props.transport === 'rdp') {
    if (p.install === 'elevated_login') return t('cores.install.root.windowsLogin', { admin: p.admin ?? '' })
    if (p.install === 'elevated_uac') return t(uacText('root.windowsUac.', uacPrompt.value), { account: accountName.value, host: host.value })
    if (p.install === 'user') return t('cores.install.root.windowsUser')
    return null
  }
  if (p.install === 'user') return t('cores.install.root.user', { account: accountName.value })
  if (!p.root || p.root === 'root') return null
  return t(`cores.install.root.${p.root}`, { account: accountName.value, admin: p.admin ?? '', host: host.value })
})

const outcomeCode = computed(() => (outcome.value?.state === 'failed' ? outcome.value.code : null))

const title = computed(() => {
  const n = { host: host.value, version: version.value, who: who.value }
  switch (stage.value) {
    case 'probe':
      return t(`cores.install.probe.${reason.value}.title`, n)
    case 'question':
      return t('cores.install.question.title', n)
    case 'plan':
      return t(core.value.installed || core.value.path ? 'cores.install.plan.titleUpdate' : 'cores.install.plan.title', n)
    case 'instructions':
      return t('cores.install.instructions.title', n)
    case 'running':
      return t('cores.install.run.title', n)
    case 'outcome':
      // A core installed but shadowed by another earlier on the search path is a failure of the run, not of the copy.
      if (outcome.value?.state === 'failed' && outcome.value.code === 'core_shadowed') return t('cores.install.outcome.shadowed.title', { ...n, version: outcome.value.version ?? version.value })
      return t(`cores.install.outcome.${outcome.value?.state ?? 'failed'}.title`, { ...n, version: outcome.value?.state === 'installed' ? outcome.value.version : version.value })
  }
  return ''
})

/** The installation's own words for a Windows session without a Run box: there is no core to start there yet. */
const nextStep = (code: string) => (code === 'rdp_run_box_missing' ? t('cores.install.outcome.next.rdp_run_box_missing', { host: host.value }) : null)

/** The reason a check failed, as the link's words say it (or the error's). */
const checkError = computed(() => {
  const p = probed.value
  if (reason.value === 'rdp_failed') {
    const e = reasonError.value
    if (!e) return ''
    // Windows ended the session right after the sign-in, or PowerShell did not start in it: what to do is said too.
    const next = nextStep(e.code) ?? rdpAdvice(t, e.code)
    return next ? `${errorText(e)} ${next}` : errorText(e)
  }
  const code = p.ssh.code ?? 'ssh_failed'
  if (te(`cores.install.probe.code.${code}`)) return t(`cores.install.probe.code.${code}`, { host: host.value })
  return errorText({ code, data: { detail: p.ssh.detail ?? '' } })
})

const intro = computed(() => {
  const n = { host: host.value, version: version.value, who: who.value, account: accountName.value, port: probed.value.rdp.port, sshPort: probed.value.ssh.resolved.port || 22, error: checkError.value }
  switch (stage.value) {
    case 'probe':
      return t(`cores.install.probe.${reason.value}.intro`, n)
    case 'question':
      if (props.transport === 'rdp') return t(offered.value.includes('elevated_uac') ? uacWords('question.introWindowsUac', uacPrompt.value) : 'cores.install.question.introWindows', n)
      return t(`cores.install.question.intro.${admin.value === 'unknown' ? 'unknown' : 'no'}`, n)
    case 'plan':
      return t('cores.install.plan.intro', n)
    case 'instructions': {
      const why = plan.value?.instructions?.reason ?? 'no_file'
      const s = system.value
      return t(te(`cores.install.instructions.reason.${why}`) ? `cores.install.instructions.reason.${why}` : 'cores.install.instructions.reason.other', {
        ...n,
        os: s?.os_name ?? s?.kernel ?? '',
        arch: s?.arch ?? '',
        glibc: s?.glibc ?? '',
      })
    }
    case 'running':
      // The prompt is announced only until its session is shown, and never when nothing is to be answered.
      if (props.transport === 'rdp') return t(plan.value?.install === 'elevated_uac' && uacPrompt.value !== 'silent' && !uacShown.value && installRun.uac?.state !== 'accepted' ? 'cores.install.run.introWindowsUac' : 'cores.install.run.introWindows', n)
      return t('cores.install.run.intro', n)
    case 'outcome': {
      const o = outcome.value
      if (!o) return ''
      if (o.state === 'installed') return o.path ? t('cores.install.outcome.installed.introAt', { path: o.path }) : t('cores.install.outcome.installed.intro')
      if (o.state === 'cancelled') return t('cores.install.outcome.cancelled.intro', n)
      return ''
    }
  }
  return ''
})

/** The failed outcome in words, and what to do next. */
const failure = computed(() => {
  const o = outcome.value
  if (o?.state !== 'failed') return null
  const n = { host: host.value, version: o.version ?? version.value, account: accountName.value, admin: plan.value?.admin ?? '', path: o.detail ?? '' }
  const step = o.step !== null ? steps.value.find((s) => s.id === o.step) : undefined
  let text: string
  // Where Windows was to elevate without asking, the words do not blame an answer nobody was asked for.
  const variant = (key: string) => (uacPrompt.value === 'silent' && te(`${key}_silent`) ? `${key}_silent` : key)
  if (te(`cores.install.outcome.code.${o.code}`)) text = t(variant(`cores.install.outcome.code.${o.code}`), { ...n, step: step ? stepTitle(step) : '' })
  else if (te(`cores.link.${o.code}`)) text = t(`cores.link.${o.code}`)
  else text = t('cores.install.outcome.code.other', { code: o.code })
  const nextKey = o.code === 'windows_uac_declined' ? uacText('outcome.next.windows_uac_declined.', uacPrompt.value) : variant(`cores.install.outcome.next.${o.code}`)
  const next = te(nextKey) ? t(nextKey, n) : rdpAdvice(t, o.code)
  // `core_shadowed` names the other core in its detail, `root_program_untrusted` has the window's own English reason (for
  // the technical details), and so has a Windows session PowerShell did not start in; elsewhere the detail is the last thing the computer said.
  const own = o.code === 'root_program_untrusted' || RDP_START_CODES.has(o.code)
  return { text, next, detail: own || o.code === 'core_shadowed' ? null : o.detail, technical: own ? o.detail : null }
})
const userOffered = computed(() => plan.value?.installs.includes('user') ?? false)
const elevationRefused = computed(() => ['windows_elevation_needs_consent', 'windows_not_administrator', 'windows_uac_unavailable'].includes(outcomeCode.value ?? ''))
/** The UAC prompt was answered No or not in time: Try again stays first, this account only beside it. */
const uacUnanswered = computed(() => outcomeCode.value === 'windows_uac_declined' || outcomeCode.value === 'windows_uac_timeout')

const busyText = computed(() => (busy.value && busy.value !== 'run' ? t(`cores.install.busy.${busy.value}`, { host: host.value, who: who.value }) : ''))

// The button that started it is disabled while it runs: the line that says what runs has the keyboard meanwhile.
const busyEl = ref<HTMLElement | null>(null)
watch(checking, (now) => now && showRunning(busyEl.value), { flush: 'post' })

/** Enter in the form: the stage's primary action. */
function primary(): void {
  if (busy.value) return
  switch (stage.value) {
    case 'probe':
      if (reason.value === 'checked') afterCheck()
      else if (reason.value === 'auth' || reason.value === 'hostkey' || reason.value === 'other') void check(true)
      else if (reason.value === 'rdp_check' || reason.value === 'rdp_failed') void checkRdp()
      else if (reason.value === 'unreachable' || reason.value === 'rdp_unreachable') void check(false)
      else void addUnchecked()
      return
    case 'question':
      void sendChoice()
      return
    case 'plan':
      void startRun()
      return
    case 'instructions':
      addChecked()
      return
    case 'outcome':
      if (outcome.value?.state === 'installed') addChecked()
      else if (elevationRefused.value && userOffered.value) void installForAccount()
      else if (outcome.value?.state === 'failed') void startRun()
      else void toStage('plan')
      return
  }
}

const primaryLabel = computed(() => {
  switch (stage.value) {
    case 'probe':
      return t(`cores.install.probe.${reason.value}.primary`)
    case 'question':
      return t('cores.install.question.submit')
    case 'plan':
      return t('cores.install.plan.submit')
    case 'instructions':
      return t('cores.install.instructions.add')
    case 'outcome':
      if (outcome.value?.state === 'installed') return t('cores.install.outcome.installed.add')
      if (elevationRefused.value && userOffered.value) return t('cores.install.outcome.forAccount')
      return outcome.value?.state === 'failed' ? t('cores.install.outcome.again') : t('cores.install.outcome.showPlan')
  }
  return ''
})

async function installForAccount(): Promise<void> {
  if (await makePlan({ install: 'user' })) await toStage('plan')
}

/** In the probe stage: whether the core can be added without the check (a login the check could not make may still
 *  work for the link). */
const canSkip = computed(() => stage.value === 'probe' && reason.value !== 'shell' && reason.value !== 'checked')
const hasBack = computed(() => stage.value !== 'running' && stage.value !== 'outcome')
/** The steps known now, and the one shown. */
const trail = computed(() => {
  const known = [t('cores.steps.where'), t('cores.steps.computer'), t('cores.steps.check')]
  if (stage.value === 'probe') return { steps: known, current: 2 }
  if (stage.value === 'instructions') return { steps: [...known, t('cores.steps.byHand')], current: 3 }
  // The question about who installs is asked only where the account's rights leave it open.
  if (stage.value === 'question' || asked.value) known.push(t('cores.steps.who'))
  const steps = [...known, t('cores.steps.plan'), t('cores.steps.install')]
  return { steps, current: stage.value === 'question' ? 3 : steps.length - (stage.value === 'plan' ? 2 : 1) }
})
const rdpAnswers = computed(() => props.transport === 'ssh' && reason.value === 'unreachable' && probed.value.rdp.port_open)
</script>

<template>
  <form
    class="core-register core-install"
    novalidate
    :data-stage="stage"
    :data-reason="stage === 'probe' ? reason : undefined"
    :data-outcome="stage === 'outcome' ? outcome?.state : undefined"
    :aria-busy="busy || stage === 'running' ? 'true' : undefined"
    data-testid="core-install"
    @submit.prevent="primary"
    @keydown.escape="!inDialog && stopper.stop()"
  >
    <header class="core-register-head">
      <StepTrail :steps="trail.steps" :current="trail.current" :finished="stage === 'outcome' && outcome?.state === 'installed'" />
      <component :is="headingTag" :id="titleId" ref="heading" tabindex="-1" data-testid="core-install-title">{{ title }}</component>
      <p v-if="intro" class="muted" data-testid="core-install-intro"><PlainText :text="intro" /></p>
    </header>

    <!-- After a run: what it did there stays done, whichever stage one goes back to. -->
    <p v-if="doneSteps.length && stage !== 'running' && stage !== 'outcome'" class="message" data-tone="info" data-testid="core-install-already">
      <Icon name="info" /><span>{{ t('cores.install.already', { host, steps: doneSteps.join(', ') }) }}</span>
    </p>

    <!-- What stopped the check: said under the intro, with the hint for a Windows computer. -->
    <template v-if="stage === 'probe'">
      <p v-if="reason === 'rdp_failed' || reason === 'other'" ref="checkErrorEl" class="message" data-tone="danger" data-testid="core-install-check-error">
        <Icon name="alert" /><span><PlainText :text="checkError" /></span>
      </p>
      <p v-if="rdpAnswers || reason === 'shell'" class="message" data-tone="info" data-testid="core-install-rdp-hint">
        <Icon name="info" /><span>{{ t('cores.install.probe.rdpHint', { host }) }}</span>
      </p>
      <dl v-if="reason === 'checked'" class="facts" data-testid="core-install-facts">
        <dt>{{ t('cores.install.facts.computer') }}</dt>
        <dd><span class="core-literal">{{ who }}</span><template v-if="systemText"> · {{ systemText }}</template></dd>
        <dt>{{ t('cores.install.facts.now') }}</dt>
        <dd><span class="core-literal">{{ installedText }}</span></dd>
        <template v-if="rightsText">
          <dt>{{ t('cores.install.facts.rights') }}</dt>
          <dd>{{ rightsText }}</dd>
        </template>
      </dl>
    </template>

    <!-- Who installs: one radio group, nothing chosen in advance; an administrator's account when that way is chosen. -->
    <template v-else-if="stage === 'question'">
      <dl class="facts" data-testid="core-install-facts">
        <dt>{{ t('cores.install.facts.computer') }}</dt>
        <dd><span class="core-literal">{{ who }}</span><template v-if="systemText"> · {{ systemText }}</template></dd>
        <template v-if="rightsText">
          <dt>{{ t('cores.install.facts.rights') }}</dt>
          <dd data-testid="core-install-rights">{{ rightsText }}</dd>
        </template>
      </dl>
      <fieldset class="setting-set" :aria-describedby="choiceErrors.choice ? 'core-install-choice-error' : undefined">
        <legend>{{ t('cores.install.question.legend') }}</legend>
        <div ref="choicesEl" class="core-kinds" data-testid="core-install-choices">
          <label v-for="k in offered" :key="k" class="core-kind install-kind" :data-checked="choice === k" :data-testid="`core-install-choice-${k}`">
            <input
              v-model="choice"
              type="radio"
              name="core-install-kind"
              :value="k"
              :aria-describedby="`core-install-kind-${k}-hint`"
              :data-testid="`core-install-radio-${k}`"
              @change="choiceErrors = {}"
            />
            <Icon :name="k === 'user' ? 'user' : 'shield'" />
            <span class="core-kind-title">{{ k === recommendedInstall ? `${installLabel(k)} ${t('cores.install.plan.recommended')}` : installLabel(k) }}</span>
            <span :id="`core-install-kind-${k}-hint`" class="core-kind-hint">{{ installHint(k) }}</span>
          </label>
        </div>
      </fieldset>
      <p v-if="choiceErrors.choice" id="core-install-choice-error" class="field-error" role="alert" data-testid="core-install-choice-missing">
        <Icon name="alert" /><span>{{ choiceErrors.choice }}</span>
      </p>
      <FormField
        v-if="choice === 'elevated_login'"
        id="core-install-admin"
        v-slot="{ describedby, invalid }"
        class="install-admin"
        :label="t(transport === 'rdp' ? 'cores.install.question.adminWindows' : 'cores.install.question.admin', { host })"
        :hint="t(transport === 'rdp' ? 'cores.install.question.adminHintWindows' : 'cores.install.question.adminHint', { host })"
        :error="choiceErrors.admin"
        error-testid="core-install-admin-error"
      >
        <input
          id="core-install-admin"
          ref="adminField"
          v-model="adminTyped"
          class="input"
          type="text"
          name="core-install-admin"
          autocomplete="off"
          autocapitalize="none"
          autocorrect="off"
          spellcheck="false"
          :aria-invalid="invalid"
          :aria-describedby="describedby"
          data-testid="core-install-admin"
          @input="delete choiceErrors.admin"
        />
      </FormField>
    </template>

    <!-- The plan: the facts, where the file comes from, the person's file, and the steps with their commands. -->
    <template v-else-if="stage === 'plan' && plan">
      <dl class="facts" data-testid="core-install-facts">
        <dt>{{ t('cores.install.facts.computer') }}</dt>
        <dd><span class="core-literal">{{ who }}</span><template v-if="systemText"> · {{ systemText }}</template></dd>
        <dt>{{ t('cores.install.facts.now') }}</dt>
        <dd data-testid="core-install-installed"><span class="core-literal">{{ installedText }}</span></dd>
        <dt>{{ t('cores.install.facts.version') }}</dt>
        <dd>partnerit-core {{ plan.version }}</dd>
        <template v-if="plan.install">
          <dt>{{ t('cores.install.facts.install') }}</dt>
          <dd class="install-who" data-testid="core-install-who" :data-install="plan.install">
            <span>{{ installLabel(plan.install) }}</span>
            <button v-if="plan.installs.length > 1" type="button" class="btn btn-quiet btn-sm" :aria-label="t('cores.install.plan.changeWho')" data-testid="core-install-change" :disabled="Boolean(busy)" @click="changeInstall">
              {{ t('cores.install.plan.change') }}
            </button>
          </dd>
        </template>
        <dt>{{ t('cores.install.plan.source') }}</dt>
        <dd class="install-who" data-testid="core-install-route" :data-route="plan.route">
          <span>{{ routeLabel(plan.route) }}</span>
          <!-- The route that fits is chosen; the others open under the facts. -->
          <button
            v-if="plan.routes.length > 1"
            type="button"
            class="btn btn-quiet btn-sm"
            :aria-label="t('cores.install.plan.changeSource')"
            :aria-expanded="choosingRoute"
            aria-controls="core-install-routes"
            data-testid="core-install-route-change"
            :disabled="Boolean(busy)"
            @click="choosingRoute = !choosingRoute"
          >
            {{ choosingRoute ? t('cores.install.plan.changeDone') : t('cores.install.plan.change') }}
          </button>
          <span v-if="!choosingRoute" class="install-route-hint">{{ routeHint(plan.route) }}</span>
        </dd>
      </dl>
      <p v-if="rootNote" class="field-hint" data-testid="core-install-root-note">{{ rootNote }}</p>

      <fieldset v-if="plan.routes.length > 1 && choosingRoute" id="core-install-routes" class="setting-set install-routes">
        <legend>{{ t('cores.install.plan.routes') }}</legend>
        <div class="setting-choice" v-for="r in plan.routes" :key="r">
          <label class="choice">
            <input
              type="radio"
              name="core-install-route"
              :value="r"
              :checked="plan.route === r"
              :disabled="Boolean(busy)"
              :aria-describedby="`core-install-route-${r}-hint`"
              :data-testid="`core-install-route-${r}`"
              @change="chooseRoute(r)"
            />
            <span>{{ r === plan.routes[0] ? `${routeLabel(r)} ${t('cores.install.plan.recommended')}` : routeLabel(r) }}</span>
          </label>
          <p :id="`core-install-route-${r}-hint`" class="field-hint">{{ routeHint(r) }}</p>
        </div>
      </fieldset>

      <!-- The person's own file: the system's file dialog suggests the exact name; a file no checksum file confirms needs
           the person's explicit acceptance. -->
      <div v-if="plan.route === 'window_file' && plan.file" class="install-file" data-testid="core-install-file" :data-chosen="chosen ? (chosen.verified ? 'verified' : 'unverified') : 'none'">
        <p class="setting-legend">{{ t('cores.install.file.legend') }}</p>
        <p class="field-hint">{{ t('cores.install.file.hint', { name: plan.file.name }) }}</p>
        <p class="install-file-name"><code class="core-literal">{{ plan.file.name }}</code></p>
        <div class="install-file-actions">
          <button ref="pickButton" type="button" class="btn" data-testid="core-install-pick" :disabled="Boolean(busy)" @click="pickFile">
            <Icon name="file" />{{ chosen ? t('cores.install.file.pickAgain') : t('cores.install.file.pick') }}
          </button>
          <button v-if="chosen && !chosen.verified" type="button" class="btn" data-testid="core-install-pick-sums" :disabled="Boolean(busy)" @click="pickSums">
            <Icon name="fingerprint" />{{ t('cores.install.file.pickSums', { name: plan.file.sums_name }) }}
          </button>
        </div>
        <template v-if="chosen">
          <dl class="facts" data-testid="core-install-chosen">
            <dt>{{ t('cores.install.file.size') }}</dt>
            <dd>{{ t('cores.install.file.mib', { n: (chosen.size / 1048576).toFixed(1) }) }}</dd>
            <dt>SHA-256</dt>
            <dd><code class="fingerprint-inline" data-testid="core-install-sha">{{ chosen.sha256 }}</code></dd>
          </dl>
          <p v-if="chosen.verified" class="message" data-tone="info" data-testid="core-install-verified"><Icon name="shieldCheck" /><span>{{ t('cores.install.file.verified', { sums: plan.file.sums_name }) }}</span></p>
          <template v-else>
            <p class="message" data-tone="warning" data-testid="core-install-unverified"><Icon name="alert" /><span><PlainText :text="t('cores.install.file.unverified', { sums: plan.file.sums_name })" /></span></p>
            <div class="setting-choice">
              <label class="choice">
                <input
                  ref="acceptBox"
                  v-model="acceptUnverified"
                  type="checkbox"
                  :aria-invalid="choiceErrors.accept ? true : undefined"
                  :aria-describedby="choiceErrors.accept ? 'core-install-accept-error' : undefined"
                  data-testid="core-install-accept"
                  @change="delete choiceErrors.accept"
                />
                <span>{{ t('cores.install.file.accept') }}</span>
              </label>
            </div>
            <p v-if="choiceErrors.accept" id="core-install-accept-error" class="field-error" data-testid="core-install-accept-error"><Icon name="alert" /><span>{{ choiceErrors.accept }}</span></p>
          </template>
        </template>
      </div>
    </template>

    <!-- Nothing can run: the release file for an installation by hand. -->
    <template v-else-if="stage === 'instructions' && plan">
      <div v-if="plan.instructions?.file ?? plan.file" class="install-manual" data-testid="core-install-manual">
        <p>{{ t('cores.install.instructions.byHand') }}</p>
        <dl class="facts">
          <dt>{{ t('cores.install.instructions.file') }}</dt>
          <dd><code class="core-literal">{{ (plan.instructions?.file ?? plan.file)!.url }}</code></dd>
          <dt>{{ t('cores.install.instructions.sums') }}</dt>
          <dd><code class="core-literal">{{ (plan.instructions?.file ?? plan.file)!.sums_url }}</code></dd>
        </dl>
      </div>
    </template>

    <!-- The run: its progress, the password sudo or su asks for, the steps' states. -->
    <template v-if="stage === 'running' || stage === 'outcome'">
      <div v-if="stage === 'running'" ref="progressLine" class="install-progress" :data-docked="Boolean(uacShown && installRun.uac && plan)" tabindex="-1" data-testid="core-install-progress">
        <progress :value="finished" :max="Math.max(1, steps.length)" aria-labelledby="core-install-progress-text"></progress>
        <span id="core-install-progress-text">{{ t('cores.install.run.progress', { done: finished, total: steps.length }) }}</span>
        <!-- Cancel stays with the progress it stops, above the steps and the output, so it is in view while they grow. -->
        <button type="button" class="btn" data-testid="core-install-cancel" @click="cancelRun">{{ t('cores.install.run.cancel') }}</button>
      </div>
      <div class="visually-hidden" aria-live="polite" data-testid="core-install-said">{{ said }}</div>
      <section v-if="stage === 'running' && sudoQuestion" class="install-sudo" data-testid="core-install-sudo" :data-kind="installRun.sudo?.kind" :aria-labelledby="'core-install-sudo-title'">
        <PasswordQuestion
          ref="sudoBody"
          :key="sudoQuestion.id"
          :question="sudoQuestion"
          :answer="answerSudo"
          :facts="sudoFacts"
          :field-label="sudoLabel"
          :until="installRun.sudo ? deadlineOf('sudo', installRun.sudo.plan, installRun.sudo.id) : null"
          id-base="core-install-sudo"
        />
      </section>
      <p v-if="uacNote" class="message" data-tone="info" data-testid="core-install-uac-note" :data-state="installRun.uac?.state"><Icon name="info" /><span>{{ uacNote }}</span></p>
      <CoreInstallSession
        v-if="uacShown && installRun.uac && plan"
        :key="`${installRun.uac.step}-${installRun.uac.since}`"
        :plan="plan.id"
        :uac="installRun.uac"
        :session="installRun.session"
        :heading-tag="headingTag === 'h1' ? 'h2' : 'h3'"
        @leave="leaveSession"
        @say="(text) => (said = text)"
      />
      <template v-if="stage === 'outcome' && failure">
        <p class="message" data-tone="danger" data-testid="core-install-failure" :data-code="outcomeCode">
          <Icon name="alert" /><span><PlainText :text="failure.text" /></span>
        </p>
        <p v-if="failure.detail" class="install-detail"><span class="quoted-label">{{ t('cores.install.outcome.said') }}</span> <code class="core-literal">{{ failure.detail }}</code></p>
        <p v-if="failure.next" class="field-hint" data-testid="core-install-next"><PlainText :text="failure.next" /></p>
        <details v-if="failure.technical" class="tools-failed-details" data-testid="core-install-technical">
          <summary>{{ t('cores.install.outcome.details') }}</summary>
          <code class="tools-failed-detail"><DetailText :text="failure.technical" /></code>
        </details>
      </template>
    </template>

    <!-- The steps, in the plan with their commands, during and after the run with their states. -->
    <ol v-if="(stage === 'plan' || stage === 'running' || stage === 'outcome') && steps.length" class="install-steps" role="list" data-testid="core-install-steps">
      <li v-for="(s, i) in steps" :key="s.id" class="install-step" :data-state="stage === 'plan' ? undefined : stepState(s)" :data-kind="s.kind" data-testid="core-install-step">
        <span class="install-step-mark" aria-hidden="true">
          <progress v-if="stage !== 'plan' && stepState(s) === 'running'" class="spinner"></progress>
          <Icon v-else-if="stage !== 'plan'" :name="STEP_ICON[stepState(s)]" />
          <span v-else class="install-step-n">{{ i + 1 }}</span>
        </span>
        <div class="install-step-body">
          <p class="install-step-title">
            <span>{{ stepTitle(s) }}</span>
            <span v-if="stage !== 'plan'" class="visually-hidden">: {{ t(`cores.install.state.${stepState(s)}`) }}</span>
          </p>
          <p class="install-step-place">
            {{ placeLabel(s) }}<template v-if="stage !== 'plan' && stepState(s) === 'failed' && stepRc(s) !== null"> · {{ t('cores.install.run.rc', { rc: stepRc(s) }) }}</template
            ><template v-if="stage !== 'plan' && (stepState(s) === 'skipped' || stepState(s) === 'stopped')"> · {{ t(`cores.install.state.${stepState(s)}`) }}</template>
          </p>
          <details v-if="stage === 'plan'" class="install-commands">
            <summary>{{ t('cores.install.plan.commands', { n: s.commands.length }) }}</summary>
            <p v-if="s.condition" class="field-hint">{{ t('cores.install.plan.condition') }} <code class="core-literal">{{ s.condition }}</code></p>
            <pre class="install-code"><code>{{ s.commands.join('\n') }}</code></pre>
          </details>
        </div>
      </li>
    </ol>

    <!-- The output as it comes. It is not a live region: the steps' starts are said instead. -->
    <details v-if="stage === 'running' || stage === 'outcome'" class="install-output" :open="stage === 'running' || outcome?.state !== 'installed' || undefined" data-testid="core-install-output">
      <summary>{{ t('cores.install.run.output') }}</summary>
      <p v-if="installRun.dropped" class="field-hint">{{ t('cores.install.run.dropped', { n: installRun.dropped }) }}</p>
      <!-- A scrolling box the keyboard can reach and scroll with the arrow keys. -->
      <pre ref="outputEl" class="install-code install-log" tabindex="0" role="region" :aria-label="t('cores.install.run.output')" data-testid="core-install-log">{{ outputText || t('cores.install.run.noOutput') }}</pre>
    </details>

    <p v-if="problem" ref="problemEl" class="message" data-tone="danger" role="alert" tabindex="-1" data-testid="core-install-problem">
      <Icon name="alert" /><span><PlainText :text="problem" /></span>
    </p>
    <details v-if="problem && problemDetail" class="tools-failed-details" data-testid="core-install-problem-detail">
      <summary>{{ t('cores.install.outcome.details') }}</summary>
      <code class="tools-failed-detail"><DetailText :text="problemDetail" /></code>
    </details>
    <div v-if="busy && busy !== 'run'" ref="busyEl" class="core-register-busy" tabindex="-1" data-testid="core-install-busy" :data-busy="busy">
      <LoadingState :label="busyText" />
      <span role="status">{{ busyText }}</span>
      <WaitTime v-if="checking" data-testid="core-install-seconds" />
    </div>

    <div v-if="stage !== 'running'" class="actions core-register-actions">
      <button v-if="hasBack" type="button" class="btn" :disabled="Boolean(busy) && !checking" data-testid="core-install-back" @click="back">
        <Icon name="arrowLeft" />{{ t('cores.install.back') }}
      </button>
      <button v-if="inDialog || checking" type="button" class="btn" :disabled="Boolean(busy) && !checking" data-testid="core-install-close" @click="close">
        {{ stage === 'outcome' ? t('cores.install.close') : t('cores.register.cancel') }}
      </button>
      <button v-if="stage === 'outcome' && outcome?.state === 'installed'" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-install-form" @click="leave">
        {{ t('cores.install.outcome.installed.form') }}
      </button>
      <button v-if="stage === 'probe' && reason === 'checked'" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-install-check-again" @click="transport === 'rdp' ? checkRdp() : check(true)">
        {{ t('cores.install.instructions.again') }}
      </button>
      <button v-if="canSkip" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-install-skip" @click="addUnchecked">
        {{ t('cores.install.skip') }}
      </button>
      <button v-if="stage === 'instructions'" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-install-recheck" @click="check(false)">
        {{ t('cores.install.instructions.again') }}
      </button>
      <button v-if="stage === 'outcome' && uacUnanswered && userOffered" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-install-for-account" @click="installForAccount">
        {{ t('cores.install.outcome.forAccount') }}
      </button>
      <button v-if="stage === 'outcome' && outcome?.state === 'failed'" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-install-show-plan" @click="toStage('plan')">
        {{ t('cores.install.outcome.showPlan') }}
      </button>
      <ApproveButton v-if="primaryLabel" own :when="stage === 'plan' && short" type="submit" class="btn btn-primary" :disabled="Boolean(busy)" data-testid="core-install-primary">
        {{ primaryLabel }}
      </ApproveButton>
    </div>
  </form>
</template>
