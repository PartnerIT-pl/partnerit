// What the interface knows about updates and which update dialog is open (job-q59c). The decisions are in updates.ts,
// the window's commands in update-actions.ts; this file keeps the state the status bar, the menu of cores, the screen of
// a failed link and the dialogs (UpdateDialogs.vue) share, and turns the outcomes into what the person sees:
//   - the window's status, read once at start and replaced when a check answers. The window asks GitHub only when the person
//     presses "Check for updates" (`checkForUpdates`; owner's decision, 2026-12-25, job-3kbw), here or in the places
//     that need the newest version: a core too old for a feature, a failed link, a failed update;
//   - the status of the core in use, read again when it changes, when its link changes and when a check answers;
//   - the progress of a running update, from `app-update-progress`;
//   - one dialog at a time: the run of an update (its confirmation, progress, failure or why it cannot start), a
//     command to copy, or the core wizard's offer;
//   - a restart into a version that is installed already (`status.restart`, job-ks9z): an upgrade from outside the window.
//     It is offered in place of the update, asked first, and never done by itself.
// Just before the window closes for its new version it says so, whatever is open: in the run's dialog, else in a
// notification, or in a dialog when another one covers the notifications (the update by a command in a terminal ends so).
// A failure that comes while its dialog is closed is a notification with a button that opens it again, so the
// keyboard is never taken from the terminal the person types in.
import { nextTick, reactive } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { announce, modalOpen, notify } from './notify'
import { openCoreUpdateTab, onUpdateProgress, onUpdateStatus, updatesApi, updateWindow } from './update-actions'
import { askForUpdates, coreBadge, coreOffer, windowBadge, type Badge, type CorePart, type Elevation, type Mismatch, type UpdateBlocked, type UpdateMethod, type UpdatePlan, type UpdateProgress, type UpdateStatus } from './updates'

/** Whose update a run dialog is about: the window (and with it the local core, when the plan says so), or the local
 *  core alone (a packaged core beside a window whose update does not cover it). */
export type RunTarget = 'window' | 'local_core'

export interface Failure {
  code: string
  /** English, for the "Technical details" fold only. */
  detail?: string
  /** A terminal command the person can run instead. */
  command?: string
}

export type RunStep =
  /** The plan is being read. */
  | 'loading'
  /** The plan is shown and the person decides. */
  | 'confirm'
  /** Update was pressed; the window's answer has not come yet. */
  | 'starting'
  | 'running'
  /** The local core's own update finished (the window's ends by restarting). */
  | 'done'
  | 'failed'
  /** There is an update, but the window cannot carry it out (`blocked`). */
  | 'blocked'
  /** The new version is installed already: the person decides about the restart. */
  | 'restart'
  /** The window restarts: it waits for its local core, then closes. */
  | 'restarting'

export interface RunDialog {
  kind: 'run'
  target: RunTarget
  step: RunStep
  from?: string
  to?: string
  method?: UpdateMethod
  elevation?: Elevation
  localCore?: boolean
  restarts?: boolean
  mismatching?: Mismatch[]
  failure?: Failure
  blocked?: UpdateBlocked
  /** A restart into an installed version, not an update: the failure's words and Try again follow it. */
  restart?: boolean
}

export interface CommandDialog {
  kind: 'command'
  command: string
  /** The core whose computer the command is for; null: this computer. */
  core: string | null
}

export interface WizardDialog {
  kind: 'wizard'
  core: string
  target?: string
}

export type UpdateDialog = RunDialog | CommandDialog | WizardDialog

export const updates = reactive({
  status: null as UpdateStatus | null,
  /** The last status of each core that was asked, by core id. */
  cores: {} as Record<string, CorePart>,
  /** The progress of the update that runs now (null when none runs). */
  progress: null as UpdateProgress | null,
  dialog: null as UpdateDialog | null,
  /** The window restarts now: asked for by the person, or said by the window. */
  restarting: false,
  /** Counts the person's requests to see a dialog (a click on a version, Show in a notification). The dialogs are keyed
   *  by it, so each request mounts the dialog anew and opens it as a modal, even when an earlier one was closed by the
   *  browser while its state stayed set (job-4sh4). */
  shown: 0,
})

let started = false
/** The run dialog of the update that runs, kept while it is hidden, so that it opens again as it was. */
let hidden: RunDialog | null = null
/** The answer to the confirmation the window's update waits on. */
let answer: ((go: boolean) => void) | null = null
/** The window's update between the click and its outcome (the plan read, the confirmation, the answer to Update). A
 *  second click meanwhile shows it again instead of starting another. */
let windowFlow = false
/** The run dialog of that update while the browser closed it before its outcome (job-4sh4). */
let parked: RunDialog | null = null

/** Shows `d` as the answer to a request of the person: a dialog mounted anew. */
function show(d: UpdateDialog): void {
  updates.shown++
  updates.dialog = d
}

/** Reads the status and listens for a check's answer and the progress. Once per page; a failure leaves `unknown`. */
export async function initUpdates(): Promise<void> {
  if (started) return
  started = true
  await onUpdateStatus((s) => {
    const before = restartVersion()
    updates.status = s
    // The status bar shows it quietly; a screen reader hears of it once.
    const now = restartVersion()
    if (now && now !== before) announce(updateTexts.restartReady(now))
  })
  await onUpdateProgress(onProgress)
  try {
    // An event may have come while the command was on its way: it is the newer one.
    const s = await updatesApi.status()
    if (!updates.status) updates.status = s
  } catch {
    // An older window without the command, or none at all: the status bar says nothing about versions.
  }
}

/** The press on "Check for updates": asks GitHub once. The bar says the result quietly; a screen reader hears it. */
export async function checkForUpdates(): Promise<void> {
  const s = await askForUpdates({ status: () => updates.status, set: (n) => (updates.status = n), check: updatesApi.check })
  if (!s) return
  // A repeat that failed beside an update that is known: the bar shows the update again, so the failure is said here.
  if (s.check === 'failed' && windowState() === 'outdated') notify({ key: 'update-check', tone: 'info', icon: 'cloudOff', title: updateTexts.checked(s), timeout: 12000, testid: 'toast-update-check' })
  else announce(updateTexts.checked(s))
}

/** Asks a core's status again (the core in use changed, its link changed, a check answered). */
export async function refreshCore(core: string): Promise<void> {
  try {
    updates.cores[core] = await updatesApi.coreStatus(core)
  } catch {
    delete updates.cores[core]
  }
}

export const windowState = (): Badge | null => (updates.status ? windowBadge(updates.status) : null)
export const coreState = (core: string | null | undefined): Badge | null => (updates.status && core ? coreBadge(updates.cores[core] ?? null, updates.status.check, updates.status.window.version) : null)

/** The version a restart of the window brings, when it is installed already; null otherwise. */
export const restartVersion = (): string | null => updates.status?.restart?.version ?? null

/** Whether an update of the window or the local core runs now, or the window restarts. */
export const running = (): boolean => Boolean(updates.restarting || updates.status?.busy || (updates.progress && !['done', 'failed'].includes(updates.progress.phase)))

/** What the core's version offers: its own update, a check that its update waits for, or nothing (coreOffer in updates.ts). */
export const offerOf = (core: string | null | undefined): 'update' | 'check' | null => coreOffer((core ? updates.cores[core] : undefined) ?? null, coreState(core), updates.status?.check, updates.status?.latest)

// ---- the window's update

/** The click on the window's version: the run dialog (its confirmation), why the update cannot start, or the restart
 *  into a version that is installed already (it comes first: an update after it starts from the installed version). */
export async function openWindowUpdate(): Promise<void> {
  const s = updates.status
  // The version is offered as a button only once the status has come.
  if (!s) return
  // The update is already between its click and its outcome: its dialog again, as it is now.
  if (windowFlow) {
    const now = updates.dialog ?? parked
    parked = null
    return show(now ?? { kind: 'run', target: 'window', step: 'loading', from: s.window.version, to: s.latest })
  }
  // An update runs: the dialog shows its progress again.
  if (running()) {
    show(hidden ?? { kind: 'run', target: updates.progress?.target ?? 'window', step: updates.restarting ? 'restarting' : 'running', to: s.latest })
    return
  }
  if (s.restart) return openRestart()
  const w = s.window
  if (!w.can_update && w.method !== 'terminal' && w.blocked) {
    show({ kind: 'run', target: 'window', step: 'blocked', from: w.version, to: s.latest, method: w.method, blocked: w.blocked })
    return
  }
  updates.shown++
  await runWindowUpdate()
}

/** The question before the restart into the installed version. */
function openRestart(): void {
  const s = updates.status
  if (s?.restart) show({ kind: 'run', target: 'window', step: 'restart', from: s.window.version, to: s.restart.version, restart: true })
}

/** Restart was pressed: the window waits for its local core when that is being replaced, says `restarting` and closes. */
export async function restartWindow(): Promise<void> {
  const d = updates.dialog
  if (d?.kind !== 'run' || d.step !== 'restart') return
  const now: RunDialog = { ...d, step: 'restarting' }
  updates.dialog = now
  updates.restarting = true
  try {
    await updatesApi.restartWindow()
  } catch (e) {
    updates.restarting = false
    hidden = null
    const code = typeof e === 'object' && e !== null && typeof (e as { code?: unknown }).code === 'string' ? (e as { code: string }).code : 'failed'
    updates.dialog = { ...now, step: 'failed', failure: { code } }
    // What is installed may have changed again: the offer follows the window's answer.
    updates.status = await updatesApi.status().catch(() => updates.status)
  }
}

async function runWindowUpdate(): Promise<void> {
  if (windowFlow) return
  windowFlow = true
  parked = null
  updates.dialog = { kind: 'run', target: 'window', step: 'loading', from: updates.status?.window.version, to: updates.status?.latest }
  let outcome: Awaited<ReturnType<typeof updateWindow>>
  try {
    outcome = await updateWindow({ confirm, showCommand: (command) => (updates.dialog = { kind: 'command', command, core: null }) })
  } finally {
    windowFlow = false
  }
  // A dialog the browser closed before the outcome: a failure is shown in it again; a running update stays hidden, as
  // after Hide, and the status bar opens it.
  // (`parked` is read through a cast: TypeScript keeps it narrowed to the null set above, across the await.)
  const away = updates.dialog ? null : (parked as RunDialog | null)
  const d = updates.dialog ?? away
  parked = null
  switch (outcome.outcome) {
    case 'running':
      // The new version was installed from outside while the question stood: only the restart is left.
      if (restartVersion() !== null && restartVersion() === updates.status?.latest) {
        updates.restarting = true
        const now: RunDialog = { kind: 'run', target: 'window', step: 'restarting', to: updates.status?.latest }
        if (away) hidden = now
        else updates.dialog = now
        break
      }
      if (away) hidden = { ...away, step: 'running' }
      else if (d?.kind === 'run') updates.dialog = { ...d, step: 'running' }
      // The progress of a run that has only just started: no step is known yet.
      if (!updates.progress || ['done', 'failed'].includes(updates.progress.phase)) updates.progress = { target: 'window', phase: 'downloading' }
      break
    case 'tab':
      updates.dialog = null
      tabNote(null)
      break
    case 'command':
      break
    case 'declined':
      updates.dialog = null
      break
    case 'failed':
      updates.dialog = failedDialog(d, 'window', outcome.code, outcome.error.data)
      break
  }
}

/** The browser closed a dialog by itself, without a cancel the page could stop (in Chromium, Escape with no click or
 *  key since the dialog opened). The state follows, so that no dialog stays set while none is shown, which made the
 *  next click on the version open nothing (job-4sh4): a confirmation counts as Cancel; while the window's answer is on
 *  its way the dialog is put aside, and its outcome, or the next click, shows it again. */
export function dialogDismissed(): void {
  const d = updates.dialog
  if (d?.kind === 'run' && (d.step === 'loading' || d.step === 'starting')) {
    parked = d
    updates.dialog = null
    return
  }
  closeDialog()
}

/** The run dialog of a failure the window answered at once; `update_unavailable` names why in its data. */
function failedDialog(d: UpdateDialog | null, target: RunTarget, code: string, data: unknown): RunDialog {
  const base: RunDialog = d?.kind === 'run' ? d : { kind: 'run', target, step: 'failed', to: updates.status?.latest }
  const blocked = data && typeof data === 'object' ? (data as { blocked?: unknown }).blocked : undefined
  if (code === 'update_unavailable' && typeof blocked === 'string') return { ...base, step: 'blocked', blocked: blocked as UpdateBlocked }
  return { ...base, step: 'failed', failure: { code, detail: detailOf(data) } }
}

/** The confirmation `updateWindow` waits on: the plan is shown, and Update or Cancel answers. */
function confirm(plan: UpdatePlan): Promise<boolean> {
  parked = null
  updates.dialog = {
    kind: 'run',
    target: 'window',
    step: 'confirm',
    from: plan.from,
    to: plan.to,
    method: plan.method,
    elevation: plan.elevation,
    localCore: plan.local_core_with_window,
    restarts: plan.restarts,
    mismatching: plan.mismatching,
  }
  return new Promise((resolve) => (answer = resolve))
}

/** Update or Cancel in the confirmation. */
export function answerConfirm(go: boolean): void {
  const d = updates.dialog
  if (d?.kind !== 'run' || d.step !== 'confirm') return
  if (d.target === 'local_core') {
    if (go) void runLocalCore(d)
    else updates.dialog = null
    return
  }
  updates.dialog = go ? { ...d, step: 'starting' } : null
  const a = answer
  answer = null
  a?.(go)
}

/** Try again after a failure: the same update from the start, with its confirmation. */
export function retry(): void {
  const d = updates.dialog
  if (d?.kind !== 'run') return
  if (d.restart) {
    // The offer may be gone meanwhile (another version runs, or an update took over).
    updates.dialog = null
    void openWindowUpdate()
  } else if (d.target === 'window') void runWindowUpdate()
  else {
    const part = updates.cores.local
    if (part) openCoreUpdate(part)
  }
}

/** Asks for the newest release from a dialog that needs it; the status bar, or the screen behind, offers what it finds. It
 *  asks once the closed dialog has given the keyboard back (ModalDialog.vue, in the next frame): the check takes the place
 *  of the button that opened the dialog, and the keyboard goes along only when it is there (focus-heir.ts). */
export async function checkFromDialog(): Promise<void> {
  updates.dialog = null
  await nextTick()
  await new Promise((r) => requestAnimationFrame(r))
  await checkForUpdates()
}

/** Closes the dialog. A confirmation that is open counts as Cancel; a running update goes on and the status bar shows it. */
export function closeDialog(): void {
  const d = updates.dialog
  if (d?.kind === 'run' && d.step === 'confirm') return answerConfirm(false)
  // The window's answer to Update is on its way: the dialog stays, so that what comes back is seen.
  if (d?.kind === 'run' && (d.step === 'starting' || d.step === 'loading')) return
  hidden = d?.kind === 'run' && (d.step === 'running' || d.step === 'restarting') ? d : null
  updates.dialog = null
}

// ---- a core's update

/** The click on a core's update (the menu of cores, the screen of a failed link). */
export function openCoreUpdate(part: CorePart): void {
  updates.shown++
  // The local core's own package update ends its terminals and agents: asked first, as the window's update is.
  if (part.method === 'package' || part.method === 'package_file') {
    updates.dialog = {
      kind: 'run',
      target: 'local_core',
      step: 'confirm',
      from: part.version,
      to: part.target ?? updates.status?.latest,
      method: part.method,
      elevation: part.elevation,
      localCore: true,
      restarts: false,
      mismatching: [],
    }
    return
  }
  void runCore(part)
}

async function runLocalCore(d: RunDialog): Promise<void> {
  const part = updates.cores.local
  if (!part) {
    updates.dialog = null
    return
  }
  updates.dialog = { ...d, step: 'starting' }
  await runCore(part)
}

async function runCore(part: CorePart): Promise<void> {
  const outcome = await openCoreUpdateTab(
    part,
    {
      showCommand: (command) => (updates.dialog = { kind: 'command', command, core: part.core }),
      openWizard: (core) => (updates.dialog = { kind: 'wizard', core, target: part.target }),
    },
    updates.status?.release_page ?? '',
  )
  const d = updates.dialog
  switch (outcome.outcome) {
    case 'running':
      if (d?.kind === 'run') updates.dialog = { ...d, step: 'running' }
      if (!updates.progress || ['done', 'failed'].includes(updates.progress.phase)) updates.progress = { target: 'local_core', phase: 'downloading' }
      break
    case 'tab':
      if (d?.kind === 'run') updates.dialog = null
      tabNote(part.core)
      break
    case 'failed':
      updates.dialog = failedDialog(d?.kind === 'run' ? d : { kind: 'run', target: 'local_core', step: 'failed', from: part.version, to: part.target }, 'local_core', outcome.code, outcome.error.data)
      break
    case 'release_page':
      if (d?.kind === 'run') updates.dialog = null
      break
    default:
      break
  }
}

// ---- what comes from the window

/** Texts of the notifications, set by the component that mounts the dialogs (it has the translations). */
export const updateTexts = {
  tabTitle: (_core: string | null) => '',
  /** The note's text; `core` null: the window's own update, after which the window restarts. */
  tabText: (_core: string | null) => '',
  failedTitle: (_target: RunTarget) => '',
  doneTitle: '',
  restartReady: (_version: string) => '',
  /** What a check found. */
  checked: (_status: UpdateStatus) => '',
  restartingTitle: '',
  restartingText: '',
  show: '',
}

function tabNote(core: string | null): void {
  notify({ key: 'update-tab', tone: 'info', icon: 'terminal', title: updateTexts.tabTitle(core), text: updateTexts.tabText(core), timeout: 12000, testid: 'toast-update-tab' })
}

function onProgress(p: UpdateProgress): void {
  updates.progress = p
  const was = hidden
  if (p.phase === 'done' || p.phase === 'failed') hidden = null
  const d = updates.dialog
  const open = d?.kind === 'run' && d.target === p.target && ['starting', 'running', 'restarting'].includes(d.step)
  if (p.phase === 'failed') {
    const failure: Failure = { code: p.code ?? 'update_install_failed', detail: p.detail, command: p.command }
    if (open) updates.dialog = { ...(d as RunDialog), step: 'failed', failure }
    else {
      const shown: RunDialog = { ...(was ?? { kind: 'run', target: p.target, to: updates.status?.latest }), step: 'failed', failure }
      notify(
        { key: 'update-failed', tone: 'danger', icon: 'alert', title: updateTexts.failedTitle(p.target), action: { label: updateTexts.show, run: () => show(shown), testid: 'toast-update-failed-show' }, testid: 'toast-update-failed' },
        'assertive',
      )
    }
    if (updates.status) updates.status = { ...updates.status, busy: false }
    return
  }
  if (p.phase === 'done') {
    if (open) updates.dialog = { ...(d as RunDialog), step: 'done' }
    else notify({ key: 'update-done', tone: 'info', icon: 'check', title: updateTexts.doneTitle, timeout: 8000, testid: 'toast-update-done' })
    if (updates.status) updates.status = { ...updates.status, busy: false }
    void refreshCore('local')
    return
  }
  if (updates.status && !updates.status.busy) updates.status = { ...updates.status, busy: true }
  if (p.phase === 'restarting' && p.target === 'window') {
    updates.restarting = true
    if (!open) sayRestarting(was)
  }
}

/** The window closes now, and no dialog of the update is open to say so (a command in a terminal installed it, or the
 *  dialog was hidden). A notification is not seen behind a dialog, so a dialog says it there. */
function sayRestarting(was: RunDialog | null): void {
  const d: RunDialog = { ...(was ?? { kind: 'run', target: 'window' }), step: 'restarting' }
  if (modalOpen()) return show(d)
  hidden = d
  notify({ key: 'update-restarting', tone: 'info', icon: 'refresh', title: updateTexts.restartingTitle, text: updateTexts.restartingText, testid: 'toast-update-restarting' }, 'assertive')
}

/** The release page in the system's browser. */
export function openReleasePage(): void {
  const url = updates.status?.release_page
  if (url) void invoke('open_in_system_browser', { url }).catch(() => {})
}

/** The English detail of an error's data, for the details fold. */
function detailOf(data: unknown): string | undefined {
  if (typeof data === 'string') return data
  if (data && typeof data === 'object' && typeof (data as { detail?: unknown }).detail === 'string') return (data as { detail: string }).detail
  return undefined
}
