// The window's and the cores' versions against the newest release, and updating them (job-q59c; owner's request and
// decisions, 2026-12-21). The window asks GitHub only when the person presses the button (src-tauri/src/updates.rs); the status bar shows
// the window's version and the selected core's, and a click offers the update that fits the installation:
//   - the window: the Windows installer (UAC when its folder is not the account's), the Linux package manager under
//     polkit (its own password window), the AppImage replaced, or, on Arch Linux and without polkit, a terminal tab on
//     the local core with the command typed and not run. Before it starts, the page lists the linked cores whose link
//     protocol would not be compatible with the new window's (a window links any core of a compatible protocol, whatever
//     its version; job-q38c) and asks;
//   - a core on another computer: the window never runs a privileged command there. Its update command (for that
//     core's installation) is typed into a new terminal tab on that core when it is linked, and shown for copying when
//     it is not; a core installed by the core wizard (or on Windows) is updated by the wizard.
//
// The decisions are here, with what they act on passed in, so that scripts/check-updates.mjs can run them in Node;
// update-actions.ts binds them to the window's commands and the workspace. It imports nothing at run time.

/** Where a version stands against the newest release. */
export type Freshness = 'current' | 'outdated' | 'newer' | 'unknown'

/** How an update is done. */
export type UpdateMethod =
  /** The window downloads, checks and runs the Windows installer. */
  | 'installer'
  /** The system's package manager under polkit, from the project's repository. */
  | 'package'
  /** The release's package files, downloaded and checked by the window, installed under polkit. */
  | 'package_file'
  /** The window replaces its AppImage. */
  | 'app_image'
  /** The person runs a command in a terminal tab (Arch Linux, no polkit, a core on another computer). */
  | 'terminal'
  /** Updated by the window's own update (the local core of a package or installer window). */
  | 'with_window'
  /** The core wizard installs the window's version on that computer. */
  | 'wizard'
  /** Nothing the window can do: the release page. */
  | 'manual'

/** What asks the person for rights during the update: polkit's password window, Windows' UAC prompt, sudo in the tab. */
export type Elevation = 'polkit' | 'uac' | 'sudo'

export type InstallKind =
  | 'windows_installer_user'
  | 'windows_installer_machine'
  | 'windows_folder'
  | 'deb'
  | 'rpm'
  | 'arch'
  | 'app_image'
  | 'snap'
  | 'user_local'
  | 'manual'

/** How a program is installed (crates/install). */
export interface InstallInfo {
  kind: InstallKind
  os: 'linux' | 'windows' | 'macos' | (string & {})
  arch: 'x86_64' | 'aarch64' | (string & {})
  path: string
  package?: string
  repository: boolean
  /** An rpm package that a store built (COPR, openSUSE Build Service); absent means no. */
  store?: boolean
  writable: boolean
  distro?: string
}

/** Why the window's update cannot start although there is one. */
export type UpdateBlocked =
  | 'appimage_not_writable'
  | 'no_release_file'
  /** snapd updates the snap from the store by itself. */
  | 'snap'
  | 'manual'

export interface WindowPart {
  version: string
  freshness: Freshness
  install: InstallInfo
  method: UpdateMethod
  elevation?: Elevation
  can_update: boolean
  blocked?: UpdateBlocked
  /** `terminal`: the command typed into the tab. */
  command?: string
}

/** `update_status` and the event `app-update-status`. */
export interface UpdateStatus {
  /** `not_asked`: the window asks nobody until the person presses the button (`update_check`); `checking` while it asks; `failed`: no
   *  release (`problem` says why); `off`: a development build, which cannot ask. */
  check: 'not_asked' | 'checking' | 'done' | 'failed' | 'off'
  /** `failed`: `not_reached` (no connection to GitHub, or no answer in time), `no_release` (an answer without a release:
   *  its limit for requests without a login, a fault on its side). */
  problem?: 'not_reached' | 'no_release'
  /** The newest release that a check has found. A later check that runs or failed does not take it back. */
  latest?: string
  release_page: string
  window: WindowPart
  /** An update of the window or the local core runs. */
  busy: boolean
  /** Another version of the window is installed than the one that runs, by an upgrade the window did not start: a restart
   *  brings `version`. The window never restarts for it by itself; the command `update_window_restart` does it
   *  (`app-update-progress` then says `restarting`). Told by `app-update-status` as well, at any time while the window
   *  runs. After the window's own update, also one by a command typed into a terminal, the window restarts without asking. */
  restart?: { version: string }
}

/** `update_core_status`. */
export interface CorePart {
  core: string
  version?: string
  freshness: Freshness
  /** Whether the core can link with this window: true when linked (any version of a compatible protocol), false when
   *  refused with `version_mismatch`; absent when not known. The name is older than protocol compatibility. */
  matches_window?: boolean
  /** For a core refused with `version_mismatch`: the end to update. `window`: this core is newer than the window
   *  speaks, so the window's update is the fix and the core has none of its own (`can_update` false). */
  update?: 'core' | 'window'
  linked: boolean
  install?: InstallInfo
  method: UpdateMethod
  elevation?: Elevation
  /** The version an update brings the core to. */
  target?: string
  /** `terminal`: the command for the person. */
  command?: string
  /** The core a terminal tab with `command` opens on (this core, while it is linked); absent: copy the command. */
  tab_core?: string
  can_update: boolean
}

/** A linked core that would stop linking with the window after its update (its protocol would not be compatible). */
export interface Mismatch {
  core: string
  transport: 'local' | 'wss' | 'ssh' | 'rdp' | (string & {})
  name?: string
  host?: string
  /** The core's version now. */
  version: string
  /** True: the release names its protocols and this core's is incompatible. False: the release names none and the core
   *  is of another version than the new window, so it may stop linking (say "may"). */
  known: boolean
}

/** `update_window_plan`: what the confirmation shows. */
export interface UpdatePlan {
  from: string
  to: string
  method: UpdateMethod
  elevation?: Elevation
  /** The local core is updated too; its terminals and agents end. */
  local_core_with_window: boolean
  /** The window closes and starts its new version. */
  restarts: boolean
  mismatching: Mismatch[]
}

/** `update_window_start`, `update_core_start`. */
export type Started = { started: 'running' } | { started: 'terminal'; command: string; tab_core?: string }

/** The failures of an update, as `app-update-progress` (`phase: failed`) and the commands' errors name them. */
export type UpdateFailure =
  | 'update_check_unknown'
  | 'update_not_needed'
  | 'update_unavailable'
  | 'update_busy'
  | 'update_no_asset'
  | 'update_download_failed'
  | 'update_checksum_mismatch'
  /** The release has no signature `SHA256SUMS-<system>.asc` for its checksum file. */
  | 'update_signature_missing'
  /** The checksum file's signature does not verify with the project's key built into the window. */
  | 'update_signature_invalid'
  | 'update_cancelled'
  | 'update_not_authorized'
  | 'update_install_failed'
  | 'appimage_not_writable'
  | (string & {})

/** The event `app-update-progress`. */
export interface UpdateProgress {
  target: 'window' | 'local_core'
  phase: 'downloading' | 'installing' | 'restarting' | 'done' | 'failed'
  /** `downloading`: the file, the bytes so far and the size. */
  file?: string
  bytes?: number
  total?: number
  /** `failed`: the code, an English detail (for a log or a "details" fold, not a sentence to show), and the terminal
   *  command the person can run instead when there is one. */
  code?: UpdateFailure
  detail?: string
  command?: string
}

export const STATUS_EVENT = 'app-update-status'
export const PROGRESS_EVENT = 'app-update-progress'

/** What the status bar shows for a version: one state, no wording (the designer's). */
export type Badge =
  | 'checking'
  | 'current'
  | 'outdated'
  | 'newer'
  | 'unknown'
  | 'mismatch'
  /** A core: the newest release is not known, but the core is older than the window, so the window knows what to offer. */
  | 'behind'

/** The window's state for the status bar. `unknown` before the first check, after a first one that failed and in a development
 *  build (`off`); `check` says which. A failed repeat keeps what is known. While it asks it is `checking`, also when a release
 *  is known: the answer may name another one, so no update starts until it has come. */
export function windowBadge(s: UpdateStatus): Badge {
  return s.check === 'checking' ? 'checking' : s.window.freshness
}

/** Whether version `a` is older than `b` (`major.minor.patch`; a pre-release only against its own release). False when
 *  either cannot be read. */
export function olderThan(a: string | undefined, b: string | undefined): boolean {
  const read = (v: string | undefined) => /^v?(\d+)\.(\d+)\.(\d+)(-)?/.exec(v ?? '')
  const [x, y] = [read(a), read(b)]
  if (!x || !y) return false
  for (const i of [1, 2, 3]) if (x[i] !== y[i]) return Number(x[i]) < Number(y[i])
  return Boolean(x[4]) && !y[4]
}

/** A core's state for the status bar: `mismatch` first (its protocol is not compatible, it does not link), then against
 *  the newest release, or against the window (`windowVersion`) while the release is not known. */
export function coreBadge(c: CorePart | null, check: UpdateStatus['check'], windowVersion?: string): Badge {
  if (!c) return check === 'checking' ? 'checking' : 'unknown'
  if (c.matches_window === false) return 'mismatch'
  if (c.freshness === 'unknown' && olderThan(c.version, windowVersion)) return 'behind'
  if (check === 'checking' && c.freshness === 'unknown') return 'checking'
  return c.freshness
}

/** Whether a click on the item offers something (an update, a tab, a command, the wizard, or the release page). */
export function clickable(badge: Badge): boolean {
  return badge === 'outdated' || badge === 'mismatch'
}

/**
 * What a core's version offers: `update` (its command, the wizard, the package update or the release page), `check` (it needs
 * an update, and the window can carry it out only once it knows the newest release), or nothing. No update of its own
 * for a core that comes with the window's, or that is newer than the window (`update: 'window'`). `latest`: the release known.
 */
export function coreOffer(c: CorePart | null, badge: Badge | null, check: UpdateStatus['check'] | undefined, latest?: string): 'update' | 'check' | null {
  if (!c || (badge !== 'outdated' && badge !== 'mismatch' && badge !== 'behind')) return null
  if ((badge === 'mismatch' && c.update === 'window') || c.method === 'with_window') return null
  // The files of a package come from the newest release only, and the window updates a package of a core that links only
  // against that release (updates.rs, `start_local_core`, `core_part`).
  const needsRelease = c.method === 'package_file' ? check !== 'done' && !(check === 'failed' && latest) : c.method === 'package' && badge === 'behind'
  if (needsRelease) return check === 'off' ? null : 'check'
  return 'update'
}

/** Whether "Check for updates" is offered. Not in a development build, which cannot ask, and not where something else is to
 *  press: an update, its progress, or a restart. It stays while the window asks, and after it, for the next press. */
export function checkOffered(s: UpdateStatus | null): boolean {
  return Boolean(s && s.check !== 'off' && !s.busy && !s.restart && windowBadge(s) !== 'outdated')
}

/** What the last check found, in a sentence; nothing before the first one, while it asks and in a development build. */
export function checkedText(t: (key: string, words: Record<string, string>) => string, s: UpdateStatus): string {
  const words = { version: s.window.version, latest: s.latest ?? '' }
  if (s.check === 'failed') return t(`updates.check.${s.problem === 'not_reached' ? 'failed' : 'refused'}${s.latest ? 'Known' : ''}`, words)
  if (s.check !== 'done') return ''
  const found: Partial<Record<Freshness, string>> = { outdated: 'available', newer: 'newer' }
  return t(`updates.check.${found[s.window.freshness] ?? 'current'}`, words)
}

/** What asking for the newest release acts on. */
export interface AskDeps {
  status(): UpdateStatus | null
  set(s: UpdateStatus): void
  /** `update_check`. */
  check(): Promise<UpdateStatus>
}

/** The press on "Check for updates": asks once, says `checking` at once, and gives the status after it. Null when nothing was asked
 *  (it asks already, or there is nothing to ask for). A command that fails is a check that failed. */
export async function askForUpdates(deps: AskDeps): Promise<UpdateStatus | null> {
  const before = deps.status()
  if (!before || before.check === 'off' || before.check === 'checking' || before.busy) return null
  deps.set({ ...before, check: 'checking' })
  try {
    deps.set(await deps.check())
  } catch {
    deps.set({ ...(deps.status() ?? before), check: 'failed', problem: 'no_release' })
  }
  return deps.status()
}

/** An error as the window gives it. */
export interface Problem {
  code: string
  data?: unknown
}

const asProblem = (e: unknown): Problem =>
  typeof e === 'object' && e !== null && typeof (e as { code?: unknown }).code === 'string' ? (e as Problem) : { code: 'failed', data: String(e) }

/** What the window's update acts on. */
export interface WindowUpdateDeps {
  plan(): Promise<UpdatePlan>
  /** Shows the plan (the version step, how, the local core, the cores that would stop linking) and asks; true: go. */
  confirm(plan: UpdatePlan): Promise<boolean>
  start(): Promise<Started>
  /** Opens a terminal tab on `core` with `command` typed and not run. */
  openPrefilledTab(core: string, command: string): Promise<void>
  /** Shows `command` for the person to copy (no core to open a tab on). */
  showCommand(command: string): void
}

export type WindowUpdateOutcome =
  /** The update runs; `app-update-progress` follows, and the window restarts at the end. */
  | { outcome: 'running' }
  /** A terminal tab has the command typed. Once the person has run it and the package manager has ended, the window
   *  restarts into the new version (`app-update-progress` says `restarting` first). */
  | { outcome: 'tab' }
  /** The command is shown for copying. */
  | { outcome: 'command' }
  /** The person said no at the confirmation. */
  | { outcome: 'declined' }
  | { outcome: 'failed'; code: UpdateFailure; error: Problem }

/** Lists the cores that would stop linking, asks, then starts the window's update. */
export async function startWindowUpdate(deps: WindowUpdateDeps): Promise<WindowUpdateOutcome> {
  let plan: UpdatePlan
  try {
    plan = await deps.plan()
  } catch (e) {
    const error = asProblem(e)
    return { outcome: 'failed', code: error.code, error }
  }
  // Asked every time: the window may close, its local core may stop, and other cores may stop linking.
  if (!(await deps.confirm(plan))) return { outcome: 'declined' }
  let started: Started
  try {
    started = await deps.start()
  } catch (e) {
    const error = asProblem(e)
    return { outcome: 'failed', code: error.code, error }
  }
  return afterStart(started, deps)
}

async function afterStart(started: Started, deps: Pick<WindowUpdateDeps, 'openPrefilledTab' | 'showCommand'>): Promise<WindowUpdateOutcome> {
  if (started.started === 'running') return { outcome: 'running' }
  if (started.tab_core) {
    try {
      await deps.openPrefilledTab(started.tab_core, started.command)
      return { outcome: 'tab' }
    } catch {
      // The tab did not open (the core's link went down meanwhile): the command is still the person's to run.
    }
  }
  deps.showCommand(started.command)
  return { outcome: 'command' }
}

/** What a core's update acts on. */
export interface CoreUpdateDeps {
  /** `update_core_start` for the core: the local core's package update, or its terminal command. */
  start(core: string): Promise<Started>
  openPrefilledTab(core: string, command: string): Promise<void>
  showCommand(command: string): void
  /** Opens the core wizard for the core's computer (it installs the window's version there). */
  openWizard(core: string): void
  /** Opens the release page in the system's browser. */
  openReleasePage(): void
}

export type CoreUpdateOutcome = WindowUpdateOutcome | { outcome: 'wizard' } | { outcome: 'release_page' }

/** What a click on a core's version does, by the method its status names. */
export async function openCoreUpdate(part: CorePart, deps: CoreUpdateDeps): Promise<CoreUpdateOutcome> {
  switch (part.method) {
    case 'terminal':
      if (!part.command) return { outcome: 'release_page' }
      // Typed into a tab on that core while it is linked (the window never runs it); for copying otherwise.
      return afterStart({ started: 'terminal', command: part.command, tab_core: part.tab_core }, deps)
    case 'package':
    case 'package_file':
      try {
        return afterStart(await deps.start(part.core), deps)
      } catch (e) {
        const error = asProblem(e)
        return { outcome: 'failed', code: error.code, error }
      }
    case 'wizard':
      deps.openWizard(part.core)
      return { outcome: 'wizard' }
    default:
      deps.openReleasePage()
      return { outcome: 'release_page' }
  }
}

/** What typing a command into a new terminal waits on. */
export interface PrefillDeps {
  /** Calls `seen` whenever the terminal prints; returns the unsubscribe. */
  onOutput(seen: () => void): () => void
  /** Types `text` into the terminal (no Enter). */
  type(text: string): Promise<void>
  setTimeout(f: () => void, ms: number): unknown
  clearTimeout(t: unknown): void
}

/** The shell is taken as ready once it has printed and then been quiet this long (its prompt). */
export const PREFILL_QUIET_MS = 400
/** Typed after this long even when the shell printed nothing (a silent prompt). */
export const PREFILL_LIMIT_MS = 5000

/**
 * Types `command` into a terminal that has just opened, once its shell is ready: typed earlier, the tty would echo it
 * before the prompt and the shell would show it twice. Never adds Enter: the person reads the command and runs it.
 */
export function prefill(command: string, deps: PrefillDeps): Promise<void> {
  return new Promise((resolve, reject) => {
    let done = false
    let quiet: unknown = null
    const go = () => {
      if (done) return
      done = true
      off()
      if (quiet !== null) deps.clearTimeout(quiet)
      deps.clearTimeout(limit)
      deps.type(command.replace(/[\r\n]+/g, ' ')).then(resolve, reject)
    }
    const off = deps.onOutput(() => {
      if (quiet !== null) deps.clearTimeout(quiet)
      quiet = deps.setTimeout(go, PREFILL_QUIET_MS)
    })
    const limit = deps.setTimeout(go, PREFILL_LIMIT_MS)
  })
}
