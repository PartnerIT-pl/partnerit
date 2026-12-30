// Typed wrappers of the Rust commands (src-tauri/src/terminals.rs). Errors from Rust are `{ code, data }`; the page
// translates the code (see `errorText`).
//
// Several cores (src-tauri/src/links.rs): every event of a core arrives as `{ core, payload }`, `core` being the core's
// id on the window's list of cores (`listenCore`). A command about an object of a core (a terminal, a desktop view, a
// question, a held command) names that core in `coreId`; a command that names none goes to the active core, the one
// whose workspace the page shows (`shownCore`).
import type { HeldMenu } from './held-menu'
import type { EntraPage } from './entra-page'
import { Channel, invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { ShownEntry } from './access-confirm'

/** An event of one core: its id on the list of cores and the core's own payload. */
export interface CoreEvent<T> {
  core: string
  payload: T
}

/** Subscribes to an event of every linked core. */
export function listenCore<T>(event: string, handler: (payload: T, core: string) => void): Promise<UnlistenFn> {
  return listen<CoreEvent<T>>(event, (e) => handler(e.payload.payload, e.payload.core))
}

let shown: string | null = null

/** The active core: the one whose workspace the page shows (state.ts keeps it from the application's state). */
export const shownCore = (): string | null => shown

export function setShownCore(core: string | null): void {
  shown = core
}

/** Subscribes to an event of the active core only: the lists the page shows one core at a time. */
export function listenShown<T>(event: string, handler: (payload: T) => void): Promise<UnlistenFn> {
  return listenCore<T>(event, (payload, core) => {
    if (core === shown) handler(payload)
  })
}

/** The `coreId` argument of a command about an object of `core`; none for the active core. */
const on = (core?: string | null): { coreId?: string } => (core ? { coreId: core } : {})

export interface ApiError {
  code: string
  data?: Record<string, unknown> | null
}

export type Screen = 'starting' | 'mode_choice' | 'core_setup' | 'login' | 'workspace'

/** How the application works: without a server and a login, or with the organisation's server. */
export type WorkMode = 'standalone' | 'server'

/** The work mode in force (src-tauri/src/auth.rs). */
export interface WorkModeState {
  /** Null while nothing is chosen: the screen is then `mode_choice`. */
  value: WorkMode | null
  /** `core`: the core the window links runs in another mode and pins it (`work_mode_locked`). */
  source: 'environment' | 'file' | 'core' | 'none'
  /** False when the environment variable PARTNERIT_WORK_MODE pins the mode. */
  editable: boolean
  /** PARTNERIT_WORK_MODE held something that is not a mode and was ignored: `errors.<code>`. */
  error: string | null
}

/** Everything the page needs to choose and fill a screen (src-tauri/src/auth.rs). Texts come from codes. */
export interface AppState {
  screen: Screen
  dev_no_login: boolean
  work_mode: WorkModeState
  /** `id`: the first characters of the user id, as records show it. `user_id`: the whole id, for comparing. */
  account: { id: string; user_id: string; name?: string | null; roles: string[] } | null
  /** Why the user is on the login screen: `login.notice.<code>`. */
  notice: string | null
  /** A failed renewal: `login.status.<code>`. */
  status: string | null
  /** New work is refused until the ticket is renewed; open terminals go on. */
  work_paused: boolean
  login_waiting: boolean
  /** The short code (`XXXX-XXXX`) of the login that waits, the same as on the server's login page; null when none waits. */
  login_code?: string | null
  /** The last login ended in this error: `login.error.<code>`. */
  login_error: string | null
  server: { url: string | null; source: 'environment' | 'file' | 'none'; error: string | null; editable: boolean }
  /** False when the system key store is not used: the user logs in at every start. */
  persistent_store: boolean
  /** The link to the active core (src-tauri/src/core_link.rs, `LinkState`). */
  core: CoreLinkState
  /** The id of the active core on the list of cores (`cores_list`); null while there is none. */
  active_core: string | null
}

/**
 * The single sign-on of a core by delegation from another core of the list (src-tauri/src/app_state.rs `Delegation`,
 * the `delegation` of its row of `cores_list`): `signing_in` through the core
 * `through` (null before the first core is asked), `signed_in` through it, or `failed` with the code of why
 * (`sso_no_signed_in_core`, or the refusal of the last core tried).
 */
export interface Delegation {
  state: 'signing_in' | 'signed_in' | 'failed'
  through: string | null
  code: string | null
}

/**
 * Where the link to the active core stands. `failed` carries a code (`cores.link.<code>`) and an English detail that may
 * name hosts or versions; `core_link_lost` is a link that was up and ended, `core_link_stopped` a link the core
 * ended because it stopped (no reconnect).
 */
export type CoreLinkState =
  | { state: 'none' }
  | {
      state: 'connecting'
      /** What the window waits for before it can link: `key_store`, the system key store, which may ask to be unlocked. */
      waiting_for?: 'key_store'
    }
  | {
      state: 'linked'
      instance: string
      host: string
      account: string
      outlives_logout: boolean
      paired: boolean
      key_changes: number
      /** Whether this link resumed the window session of the link before it (the events went on where they stopped). */
      resumed?: boolean
      /**
       * X11 forwarding of an SSH link whose core forwards it: `forwarded` (the person's terminals on the jumphost have a
       * display) or `no_display` (forwarding was asked for and no display arrived; the notice `core-x11-notice`
       * says why, `cores.x11.noDisplayUntrusted` and `cores.x11.noDisplayTrusted`). Absent when the core forwards no X11.
       */
      x11?: 'forwarded' | 'no_display'
      /** The core's version of PartnerIT; it may differ from the window's when their link protocols are compatible. */
      version?: string
      /** The core's current link protocol and the oldest it accepts. */
      protocol?: number
      min_protocol?: number
      /**
       * What the core can do: the names of the commands, requests and streams it serves. A feature whose command is
       * missing here needs a newer core (`coreSupports` in cores.ts).
       */
      capabilities?: string[]
      /** The core is another build of the window's own version (a test build): a command can be missing all the same. */
      other_build?: boolean
    }
  | {
      state: 'failed'
      code: string
      detail: string
      /** The link broke and the window links the core again by itself; the workspace stays meanwhile. */
      reconnect?: Reconnect
      /** For `core_link_taken_over`: the other window that took the core over (`?` when the core did not say). */
      taken_over?: TakenOver
      /** For `version_mismatch`: the end whose link protocol is too old, the one the person updates. */
      update?: 'core' | 'window'
    }

/** The window that took a core over (core_link.rs `TakenOver`): its name and how it is linked (`ssh`, `tls`, ...). */
export interface TakenOver {
  window: string
  transport: string
}

/** A broken link linked again (core_link.rs `Reconnect`): the number of this try, from 1, and the pause before it. */
export interface Reconnect {
  attempt: number
  retry_in_s: number
}

/**
 * What the link carries (the core's event `link_quality`, every 2 s while the link lasts; crates/link `LinkQuality`):
 * the last round trip (null before the first), and the updates and kbit a second of all desktop views together.
 */
export interface LinkQuality {
  rtt_ms: number | null
  frames_per_second: number
  kbit_per_second: number
  /** The lowest level any desktop view is at (0 the best of 5; null when no view has levels). */
  picture_level: number | null
  /** Some desktop view's picture is at a coarse level (3 or 4 of 5). */
  coarse: boolean
}

/**
 * The steps the core refused while no window was attached (the page event `core-refused-steps`, the core's command
 * `core_refused_steps`): `kind` is open (`approval`, `ssh_password`, `host_key`, `rdp_certificate`, `web_<kind>`, …);
 * `summary` is public English text without secrets.
 */
export interface RefusedStep {
  /** The core that refused it (set by the page, link.ts). */
  core?: string
  kind: string
  session: string | null
  conversation: string | null
  at_ms: number
  summary: string
  /** `relay_refused`: the relay rule's reason (`not_public`, `not_resolved`, `refused_by_user`, ...), when the core says it. */
  reason?: string
}

/**
 * One core on the window's list (src-tauri/src/cores.rs). The local core has the id `local` and no name. An RDP core
 * (`rdp:{account}@{host}:{port}`) has `host`, `port` and `account`, as a WSS core has.
 */
export interface CoreRow {
  id: string
  transport: 'local' | 'wss' | 'ssh' | 'rdp'
  name: string | null
  active: boolean
  host?: string
  port?: number
  account?: string
  /** A WSS core only: its TLS terminates at a proxy in front of it. The form for pairing it again shows this value. */
  behind_proxy?: boolean
  destination?: string
  options?: string[]
  forward_x11?: boolean
  /** With `forward_x11`: trusted forwarding (`ssh -Y`; warn with `cores.x11.trustedWarning`) instead of the untrusted default. */
  x11_trusted?: boolean
  forward_agent?: boolean
  /** The core as it named itself when the window paired. */
  core?: { instance: string; host: string | null; account: string | null }
  /** The local core: whether its program is installed and whether it runs. */
  local?: { installed: boolean; running: boolean }
  /** The window links the core at its start, not only when it is made active (the local core always). */
  connect_at_start: boolean
  /**
   * The opt-in local-browser mode of the core (`core_set_web_local`): its web sessions run their browser on this computer,
   * every connection going through the core, unless an agent asks for `placement: "core"`. False by default; the local
   * core's browser runs on this computer anyway.
   */
  web_local: boolean
  /** The state of the window's link to this core; absent while the window holds no link to it. */
  link?: CoreLinkState
  /**
   * The core's login in the server mode, as the window knows it. `through`: the id of the core on this list whose login
   * signed this one in (single sign-on); null after an interactive login.
   */
  login?: CoreLogin
  /**
   * The window's single sign-on of this core by delegation from another core of the list (server mode); absent while
   * the window has not tried it on this core. The one place it is read from, for the active core as for any other.
   */
  delegation?: Delegation
  /** The last logout did not reach this core, which still has its login by the last thing the window knows of it. */
  logout_left?: boolean
}

/**
 * The login of one core: `signed_in` (with the account's name and, after a delegation, the core it came through),
 * `signed_out` (no login yet), `needs_login` (its login ended and no other core could sign it in again).
 */
export interface CoreLogin {
  state: 'signed_in' | 'signed_out' | 'needs_login'
  name?: string | null
  through?: string | null
  /** Set while a copy of this core's login on a revoked window may still be valid, and why (partnerit-core/src/login.rs
   *  `Status::revoked_copy`): `needs_login`, or the code of the last attempt to end it (`network`, …), which is made again. */
  revoked_copy?: string | null
}

/** The list of cores (`cores_list`, the event `cores-changed`). */
export interface CoresView {
  cores: CoreRow[]
  active: string | null
  /** No core at all: the page shows the registration. */
  setup_needed: boolean
}

export interface WssCoreRequest {
  name?: string
  host: string
  port?: number
  account: string
  behindProxy?: boolean
  activate?: boolean
  connectAtStart?: boolean
}

export interface SshCoreRequest {
  name?: string
  destination: string
  /** `ssh_config` options, each `Key=Value`. */
  options?: string[]
  forwardX11?: boolean
  /** With `forwardX11`: trusted forwarding (`ssh -Y`) instead of the untrusted default; ignored without it. */
  x11Trusted?: boolean
  forwardAgent?: boolean
  activate?: boolean
  connectAtStart?: boolean
}

/** A core on a Windows computer, linked over a channel of an RDP connection to the account's session (`core_register_rdp`). */
export interface RdpCoreRequest {
  name?: string
  host: string
  /** Default 3389. */
  port?: number
  /** The Windows account, `user` or `DOMAIN\user`. */
  account: string
  activate?: boolean
  connectAtStart?: boolean
}

/** What `core_set_forwarding` answers: the new settings apply at the core's next link, not to the link that is up. */
export interface SetForwardingResult {
  applies: 'next_link'
  /** The window holds a link to the core now: it keeps the old settings until the core is linked again (`retryLink`). */
  linked: boolean
  view: CoresView
}

/** The notice `core-x11-notice` (payload of the core event): forwarding was asked for and no display arrived. */
export interface CoreX11Notice {
  kind: 'no_display'
  /** `untrusted` needs the SECURITY extension in the person's X server; `trusted` does not. */
  trust: 'untrusted' | 'trusted'
}

/** What "end all and stop" ended, by kind, before the core stopped (`core_end_all_and_stop`). */
export interface EndAllAndStopResult {
  ended: { agents: number; ssh: number; rdp: number; vnc: number; web: number; console?: number; display: number; programs?: number; holds: number }
  stopping: true
}

/** The window's list of cores (src-tauri/src/cores.rs). */
export const coresApi = {
  list: () => invoke<CoresView>('cores_list'),
  detect: () => invoke<CoresView>('cores_detect'),
  /** Pairs with the typed one-time code; errors: the handshake's codes (`wrong_pairing_code`, `untrusted_certificate`, …). */
  registerWss: (core: WssCoreRequest, code: string) => invoke<CoresView>('core_register_wss', { core, code }),
  /** The window's own public key as text, as `partnerit-core windows list` and the question of a pairing show it. A window
   *  without this command refuses it (`unknown_command`), and nothing is shown then. */
  windowKey: () => invoke<string>('window_key'),
  registerSsh: (core: SshCoreRequest) => invoke<CoresView>('core_register_ssh', { core }),
  /**
   * Registers a core on a Windows computer reached over RDP. When it becomes the active core the window links it at
   * once: the computer's certificate and the account's password are asked as RDP questions (`rdp-prompts` under the
   * core's id, RdpPromptDialog.vue). Errors: `core_host_invalid`, `core_account_invalid`, `core_port_invalid`,
   * `core_name_invalid`.
   */
  registerRdp: (core: RdpCoreRequest) => invoke<CoresView>('core_register_rdp', { core }),
  /**
   * Changes the forwarding of a registered SSH core; each setting only when given (`forwardX11` and `x11Trusted`: off,
   * untrusted `-X`, trusted `-Y`; trust is kept only while X11 forwarding is on). Applies at the next link (`applies`);
   * `retryLink(id)` links the core again at once. Errors: `core_not_found`, `core_not_ssh`.
   */
  setForwarding: (id: string, change: { forwardAgent?: boolean; forwardX11?: boolean; x11Trusted?: boolean }) =>
    invoke<SetForwardingResult>('core_set_forwarding', { id, ...change }),
  /**
   * Sets whether a registered core is linked at the window's start; the links that are up stay as they are. Answers the
   * list. Error: `core_not_found` (the local core has no entry on the list).
   */
  setConnectAtStart: (id: string, connectAtStart: boolean) => invoke<CoresView>('core_set_connect_at_start', { id, connectAtStart }),
  /**
   * Turns the opt-in local-browser mode of a registered core on or off (`CoreRow.web_local`): the core's new web sessions
   * run their browser on this computer. Sessions open now keep where they run. Answers the list. Error: `core_not_found`.
   */
  setWebLocal: (id: string, webLocal: boolean) => invoke<CoresView>('core_set_web_local', { id, webLocal }),
  /**
   * "End all and stop": the core ends every terminal, agent and display session (with the audit records ending each
   * writes) and then stops. Goes to the core `core` (the active one without it); the core refuses (`not_current_window`)
   * unless this window is the one it is linked to. Afterwards the core's link is `failed` with the code
   * `core_link_stopped` and does not reconnect; `retryLink(id)` links the core again when it runs.
   */
  endAllAndStop: (core?: string) => invoke<EndAllAndStopResult>('core_end_all_and_stop', on(core)),
  /** Revokes the window's key on the core, then removes it; `core_not_unpaired` when the core cannot be reached and `force` is not set. */
  unregister: (id: string, force = false) => invoke<{ revoked: boolean }>('core_unregister', { id, force }),
  activate: (id: string) => invoke<CoresView>('core_activate', { id }),
  /** Links a core again (the active one without `id`) without changing the active core in the settings file (the failed-link screen's "Try again"). */
  retryLink: (id?: string) => invoke<CoresView>('core_link_retry', { id }),
  /** Empties a core's list of refused steps once the person has seen them. */
  refusedStepsClear: (core?: string) => invoke<{ cleared: number }>('core_refused_steps_clear', on(core)),
  /** The cores' open questions, as `core-question` events carry them: for a page that subscribed after they were asked. */
  questionsOpen: () => invoke<CoreEvent<CoreQuestion>[]>('core_questions_open'),
  /** Answers a `core-question` (`pairing`: `confirm` or `decline`); `question_not_found` once it is answered or withdrawn. */
  questionAnswer: (id: string, choice: string, core?: string) => invoke<void>('core_question_answer', { id, choice, ...on(core) }),
}

/**
 * A question of `ssh` while the window links a core over SSH (the event `ssh-link-prompt`, src-tauri/src/ssh_link.rs).
 * `text` is ssh's own English text (public); `purpose` is `ssh <destination>`; `fingerprint` is set for the host key.
 */
export interface SshLinkQuestion {
  id: number
  /** The core whose link asks (its id on the list of cores). */
  core: string
  kind: 'host_key_unknown' | 'host_key_retry' | 'password' | 'passphrase' | 'keyboard_interactive' | 'confirm' | 'su_password' | 'other'
  text: string
  fingerprint: string | null
  purpose: string
  /** Answered with Yes or No, not with a text field. */
  yes_no: boolean
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
}

/** Information of `ssh` while a link is made (the event `ssh-link-notice`), for example a security key waiting for a touch. */
export interface SshLinkNotice {
  core: string
  kind: string
  text: string
}

/** The answer to an `ssh-link-prompt`: `text` carries the typed value, which goes to Rust and nowhere else. */
export type SshLinkChoice = 'text' | 'yes' | 'no' | 'cancel'

/** The questions of ssh while a core is linked over SSH (src-tauri/src/ssh_link.rs). */
export const linkApi = {
  /** `question_not_found` once the question was answered or withdrawn. */
  sshPromptAnswer: (id: number, choice: SshLinkChoice, value?: string) => invoke<void>('ssh_link_prompt_answer', { id, choice, value }),
  sshPromptsOpen: () => invoke<SshLinkQuestion[]>('ssh_link_prompts_open'),
}

// ---- installing partnerit-core on another computer (src-tauri/src/core_install/mod.rs, job-uxx7)

/** Who installs: the account's own rights for the whole computer, this account only, or elevated rights (Windows:
 *  `elevated_uac`, the UAC prompt in the account's own session that the person answers, job-1q6w). */
export type InstallKind = 'system' | 'user' | 'elevated_sudo' | 'elevated_login' | 'elevated_su' | 'elevated_uac'
/** The UAC prompt Windows shows the account: Yes or No for an administrator, an administrator's name and password for a
 *  standard account, `silent`: no prompt, Windows' policy elevates this administrator without asking. */
export type InstallUacPrompt = 'consent' | 'credentials' | 'silent'
/** Where the release file comes from; `instructions`: nothing runs. */
export type InstallRoute = 'repository' | 'release_download' | 'window_download' | 'window_file' | 'instructions'
/** The account's administrator rights as the window can see them. */
export type InstallAdmin = 'yes' | 'unknown' | 'no'

/** The core found on the computer and the version the wizard would install (the window's own). */
export interface InstallCoreState {
  installed: string | null
  wanted: string
  /** The found core can link with this window: the same version, or another one whose link protocol is compatible
   *  (job-q38c). The wizard then registers it instead of installing. */
  matches: boolean
  /** The found core is the window's own version. */
  same_version?: boolean
  /** The found core's link protocols; null for a core before v0.2.10, which does not say them. */
  protocol?: { current: number; oldest: number } | null
  /** Whether those protocols are compatible with the window's; null when the core did not say. */
  compatible?: boolean | null
  path: string | null
  /** `system`, `user` or `other`. */
  scope: string | null
}

/** What the probe's script read on a Linux or Unix computer (probe.rs `System`). */
export interface InstallSystem {
  kernel: string
  arch: string
  os_id: string | null
  os_name: string | null
  os_version: string | null
  package_manager: string | null
  glibc: string | null
  /** `root`, `sudo_nopasswd`, `sudo_password`, `sudo_unknown`, `no_sudo`. */
  privilege: string
  internet: boolean | null
}

/** `core_install_probe`: the ports, the quiet (or asking) SSH login and what it read. */
export interface InstallProbe {
  id: string
  host: string
  user: string | null
  ssh: {
    resolved: { hostname: string; port: number; user: string | null; via_proxy: boolean }
    port_open: boolean | null
    /** `ok`, `failed` (see `code`) or `not_tried`. */
    login: 'ok' | 'failed' | 'not_tried'
    /** `ssh_auth_failed`, `ssh_host_key_failed`, `ssh_unreachable`, `remote_shell_unsupported`, `probe_timed_out`, `ssh_failed`. */
    code: string | null
    detail: string | null
    system: InstallSystem | null
  }
  rdp: { port: number; port_open: boolean }
  core: InstallCoreState
  admin: InstallAdmin | null
  installs: InstallKind[]
  /** Taken without asking; null: the plan asks. */
  install: InstallKind | null
  register: { destination: string; options: string[] }
}

/** `core_install_probe_rdp`: one logon to the Windows account. */
export interface InstallRdpProbe {
  probe: string
  account: string
  windows: {
    admin: boolean
    elevated: boolean
    uac: boolean | null
    consent_admin: number | null
    arch: string
    cores: { scope: string; path: string; recorded: string | null; reports: string | null }[]
  }
  admin: InstallAdmin
  core: InstallCoreState
  installs: InstallKind[]
  install: InstallKind | null
}

/** One visible step of a plan, with its exact commands (shell, PowerShell, or what a window step does). */
export interface InstallStep {
  id: number
  kind: string
  place: 'window' | 'remote' | 'remote_root' | 'remote_windows'
  condition: string | null
  commands: string[]
}

/** The release file of the window's version for the computer. */
export interface InstallReleaseFile {
  format: string
  name: string
  url: string
  sums_name: string
  sums_url: string
}

/** What the system's file dialog is opened with: the exact file name suggested, and its extension. */
export interface InstallDialogOptions {
  default_path: string
  filters: { name: string; extensions: string[] }[]
}

export interface InstallPlan {
  id: string
  probe: string
  transport: 'ssh' | 'rdp'
  version: string
  state: 'question' | 'instructions' | 'ready'
  question: { kind: 'elevation'; admin: InstallAdmin; installs: InstallKind[] } | null
  install: InstallKind | null
  installs: InstallKind[]
  admin: string | null
  route: InstallRoute
  routes: InstallRoute[]
  steps: InstallStep[]
  file: (InstallReleaseFile & { sha256: string | null; dialog: InstallDialogOptions; sums_dialog: InstallDialogOptions }) | null
  chosen: { sha256: string; verified: boolean } | null
  instructions: { reason: string; file: InstallReleaseFile | null } | null
  /** How root is reached over SSH: `root`, `sudo`, `admin_login`, `su`. */
  root: 'root' | 'sudo' | 'admin_login' | 'su' | null
  /** Windows: the UAC prompt `elevated_uac` brings up, when the sign-in told whether the account is an administrator. */
  uac_prompt?: InstallUacPrompt | null
  register: Record<string, unknown>
}

/** The person's file, checked: its SHA-256, and whether a checksum file confirmed it. */
export interface InstallChosenFile {
  name: string
  size: number
  sha256: string
  verified: boolean
}

export type InstallOutcome =
  | { state: 'installed'; version: string; core_reports: string | null; path: string | null }
  | { state: 'failed'; code: string; step: number | null; detail: string | null; version: string | null }
  | { state: 'cancelled'; step: number | null }

/** `core-install-sudo-prompt`: sudo (the logged-in account's password) or su (root's) asks during a run. */
export interface InstallSudoQuestion {
  plan: string
  id: number
  host: string
  kind: 'sudo' | 'su'
  account: string | null
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
}

export const installApi = {
  /**
   * Probes a computer; `interactive`: the SSH login may ask (`ssh-link-prompt` under `install:<host>`); `options`: the
   * `ssh_config` options of the SSH step (`Key=Value`, as for a link), passed to every `ssh` of the check and the install.
   */
  probe: (host: string, opts: { user?: string; port?: number; rdpPort?: number; interactive?: boolean; options?: string[]; attempt?: string }) =>
    invoke<InstallProbe>('core_install_probe', { host, ...opts }),
  /** One logon to the Windows account (`rdp-prompts` under `install:rdp:<host>`). */
  probeRdp: (probe: string, account: string, attempt?: string) => invoke<InstallRdpProbe>('core_install_probe_rdp', { probe, account, attempt }),
  /** Stops the check made with `attempt` (install-check.ts): its call ends with `install_probe_cancelled`. False: it was over. */
  probeCancel: (attempt: string) => invoke<boolean>('core_install_probe_cancel', { attempt }),
  plan: (probe: string, opts: { transport?: 'ssh' | 'rdp'; route?: InstallRoute; account?: string; install?: InstallKind; admin?: string }) =>
    invoke<InstallPlan>('core_install_plan', { probe, ...opts }),
  /** The person's file (and checksum file) for the `window_file` route. */
  file: (plan: string, path: string, sumsPath?: string) => invoke<{ file: InstallChosenFile; plan: InstallPlan }>('core_install_file', { plan, path, sumsPath }),
  run: (plan: string, acceptUnverified = false) => invoke<InstallOutcome>('core_install_run', { plan, acceptUnverified }),
  cancel: (plan: string) => invoke<void>('core_install_cancel', { plan }),
  /**
   * The wizard of `probe` ends without adding the core (cancelled, gone back, its dialog or page closed): its running
   * plan is cancelled and the RDP connection it kept for its next step (job-ds8r) is closed. Answers how many such
   * connections were closed; safe to call more than once. Never before `core_register_rdp` of the same wizard: the
   * new core's link takes the kept connection, so the password is not asked again.
   */
  close: (probe: string) => invoke<number>('core_install_close', { probe }),
  /** The answer to `core-install-sudo-prompt`: `text` with the password, which goes to Rust and nowhere else, or `cancel`. */
  sudoAnswer: (id: number, choice: 'text' | 'cancel', value?: string) => invoke<void>('core_install_sudo_answer', { id, choice, value }),
  // The view of a Windows run's own RDP session while its UAC prompt waits (core_install/view.rs): the frames and input
  // of a core's RDP view, keyed by the plan; the person always has control.
  viewOpen: (plan: string, onFrame: Channel<RdpViewMessage>) => invoke<RdpViewOpened>('core_install_view_open', { plan, onFrame }),
  viewAck: (view: number, count: number) => invoke<void>('core_install_view_ack', { view, count }),
  viewClose: (plan: string, view: number) => invoke<void>('core_install_view_close', { plan, view }),
  /** Nothing of the input is logged: it may be an administrator's password typed into the UAC prompt. */
  viewInput: (plan: string, events: RdpInput[]) => invoke<number>('core_install_view_input', { plan, events }),
}

/** `core-install-session`: the RDP connection of a Windows run is open (the page may show it), or closed. */
export type InstallSessionEvent = { plan: string; state: 'open'; width: number; height: number } | { plan: string; state: 'closed' }

/** `core-install-uac`: the UAC prompt of an `elevated_uac` run's step. `accepted`: the elevated installation started,
 *  after the person's Yes or without any prompt. */
export interface InstallUacEvent {
  plan: string
  step: number
  state: 'waiting' | 'accepted' | 'declined' | 'timed_out' | 'failed'
  host: string
  account: string | null
  prompt: InstallUacPrompt | null
  /** How long the window waits for the answer, in seconds. */
  limit_s: number
  /** How long after the prompt appeared a Yes still installs, when the window says it (not sent yet). */
  deadline_s?: number
}

/**
 * A question of the linked core that is not about a session (the event `core-question`, src-tauri/src/core_link.rs).
 * `pairing` carries `{ key, window, transport }`: another window proved the pairing code and waits for a confirmation.
 * The window's own `refresh_token` question never reaches the page.
 */
export interface CoreQuestion {
  id: string
  kind: string
  /** The instance of the core that asks, when it names it. */
  instance: string | null
  session: string | null
  payload: unknown
  /** The core of the question on the list of cores (the event's `core`; set by the page, cores.ts). */
  core?: string
  /** When the core refuses by itself, on this page's clock (performance.now()); only for a question whose arrival the
   *  page saw, since the question itself does not say when it was asked (set by the page, cores.ts). */
  until?: number
}

export interface OpenRequest {
  argv?: string[]
  cwd?: string
  env?: Record<string, string>
  cols: number
  rows: number
}

export interface TerminalInfo {
  id: string
  live: boolean
  exit_code: number | null
  reason: string | null
}

/** JSON messages on the byte channel; the bytes themselves arrive as `ArrayBuffer`. */
export type Control =
  | { type: 'repaint' }
  | { type: 'lagged' }
  | { type: 'closed'; reason: string; exit_code: number | null; signal: number | null }

export type StreamMessage = ArrayBuffer | Control

/** One question of `ssh` or `su` (src-tauri/src/prompts.rs). Public text only: never an answer. */
export interface Question {
  /** The core of the question (set by the page, services.ts). */
  core?: string
  id: number
  /** `host_key_unknown`, `password`, `su_password`, ... */
  kind: string
  /** The question as `ssh` gave it, untranslated. */
  text: string
  session: string
  purpose: string
  /** The agent conversation whose call made `ssh` or `su` ask; null when no agent did (ssh-questions.ts). */
  conversation?: string | null
  fingerprint: string | null
  /** Answered with buttons, not with a text field. */
  yes_no: boolean
  host_key: boolean
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
}

export interface PromptNotice {
  core?: string
  id: number
  text: string
  session: string
  purpose: string
  /** As in `Question`. */
  conversation?: string | null
}

export interface PromptsView {
  questions: Question[]
  notices: PromptNotice[]
}

export type PromptChoice = 'text' | 'yes' | 'no' | 'cancel'

/** Where a held command came from (src-tauri/src/services.rs). */
export type HoldOrigin =
  | { kind: 'ssh'; session: string; target: string | null }
  /** An RDP session (an agent's input or `exec`): its name and target (`host:port`); null once it has ended. */
  | { kind: 'rdp'; session: string; target: string | null }
  /** A VNC session (an agent's input): its name and target (`host:port`); null once it has ended. */
  | { kind: 'vnc'; session: string; target: string | null }
  /** A web session (an agent's click, typing or key): its name and the origin of its page; null once it has ended. The
   * held element has a picture (`approval_picture`). */
  | { kind: 'web'; session: string; origin: string | null }
  /** A device's console: its name and target (`host:port`, or the serial port); null once it has ended. */
  | { kind: 'console'; session: string; target: string | null }
  | { kind: 'local'; directory: string | null }
  | { kind: 'other'; origin: string }

/** One section of the measured report: the gate's typed outcome and notes, with English fallbacks. */
export interface HoldSection {
  title: string
  server: string | null
  outcome: { kind: string } & Record<string, unknown>
  summary: string
  items: string[]
  more: number
  notes: ({ kind: string; text: string } & Record<string, unknown>)[]
}

export interface HoldView {
  /** The core that holds the command (set by the page, services.ts). */
  core?: string
  id: string
  /** With a marker in the place of a secret. */
  command: string
  /** The incident of the secret in the command; its value is asked for with `incident_evidence`. */
  incident?: string | null
  origin: HoldOrigin
  /** The asking conversation's full identifier (as in `AgentView`); null when it is not known. */
  conversation: string | null
  /** Who asks: the conversation's CLI, short id and tab, as a session row names its holder (`holderWords`); null when the
   * conversation is not known. */
  asker: SessionHolder | null
  /** The entry of a menu on the session's screen that the held input chooses. */
  menu?: HeldMenu | null
  forced: boolean
  measuring: boolean
  summary: string
  /** Time left when the view was sent; the page counts down. */
  remaining_ms: number
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
  sections: HoldSection[]
}

/**
 * A hold that no longer waits (`approvals-ended`, crates/services/src/holds.rs): the core keeps the latest 20 for an hour,
 * until its services stop. It can no longer be approved.
 */
export interface EndedHoldView {
  /** The core that held the command (set by the page, services.ts). */
  core?: string
  id: string
  command: string
  /** As in `HoldView`. */
  menu?: HeldMenu | null
  /** The session by its name, also when it has closed since. */
  origin: HoldOrigin
  conversation: string | null
  /** As in `HoldView`, also when the agent has ended since. */
  asker: SessionHolder | null
  /** `withdrawn`: approved, but the session changed before the agent repeated the call, so it did not run. */
  state: 'approved' | 'cancelled' | 'timed_out' | 'withdrawn'
  /**
   * Why, in the words of the audit records: `panel` (decided in a window), `no_answer` (nobody answered in time),
   * `agent_ended`, `end_all` (the person ended everything on the core), `end_of_login`, `no_operator_window` (the window
   * detached), `replaced` (the same call was held again), `session_changed` (with `withdrawn`), `test_script` (test builds).
   */
  reason: 'panel' | 'no_answer' | 'agent_ended' | 'end_all' | 'end_of_login' | 'no_operator_window' | 'replaced' | 'session_changed' | 'test_script'
  /** Milliseconds since the epoch. */
  ended_ms: number
}

/** `data` of the error `approval_ended`: a decision came too late, and this is how the hold had ended. */
export type ApprovalEndedData = Pick<EndedHoldView, 'state' | 'reason' | 'ended_ms'>

/** The setting of the operating system's notifications that a command waits for approval. */
export type ApprovalNotifications = 'on' | 'off'

/** The person clicked such a notification: the page opens the approvals panel. The window's own event, without a payload. */
export const APPROVALS_OPEN_EVENT = 'approvals-open'

export type AgentCli = 'claude' | 'copilot' | 'codex' | 'opencode' | 'pi' | 'grok' | 'antigravity'

export interface AgentDefaultDirectory {
  /** The shared `PartnerIT` folder in the home of the core's account, in the core's own notation (`/` or `\\`). */
  path: string
  /** Whether it exists already; an agent started with an empty directory creates it. */
  exists: boolean
}

/** What a start in a directory would find on the core (`agent_directory_check`): `new` is the shared folder, which the
 *  start creates; `invalid` is not an absolute path (or the account has no home). Nothing is created and nothing refused. */
export interface AgentDirectoryCheck {
  /** The whole path in the core's own notation; empty for `invalid` without a path. */
  path: string
  state: 'ok' | 'new' | 'missing' | 'not_a_directory' | 'unreadable' | 'invalid'
}

/** The agent last started on a core (a window setting). `cli` may be one this version does not know. */
export interface AgentChoice {
  cli: string
  directory: string
}

/**
 * The state of one agent CLI on the core in use (the core's command `agent_clis`, crates/services/src/agents.rs).
 * `login` is null when the CLI is not installed; `outside_path` names where it was found outside the core's search
 * path. No credential and no account name is part of it.
 */
export interface AgentCliState {
  cli: AgentCli
  name: string
  command: string
  installed: boolean
  program: string | null
  outside_path: string | null
  login: 'logged_in' | 'not_logged_in' | 'unknown' | null
  method: string | null
  detail: string | null
  login_command: string
  /**
   * Why this core cannot start the CLI at all, installed or not: the English text with which a start is refused, known to
   * `refusalTexts` (launch-texts.ts). Null when nothing speaks against it; absent from an older core.
   */
  unavailable?: string | null
}

/**
 * Why an agent is not guarded: the start of its session was not reported (its hooks do not run); its connection to the
 * application's tools ended for good; it never connected to them; the hook that checks prompts did not report (Antigravity CLI).
 */
export type NotGuardedBecause = 'no_session_start' | 'tools_lost' | 'tools_not_connected' | 'prompts_not_checked'

/**
 * What an agent does now, as its CLI's hooks tell the core: `working` on an answer, `needs_person` waits for the person in its
 * own terminal, `done` has finished its answer. `none`: no prompt yet, or the program gives no signal. `since` is when that state
 * began, in milliseconds since the epoch; 0 with `none`. A command held for approval is `working`.
 */
export interface AgentActivity {
  state: 'working' | 'needs_person' | 'done' | 'none'
  since: number
}

/** One agent launch (src-tauri/src/agents.rs). Never a credential or text of the agent's conversation. */
export interface AgentView {
  /** The core of the launch (set by the page, services.ts): terminal ids are each core's own. */
  core?: string
  /** The terminal of the launch (its tab). */
  terminal: string
  /** The conversation of the launch: the identifier its audit records carry. */
  conversation: string
  cli: AgentCli
  /** The directory the launch was started in. */
  directory: string
  /**
   * The directory the CLI reported last with a hook event (for example after Copilot CLI's `/cd`); the start directory
   * until it reports another one.
   */
  current_directory: string
  /** `checking` until the deadline; `not_guarded` is shown plainly. */
  guard: 'checking' | 'guarded' | 'not_guarded'
  /** Every reason of `not_guarded`; empty in the other states. Absent from an older core. */
  not_guarded_because?: NotGuardedBecause[]
  /**
   * The guard check waits for the user's first prompt before its deadline counts (an interactive Copilot CLI launch,
   * whose session-start hook runs only with the first prompt); `guard` is `checking` meanwhile.
   */
  waiting_for_prompt: boolean
  /** The session-start hook reported to the application. */
  hooks: boolean
  /** The application's MCP server was initialised with this launch's token. */
  tools: boolean
  /**
   * The user's prompts are checked. False only for Antigravity CLI, whose prompt hook is a plugin of its own, until that hook
   * has reported: without it the launch is not guarded and the application stops the agent's turns. Absent from an older core.
   */
  prompts?: boolean
  /** An ended launch leaves the list; true only in a view taken while it ends. */
  ended: boolean
  /** The application's tools this launch called. */
  used: string[]
  /**
   * What the launch's preparation reported but went on despite (a project turning hooks off, an unreadable settings
   * file, an MCP name clash, ...): English texts with file paths, no file contents. Empty when there is nothing to say.
   */
  launch_warnings: string[]
  /** The workspace the agent works in; null: everywhere. Absent from a core without workspaces. */
  workspace?: { id: string; name: string } | null
  /** Absent from an older core, which is `none`. */
  activity?: AgentActivity | null
}

/**
 * Payload of the `agent_ended` event (src-tauri/src/agents.rs): the program of an agent's tab ended by itself (the user
 * typed `/exit`, the CLI crashed). Sent once, after the launch has ended, before the `agents` event that no longer lists
 * it; never when the user closed the tab or the login ended.
 */
export interface AgentEnded {
  /** The core of the launch (set by the page, services.ts). */
  core?: string
  /** The terminal of the launch (its tab). */
  terminal: string
  conversation: string
  cli: AgentCli
  /** The core's word: `exited` (with `exit_code`), `killed` (with `signal`), or `connection_lost` / `gone`. */
  reason: string
  exit_code: number | null
  signal: number | null
}

/** Who holds a session (src-tauri/src/sessions.rs). */
export interface SessionHolder {
  /** `agent` (a launch of this window), `selftest` (the window self-test build only) or `other`. */
  kind: 'agent' | 'selftest' | 'other'
  /** The short form of the conversation's identifier. */
  id: string
  cli: AgentCli | null
  /** The terminal (tab) of the agent's launch. */
  terminal: string | null
  /** The workspace the agent works in; null: everywhere. */
  workspace?: { id: string; name: string } | null
}

export interface SessionJob {
  id: string
  /** Redacted and cut: a summary, never output. */
  command: string
  state: string
  started_ms: number
}

export interface SessionLast {
  kind: string
  text: string
  at_ms: number
  exit_code: number | null
  /** `ok` or `failed` (the exit code is known), `running` or `sent`. */
  state: 'ok' | 'failed' | 'running' | 'sent'
  conversation: string | null
}

/** How a VNC session is protected (src-tauri/src/sessions.rs `VncView`). */
export interface VncProtection {
  /** The session runs through an SSH tunnel: the route to the SSH host is encrypted (VNC itself never is). */
  tunnelled: boolean
  /** `account@host:port` of the SSH end of the tunnel. */
  via: string | null
  /** What the server asked for: `None`, `VNC authentication` or `Apple Remote Desktop`. */
  security: string
}

/** The two ends of the SSH tunnel of a VNC session. */
export interface TunnelEnds {
  /** `ssh` (an SSH forward of a VNC or web session), or the core's own forward of a web session: `kubernetes`, `aws_ssm`,
   *  `gcp_iap`, `azure_bastion` (web-ways.ts). Absent in older cores' rows. */
  kind?: 'ssh' | 'kubernetes' | 'aws_ssm' | 'gcp_iap' | 'azure_bastion'
  /** On this machine: the path of a Unix socket in the private runtime directory (Unix), `127.0.0.1:<port>` (Windows, and
   *  every forward of the core's own). */
  local: string
  /** `host:port` as the SSH host sees it; for the core's own forwards what they reach (`TunnelEnds.kind`). */
  remote: string
  /** The web session of this name is still being opened and has no row yet, also when the tunnel is `OPEN` already:
   *  `web_session_disconnect` with the row's name stops it. Absent in older cores' rows. */
  session_opening?: boolean
}

/** A tab of the browser of a web session (src-tauri/src/sessions.rs `WebTabView`). */
export interface WebTab {
  /** The tab's identifier. */
  tab: string
  /** Origin and path, never a query. */
  url: string
  title: string
  /** The tab the agents act on and the view shows. */
  current: boolean
}

/** A script dialog of the page that waits for an answer (`alert`, `confirm`, `prompt`, `beforeunload`). */
export interface WebDialog {
  kind: 'alert' | 'confirm' | 'prompt' | 'beforeunload' | string
  message: string
  default_prompt: string
  /** Names this dialog in the answer, so that it reaches no other one. Absent from a core that does not say who asks. */
  number?: number
  /** The site that asks, when it is not the page the person sees: a page in another tab, or a frame. */
  origin?: string | null
}

/** The page a web session's current tab did not get because of its certificate (`WebCertificateView`, sessions.rs). */
export interface WebCertificateRefused {
  origin: string
  /** Origin and path of that page: `webUserNavigate` with it tries again. */
  url: string
  /** The browser's error name (`ERR_CERT_AUTHORITY_INVALID`), or `ERR_CERT_DIFFERS_FROM_CHECK`. */
  error: string
  /** `unreadable`: the core could not read it, nobody was asked; `timeout`: nobody answered; `refused`: the person refused
   *  it, for the whole session; `no_window`: nobody could be asked; `differs`: the page came with another certificate than
   *  the one checked. Trying again asks again after `timeout` and `no_window`, and reads it again after
   *  `unreadable`; after `refused` and `differs` it is refused again without a question, and only a new session asks (after
   *  `differs` first a question about it may still be open, and a yes to it helps). */
  reason: 'unreadable' | 'timeout' | 'refused' | 'no_window' | 'differs' | string
}

/** The page of a web session. Titles, addresses, purposes and dialog texts are the page's own, redacted for secrets. */
export interface WebPage {
  origin: string
  url: string
  title: string
  /** What the agent opened the session for. */
  purpose: string
  tabs: WebTab[]
  dialog: WebDialog | null
  /** Set while the current tab has no page because its certificate was not accepted; absent in older cores' rows. */
  certificate_refused?: WebCertificateRefused | null
  /**
   * Where the session's browser runs: `core` on the core's computer (the default; the person sees it through the view),
   * `local` on this computer with every connection going through the core (the opt-in; agents' calls are refused with
   * `web_window_detached` while this window is not linked). The same field is in the `web_opened` event.
   */
  placement: 'core' | 'local'
  /** The tunnel the panel is reached through (crates/services/src/sessions.rs `WebPageView`; web-ways.ts `rowTunnel`):
   *  at most one pair is set. `via`: the SSH end `account@host:port`, `via_remote` the panel as the SSH host sees it;
   *  `kubernetes`: the context, `kubernetes_forward` `<namespace>/<service|pod>/<name>:<port>`; `aws_ssm`: the profile,
   *  `aws_ssm_forward` `<instance>[/<host>]:<port>`; `gcp_iap`: the project, `gcp_iap_forward` `<zone>/<instance>:<port>`;
   *  `azure_bastion`: the subscription, `azure_bastion_forward` `<bastion group>/<bastion>/<VM group>/<VM>:<port>`. Absent
   *  in older cores' rows. */
  via?: string | null
  via_remote?: string | null
  kubernetes?: string | null
  kubernetes_forward?: string | null
  aws_ssm?: string | null
  aws_ssm_forward?: string | null
  gcp_iap?: string | null
  gcp_iap_forward?: string | null
  azure_bastion?: string | null
  azure_bastion_forward?: string | null
  /** How that tunnel is, in codes; null without one, absent in older cores' rows. */
  tunnel_state?: WebTunnelState | null
}

/** The state of a web session's tunnel (crates/services/src/sessions.rs `WebTunnelState`, job-kti1). `ended` and `failed`
 *  only in a row whose `state` is `ENDED`: the session is gone and its row stays for five minutes, or until
 *  `web_session_disconnect`. */
export interface WebTunnelState {
  state: 'open' | 'ended' | 'failed'
  /** Restarts of the core's own forward within `restart_window_secs`, counted when the last one began; 0: never. */
  restarts: number
  /** The most restarts in that window; null when `restarts` is 0, as the next three. */
  restart_limit: number | null
  restart_window_secs: number | null
  /** Why the forward's program had ended before the last restart: a code of its audit records. */
  restart_reason: string | null
  restarted_at_ms: number | null
  /** `ended`: `restarts_exhausted`, `restart_failed` or `ended`; `failed`: a code of the audit record. */
  reason: string | null
  /** `ended`: why the end was final, when it is known, a code as `restart_reason`: why the program could not be started
   *  again (`restart_failed`), else why it ended the last time. */
  cause: string | null
  ended_at_ms: number | null
}

/**
 * One remote session of the window (src-tauri/src/sessions.rs). Rows are keyed by `kind` and `name`: an SSH and an RDP
 * session may share a name, and a VNC session and its SSH tunnel always do.
 */
export interface SessionRow {
  /** The core of the session (set by the page, services.ts): session names are each core's own. */
  core?: string
  /** `ssh`: the `session_*` commands act on it; `rdp`: the `rdp_session_*` and `rdp_view_*` commands; `vnc`: the
   * `vnc_session_*` and `vnc_view_*` commands; `tunnel`: the tunnel of the VNC or web session of the same name (it ends
   * with its session; `web_session_disconnect` stops one that is still being opened); `web`: the `web_session_*` and `web_view_*` commands;
   * `console`: a device's console over Telnet or a serial port, a terminal of the core: the `console_session_*` commands. */
  kind: 'ssh' | 'rdp' | 'vnc' | 'web' | 'tunnel' | 'console'
  name: string
  /** SSH: `user@host:port` as typed; RDP: `host:port`. */
  target: string
  /** SSH: the machine's own name; RDP: the name in the server's certificate, else the address. */
  host: string
  /** The names of the systems the host belongs to, in the order they were added (a host may be in several). */
  systems: string[]
  /** `systems` is not empty. */
  system_assigned: boolean
  /** The workspaces the host is in. Absent from a core without workspaces. */
  workspaces?: { id: string; name: string }[]
  /** SSH: the account the shell runs as; RDP: the account the agent named (`DOMAIN\account` for a domain account). */
  account: string
  phase: 'connecting' | 'ready' | 'closed'
  /** SSH: READY, BUSY, BLOCKED, CONNECTING, CLOSED; RDP and VNC: READY, PAUSED (someone took control from the agents),
   * ENDED; a tunnel: OPEN, or CONNECTING while a forward of the core's own is being opened (`tunnel.local` is empty then). */
  state: 'READY' | 'BUSY' | 'BLOCKED' | 'CONNECTING' | 'CLOSED' | 'PAUSED' | 'ENDED' | 'OPEN'
  /** SSH: the login ended in a menu or another program of the server and no shell was found yet; `state` is then BUSY, or
   * BLOCKED. Absent from an older core. */
  no_shell?: boolean
  /** With `no_shell`, what is on the screen: `program` (a menu, a question, a full-screen program of the server waits), `prompt` (one
   * line that ends as prompts do: most likely a shell whose prompt is not recognised) or `unclear`. Absent from an older core. */
  no_shell_shows?: 'program' | 'prompt' | 'unclear' | null
  holder: SessionHolder | null
  /** Seconds until the holder's lease runs out when it stays idle, when the event was sent. */
  lease_left_secs: number | null
  /** RDP: `by` is the user's label, or `agent` when an agent paused itself. */
  paused: { by: string; since_ms: number } | null
  jobs: SessionJob[]
  last_command: SessionLast | null
  /** RDP and VNC: the size of the desktop. */
  desktop?: { width: number; height: number } | null
  /** VNC only: how the session is protected. */
  vnc?: VncProtection | null
  /** Tunnel rows only: the two ends. */
  tunnel?: TunnelEnds | null
  /** Web rows only: the page. */
  web?: WebPage | null
  /** Console rows only: how the device is reached. */
  console?: ConsoleLink | null
  /** The person's own session (`user-<host>`, design `direct-connect.md` 6.4, job-w646.3): whose it is. Null (or absent,
   * from a core without person sessions) on every other row. */
  person?: PersonView | null
  /** RDP only: the PowerShell of the session (`rdp_powershell_view` lists its commands). Absent from a core without it. */
  powershell?: PowerShellView | null
}

// ---- the consoles of devices: Telnet and serial ports (crates/services/src/console.rs, job-il3, job-bcth)

export type ConsoleInterface = 'telnet' | 'serial'

export interface ConsoleLink {
  interface: ConsoleInterface
  /** Serial: the device file (or COM port) behind the port's name when it was opened. */
  device: string | null
  /** Serial: the line settings, as `9600 8N1`. */
  line: string | null
  /** False for Telnet: everything typed travels readable over the network. */
  encrypted: boolean
}

/** A serial port of the core's computer. */
export interface SerialPort {
  /** The name to open and to record: it stays the same when the adapter is plugged in again. */
  port: string
  device: string
  usb: { vendor_id: string; product_id: string; vendor: string | null; product: string | null; serial: string | null } | null
  /** False: the core's account may not open it; `group` is the Unix group that may. */
  allowed: boolean
  group: string | null
}

export interface SerialPorts {
  core: string
  ports: SerialPort[]
  /** The usual speeds; the core takes any from 50 to 12000000. */
  speeds: number[]
}

/** Every field has a default: 9600 8N1, no flow control, ready lines on. */
export interface SerialLine {
  baud?: number
  dataBits?: number
  parity?: 'none' | 'odd' | 'even'
  stopBits?: number
  flow?: 'none' | 'rtscts' | 'xonxoff'
  readyLines?: boolean
}

export interface ConsoleOpen {
  interface: ConsoleInterface
  /** The attempt's identifier (connect-attempt.ts), to show it and to cancel it. */
  attempt?: string
  hostId?: string
  entry?: string
  /** The entry as the dialog showed it (access-confirm.ts); the core refuses another one. */
  shown?: ShownEntry
  address?: string
  port?: number
  account?: string
  serialPort?: string
  line?: SerialLine
  label?: string
}

export interface ConsoleOpened {
  session: string
  terminal: string
  cols: number
  rows: number
  interface: ConsoleInterface
  target: string
  line: string | null
  encrypted: boolean
}

/** A password a device asks for in an agent's console (console_prompts.rs). Public data only: never a password. */
export interface ConsoleQuestion {
  core?: string
  /** As for {@link VncQuestion.answerWithinMs}. */
  answerWithinMs?: number | null
  id: number
  kind: 'password'
  session: string
  opened_by?: 'agent'
  interface: ConsoleInterface
  /** `host:port`, or the serial port's name. */
  target: string
  account: string | null
  /** The device's own words, from an untrusted device: shown as a quotation. */
  prompt: string
  /** Telnet: the password travels readable over the network; the page says so before the person types it. */
  unencrypted: boolean
}

export interface ConsolePromptsView {
  questions: ConsoleQuestion[]
}

/**
 * A prompt that was blocked because it looks like it holds a secret (secret_prompts.rs). Nothing waits for the answer: the person
 * allows the values and sends the prompt again. No text of the prompt is here; the lines around a value come from
 * `incidentEvidence(secret.incident_id, core)`.
 */
export interface SecretQuestion {
  core?: string
  id: number
  /** `AgentView.conversation` of the agent. */
  conversation: string
  cli: AgentCli
  /** UTC, RFC 3339. */
  asked_at: string
  /** At least one. `more_secrets`: this one sums up so many different secrets that have no entry of their own. */
  secrets: { incident_id: string; rule: string; secret_type: string; more_secrets?: number }[]
}

/** The event `secret-prompts` and the answer of `secret_prompts_pending`: the whole queue, oldest first. */
export interface SecretPromptsView {
  questions: SecretQuestion[]
}

// ---- the PowerShell of an RDP session (crates/services/src/rdp_powershell.rs, job-0mrf)

/** Who ran a command: a conversation, the window's signed-in person, or PartnerIT itself (its own short scripts). */
export type PowerShellBy = { kind: 'agent'; agent: SessionHolder } | { kind: 'person'; name: string } | { kind: 'application' }

export interface PowerShellView {
  state: 'disabled' | 'not_started' | 'starting' | 'idle' | 'busy' | 'ended' | 'not_answering'
  since_ms: number
  /** `not_started`: `no_drive` (the server refused the shared drive, it cannot start), `not_entered` (the desktop did not show
   *  the Run box or the typed line, so nothing was started; the start then fails with the kind `worker_not_entered`) or
   *  `no_heartbeat` (it was started and did not report; kind `worker_not_started`); `ended`: `closed` (its window was closed, or it ended by itself) or `stopped` (it was asked to). */
  reason: 'no_drive' | 'not_entered' | 'no_heartbeat' | 'closed' | 'stopped' | null
  /** The command that runs, redacted; `by` is null when the core does not know it, `tool` and `label` name a collector of
   *  the knowledge base. */
  busy: { job: string; since_ms: number; by: PowerShellBy | null; tool: string | null; label: string | null; command: string | null } | null
}

/** One command of the session's PowerShell. The texts are redacted by the core. */
export interface PowerShellEntry {
  /** Its place in the session, from 1: a changed entry comes again with the same number. */
  number: number
  job: string
  by: PowerShellBy
  tool: string | null
  label: string | null
  /** `password`: the person set one; `command` is then the variable (`$db`). */
  kind: 'command' | 'password'
  command: string
  command_cut: boolean
  /** `timed_out` with `ran`: it may still run; `not_run`: taken out of the queue, usually because the control changed hands;
   *  `unknown`: its PowerShell ended or was replaced (it can still become `done`). */
  state: 'waiting' | 'running' | 'done' | 'timed_out' | 'not_run' | 'unknown'
  ran: boolean
  at_ms: number
  started_ms: number | null
  ended_ms: number | null
  exit_code: number | null
  /** Null until the command ends: PowerShell writes the output at the end. */
  output: string | null
  /** The size of the whole output in bytes, when `output` is only its beginning. */
  output_cut_from: number | null
}

export interface PowerShellPage {
  powershell: PowerShellView
  /** Without `after` oldest first; with it in the order of their last change. */
  entries: PowerShellEntry[]
  /** `after` of the next question. */
  next: number
  /** Ask again at once. */
  more: boolean
  /** Only without `after`: older commands exist, or existed. */
  earlier: boolean
}

/** The commands of this session changed; `revision` is the number of the last change. No texts. */
export const POWERSHELL_EVENT = 'rdp-powershell'
export interface PowerShellChanged {
  name: string
  revision: number
}

/** The custody of the person's own session (crates/services/src/sessions.rs `PersonView`). */
export interface PersonView {
  /** `yours`: the person holds it and nobody asked; `requested`: a conversation asked for it (`request`); `with_agent`:
   * the person handed it to `delegate` (`session_take_back` ends that). */
  custody: 'yours' | 'requested' | 'with_agent'
  /** The person who holds it (the window's signed-in user). */
  by: string
  delegate: SessionHolder | null
  /** The oldest open request. */
  request: SessionHolder | null
  /** How many requests are open. */
  requests: number
  /** The registry host the person opened it from, when they did. */
  host_id: string | null
  /** The host's key matched none of the registry's fingerprints for the chosen host: a warning, not a refusal. */
  host_differs: boolean
  /** Whether the host's key was compared at all. `unverified`: the core read no key of this connection (nothing in the
   *  known-hosts files, or no answer in time), so ssh may have accepted it without a question (`accept-new`). Absent from a core that does not say: `host_differs` is then all the page knows. */
  host_key?: 'expected' | 'differs' | 'unverified'
  /** The login finished (a prompt was seen or the person typed). */
  logged_in: boolean
  /** The login is proved: for SSH a prompt was seen; for the other kinds the same as `logged_in`. */
  prompt_seen: boolean
}

/** One RDP question (src-tauri/src/rdp_prompts.rs). Public data only: never a password. */
export interface RdpQuestion {
  core?: string
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
  id: number
  kind: 'certificate_unknown' | 'certificate_changed' | 'password' | 'entra'
  /** The RDP session's name (`ai-...`, or `user-...` for the person's own connection). */
  session: string
  /** Who connects: the person (a direct connection) or an agent. Absent for a session of the window's own and in cores older than this field: the texts then claim neither. */
  opened_by?: 'user' | 'agent'
  /** For example `RDP tester@127.0.0.1:3389`. */
  purpose: string
  /** `host:port`. */
  target: string
  /** A certificate question: the certificate the server presented; a password: the trusted certificate it goes to. */
  fingerprint: string
  /** `certificate_changed` only: the certificate trusted before. */
  known_fingerprint: string | null
  /** The certificate's subject (Windows puts the computer name there). */
  server_name: string | null
  /**
   * `certificate_changed` only: a public authority vouches for the new certificate, but another one was trusted for this
   * host before. The question says it as a fact.
   */
  chain_valid?: boolean
  /** `password` and `entra`: the account the agent or the person named, shown but not editable. */
  account: string | null
  /** `password` only; absent for a local account. */
  domain: string | null
  /** `entra` only: the computer in Microsoft Entra that the sign-in opens (its name, or its device ID). */
  device_name?: string
  /** A certificate question: the certificate is that of the server's Microsoft Entra device, and this is the device's ID.
   *  Windows gets a new one every day. Who issued it is not checked. */
  entra_device?: string | null
  /** `certificate_changed` with `entra_device`: what was trusted until now is another Entra device, which this one replaces.
   *  Else it is the server's own certificate, which stays trusted beside this one. */
  known_entra?: boolean
  /** `entra` only: the key the token will be bound to (public). Not shown; it goes back with the question (`rdpEntraSignIn`). */
  req_cnf?: string
}

/** `rdp-entra`: the Microsoft sign-in of an `entra` question (entra-sign-in.ts): `open` in Microsoft's window, `browser` in the
 *  system browser, `finishing` after Microsoft's answer, `closed`. */
export interface RdpEntraEvent {
  core: string
  id: number
  state: 'open' | 'browser' | 'finishing' | 'closed'
  /** With `browser` only, how the browser's last address gets here: `itself` (the desktop hands it over, the person does nothing
   *  in PartnerIT) or `paste` (`rdpEntraPaste`). */
  returns?: 'itself' | 'paste'
}

export interface RdpPromptsView {
  questions: RdpQuestion[]
}

export type RdpChoice = 'accept' | 'reject' | 'text' | 'cancel'

/** One VNC question (src-tauri/src/vnc_prompts.rs). Public data only: never a password. */
export interface VncQuestion {
  core?: string
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
  id: number
  /** `password`: classic VNC authentication (only the first 8 characters count); `apple_account`: an Apple Remote
   * Desktop server, which may take a macOS account's password or fall back to a VNC password. */
  kind: 'password' | 'apple_account'
  /** The VNC session's name (`ai-...`, or `user-...` for the person's own connection). */
  session: string
  /** Who connects: the person (a direct connection) or an agent. Absent in cores older than this field: the texts then claim neither. */
  opened_by?: 'user' | 'agent'
  /** For example `VNC 127.0.0.1:5901`, or `VNC localhost:5901 through tester@host:22`. */
  purpose: string
  /** `host:port` of the VNC server as the agent named it. */
  target: string
  /** `apple_account` only: the account the agent named, shown but not editable. */
  account?: string | null
  /** `account@host:port` of the SSH end when the session runs through a tunnel; absent for a direct connection. */
  via?: string | null
}

export interface VncPromptsView {
  questions: VncQuestion[]
}

export type VncChoice = 'text' | 'cancel'

/** One question of a web session (src-tauri/src/web_prompts.rs). Public data only: never a typed answer. */
export interface WebQuestion {
  core?: string
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
  id: number
  kind: 'origin' | 'certificate' | 'secret' | 'auth' | 'ask_user' | 'file_chooser' | 'download' | 'host'
  /** The web session's name (`ai-web-...`). */
  session: string
  /** What the agent opened the session for. */
  purpose: string
  /** The site the question is about (`https://host:port`); for `ask_user` the current page's; for `host` the approved
   *  page that asked for the other host. */
  origin: string
  /** `host` (a local session's browser asks the core for a host outside the approved sites; `allow` or `refuse`): the
   *  host and port it wants to reach. */
  host?: string
  port?: number
  /** `origin`, `certificate`, `auth`: origin and path, never a query. */
  url?: string
  /** `origin`: `api` (an agent's tool), `redirect`, or the browser's reason (`anchorClick`, `scriptInitiated`, ...). */
  cause?: string
  /** `origin`: the tab's own document, not a frame inside it. */
  top_level?: boolean
  /** `origin`: the site's host is outside the agent's workspace. Allowing the site does not allow the host. */
  outside?: import('./workspace-questions').Outside
  redirect?: boolean
  frame?: string
  /** `certificate`: the browser's error name, such as `ERR_CERT_AUTHORITY_INVALID`. */
  error?: string
  /** `certificate`: the SHA-256 fingerprint the server presented. */
  fingerprint?: string
  /** `certificate`: the fingerprint accepted before for this origin; set when the certificate changed. */
  known_fingerprint?: string
  /** `certificate`: the core could not read the certificates accepted before, so it cannot tell whether this one changed. */
  known_unread?: boolean
  /** `origin`, `certificate`, `secret`, `auth`, `file_chooser`: the tunnel `origin` is reached through, and where it ends. */
  tunnel?: import('./web-ways').RowTunnel
  /** `origin`: asked before the session opens, about where its tunnel ends; the answer does not end with a session. */
  before_opening?: boolean
  /** `secret`, `file_chooser`: the field is in a frame of `origin` inside a page of this origin. `auth`: the page of this
   *  origin loads something from `origin`, which asks. */
  page_origin?: string
  /** `secret`, `file_chooser`: that frame, or without `page_origin` the page itself, is sandboxed; `origin` only says where its document was loaded from (`about:srcdoc`: nowhere). */
  sandboxed?: boolean
  /** `secret`: what the field takes. */
  secret_kind?: 'password' | 'one-time-code'
  /** `secret`: the field's accessible role and name (the page's own text). */
  field_role?: string
  field_name?: string
  reference?: string
  /** `auth`: the realm, the scheme (`basic`, `digest`, `ntlm`, `negotiate`), and whether a proxy asks. */
  realm?: string
  scheme?: string
  proxy?: boolean
  /** `ask_user`: the agent's words, already checked for secrets, and the asking conversation. */
  message?: string
  conversation?: string
  /** `file_chooser`: the page accepts several files. Answered with `webFilesAnswer` (the files first go to the core with `filesPut`). */
  multiple?: boolean
  /** `download`: the file's name as the site suggests it (the page's own text); `url` is origin and path. Answered with `webDownloadAnswer`. */
  suggested_name?: string
}

/** The progress and the end of one transfer of a file over the link: the event `file-transfer` (`listenCore`). */
export interface FileTransfer {
  /** The name the page gave the transfer. */
  transfer: string
  /** `put`: a file of this computer to the core; `get`: a download of the core to this computer. */
  direction: 'put' | 'get'
  name: string
  /** The file's size in bytes; 0 for a `get` until the core has said it (the final event carries it). */
  size: number
  /** Bytes sent or received so far. */
  sent: number
  state: 'running' | 'done' | 'failed' | 'cancelled'
  /** Set when `state` is `failed`: `file_too_large`, `file_name_invalid`, `not_a_file`, `destination_exists`, `too_many_uploads`,
   * `file_not_found`, `session_failed`, `transfer_interrupted`, `transfer_size_mismatch`, `transfer_local_error`, `core_not_linked`. */
  code?: string
}

/** A file of this computer the core took for a web session's file chooser. */
export interface FilePut {
  /** Answers the question: `webFilesAnswer(question, [id])`. */
  id: string
  name: string
  size: number
}

export interface FileGot {
  name: string
  size: number
}

/** A web download the person kept and that has finished (`webDownloads`, the event `web-download`). */
export interface WebDownload {
  id: string
  name: string
  size: number
}

/** The event `web-download`: a kept download finished in `session`. */
export interface WebDownloadReady extends WebDownload {
  session: string
}

/** The result of a clipboard command that sends text to a session. */
export interface ClipboardSent {
  /** Characters the session could not take and got as `?` (RFB cut text is Latin-1); 0 for RDP. */
  replaced: number
}

export interface WebPromptsView {
  questions: WebQuestion[]
}

export type WebChoice = 'allow' | 'refuse' | 'accept' | 'reject' | 'text' | 'done' | 'declined' | 'cancel'

/** The `<select>` that has the focus in a web session's page (`web_select_options`). */
export interface WebSelect {
  reference: string
  multiple: boolean
  /** At most 1000, their texts cut at 200 characters (crates/services/src/web_view.rs). */
  options: { index: number; label: string; value: string; selected: boolean; disabled: boolean }[]
  /** How many more options the page's list has. */
  more?: number
  /** Where the page draws the select, in picture pixels; absent when it is not visible. */
  bounds?: { x: number; y: number; width: number; height: number } | null
}

/** Whether an installed Chromium-family browser is found (`web_status`). */
export interface WebStatus {
  browser: { available: boolean; kind?: 'chromium' | 'chrome' | 'edge' | 'other'; path?: string; error_code?: string; detail?: string }
}

/** The tabs of a web session (`web_tabs`, work package job-z9y). */
export interface WebTabs {
  /** The tab the view shows; `null` when the session has no tab. */
  active: string | null
  tabs: { tab: string; url: string; title: string }[]
}

/** What `rdp_view_open` returns. */
export interface RdpViewOpened {
  view: number
  width: number
  height: number
  /** Who has control when the view opens; afterwards the session's row says it (`paused`). */
  control: 'agent' | 'user'
}

/** Why a desktop session ended (src-tauri/src/desktop_view.rs, table at the top); `reason` is the English detail. */
export type DesktopEndCode =
  | 'client_disconnected'
  /** An agent disconnected the session it opened. */
  | 'agent_disconnected'
  /** The person did not allow the agent's work on the host. */
  | 'host_refused'
  | 'login_ended'
  | 'core_stopped'
  /** The person ended everything on the core. */
  | 'ended_all'
  | 'server_ended'
  | 'taken_over'
  | 'network_lost'
  | 'connection_closed'
  /** The SSH tunnel of the session ended. */
  | 'tunnel_closed'
  /** The forwarded connection of a web session through a cluster or a cloud ended; `reason` says which one and why. */
  | 'forward_closed'
  | 'failed'
  | 'ended'
  /** A web session's browser ended by itself. */
  | 'browser_ended'
  /** The window ended the view: the core sent a control message that is not JSON (src-tauri/src/views.rs). The session itself
   *  may go on in its core. */
  | 'view_message_invalid'

/** JSON messages on a desktop view's channel; the rectangles arrive as `ArrayBuffer`. */
export type RdpViewControl =
  | { type: 'size'; width: number; height: number }
  | { type: 'pointer'; x: number; y: number; visible: boolean }
  | { type: 'closed'; code: DesktopEndCode; reason: string }
  /** Web: the person copied text in the page; `webClipboardGet` gives it once. */
  | { type: 'copied' }

export type RdpViewMessage = ArrayBuffer | RdpViewControl

/**
 * The user's input to a desktop view (src-tauri/src/rdp_view.rs `UserInput`, vnc_view.rs `VncInput`), in desktop
 * coordinates. A key is `KeyboardEvent.code`; a VNC view also takes `key` (`KeyboardEvent.key`), as it sends keysyms.
 */
export type RdpInput =
  | { type: 'move'; x: number; y: number }
  | { type: 'button'; button: 'left' | 'right' | 'middle' | 'back' | 'forward'; down: boolean }
  | { type: 'wheel'; vertical: boolean; units: number }
  | { type: 'key'; code: string; key?: string; down: boolean }
  | { type: 'text'; text: string }
  /** Web: the person's paste, at most 1 MiB of UTF-8. The core reports no refusal, so the page checks the size. */
  | { type: 'paste'; text: string }
  | { type: 'combo'; name: string }
  /** Not the user's input: the page lost picture messages and asks the core for a key picture (taken whoever has control). */
  | { type: 'refresh' }

/** The filters of the audit view (src-tauri/src/audit_view.rs). An empty field selects everything. */
/** What `view_shown_note` logs about one show of a view (views.rs `ViewShown`). */
export interface ViewShownNote {
  /** `opened`: a new view's first picture; `shown`: a view shown again after a hide. */
  event: 'opened' | 'shown'
  kind: 'rdp' | 'vnc' | 'web' | 'display' | 'install'
  /** The transport of the view's core (`unknown` when the window has no row for it). */
  core: 'local' | 'wss' | 'ssh' | 'rdp' | 'unknown'
  hidden_ms: number
  /** From the open or the show to the first message drawn, and to the key picture drawn; -1 when none came. */
  first_ms: number
  key_ms: number
  /** Bytes of the messages drawn from the open or the show up to and with the key picture's first message. */
  key_bytes: number
  width: number
  height: number
  queued: number
  drawn: number
  key_asked: boolean
  key_arrived: boolean
  uniform: boolean
  context_lost: number
}

export interface AuditFilter {
  conversation: string | null
  /** Session names: a record matches when its `data.session` (or its `session` key) is one of them. */
  sessions: string[]
  /** Unique session keys (`ssh-<uid>`): the records with one of them also match, whatever their `data.session`. */
  session_keys: string[]
  /**
   * The servers the records are about: a record matches when its `data.context.server` is one of these addresses
   * (a facet's `server`) or its `host` is one of these registry host ids (a facet's `host_ids`). Pass a facet's address
   * together with its host ids.
   */
  servers: string[]
  kinds: string[]
  outcomes: string[]
  text: string | null
  /** RFC 3339, UTC, as the records write their time. */
  from: string | null
  to: string | null
  /** Only records of this workspace and those inside it: by their system, their host, or the workspace their agent was
   * started in. Sent only to a core that has workspaces. */
  workspace?: string
}

/** One audit record exactly as the log holds it. `data` depends on `kind`. */
export interface AuditRecord {
  v: number
  seq: number
  prev: string
  ts: string
  device: string
  user: string | null
  conversation: string | null
  system: string | null
  host: string | null
  session: string | null
  kind: string
  data: Record<string, unknown>
  hash: string
}

export interface AuditPage {
  /** Newest first. */
  records: AuditRecord[]
  /** The cursor of the next older page; null at the start of the log. */
  next_before: number | null
  /** The newest record of the log, whatever the filter. */
  head_seq: number
  /** The call stopped early: ask again from `next_before` (with `after`: records are missing below the page). */
  partial: boolean
}

export interface AuditFacets {
  head_seq: number
  conversations: { id: string; cli: string | null; first: string; last: string; records: number }[]
  /** `keys`: the unique keys of the sessions that carried the name; empty for a name seen only in records of older versions. */
  sessions: { name: string; named: boolean; keys: string[] }[]
  /**
   * The servers that records are about (`data.context.server`), the most recently used first. `server` is the address
   * the person would recognise (`host`, or `host:port` for a port that is not the protocol's own); `host_ids` are the
   * registry's host ids that records of that address carry in `host` (empty when the registry did not know the host).
   * Records written before 2026-12-16 name no server.
   */
  servers: { server: string; host_ids: string[]; last: string; records: number }[]
  kinds: { kind: string; count: number }[]
}

export interface AuditVerify {
  ok: boolean
  count: number
  last_seq: number
  /** The first characters of the last record's hash. */
  last_hash: string
  /** The first problem: the record (line) number and its kind. */
  record: number | null
  kind: string | null
  error: string | null
}

/** `disabled`: the standalone work mode, where there is no synchronisation and the page shows nothing of it. */
export type SyncStateName = 'stopped' | 'disabled' | 'up_to_date' | 'sending' | 'offline' | 'halted' | 'problem'

/** One stream of the queue (src-tauri/src/sync.rs). */
export interface SyncStream {
  stream: 'audit' | 'beads' | 'incidents' | 'kb' | 'registry'
  /** The highest number the queue gave. */
  queued: number
  /** The highest number the server took. */
  acked: number
  pending: number
  blocked: boolean
}

/** Something that stops part of the synchronisation: `kind` is translated (`sync.problem.<kind>`), `detail` is English. */
export interface SyncProblem {
  kind: string
  stream: string | null
  detail: string
}

/** The synchronisation status; the page follows the `sync` event. */
export interface SyncView {
  state: SyncStateName
  /** With `halted`: `device_revoked`, `user_disabled` or `unauthorized`. */
  halt: string | null
  pending: number
  streams: SyncStream[]
  last_success_ms: number | null
  problems: SyncProblem[]
  warnings: string[]
}

export type IncidentState = { state: 'open' } | { state: 'confirmed'; by: string; at: string } | { state: 'dismissed'; by: string; at: string }

export type IncidentOrigin =
  | { kind: 'tool_call'; tool: string; call_id: string }
  | { kind: 'stream'; stream: string }
  | { kind: 'hook'; cli: string; event: string }

export type Reach = 'yes' | 'no' | 'unknown'

/**
 * The offline check of a secret's format when it was detected (partnerit-audit `SecretFormat`): can the string be a real
 * secret? `valid` does not mean that it works; `unknown` also stands for records of versions without the check.
 */
export type SecretFormat = 'valid' | 'invalid' | 'expired' | 'unknown'

/** One secret incident (partnerit-secrets `Incident`, never the secret) with the CLI of the agent when it is known. */
export interface Incident {
  id: string
  who: { user: string | null; conversation: string | null }
  where: { system: string | null; host: string | null; session: string | null }
  detected_at: string
  route: string
  rule: string
  secret_type: string
  marker: string | null
  location: { origin: IncidentOrigin; field: string | null; line: number | null; offset: number | null }
  reached: { model: Reach; host: Reach; disk: Reach }
  state: IncidentState
  occurrences: number
  format: SecretFormat
  cli: AgentCli | null
  /** The agent's own tool (`Read`, `Bash`); a tool of the application is in `location.origin`. Older incidents have none of
   *  the fields below. */
  agent_tool?: string
  /** What the tool worked on, redacted. */
  subject?: { kind: 'file' | 'command'; text: string }
  /** The redacted lines around the marker. Places count UTF-16 units: `text.slice(start, end)`. */
  excerpt?: { text: string; marker: { start: number; end: number }; first_line: number; cut_start: boolean; cut_end: boolean }
  /** Why there is no `excerpt`: no_range, not_checked, nothing_read, unreliable, too_many, other, or a later version's. */
  excerpt_missing?: string
  /** The summary incident of a result with more secrets than get an incident each: how many it stands for. Absent for every
   *  other incident, and from a core that does not say. */
  more_secrets?: number
  /** What became of a command or a typed text with the secret. `held`: it was waiting for approval when this was recorded, and
   *  the decision does not change the field. Incidents from before 2026-12-17 have none (their command was refused). */
  command?: 'ran' | 'held' | 'refused' | (string & {})
  /** The prompt was blocked, the person `by` allowed the value, and it went to the model at `at`. Independent of `state`. */
  sent_with_consent?: { by: string; at: string }
}

/** The original lines of an open incident (`incident_evidence`). They hold the secret: they go into the component that
 *  draws them and nowhere else, not into a store, a log or an error's text. */
export type IncidentEvidence =
  | { state: 'available'; excerpt: string; value: { start: number; end: number } | null; value_cut: boolean; cut_start: boolean; cut_end: boolean; first_line: number }
  | { state: 'unavailable'; reason: 'not_kept' | 'decided' | 'signed_out' | 'limit' | 'earlier_run' | (string & {}) }

export interface IncidentCounts {
  /** Of the workspace that was asked for, else of everything. */
  open: number
  total: number
  revision: number
  /** With a workspace: the numbers of everything, so that the open ones outside are never out of sight. */
  all?: { open: number; total: number }
}

export interface IncidentsList extends IncidentCounts {
  /** Newest first. */
  incidents: Incident[]
}

export interface SessionViewOpened {
  terminal: string
  cols: number
  rows: number
}

export interface AgentStartRequest {
  cli: AgentCli
  /** Empty: the home directory. */
  directory: string
  cols: number
  rows: number
  /** The workspace the agent works in, for its whole life; null: the person chose none. Left out, an agent started with an
   *  issue works in the workspace of the issue's system. Only to a core that has workspaces. */
  workspace?: string | null
  /** The issue the agent gets as its first task (issues-api.ts). */
  issue?: { target: { kind: 'system' | 'group' | 'general'; id: string | null }; id: string }
}

/** Why the window's tools did not start (src-tauri/src/tools_status.rs): `tools.reason.<code>`. */
export type ToolsFailureCode = 'audit_locked' | 'audit_unwritable' | 'store_locked' | 'other'

/**
 * Why the audit log of the running tools cannot be written now (crates/audit/src/error.rs, `LogFailure`): until it can, every tool
 * call and every guarded action of an agent is refused. `tools.audit.reason.<code>`, `tools.audit.step.<operation>`.
 */
export interface AuditFailure {
  code: 'disk_full' | 'read_only' | 'io_error' | 'log_changed'
  /** What failed last. */
  operation: 'write' | 'sync' | 'check'
  /** English, or the system's own words. */
  reason: string
  /** When it began, RFC 3339. */
  since: string
  /** The core tries again by itself; not for `log_changed`, where a try does nothing. */
  retrying: boolean
}

/**
 * The state of the window's tools (the audit writer, the MCP host, the SSH, RDP, VNC and web layers, the stores):
 * the command `tools_status`, the event `tools-status` and the answer of `tools_retry`. `reason` only when `failed`;
 * its `detail` is English and may name paths.
 */
export interface ToolsStatus {
  state: 'starting' | 'ready' | 'failed' | 'signed_out'
  reason?: { code: ToolsFailureCode; detail: string }
  /** Only when `ready`, while the audit log cannot be written. */
  audit?: AuditFailure
}

/** The release notes of one version (src-tauri/src/updates.rs, `release_notes`): GitHub's release `v<version>`. */
export interface ReleaseNotes {
  version: string
  name: string
  /** The release's Markdown as written on GitHub: render it safely. */
  body: string
  /** The release's page on GitHub. */
  url: string
  /** RFC 3339; empty when GitHub gave none. */
  publishedAt: string
}

/**
 * Why the notes could not be read (`ApiError.code` of `releaseNotes`): `offline` (no connection or no answer in time),
 * `not_found` (no release for that version, for example a development build), `rate_limited` (GitHub's limit for
 * requests without a login), `failed` (anything else).
 */
export type ReleaseNotesErrorCode = 'offline' | 'not_found' | 'rate_limited' | 'failed'

/** Turns whatever was thrown into an `ApiError`. */
export function asApiError(e: unknown): ApiError {
  if (e && typeof e === 'object' && 'code' in e && typeof (e as ApiError).code === 'string') return e as ApiError
  return { code: 'unknown', data: { detail: String(e) } }
}

export const api = {
  /** The notes of the release `v<version>` (default: this window's version), kept in memory after the first answer. Rejects with an `ApiError` whose `code` is a `ReleaseNotesErrorCode`. */
  releaseNotes: (version?: string) => invoke<ReleaseNotes>('release_notes', version ? { version } : {}),
  appState: () => invoke<AppState>('app_state'),
  loginStart: () => invoke<void>('login_start'),
  loginCancel: () => invoke<void>('login_cancel'),
  logout: () => invoke<void>('logout'),
  /** The agent CLIs of the core in use: installed, logged in. */
  agentClis: () => invoke<AgentCliState[]>('agent_clis'),
  /** Where an empty working directory leads on the core (`core`, or the one in use): read-only, creates nothing. */
  agentDefaultDirectory: (core?: string | null, workspace?: string) => invoke<AgentDefaultDirectory>('agent_default_directory', { ...(workspace ? { workspace } : {}), ...on(core) }),
  agentDirectoryCheck: (directory: string, core?: string | null, workspace?: string) => invoke<AgentDirectoryCheck>('agent_directory_check', { directory, ...(workspace ? { workspace } : {}), ...on(core) }),
  /** The agent last started on the core, kept by the window (src-tauri/src/settings.rs). */
  agentChoice: (core: string) => invoke<AgentChoice | null>('agent_choice_get', { onCore: core }),
  agentChoiceSet: (core: string, cli: AgentCli, directory: string) => invoke<void>('agent_choice_set', { onCore: core, cli, directory }),
  /** Whether the operating system tells the person that a command waits for approval while they work in another program
   *  (src-tauri/src/approval_notice). A window setting; `on` until it was changed. */
  approvalNotifications: () => invoke<ApprovalNotifications>('approval_notifications_get'),
  /** Takes effect at once; a shown notification goes with `off`. Fails with `settings_not_saved`. */
  approvalNotificationsSet: (value: ApprovalNotifications) => invoke<void>('approval_notifications_set', { value }),
  serverUrlSet: (url: string) => invoke<void>('server_url_set', { url }),
  /** Ends every terminal, session and agent and restarts the application in the mode: a normal build does not answer. */
  workModeSet: (mode: WorkMode) => invoke<void>('work_mode_set', { mode }),
  coreReady: () => invoke<void>('core_ready'),
  open: (request: OpenRequest) => invoke<{ id: string }>('terminal_open', { request }),
  subscribe: (id: string, onData: Channel<StreamMessage>, core?: string | null) =>
    invoke<{ subscription: number }>('terminal_subscribe', { id, onData, ...on(core) }),
  ack: (id: string, subscription: number, count: number) => invoke<void>('terminal_ack', { id, subscription, count }),
  input: (id: string, data: string, core?: string | null) => invoke<void>('terminal_input', { id, data, ...on(core) }),
  resize: (id: string, cols: number, rows: number, core?: string | null) => invoke<void>('terminal_resize', { id, cols, rows, ...on(core) }),
  close: (id: string, core?: string | null) => invoke<void>('terminal_close', { id, ...on(core) }),
  list: () => invoke<TerminalInfo[]>('terminal_list'),
  promptsPending: (core?: string | null) => invoke<PromptsView>('prompts_pending', on(core)),
  /** `value` only with `choice: 'text'`; it goes to Rust and nowhere else. */
  promptAnswer: (id: number, choice: PromptChoice, value?: string, core?: string) => invoke<void>('prompt_answer', { id, choice, value, ...on(core) }),
  promptNoticeDismiss: (id: number, core?: string) => invoke<void>('prompt_notice_dismiss', { id, ...on(core) }),
  approvalsPending: (core?: string | null) => invoke<HoldView[]>('approvals_pending', on(core)),
  approvalsEnded: (core?: string | null) => invoke<EndedHoldView[]>('approvals_ended', on(core)),
  /** Errors: `approval_ended` with `ApprovalEndedData`, `approval_not_found` for a hold the core does not know. */
  approvalDecide: (id: string, decision: 'approve' | 'cancel', core?: string) => invoke<void>('approval_decide', { id, decision, ...on(core) }),
  agentStart: (request: AgentStartRequest) => invoke<AgentView>('agent_start', { request }),
  agentsList: (core?: string | null) => invoke<AgentView[]>('agents_list', on(core)),
  /** The latest agents whose program ended by itself, oldest first: what `agent_ended` said, read after a gap. */
  agentsEnded: (core?: string | null) => invoke<AgentEnded[]>('agents_ended', on(core)),
  sessionsList: (core?: string | null) => invoke<SessionRow[]>('sessions_list', on(core)),
  sessionPause: (name: string, core?: string | null) => invoke<void>('session_pause', { name, ...on(core) }),
  sessionResume: (name: string, core?: string | null) => invoke<void>('session_resume', { name, ...on(core) }),
  /** Gives an SSH session to one of the window's agents (`conversation` of its row in `agentsList`), also when another agent
   *  holds it; the answer is the short id of the previous holder. As `rdpSessionTakeover`. Refused for the person's own
   *  sessions (`session_failed`, kind `takeover_refused`). */
  sessionTakeover: (name: string, conversation: string, core?: string | null) => invoke<string | null>('session_takeover', { name, conversation, ...on(core) }),
  sessionDisconnect: (name: string, core?: string | null) => invoke<void>('session_disconnect', { name, ...on(core) }),
  sessionView: (name: string, core?: string | null) => invoke<SessionViewOpened>('session_view', { name, ...on(core) }),
  rdpPromptsPending: (core?: string | null) => invoke<RdpPromptsView>('rdp_prompts_pending', on(core)),
  /** `value` only with `choice: 'text'` (the password); it goes to Rust and nowhere else. */
  rdpPromptAnswer: (id: number, choice: RdpChoice, value?: string, core?: string) => invoke<void>('rdp_prompt_answer', { id, choice, value, ...on(core) }),
  /** An `entra` question: opens Microsoft's window, or brings it to the front (`entra_view_busy`: it is open for another
   *  question). Its result goes to the core without this page. `q` is the question as the person read it, not as it is by now:
   *  when the core's question has changed since, nothing opens (`entra_question_changed`) and the question stays. */
  rdpEntraSignIn: (q: RdpQuestion) => invoke<void>('rdp_entra_sign_in', { id: q.id, shown: q, ...on(q.core) }),
  /** An `entra` question: starts the sign-in in the system browser, or opens the same page there again; Microsoft's window
   *  closes. With `entra_browser_failed` the sign-in waits all the same: the person can open `rdpEntraAddress` by hand.
   *  `entra_browser_busy`: a sign-in in the browser waits for another question. `q` as with `rdpEntraSignIn`.
   *  `paste`: the browser did not hand its last address over (`returns: 'itself'`), so the person will copy it: a new sign-in
   *  with a new page starts, `returns: 'paste'`, and the first page counts no more. Calls without it keep to that way then.
   *  `page`: the words of PartnerIT's page in the browser, from which Microsoft's page is opened. */
  rdpEntraBrowser: (q: RdpQuestion, page: EntraPage, paste = false) => invoke<void>('rdp_entra_browser', { id: q.id, shown: q, paste, page, ...on(q.core) }),
  /** The page of the waiting sign-in in the system browser, for copying (with either way back). No secret, but it names the account. */
  rdpEntraAddress: (id: number, core?: string) => invoke<string>('rdp_entra_address', { id, ...on(core) }),
  /** The address at which the browser ended. It holds a one-time code: like a password, it is read from its field when it is
   *  sent and kept nowhere. After an `entra_paste_…` error the sign-in still waits, and the person can paste again. */
  rdpEntraPaste: (id: number, address: string, core?: string) => invoke<void>('rdp_entra_paste', { id, address, ...on(core) }),
  /** Closes Microsoft's window or stops waiting for the browser; the question stays. */
  rdpEntraCancel: (id: number, core?: string) => invoke<void>('rdp_entra_cancel', { id, ...on(core) }),
  /** The user takes control of an RDP session: the agents' input is refused until the user gives it back. */
  rdpSessionPause: (name: string, core?: string | null) => invoke<void>('rdp_session_pause', { name, ...on(core) }),
  rdpSessionResume: (name: string, core?: string | null) => invoke<void>('rdp_session_resume', { name, ...on(core) }),
  /** Gives the session's lease to one of the window's agents; returns the previous holder's short id. */
  rdpSessionTakeover: (name: string, conversation: string, core?: string | null) => invoke<string | null>('rdp_session_takeover', { name, conversation, ...on(core) }),
  rdpSessionDisconnect: (name: string, core?: string | null) => invoke<void>('rdp_session_disconnect', { name, ...on(core) }),
  rdpViewOpen: (name: string, onFrame: Channel<RdpViewMessage>, core?: string | null) => invoke<RdpViewOpened>('rdp_view_open', { name, onFrame, ...on(core) }),
  /** One show of a view in the window's view log (a diagnostic, job-7328): kinds, numbers and flags only. */
  viewShownNote: (note: ViewShownNote) => invoke<void>('view_shown_note', { note }),
  rdpViewAck: (view: number, count: number, core?: string | null) => invoke<void>('rdp_view_ack', { view, count, ...on(core) }),
  rdpViewClose: (view: number, core?: string | null) => invoke<void>('rdp_view_close', { view, ...on(core) }),
  /** Sent on the view's stream (src-tauri/src/views.rs) and applied only while the user has control; answers 0. Refused
   * (`session_failed`, kind `view_not_open`) when no view of the session is open. */
  rdpViewInput: (name: string, events: RdpInput[], core?: string | null) => invoke<number>('rdp_view_input', { name, events, ...on(core) }),
  /** The commands of the session's PowerShell: the newest `limit` (50, at most 200), or what changed after `after`. */
  rdpPowershellView: (name: string, after: number | null, limit: number | null, core?: string | null) =>
    invoke<PowerShellPage>('rdp_powershell_view', { name, ...(after === null ? {} : { after }), ...(limit === null ? {} : { limit }), ...on(core) }),
  /** Starts PowerShell, also in the place of one that runs or hangs; answers when it runs (up to 25 s and more). It types into
   *  the desktop, so this and the next two need the person's control (`session_failed`, kind `not_paused`). */
  rdpPowershellStart: (name: string, core?: string | null) => invoke<null>('rdp_powershell_start', { name, ...on(core) }),
  rdpPowershellRun: (name: string, command: string, core?: string | null) => invoke<{ job: string }>('rdp_powershell_run', { name, command, ...on(core) }),
  /** `value` goes to Rust and nowhere else; it becomes the SecureString `$variable`, with `account` a PSCredential. */
  rdpPowershellPassword: (name: string, variable: string, account: string | null, value: string, core?: string | null) =>
    invoke<null>('rdp_powershell_password', { name, variable, ...(account ? { account } : {}), value, ...on(core) }),
  consolePromptsPending: (core?: string | null) => invoke<ConsolePromptsView>('console_prompts_pending', on(core)),
  /** `value` only with `choice: 'text'` (the password, which may be empty); it goes to Rust and nowhere else. */
  consolePromptAnswer: (id: number, choice: 'text' | 'cancel', value?: string, core?: string) => invoke<void>('console_prompt_answer', { id, choice, value, ...on(core) }),
  secretPromptsPending: (core?: string | null) => invoke<SecretPromptsView>('secret_prompts_pending', on(core)),
  /** `allow` lets the values pass in the prompts of that conversation until it ends; the person sends the prompt again. Errors:
   *  `prompt_not_found` (answered, replaced, or the conversation ended), `prompt_not_recorded` (nothing was allowed, the question stays). */
  secretPromptAnswer: (id: number, choice: 'allow' | 'keep_blocked', core?: string) => invoke<void>('secret_prompt_answer', { id, choice, ...on(core) }),
  /** The ports now: no event tells about an adapter that appears or disappears, so ask again while the list is open. */
  serialPorts: (core?: string | null) => invoke<SerialPorts>('serial_ports', on(core)),
  consoleOpen: (a: ConsoleOpen, cols: number, rows: number, core?: string | null) => invoke<ConsoleOpened>('user_console_open', { ...a, cols, rows, ...on(core) }),
  /** The terminal of a console for a tab; then the `terminal_*` commands. */
  consoleSessionView: (name: string, core?: string | null) => invoke<SessionViewOpened>('console_session_view', { name, ...on(core) }),
  consoleSessionPause: (name: string, core?: string | null) => invoke<void>('console_session_pause', { name, ...on(core) }),
  consoleSessionResume: (name: string, core?: string | null) => invoke<void>('console_session_resume', { name, ...on(core) }),
  consoleSessionTakeover: (name: string, conversation: string, core?: string | null) => invoke<string | null>('console_session_takeover', { name, conversation, ...on(core) }),
  consoleSessionDisconnect: (name: string, core?: string | null) => invoke<void>('console_session_disconnect', { name, ...on(core) }),
  /** Sends a BREAK; only while the person may type. */
  consoleSessionBreak: (name: string, core?: string | null) => invoke<void>('console_session_break', { name, ...on(core) }),
  vncPromptsPending: (core?: string | null) => invoke<VncPromptsView>('vnc_prompts_pending', on(core)),
  /** `value` only with `choice: 'text'` (the password); it goes to Rust and nowhere else. */
  vncPromptAnswer: (id: number, choice: VncChoice, value?: string, core?: string) => invoke<void>('vnc_prompt_answer', { id, choice, value, ...on(core) }),
  /** The user takes control of a VNC session: the agents' input is refused until the user gives it back. */
  vncSessionPause: (name: string, core?: string | null) => invoke<void>('vnc_session_pause', { name, ...on(core) }),
  vncSessionResume: (name: string, core?: string | null) => invoke<void>('vnc_session_resume', { name, ...on(core) }),
  /** Gives the session's lease to one of the window's agents; returns the previous holder's short id. */
  vncSessionTakeover: (name: string, conversation: string, core?: string | null) => invoke<string | null>('vnc_session_takeover', { name, conversation, ...on(core) }),
  /** Ends the session and its SSH tunnel. */
  vncSessionDisconnect: (name: string, core?: string | null) => invoke<void>('vnc_session_disconnect', { name, ...on(core) }),
  // The VNC view (src-tauri/src/vnc_view.rs): the same frames and input as RDP, the commands named `vnc_view_*`.
  vncViewOpen: (name: string, onFrame: Channel<RdpViewMessage>, core?: string | null) => invoke<RdpViewOpened>('vnc_view_open', { name, onFrame, ...on(core) }),
  vncViewAck: (view: number, count: number, core?: string | null) => invoke<void>('vnc_view_ack', { view, count, ...on(core) }),
  vncViewClose: (view: number, core?: string | null) => invoke<void>('vnc_view_close', { view, ...on(core) }),
  vncViewInput: (name: string, events: RdpInput[], core?: string | null) => invoke<number>('vnc_view_input', { name, events, ...on(core) }),
  // The web sessions (src-tauri/src/web.rs, web_prompts.rs, web_view.rs): the same view and input as VNC, plus the
  // questions, the window's own drop-down list, the answers to script dialogs and the user's navigation.
  webPromptsPending: (core?: string | null) => invoke<WebPromptsView>('web_prompts_pending', on(core)),
  /** `value` (and `account` for HTTP authentication) only with `choice: 'text'`; they go to Rust and nowhere else. */
  webPromptAnswer: (id: number, choice: WebChoice, value?: string, account?: string, core?: string) =>
    invoke<void>('web_prompt_answer', { id, choice, value, account, ...on(core) }),
  webSessionPause: (name: string, core?: string | null) => invoke<void>('web_session_pause', { name, ...on(core) }),
  webSessionResume: (name: string, core?: string | null) => invoke<void>('web_session_resume', { name, ...on(core) }),
  webSessionTakeover: (name: string, conversation: string, core?: string | null) => invoke<string | null>('web_session_takeover', { name, conversation, ...on(core) }),
  /** Ends the session: the browser closes and its profile (cookies, the login) is removed. */
  webSessionDisconnect: (name: string, core?: string | null) => invoke<void>('web_session_disconnect', { name, ...on(core) }),
  webViewOpen: (name: string, onFrame: Channel<RdpViewMessage>, core?: string | null) => invoke<RdpViewOpened>('web_view_open', { name, onFrame, ...on(core) }),
  webViewAck: (view: number, count: number, core?: string | null) => invoke<void>('web_view_ack', { view, count, ...on(core) }),
  webViewClose: (view: number, core?: string | null) => invoke<void>('web_view_close', { view, ...on(core) }),
  webViewInput: (name: string, events: RdpInput[], core?: string | null) => invoke<number>('web_view_input', { name, events, ...on(core) }),
  /** The page's viewport in CSS pixels (the panel's size). */
  webViewResize: (name: string, width: number, height: number, core?: string | null) => invoke<void>('web_view_resize', { name, width, height, ...on(core) }),
  webSelectOptions: (name: string, core?: string | null) => invoke<WebSelect | null>('web_select_options', { name, ...on(core) }),
  webSelectChoose: (name: string, reference: string, index: number, core?: string | null) => invoke<void>('web_select_choose', { name, reference, index, ...on(core) }),
  /** `text` only for `prompt`; it is not recorded. */
  webDialogAnswer: (name: string, accept: boolean, text?: string, core?: string | null, number?: number) => invoke<void>('web_dialog_answer', { name, accept, text, ...(number === undefined ? {} : { number }), ...on(core) }),
  webStatus: () => invoke<WebStatus>('web_status'),
  // Files over the link (src-tauri/src/files.rs, work package 9.11): `transfer` is a name the page gives the transfer;
  // its progress is the event `file-transfer`. The dialogs that choose `path` and `dest` are the page's (9.11b).
  /** Sends the file at `path` to the web session (`session`) of the core, for its question `file_chooser`. */
  filesPut: (transfer: string, session: string, path: string, core?: string | null) => invoke<FilePut>('files_put', { transfer, session, path, ...on(core) }),
  /** Fetches the kept download `id` of the web session into the file `dest`; an existing `dest` is refused unless `overwrite`. */
  filesGet: (transfer: string, session: string, id: string, dest: string, overwrite?: boolean, core?: string | null) =>
    invoke<FileGot>('files_get', { transfer, session, id, dest, overwrite, ...on(core) }),
  filesCancel: (transfer: string, core?: string | null) => invoke<{ cancelled: boolean }>('files_cancel', { transfer, ...on(core) }),
  /** Answers a `file_chooser` question with the uploads (`filesPut` results); an empty list refuses it. */
  webFilesAnswer: (id: number, uploads: string[], core?: string | null) => invoke<void>('web_files_answer', { id, uploads, ...on(core) }),
  /** Answers a `download` question: keep it (it is then fetched with `filesGet`) or not. */
  webDownloadAnswer: (id: number, keep: boolean, core?: string | null) => invoke<void>('web_download_answer', { id, keep, ...on(core) }),
  webDownloads: (session: string, core?: string | null) => invoke<WebDownload[]>('web_downloads', { session, ...on(core) }),
  // The clipboard text of remote desktops, both ways (the core's commands: the text passes secret detection on its way
  // to a session; `clipboard_secret`, `clipboard_too_large` and, for RDP and VNC, `session_failed` kind `not_paused`
  // refuse it).
  rdpClipboardSet: (name: string, text: string, core?: string | null) => invoke<ClipboardSent>('rdp_clipboard_set', { name, text, ...on(core) }),
  rdpClipboardGet: (name: string, core?: string | null) => invoke<{ text: string | null }>('rdp_clipboard_get', { name, ...on(core) }),
  vncClipboardSet: (name: string, text: string, core?: string | null) => invoke<ClipboardSent>('vnc_clipboard_set', { name, text, ...on(core) }),
  vncClipboardGet: (name: string, core?: string | null) => invoke<{ text: string | null }>('vnc_clipboard_get', { name, ...on(core) }),
  displayClipboardSet: (name: string, text: string, core?: string | null) => invoke<ClipboardSent>('display_clipboard_set', { name, text, ...on(core) }),
  displayClipboardGet: (name: string, core?: string | null) => invoke<{ text: string | null }>('display_clipboard_get', { name, ...on(core) }),
  /** The text the person just copied in a web session's page, once; `null` when there is none. `clipboard_too_large`, and
   *  `session_failed` kind `not_paused`. The way to the page is the input event `paste`. */
  webClipboardGet: (name: string, core?: string | null) => invoke<{ text: string | null }>('web_clipboard_get', { name, ...on(core) }),
  /** The PNG picture of the element a held web call is about. */
  approvalPicture: (id: string, core?: string) => invoke<ArrayBuffer>('approval_picture', { id, ...on(core) }),
  // The user's own navigation while in control (work package job-z9y; refused with `not_in_control` otherwise).
  webTabs: (name: string, core?: string | null) => invoke<WebTabs>('web_tabs', { name, ...on(core) }),
  webUserNavigate: (name: string, url: string, core?: string | null) => invoke<void>('web_user_navigate', { name, url, ...on(core) }),
  webUserBack: (name: string, core?: string | null) => invoke<void>('web_user_back', { name, ...on(core) }),
  webUserTabSelect: (name: string, tab: string, core?: string | null) => invoke<void>('web_user_tab_select', { name, tab, ...on(core) }),
  webUserTabClose: (name: string, tab: string, core?: string | null) => invoke<void>('web_user_tab_close', { name, tab, ...on(core) }),
  webUserTabNew: (name: string, url: string | null, core?: string | null) => invoke<void>('web_user_tab_new', { name, url, ...on(core) }),
  auditPage: (filter: AuditFilter, before: number | null, limit: number, after: number | null) =>
    invoke<AuditPage>('audit_page', { filter, before, limit, after }),
  auditFacets: (workspace?: string) => invoke<AuditFacets>('audit_facets', workspace ? { workspace } : undefined),
  auditVerify: () => invoke<AuditVerify>('audit_verify'),
  syncStatus: () => invoke<SyncView>('sync_status'),
  syncSendNow: () => invoke<SyncView>('sync_send_now'),
  incidentsList: (filter: 'open' | 'all', workspace?: string) => invoke<IncidentsList>('incidents_list', { filter, ...(workspace ? { workspace } : {}) }),
  incidentsCounts: () => invoke<IncidentCounts>('incidents_counts'),
  incidentConfirm: (id: string) => invoke<Incident>('incident_confirm', { id }),
  incidentDismiss: (id: string) => invoke<Incident>('incident_dismiss', { id }),
  /** The original lines of an open incident; the core records in the audit log that the person looked, once per incident.
   *  An older core does not know it and refuses. */
  incidentEvidence: (id: string, core?: string) => invoke<IncidentEvidence>('incident_evidence', { id, ...on(core) }),
  /** Takes back the decision made at `decidedAt` (the incident's `state.at`); the incident is open again. Errors:
   *  `incident_not_found`, `incident_decision_changed` (taken back already, or decided again since). */
  incidentReopen: (id: string, decidedAt: string) => invoke<Incident>('incident_reopen', { id, decidedAt }),
  toolsStatus: () => invoke<ToolsStatus>('tools_status'),
  /** Starts the tools again; refused with `login_required` without a login, a no-op while they run. */
  toolsRetry: () => invoke<ToolsStatus>('tools_retry'),
  // The display sessions of the core: the view (src-tauri/src/views.rs), the size of the desktop (the core's
  // `display_resize`) and the place the session is shown in, a tab or a separate window (src-tauri/src/display_windows.rs).
  /** The display sessions of the core (read once; the event `display_sessions` carries the whole list after a change). */
  displaySessions: (core?: string | null) => invoke<DisplayView[]>('display_sessions', on(core)),
  displayViewOpen: (name: string, onFrame: Channel<RdpViewMessage>, core?: string | null) => invoke<RdpViewOpened>('display_view_open', { name, onFrame, ...on(core) }),
  displayViewAck: (view: number, count: number, core?: string | null) => invoke<void>('display_view_ack', { view, count, ...on(core) }),
  displayViewClose: (view: number, core?: string | null) => invoke<void>('display_view_close', { view, ...on(core) }),
  displayViewInput: (name: string, events: RdpInput[], core?: string | null) => invoke<number>('display_view_input', { name, events, ...on(core) }),
  /** Sets the session's desktop to the size of its program (64 to 8192 each way); the views follow with a `size` message. */
  displayResize: (name: string, width: number, height: number, core?: string | null) => invoke<{ width: number; height: number }>('display_resize', { name, width, height, ...on(core) }),
  /** Shows the session in a tab or a window; without `place` the program's remembered choice decides, else a tab. */
  displayOpen: (name: string, program: string, place?: DisplayPlace, size?: { width: number; height: number }, core?: string | null) =>
    invoke<DisplayShown>('display_open', { name, program, place, ...size, ...on(core) }),
  /** Moves a shown session to a tab or a window; the choice is remembered for its program. */
  displayMove: (name: string, to: DisplayPlace, size?: { width: number; height: number }, core?: string | null) => invoke<DisplayShown>('display_move', { name, to, ...size, ...on(core) }),
  /** The place remembered for a program, `null` when there is none. */
  displayChoice: (program: string) => invoke<DisplayPlace | null>('display_choice', { program }),
  displayChoiceSet: (program: string, place: DisplayPlace) => invoke<void>('display_choice_set', { program, place }),
  /** The sessions that are shown now (read once; `DISPLAY_PLACE_EVENT` follows). */
  displayPlaces: () => invoke<DisplayShown[]>('display_places'),
  /** The page closed the session's tab: `displayPlaces` forgets it (a session in a separate window is not touched). */
  displayTabClosed: (name: string, core?: string | null) => invoke<void>('display_tab_closed', { name, ...on(core) }),
  /** Gives the session's separate window the size of its desktop (logical pixels). */
  displayWindowFit: (name: string, width: number, height: number, core?: string | null) => invoke<void>('display_window_fit', { name, width, height, ...on(core) }),
  /** The session a separate window shows (asked by the window's own page). */
  displayWindowInfo: () => invoke<DisplayShown>('display_window_info'),
}

/** A program started in a display session (`display_sessions` of the core). */
export interface DisplayProgram {
  /** The core's terminal of the program. */
  terminal: string
  /** The executable's file name; empty when the command names none. */
  program: string
}

/** A display session of a core: a desktop the core owns for the programs with a graphical interface of a conversation
 * (its agent's) or of the person (their terminals). */
export interface DisplayView {
  /** Set by the page: session names are each core's own. */
  core?: string
  name: string
  owner: 'person' | 'conversation'
  /** The conversation's id, for a conversation's display session. */
  conversation: string | null
  /** The display as programs name it (`:5`). */
  display: string
  width: number
  height: number
  /** `disconnected` while the source's desktop is gone (a disconnected or locked Windows session); `window_here` while the
   *  PartnerIT window runs on the desktop of an agent's session, until that window is closed (its views and input answer
   *  `display_window_here`; unlocking or connecting the session does not help). */
  state: 'active' | 'disconnected' | 'window_here'
  started_ms: number
  /** The programs started in it: the core's terminal and the executable's file name. */
  programs: DisplayProgram[]
  /** Whether a program has a window on the display; null or absent when the core cannot tell. */
  windows?: 'none' | 'some' | null
  /** The programs with a window that run now. Absent from an older core. */
  running?: { program: string; terminal: string | null }[]
  /** The agent of this display has ended and its programs run on (agent-programs.ts): `kept` once the person left them
   *  running; the display is then the person's. */
  left?: { cli: AgentCli; conversation: string; ended_ms: number; kept: boolean } | null
}

/** Where a display session is shown. */
export type DisplayPlace = 'tab' | 'window'

/** A display session and where it is shown; `place` is `none` in the event that says its window was closed. */
export interface DisplayShown {
  core: string
  name: string
  /** The program's name (its file name): the key of the remembered choice. */
  program: string
  place: DisplayPlace | 'none'
  /** The label of the separate window. */
  window: string | null
}

/** The event of a change of place, to every window of the application; its payload is a `DisplayShown`. */
export const DISPLAY_PLACE_EVENT = 'display-place'

// ---- Tabs in windows of their own (src-tauri/src/tab_windows.rs; the order of the steps is written there and followed by
// tab-windows.ts) ----

/** What a tab of a window shows. A display session is not one of them: `displayMove` moves it. */
export type TabKind = 'terminal' | 'agent' | 'session_view' | 'person' | 'rdp' | 'vnc' | 'web'

/** What a window needs to build a tab again. Kinds, ids and names only: never a title that a program set, text of a session
 *  or anything typed (the window process refuses unknown fields). */
export interface TabData {
  kind: TabKind
  /** The core's id on the list of cores. */
  core: string
  /** The core's address of the terminal; every tab but a desktop has one (`tab_not_ready` while it starts). */
  terminal?: string | null
  /** The session's name: a desktop, a session's view, the person's own session. */
  session?: string | null
  /** What `session` of a terminal's tab names. */
  of?: 'ssh' | 'console' | null
  /** An agent's CLI. */
  agent?: AgentCli | null
  /** The host the person's own session was opened to. */
  host?: string | null
  /** The name the person gave the tab (at most 200 characters). */
  name?: string | null
  /** The tab's number in the window it was opened in. */
  number?: number | null
}

/** An open offer of a tab to a window. */
export interface TabOffer {
  offer: number
  /** The label of the window it is offered to. */
  to: string
  /** Where in that window's strip it was dropped; the end when null. */
  index: number | null
}

/** A tab the window process knows, and the window that owns it. A tab that never left the main window is not known to it. */
export interface PlacedTab {
  id: string
  /** The label of the owner: `main` or `tab-<n>`. */
  window: string
  /** Grows with every change of owner. */
  generation: number
  tab: TabData
  offer: TabOffer | null
}

/** A tab changed windows (`TAB_PLACE_EVENT`, to every window). */
export interface TabPlaceChange extends PlacedTab {
  from: string
  /** `window_closed`: its window was closed by its frame; the main window owns the tab now and builds it. */
  why: 'moved' | 'window_closed'
  index: number | null
}

/** An offer ended and the tab is where it was (`TAB_OFFER_ENDED_EVENT`, to every window). */
export interface TabOfferEnded {
  id: string
  offer: number
  to: string
  /** The window that still owns the tab. */
  window: string
  why: 'refused' | 'timeout' | 'window_closed' | 'replaced' | 'tab_closed'
  /** The refusing window's error code. */
  code: string | null
}

/** Where a released tab goes: a window's label, `new`, or null (it stays). */
export interface TabDropped {
  to: string | null
  /** It was released on that window's strip, at `index`. */
  strip: boolean
  index: number | null
}

/** The questions that one window asks at a time, by the queue of their answers. */
export type QuestionQueue = 'ssh' | 'rdp' | 'vnc' | 'console' | 'web' | 'sessions' | 'approvals'

export const TAB_PLACE_EVENT = 'tab-place'
/** A tab is offered: `PlacedTab` with its `offer`; the window named in `offer.to` answers. */
export const TAB_OFFER_EVENT = 'tab-offer'
export const TAB_OFFER_ENDED_EVENT = 'tab-offer-ended'
/** The window process does not know the tab any more (closed, or its only offer ended): `{ id }`, to every window. */
export const TAB_GONE_EVENT = 'tab-gone'
/** A tab is being dragged, or not any more: `{ from, active }`. */
export const TAB_DRAG_EVENT = 'tab-drag'
/** To the main window: a tab window closed a terminal whose core was not linked, `{ core, terminal }`. */
export const TAB_CLOSE_EVENT = 'tab-close-undelivered'

export const tabWindowsApi = {
  /** The calling window's label and every known tab: those it owns are to be built, those offered to it accepted. */
  state: () => invoke<{ window: string; tabs: PlacedTab[] }>('tab_window_state'),
  /** Offers a tab of this window to another: `new`, or an open window's label (`main` docks it). It stays here until taken. */
  move: (tab: TabData, to: string, options: { index?: number | null; title?: string; at?: 'pointer' | 'beside'; width?: number; height?: number } = {}) => invoke<PlacedTab>('tab_move', { tab, to, ...options }),
  /** Takes an offered tab: from the answer on this window owns it, and only then may it open the terminal or the view. */
  accept: (id: string, offer: number) => invoke<PlacedTab>('tab_accept', { id, offer }),
  refuse: (id: string, offer: number, code?: string) => invoke<void>('tab_refuse', { id, offer, code }),
  /** This window closed the tab; `undelivered` when its `terminal_close` did not reach the core. */
  closed: (id: string, undelivered = false) => invoke<void>('tab_closed', { id, undelivered }),
  setName: (id: string, name: string | null) => invoke<void>('tab_name_set', { id, name }),
  /** The title of this tab window: the name of the tab it shows. */
  setTitle: (title: string) => invoke<void>('tab_window_title', { title }),
  focus: (window: string) => invoke<void>('tab_window_focus', { window }),
  drag: (active: boolean) => invoke<void>('tab_drag', { active }),
  dragHere: (strip: boolean, index: number | null) => invoke<void>('tab_drag_here', { strip, index }),
  drop: (outside: boolean) => invoke<TabDropped>('tab_drop', { outside }),
  /** Whether this window asks the question; if not, which window does. */
  claim: (queue: QuestionQueue, id: number | string, tab?: string | null, core?: string | null) => invoke<{ mine: boolean; window: string }>('question_claim', { queue, id, tab, ...on(core) }),
  release: (queue: QuestionQueue, id: number | string, core?: string | null) => invoke<void>('question_release', { queue, id, ...on(core) }),
}

// ---- The Windows session of a WSS core, opened over Remote Desktop (src-tauri/src/windows_session.rs) -------------
// A Windows core linked over WSS runs in the account's console session; while that session is locked or disconnected,
// its display sessions answer `display_session_disconnected`. On Windows Pro the window can open the session over
// Remote Desktop (no picture), so the display sessions work again. The certificate and the password are asked as the
// window's RDP questions under the core's id (`rdp-prompts`, RdpPromptDialog.vue). windows-session.ts keeps the state.

/** The dialog of Windows that holds a logon (`LogonNotice` of the RDP client). */
export type WindowsSessionHeld = 'session_contention' | 'session_busy' | 'disconnect_refused' | 'reconnection'

/** The state of a core's Remote Desktop connection to its Windows session. */
export type WindowsSessionStateName = 'opening' | 'open' | 'closed'

/**
 * Why a connection closed: `closed_by_person`, `no_display_sessions` (two reads in a row without display sessions),
 * `core_unreachable` (no answer for 120 s), `core_removed` (the core left the list), `connection_ended` (someone signed
 * in at the computer, or the computer ended it).
 */
export type WindowsSessionCloseReason = 'closed_by_person' | 'no_display_sessions' | 'core_unreachable' | 'core_removed' | 'connection_ended'

/**
 * The state (`windows_session_state`) and each change of it (the event `windows-session`). A connection that did not
 * open is `closed` with the error's code as its `reason` (`windows_session_rdp_unreachable`, `rdp_auth_failed`,
 * `rdp_cancelled`, ...) and its English detail.
 */
export interface WindowsSessionState {
  state: WindowsSessionStateName
  reason?: string | null
  detail?: string | null
  /** While open: how long it has been open. */
  open_ms?: number
  /**
   * While `opening`: the dialog of Windows that holds the logon because another account is signed in at the computer
   * (the connection shows no picture, so nobody sees the dialog); `detail` then says in English what Windows asks. The
   * state stays `opening` until the dialog is over; if it is not, the connection closes with `reason`
   * `rdp_logon_held`.
   */
  held?: WindowsSessionHeld
  /** The Remote Desktop address the session is opened at (every event of a change carries it). */
  host?: string
  port?: number
}

/** The event of every change of a core's connection (`listenCore`). */
export const WINDOWS_SESSION_EVENT = 'windows-session'

export const windowsSessionApi = {
  /**
   * Opens the core's Windows session; resolves once it is open (an open one is kept as it is). Errors:
   * `windows_session_not_needed`, `windows_session_wss_only`, `windows_session_opening`,
   * `windows_session_rdp_unreachable` (`{host, port, detail}`), and the codes of an RDP logon (`rdp_auth_failed`,
   * `rdp_cancelled`, `rdp_logon_held`, `rdp_logon_ended`, ...).
   */
  open: (core: string) => invoke<WindowsSessionState>('windows_session_open', { coreId: core }),
  /** Ends the core's connection: `closed` says whether one was open. */
  close: (core: string) => invoke<{ closed: boolean }>('windows_session_close', { coreId: core }),
  /**
   * Cancels an opening that is running (it waits for the person's certificate or password answer, or for the logon):
   * `cancelled` says whether one was. The `open` call that started it rejects with `rdp_cancelled`, and the event
   * `windows-session` says `closed` with that reason.
   */
  cancel: (core: string) => invoke<{ cancelled: boolean }>('windows_session_cancel', { coreId: core }),
  state: (core: string) => invoke<WindowsSessionState>('windows_session_state', { coreId: core }),
}

export { Channel }
