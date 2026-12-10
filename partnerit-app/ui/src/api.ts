// Typed wrappers of the Rust commands (src-tauri/src/terminals.rs). Errors from Rust are `{ code, data }`; the page
// translates the code (see `errorText`).
import { Channel, invoke } from '@tauri-apps/api/core'

export interface ApiError {
  code: string
  data?: Record<string, unknown> | null
}

export type Screen = 'starting' | 'mode_choice' | 'login' | 'workspace'

/** How the application works: without a server and a login, or with the organisation's server. */
export type WorkMode = 'standalone' | 'server'

/** The work mode in force (src-tauri/src/auth.rs). */
export interface WorkModeState {
  /** Null while nothing is chosen: the screen is then `mode_choice`. */
  value: WorkMode | null
  source: 'environment' | 'file' | 'none'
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
  account: { id: string; roles: string[] } | null
  /** Why the user is on the login screen: `login.notice.<code>`. */
  notice: string | null
  /** A failed renewal: `login.status.<code>`. */
  status: string | null
  /** New work is refused until the ticket is renewed; open terminals go on. */
  work_paused: boolean
  login_waiting: boolean
  /** The last login ended in this error: `login.error.<code>`. */
  login_error: string | null
  server: { url: string | null; source: 'environment' | 'file' | 'none'; error: string | null; editable: boolean }
  /** False when the system key store is not used: the user logs in at every start. */
  persistent_store: boolean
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
  id: number
  /** `host_key_unknown`, `password`, `su_password`, ... */
  kind: string
  /** The question as `ssh` gave it, untranslated. */
  text: string
  session: string
  purpose: string
  fingerprint: string | null
  /** Answered with buttons, not with a text field. */
  yes_no: boolean
  host_key: boolean
}

export interface PromptNotice {
  id: number
  text: string
  session: string
  purpose: string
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
  id: string
  command: string
  origin: HoldOrigin
  forced: boolean
  measuring: boolean
  summary: string
  /** Time left when the view was sent; the page counts down. */
  remaining_ms: number
  sections: HoldSection[]
}

export type AgentCli = 'claude' | 'copilot'

/** One agent launch (src-tauri/src/agents.rs). Never a credential or text of the agent's conversation. */
export interface AgentView {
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
  /** The session-start hook reported to the application. */
  hooks: boolean
  /** The application's MCP server was initialised with this launch's token. */
  tools: boolean
  /** An ended launch leaves the list; true only in a view taken while it ends. */
  ended: boolean
  /** The application's tools this launch called. */
  used: string[]
}

/**
 * Payload of the `agent_ended` event (src-tauri/src/agents.rs): the program of an agent's tab ended by itself (the user
 * typed `/exit`, the CLI crashed). Sent once, after the launch has ended, before the `agents` event that no longer lists
 * it; never when the user closed the tab or the login ended.
 */
export interface AgentEnded {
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
  /** `127.0.0.1:<port>` on this machine. */
  local: string
  /** `host:port` as the SSH host sees it. */
  remote: string
}

/**
 * One remote session of the window (src-tauri/src/sessions.rs). Rows are keyed by `kind` and `name`: an SSH and an RDP
 * session may share a name, and a VNC session and its SSH tunnel always do.
 */
export interface SessionRow {
  /** `ssh`: the `session_*` commands act on it; `rdp`: the `rdp_session_*` and `rdp_view_*` commands; `vnc`: the
   * `vnc_session_*` and `vnc_view_*` commands; `tunnel`: the SSH tunnel of the VNC session of the same name, no
   * commands (it ends with its session). */
  kind: 'ssh' | 'rdp' | 'vnc' | 'tunnel'
  name: string
  /** SSH: `user@host:port` as typed; RDP: `host:port`. */
  target: string
  /** SSH: the machine's own name; RDP: the name in the server's certificate, else the address. */
  host: string
  /** The names of the systems the host belongs to, in the order they were added (a host may be in several). */
  systems: string[]
  /** `systems` is not empty. */
  system_assigned: boolean
  /** SSH: the account the shell runs as; RDP: the account the agent named (`DOMAIN\account` for a domain account). */
  account: string
  phase: 'connecting' | 'ready' | 'closed'
  /** SSH: READY, BUSY, BLOCKED, CONNECTING, CLOSED; RDP and VNC: READY, PAUSED (someone took control from the agents),
   * ENDED; a tunnel: OPEN. */
  state: 'READY' | 'BUSY' | 'BLOCKED' | 'CONNECTING' | 'CLOSED' | 'PAUSED' | 'ENDED' | 'OPEN'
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
}

/** One RDP question (src-tauri/src/rdp_prompts.rs). Public data only: never a password. */
export interface RdpQuestion {
  id: number
  kind: 'certificate_unknown' | 'certificate_changed' | 'password'
  /** The RDP session's name (`ai-...`). */
  session: string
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
  /** `password` only: the account the agent named, shown but not editable. */
  account: string | null
  /** `password` only; absent for a local account. */
  domain: string | null
}

export interface RdpPromptsView {
  questions: RdpQuestion[]
}

export type RdpChoice = 'accept' | 'reject' | 'text' | 'cancel'

/** One VNC question (src-tauri/src/vnc_prompts.rs). Public data only: never a password. */
export interface VncQuestion {
  id: number
  /** `password`: classic VNC authentication (only the first 8 characters count); `apple_account`: an Apple Remote
   * Desktop server, which may take a macOS account's password or fall back to a VNC password. */
  kind: 'password' | 'apple_account'
  /** The VNC session's name (`ai-...`). */
  session: string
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
  | 'login_ended'
  | 'window_closed'
  | 'server_ended'
  | 'taken_over'
  | 'network_lost'
  | 'connection_closed'
  | 'failed'
  | 'ended'

/** JSON messages on a desktop view's channel; the rectangles arrive as `ArrayBuffer`. */
export type RdpViewControl =
  | { type: 'size'; width: number; height: number }
  | { type: 'pointer'; x: number; y: number; visible: boolean }
  | { type: 'closed'; code: DesktopEndCode; reason: string }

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
  | { type: 'combo'; name: string }

export interface KeyRange {
  key: string
  from: number
  to: number | null
}

/** The filters of the audit view (src-tauri/src/audit_view.rs). An empty field selects everything. */
export interface AuditFilter {
  conversation: string | null
  /** Session names: a record matches when its `data.session` (or its `session` key) is one of them. */
  sessions: string[]
  /** Incarnations of session keys, which restart with every login: the records with that key in that span. */
  key_ranges: KeyRange[]
  kinds: string[]
  outcomes: string[]
  text: string | null
  /** RFC 3339, UTC, as the records write their time. */
  from: string | null
  to: string | null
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
  sessions: { name: string; named: boolean; ranges: KeyRange[] }[]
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
  cli: 'claude' | 'copilot' | null
}

export interface IncidentCounts {
  open: number
  total: number
  revision: number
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
}

/** Turns whatever was thrown into an `ApiError`. */
export function asApiError(e: unknown): ApiError {
  if (e && typeof e === 'object' && 'code' in e && typeof (e as ApiError).code === 'string') return e as ApiError
  return { code: 'unknown', data: { detail: String(e) } }
}

export const api = {
  appState: () => invoke<AppState>('app_state'),
  loginStart: () => invoke<void>('login_start'),
  loginCancel: () => invoke<void>('login_cancel'),
  logout: () => invoke<void>('logout'),
  serverUrlSet: (url: string) => invoke<void>('server_url_set', { url }),
  /** Ends every terminal, session and agent and restarts the application in the mode: a normal build does not answer. */
  workModeSet: (mode: WorkMode) => invoke<void>('work_mode_set', { mode }),
  coreReady: () => invoke<void>('core_ready'),
  open: (request: OpenRequest) => invoke<{ id: string }>('terminal_open', { request }),
  subscribe: (id: string, onData: Channel<StreamMessage>) =>
    invoke<{ subscription: number }>('terminal_subscribe', { id, onData }),
  ack: (id: string, subscription: number, count: number) => invoke<void>('terminal_ack', { id, subscription, count }),
  input: (id: string, data: string) => invoke<void>('terminal_input', { id, data }),
  resize: (id: string, cols: number, rows: number) => invoke<void>('terminal_resize', { id, cols, rows }),
  close: (id: string) => invoke<void>('terminal_close', { id }),
  list: () => invoke<TerminalInfo[]>('terminal_list'),
  promptsPending: () => invoke<PromptsView>('prompts_pending'),
  /** `value` only with `choice: 'text'`; it goes to Rust and nowhere else. */
  promptAnswer: (id: number, choice: PromptChoice, value?: string) => invoke<void>('prompt_answer', { id, choice, value }),
  promptNoticeDismiss: (id: number) => invoke<void>('prompt_notice_dismiss', { id }),
  approvalsPending: () => invoke<HoldView[]>('approvals_pending'),
  approvalDecide: (id: string, decision: 'approve' | 'cancel') => invoke<void>('approval_decide', { id, decision }),
  agentStart: (request: AgentStartRequest) => invoke<AgentView>('agent_start', { request }),
  agentsList: () => invoke<AgentView[]>('agents_list'),
  sessionsList: () => invoke<SessionRow[]>('sessions_list'),
  sessionPause: (name: string) => invoke<void>('session_pause', { name }),
  sessionResume: (name: string) => invoke<void>('session_resume', { name }),
  sessionDisconnect: (name: string) => invoke<void>('session_disconnect', { name }),
  sessionView: (name: string) => invoke<SessionViewOpened>('session_view', { name }),
  rdpPromptsPending: () => invoke<RdpPromptsView>('rdp_prompts_pending'),
  /** `value` only with `choice: 'text'` (the password); it goes to Rust and nowhere else. */
  rdpPromptAnswer: (id: number, choice: RdpChoice, value?: string) => invoke<void>('rdp_prompt_answer', { id, choice, value }),
  /** The user takes control of an RDP session: the agents' input is refused until the user gives it back. */
  rdpSessionPause: (name: string) => invoke<void>('rdp_session_pause', { name }),
  rdpSessionResume: (name: string) => invoke<void>('rdp_session_resume', { name }),
  /** Gives the session's lease to one of the window's agents; returns the previous holder's short id. */
  rdpSessionTakeover: (name: string, conversation: string) => invoke<string | null>('rdp_session_takeover', { name, conversation }),
  rdpSessionDisconnect: (name: string) => invoke<void>('rdp_session_disconnect', { name }),
  rdpViewOpen: (name: string, onFrame: Channel<RdpViewMessage>) => invoke<RdpViewOpened>('rdp_view_open', { name, onFrame }),
  rdpViewAck: (view: number, count: number) => invoke<void>('rdp_view_ack', { view, count }),
  rdpViewClose: (view: number) => invoke<void>('rdp_view_close', { view }),
  /** Refused (`session_failed`, kind `not_paused`) unless the user has control; returns how many events were skipped. */
  rdpViewInput: (name: string, events: RdpInput[]) => invoke<number>('rdp_view_input', { name, events }),
  vncPromptsPending: () => invoke<VncPromptsView>('vnc_prompts_pending'),
  /** `value` only with `choice: 'text'` (the password); it goes to Rust and nowhere else. */
  vncPromptAnswer: (id: number, choice: VncChoice, value?: string) => invoke<void>('vnc_prompt_answer', { id, choice, value }),
  /** The user takes control of a VNC session: the agents' input is refused until the user gives it back. */
  vncSessionPause: (name: string) => invoke<void>('vnc_session_pause', { name }),
  vncSessionResume: (name: string) => invoke<void>('vnc_session_resume', { name }),
  /** Gives the session's lease to one of the window's agents; returns the previous holder's short id. */
  vncSessionTakeover: (name: string, conversation: string) => invoke<string | null>('vnc_session_takeover', { name, conversation }),
  /** Ends the session and its SSH tunnel. */
  vncSessionDisconnect: (name: string) => invoke<void>('vnc_session_disconnect', { name }),
  // The VNC view (src-tauri/src/vnc_view.rs): the same frames and input as RDP, the commands named `vnc_view_*`.
  vncViewOpen: (name: string, onFrame: Channel<RdpViewMessage>) => invoke<RdpViewOpened>('vnc_view_open', { name, onFrame }),
  vncViewAck: (view: number, count: number) => invoke<void>('vnc_view_ack', { view, count }),
  vncViewClose: (view: number) => invoke<void>('vnc_view_close', { view }),
  vncViewInput: (name: string, events: RdpInput[]) => invoke<number>('vnc_view_input', { name, events }),
  auditPage: (filter: AuditFilter, before: number | null, limit: number, after: number | null) =>
    invoke<AuditPage>('audit_page', { filter, before, limit, after }),
  auditFacets: () => invoke<AuditFacets>('audit_facets'),
  auditVerify: () => invoke<AuditVerify>('audit_verify'),
  syncStatus: () => invoke<SyncView>('sync_status'),
  syncSendNow: () => invoke<SyncView>('sync_send_now'),
  incidentsList: (filter: 'open' | 'all') => invoke<IncidentsList>('incidents_list', { filter }),
  incidentsCounts: () => invoke<IncidentCounts>('incidents_counts'),
  incidentConfirm: (id: string) => invoke<Incident>('incident_confirm', { id }),
  incidentDismiss: (id: string) => invoke<Incident>('incident_dismiss', { id }),
}

export { Channel }
