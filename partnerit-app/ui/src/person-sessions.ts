// The person's own sessions (design `direct-connect.md` sections 6 and 7, owner's decisions of 2026-12-15): a terminal,
// a remote desktop or a web panel the person opens from the window, held by the person, not by a conversation. Every
// command of these sessions is called from this module, so the window's side of the contract is in one place:
//   - `user_ssh_open {hostId?, entry?, shown?, address?, port?, account?, expectFingerprints?, label?, cols, rows}` →
//     `{session, terminal, cols, rows}` (job-w646.3, landed; unknown fields are refused); the terminal is a window
//     terminal, refused input while the session is handed over
//   - `user_rdp_open {hostId?, entry?, shown?, address?, port?, account?, domain?, entra?, deviceName?, expectFingerprints?,
//     label?}` → `{session, target, serverName, width, height, certificateFingerprint, hostDiffers, notes}` (job-w646.5, landed),
//     then the existing desktop view (`rdp_view_open`); the certificate and password questions come as for agents
//   - `user_vnc_open {hostId?, entry?, shown?, address?, port?, display?, via?, account?, label?}` →
//     `{session, target, route, encrypted, serverName, width, height, security, notes}` (job-w646.5), then `vnc_view_open`
//   - `user_web_open {hostId?, entry?, shown?, url?, label?, via?, viaTo?, kubernetes?, awsSsm?, gcpIap?, azureBastion?}` →
//     `{session, url, placement, external}` (job-w646.6; the tunnels since job-vygv to job-jh8v, web-ways.ts), then the
//     existing web view on `session`
//   - `web_open_external {hostId?, entry?, shown?, url?}` → `{url}` (refused by a core that is not this computer's; the core
//     records it), then the window's own `open_in_system_browser {url}`, which hands the address to the person's browser
//   - `user_console_open` for a device's console, over Telnet or a serial port (api.ts `consoleOpen`; job-il3, job-bcth): it
//     answers when the connection or the port is open, and the person logs in by typing in the tab
//   - the five open commands also take `attempt`, the page's identifier of the attempt, and `user_open_cancel {attempt}` →
//     `{state: cancelled|finished|unknown}` stops it (job-7qhx.29); the event `user-open-attempt` `{attempt, protocol,
//     session}` names its session before anything is asked (connect-attempt.ts)
//   - `session_take_back {kind, name}`
//   - `sessions_prompts_pending` / `sessions_prompt_answer {id, choice: "grant"|"refuse", shareLines?}` → `null` at once,
//     the event `sessions-prompts` `{questions}` with the whole queue after every change, and the event
//     `session-handover-outcome` `{id, protocol, session, conversation, outcome, reason?}` once per question when it
//     ends (job-w646.4, landed): the hand-over questions of `session_request`.
// Every one of them has landed (job-w646.3 to .6); `open_in_system_browser` is a command of the window itself.
//
// Owner's decision 3: a hand-over always starts with an agent's request. The window offers no "Hand over" for a
// person session; the person answers a question, takes the session back, or ends it.
//
// The question is never a modal that opens by itself: it is a notification, a mark on the session's tab and on the
// Sessions button, and the question itself on the session's tab and in its row of the Sessions panel
// (HandoverQuestion.vue), where Refuse takes the keyboard when the person goes there.
import { invoke } from '@tauri-apps/api/core'
import { reactive, watch } from 'vue'
import { asApiError, listenCore, shownCore, type ApiError, type SessionHolder, type SessionRow } from './api'
import type { ShownEntry } from './access-confirm'
import { cores } from './cores'
import { notify, withdraw } from './notify'
import { everyCoreSessions, listenList, readList, sessionOf } from './services'
import { givenBack, isPerson } from './session-control'
import { tellsOf } from './tab-windows'
import { connectAsks, setConnectAsks, type ConnectQuestion, type Outside } from './workspace-questions'

export { delegated, heldByPerson, isPerson, personState, personTypes, type PersonState } from './session-control'

export type PersonKind = 'ssh' | 'rdp' | 'vnc' | 'web' | 'console'
/** The kinds that are a terminal of the core, shown in a terminal tab. */
export type TerminalKind = 'ssh' | 'console'

const on = (core: string | null) => (core ? { coreId: core } : {})

export interface SshOpen {
  /** The attempt's identifier (connect-attempt.ts), to show it and to cancel it. */
  attempt?: string
  address: string
  port: number
  account: string | null
  expectFingerprints?: string[]
  /** The registry host (only through the core whose registry it is), and its ssh access entry. */
  hostId?: string
  entry?: string
  /** The entry as the dialog showed it (access-confirm.ts); the core refuses another one. */
  shown?: ShownEntry
  label?: string
}
export interface RdpOpen {
  /** The attempt's identifier (connect-attempt.ts), to show it and to cancel it. */
  attempt?: string
  hostId?: string
  entry?: string
  /** The entry as the dialog showed it (access-confirm.ts); the core refuses another one. */
  shown?: ShownEntry
  address?: string
  port?: number
  account?: string | null
  domain?: string | null
  /** Sign in with a Microsoft Entra account (`user@example.com`, no `domain`) instead of a password. */
  entra?: true
  /** With `entra`: the computer's name there; without it the address is. */
  deviceName?: string
  expectFingerprints?: string[]
  label?: string
}
export interface RdpOpened {
  session: string
  target: string
  serverName: string | null
  width: number
  height: number
  certificateFingerprint: string | null
  hostDiffers: boolean
  notes: string[]
}
export interface VncOpen {
  /** The attempt's identifier (connect-attempt.ts), to show it and to cancel it. */
  attempt?: string
  hostId?: string
  entry?: string
  /** The entry as the dialog showed it (access-confirm.ts); the core refuses another one. */
  shown?: ShownEntry
  address?: string
  port?: number
  display?: number
  /** `account@host[:port]`: the SSH tunnel the desktop is reached through. */
  via?: string | null
  account?: string | null
  label?: string
}
export interface VncOpened {
  session: string
  target: string
  /** `direct (loopback)`, `direct (not encrypted)` or `ssh tunnel through …`. */
  route: string
  encrypted: boolean
  serverName: string | null
  width: number
  height: number
  security: string
  notes: string[]
}
export interface WebOpen {
  /** The attempt's identifier (connect-attempt.ts), to show it and to cancel it. */
  attempt?: string
  /** The registry host and its web access entry (only through the core whose registry it is), or a bare address. */
  hostId?: string
  entry?: string
  /** The entry as the dialog showed it (access-confirm.ts); the core refuses another one. */
  shown?: ShownEntry
  url?: string
  label?: string
  /** How the panel is reached when not directly (web-ways.ts; job-vygv, job-kps7, job-m9st, job-3ie8, job-jh8v): one of
   *  these at most. Without one, a recorded entry's own way applies. */
  via?: string
  viaTo?: string
  kubernetes?: { context?: string; namespace: string; service?: string; pod?: string; port: number }
  awsSsm?: { profile?: string; target: string; port: number; remoteHost?: string }
  gcpIap?: { project?: string; zone: string; instance: string; port: number }
  azureBastion?: { subscription?: string; bastion: string; resourceGroup: string; target: string; port: number }
}
export interface WebOpened {
  session: string
  url: string
  /** Where the session's browser runs: on the core's computer, or on this one. */
  placement: 'core' | 'local'
  /** The page may also be opened in the person's own browser (`web_open_external` would be allowed). */
  external: boolean
}

export const personApi = {
  sshOpen: (a: SshOpen, cols: number, rows: number, core: string | null) => invoke<{ session: string; terminal: string; cols: number; rows: number }>('user_ssh_open', { ...a, cols, rows, ...on(core) }),
  rdpOpen: (a: RdpOpen, core: string | null) => invoke<RdpOpened>('user_rdp_open', { ...a, ...on(core) }),
  vncOpen: (a: VncOpen, core: string | null) => invoke<VncOpened>('user_vnc_open', { ...a, ...on(core) }),
  webOpen: (a: WebOpen, core: string | null) => invoke<WebOpened>('user_web_open', { ...a, ...on(core) }),
  openCancel: (attempt: string, core: string | null) => invoke<{ state: 'cancelled' | 'finished' | 'unknown' }>('user_open_cancel', { attempt, ...on(core) }),
  /** Only on this computer's core: the address for the person's own browser (the core records it). */
  webOpenExternal: (a: WebOpen, core: string | null) => invoke<{ url: string }>('web_open_external', { ...a, ...on(core) }),
  /** The window's own command: the address goes to the person's default browser (never forwarded to a core). */
  openInSystemBrowser: (url: string) => invoke<void>('open_in_system_browser', { url }),
  takeBack: (kind: PersonKind, name: string, core: string | null) => invoke<void>('session_take_back', { kind, name, ...on(core) }),
  promptsPending: (core: string | null) => invoke<{ questions: SessionsQuestion[] }>('sessions_prompts_pending', on(core)),
  answer: (id: number, choice: 'grant' | 'refuse', shareLines: number, core: string | null) =>
    invoke<void>('sessions_prompt_answer', { id, choice, ...(choice === 'grant' && shareLines ? { shareLines } : {}), ...on(core) }),
}

// ---- the hand-over questions

/** One hand-over question (`sessions-prompts`, job-w646.4). Agent text (the purpose) arrives redacted for secrets. */
export interface HandoverQuestion {
  /** The core of the question (set by the page). */
  core?: string
  id: number
  kind: 'session_handover'
  protocol: PersonKind
  session: string
  /** `account@host:port`, the desktop's address, or the page's address. */
  target: string
  host_id?: string
  /** The asking conversation's full identifier. */
  conversation: string
  /** The conversation that asks: its CLI, short id and tab. */
  asker: SessionHolder
  /** What the agent wants the session for, in its own words (at most 600 characters). */
  purpose: string
  /** What the agent gets with the session: `shell`, `desktop` or `page`. */
  inherits: 'shell' | 'desktop' | 'page'
  /** How many earlier terminal lines the agent asked to see; the person's choice starts at none (owner's decision 7). */
  share_lines_asked: number
  /** The most lines the person may share: 0 when the protocol has no lines (the choice is not shown then). */
  share_lines_max: number
  /** The host is outside the agent's workspace: handing the session over then also allows the host until the agent ends. */
  outside?: Outside
  asked_at_ms: number
  expires_at_ms: number
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
  /** When the core closes it unanswered, on this page's clock (performance.now()); set by the page (`setQuestions`). */
  until?: number
}

/** How a question ended (`session-handover-outcome`): said once; `reason` (fixed English text) only for `not_ready`. */
export interface HandoverOutcome {
  id: number
  protocol: PersonKind
  session: string
  /** The asking conversation's short identifier. */
  conversation: string
  outcome: string
  reason?: string
}

export const handover = reactive({
  questions: [] as HandoverQuestion[],
  /** The answer being sent, by question key; a failed answer's error (e.g. the terminal was not ready). */
  sending: [] as string[],
  problems: {} as Record<string, ApiError>,
  /** The question the person asked to see (the notification's action): its Refuse takes the keyboard once. */
  focusKey: null as string | null,
})

export const questionKey = (q: Pick<HandoverQuestion, 'core' | 'id'>) => `${q.core ?? ''}\u0000${q.id}`
export const questionFor = (kind: string, name: string, core: string | null | undefined): HandoverQuestion | undefined =>
  handover.questions.find((q) => q.protocol === kind && q.session === name && (q.core ?? null) === (core ?? null))

/** The agent in words: "Claude Code" with its tab when open, else its short id. Set by the page (its translations). */
let agentWords: (h: SessionHolder) => string = (h) => h.cli ?? h.id

/** The questions seen lately, by key: the outcome event names only the conversation, the page words its agent. */
const seenQuestions = new Map<string, HandoverQuestion>()

export type SessionsQuestion = HandoverQuestion | ConnectQuestion
/** Every question of the queue, in every window; `handover` and `connectAsks` have those that this window asks. */
export const heardAsks = reactive({ questions: [] as SessionsQuestion[] })
let asks: ((q: SessionsQuestion) => boolean) | null = null
/** Puts the choice of the window's own questions in front of the lists (question-owner.ts). */
export function gateAsks(by: (q: SessionsQuestion) => boolean): void {
  asks = by
}

/** `arrived`: the list came with an event, so a question new in it was asked just now. */
function setQuestions(core: string, queue: SessionsQuestion[], arrived = false): void {
  const known = new Map(heardAsks.questions.filter((q) => q.core === core).map((q) => [questionKey(q), q.until]))
  // The two times are the core's clock, which may differ from this computer's: what is left is counted from the
  // question's arrival. Only a question found waiting (the page was reloaded) has to rely on both clocks.
  const timed = queue.map((q) => {
    const limit = q.expires_at_ms - q.asked_at_ms
    const left = arrived ? limit : Math.min(limit, Math.max(0, q.expires_at_ms - Date.now()))
    return { ...q, core, until: known.get(questionKey({ ...q, core })) ?? performance.now() + left }
  })
  heardAsks.questions = [...heardAsks.questions.filter((q) => q.core !== core), ...timed]
  showAsks(core)
}

/** Takes the window's questions of `core` from those heard; again whenever the choice changes. */
export function showAsks(core: string): void {
  const before = new Set(handover.questions.filter((q) => q.core === core).map(questionKey))
  const mine = heardAsks.questions.filter((q) => q.core === core && (asks?.(q) ?? true))
  // The queue has two kinds of questions; one of a kind this window does not know is left to the core's time limit.
  setConnectAsks(core, mine.filter((q) => q.kind === 'workspace_connect'))
  const now = mine.filter((q) => q.kind === 'session_handover')
  for (const q of now) seenQuestions.set(questionKey(q), q)
  handover.questions = [...handover.questions.filter((q) => q.core !== core), ...now]
  for (const key of before) if (!now.some((q) => questionKey(q) === key)) withdraw(`handover-${key}`)
  for (const q of now) if (!before.has(questionKey(q))) announceQuestion(q)
}

let texts: {
  asks: (agent: string, session: string) => string
  purpose: (purpose: string) => string
  answer: string
  returned: (agent: string, session: string) => string
  /** A grant the core could not carry out: the title, and the reason in the person's language. */
  notReady: (session: string) => string
  why: (reason: string | undefined) => string
  /** The question closed without an answer. */
  timedOut: (session: string) => string
  timedOutText: (agent: string) => string
} | null = null
let show: ((q: HandoverQuestion) => void) | null = null

function announceQuestion(q: HandoverQuestion): void {
  if (!texts) return
  notify({
    key: `handover-${questionKey(q)}`,
    tone: 'info',
    icon: 'agent',
    title: texts.asks(agentWords(q.asker), q.session),
    text: q.purpose ? texts.purpose(q.purpose) : undefined,
    testid: 'toast-handover',
    action: { label: texts.answer, run: () => show?.(q), testid: 'toast-handover-answer' },
  })
}

/**
 * Says how a question ended, when the person needs to know: a grant that did not happen (`not_ready`, with the reason,
 * so the person can fix it and the agent ask again) and a question that closed unanswered. A grant and a refusal are
 * the person's own doing and the session's bar shows the result; a withdrawn question or an ended session needs no word.
 */
function announceOutcome(core: string, o: HandoverOutcome): void {
  const key = `${core}\u0000${o.id}`
  const q = seenQuestions.get(key)
  seenQuestions.delete(key)
  withdraw(`handover-${key}`)
  if (!texts || !tellsOf(core, o.protocol, o.session)) return
  if (o.outcome === 'not_ready')
    notify({ key: `handover-end-${key}`, tone: 'warning', icon: 'alert', title: texts.notReady(o.session), text: texts.why(o.reason), testid: 'toast-handover-not-ready' })
  else if (o.outcome === 'timed_out')
    notify({
      key: `handover-end-${key}`,
      tone: 'info',
      icon: 'clock',
      title: texts.timedOut(o.session),
      text: texts.timedOutText(q ? agentWords(q.asker) : o.conversation),
      timeout: 15000,
      testid: 'toast-handover-timed-out',
    })
}

/** Answers a question. The core answers at once; how the hand-over ended comes with `session-handover-outcome`. */
export async function answerQuestion(q: HandoverQuestion, choice: 'grant' | 'refuse', shareLines: number): Promise<boolean> {
  const key = questionKey(q)
  handover.sending = [...handover.sending, key]
  delete handover.problems[key]
  try {
    await personApi.answer(q.id, choice, shareLines, q.core ?? null)
    heardAsks.questions = heardAsks.questions.filter((x) => questionKey(x) !== key)
    handover.questions = handover.questions.filter((x) => questionKey(x) !== key)
    withdraw(`handover-${key}`)
    return true
  } catch (e) {
    handover.problems[key] = asApiError(e)
    return false
  } finally {
    handover.sending = handover.sending.filter((x) => x !== key)
  }
}

/**
 * Starts following the hand-over questions of every linked core and the returns of handed-over sessions. `words`
 * gives the page's translations; `showQuestion` takes the person to a question (the notification's action).
 */
export async function initPersonSessions(words: NonNullable<typeof texts> & { agent: (h: SessionHolder) => string }, showQuestion: (q: HandoverQuestion) => void): Promise<void> {
  texts = words
  agentWords = words.agent
  show = showQuestion
  await listenList<{ questions: SessionsQuestion[] }>('sessions-prompts', (view, core) => setQuestions(core, view.questions ?? [], true))
  await listenCore<HandoverOutcome>('session-handover-outcome', (o, core) => announceOutcome(core, o))
  const read = async (core: string) => {
    try {
      await readList('sessions-prompts', core, () => personApi.promptsPending(core), (v) => setQuestions(core, v.questions ?? []))
    } catch {
      // A core without hand-over questions (older, or not signed in yet): its events bring them.
    }
  }
  const seen = new Set<string>()
  watch(
    () => cores.view?.cores.filter((c) => c.link?.state === 'linked').map((c) => c.id) ?? [],
    (ids) => {
      for (const id of ids) if (!seen.has(id)) void read(id)
      for (const id of [...seen]) if (!ids.includes(id)) {
        seen.delete(id)
        setQuestions(id, [])
      }
      for (const id of ids) seen.add(id)
    },
    { immediate: true },
  )
  // A session the person handed over comes back (the agent released it, or its conversation ended): said once.
  const held = new Map<string, SessionHolder | null>()
  watch(
    () => everyCoreSessions().filter(isPerson).map((s) => ({ key: `${s.core ?? ''}\u0000${s.kind}:${s.name}`, name: s.name, tells: tellsOf(s.core, s.kind as PersonKind, s.name), delegate: s.person?.delegate ?? null })),
    (rows) => {
      for (const { key, name, agent } of givenBack(held, rows))
        if (texts && rows.find((r) => r.key === key)?.tells) notify({ key: `returned-${key}`, tone: 'info', icon: 'check', title: texts.returned(agentWords(agent), name), timeout: 10000, testid: 'toast-returned' })
    },
  )
}

export function resetPersonSessions(): void {
  heardAsks.questions = []
  handover.questions = []
  handover.sending = []
  handover.problems = {}
  handover.focusKey = null
  seenQuestions.clear()
}

/** The row of a person session, when it exists. */
export const personRow = (kind: PersonKind, name: string | null, core: string | null = shownCore()): SessionRow | undefined =>
  name ? sessionOf(name, kind, core) : undefined
