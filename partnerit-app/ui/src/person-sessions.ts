// The person's own sessions (design `direct-connect.md` sections 6 and 7, owner's decisions of 2026-12-15): a terminal,
// a remote desktop or a web panel the person opens from the window, held by the person, not by a conversation. Every
// command of these sessions is called from this module, so the window's side of the contract is in one place:
//   - `user_ssh_open {hostId?, entry?, address?, port?, account?, expectFingerprints?, label?, cols, rows}` →
//     `{session, terminal, cols, rows}` (job-w646.3, landed; unknown fields are refused); the terminal is a window
//     terminal, refused input while the session is handed over
//   - `user_rdp_open {address, port, account, domain?, expectFingerprints?, hostId?}` → `{session}`, then `rdp_view_open`
//   - `user_vnc_open {address, port|display, via?, hostId?}` → `{session}`, then `vnc_view_open`
//   - `user_web_open {url, hostId?, entry?}` → `{session}`, then `web_view_open`
//   - `web_open_external {url}` (a window command, only for the local core)
//   - `session_take_back {kind, name}`
//   - `sessions_prompts_pending` / `sessions_prompt_answer {id, choice: "grant"|"refuse", shareLines?}` and the event
//     `sessions-prompts` `{questions}`: the hand-over questions of `session_request`.
// `user_ssh_open` and `session_take_back` (SSH) are the core's (job-w646.3). The other shapes are the design's (section 10):
// the RDP, VNC and web person sessions and the hand-over queue are stubs until their packages land; the field names of
// a hand-over question below are this page's reading of section 7.2, until the package that builds the queue
// (job-w646.4) writes them down.
//
// Owner's decision 3: a hand-over always starts with an agent's request. The window offers no "Hand to an agent" for a
// person session; the person answers a question, takes the session back, or ends it.
//
// The question is never a modal that opens by itself: it is a notification, a mark on the session's tab and on the
// Sessions button, and the question itself on the session's tab and in its row of the Sessions panel
// (HandoverQuestion.vue), where Refuse takes the keyboard when the person goes there.
import { invoke } from '@tauri-apps/api/core'
import { reactive, watch } from 'vue'
import { asApiError, listenCore, shownCore, type ApiError, type SessionHolder, type SessionRow } from './api'
import { cores } from './cores'
import { notify, withdraw } from './notify'
import { everyCoreSessions, sessionOf } from './services'

export type PersonKind = 'ssh' | 'rdp' | 'vnc' | 'web'

const on = (core: string | null) => (core ? { coreId: core } : {})

export interface SshOpen {
  address: string
  port: number
  account: string | null
  expectFingerprints?: string[]
  /** The registry host (only through the core whose registry it is), and its ssh access entry. */
  hostId?: string
  entry?: string
  label?: string
}
export interface RdpOpen {
  address: string
  port: number
  account: string | null
  domain?: string | null
  expectFingerprints?: string[]
  hostId?: string
}
export interface VncOpen {
  address: string
  port?: number
  display?: number
  via?: string | null
  hostId?: string
}
export interface WebOpen {
  url: string
  hostId?: string
  entry?: string
}

export const personApi = {
  sshOpen: (a: SshOpen, cols: number, rows: number, core: string | null) => invoke<{ session: string; terminal: string; cols: number; rows: number }>('user_ssh_open', { ...a, cols, rows, ...on(core) }),
  rdpOpen: (a: RdpOpen, core: string | null) => invoke<{ session: string }>('user_rdp_open', { ...a, ...on(core) }),
  vncOpen: (a: VncOpen, core: string | null) => invoke<{ session: string }>('user_vnc_open', { ...a, ...on(core) }),
  webOpen: (a: WebOpen, core: string | null) => invoke<{ session: string }>('user_web_open', { ...a, ...on(core) }),
  /** Only for the local core: the URL opens in the person's own browser (the window records it through that core). */
  webOpenExternal: (url: string) => invoke<void>('web_open_external', { url }),
  takeBack: (kind: PersonKind, name: string, core: string | null) => invoke<void>('session_take_back', { kind, name, ...on(core) }),
  promptsPending: (core: string | null) => invoke<{ questions: HandoverQuestion[] }>('sessions_prompts_pending', on(core)),
  answer: (id: number, choice: 'grant' | 'refuse', shareLines: number, core: string | null) =>
    invoke<void>('sessions_prompt_answer', { id, choice, ...(choice === 'grant' && shareLines ? { shareLines } : {}), ...on(core) }),
}

// ---- what a session row says about the person

export const isPerson = (s: SessionRow | undefined): boolean => Boolean(s?.person)
/** The person holds the session and nobody else may act in it. */
export const heldByPerson = (s: SessionRow | undefined): boolean => Boolean(s?.person) && s!.person!.custody !== 'with_agent'
/** The person handed the session to a conversation. */
export const delegated = (s: SessionRow | undefined): boolean => s?.person?.custody === 'with_agent'
/** The person's keys reach the session: it is theirs, or they paused the conversation they handed it to. */
export const personTypes = (s: SessionRow | undefined): boolean => heldByPerson(s) || (delegated(s) && Boolean(s!.paused))
export type PersonState = 'yours' | 'requested' | 'delegated'
export function personState(s: SessionRow): PersonState {
  const c = s.person?.custody
  return c === 'with_agent' ? 'delegated' : c === 'requested' ? 'requested' : 'yours'
}

// ---- the hand-over questions

/** One hand-over question (design 7.2). Agent text (the purpose) arrives redacted for secrets. */
export interface HandoverQuestion {
  /** The core of the question (set by the page). */
  core?: string
  id: number
  protocol: PersonKind
  session: string
  host: string
  /** `account@host:port`, the desktop's address, or the page's origin. */
  target: string
  account: string | null
  /** The conversation that asks: its CLI, short id and tab. */
  agent: SessionHolder
  /** What the agent wants the session for, in its own words. */
  purpose: string
  /** SSH: how many earlier lines the agent asked to see (it gets none unless the person chooses). */
  share_lines_asked?: number | null
  /** How long the question waits, in seconds, when it was sent. */
  timeout_secs?: number | null
}

export const handover = reactive({
  questions: [] as HandoverQuestion[],
  /** The answer being sent, by question key; a failed answer's error (e.g. the terminal was not ready). */
  sending: [] as string[],
  problems: {} as Record<string, ApiError>,
  /** The question the person asked to see (the notification's action): its Refuse takes the keyboard once. */
  focusKey: null as string | null,
})

export const questionKey = (q: HandoverQuestion) => `${q.core ?? ''}\u0000${q.id}`
export const questionFor = (kind: string, name: string, core: string | null | undefined): HandoverQuestion | undefined =>
  handover.questions.find((q) => q.protocol === kind && q.session === name && (q.core ?? null) === (core ?? null))

/** The agent in words: "Claude Code" with its tab when open, else its short id. Set by the page (its translations). */
let agentWords: (h: SessionHolder) => string = (h) => h.cli ?? h.id

function setQuestions(core: string, list: HandoverQuestion[]): void {
  const before = new Set(handover.questions.filter((q) => q.core === core).map(questionKey))
  const now = list.map((q) => ({ ...q, core }))
  handover.questions = [...handover.questions.filter((q) => q.core !== core), ...now]
  for (const key of before) if (!now.some((q) => questionKey(q) === key)) withdraw(`handover-${key}`)
  for (const q of now) if (!before.has(questionKey(q))) announceQuestion(q)
}

let texts: { asks: (agent: string, session: string) => string; purpose: (purpose: string) => string; answer: string; returned: (agent: string, session: string) => string } | null = null
let show: ((q: HandoverQuestion) => void) | null = null

function announceQuestion(q: HandoverQuestion): void {
  if (!texts) return
  notify({
    key: `handover-${questionKey(q)}`,
    tone: 'info',
    icon: 'agent',
    title: texts.asks(agentWords(q.agent), q.session),
    text: q.purpose ? texts.purpose(q.purpose) : undefined,
    testid: 'toast-handover',
    action: { label: texts.answer, run: () => show?.(q), testid: 'toast-handover-answer' },
  })
}

/** Answers a question; a refusal of the grant (the terminal was not ready) stays under the question. */
export async function answerQuestion(q: HandoverQuestion, choice: 'grant' | 'refuse', shareLines: number): Promise<boolean> {
  const key = questionKey(q)
  handover.sending = [...handover.sending, key]
  delete handover.problems[key]
  try {
    await personApi.answer(q.id, choice, shareLines, q.core ?? null)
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
  await listenCore<{ questions: HandoverQuestion[] }>('sessions-prompts', (view, core) => setQuestions(core, view.questions ?? []))
  const read = async (core: string) => {
    try {
      setQuestions(core, (await personApi.promptsPending(core)).questions ?? [])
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
    () => everyCoreSessions().filter(isPerson).map((s) => [`${s.core ?? ''}\u0000${s.kind}:${s.name}`, s.person?.delegate ?? null, s.name] as const),
    (rows) => {
      for (const [key, delegate, name] of rows) {
        const before = held.get(key)
        if (before && !delegate && texts) notify({ key: `returned-${key}`, tone: 'info', icon: 'check', title: texts.returned(agentWords(before), name), timeout: 10000, testid: 'toast-returned' })
        held.set(key, delegate)
      }
    },
  )
}

export function resetPersonSessions(): void {
  handover.questions = []
  handover.sending = []
  handover.problems = {}
  handover.focusKey = null
}

/** The row of a person session, when it exists. */
export const personRow = (kind: PersonKind, name: string | null, core: string | null = shownCore()): SessionRow | undefined =>
  name ? sessionOf(name, kind, core) : undefined
