// "An agent wants to connect to a host outside its workspace" (crates/services/src/workspace_gate.rs). The question
// comes in the same queue as an agent's request for the person's session (`sessions-prompts`, person-sessions.ts, which
// passes on the questions of this kind), is answered with `allow` or `refuse`, and has no outcome event: the agent goes
// on, or says that it was refused, in its own tab.
//
// Like the hand-over it is never a modal that opens by itself and never takes the keyboard by itself: a notification, a
// mark on the agent's tab, the count of the Sessions button, and the question itself over the agent's terminal and among
// what waits in the Sessions panel (ConnectQuestion.vue). A window that cannot show it (older than workspaces) leaves it
// to the core's time limit, which refuses.
import { invoke } from '@tauri-apps/api/core'
import { reactive } from 'vue'
import { asApiError, type ApiError, type SessionHolder } from './api'
import { notify, withdraw } from './notify'

/** A workspace as a question names it: the core sends its path, so nothing has to be looked up. */
export interface WorkspaceRef {
  id: string
  name: string
  path: string[]
}
/** A host outside the agent's workspace. `workspaces` empty: it is in none. */
export interface OutsideHost {
  id: string
  name: string
  systems: string[]
  workspaces: WorkspaceRef[]
}
/** What a question about something else adds when its host is outside the agent's workspace. */
export interface Outside {
  agent_workspace: WorkspaceRef
  hosts: OutsideHost[]
}

export interface ConnectQuestion extends Outside {
  /** The core of the question (set by the page). */
  core?: string
  id: number
  kind: 'workspace_connect'
  /** `address`: before anything is sent. `identity`: after the login, because the address told nothing. */
  stage: 'address' | 'identity'
  /** `ssh`, `rdp`, `vnc`, `web`, or the name of another tool such as `kubernetes`. */
  protocol: string
  /** `host:port` or an origin; two of them joined with " + "; may be empty. */
  address: string
  account?: string
  conversation: string
  agent: SessionHolder
  asked_at_ms: number
  expires_at_ms: number
  /** Milliseconds left to answer when the core sent this (not a moment of its clock); null: no limit. Count down from the
   *  receipt with `deadlineFrom` (answer-deadline.ts). */
  answerWithinMs?: number | null
  /** When the core refuses it unanswered, on this page's clock; set by the page. */
  until?: number
}

export const connectAsks = reactive({
  questions: [] as ConnectQuestion[],
  sending: [] as string[],
  problems: {} as Record<string, ApiError>,
  /** The question the person asked to see: its Refuse takes the keyboard once. */
  focusKey: null as string | null,
})

export const connectKey = (q: Pick<ConnectQuestion, 'core' | 'id'>) => `${q.core ?? ''}\u0000${q.id}`
const toast = (key: string) => `workspace-connect-${key}`

let announceOne: ((q: ConnectQuestion) => { title: string; text: string; answer: string }) | null = null
let show: ((q: ConnectQuestion) => void) | null = null
/** The page's words and what its "Answer" does. */
export function initConnectAsks(words: NonNullable<typeof announceOne>, showQuestion: (q: ConnectQuestion) => void): void {
  announceOne = words
  show = showQuestion
}

/** The whole queue of one core, with `until` already counted (person-sessions.ts). */
export function setConnectAsks(core: string, list: ConnectQuestion[]): void {
  const before = new Set(connectAsks.questions.filter((q) => q.core === core).map(connectKey))
  connectAsks.questions = [...connectAsks.questions.filter((q) => q.core !== core), ...list]
  const now = new Set(list.map(connectKey))
  for (const key of before) if (!now.has(key)) withdraw(toast(key))
  for (const q of list) {
    const key = connectKey(q)
    if (before.has(key) || !announceOne) continue
    const { title, text, answer } = announceOne(q)
    notify({ key: toast(key), tone: 'info', icon: 'workspace', title, text, testid: 'toast-connect-ask', action: { label: answer, run: () => show?.(q), testid: 'toast-connect-ask-answer' } })
  }
}
export const withdrawConnectAsk = (q: ConnectQuestion) => withdraw(toast(connectKey(q)))

/** The oldest question of the agent that runs in a terminal. */
export const connectAskOf = (terminal: string | null | undefined, core: string | null | undefined): ConnectQuestion | undefined =>
  terminal ? connectAsks.questions.find((q) => q.agent.terminal === terminal && (q.core ?? null) === (core ?? null)) : undefined

export async function answerConnectAsk(q: ConnectQuestion, choice: 'allow' | 'refuse'): Promise<void> {
  const key = connectKey(q)
  if (connectAsks.sending.includes(key)) return
  connectAsks.sending = [...connectAsks.sending, key]
  delete connectAsks.problems[key]
  try {
    await invoke<void>('sessions_prompt_answer', { id: q.id, choice, ...(q.core ? { coreId: q.core } : {}) })
    connectAsks.questions = connectAsks.questions.filter((x) => connectKey(x) !== key)
    withdraw(toast(key))
  } catch (e) {
    connectAsks.problems[key] = asApiError(e)
  } finally {
    connectAsks.sending = connectAsks.sending.filter((x) => x !== key)
  }
}

export function resetConnectAsks(): void {
  Object.assign(connectAsks, { questions: [], sending: [], problems: {}, focusKey: null })
}
