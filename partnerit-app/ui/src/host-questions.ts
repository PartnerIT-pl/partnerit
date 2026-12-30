// "Is this the same machine?" (crates/services/src/host_questions.rs): a session shows a machine that has something of a
// known host, and only the person can say whether it is that host. The core sends no event of its own: the questions are
// read again when the list of sessions changes and after an answer.
//
// A question waits without a time limit. It is counted with what waits for the person (session-wait.ts) and stands in the
// session's card and on the page of the host it names (HostQuestion.vue); it never opens over anything.
import { invoke } from '@tauri-apps/api/core'
import { reactive } from 'vue'
import { asApiError, listenCore, shownCore, type ApiError, type SessionRow } from './api'
import { itemKey } from './cores'
import { reloadKb, kb } from './kb'

/** A key or a certificate, as `ssh-keygen -l` prints it (crates/systems/src/model.rs). */
export interface HostFingerprint {
  kind: 'ssh-host-key' | 'rdp-certificate' | (string & {})
  algorithm: string
  value: string
}
export interface HostCandidate {
  host_id: string
  short_id: string
  name: string | null
  machine_name: string | null
  addresses: string[]
  systems: string[]
  /** What the record has. */
  fingerprints: HostFingerprint[]
}
export interface HostQuestion {
  /** The core of the question (set by the page). */
  core: string
  protocol: string
  session: string
  target: string
  kind: 'name_differs' | 'ambiguous' | 'key_changed'
  /** Stands for the machine that was shown; the answer gives it back. Absent from a core before v0.3.0. */
  evidence?: string
  /** `fingerprints`: what the session showed; for `key_changed` the answer `same_machine` adds them to the record. */
  reported: { machine_name: string | null; address: string; fingerprints: HostFingerprint[] }
  candidates: HostCandidate[]
}
export type HostAnswer = 'another_machine' | 'same_machine' | 'this_one'

export const hostQuestions = reactive({
  list: [] as HostQuestion[],
  sending: null as string | null,
  problems: {} as Record<string, ApiError>,
})

export const hostQuestionKey = (q: HostQuestion) => itemKey(q.core, `${q.protocol}:${q.session}`)
const on = (core: string | null) => (core ? { coreId: core } : {})

/** A read in progress per core; a change meanwhile asks for one more. */
const reading = new Map<string, boolean>()
async function read(core: string): Promise<void> {
  if (reading.has(core)) {
    reading.set(core, true)
    return
  }
  reading.set(core, false)
  let list: HostQuestion[] = []
  try {
    list = (await invoke<HostQuestion[]>('host_questions', on(core))).map((q) => ({ ...q, core }))
  } catch {
    // An older core does not know the question, and one that is not linked has none to show.
  }
  hostQuestions.list = [...hostQuestions.list.filter((q) => q.core !== core), ...list]
  const open = new Set(hostQuestions.list.map(hostQuestionKey))
  for (const key of Object.keys(hostQuestions.problems)) if (!open.has(key)) delete hostQuestions.problems[key]
  const again = reading.get(core)
  reading.delete(core)
  if (again) void read(core)
}

/** Reads the questions of the core in use again: the hosts they name have changed. */
export async function readHostQuestions(): Promise<void> {
  const core = shownCore()
  if (core) await read(core)
}

/** What the list of sessions said last, per core. */
const before = new Map<string, string>()

/** Follows the sessions of every linked core; what a session's card says otherwise (its shell, its lease) asks nothing. */
export async function initHostQuestions(): Promise<void> {
  await listenCore<SessionRow[]>('sessions', (rows, core) => {
    const seen = JSON.stringify(rows.map((r) => [r.kind, r.name, r.host, r.target, r.phase, r.systems]))
    if (before.get(core) === seen) return
    before.set(core, seen)
    void read(core)
  })
  await readHostQuestions()
}

export const hostQuestionOf = (kind: string, name: string, core: string | null | undefined): HostQuestion | undefined =>
  hostQuestions.list.find((q) => q.protocol === kind && q.session === name && q.core === (core ?? shownCore()))

/** The open questions that name a host of the core in use. */
export const hostQuestionsAbout = (hostId: string): HostQuestion[] => hostQuestions.list.filter((q) => q.core === shownCore() && q.candidates.some((c) => c.host_id === hostId))

/** Sends the answer; true once the core has it. A question that is not the one on screen any more is read again. */
export async function answerHostQuestion(q: HostQuestion, hostId: string, answer: HostAnswer): Promise<boolean> {
  const key = hostQuestionKey(q)
  if (hostQuestions.sending) return false
  hostQuestions.sending = key
  delete hostQuestions.problems[key]
  try {
    await invoke('host_question_answer', { protocol: q.protocol, session: q.session, kind: q.kind, hostId, answer, evidence: q.evidence, ...on(q.core) })
    hostQuestions.list = hostQuestions.list.filter((x) => hostQuestionKey(x) !== key)
    if (kb.open) void reloadKb()
    return true
  } catch (e) {
    hostQuestions.problems[key] = asApiError(e)
    return false
  } finally {
    hostQuestions.sending = null
    void read(q.core)
  }
}

/** "This address is another machine": the address moves to a host of its own. */
export const splitHostAddress = (hostId: string, address: string) => invoke<{ host_id: string; short_id: string; address: string }>('host_address_split', { hostId, address })

export function resetHostQuestions(): void {
  before.clear()
  Object.assign(hostQuestions, { list: [], sending: null, problems: {} })
}
