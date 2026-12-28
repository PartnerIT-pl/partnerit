// Which questions this window asks. Every window hears all the questions of the cores (services.ts `heard`, person-sessions.ts
// `heardAsks`); one of them has to ask each, and only what this window asks reaches the lists that its dialogs, marks, counts
// and notifications read. So a question is never shown twice, and what is said of it is said once.
//   - A question that belongs to a tab in a window of tabs is asked there: the tab of the agent that caused it, else the tab
//     that shows its session. The rule is tab-window-rules.ts `tabAbout`.
//   - Every other question is the main window's, also those of the link to a core and the held commands.
//   - The window process gives each question to one window (`question_claim`) and refuses the answer of another. When a tab or
//     a window goes, its questions are free, and the window that has the tab now asks them.
import { watch } from 'vue'
import { tabWindowsApi, type PlacedTab, type QuestionQueue } from './api'
import { itemKey } from './cores'
import { gateAsks, heardAsks, showAsks, type SessionsQuestion } from './person-sessions'
import { agentsFor, gateQuestions, heard, services, showQuestions, type SessionQueue } from './services'
import { asker, createClaims, tabAbout, type About, type Wanted } from './tab-window-rules'
import { learnTabs, tabWindows } from './tab-windows'
import { isTabWindow, windowLabel } from './window-kind'

type Asked = { core?: string; id: number | string; session: string; conversation?: string | null }

const keyOf = (queue: QuestionQueue, q: { core?: string; id: number | string }) => `${queue}\u0000${itemKey(q.core, q.id)}`
const about = (kind: About['kind'], q: Pick<Asked, 'core' | 'session' | 'conversation'>): PlacedTab | undefined => {
  const core = q.core ?? null
  const terminal = q.conversation ? agentsFor(core).find((a) => a.conversation === q.conversation)?.terminal : null
  return tabAbout(tabWindows.tabs, { kind, core, session: q.session, terminal })
}
const aboutAsk = (q: SessionsQuestion): PlacedTab | undefined =>
  q.kind === 'session_handover' ? about(q.protocol, { core: q.core, session: q.session }) : tabAbout(tabWindows.tabs, { kind: 'ssh', core: q.core ?? null, terminal: q.agent.terminal })
const here = (p: PlacedTab | undefined) => asker(p) === windowLabel()

const QUEUES: SessionQueue[] = ['ssh', 'rdp', 'vnc', 'console', 'web']
const listOf = (queue: SessionQueue): Asked[] => (queue === 'ssh' ? heard.questions : heard[queue])

/** The questions this window is the one to ask, by the tabs as they are now. */
function wanted(): Wanted[] {
  const of = (queue: QuestionQueue, q: { core?: string; id: number | string }, p: PlacedTab | undefined): Wanted[] =>
    here(p) ? [{ key: keyOf(queue, q), queue, id: q.id, core: q.core ?? null, tab: p?.id ?? null }] : []
  return [
    ...QUEUES.flatMap((queue) => listOf(queue).flatMap((q) => of(queue, q, about(queue, q)))),
    ...heardAsks.questions.flatMap((q) => of('sessions', q, aboutAsk(q))),
    // The held commands stay in the main window, which shows them without waiting for the answer to its claim.
    ...(isTabWindow() ? [] : services.holds.flatMap((h) => of('approvals', h.view, undefined))),
  ]
}

/** The tabs in other windows in which a question waits for the person, by the tab's id. */
export function askingElsewhere(): Set<string> {
  const placed = [...QUEUES.flatMap((queue) => listOf(queue).map((q) => about(queue, q))), ...heard.notices.map((n) => about('ssh', n)), ...heardAsks.questions.map(aboutAsk)]
  return new Set(placed.flatMap((p) => (p && !here(p) ? [p.id] : [])))
}

/** Starts choosing the window's questions; before the services read them. Where the tabs are is read first: a question of a tab
 *  in another window is not to appear here for a moment. When it cannot be read, the main window asks everything. */
export async function initQuestionOwner(): Promise<void> {
  await learnTabs().catch(() => {})
  const show = () => {
    showQuestions()
    for (const core of new Set(heardAsks.questions.map((q) => q.core))) if (core) showAsks(core)
  }
  const claims = createClaims({
    claim: (q) => tabWindowsApi.claim(q.queue as QuestionQueue, q.id, q.tab, q.core),
    release: (q) => tabWindowsApi.release(q.queue as QuestionQueue, q.id, q.core),
    changed: show,
    main: !isTabWindow(),
  })
  gateQuestions({ asks: (queue, q) => claims.mine(keyOf(queue, q)), notice: (n) => here(about('ssh', n)) })
  gateAsks((q) => claims.mine(keyOf('sessions', q)))
  // At once: a tab that has just gone takes its question with it, before anything more is typed there.
  watch(wanted, (list) => claims.want(list), { flush: 'sync', immediate: true })
  // The notices of a security key are not answered, so nobody claims them: they go with the tab.
  watch(() => heard.notices.map((n) => here(about('ssh', n))).join(), show, { flush: 'sync' })
}
