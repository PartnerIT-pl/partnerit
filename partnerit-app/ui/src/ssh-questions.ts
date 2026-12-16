// Where a question of `ssh` or `su` is shown (owner's decision, 2026-12-14: in the window of the session that caused it,
// naming that session). The core sends with each question the SSH session's name, its own id and, when an agent's call
// made `ssh` ask, the agent's `conversation`. The tab of the question is, in this order:
//   1. the tab of the agent launch with that conversation (the agent list gives its terminal);
//   2. the tab that shows that SSH session (the sessions panel's "Show"), while the session exists;
//   3. the tab of the person's own SSH session of that name, also while it still logs in: `user_ssh_open` gives the
//      name before ssh asks for the password, and the row may come later than the question.
// Deliberately not the tab of the agent that merely holds the session: when the core does not know who caused the
// question (no conversation), a guess could put a person's own question on an agent's tab.
// With no such tab the question is shown as before: one dialog for the whole workspace (PasswordDialog.vue).
//
// The Connect dialog covers the tabs while an RDP, VNC or web attempt runs in it (connect-run.ts): the question of that
// attempt (the password of a VNC tunnel's SSH host) goes first, and a question on a covered tab holds nothing back.
//
// One question at a time: the first question whose tab the person is looking at, else the first in the queue. A question
// on a tab the person is not looking at marks that tab and is offered in a notification (PasswordDialog.vue); it does
// not cover the other work. The same holds for the security-key notices (ToastRegion.vue).
import { computed } from 'vue'
import type { PromptNotice, Question } from './api'
import { attemptOf, dialogAttempt } from './connect-attempt'
import { itemKey } from './cores'
import { agentsFor, services, sessionOf } from './services'
import { linkAsking } from './ssh-link'
import { workspace, type AnyTab, type Tab } from './workspace'
import { view } from './panels'

type T = (key: string, named?: Record<string, unknown>) => string

/** What the core says about who asked: the session, the core, the agent's conversation. */
type Asker = Pick<Question, 'core' | 'session'> & { conversation?: string | null }

/** The tab of the session that caused a question or a notice, if one is open (see the head of this file). */
export function tabOfAsker(a: Asker): Tab | undefined {
  const core = a.core ?? null
  if (a.conversation) {
    const agent = agentsFor(core).find((x) => x.conversation === a.conversation)
    // A terminal's id is not reactive (it is set while the tab starts): its state, which is, is read first, so the
    // place is found again once the agent's tab has started.
    const tab = agent ? workspace.tabs.find((t) => t.session.state.status !== 'starting' && t.session.id === agent.terminal && t.session.core === core) : undefined
    if (tab) return tab
  }
  const own = workspace.tabs.find((t) => t.person?.name === a.session && t.session.core === core && (t.session.state.status === 'starting' || t.session.state.status === 'running'))
  if (own) return own
  // A view of a session that has ended (and whose name came back for a new one) is not the place.
  if (!sessionOf(a.session, 'ssh', core)) return undefined
  return workspace.tabs.find((t) => t.view === a.session && t.session.core === core)
}

/** The person is looking at the tab: it is the one shown and no view (audit, incidents, systems) covers it. */
export const lookedAt = (tab: AnyTab): boolean => tab.key === workspace.activeKey && view() === null

/** The questions of the workspace; a question of the core's own SSH link goes first (SshLinkPromptDialog.vue). */
const queue = computed(() => (linkAsking() ? [] : services.prompts.questions))

/** The one question shown now: the first on a tab the person is looking at, else the first in the queue. */
export const currentQuestion = computed<Question | null>(() => {
  const all = queue.value
  const ofDialog = dialogAttempt.value && all.find((q) => attemptOf(q) === dialogAttempt.value)
  return ofDialog || (all.find((q) => {
    const tab = tabOfAsker(q)
    return tab !== undefined && lookedAt(tab)
  }) ?? all[0] ?? null)
})

/** The tab of the shown question; undefined: the workspace dialog shows it. */
export const currentTab = computed<Tab | undefined>(() => (currentQuestion.value ? tabOfAsker(currentQuestion.value) : undefined))

/**
 * A question of ssh is on screen: the workspace dialog, or the question on the tab being looked at. The other
 * connections' questions (RDP, VNC, web) wait meanwhile, so a typed answer never lands in the wrong field; a question
 * that waits on a tab the person is not looking at holds nothing back.
 */
export const sshQuestionInView = computed(() => Boolean(currentQuestion.value && (!currentTab.value || (lookedAt(currentTab.value) && !dialogAttempt.value))))

/**
 * A question is shown as a modal dialog of its own: the question of the core's SSH link, of an SSH session without a tab,
 * or of an RDP, VNC or web session. The Connect dialog and the host picker step aside meanwhile (`modal-under`), so there
 * is one dialog at a time, and come back with what was typed.
 */
export const questionCovers = computed(
  () =>
    linkAsking() ||
    Boolean(currentQuestion.value && !currentTab.value) ||
    (!sshQuestionInView.value &&
      Boolean(services.rdpPrompts.length || services.vncPrompts.length || services.webPrompts.some((q) => !services.askInPage.includes(itemKey(q.core, q.id))))),
)

/** How many questions wait after the shown one. */
export const waitingQuestions = computed(() => Math.max(0, queue.value.length - 1))

/** What the tab waits for: a question of its ssh, a touch of a security key, or nothing. */
export function askingOf(tab: AnyTab): 'question' | 'notice' | null {
  if ('desktop' in tab) return null
  if (queue.value.some((q) => tabOfAsker(q) === tab)) return 'question'
  if (services.prompts.notices.some((n: PromptNotice) => tabOfAsker(n) === tab)) return 'notice'
  return null
}

/** The name the person knows the asking tab by: the agent's CLI, the session's view, the terminal. */
export function askerName(t: T, tab: Tab): string {
  if (tab.agent) return t(`agent.cli.${tab.agent}`)
  if (tab.person) return tab.person.host
  if (tab.view) return t('sessions.view.title', { name: tab.view })
  return t('terminal.tabTitle', { n: tab.number })
}

/** The short form of a conversation's identifier, as the sessions panel shows its holders. */
export const shortConversation = (id: string): string => (id.length > 12 ? id.slice(0, 8) : id)

/**
 * The last answer typed, for telling that `ssh` asks again after a wrong one: only that it was sent, for which question,
 * session and kind, never the answer.
 */
export const lastAnswer: { value: { key: string; core: string | null; session: string; kind: string; at: number } | null } = { value: null }
