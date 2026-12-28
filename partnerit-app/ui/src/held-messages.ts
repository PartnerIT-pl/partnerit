// The person's own messages to agents that were not sent, because a value in them looks like a secret (`services.messages`): who they
// were for, the notification that a new one waits in the approval panel, and the two answers. They stand in the panel with the
// held commands and are told of in the same way (ApprovalPanel.vue, HoldMessage.vue), but their answer is a command of its own:
// `secret_prompt_answer`, never `approval_decide`. As with commands, the main window has them, wherever the agent's tab is.
import { watch } from 'vue'
import { api, type PlacedTab, type SecretQuestion, type SessionHolder } from './api'
import { coreTag, itemKey } from './cores'
import { announce, notify, withdraw } from './notify'
import { openSide, showView, side } from './panels'
import { askerWords } from './person-text'
import { agentsFor, dropMessage, services } from './services'
import { lookedAt } from './ssh-questions'
import { elsewhereTab, goTo } from './tab-moves'
import { activate, startedTabOf, type Tab } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** Its key among all entries of the panel: its number is each core's own, and not the number of a held command. */
export const messageKey = (q: SecretQuestion): string => `message-${itemKey(q.core, q.id)}`

/** The agent as the holds name theirs (`HoldView.asker`). */
const holderOf = (q: SecretQuestion): SessionHolder => {
  const terminal = agentsFor(q.core ?? null).find((a) => a.conversation === q.conversation)?.terminal ?? null
  return { kind: 'agent', id: q.conversation.slice(0, 8), cli: q.cli, terminal }
}
/** The tab is named once its terminal has started: a message can be read before that, when the window starts anew. */
export function messageAgent(t: T, q: SecretQuestion): string {
  const h = holderOf(q)
  return askerWords(t, h.terminal && startedTabOf(h.terminal, q.core ?? null) ? h : { ...h, terminal: null }, q.core)
}

/** Where the agent's tab is, when it is not in view: a tab of this window, or one of another. */
export function placeOf(q: SecretQuestion): { tab?: Tab; away?: PlacedTab } | null {
  const h = holderOf(q)
  const tab = h.terminal ? startedTabOf(h.terminal, q.core ?? null) : undefined
  if (tab) return lookedAt(tab) ? null : { tab }
  const away = h.terminal ? elsewhereTab(q.core, { terminal: h.terminal }) : undefined
  return away ? { away } : null
}
/** Shows the agent's tab; an open panel stays beside it. */
export function showAgent(tab: Tab): void {
  showView(null)
  activate(tab.key)
  requestAnimationFrame(() => tab.session.focus())
}

const fromOf = (t: T, q: SecretQuestion): string => {
  const core = coreTag(t, q.core)
  return [messageAgent(t, q), core && t('cores.tag.line', { core })].filter(Boolean).join(' · ')
}

/** Tells of new ones as of a held command: the panel does not open by itself, and the notification only leads there. */
export function watchMessages(t: T): void {
  watch(
    () => services.messages.map(messageKey),
    (keys, before) => {
      const old = new Set(before ?? [])
      for (const key of old) if (!keys.includes(key)) withdraw(key)
      for (const q of services.messages) {
        if (old.has(messageKey(q))) continue
        const title = t('approvals.message.toast')
        if (side() === 'approvals') announce(title, 'assertive')
        else
          notify(
            { key: messageKey(q), tone: 'danger', icon: 'shield', title, text: t('approvals.message.toastText'), from: fromOf(t, q), testid: 'toast-message', action: { label: t('toast.hold.review'), run: () => openSide('approvals'), testid: 'toast-message-review' } },
            'assertive',
          )
      }
    },
    { immediate: true },
  )
  // The panel shows them itself.
  watch(
    () => services.panelOpen,
    (open) => {
      if (open) for (const q of services.messages) withdraw(messageKey(q))
    },
  )
}

/** Sends the answer. After "allow" a notification says what the person does next, since the message is not sent by it. */
export async function answerMessage(t: T, q: SecretQuestion, choice: 'allow' | 'keep_blocked'): Promise<void> {
  const from = fromOf(t, q)
  await api.secretPromptAnswer(q.id, choice, q.core)
  dropMessage(q.core, q.id)
  if (choice !== 'allow') return
  const place = placeOf(q)
  const go = place?.tab ? { label: t('prompt.toast.showTab'), run: () => showAgent(place.tab!) } : place?.away ? { label: t('tabWindow.showWindow'), run: () => void goTo(place.away!) } : undefined
  notify({ key: `message-allowed-${itemKey(q.core, q.conversation)}`, tone: 'info', icon: 'check', title: t('approvals.message.allowed'), text: t('approvals.message.allowedText'), from, timeout: 15000, testid: 'toast-message-allowed', action: go && { ...go, testid: 'toast-message-allowed-show' } }, 'polite')
}
