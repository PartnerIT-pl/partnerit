// The person's sessions in words (person-sessions.ts): who a conversation is, as the person knows it.
import type { SessionHolder } from './api'
import { agentTabWords } from './agent-name'
import { tabOfTerminal, type Tab } from './workspace'
import { workspaceOf } from './workspace-text'

type T = (key: string, named?: Record<string, unknown>) => string

/** The open tab of a conversation's agent on `core`. */
export const agentTab = (h: SessionHolder | null | undefined, core: string | null | undefined): Tab | undefined => (h?.terminal ? tabOfTerminal(h.terminal, core ?? null) : undefined)

/** A conversation: what its tab shows when the tab is open ("Fix the login form · Claude Code", agent-name.ts), else its
 *  CLI with its short id ("Claude Code 3f2a91bc"), as the audit and the incidents name it (who-text.ts). An agent that
 *  works in a workspace says which. */
export const holderWords = (t: T, h: SessionHolder | null | undefined, core: string | null | undefined): string => wordsOf(t, h, core, false)

/** The conversation in a question about consent: with its short id also when its tab is open ("Fix the login form · Claude
 *  Code 3f2a91bc"), since the agent chooses the title of its tab and could take another one's. */
export const askerWords = (t: T, h: SessionHolder | null | undefined, core: string | null | undefined): string => wordsOf(t, h, core, true)

function wordsOf(t: T, h: SessionHolder | null | undefined, core: string | null | undefined, withId: boolean): string {
  if (!h) return t('person.agentUnknown')
  const cli = h.cli ? t(`agent.cli.${h.cli}`) : t('person.agentUnknown')
  const tab = agentTab(h, core)
  const id = h.id.slice(0, 8)
  const named = tab ? agentTabWords(t, tab) || cli : null
  const words = named ? (withId ? `${named} ${id}` : named) : h.cli ? t('audit.who.agent', { cli, id }) : t('audit.who.agentUnknown', { id })
  return h.workspace ? `${words} (${workspaceOf(t, h.workspace)})` : words
}

/**
 * Why a grant did not happen (`not_ready`), in the person's language. The core sends the readiness check's fixed
 * English sentence (crates/ssh/src/manager/person.rs, services/src/handover.rs); the known ones are matched by their
 * start and said in the catalogue's words, any other is shown as the core wrote it.
 */
const READINESS: [string, string][] = [
  ['text on the command line', 'commandLine'],
  ['the session is paused', 'paused'],
  ['a full-screen program', 'fullscreen'],
  ['a program is running', 'program'],
  ['the login has not finished', 'login'],
  ['the shell is not one', 'shell'],
  ['the shell did not answer', 'shellSlow'],
  ['another operation on the session', 'busy'],
  ['another call on the console', 'busy'],
  ['the device waits for a password', 'devicePassword'],
  ['the server asks for a password', 'serverPassword'],
  ['the session was handed to another conversation', 'otherConversation'],
]
export function readinessWords(t: T, reason: string | undefined): string {
  if (!reason) return t('person.question.notReady.unknown')
  const known = READINESS.find(([start]) => reason.startsWith(start))
  return known ? t(`person.question.notReady.${known[1]}`) : t('person.question.notReady.other', { reason })
}
