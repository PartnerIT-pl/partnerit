// Who did something, in words that the audit, the incidents and the notes share: an agent by what its tab shows, or by
// its CLI and the start of its conversation's id once the tab is closed, the person as "You", another user by name.
import { agentTabWords } from './agent-name'
import { agentsFor } from './services'
import { app } from './state'
import { tabOfTerminal } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

export const cliWords = (t: T, te: Te, cli: string): string => (te(`agent.cli.${cli}`) ? t(`agent.cli.${cli}`) : cli)

/** An agent: "Claude Code 3f2a91bc", or "Agent 3f2a91bc" when no record names its CLI. */
export const agentWords = (t: T, te: Te, cli: string | null, id: string): string =>
  cli ? t('audit.who.agent', { cli: cliWords(t, te, cli), id }) : t('audit.who.agentUnknown', { id })

/** The agent of a conversation, named as the sessions and the approvals name it (person-text.ts): by what its tab shows
 *  while the tab is open on the core in use ("Fix the login form · Claude Code"), else by the start of the conversation's id. */
export function agentName(t: T, te: Te, cli: string | null, conversation: string): string {
  return tabName(t, te, conversation) ?? agentWords(t, te, cli, conversation.slice(0, 8))
}

/** "Fix the login form · Claude Code" (agent-name.ts), or `null` when no tab of the conversation is open. */
export function tabName(t: T, te: Te, conversation: string): string | null {
  const agent = agentsFor().find((a) => a.conversation === conversation)
  const tab = agent?.terminal ? tabOfTerminal(agent.terminal, agent.core ?? app.state?.active_core ?? null) : undefined
  return agent && tab ? agentTabWords(t, tab) || cliWords(t, te, agent.cli) : null
}

/** Whether the records' user is the one who is signed in. Without accounts (the standalone work mode) there is one user. */
export function isMe(user: string | null): boolean {
  const a = app.state?.account
  return !user || !a?.id || user.startsWith(a.id)
}

/** A user as the records name them. A long generated id is cut to its start; a name is read whole (job-22h). */
export const personWords = (t: T, user: string | null): string => (isMe(user) ? t('audit.who.user') : user!.length > 16 ? user!.slice(0, 8) : user!)

/** A user in a sentence, "Created by …": the signed-in one by the account's name, as the incidents say it, or "You" when
 *  the account has none (the standalone work mode). */
export const personByName = (t: T, user: string | null): string => (isMe(user) && app.state?.account?.name) || personWords(t, user)
