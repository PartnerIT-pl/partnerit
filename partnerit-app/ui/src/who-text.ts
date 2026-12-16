// Who did something, in words that the audit and the incidents share: an agent by its CLI and the start of its
// conversation's id, the person as "You", another user by name.
import { agentsFor } from './services'
import { app } from './state'
import { tabOfTerminal } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

export const cliWords = (t: T, te: Te, cli: string): string => (te(`agent.cli.${cli}`) ? t(`agent.cli.${cli}`) : cli)

/** An agent: "Claude Code 3f2a91bc", or "Agent 3f2a91bc" when no record names its CLI. */
export const agentWords = (t: T, te: Te, cli: string | null, id: string): string =>
  cli ? t('audit.who.agent', { cli: cliWords(t, te, cli), id }) : t('audit.who.agentUnknown', { id })

/** The number of the open tab in which the agent of this conversation runs, on the core in use. */
export function tabOfConversation(conversation: string): number | null {
  const agent = agentsFor().find((a) => a.conversation === conversation)
  return (agent?.terminal && tabOfTerminal(agent.terminal, agent.core ?? app.state?.active_core ?? null)?.number) || null
}

/** Whether the records' user is the one who is signed in. Without accounts (the standalone work mode) there is one user. */
export function isMe(user: string | null): boolean {
  const a = app.state?.account
  return !user || !a?.id || user.startsWith(a.id)
}

/** A user as the records name them. A long generated id is cut to its start; a name is read whole (job-22h). */
export const personWords = (t: T, user: string | null): string => (isMe(user) ? t('audit.who.user') : user!.length > 16 ? user!.slice(0, 8) : user!)
