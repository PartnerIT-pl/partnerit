// The person's sessions in words (person-sessions.ts): who a conversation is, as the person knows it.
import type { SessionHolder } from './api'
import { workspace } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** A conversation: its CLI with its tab when the tab is open ("Claude Code, tab 3"), else with its short id. */
export function holderWords(t: T, h: SessionHolder | null | undefined, core: string | null | undefined): string {
  if (!h) return t('person.agentUnknown')
  const cli = h.cli ? t(`agent.cli.${h.cli}`) : t('person.agentUnknown')
  const tab = h.terminal ? workspace.tabs.find((x) => x.session.id === h.terminal && x.session.core === (core ?? null)) : undefined
  return tab ? t('person.agentTab', { cli, tab: tab.number }) : t('person.agentConversation', { cli, id: h.id })
}
