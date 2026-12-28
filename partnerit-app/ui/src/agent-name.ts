// What an agent's tab is called, everywhere the window names that agent (the tab strip, the Sessions panel, the
// approvals, the audit, the incidents, the notifications). The tab strip shows no numbers, so "tab 3" told the person
// nothing (job-i5pg): the agent is named by what its tab shows.
//
// The name is the title the agent gives its terminal, mostly a few words about its work (job-rata), until it gives one
// the folder it was started in. In a sentence the CLI stands beside it, since there is no mark there: "Fix the login
// form · Claude Code". A name the person gave the tab goes before the agent's own title and before the folder.
import { agentOf, endedOf } from './services'
import { agentProgramTitle, agentTitle } from './session-title'
import { nameOf, type Tab } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** The folder the tab's agent was started in, once the tab has started (its terminal has no id before). */
function startDirectory(tab: Tab): string | null | undefined {
  if (tab.session.state.status === 'starting') return undefined
  return agentOf(tab.session.id, tab.session.core)?.directory ?? endOf(tab)?.directory
}
const endOf = (tab: Tab) => endedOf(tab.session.id, tab.session.core)

/** The title the tab's agent gave its terminal, or null. */
export const agentTitleOf = (t: T, tab: Tab): string | null => (tab.agent ? agentProgramTitle(t, tab.agent, tab.session.program.title) : null)

/** The agent's tab without a name of the person's: the agent's own title, else "demo-site · Claude Code". */
export function agentAutomaticName(t: T, tab: Tab): string {
  if (!tab.agent) return ''
  return agentTitleOf(t, tab) ?? agentTitle(t, tab.agent, startDirectory(tab))
}

/** The agent's tab as the strip and the Sessions panel show it, beside the CLI's mark. */
export const agentTabName = (t: T, tab: Tab): string => (tab.agent && nameOf(tab)) || agentAutomaticName(t, tab)

/** The agent of the tab in a sentence, with its CLI: "Fix the login form · Claude Code", else "demo-site · Claude Code". */
export function agentTabWords(t: T, tab: Tab): string {
  if (!tab.agent) return ''
  const own = nameOf(tab) ?? agentTitleOf(t, tab)
  return own ? t('agent.tabTitle', { name: own, cli: t(`agent.cli.${tab.agent}`) }) : agentTitle(t, tab.agent, startDirectory(tab))
}
