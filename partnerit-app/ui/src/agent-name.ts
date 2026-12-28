// What an agent's tab is called, everywhere the window names that agent (the tab strip, the Sessions panel, the
// approvals, the audit, the incidents, the notifications). The tab strip shows no numbers, so "tab 3" told the person
// nothing (job-i5pg): the agent is named by what its tab shows.
//
// The name is the title the agent gives its terminal, mostly a few words about its work (job-rata), until it gives one
// the folder it was started in. In a sentence the CLI stands beside it, since there is no mark there: "Fix the login
// form · Claude Code". A name the person gave the tab goes before the agent's own title and before the folder. What a CLI
// writes of its state into the title ("Working", a spinner) is left out: the tab's own mark says it (tab-news.ts).
import { computed, type ComputedRef } from 'vue'
import { agentOf, endedOf } from './services'
import { agentProgramTitle, agentTitle, agentTitleText } from './session-title'
import { activityOf } from './tab-news'
import { nameOf, type Tab } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** The folder the tab's agent was started in, once the tab has started (its terminal has no id before). */
function startDirectory(tab: Tab): string | null | undefined {
  if (tab.session.state.status === 'starting') return undefined
  return agentOf(tab.session.id, tab.session.core)?.directory ?? endOf(tab)?.directory
}
const endOf = (tab: Tab) => endedOf(tab.session.id, tab.session.core)

/** The titles without the CLI's words for its state, one for each terminal: a spinner in a title changes it several times a second,
 *  and what shows it is drawn again only when these words change. */
const titles = new WeakMap<object, ComputedRef<string>>()
function titleText(tab: Tab, cli: string): string {
  const { session } = tab
  let text = titles.get(session)
  if (!text) {
    // An agent that ended is in no list any more, and its last title still has the words.
    let known = false
    text = computed(() => {
      known ||= activityOf(tab).state !== 'none'
      return agentTitleText(cli, session.program.raw, known)
    })
    titles.set(session, text)
  }
  return text.value
}

/** The title the tab's agent gave its terminal, or null. */
export const agentTitleOf = (t: T, tab: Tab): string | null => (tab.agent ? agentProgramTitle(t, tab.agent, titleText(tab, tab.agent)) : null)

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
